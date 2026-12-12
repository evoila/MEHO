# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Approval-gated agent authorship for the topology writes — #2537 (Initiative #2533).

The three curated-graph writes (``topology.annotate`` /
``topology.create_node`` / ``topology.unannotate``) are registered as
targetless typed ops (the ``secret.move`` mold, #1577) with
``safety_level="caution"`` + ``requires_approval=False`` — the
combination that parks AGENT principals (the needs-approval floor in
:mod:`meho_backplane.auth.permissions`) and a person's token call, while a
person in the web interface runs it at once (#3980). This module proves
the full propose-then-approve loop on the real dispatcher + approval queue:

* **Agent park, no write** — an AGENT-principal dispatch returns
  ``awaiting_approval``, creates exactly one PENDING
  :class:`~meho_backplane.db.models.ApprovalRequest` (``target_id``
  NULL — tenant-wide op), and writes nothing to the graph.
* **Four-eyes execute-once** — a *different* human operator approves
  via the real ``/decide`` REST route; the write lands with the exact
  original params; a second ``/decide`` returns HTTP 409 without a
  second write. The park→approve→execute cycle is proven for all three
  ops, ``create_node`` with a **novel open-vocabulary kind**
  (``dns-record`` — the #2534 + #2537 composition).
* **The web interface stays immediate** — a human tenant_admin dispatch
  in the web interface executes with no ApprovalRequest row created; the
  same call with a token waits (#3980).
* **MCP front translation** — the ``meho_topology_*`` handlers return
  the structured ``awaiting_approval`` envelope for a person's token and
  for an agent.
* **Audit provenance** — topology write audit rows now stamp
  ``actor_sub`` from the RFC 8693 delegation contextvar (mirrors
  ``mcp/audit.py``).

Test isolation mirrors :mod:`tests.test_secret_move_approval`: the
autouse ``_default_database_url`` conftest fixture migrates the SQLite
DB to head; the two HTTP-level ``/decide`` tests drive the real FastAPI
app via ``TestClient`` with a minted operator JWT.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.delegation import actor_delegation
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.connectors.topology.ops import (
    TOPOLOGY_ANNOTATE_OP_ID,
    TOPOLOGY_BULK_IMPORT_OP_ID,
    TOPOLOGY_CREATE_NODE_OP_ID,
    TOPOLOGY_GRAPH_CONNECTOR_ID,
    TOPOLOGY_UNANNOTATE_OP_ID,
    register_topology_graph_operations,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    ApprovalRequestStatus,
    AuditLog,
    GraphEdge,
    GraphNode,
    Tenant,
)
from meho_backplane.main import app
from meho_backplane.mcp.tools.topology import _annotate_handler
from meho_backplane.mcp.tools.topology_bulk_import import _bulk_import_handler
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests._people_behind_helpers import give_agent_a_known_person

from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks

_TENANT_ID = uuid.UUID(int=0)

_ANNOTATE_PARAMS: dict[str, Any] = {
    "from_name": "svc-payments",
    "kind": "depends-on",
    "to_name": "db-payments",
    "note": "asserted by agent proposal",
}


# ---------------------------------------------------------------------------
# Settings env + dispatcher isolation (mirrors test_secret_move_approval)
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin the env vars Settings needs; reset caches around each test."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


@pytest.fixture(autouse=True)
async def _agents_have_a_grant(_settings_env: None) -> None:
    """The agents of these tests have a grant: an agent with no grant is refused."""
    await give_read_everything(_TENANT_ID, "agent:proposer", "user:boss@example.com")


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    """Deterministic embedding stub so registration doesn't pull ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def _registered_topology_ops(
    stub_embedding_service: AsyncMock,
) -> AsyncIterator[None]:
    """Upsert the three ``topology.*`` descriptor rows for dispatch tests."""
    await register_topology_graph_operations(embedding_service=stub_embedding_service)
    yield


@pytest.fixture
async def _seeded_tenant() -> AsyncIterator[None]:
    """Insert the operator's Tenant row so graph writes resolve the tenant."""
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=_TENANT_ID, slug="op-tenant", name="Op Tenant"))
    yield


def _make_operator(
    sub: str = "operator:human",
    *,
    principal_kind: PrincipalKind = PrincipalKind.USER,
    tenant_role: TenantRole = TenantRole.TENANT_ADMIN,
    web_session: bool = False,
) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="fake.jwt.value",
        tenant_id=_TENANT_ID,
        tenant_role=tenant_role,
        principal_kind=principal_kind,
        web_session=web_session,
    )


async def _seed_node(*, kind: str, name: str) -> uuid.UUID:
    """Insert one ``graph_node`` row in the test tenant; return its id."""
    node_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(
            GraphNode(
                id=node_id,
                tenant_id=_TENANT_ID,
                kind=kind,
                name=name,
                target_id=None,
                properties={},
                discovered_by="test",
                first_seen=datetime.now(UTC),
            )
        )
        await session.commit()
    return node_id


async def _seed_edge_endpoints() -> None:
    await _seed_node(kind="service", name="svc-payments")
    await _seed_node(kind="database", name="db-payments")


async def _dispatch_topology(
    operator: Operator,
    op_id: str,
    params: dict[str, Any],
) -> OperationResult:
    """Dispatch a topology write through the real policy gate (no resume flag)."""
    return await dispatch(
        operator=operator,
        connector_id=TOPOLOGY_GRAPH_CONNECTOR_ID,
        op_id=op_id,
        target=None,
        params=params,
    )


async def _fetch_approval_rows() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        result = await session.execute(select(ApprovalRequest).order_by(ApprovalRequest.created_at))
        return list(result.scalars().all())


async def _fetch_edges() -> list[GraphEdge]:
    async with get_sessionmaker()() as session:
        result = await session.execute(select(GraphEdge))
        return list(result.scalars().all())


async def _fetch_nodes(kind: str) -> list[GraphNode]:
    async with get_sessionmaker()() as session:
        result = await session.execute(select(GraphNode).where(GraphNode.kind == kind))
        return list(result.scalars().all())


def _decide(
    request_id: uuid.UUID, *, decider_sub: str, role: TenantRole = TenantRole.TENANT_ADMIN
) -> Any:
    """Drive the real ``/decide`` REST route as *decider_sub* (four-eyes).

    The approved write runs under the decider, and the topology writes
    need the ``tenant_admin`` role from the person who runs them, so the
    decider is a ``tenant_admin`` unless a test says otherwise.

    Each call mints a fresh keypair under the same kid, so the JWKS
    cache from a prior call would fail signature verification — clear
    it before mounting the mocked discovery endpoints.
    """
    clear_jwks_cache()
    key = make_rsa_keypair("kid-topology-decider")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        token = mint_token(
            key,
            fresh_sign_in=True,
            sub=decider_sub,
            tenant_role=role.value,
            tenant_id=str(_TENANT_ID),
        )
        with TestClient(app) as client:
            return client.post(
                f"/api/v1/approvals/{request_id}/decide",
                headers={"Authorization": f"Bearer {token}"},
                json={"decision": "approved"},
            )


# ---------------------------------------------------------------------------
# Agent park: no write, one PENDING target-NULL row
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_agent_annotate_parks_pending_and_writes_nothing(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """An AGENT annotate parks (caution floor) and the edge is NOT written.

    ``safety_level="caution"`` + no AgentPermission grant → the
    needs-approval default parks the call. The pending row is
    tenant-wide (``target_id`` NULL — the targetless typed-op shape) and
    stores the original params for the by-id resume.
    """
    await _seed_edge_endpoints()
    agent = _make_operator("agent:proposer", principal_kind=PrincipalKind.AGENT)

    result = await _dispatch_topology(agent, TOPOLOGY_ANNOTATE_OP_ID, _ANNOTATE_PARAMS)

    assert result.status == "awaiting_approval", result.error
    rows = await _fetch_approval_rows()
    assert len(rows) == 1
    row = rows[0]
    assert row.status == ApprovalRequestStatus.PENDING.value
    assert row.op_id == TOPOLOGY_ANNOTATE_OP_ID
    assert row.connector_id == TOPOLOGY_GRAPH_CONNECTOR_ID
    assert row.target_id is None
    assert row.params == _ANNOTATE_PARAMS
    assert await _fetch_edges() == []


# ---------------------------------------------------------------------------
# Four-eyes /decide: execute once with the original params, then 409
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_decide_executes_parked_annotate_once_then_409(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """A four-eyes ``/decide`` re-dispatches the parked annotate exactly once.

    The target-NULL resume path (#1503 stored params + #2293
    exactly-one-resumer claim) executes the edge write with the exact
    original params; a second ``/decide`` hits the already-decided guard
    (HTTP 409) and writes nothing more.
    """
    await _seed_edge_endpoints()
    agent = _make_operator("agent:proposer", principal_kind=PrincipalKind.AGENT)
    parked = await _dispatch_topology(agent, TOPOLOGY_ANNOTATE_OP_ID, _ANNOTATE_PARAMS)
    assert parked.status == "awaiting_approval", parked.error
    request_id = uuid.UUID(parked.extras["approval_request_id"])
    assert await _fetch_edges() == []

    first = _decide(request_id, decider_sub="operator:decider")
    assert first.status_code == 200, first.text
    assert first.json()["dispatch_status"] == "ok"

    edges = await _fetch_edges()
    assert len(edges) == 1
    edge = edges[0]
    assert edge.kind == "depends-on"
    assert edge.source == "curated"
    assert (edge.properties or {}).get("note") == "asserted by agent proposal"

    second = _decide(request_id, decider_sub="operator:decider")
    assert second.status_code == 409, second.text
    assert second.json() == {"detail": "approval_request_already_approved"}
    assert len(await _fetch_edges()) == 1


@pytest.mark.asyncio
async def test_decide_by_an_operator_is_refused_and_writes_nothing(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """The topology writes need ``tenant_admin``, so the decider needs it too."""
    await _seed_edge_endpoints()
    agent = _make_operator("agent:proposer", principal_kind=PrincipalKind.AGENT)
    await give_agent_a_known_person(_TENANT_ID, "agent:proposer")
    parked = await _dispatch_topology(agent, TOPOLOGY_ANNOTATE_OP_ID, _ANNOTATE_PARAMS)
    assert parked.status == "awaiting_approval", parked.error
    request_id = uuid.UUID(parked.extras["approval_request_id"])

    response = _decide(request_id, decider_sub="operator:decider", role=TenantRole.OPERATOR)

    assert response.status_code == 403, response.text
    # The role floor and the rule for a dangerous change both refuse an operator.
    assert response.json()["detail"].startswith(
        ("role_floor_required: ", "approval_group_required: ")
    )
    (row,) = await _fetch_approval_rows()
    assert row.status == ApprovalRequestStatus.PENDING.value
    assert row.reviewed_by is None
    assert await _fetch_edges() == []


@pytest.mark.asyncio
async def test_create_node_park_approve_execute_with_novel_kind(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """park→approve→execute for ``topology.create_node`` with a novel kind.

    ``dns-record`` is not in the well-known set — the open vocabulary
    (#2534) composed with the approval gate (#2537): the agent proposes
    a novel-kind node, a human approves, the row lands.
    """
    agent = _make_operator("agent:proposer", principal_kind=PrincipalKind.AGENT)
    params = {"kind": "dns-record", "name": "api.example.com", "note": "seeded by agent"}

    parked = await _dispatch_topology(agent, TOPOLOGY_CREATE_NODE_OP_ID, params)
    assert parked.status == "awaiting_approval", parked.error
    assert await _fetch_nodes("dns-record") == []

    response = _decide(
        uuid.UUID(parked.extras["approval_request_id"]),
        decider_sub="operator:decider",
    )
    assert response.status_code == 200, response.text
    assert response.json()["dispatch_status"] == "ok"

    nodes = await _fetch_nodes("dns-record")
    assert len(nodes) == 1
    assert nodes[0].name == "api.example.com"


@pytest.mark.asyncio
@pytest.mark.parametrize("switch", ["false", "true"])
async def test_an_agent_preview_of_create_node_opens_and_writes_no_node(
    _registered_topology_ops: None,
    _seeded_tenant: None,
    monkeypatch: pytest.MonkeyPatch,
    switch: str,
) -> None:
    """``topology.create_node`` needs approval, so its agent preview opens with either switch value.

    The preview writes no node.
    """
    monkeypatch.setenv("PREVIEW_TYPED_WRITES", switch)
    get_settings.cache_clear()
    agent = _make_operator("agent:proposer", principal_kind=PrincipalKind.AGENT)
    answer = await preview_dispatch(
        operator=agent,
        connector_id=TOPOLOGY_GRAPH_CONNECTOR_ID,
        op_id=TOPOLOGY_CREATE_NODE_OP_ID,
        target=None,
        params={"kind": "dns-record", "name": "api.example.com"},
    )
    assert answer["status"] == "ok", answer
    assert await _fetch_nodes("dns-record") == []


@pytest.mark.asyncio
async def test_unannotate_park_approve_execute(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """park→approve→execute for ``topology.unannotate``.

    A human tenant_admin's approved call asserts the curated edge, the
    agent's revocation parks, the approval removes the edge.
    """
    await _seed_edge_endpoints()
    human = _make_operator("operator:asserter", web_session=True)
    asserted = await dispatch(
        operator=human,
        connector_id=TOPOLOGY_GRAPH_CONNECTOR_ID,
        op_id=TOPOLOGY_ANNOTATE_OP_ID,
        target=None,
        params=_ANNOTATE_PARAMS,
        _approved=True,
    )
    assert asserted.status == "ok", asserted.error
    assert len(await _fetch_edges()) == 1

    agent = _make_operator("agent:proposer", principal_kind=PrincipalKind.AGENT)
    params = {"from_name": "svc-payments", "kind": "depends-on", "to_name": "db-payments"}
    parked = await _dispatch_topology(agent, TOPOLOGY_UNANNOTATE_OP_ID, params)
    assert parked.status == "awaiting_approval", parked.error
    assert len(await _fetch_edges()) == 1, "park must not remove the edge"

    response = _decide(
        uuid.UUID(parked.extras["approval_request_id"]),
        decider_sub="operator:decider",
    )
    assert response.status_code == 200, response.text
    assert response.json()["dispatch_status"] == "ok"
    assert await _fetch_edges() == []


# ---------------------------------------------------------------------------
# The web interface stays immediate; a token call waits (#3980)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_human_token_dispatch_waits_for_approval(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """A person's call made with a token waits: no edge, one ApprovalRequest row."""
    await _seed_edge_endpoints()
    human = _make_operator("operator:human")

    result = await _dispatch_topology(human, TOPOLOGY_ANNOTATE_OP_ID, _ANNOTATE_PARAMS)

    assert result.status == "awaiting_approval", result.error
    assert await _fetch_edges() == []
    assert len(await _fetch_approval_rows()) == 1


@pytest.mark.asyncio
async def test_service_login_annotate_without_grant_waits_for_approval(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """A service login with ``tenant_admin`` and no grant waits: no edge, one request."""
    await _seed_edge_endpoints()
    service = _make_operator("service:graph-bot", principal_kind=PrincipalKind.SERVICE)

    result = await _dispatch_topology(service, TOPOLOGY_ANNOTATE_OP_ID, _ANNOTATE_PARAMS)

    assert result.status == "awaiting_approval", result.error
    assert await _fetch_edges() == []
    rows = await _fetch_approval_rows()
    assert len(rows) == 1
    assert rows[0].op_id == TOPOLOGY_ANNOTATE_OP_ID


@pytest.mark.asyncio
async def test_human_web_dispatch_waits_for_approval(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """Also in the web interface the dispatch waits: no edge yet, one approval row.

    The facts of ``topology.annotate`` say it cannot be undone.
    """
    await _seed_edge_endpoints()
    human = _make_operator("operator:human", web_session=True)

    result = await _dispatch_topology(human, TOPOLOGY_ANNOTATE_OP_ID, _ANNOTATE_PARAMS)

    assert result.status == "awaiting_approval", result.error
    assert await _fetch_edges() == []
    assert len(await _fetch_approval_rows()) == 1


@pytest.mark.asyncio
async def test_mcp_front_parks_a_person_token_call_and_an_agent(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """The MCP handlers park a person's token call and an agent's call (#3980).

    An MCP call always comes with a token, so a human tenant_admin waits
    for approval like an agent. Both get the structured
    ``awaiting_approval`` envelope and nothing is written.
    """
    await _seed_edge_endpoints()
    human = _make_operator("operator:human")
    agent = _make_operator("agent:proposer", principal_kind=PrincipalKind.AGENT)

    for who in (human, agent):
        parked = await _annotate_handler(who, dict(_ANNOTATE_PARAMS))
        assert parked["status"] == "awaiting_approval"
        assert parked["op_id"] == TOPOLOGY_ANNOTATE_OP_ID

    rows = await _fetch_approval_rows()
    assert len(rows) == 2
    assert await _fetch_edges() == []


# ---------------------------------------------------------------------------
# Bulk import (#2539) — dry-run never parks; apply rides the same gate
# ---------------------------------------------------------------------------

_BULK_ROWS: list[dict[str, Any]] = [
    {"from_name": "svc-payments", "kind": "depends-on", "to_name": "db-payments"},
]


@pytest.mark.asyncio
async def test_bulk_import_agent_dry_run_returns_plan_no_park(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """An AGENT dry-run returns the per-row plan immediately with no park.

    The free dry-run is read-shaped: the MCP front calls the service
    directly (no dispatch, no policy gate), so an agent's harmless
    preview never creates an ApprovalRequest row and never writes.
    """
    await _seed_edge_endpoints()
    agent = _make_operator("agent:proposer", principal_kind=PrincipalKind.AGENT)

    plan = await _bulk_import_handler(agent, {"dry_run": True, "rows": list(_BULK_ROWS)})

    assert plan["dry_run"] is True
    assert plan["created"] == 1
    assert plan["rows"][0]["action"] == "create"
    assert plan["rows"][0]["edge_id"] is None
    assert await _fetch_approval_rows() == []
    assert await _fetch_edges() == []


@pytest.mark.asyncio
async def test_bulk_import_agent_apply_parks_one_request_and_writes_nothing(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """An AGENT ``dry_run=false`` parks the whole batch as ONE pending request.

    The apply dispatches the ``topology.bulk_import`` typed op through
    the #2537 gate; the caution floor parks the agent. The single
    tenant-wide (``target_id`` NULL) pending row stores the exact batch
    params for the by-id resume, and no edge is written.
    """
    await _seed_edge_endpoints()
    agent = _make_operator("agent:proposer", principal_kind=PrincipalKind.AGENT)

    parked = await _bulk_import_handler(agent, {"dry_run": False, "rows": list(_BULK_ROWS)})

    assert parked["status"] == "awaiting_approval"
    assert parked["op_id"] == TOPOLOGY_BULK_IMPORT_OP_ID
    rows = await _fetch_approval_rows()
    assert len(rows) == 1
    assert rows[0].status == ApprovalRequestStatus.PENDING.value
    assert rows[0].op_id == TOPOLOGY_BULK_IMPORT_OP_ID
    assert rows[0].target_id is None
    # The parked params are exactly the batch — no dry_run smuggled in.
    assert rows[0].params == {"rows": _BULK_ROWS}
    assert await _fetch_edges() == []


@pytest.mark.asyncio
async def test_bulk_import_decide_executes_parked_batch_atomically(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """A four-eyes ``/decide`` applies the parked batch; all rows land once."""
    await _seed_edge_endpoints()
    await _seed_node(kind="database", name="db-analytics")
    agent = _make_operator("agent:proposer", principal_kind=PrincipalKind.AGENT)
    batch = {
        "dry_run": False,
        "rows": [
            {"from_name": "svc-payments", "kind": "depends-on", "to_name": "db-payments"},
            {"from_name": "svc-payments", "kind": "depends-on", "to_name": "db-analytics"},
        ],
    }
    parked = await _bulk_import_handler(agent, batch)
    assert parked["status"] == "awaiting_approval"
    assert await _fetch_edges() == []

    response = _decide(
        uuid.UUID(parked["approval_request_id"]),
        decider_sub="operator:decider",
    )
    assert response.status_code == 200, response.text
    assert response.json()["dispatch_status"] == "ok"

    edges = await _fetch_edges()
    assert len(edges) == 2
    assert all(e.source == "curated" for e in edges)


@pytest.mark.asyncio
async def test_bulk_import_human_apply_waits_for_approval(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """A person's apply in the web interface waits: no edge yet, one approval row."""
    await _seed_edge_endpoints()
    human = _make_operator("operator:human", web_session=True)

    applied = await _bulk_import_handler(human, {"dry_run": False, "rows": list(_BULK_ROWS)})

    assert applied["status"] == "awaiting_approval"
    assert await _fetch_edges() == []
    assert len(await _fetch_approval_rows()) == 1


# ---------------------------------------------------------------------------
# Audit provenance — topology write rows stamp actor_sub
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_topology_write_audit_rows_carry_actor_sub(
    _registered_topology_ops: None,
    _seeded_tenant: None,
) -> None:
    """The service audit rows stamp ``actor_sub`` from the delegation context.

    Mirrors how ``mcp/audit.py`` populates the column: inside an RFC
    8693 delegation scope the acting principal lands on the row; outside
    it the column stays NULL (direct human requests, autonomous runs).

    Inside a delegation scope the actor's grants also apply (#4237). The
    actor holds no grant, so the caution write first waits for approval;
    the approved resume then runs the write and lands the audit row.
    """
    await _seed_edge_endpoints()
    human = _make_operator("operator:human")

    with actor_delegation("user:boss@example.com"):
        parked = await _dispatch_topology(human, TOPOLOGY_ANNOTATE_OP_ID, _ANNOTATE_PARAMS)
        assert parked.status == "awaiting_approval", parked.error
        result = await dispatch(
            operator=human,
            connector_id=TOPOLOGY_GRAPH_CONNECTOR_ID,
            op_id=TOPOLOGY_ANNOTATE_OP_ID,
            target=None,
            params=_ANNOTATE_PARAMS,
            _approved=True,
        )
    assert result.status == "ok", result.error

    async with get_sessionmaker()() as session:
        rows = (
            (
                await session.execute(
                    select(AuditLog).where(
                        AuditLog.path == TOPOLOGY_ANNOTATE_OP_ID,
                        AuditLog.method == "ANNOTATE",
                    )
                )
            )
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].actor_sub == "user:boss@example.com"
    assert rows[0].operator_sub == "operator:human"
