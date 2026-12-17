# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Per-tool payload conformance to declared MCP ``outputSchema`` (#2774).

MCP 2025-06-18 §Tools/Output Schema: a declaring tool **MUST** return
structured results conforming to its schema; clients SHOULD validate.
Claude's frontend enforces this — a non-conforming (or absent)
``structuredContent`` hard-fails the call client-side while the server
logs 200. Before this suite the declared schemas had never been
exercised against real payloads (the ``query_audit`` ``shape="tree"``
drift was found exactly this way), so every scenario here drives a
**real handler result** through the full ``tools/call`` dispatcher and
validates the emitted ``structuredContent`` against the declared
schema with the same Draft 2020-12 validator + format checker the
input side uses.

Companion files ("machine-check the Anthropic contract" family, after
#2644 / #2745):

* ``tests/test_mcp_structured_content.py`` — dispatcher emission rules,
  schema well-formedness, and the pinned declaring-tool roster.
* ``tests/test_published_tool_schema_shape.py`` — input-schema shape.

Coverage is total by construction:
:func:`test_every_declaring_tool_has_a_conformance_scenario` fails when
a registry tool declares an ``outputSchema`` without a scenario here.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import jsonschema
import pytest
from fastapi.testclient import TestClient

import meho_backplane.operations.meta_tools as meta_tools
import meho_backplane.operations.result_query as result_query_core
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import GraphNode, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.main import app
from meho_backplane.mcp import registry as mcp_registry
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.mcp.session_binding import issue_session_id
from meho_backplane.operations._errors import result_rate_limited
from meho_backplane.operations.addon_capability import AddonCapabilityService
from meho_backplane.operations.addon_capability_schemas import (
    CapabilityDeclaration,
    CapabilityKind,
    DeclareCapabilitiesRequest,
)
from meho_backplane.operations.addon_pairing import AddonPairingService
from meho_backplane.operations.addon_pairing_contract import BACKPLANE_CONTRACT_VERSION
from meho_backplane.operations.addon_pairing_schemas import PairAddonRequest
from meho_backplane.operations.delivery_budget import measure_delivered_wire_bytes
from meho_backplane.operations.meta_tools import SEARCH_OUTCOMES
from meho_backplane.retrieval.retriever import RetrievalHit
from meho_backplane.settings import RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES, get_settings
from meho_backplane.topology.resolvers import NodeNotFoundError
from meho_backplane.topology.schemas import TopologyEdge, TopologyEdgeEndpoint
from tests._agent_grants import give_read_everything
from tests._result_store_helpers import MemoryResultStore
from tests.mcp_test_fixtures import (
    OPERATOR_TENANT_ID,
    approve_and_run,
    client_with_operator,  # noqa: F401 -- pytest-discovered fixture
    isolated_registry,  # noqa: F401 -- pytest-discovered autouse fixture
    post_mcp,
    required_settings_env,  # noqa: F401 -- pytest-discovered autouse fixture
    seed_doc_collection,
    seeded_operator_tenant,  # noqa: F401 -- pytest-discovered fixture
)

_DOCS_CAPABILITY = "meho-docs"

#: Tools covered by a scenario in this file. Compared against the live
#: registry by :func:`test_every_declaring_tool_has_a_conformance_scenario`.
_COVERED_TOOLS: frozenset[str] = frozenset(
    {
        "call_operation",
        "meho_automation_list",
        "create_doc_collections",
        "delete_doc_collections",
        "update_doc_collections",
        "list_doc_collections",
        "list_operation_groups",
        "list_targets",
        "meho_audit_replay",
        "meho_topology_annotate",
        "meho_topology_bulk_import",
        "meho_topology_create_node",
        "meho_topology_delete_node",
        "meho_topology_unannotate",
        "meho_targets_register",
        "meho_targets_update",
        "preview_operation",
        "query_audit",
        "query_topology",
        "result_query",
        "search_memory",
        "search_operations",
    }
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _call(
    client: TestClient,
    name: str,
    arguments: dict[str, Any],
    *,
    headers: dict[str, str] | None = None,
    req_id: int = 1,
) -> Any:
    return post_mcp(
        client,
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
        headers=headers,
    )


def _assert_conforms(tool_name: str, response: Any, *, is_error: bool = False) -> dict[str, Any]:
    """Assert a successful tools/call response conforms to the declared schema.

    Returns the ``structuredContent`` payload for scenario-specific
    follow-up assertions. Validation runs with the same pinned
    Draft 2020-12 validator + format checker the input side uses
    (``handlers.handle_tools_call``), so ``format: uuid`` in a declared
    schema is load-bearing here too.

    ``is_error`` is the expected MCP ``isError`` flag. It is ``True`` only
    for an ``OperationResult`` envelope whose status is ``error``,
    ``denied`` or ``rate_limited`` (MCP 2025-06-18 §Tools/Error Handling).
    The structured result must conform to the schema either way.
    """
    assert response.status_code == 200
    body = response.json()
    assert "error" not in body, body
    result = body["result"]
    assert result["isError"] is is_error, result
    assert "structuredContent" in result, (
        f"{tool_name}: declaring tool emitted no structuredContent (#2774)"
    )
    structured = result["structuredContent"]
    assert structured == json.loads(result["content"][0]["text"])
    entry = mcp_registry.get_tool(tool_name)
    assert entry is not None, f"missing MCP tool registration: {tool_name!r}"
    schema = entry[0].outputSchema
    assert schema is not None, f"{tool_name}: expected an outputSchema"
    jsonschema.validate(
        instance=structured,
        schema=schema,
        cls=jsonschema.Draft202012Validator,
        format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
    )
    return structured


async def _approved_conforms(tool_name: str, response: Any) -> dict[str, Any]:
    """A write where every call waits: the waiting answer conforms, and so does the approved run.

    A second admin approves the stored request, as in the console. The
    answer of that run is checked against the same declared schema.
    """
    parked = _assert_conforms(tool_name, response)
    result = await approve_and_run(parked)
    assert result.status == "ok", result
    assert isinstance(result.result, dict)
    entry = mcp_registry.get_tool(tool_name)
    assert entry is not None
    jsonschema.validate(
        instance=result.result,
        schema=entry[0].outputSchema,
        cls=jsonschema.Draft202012Validator,
        format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
    )
    return result.result


async def _seed_tenant() -> None:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session, session.begin():
        session.add(Tenant(id=OPERATOR_TENANT_ID, slug="op-tenant", name="Op Tenant"))


async def _seed_node(*, kind: str, name: str, source: str = "curated") -> uuid.UUID:
    node_id = uuid.uuid4()
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session, session.begin():
        session.add(
            GraphNode(
                id=node_id,
                tenant_id=OPERATOR_TENANT_ID,
                kind=kind,
                name=name,
                target_id=None,
                source=source,
                properties={},
                discovered_by="test",
                first_seen=datetime.now(UTC),
                last_seen=datetime.now(UTC),
            ),
        )
    return node_id


async def _seed_target(name: str, product: str, host: str) -> None:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session, session.begin():
        session.add(
            TargetORM(
                tenant_id=OPERATOR_TENANT_ID,
                name=name,
                aliases=[],
                product=product,
                host=host,
                port=443,
                secret_ref="targets/conformance",
                auth_model="shared_service_account",
            ),
        )


def _custom_operator(
    *,
    role: TenantRole,
    capabilities: frozenset[str] = frozenset(),
    principal_kind: PrincipalKind = PrincipalKind.USER,
    # Conformance dispatches operator-surface tools (doc-collection
    # lifecycle, topology writes, targets register) whose parked/output
    # shapes it pins; the session is mcp:admin-elevated (Initiative
    # #3153/#3154) so those tools list + dispatch. Harmless for the
    # working-surface tools it also covers.
    scopes: frozenset[str] = frozenset({"mcp:admin"}),
) -> Operator:
    return Operator(
        sub="op-conformance",
        name="Conformance",
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=OPERATOR_TENANT_ID,
        tenant_role=role,
        capabilities=capabilities,
        principal_kind=principal_kind,
        scopes=scopes,
    )


@pytest.fixture
def custom_client(
    request: pytest.FixtureRequest,
) -> Iterator[tuple[TestClient, Operator]]:
    """``TestClient`` bound to an :class:`Operator` built from the param.

    Param is the ``Operator``-kwargs dict for :func:`_custom_operator` —
    the shared ``client_with_operator`` cannot express capabilities or
    an agent ``principal_kind`` (its ``build_operator`` accepts role +
    ``platform_admin`` only), and the doc-collections capability gate
    and the approval-parking dial both hang off those fields.
    """
    op = _custom_operator(**request.param)

    async def _fake_verify() -> Operator:
        return op

    app.dependency_overrides[verify_mcp_jwt_and_bind] = _fake_verify
    try:
        with TestClient(app) as client:
            yield client, op
    finally:
        app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)


# ---------------------------------------------------------------------------
# Coverage completeness
# ---------------------------------------------------------------------------


def test_every_declaring_tool_has_a_conformance_scenario() -> None:
    """Every outputSchema-declaring tool on the registry is covered here.

    The declaring roster itself is pinned in
    ``tests/test_mcp_structured_content.py``; this guard closes the
    other half — a declaration without a real-payload scenario is an
    untested client-enforced contract, which is exactly how the 12
    original tools shipped hard-failing in Claude Desktop (#2774).
    """
    declaring = {
        defn.name
        for defn, _handler in mcp_registry._TOOLS.values()
        if defn.outputSchema is not None
    }
    uncovered = declaring - _COVERED_TOOLS
    assert not uncovered, (
        f"declaring tool(s) {sorted(uncovered)} have no payload-conformance "
        "scenario: add one to this file and extend _COVERED_TOOLS"
    )
    stale = _COVERED_TOOLS - declaring
    assert not stale, (
        f"covered tool(s) {sorted(stale)} no longer declare an outputSchema: "
        "drop their scenarios and shrink _COVERED_TOOLS"
    )


# ---------------------------------------------------------------------------
# Audit family
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
def test_query_audit_flat_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """Flat filter path: real substrate query → ``{rows, next_cursor}``."""
    client, _op = client_with_operator
    payload = _assert_conforms("query_audit", _call(client, "query_audit", {}))
    assert payload["rows"] == []
    assert payload["next_cursor"] is None


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
def test_query_audit_tree_shape_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """``shape="tree"`` returns the replay envelope — the #2774 drift case.

    The pre-#2774 declaration required ``{rows, next_cursor}``
    unconditionally, so every tree-shaped result violated the published
    contract; the widened ``oneOf`` (flat | replay) is validated here
    against a real self-session replay.
    """
    client, op = client_with_operator
    session_id = str(issue_session_id(op.sub))
    response = _call(
        client,
        "query_audit",
        {"shape": "tree", "agent_session_id": session_id},
        headers={"Mcp-Session-Id": session_id},
    )
    payload = _assert_conforms("query_audit", response)
    assert payload["session_id"] == session_id
    assert payload["root"] == []
    assert payload["row_count"] == 0


@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
def test_meho_audit_replay_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    client, op = client_with_operator
    session_id = str(uuid.uuid4())
    payload = _assert_conforms(
        "meho_audit_replay",
        _call(client, "meho_audit_replay", {"session_id": session_id}),
    )
    assert payload["tenant_id"] == str(op.tenant_id)
    assert payload["row_count"] == 0


# ---------------------------------------------------------------------------
# Doc-collections family (capability-gated)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "custom_client",
    [
        {
            "role": TenantRole.OPERATOR,
            "capabilities": frozenset({_DOCS_CAPABILITY, "meho-docs:vmware"}),
        }
    ],
    indirect=True,
)
async def test_list_doc_collections_conforms(
    custom_client: tuple[TestClient, Operator],
) -> None:
    client, _op = custom_client
    await seed_doc_collection(collection_key="vmware")
    payload = _assert_conforms("list_doc_collections", _call(client, "list_doc_collections", {}))
    assert [c["collection_key"] for c in payload["collections"]] == ["vmware"]


@pytest.mark.parametrize(
    "custom_client",
    [
        {
            "role": TenantRole.TENANT_ADMIN,
            "capabilities": frozenset({_DOCS_CAPABILITY}),
        }
    ],
    indirect=True,
)
async def test_create_doc_collections_conforms(
    custom_client: tuple[TestClient, Operator],
    seeded_operator_tenant: None,  # noqa: F811
) -> None:
    client, _op = custom_client
    payload = _assert_conforms(
        "create_doc_collections",
        _call(
            client,
            "create_doc_collections",
            {
                "collection_key": "vmware",
                "vendor": "VMware by Broadcom",
                "products": ["vsphere", "nsx"],
                "backend": {
                    "type": "corpus-http",
                    "ref": {"endpoint": "https://corpus.test/v1/search"},
                },
            },
        ),
    )
    assert payload["collection_key"] == "vmware"
    assert payload["status"] == "provisioning"


@pytest.mark.parametrize(
    "custom_client",
    [
        {
            "role": TenantRole.TENANT_ADMIN,
            "capabilities": frozenset({_DOCS_CAPABILITY}),
        }
    ],
    indirect=True,
)
async def test_delete_doc_collections_conforms(
    custom_client: tuple[TestClient, Operator],
    seeded_operator_tenant: None,  # noqa: F811
) -> None:
    client, _op = custom_client
    await seed_doc_collection(
        collection_key="vmware", status="disabled", tenant_id=OPERATOR_TENANT_ID
    )
    payload = _assert_conforms(
        "delete_doc_collections",
        _call(client, "delete_doc_collections", {"collection_key": "vmware"}),
    )
    assert payload == {"collection_key": "vmware"}


@pytest.mark.parametrize(
    "custom_client",
    [
        {
            "role": TenantRole.TENANT_ADMIN,
            "capabilities": frozenset({_DOCS_CAPABILITY}),
        }
    ],
    indirect=True,
)
async def test_update_doc_collections_conforms(
    custom_client: tuple[TestClient, Operator],
    seeded_operator_tenant: None,  # noqa: F811
) -> None:
    client, _op = custom_client
    await seed_doc_collection(collection_key="vmware", status="ready", tenant_id=OPERATOR_TENANT_ID)
    payload = _assert_conforms(
        "update_doc_collections",
        _call(
            client,
            "update_doc_collections",
            {
                "collection_key": "vmware",
                "backend": {
                    "type": "corpus-http",
                    "ref": {"endpoint": "https://corpus-new.test/v1/search"},
                },
            },
        ),
    )
    assert payload["collection_key"] == "vmware"
    # A backend change resets the row to provisioning for a re-probe.
    assert payload["status"] == "provisioning"


# ---------------------------------------------------------------------------
# JSONFlux read-back
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
def test_result_query_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Window read-back over a stubbed store; handler shaping is real."""
    client, op = client_with_operator
    handle_id = uuid.uuid4()
    store = MemoryResultStore()
    store.seed(
        tenant_id=op.tenant_id,
        operator_sub=op.sub,
        handle_id=handle_id,
        rows=[{"i": i} for i in range(8)],
    )

    # Patch the shared core's store getter — the windowed read moved there in
    # #3179 and the MCP handler now delegates to it.
    monkeypatch.setattr(result_query_core, "get_result_handle_store", lambda: store)
    payload = _assert_conforms(
        "result_query",
        _call(client, "result_query", {"handle_id": str(handle_id), "limit": 5}),
    )
    assert payload["returned_rows"] == 5
    assert payload["total_rows"] == 8


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
@pytest.mark.parametrize(("path", "value_type"), [("/items", "array"), ("/name", "string")])
def test_result_query_path_read_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    path: str,
    value_type: str,
) -> None:
    """A document ``path`` read (#3633) fits the same output schema."""
    client, op = client_with_operator
    handle_id = uuid.uuid4()
    store = MemoryResultStore()
    store.seed_document(
        tenant_id=op.tenant_id,
        operator_sub=op.sub,
        handle_id=handle_id,
        document={"name": "doc", "items": [1, {"k": 2}]},
    )
    monkeypatch.setattr(result_query_core, "get_result_handle_store", lambda: store)
    payload = _assert_conforms(
        "result_query",
        _call(client, "result_query", {"handle_id": str(handle_id), "query": {"path": path}}),
    )
    assert payload["value_type"] == value_type


# ---------------------------------------------------------------------------
# Operations family
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
def test_list_operation_groups_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """Real listing of the lifespan-registered vault connector's groups."""
    client, _op = client_with_operator
    payload = _assert_conforms(
        "list_operation_groups",
        _call(client, "list_operation_groups", {"connector_id": "vault-1.x"}),
    )
    assert any(g["group_key"] == "kv" for g in payload["groups"])


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
def test_search_operations_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real hybrid search over the lifespan-registered vault ops."""
    client, _op = client_with_operator
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384

    async def _fake_get_embedding_service() -> Any:
        return service

    monkeypatch.setattr(
        "meho_backplane.operations._search.get_embedding_service",
        _fake_get_embedding_service,
    )
    payload = _assert_conforms(
        "search_operations",
        _call(
            client,
            "search_operations",
            {"connector_id": "vault-1.x", "query": "read a secret"},
        ),
    )
    assert isinstance(payload["hits"], list)
    assert payload["outcome"] in SEARCH_OUTCOMES
    # #3668: an operator's ranked hits are slim even when scores are asked for.
    slim = _assert_conforms(
        "search_operations",
        _call(
            client,
            "search_operations",
            {"connector_id": "vault-1.x", "query": "health", "include_scores": True},
            req_id=2,
        ),
    )
    assert slim["hits"], slim
    for hit in slim["hits"]:
        assert not {"fused_score", "bm25_score", "cosine_score"} & set(hit)
    # #3668: exact-op mode returns one call contract that conforms too.
    exact = _assert_conforms(
        "search_operations",
        _call(
            client,
            "search_operations",
            {"connector_id": "vault-1.x", "op_id": "vault.sys.health"},
            req_id=3,
        ),
    )
    assert "hits" not in exact
    assert exact["operation"]["op_id"] == "vault.sys.health"
    assert exact["operation"]["target"]["resolves_by"] == "name"


@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
def test_search_operations_admin_scores_conform(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#3668: the tenant_admin ``include_scores`` opt-in adds the scores."""
    client, _op = client_with_operator
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384

    def _fake_get_embedding_service() -> Any:
        return service

    monkeypatch.setattr(
        "meho_backplane.operations._search.get_embedding_service",
        _fake_get_embedding_service,
    )
    payload = _assert_conforms(
        "search_operations",
        _call(
            client,
            "search_operations",
            {"connector_id": "vault-1.x", "query": "health", "include_scores": True},
        ),
    )
    assert payload["hits"], payload
    assert all("fused_score" in hit for hit in payload["hits"])


@pytest.mark.usefixtures("person_token_runs_up_to_dangerous")
@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
async def test_call_operation_ok_envelope_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """Real end-to-end dispatch: a governed registry write through
    ``call_operation`` returns the full ``OperationResult`` envelope
    (including the always-present ``handle`` key the pre-#2774 schema
    omitted)."""
    client, _op = client_with_operator
    await _seed_tenant()
    response = _call(
        client,
        "call_operation",
        {
            "connector_id": "targets-registry-1.x",
            "op_id": "targets.register",
            "params": {"name": "conf-call-op", "product": "vault", "host": "vault.example"},
        },
    )
    payload = _assert_conforms("call_operation", response)
    assert payload["status"] == "ok", payload
    assert "handle" in payload
    # A successful governed write has committed before this envelope returns:
    # the receipt and delivery state are contract fields, not optional
    # presentation metadata.  The schema validation above additionally pins
    # their declared UUID / enum shapes against the real dispatcher path.
    assert uuid.UUID(payload["audit_id"])
    assert payload["delivery"] == "complete"


@pytest.mark.usefixtures("person_token_runs_up_to_dangerous")
@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
async def test_call_operation_over_wire_ceiling_keeps_completed_status(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A completed write over the response wire ceiling stays ``ok`` (#3641).

    The ceiling is set to its floor, the smallest value ``Settings`` accepts.
    The real dispatch runs and its result is padded past that floor on the
    way back, because this op's own response is far below it. The write ran
    and its audit row committed, so the envelope keeps ``status="ok"`` and
    the ``audit_id`` receipt, drops the inline result, and says
    ``delivery="unavailable"`` (this op mints no handle). It still conforms
    to the declared ``outputSchema`` and fits the ceiling.
    """
    monkeypatch.setenv(
        "RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES",
        str(RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES),
    )
    get_settings.cache_clear()
    client, _op = client_with_operator
    await _seed_tenant()
    real_dispatch = meta_tools.dispatch

    async def padded_dispatch(*args: Any, **kwargs: Any) -> OperationResult:
        result = await real_dispatch(*args, **kwargs)
        assert isinstance(result.result, dict)
        padding = {"padding": "x" * (2 * RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES)}
        return result.model_copy(update={"result": {**result.result, **padding}})

    with (
        patch.object(meta_tools, "dispatch", new=padded_dispatch),
    ):
        response = _call(
            client,
            "call_operation",
            {
                "connector_id": "targets-registry-1.x",
                "op_id": "targets.register",
                "params": {
                    "name": "conf-call-op-over-ceiling",
                    "product": "vault",
                    "host": "vault.example",
                },
            },
        )
    payload = _assert_conforms("call_operation", response)
    assert payload["status"] == "ok", payload
    assert payload["status"] not in {"error", "connector_error"}
    assert "connector_error" not in json.dumps(payload)
    assert payload["delivery"] == "unavailable"
    assert uuid.UUID(payload["audit_id"])
    assert "handle" in payload and payload["handle"] is None
    assert payload["result"] is None
    assert "Do not re-invoke" in payload["extras"]["remediation"]
    assert payload["extras"]["delivery_max_bytes"] == RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES
    assert measure_delivered_wire_bytes(payload) <= RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES


@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
def test_call_operation_refuses_undeliverable_receipt_before_dispatch(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An op_id whose receipt cannot fit the wire ceiling is refused, not run (#3641).

    The ceiling is set to its floor. A 256-character non-ASCII op_id is
    escaped twice in the ``tools/call`` text block, so even the receipt of
    a completed run would be over the ceiling. ``call_operation`` returns
    the ``receipt_too_large`` error envelope before dispatch: no run, no
    audit row. The envelope still conforms to the declared ``outputSchema``.
    """
    monkeypatch.setenv(
        "RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES",
        str(RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES),
    )
    get_settings.cache_clear()
    client, _op = client_with_operator
    dispatch_mock = AsyncMock()
    with patch.object(meta_tools, "dispatch", new=dispatch_mock):
        response = _call(
            client,
            "call_operation",
            {
                "connector_id": "topology-graph-1.x",
                "op_id": "\u00e9" * 256,
                "params": {"kind": "vault-role", "name": "conf-call-op-refused"},
            },
        )
    payload = _assert_conforms("call_operation", response, is_error=True)
    assert payload["status"] == "error", payload
    assert payload["extras"]["error_code"] == "receipt_too_large"
    assert payload["extras"]["receipt_bytes"] > RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES
    assert payload["extras"]["delivery_max_bytes"] == RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES
    assert payload["audit_id"] is None
    assert payload["result"] is None
    assert "did not run" in payload["error"]
    dispatch_mock.assert_not_awaited()


@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
def test_call_operation_rate_limited_envelope_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """A rate-limited call is a tool execution error that still conforms (#3500).

    The dispatcher refuses a caller over its rate or concurrency cap with
    ``status="rate_limited"``. A client that checks the structured result
    against the declared ``outputSchema`` must accept it, and the MCP
    ``isError`` flag is ``true`` (MCP 2025-06-18 §Tools/Error Handling).
    The envelope keeps ``extras.retry_after_seconds`` so the agent knows
    how long to wait.
    """
    client, _op = client_with_operator
    dispatch_mock = AsyncMock(
        return_value=result_rate_limited(
            "topology.create_node",
            kind="rate",
            limit=60,
            retry_after_seconds=7,
            duration_ms=1.0,
        )
    )
    with patch.object(meta_tools, "dispatch", new=dispatch_mock):
        response = _call(
            client,
            "call_operation",
            {
                "connector_id": "topology-graph-1.x",
                "op_id": "topology.create_node",
                "params": {"kind": "vault-role", "name": "conf-call-op-rate-limited"},
            },
        )
    payload = _assert_conforms("call_operation", response, is_error=True)
    assert payload["status"] == "rate_limited", payload
    assert payload["extras"]["error_code"] == "rate_limited"
    assert payload["extras"]["retry_after_seconds"] == 7
    dispatch_mock.assert_awaited_once()


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
def test_preview_operation_unavailable_envelope_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """A typed op with no preview: ``status="unavailable"``.

    ``targets.register`` previews only while ``PREVIEW_TYPED_WRITES`` is on.
    A first-class non-ok envelope — exactly the kind of result shape a
    client-side validator rejects when the schema only imagined the
    happy path.
    """
    client, _op = client_with_operator
    payload = _assert_conforms(
        "preview_operation",
        _call(
            client,
            "preview_operation",
            {"connector_id": "targets-registry-1.x", "op_id": "targets.register"},
        ),
    )
    assert payload["status"] == "unavailable"


# ---------------------------------------------------------------------------
# Topology reads
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
def test_query_topology_untracked_closure_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """Closure kind on an untracked anchor: the ``node_untracked`` envelope.

    The bounded closure substrate is PG-only from its first statement
    (one-snapshot transaction, statement timeout), so like the edges
    facet below it is stubbed at the tool's import site; the envelope the
    handler builds from ``NodeNotFoundError`` is what this scenario pins.
    ``tests/integration/test_topology_query.py`` covers the real lookup.
    """
    client, _op = client_with_operator
    untracked = AsyncMock(side_effect=NodeNotFoundError("ghost"))
    with patch("meho_backplane.mcp.tools.topology.bounded_closure", new=untracked):
        payload = _assert_conforms(
            "query_topology",
            _call(client, "query_topology", {"kind": "dependents", "target": "ghost"}),
        )
    assert payload["status"] == "node_untracked"
    assert payload["nodes"] == []


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
def test_query_topology_edges_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """Edges facet: the ``{kind, edges}`` envelope with a real edge row.

    The ``list_edges`` substrate itself is PG-only (its window SQL
    raises ``OperationalError`` on the SQLite test DB — the existing
    topology suite patches it for the same reason), so the substrate is
    stubbed at the tool's import site with a real
    :class:`~meho_backplane.topology.schemas.TopologyEdge`; the
    handler's ``model_dump`` shaping is what this scenario pins.
    """
    client, _op = client_with_operator
    edge = TopologyEdge(
        id=uuid.uuid4(),
        from_endpoint=TopologyEdgeEndpoint(id=uuid.uuid4(), kind="service", name="svc-x"),
        to_endpoint=TopologyEdgeEndpoint(id=uuid.uuid4(), kind="database", name="db-y"),
        kind="depends-on",
        source="curated",
        properties={},
        last_seen=datetime.now(UTC),
    )
    with patch(
        "meho_backplane.mcp.tools.topology.list_edges",
        new=AsyncMock(return_value=[edge]),
    ):
        payload = _assert_conforms(
            "query_topology", _call(client, "query_topology", {"kind": "edges"})
        )
    assert payload["kind"] == "edges"
    assert payload["edges"][0]["kind"] == "depends-on"


def _memory_retrieval_hit(
    op: Operator, kind: str, slug: str, metadata: dict[str, Any], rank: int
) -> RetrievalHit:
    ts = datetime(2026, 9, 1, 8, 0, 0, tzinfo=UTC)
    return RetrievalHit(
        document_id=uuid.uuid4(),
        tenant_id=op.tenant_id,
        source="memory",
        source_id=f"stub:{slug}",
        kind=kind,
        body="disk pressure on the backup node " * 40,
        doc_metadata=metadata,
        created_at=ts,
        updated_at=ts,
        fused_score=1.0 / (60 + rank),
        bm25_score=0.2,
        cosine_score=0.8,
        bm25_rank=rank,
        cosine_rank=rank,
    )


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
@pytest.mark.parametrize("max_bytes", [None, 3 * RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES])
def test_search_memory_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    max_bytes: int | None,
) -> None:
    """Bounded Memory hits conform, both complete and partial (#3751)."""
    if max_bytes is not None:
        monkeypatch.setenv("RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES", str(max_bytes))
        get_settings.cache_clear()
    client, op = client_with_operator
    hits = [
        _memory_retrieval_hit(
            op, "memory-user", f"own-{i}", {"user_sub": op.sub, "expires_at": None}, i + 1
        )
        for i in range(8)
    ]
    hits.append(
        _memory_retrieval_hit(
            op,
            "memory-target",
            "shared",
            {"target_name": "infra-1", "expires_at": "2099-01-01T00:00:00+00:00"},
            9,
        )
    )
    with patch("meho_backplane.memory.service.retrieve", new=AsyncMock(return_value=hits)):
        payload = _assert_conforms(
            "search_memory", _call(client, "search_memory", {"query": "disk"})
        )
    if max_bytes is None:
        assert payload["delivery"] == "complete"
        assert len(payload["hits"]) == len(hits)
        assert payload["hits"][-1]["expiry_state"] == "scheduled"
    else:
        assert payload["delivery"] == "partial"
        assert payload["omitted_hits"] == len(hits) - len(payload["hits"])


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
async def test_list_targets_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    client, _op = client_with_operator
    await _seed_tenant()
    await _seed_target("example-vault", "vault", "vault.example")
    await _seed_target("example-vcenter", "vmware", "vc.example")
    payload = _assert_conforms("list_targets", _call(client, "list_targets", {}))
    assert [t["name"] for t in payload["targets"]] == ["example-vault", "example-vcenter"]
    assert payload["next_cursor"] is None


@pytest.mark.parametrize("client_with_operator", [TenantRole.OPERATOR], indirect=True)
async def test_list_targets_reduced_page_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """An over-threshold page (summary + JSONFlux handle, #3858) still conforms."""
    client, _op = client_with_operator
    await _seed_tenant()
    for i in range(60):
        await _seed_target(f"t-{i:02d}", "vmware", f"t-{i:02d}.example")
    payload = _assert_conforms("list_targets", _call(client, "list_targets", {}))
    assert "targets" not in payload
    assert payload["handle"]["total_rows"] == 60


# ---------------------------------------------------------------------------
# Automation family (paired-surface activation, #3029)
# ---------------------------------------------------------------------------


_ADDON_KC_PATCH = "meho_backplane.operations.addon_pairing.KeycloakAdminClient.from_settings"


def _mock_addon_kc() -> Any:
    """A mocked Keycloak admin client so pairing needs no live Keycloak."""
    mock_client = AsyncMock()
    mock_client.create_client = AsyncMock(return_value="kc-automation-internal")
    mock_client.get_client_secret = AsyncMock(return_value="generated-secret")
    mock_client.delete_client = AsyncMock(return_value=None)
    mock_client.get_service_account_user_id = AsyncMock(return_value="svc-account-uuid")
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)
    return MagicMock(return_value=mock_client)


async def test_meho_automation_list_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """The pairing-gated automation surface payload conforms to its outputSchema.

    Seeds a paired, contract-healthy automation add-on advertising the
    ``automation`` meta-tool family so the gate admits the call, then validates
    the emitted ``structuredContent`` against the declared schema.
    """
    client, _op = client_with_operator
    await _seed_tenant()
    with patch(_ADDON_KC_PATCH, _mock_addon_kc()):
        await AddonPairingService().pair(
            OPERATOR_TENANT_ID,
            "op-admin",
            PairAddonRequest(
                name="automation",
                addon_contract_version=BACKPLANE_CONTRACT_VERSION,
                addon_min_backplane_version=BACKPLANE_CONTRACT_VERSION,
            ),
        )
    await AddonCapabilityService().declare(
        OPERATOR_TENANT_ID,
        "automation",
        DeclareCapabilitiesRequest(
            capabilities=[
                CapabilityDeclaration(kind=CapabilityKind.META_TOOL_FAMILY, name="automation"),
            ],
        ),
        service_account_sub="svc-account-uuid",
    )
    payload = _assert_conforms("meho_automation_list", _call(client, "meho_automation_list", {}))
    assert [p["addon"] for p in payload["providers"]] == ["automation"]


# ---------------------------------------------------------------------------
# Topology writes (a human tenant_admin; every call waits, then the approved run)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
async def test_topology_annotate_and_unannotate_conform(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    client, _op = client_with_operator
    await _seed_tenant()
    await _seed_node(kind="service", name="svc-x")
    await _seed_node(kind="database", name="db-y")
    annotated = await _approved_conforms(
        "meho_topology_annotate",
        _call(
            client,
            "meho_topology_annotate",
            {"from_name": "svc-x", "kind": "depends-on", "to_name": "db-y"},
        ),
    )
    assert annotated["source"] == "curated"
    removed = await _approved_conforms(
        "meho_topology_unannotate",
        _call(
            client,
            "meho_topology_unannotate",
            {"edge_id": annotated["edge_id"]},
            req_id=2,
        ),
    )
    assert removed == {"edge_id": annotated["edge_id"]}


@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
async def test_topology_create_node_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    client, _op = client_with_operator
    await _seed_tenant()
    payload = await _approved_conforms(
        "meho_topology_create_node",
        _call(
            client,
            "meho_topology_create_node",
            {"kind": "vault-role", "name": "conf-node"},
        ),
    )
    assert payload["was_created"] is True
    assert payload["source"] == "curated"


@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
async def test_topology_delete_node_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    client, _op = client_with_operator
    await _seed_tenant()
    node_id = await _seed_node(kind="vault-role", name="doomed", source="curated")
    payload = await _approved_conforms(
        "meho_topology_delete_node",
        _call(client, "meho_topology_delete_node", {"node_id": str(node_id)}),
    )
    assert payload == {"node_id": str(node_id), "kind": "vault-role", "name": "doomed"}


@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
async def test_topology_bulk_import_dry_run_and_apply_conform(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """Both faces of the tool: the free dry-run plan and the real apply."""
    client, _op = client_with_operator
    await _seed_tenant()
    await _seed_node(kind="service", name="svc-a")
    await _seed_node(kind="database", name="db-b")
    rows = [{"from_name": "svc-a", "kind": "depends-on", "to_name": "db-b"}]

    plan = _assert_conforms(
        "meho_topology_bulk_import",
        _call(client, "meho_topology_bulk_import", {"rows": rows}),
    )
    assert plan["dry_run"] is True
    assert plan["rows"][0]["edge_id"] is None

    applied = await _approved_conforms(
        "meho_topology_bulk_import",
        _call(
            client,
            "meho_topology_bulk_import",
            {"rows": rows, "dry_run": False},
            req_id=2,
        ),
    )
    assert applied["dry_run"] is False
    assert applied["created"] == 1


# ---------------------------------------------------------------------------
# Topology writes (parked branch — agent principal)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "custom_client",
    [
        {
            "role": TenantRole.TENANT_ADMIN,
            "principal_kind": PrincipalKind.AGENT,
        }
    ],
    indirect=True,
)
async def test_topology_annotate_parked_branch_conforms(
    custom_client: tuple[TestClient, Operator],
) -> None:
    """An agent-principal write parks: the ``awaiting_approval`` oneOf branch.

    The parked envelope is a first-class success result (MCP-wise it is
    ``isError: false``), so it must validate against the declared
    ``oneOf`` union exactly like the executed shape.
    """
    client, _op = custom_client
    await _seed_tenant()
    await give_read_everything(OPERATOR_TENANT_ID, "op-conformance")
    await _seed_node(kind="service", name="svc-x")
    await _seed_node(kind="database", name="db-y")
    payload = _assert_conforms(
        "meho_topology_annotate",
        _call(
            client,
            "meho_topology_annotate",
            {"from_name": "svc-x", "kind": "depends-on", "to_name": "db-y"},
        ),
    )
    assert payload["status"] == "awaiting_approval"
    assert uuid.UUID(payload["approval_request_id"])


# ---------------------------------------------------------------------------
# Targets registry write (#2861) — executed (human) + parked (agent) branches
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("person_token_runs_up_to_dangerous")
@pytest.mark.parametrize("client_with_operator", [TenantRole.TENANT_ADMIN], indirect=True)
async def test_meho_targets_register_executed_conforms(
    client_with_operator: tuple[TestClient, Operator],  # noqa: F811
) -> None:
    """A human tenant_admin registration executes immediately and conforms.

    Real end-to-end dispatch through the synthetic ``targets-registry-1.x``
    connector into ``create_target``; the reduced ``{target_id, name,
    product, host, tenant_id}`` payload is validated against the executed
    branch of the declared ``oneOf``.
    """
    client, op = client_with_operator
    await _seed_tenant()
    payload = _assert_conforms(
        "meho_targets_register",
        _call(
            client,
            "meho_targets_register",
            {"name": "conf-target", "product": "vault", "host": "vault.example"},
        ),
    )
    assert payload["name"] == "conf-target"
    assert payload["product"] == "vault"
    assert payload["host"] == "vault.example"
    assert payload["tenant_id"] == str(op.tenant_id)
    assert uuid.UUID(payload["target_id"])


@pytest.mark.parametrize(
    "custom_client",
    [
        {
            "role": TenantRole.TENANT_ADMIN,
            "principal_kind": PrincipalKind.AGENT,
        }
    ],
    indirect=True,
)
async def test_meho_targets_register_parked_branch_conforms(
    custom_client: tuple[TestClient, Operator],
) -> None:
    """An agent-principal registration parks: the ``awaiting_approval`` branch.

    The parked envelope is a first-class success result (``isError:
    false``), so it must validate against the declared ``oneOf`` union
    exactly like the executed shape.
    """
    client, _op = custom_client
    await _seed_tenant()
    await give_read_everything(OPERATOR_TENANT_ID, "op-conformance")
    payload = _assert_conforms(
        "meho_targets_register",
        _call(
            client,
            "meho_targets_register",
            {"name": "conf-target-agent", "product": "vault", "host": "vault.example"},
        ),
    )
    assert payload["status"] == "awaiting_approval"
    assert uuid.UUID(payload["approval_request_id"])
