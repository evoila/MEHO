# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A topology write that cannot succeed is refused before it waits for approval.

The topology writes wait for a person's approval. Before a call waits, the
operation runs the read-only guard its handler runs
(``connectors/topology/ops_checks.py``). These tests prove:

* a malformed id, a node or edge that does not exist, a node or edge of
  another tenant and a bad bulk row are refused at once: no approval
  request is made, nothing in the graph changes, and one ``denied`` audit
  row is written;
* the refusal is the same error the approved run gives for the same call;
* ``preview_operation`` gives the same refusal as the call;
* a call that can succeed still waits for approval;
* a check that the database cannot answer refuses the call;
* the bulk check gives the import's own row errors, reads no edge and
  looks up a node named in many rows once.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from sqlalchemy import event, func, select
from sqlalchemy.exc import OperationalError

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors.topology import ops_checks
from meho_backplane.connectors.topology.ops import (
    TOPOLOGY_GRAPH_CONNECTOR_ID,
    register_topology_graph_operations,
)
from meho_backplane.db.engine import get_engine, get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, GraphEdge, GraphNode, Tenant
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.settings import get_settings
from meho_backplane.topology.bulk_import import (
    BulkImportValidationError,
    build_bulk_import_rows,
    bulk_import_edges,
    validate_bulk_import_rows,
)

_TENANT = uuid.uuid4()
_OTHER_TENANT = uuid.uuid4()


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest_asyncio.fixture(autouse=True)
async def _registered_ops(_settings_env: None) -> AsyncIterator[None]:
    embedder = AsyncMock()
    embedder.encode_one.return_value = [0.1] * 384
    embedder.encode.return_value = [[0.1] * 384]
    embedder.dimension = 384
    reset_dispatcher_caches()
    await register_topology_graph_operations(embedding_service=embedder)
    yield
    reset_dispatcher_caches()


def _person(sub: str = "admin-1", tenant_id: uuid.UUID = _TENANT) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=tenant_id,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
    )


def _node(tenant_id: uuid.UUID, kind: str, name: str, *, source: str = "curated") -> GraphNode:
    return GraphNode(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        kind=kind,
        name=name,
        target_id=None,
        properties={},
        discovered_by="test",
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        source=source,
    )


def _edge(
    tenant_id: uuid.UUID, from_id: uuid.UUID, to_id: uuid.UUID, *, source: str = "curated"
) -> GraphEdge:
    return GraphEdge(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        from_node_id=from_id,
        to_node_id=to_id,
        kind="depends-on",
        properties={},
        discovered_by="test",
        first_seen=datetime.now(UTC),
        last_seen=datetime.now(UTC),
        source=source,
    )


@pytest_asyncio.fixture
async def ids() -> dict[str, uuid.UUID]:
    """Our tenant: app -> db (curated edge), ``lonely`` and a probe-owned ``vm``.

    Our tenant also has an auto edge vm -> db, and two nodes named ``twin``
    of different kinds. The other tenant has its own ``cache`` node, an
    edge, and a ``lonely`` node.
    """
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=_TENANT, slug="t-ours", name="Ours"))
        session.add(Tenant(id=_OTHER_TENANT, slug="t-other", name="Other"))
        await session.flush()
        app, db = _node(_TENANT, "service", "app"), _node(_TENANT, "database", "db")
        lonely, vm = _node(_TENANT, "host", "lonely"), _node(_TENANT, "vm", "vm", source="auto")
        cache, other_db = _node(_OTHER_TENANT, "service", "cache"), _node(_OTHER_TENANT, "db", "x")
        other_lonely = _node(_OTHER_TENANT, "host", "other-lonely")
        twins = [_node(_TENANT, "service", "twin"), _node(_TENANT, "host", "twin")]
        session.add_all([app, db, lonely, vm, cache, other_db, other_lonely, *twins])
        await session.flush()
        edge, other_edge, auto_edge = (
            _edge(_TENANT, app.id, db.id),
            _edge(_OTHER_TENANT, cache.id, other_db.id),
            _edge(_TENANT, vm.id, db.id, source="auto"),
        )
        session.add_all([edge, other_edge, auto_edge])
    return {
        "edge": edge.id,
        "lonely": lonely.id,
        "app": app.id,
        "vm": vm.id,
        "other_edge": other_edge.id,
        "other_lonely": other_lonely.id,
        "auto_edge": auto_edge.id,
    }


async def _call(op_id: str, params: dict[str, Any], operator: Operator | None = None) -> Any:
    return await dispatch(
        operator=operator or _person(),
        connector_id=TOPOLOGY_GRAPH_CONNECTOR_ID,
        op_id=op_id,
        target=None,
        params=params,
    )


async def _count(model: Any) -> int:
    async with get_sessionmaker()() as session:
        return int(await session.scalar(select(func.count()).select_from(model)) or 0)


async def _graph() -> tuple[set[uuid.UUID], set[uuid.UUID]]:
    async with get_sessionmaker()() as session:
        edges = set((await session.execute(select(GraphEdge.id))).scalars().all())
        nodes = set((await session.execute(select(GraphNode.id))).scalars().all())
    return edges, nodes


async def _assert_refused_at_once(
    result: OperationResult, op_id: str, exception_class: str, text: str
) -> None:
    assert result.status == "error", result
    assert result.extras["error_code"] == "connector_error"
    assert result.extras["exception_class"] == exception_class
    assert text in result.extras["exception_message"]
    assert await _count(ApprovalRequest) == 0
    async with get_sessionmaker()() as session:
        rows = list((await session.execute(select(AuditLog))).scalars().all())
    # One row: the refusal on the call's path. The write itself wrote none.
    assert [(r.path, r.payload["result_status"]) for r in rows] == [(op_id, "denied")]
    assert result.audit_id == rows[0].id


_DELETE = "topology.delete_node"
_UNANNOTATE = "topology.unannotate"
_ANNOTATE = "topology.annotate"
_BULK = "topology.bulk_import"
_ROW = {"from_name": "app", "kind": "depends-on", "to_name": "lonely"}


def _cannot_succeed(ids: dict[str, uuid.UUID]) -> dict[str, tuple[str, dict[str, Any], str, str]]:
    """Calls that cannot succeed: op id, params, the run's error class and text."""
    missing = str(uuid.uuid4())
    not_found = "NodeNotFoundForDeleteError"
    return {
        "delete_malformed_id": (_DELETE, {"node_id": "not-a-uuid"}, "ValueError", "valid UUID"),
        "delete_missing_node": (_DELETE, {"node_id": missing}, not_found, "no graph_node"),
        "delete_other_tenant": (
            _DELETE,
            {"node_id": str(ids["other_lonely"])},
            not_found,
            "no graph_node",
        ),
        "delete_probe_owned": (
            _DELETE,
            {"node_id": str(ids["vm"])},
            "NodeNotDeletableError",
            "probe-owned",
        ),
        "delete_has_edges": (
            _DELETE,
            {"node_id": str(ids["app"])},
            "NodeHasLiveEdgesError",
            "live edge",
        ),
        "unannotate_malformed_id": (_UNANNOTATE, {"edge_id": "nope"}, "ValueError", "valid UUID"),
        "unannotate_missing_edge": (_UNANNOTATE, {"edge_id": missing}, "ValueError", "not found"),
        "unannotate_other_tenant": (
            _UNANNOTATE,
            {"edge_id": str(ids["other_edge"])},
            "ValueError",
            "not found",
        ),
        "unannotate_auto_edge": (
            _UNANNOTATE,
            {"edge_id": str(ids["auto_edge"])},
            "AutoEdgeDeletionError",
            "auto-discovered",
        ),
        "unannotate_missing_triple": (
            _UNANNOTATE,
            {"from_name": "app", "kind": "depends-on", "to_name": "lonely"},
            "ValueError",
            "no graph_edge",
        ),
        "annotate_missing_node": (
            _ANNOTATE,
            {**_ROW, "to_name": "no-such-node"},
            "NodeNotFoundError",
            "no-such-node",
        ),
        "annotate_other_tenant_node": (
            _ANNOTATE,
            {**_ROW, "to_name": "cache"},
            "NodeNotFoundError",
            "cache",
        ),
        "annotate_ambiguous_node": (
            _ANNOTATE,
            {**_ROW, "to_name": "twin"},
            "AmbiguousNodeError",
            "ambiguous",
        ),
        "bulk_bad_row": (
            _BULK,
            {"rows": [_ROW, {**_ROW, "to_name": "no-such-node"}]},
            "BulkImportValidationError",
            "",
        ),
        "bulk_other_tenant_node": (
            _BULK,
            {"rows": [_ROW, {**_ROW, "to_name": "cache"}]},
            "BulkImportValidationError",
            "1 row(s) failed",
        ),
    }


_CASES = [
    "delete_malformed_id",
    "delete_missing_node",
    "delete_other_tenant",
    "delete_probe_owned",
    "delete_has_edges",
    "unannotate_malformed_id",
    "unannotate_missing_edge",
    "unannotate_other_tenant",
    "unannotate_auto_edge",
    "unannotate_missing_triple",
    "annotate_missing_node",
    "annotate_other_tenant_node",
    "annotate_ambiguous_node",
    "bulk_bad_row",
    "bulk_other_tenant_node",
]


@pytest.mark.parametrize("case", _CASES)
async def test_a_write_that_cannot_succeed_is_refused_before_it_waits(
    ids: dict[str, uuid.UUID], case: str
) -> None:
    op_id, params, exception_class, text = _cannot_succeed(ids)[case]
    before = await _graph()

    result = await _call(op_id, params)

    await _assert_refused_at_once(result, op_id, exception_class, text)
    assert await _graph() == before


@pytest.mark.parametrize("case", _CASES)
async def test_the_preview_gives_the_same_refusal_as_the_call(
    ids: dict[str, uuid.UUID], case: str
) -> None:
    op_id, params, _, _ = _cannot_succeed(ids)[case]

    envelope = await preview_dispatch(
        operator=_person(),
        connector_id=TOPOLOGY_GRAPH_CONNECTOR_ID,
        op_id=op_id,
        target=None,
        params=params,
    )
    called = await _call(op_id, params)

    assert envelope["status"] == "error"
    assert envelope["error"] == called.error
    assert envelope["extras"] == called.extras
    assert await _count(ApprovalRequest) == 0


@pytest.mark.parametrize(
    ("op_id", "params"),
    [
        (_DELETE, {"node_id": "lonely"}),
        (_UNANNOTATE, {"edge_id": "edge"}),
        (_UNANNOTATE, {"from_name": "app", "kind": "depends-on", "to_name": "db"}),
        (_ANNOTATE, _ROW),
        (_BULK, {"rows": [_ROW]}),
    ],
    ids=["delete_node", "unannotate", "unannotate_triple", "annotate", "bulk_import"],
)
async def test_a_write_that_can_succeed_still_waits(
    ids: dict[str, uuid.UUID], op_id: str, params: dict[str, Any]
) -> None:
    params = {k: str(ids[v]) if k.endswith("_id") else v for k, v in params.items()}
    before = await _graph()

    result = await _call(op_id, params)

    assert result.status == "awaiting_approval", result
    assert await _count(ApprovalRequest) == 1
    assert await _graph() == before


async def test_the_refusal_is_the_error_the_approved_run_gives(
    ids: dict[str, uuid.UUID],
) -> None:
    # A delete that can succeed waits. The node goes away while it waits,
    # so the approved run fails. A new call for the same node is then
    # refused before it waits, with the same error.
    params = {"node_id": str(ids["lonely"])}
    waiting = await _call(_DELETE, params)
    assert waiting.status == "awaiting_approval", waiting
    async with get_sessionmaker()() as session, session.begin():
        node = await session.get(GraphNode, ids["lonely"])
        await session.delete(node)
    approver = _person("second-person")
    async with get_sessionmaker()() as session:
        request = await approve_request(
            session, uuid.UUID(waiting.extras["approval_request_id"]), operator=approver
        )
        await session.commit()
    run = await resume_dispatch_after_approval(operator=approver, request=request)

    refused = await _call(_DELETE, params)

    assert run.status == refused.status == "error"
    assert refused.error == run.error
    for key in ("error_code", "exception_class", "exception_message"):
        assert refused.extras[key] == run.extras[key]
    assert await _count(ApprovalRequest) == 1


async def test_the_other_tenant_is_refused_for_our_node(ids: dict[str, uuid.UUID]) -> None:
    other = _person("other-admin", _OTHER_TENANT)

    result = await _call(_DELETE, {"node_id": str(ids["lonely"])}, operator=other)

    await _assert_refused_at_once(result, _DELETE, "NodeNotFoundForDeleteError", "no graph_node")
    assert ids["lonely"] in (await _graph())[1]


async def test_a_check_the_database_cannot_answer_refuses_the_call(
    ids: dict[str, uuid.UUID], monkeypatch: pytest.MonkeyPatch
) -> None:
    def _broken_sessionmaker() -> Any:
        raise OperationalError("SELECT 1", {}, Exception("database is down"))

    monkeypatch.setattr(ops_checks, "get_sessionmaker", _broken_sessionmaker)

    result = await _call(_DELETE, {"node_id": str(ids["lonely"])})

    assert result.status == "denied", result
    assert result.extras["error_code"] == "refused_before_approval"
    assert "OperationalError" in (result.error or "")
    assert "database is down" not in repr(result)
    assert await _count(ApprovalRequest) == 0


_BAD_ROWS = [
    _ROW,
    {**_ROW, "kind": "Not A Kind"},
    {**_ROW, "to_name": "no-such-node"},
    {**_ROW, "from_name": "cache"},
    {**_ROW, "to_name": "twin"},
    {**_ROW, "to_name": "twin", "to_node_kind": "host"},
]


async def test_the_bulk_check_gives_the_row_errors_of_the_import(
    ids: dict[str, uuid.UUID],
) -> None:
    rows = build_bulk_import_rows(_BAD_ROWS)
    async with get_sessionmaker()() as session:
        with pytest.raises(BulkImportValidationError) as checked:
            await validate_bulk_import_rows(session, _TENANT, rows)
    async with get_sessionmaker()() as session:
        with pytest.raises(BulkImportValidationError) as imported:
            await bulk_import_edges(session, _person(), rows, dry_run=True)

    assert checked.value.errors == imported.value.errors
    assert str(checked.value) == str(imported.value)
    # Rows 0 and 5 are fine; "cache" is a node of the other tenant.
    assert [(e.index, e.error) for e in checked.value.errors] == [
        (1, "invalid_kind"),
        (2, "node_not_found"),
        (3, "node_not_found"),
        (4, "ambiguous_node"),
    ]


async def test_the_bulk_check_of_the_other_tenant_does_not_see_our_nodes(
    ids: dict[str, uuid.UUID],
) -> None:
    rows = build_bulk_import_rows([_ROW])
    async with get_sessionmaker()() as session:
        with pytest.raises(BulkImportValidationError) as refused:
            await validate_bulk_import_rows(session, _OTHER_TENANT, rows)
        await validate_bulk_import_rows(session, _TENANT, rows)

    assert [(e.index, e.error, e.name) for e in refused.value.errors] == [
        (0, "node_not_found", "app")
    ]


async def test_an_empty_bulk_passes_the_check_without_a_query(
    ids: dict[str, uuid.UUID],
) -> None:
    with _CountedQueries() as queries:
        async with get_sessionmaker()() as session:
            await validate_bulk_import_rows(session, _TENANT, [])

    assert queries == []


class _CountedQueries:
    """Records every SQL statement the engine runs inside the block."""

    def __init__(self) -> None:
        self.statements: list[str] = []

    def _record(self, conn: Any, cursor: Any, statement: str, *args: Any) -> None:
        self.statements.append(statement)

    def __enter__(self) -> list[str]:
        event.listen(get_engine().sync_engine, "before_cursor_execute", self._record)
        return self.statements

    def __exit__(self, *exc: object) -> None:
        event.remove(get_engine().sync_engine, "before_cursor_execute", self._record)


async def _bulk_check_queries(rows: list[dict[str, Any]]) -> list[str]:
    with _CountedQueries() as queries:
        async with get_sessionmaker()() as session:
            try:
                await validate_bulk_import_rows(session, _TENANT, build_bulk_import_rows(rows))
            except BulkImportValidationError as exc:
                assert len(exc.errors) == len(rows)
    return queries


async def test_a_node_named_in_many_bulk_rows_is_looked_up_once(
    ids: dict[str, uuid.UUID],
) -> None:
    one_row = await _bulk_check_queries([_ROW])
    many_rows = await _bulk_check_queries([_ROW] * 200)
    many_bad_rows = await _bulk_check_queries([{**_ROW, "to_name": "no-such-node"}] * 200)

    assert one_row
    assert len(many_rows) == len(one_row)
    assert len(many_bad_rows) == len(one_row)
    assert not any("graph_edge" in q for q in many_rows), many_rows
