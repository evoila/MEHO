# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for Topology UI v2 visual drift overlay and large-estate graph features."""

from __future__ import annotations

import asyncio
import json
import re
import uuid
import warnings
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import respx
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import (
    GraphEdge,
    GraphEdgeHistory,
    GraphHistoryChangeKind,
    GraphNode,
    GraphNodeHistory,
    Target,
    Tenant,
)
from meho_backplane.settings import get_settings
from meho_backplane.topology.query import TopologyNodeListEntry
from meho_backplane.ui.auth import SESSION_COOKIE_NAME, UISessionMiddleware
from meho_backplane.ui.auth import build_router as build_ui_auth_router
from meho_backplane.ui.auth.flow import (
    clear_discovery_cache,
    reset_verifier_store_for_testing,
)
from meho_backplane.ui.auth.session_store import (
    create_session,
    reset_fernet_cache_for_testing,
)
from meho_backplane.ui.csrf import CSRFMiddleware
from meho_backplane.ui.paths import static_root_dir
from meho_backplane.ui.routes import build_router as build_ui_router
from meho_backplane.ui.routes.topology import drift as drift_mod
from meho_backplane.ui.routes.topology import graph as graph_mod
from meho_backplane.ui.routes.topology.drift import compute_graph_drift, parse_drift_window
from meho_backplane.ui.routes.topology.graph import _build_elements, _GraphEdgeRow
from meho_backplane.ui.templating import reset_templating_for_testing
from tests._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from tests._oidc_jwt_helpers import ISSUER as _ISSUER
from tests._oidc_jwt_helpers import (
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests._ui_role_helpers import allow_ui_operator_role

_TENANT_A = uuid.UUID("aaaaaaaa-1111-1111-1111-111111111111")
_TENANT_B = uuid.UUID("bbbbbbbb-2222-2222-2222-222222222222")


def _reset_caches() -> None:
    get_settings.cache_clear()
    reset_fernet_cache_for_testing()
    reset_verifier_store_for_testing()
    reset_templating_for_testing()
    clear_discovery_cache()
    clear_jwks_cache()
    reset_engine_for_testing()


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.test")
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.example.test")
    monkeypatch.setenv("UI_SESSION_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_ID", "meho-web")
    monkeypatch.setenv("UI_KEYCLOAK_CLIENT_SECRET", "test-client-secret")
    _reset_caches()
    yield
    _reset_caches()


def _build_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(UISessionMiddleware)
    app.mount(
        "/ui/static",
        StaticFiles(directory=str(static_root_dir()), check_dir=False),
        name="ui_static",
    )
    app.include_router(build_ui_auth_router())
    app.include_router(build_ui_router())
    return app


def _seed_session_sync(
    *,
    tenant_id: uuid.UUID,
    operator_sub: str = "op-drift-42",
    access_token: str = "access-token-plaintext",
) -> uuid.UUID:
    async def _do() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            decrypted = await create_session(
                session,
                operator_sub=operator_sub,
                tenant_id=tenant_id,
                access_token=access_token,
                refresh_token="refresh-token-plaintext",
                lifetime=timedelta(hours=1),
            )
            return decrypted.id

    return asyncio.run(_do())


def _authenticated_client(session_id: uuid.UUID) -> TestClient:
    client = TestClient(_build_app(), follow_redirects=False)
    client.cookies.set(SESSION_COOKIE_NAME, str(session_id))
    return client


def _extract_data_island(body: str, island_id: str) -> Any:
    pattern = re.compile(
        rf'<script type="application/json" id="{re.escape(island_id)}">(.*?)</script>',
        re.DOTALL,
    )
    match = pattern.search(body)
    assert match is not None, f"data island {island_id!r} not found in body"
    return json.loads(match.group(1))


# ---------------------------------------------------------------------------
# Unit tests: parse_drift_window & compute_graph_drift
# ---------------------------------------------------------------------------


def test_parse_drift_window_presets_iso_clamp_and_future() -> None:
    now = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
    assert parse_drift_window(None, now=now) == ("", None)
    assert parse_drift_window("", now=now) == ("", None)
    assert parse_drift_window("invalid", now=now) == ("", None)

    label, cutoff = parse_drift_window("24h", now=now)
    assert label == "24h"
    assert cutoff == now - timedelta(hours=24)

    iso_label, iso_cutoff = parse_drift_window("2026-12-05T10:00:00Z", now=now)
    assert iso_cutoff == datetime(2026, 12, 5, 10, 0, tzinfo=UTC)
    assert iso_label.startswith("2026-12-05T10:00:00")

    # Future ISO timestamps disable drift cleanly without hitting the DB.
    assert parse_drift_window("2026-12-07T12:00:00Z", now=now) == ("", None)

    # Ancient ISO timestamps are clamped to 30 days.
    clamped_label, clamped_cutoff = parse_drift_window("2020-01-01T00:00:00Z", now=now)
    expected_floor = now - timedelta(days=30)
    assert clamped_cutoff == expected_floor
    assert clamped_label == expected_floor.isoformat()


@pytest.mark.asyncio
async def test_compute_graph_drift_classifies_added_modified_removed_and_ignores_noise() -> None:
    now = datetime.now(UTC)
    since = now - timedelta(hours=24)
    tenant_id = uuid.uuid4()
    other_tenant_id = uuid.uuid4()
    target_id = uuid.uuid4()

    added_id = uuid.uuid4()
    modified_id = uuid.uuid4()
    noisy_id = uuid.uuid4()
    removed_id = uuid.uuid4()
    other_tenant_node_id = uuid.uuid4()
    added_edge_id = uuid.uuid4()
    removed_edge_id = uuid.uuid4()

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add_all(
            [
                Tenant(id=tenant_id, slug=f"drift-t1-{tenant_id.hex[:6]}", name="Drift T1"),
                Tenant(
                    id=other_tenant_id,
                    slug=f"drift-t2-{other_tenant_id.hex[:6]}",
                    name="Drift T2",
                ),
            ]
        )
        session.add(
            Target(
                id=target_id,
                tenant_id=tenant_id,
                name="vc-drift-01",
                product="vmware",
                host="vc-drift.example.test",
                port=443,
                secret_ref="vault:secret/data/vc-drift",
                auth_model="shared_service_account",
            )
        )
        await session.flush()

        session.add_all(
            [
                GraphNode(
                    id=added_id,
                    tenant_id=tenant_id,
                    kind="vm",
                    name="vm-new-01",
                    target_id=target_id,
                    source="auto",
                    properties={"power_state": "POWERED_ON"},
                    discovered_by="vmware",
                    first_seen=now,
                    last_seen=now,
                ),
                GraphNode(
                    id=modified_id,
                    tenant_id=tenant_id,
                    kind="host",
                    name="esxi-01",
                    target_id=target_id,
                    source="auto",
                    properties={"cpu_count": 32, "version": "9.0.1"},
                    discovered_by="vmware",
                    first_seen=now - timedelta(days=5),
                    last_seen=now,
                ),
                GraphNode(
                    id=noisy_id,
                    tenant_id=tenant_id,
                    kind="datastore",
                    name="ds-unchanged",
                    target_id=target_id,
                    source="auto",
                    properties={"capacity_gb": 4096},
                    discovered_by="vmware",
                    first_seen=now - timedelta(days=5),
                    last_seen=now,
                ),
                GraphEdge(
                    id=added_edge_id,
                    tenant_id=tenant_id,
                    from_node_id=added_id,
                    to_node_id=modified_id,
                    kind="runs-on",
                    source="auto",
                    properties={},
                    discovered_by="vmware",
                    first_seen=now,
                    last_seen=now,
                ),
            ]
        )
        await session.flush()

        session.add_all(
            [
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=added_id,
                    change_kind=GraphHistoryChangeKind.CREATED.value,
                    valid_from=now - timedelta(hours=2),
                    snapshot={"before": None, "after": {"id": str(added_id), "name": "vm-new-01"}},
                ),
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=modified_id,
                    change_kind=GraphHistoryChangeKind.UPDATED.value,
                    valid_from=now - timedelta(hours=3),
                    snapshot={
                        "before": {
                            "id": str(modified_id),
                            "name": "esxi-01",
                            "kind": "host",
                            "source": "auto",
                            "properties": {"cpu_count": 32, "version": "9.0.0"},
                        },
                        "after": {
                            "id": str(modified_id),
                            "name": "esxi-01",
                            "kind": "host",
                            "source": "auto",
                            "properties": {"cpu_count": 32, "version": "9.0.1"},
                        },
                    },
                ),
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=noisy_id,
                    change_kind=GraphHistoryChangeKind.UPDATED.value,
                    valid_from=now - timedelta(hours=1),
                    snapshot={
                        "before": {
                            "id": str(noisy_id),
                            "name": "ds-unchanged",
                            "kind": "datastore",
                            "source": "auto",
                            "properties": {"capacity_gb": 4096},
                        },
                        "after": {
                            "id": str(noisy_id),
                            "name": "ds-unchanged",
                            "kind": "datastore",
                            "source": "auto",
                            "properties": {"capacity_gb": 4096},
                        },
                    },
                ),
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(hours=4),
                    snapshot={
                        "before": {
                            "id": str(removed_id),
                            "name": "vm-retired-99",
                            "kind": "vm",
                            "target_id": str(target_id),
                            "source": "auto",
                            "properties": {},
                        },
                        "after": None,
                    },
                ),
                GraphNodeHistory(
                    tenant_id=other_tenant_id,
                    node_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(hours=1),
                    snapshot={
                        "before": {
                            "id": str(other_tenant_node_id),
                            "name": "other-tenant-secret-vm",
                            "kind": "vm",
                        },
                        "after": None,
                    },
                ),
                GraphEdgeHistory(
                    tenant_id=tenant_id,
                    edge_id=added_edge_id,
                    change_kind=GraphHistoryChangeKind.CREATED.value,
                    valid_from=now - timedelta(hours=2),
                    snapshot={"before": None, "after": {"id": str(added_edge_id)}},
                ),
                GraphEdgeHistory(
                    tenant_id=tenant_id,
                    edge_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(hours=4),
                    snapshot={
                        "before": {
                            "id": str(removed_edge_id),
                            "from_node_id": str(removed_id),
                            "to_node_id": str(modified_id),
                            "kind": "runs-on",
                            "discovered_by": "vmware",
                        },
                        "after": None,
                    },
                ),
            ]
        )

    async with maker() as session:
        drift = await compute_graph_drift(
            session,
            tenant_id=tenant_id,
            live_node_ids={added_id, modified_id, noisy_id},
            live_edge_ids={added_edge_id},
            window="24h",
            since=since,
            target_group_by_id={target_id: "vc-drift-01"},
        )

    assert drift.truncated is False
    assert drift.node_status == {added_id: "added", modified_id: "modified"}
    assert noisy_id not in drift.node_status
    assert drift.node_changed_keys[modified_id] == ["version"]
    assert len(drift.removed_nodes) == 1
    assert drift.removed_nodes[0]["data"]["name"] == "vm-retired-99"  # type: ignore[index]
    assert drift.removed_nodes[0]["data"]["group_label"] == "vc-drift-01"  # type: ignore[index]
    assert drift.edge_status == {added_edge_id: "added"}
    assert len(drift.removed_edges) == 1
    assert drift.summary == {
        "added": 1,
        "modified": 1,
        "removed": 1,
        "edges_added": 1,
        "edges_removed": 1,
        "total": 3,
    }

    entries = [
        TopologyNodeListEntry(
            id=added_id,
            kind="vm",
            name="vm-new-01",
            source="auto",
            target_id=target_id,
            discovered_by="vmware",
            first_seen=now,
            last_seen=now,
            children_count=0,
        ),
        TopologyNodeListEntry(
            id=modified_id,
            kind="host",
            name="esxi-01",
            source="auto",
            target_id=target_id,
            discovered_by="vmware",
            first_seen=now,
            last_seen=now,
            children_count=0,
        ),
    ]
    edges = [
        _GraphEdgeRow(
            id=added_edge_id,
            kind="runs-on",
            source="auto",
            from_id=added_id,
            to_id=modified_id,
            stitched=False,
        )
    ]
    elements = _build_elements(entries, edges, drift_overlay=drift)
    by_id = {e["data"]["id"]: e for e in elements}  # type: ignore[index]
    assert "drift-added" in str(by_id[str(added_id)]["classes"])
    assert "drift-modified" in str(by_id[str(modified_id)]["classes"])
    assert "drift_keys" not in by_id[str(modified_id)]["data"]  # type: ignore[operator]
    assert "drift-removed" in str(by_id[str(removed_id)]["classes"])
    assert "drift-added" in str(by_id[str(added_edge_id)]["classes"])
    assert "drift-removed" in str(by_id[str(removed_edge_id)]["classes"])


@pytest.mark.asyncio
async def test_compute_graph_drift_excludes_legacy_resurrected_and_applies_filters() -> None:
    now = datetime.now(UTC)
    since = now - timedelta(hours=24)
    tenant_id = uuid.uuid4()

    live_resurrected_id = uuid.uuid4()
    live_anchor_id = uuid.uuid4()
    resurrected_edge_id = uuid.uuid4()
    legacy_removed_id = uuid.uuid4()
    vm_match_removed_id = uuid.uuid4()
    host_other_removed_id = uuid.uuid4()
    soft_deleted_removed_id = uuid.uuid4()

    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"drift-f-{tenant_id.hex[:6]}", name="Drift Filter"))
        await session.flush()
        session.add_all(
            [
                # Currently LIVE node (excluded from live_node_ids on purpose, simulating 500-cap)
                GraphNode(
                    id=live_resurrected_id,
                    tenant_id=tenant_id,
                    kind="vm",
                    name="vm-web-resurrected",
                    source="auto",
                    properties={},
                    discovered_by="vmware",
                    first_seen=now - timedelta(days=2),
                    last_seen=now,
                ),
                GraphNode(
                    id=live_anchor_id,
                    tenant_id=tenant_id,
                    kind="host",
                    name="host-anchor",
                    source="auto",
                    properties={},
                    discovered_by="vmware",
                    first_seen=now - timedelta(days=2),
                    last_seen=now,
                ),
                # Soft-deleted node (last_seen=None): SHOULD appear as removed ghost
                GraphNode(
                    id=soft_deleted_removed_id,
                    tenant_id=tenant_id,
                    kind="vm",
                    name="vm-web-softdel",
                    source="auto",
                    properties={},
                    discovered_by="vmware",
                    first_seen=now - timedelta(days=2),
                    last_seen=None,
                ),
                # Live edge that had an earlier removal row: must NOT appear as ghost edge
                GraphEdge(
                    id=resurrected_edge_id,
                    tenant_id=tenant_id,
                    from_node_id=soft_deleted_removed_id,
                    to_node_id=live_anchor_id,
                    kind="runs-on",
                    source="auto",
                    properties={},
                    discovered_by="vmware",
                    first_seen=now - timedelta(days=2),
                    last_seen=now,
                ),
            ]
        )
        await session.flush()

        session.add_all(
            [
                # Removed then resurrected live node
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=live_resurrected_id,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(hours=3),
                    snapshot={
                        "before": {
                            "id": str(live_resurrected_id),
                            "name": "vm-web-resurrected",
                            "kind": "vm",
                        },
                        "after": None,
                    },
                ),
                # Legacy-scoped removed snapshot must NEVER appear
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(hours=2),
                    snapshot={
                        "before": {
                            "id": str(legacy_removed_id),
                            "name": "vm-web-legacy",
                            "kind": "vm",
                            "source_scope": f"legacy:{legacy_removed_id}",
                        },
                        "after": None,
                    },
                ),
                # Matching vm removed node
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(hours=2),
                    snapshot={
                        "before": {
                            "id": str(vm_match_removed_id),
                            "name": "vm-WEB-gone",
                            "kind": "vm",
                        },
                        "after": None,
                    },
                ),
                # Non-matching kind removed node
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(hours=2),
                    snapshot={
                        "before": {
                            "id": str(host_other_removed_id),
                            "name": "host-web-gone",
                            "kind": "host",
                        },
                        "after": None,
                    },
                ),
                # Soft-deleted vm removed node
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=soft_deleted_removed_id,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(hours=1),
                    snapshot={
                        "before": {
                            "id": str(soft_deleted_removed_id),
                            "name": "vm-web-softdel",
                            "kind": "vm",
                        },
                        "after": None,
                    },
                ),
                # Removed edge history for a currently live edge -> must NOT appear as ghost
                GraphEdgeHistory(
                    tenant_id=tenant_id,
                    edge_id=resurrected_edge_id,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(hours=2),
                    snapshot={
                        "before": {
                            "id": str(resurrected_edge_id),
                            "from_node_id": str(soft_deleted_removed_id),
                            "to_node_id": str(live_anchor_id),
                            "kind": "runs-on",
                        },
                        "after": None,
                    },
                ),
            ]
        )

    async with maker() as session:
        # Deliberately omit live_resurrected_id from live_node_ids and
        # resurrected_edge_id from live_edge_ids to prove DB liveness check protects them.
        drift = await compute_graph_drift(
            session,
            tenant_id=tenant_id,
            live_node_ids={live_anchor_id},
            live_edge_ids=set(),
            window="24h",
            since=since,
            target_group_by_id={},
            kind="vm",
            name_contains="web",
        )

    ghost_ids = {n["data"]["id"] for n in drift.removed_nodes}  # type: ignore[index]
    assert ghost_ids == {str(vm_match_removed_id), str(soft_deleted_removed_id)}
    assert str(live_resurrected_id) not in ghost_ids
    assert str(legacy_removed_id) not in ghost_ids
    assert str(host_other_removed_id) not in ghost_ids
    assert drift.removed_edges == []


@pytest.mark.asyncio
async def test_compute_graph_drift_enforces_ghost_caps_and_scan_truncation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.now(UTC)
    since = now - timedelta(hours=24)
    tenant_id = uuid.uuid4()
    anchor_id = uuid.uuid4()

    monkeypatch.setattr(drift_mod, "_MAX_GHOST_NODES", 3)
    monkeypatch.setattr(drift_mod, "_MAX_GHOST_EDGES", 2)
    monkeypatch.setattr(drift_mod, "_MAX_HISTORY_SCAN", 4)

    removed_node_ids = [uuid.uuid4() for _ in range(6)]
    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"drift-cap-{tenant_id.hex[:6]}", name="Drift Cap"))
        await session.flush()
        session.add(
            GraphNode(
                id=anchor_id,
                tenant_id=tenant_id,
                kind="host",
                name="host-cap",
                source="auto",
                properties={},
                discovered_by="vmware",
                first_seen=now - timedelta(days=1),
                last_seen=now,
            )
        )
        await session.flush()

        for idx, rid in enumerate(removed_node_ids):
            session.add(
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(minutes=60 - idx),
                    snapshot={
                        "before": {"id": str(rid), "name": f"vm-gone-{idx}", "kind": "vm"},
                        "after": None,
                    },
                )
            )
        # Add 3 removed edges targeting the newest 3 removed nodes (which survive the node cap)
        for idx, rid in enumerate(removed_node_ids[-3:]):
            eid = uuid.uuid4()
            session.add(
                GraphEdgeHistory(
                    tenant_id=tenant_id,
                    edge_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(minutes=10 - idx),
                    snapshot={
                        "before": {
                            "id": str(eid),
                            "from_node_id": str(rid),
                            "to_node_id": str(anchor_id),
                            "kind": "runs-on",
                        },
                        "after": None,
                    },
                )
            )

    async with maker() as session:
        drift = await compute_graph_drift(
            session,
            tenant_id=tenant_id,
            live_node_ids={anchor_id},
            live_edge_ids=set(),
            window="24h",
            since=since,
            target_group_by_id={},
        )

    assert drift.truncated is True
    assert len(drift.removed_nodes) == 3
    # Newest removals win (valid_from DESC ordering).
    returned_names = [n["data"]["name"] for n in drift.removed_nodes]  # type: ignore[index]
    assert returned_names == ["vm-gone-5", "vm-gone-4", "vm-gone-3"]
    assert len(drift.removed_edges) == 2


@pytest.mark.asyncio
async def test_compute_graph_drift_marks_window_capped_when_only_ghost_limits_cut(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The removed-node and removed-edge limits alone set the capped mark."""
    now = datetime.now(UTC)
    since = now - timedelta(hours=24)
    tenant_id = uuid.uuid4()
    anchor_id = uuid.uuid4()

    monkeypatch.setattr(drift_mod, "_MAX_GHOST_NODES", 3)
    monkeypatch.setattr(drift_mod, "_MAX_GHOST_EDGES", 2)

    removed_node_ids = [uuid.uuid4() for _ in range(6)]
    maker = get_sessionmaker()
    async with maker() as session, session.begin():
        session.add(Tenant(id=tenant_id, slug=f"drift-lim-{tenant_id.hex[:6]}", name="Drift Lim"))
        await session.flush()
        session.add(
            GraphNode(
                id=anchor_id,
                tenant_id=tenant_id,
                kind="host",
                name="host-lim",
                source="auto",
                properties={},
                discovered_by="vmware",
                first_seen=now - timedelta(days=1),
                last_seen=now,
            )
        )
        await session.flush()
        for idx, rid in enumerate(removed_node_ids):
            session.add(
                GraphNodeHistory(
                    tenant_id=tenant_id,
                    node_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(minutes=60 - idx),
                    snapshot={
                        "before": {"id": str(rid), "name": f"vm-lim-{idx}", "kind": "vm"},
                        "after": None,
                    },
                )
            )
        for idx, rid in enumerate(removed_node_ids[-3:]):
            session.add(
                GraphEdgeHistory(
                    tenant_id=tenant_id,
                    edge_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(minutes=10 - idx),
                    snapshot={
                        "before": {
                            "id": str(uuid.uuid4()),
                            "from_node_id": str(rid),
                            "to_node_id": str(anchor_id),
                            "kind": "runs-on",
                        },
                        "after": None,
                    },
                )
            )

    async def _drift() -> Any:
        async with maker() as session:
            return await compute_graph_drift(
                session,
                tenant_id=tenant_id,
                live_node_ids={anchor_id},
                live_edge_ids=set(),
                window="24h",
                since=since,
                target_group_by_id={},
            )

    # Both limits cut; the history scan limit (2000) is far away.
    drift = await _drift()
    assert drift.summary["removed"] == 3
    assert drift.summary["edges_removed"] == 2
    assert drift.truncated is True

    # Only the removed-edge limit cuts.
    monkeypatch.setattr(drift_mod, "_MAX_GHOST_NODES", 10)
    drift = await _drift()
    assert drift.summary["removed"] == 6
    assert drift.summary["edges_removed"] == 2
    assert drift.truncated is True

    # No limit cuts: no mark.
    monkeypatch.setattr(drift_mod, "_MAX_GHOST_EDGES", 10)
    drift = await _drift()
    assert drift.summary["edges_removed"] == 3
    assert drift.truncated is False


# ---------------------------------------------------------------------------
# End-to-end HTTP TestClient tests
# ---------------------------------------------------------------------------


def test_http_drift_unauthenticated_and_read_only_rbac() -> None:
    # 1. Unauthenticated request redirects to login.
    with respx.mock(assert_all_called=False):
        anon_client = TestClient(_build_app(), follow_redirects=False)
        anon_resp = anon_client.get("/ui/topology?view=graph&drift=24h")
    assert anon_resp.status_code == 302
    assert anon_resp.headers["location"].startswith("/ui/auth/login?return_to=")

    # 2. Real signed JWT with read_only role -> 403; operator role -> 200.
    async def _seed_tenant() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(Tenant(id=_TENANT_A, slug="rbac-a", name="Tenant RBAC A"))

    asyncio.run(_seed_tenant())

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        keypair = make_rsa_keypair(f"drift-kid-{uuid.uuid4().hex[:8]}")
    jwks = public_jwks(keypair)

    ro_token = mint_token(
        keypair,
        sub="ro-user",
        tenant_id=str(_TENANT_A),
        tenant_role=TenantRole.READ_ONLY.value,
    )
    op_token = mint_token(
        keypair,
        sub="op-user",
        tenant_id=str(_TENANT_A),
        tenant_role=TenantRole.OPERATOR.value,
    )
    ro_sid = _seed_session_sync(tenant_id=_TENANT_A, operator_sub="ro-user", access_token=ro_token)
    op_sid = _seed_session_sync(tenant_id=_TENANT_A, operator_sub="op-user", access_token=op_token)

    with respx.mock(assert_all_called=False) as router:
        mock_discovery_and_jwks(router, jwks)
        ro_resp = _authenticated_client(ro_sid).get("/ui/topology?view=graph&drift=24h")
        assert ro_resp.status_code == 403

        op_resp = _authenticated_client(op_sid).get("/ui/topology?view=graph&drift=24h")
        assert op_resp.status_code == 200, op_resp.text


def test_http_drift_cross_tenant_isolation_and_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    allow_ui_operator_role(monkeypatch)
    now = datetime.now(UTC)
    a_vm_id = uuid.uuid4()
    a_removed_vm_id = uuid.uuid4()
    a_removed_host_id = uuid.uuid4()
    a_resurrected_id = uuid.uuid4()
    b_vm_id = uuid.uuid4()
    b_removed_id = uuid.uuid4()

    async def _seed() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add_all(
                [
                    Tenant(id=_TENANT_A, slug="iso-a", name="Tenant A"),
                    Tenant(id=_TENANT_B, slug="iso-b", name="Tenant B"),
                ]
            )
            await session.flush()
            session.add_all(
                [
                    GraphNode(
                        id=a_vm_id,
                        tenant_id=_TENANT_A,
                        kind="vm",
                        name="alpha-app-01",
                        source="auto",
                        properties={"version": "2.0"},
                        discovered_by="vmware",
                        first_seen=now - timedelta(days=3),
                        last_seen=now,
                    ),
                    GraphNode(
                        id=a_resurrected_id,
                        tenant_id=_TENANT_A,
                        kind="host",
                        name="alpha-resurrected-host",
                        source="auto",
                        properties={},
                        discovered_by="vmware",
                        first_seen=now - timedelta(days=3),
                        last_seen=now,
                    ),
                    GraphNode(
                        id=b_vm_id,
                        tenant_id=_TENANT_B,
                        kind="vm",
                        name="bravo-secret-live",
                        source="auto",
                        properties={},
                        discovered_by="vmware",
                        first_seen=now,
                        last_seen=now,
                    ),
                ]
            )
            await session.flush()
            session.add_all(
                [
                    GraphNodeHistory(
                        tenant_id=_TENANT_A,
                        node_id=a_vm_id,
                        change_kind=GraphHistoryChangeKind.UPDATED.value,
                        valid_from=now - timedelta(hours=2),
                        snapshot={
                            "before": {
                                "id": str(a_vm_id),
                                "name": "alpha-app-01",
                                "kind": "vm",
                                "source": "auto",
                                "properties": {"version": "1.0"},
                            },
                            "after": {
                                "id": str(a_vm_id),
                                "name": "alpha-app-01",
                                "kind": "vm",
                                "source": "auto",
                                "properties": {"version": "2.0"},
                            },
                        },
                    ),
                    GraphNodeHistory(
                        tenant_id=_TENANT_A,
                        node_id=None,
                        change_kind=GraphHistoryChangeKind.REMOVED.value,
                        valid_from=now - timedelta(hours=1),
                        snapshot={
                            "before": {
                                "id": str(a_removed_vm_id),
                                "name": "alpha-retired-vm",
                                "kind": "vm",
                            },
                            "after": None,
                        },
                    ),
                    GraphNodeHistory(
                        tenant_id=_TENANT_A,
                        node_id=None,
                        change_kind=GraphHistoryChangeKind.REMOVED.value,
                        valid_from=now - timedelta(hours=1),
                        snapshot={
                            "before": {
                                "id": str(a_removed_host_id),
                                "name": "alpha-retired-host",
                                "kind": "host",
                            },
                            "after": None,
                        },
                    ),
                    # Resurrected host has an earlier REMOVED row -> must NOT render as ghost
                    GraphNodeHistory(
                        tenant_id=_TENANT_A,
                        node_id=a_resurrected_id,
                        change_kind=GraphHistoryChangeKind.REMOVED.value,
                        valid_from=now - timedelta(hours=3),
                        snapshot={
                            "before": {
                                "id": str(a_resurrected_id),
                                "name": "alpha-resurrected-host",
                                "kind": "host",
                            },
                            "after": None,
                        },
                    ),
                    # Tenant B history must NEVER leak into Tenant A
                    GraphNodeHistory(
                        tenant_id=_TENANT_B,
                        node_id=b_vm_id,
                        change_kind=GraphHistoryChangeKind.CREATED.value,
                        valid_from=now - timedelta(hours=1),
                        snapshot={
                            "before": None,
                            "after": {"id": str(b_vm_id), "name": "bravo-secret-live"},
                        },
                    ),
                    GraphNodeHistory(
                        tenant_id=_TENANT_B,
                        node_id=None,
                        change_kind=GraphHistoryChangeKind.REMOVED.value,
                        valid_from=now - timedelta(hours=1),
                        snapshot={
                            "before": {
                                "id": str(b_removed_id),
                                "name": "bravo-secret-ghost",
                                "kind": "vm",
                            },
                            "after": None,
                        },
                    ),
                ]
            )

    asyncio.run(_seed())
    session_a = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_a)
        resp = client.get("/ui/topology?view=graph&drift=24h")
        assert resp.status_code == 200, resp.text
        assert "bravo-secret-live" not in resp.text
        assert "bravo-secret-ghost" not in resp.text
        assert 'data-test="drift-status"' in resp.text
        assert "+0 added" in resp.text
        assert "~1 modified" in resp.text
        assert "&minus;2 removed" in resp.text

        elements = _extract_data_island(resp.text, "topology-graph-data")
        by_id = {e["data"]["id"]: e for e in elements if e.get("group") == "nodes"}
        assert str(b_vm_id) not in by_id
        assert str(b_removed_id) not in by_id
        assert by_id[str(a_vm_id)]["data"]["drift"] == "modified"
        assert "drift_keys" not in by_id[str(a_vm_id)]["data"]
        assert by_id[str(a_removed_vm_id)]["data"]["drift"] == "removed"
        assert by_id[str(a_removed_host_id)]["data"]["drift"] == "removed"
        assert by_id[str(a_resurrected_id)]["data"].get("drift") is None

        # ?kind=vm&q=retired filters ghost nodes identically to live nodes
        filtered = client.get("/ui/topology?view=graph&drift=24h&kind=vm&q=retired")
        assert filtered.status_code == 200, filtered.text
        f_elements = _extract_data_island(filtered.text, "topology-graph-data")
        f_names = {e["data"]["name"] for e in f_elements if e.get("group") == "nodes"}
        assert f_names == {"alpha-retired-vm"}
        assert "&minus;1 removed" in filtered.text


def test_http_drift_validation_custom_iso_and_truncation_banner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allow_ui_operator_role(monkeypatch)
    now = datetime.now(UTC)

    async def _seed() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(Tenant(id=_TENANT_A, slug="val-a", name="Tenant Val"))
            await session.flush()
            for idx in range(4):
                session.add(
                    GraphNodeHistory(
                        tenant_id=_TENANT_A,
                        node_id=None,
                        change_kind=GraphHistoryChangeKind.REMOVED.value,
                        valid_from=now - timedelta(hours=1),
                        snapshot={
                            "before": {
                                "id": str(uuid.uuid4()),
                                "name": f"vm-trunc-{idx}",
                                "kind": "vm",
                            },
                            "after": None,
                        },
                    )
                )

    asyncio.run(_seed())
    session_a = _seed_session_sync(tenant_id=_TENANT_A)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_a)

        # >64 chars -> 422
        assert client.get("/ui/topology?view=graph&drift=" + ("a" * 65)).status_code == 422

        # Unknown token -> 200 with drift off
        unk = client.get("/ui/topology?view=graph&drift=not-a-window")
        assert unk.status_code == 200
        assert 'data-test="drift-status"' not in unk.text
        assert 'data-drift-window=""' in unk.text

        # Future ISO timestamp -> 200 with drift off
        future_iso = (now + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fut = client.get(f"/ui/topology?view=graph&drift={future_iso}")
        assert fut.status_code == 200
        assert 'data-test="drift-status"' not in fut.text

        # Ancient ISO timestamp -> clamped to 30d and preserved as custom <option selected>
        anc = client.get("/ui/topology?view=graph&drift=2020-01-01T00:00:00Z")
        assert anc.status_code == 200
        assert 'data-test="drift-status"' in anc.text
        assert ">Custom (" in anc.text
        assert "2020-01-01" not in anc.text

        # Truncated history scan surfaces "(window capped)" badge
        monkeypatch.setattr(drift_mod, "_MAX_HISTORY_SCAN", 2)
        capped = client.get("/ui/topology?view=graph&drift=24h")
        assert capped.status_code == 200
        assert 'data-test="drift-truncated"' in capped.text
        assert "(window capped)" in capped.text


def test_http_drift_empty_live_graph_htmx_polling_and_estate_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allow_ui_operator_role(monkeypatch)
    now = datetime.now(UTC)
    ghost_id = uuid.uuid4()

    async def _seed() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(Tenant(id=_TENANT_A, slug="empty-a", name="Tenant Empty"))
            await session.flush()
            session.add(
                GraphNodeHistory(
                    tenant_id=_TENANT_A,
                    node_id=None,
                    change_kind=GraphHistoryChangeKind.REMOVED.value,
                    valid_from=now - timedelta(hours=2),
                    snapshot={
                        "before": {"id": str(ghost_id), "name": "vm-sole-ghost", "kind": "vm"},
                        "after": None,
                    },
                )
            )

    asyncio.run(_seed())
    session_a = _seed_session_sync(tenant_id=_TENANT_A)

    # 1. When ?drift= is omitted, compute_graph_drift must NOT be called at all.
    called = False
    orig_compute = graph_mod.compute_graph_drift

    async def _spy(*args: Any, **kwargs: Any) -> Any:
        nonlocal called
        called = True
        return await orig_compute(*args, **kwargs)

    monkeypatch.setattr(graph_mod, "compute_graph_drift", _spy)

    with respx.mock(assert_all_called=False):
        client = _authenticated_client(session_a)

        no_drift = client.get("/ui/topology?view=graph")
        assert no_drift.status_code == 200
        assert called is False

        # 2. Works with both TOPOLOGY_ESTATE_GRAPH=false and true, even with 0 live nodes.
        for flag in ("false", "true"):
            monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", flag)
            get_settings.cache_clear()
            called = False
            resp = client.get("/ui/topology?view=graph&drift=24h")
            assert resp.status_code == 200, resp.text
            assert called is True
            elements = _extract_data_island(resp.text, "topology-graph-data")
            assert [e["data"]["id"] for e in elements] == [str(ghost_id)]
            assert "&minus;1 removed" in resp.text

        # 3. HX-Request: true returns the data-island fragment with
        #    data-drift-window & drift= preserved in refresh_url.
        frag = client.get(
            "/ui/topology?view=graph&drift=24h&kind=vm",
            headers={"HX-Request": "true"},
        )
        assert frag.status_code == 200, frag.text
        assert "<html" not in frag.text
        assert 'id="topology-graph-data-wrapper"' in frag.text
        assert 'data-drift-window="24h"' in frag.text
        assert "drift=24h" in frag.text
        assert "kind=vm" in frag.text
