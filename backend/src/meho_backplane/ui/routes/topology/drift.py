# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Visual drift overlay computation for ``GET /ui/topology?view=graph&drift=...``.

Reads ``graph_node_history`` and ``graph_edge_history`` within a tenant-scoped,
bounded lookback window (``1h``, ``24h``, ``7d``, ``30d``, or an ISO-8601
timestamp clamped to 30 days) and produces per-element drift annotations
(``added``, ``modified``, ``removed``) plus ghost Cytoscape elements for
recently deleted nodes and edges. Noise-only ``last_seen`` bumps are ignored so
operators see only meaningful structural or property drift.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import (
    GraphEdge,
    GraphEdgeHistory,
    GraphHistoryChangeKind,
    GraphNode,
    GraphNodeHistory,
)

__all__ = [
    "DRIFT_PRESET_LABELS",
    "DRIFT_PRESET_WINDOWS",
    "DriftOverlay",
    "compute_graph_drift",
    "parse_drift_window",
]

DRIFT_PRESET_WINDOWS: Final[dict[str, timedelta]] = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
}

DRIFT_PRESET_LABELS: Final[dict[str, str]] = {
    "1h": "Last 1 hour",
    "24h": "Last 24 hours",
    "7d": "Last 7 days",
    "30d": "Last 30 days",
}

_MAX_DRIFT_LOOKBACK: Final[timedelta] = timedelta(days=30)
_MAX_HISTORY_SCAN: Final[int] = 2000
_LIVE_CHECK_BATCH: Final[int] = 500
_MAX_GHOST_NODES: Final[int] = 100
_MAX_GHOST_EDGES: Final[int] = 200
_NOISE_PROPERTIES: Final[frozenset[str]] = frozenset({"last_seen", "first_seen"})

type _RemovedCandidate = tuple[dict[str, Any], datetime, int]


@dataclass(frozen=True)
class DriftOverlay:
    """Computed visual drift state for one graph render."""

    window: str
    since: datetime
    node_status: dict[uuid.UUID, str] = field(default_factory=dict)
    node_changed_keys: dict[uuid.UUID, list[str]] = field(default_factory=dict)
    edge_status: dict[uuid.UUID, str] = field(default_factory=dict)
    removed_nodes: list[dict[str, object]] = field(default_factory=list)
    removed_edges: list[dict[str, object]] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)
    truncated: bool = False


def _as_utc(dt: datetime) -> datetime:
    """Normalize a naive or offset-aware datetime to UTC."""
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def parse_drift_window(
    raw: str | None,
    *,
    now: datetime | None = None,
) -> tuple[str, datetime | None]:
    """Parse a ``?drift=`` query value into ``(canonical_label, cutoff_utc)``.

    Accepts preset keys (``1h``, ``24h``, ``7d``, ``30d``) or an ISO-8601
    timestamp. Unknown, empty, or future timestamps return ``("", None)`` so
    the graph renders cleanly with drift disabled. ISO-8601 timestamps older
    than :data:`_MAX_DRIFT_LOOKBACK` (30 days) are clamped to that ceiling.
    """
    if not raw or not raw.strip():
        return "", None
    token = raw.strip()
    ref_now = _as_utc(now) if now is not None else datetime.now(UTC)
    if token in DRIFT_PRESET_WINDOWS:
        return token, ref_now - DRIFT_PRESET_WINDOWS[token]
    try:
        parsed = datetime.fromisoformat(token.replace("Z", "+00:00"))
    except ValueError:
        return "", None
    parsed = _as_utc(parsed)
    if parsed > ref_now:
        return "", None
    min_since = ref_now - _MAX_DRIFT_LOOKBACK
    if parsed < min_since:
        parsed = min_since
    return parsed.isoformat(), parsed


def _extract_snapshot_id(snapshot: dict[str, Any] | None) -> uuid.UUID | None:
    if not isinstance(snapshot, dict):
        return None
    for side in ("after", "before"):
        part = snapshot.get(side)
        if isinstance(part, dict) and part.get("id"):
            try:
                return uuid.UUID(str(part["id"]))
            except ValueError:
                continue
    return None


def _meaningful_changed_keys(
    before: dict[str, Any] | None,
    after: dict[str, Any] | None,
) -> list[str]:
    """Return sorted field/property names that changed between *before* and *after*."""
    b_map: dict[str, Any] = before if isinstance(before, dict) else {}
    a_map: dict[str, Any] = after if isinstance(after, dict) else {}
    changed: set[str] = set()
    for col in ("name", "kind", "source"):
        if b_map.get(col) != a_map.get(col):
            changed.add(col)
    raw_b_props = b_map.get("properties")
    raw_a_props = a_map.get("properties")
    b_props: dict[str, Any] = raw_b_props if isinstance(raw_b_props, dict) else {}
    a_props: dict[str, Any] = raw_a_props if isinstance(raw_a_props, dict) else {}
    for key in set(b_props.keys()) | set(a_props.keys()):
        if key in _NOISE_PROPERTIES:
            continue
        if b_props.get(key) != a_props.get(key):
            changed.add(str(key))
    return sorted(changed)


def _is_legacy_snapshot(part: dict[str, Any] | None) -> bool:
    if not isinstance(part, dict):
        return False
    scope = part.get("source_scope")
    return isinstance(scope, str) and scope.startswith("legacy:")


async def _fetch_live_ids(
    db_session: AsyncSession,
    model: type[GraphNode] | type[GraphEdge],
    *,
    tenant_id: uuid.UUID,
    candidate_ids: set[uuid.UUID],
) -> set[uuid.UUID]:
    if not candidate_ids:
        return set()
    live: set[uuid.UUID] = set()
    id_list = list(candidate_ids)
    for offset in range(0, len(id_list), _LIVE_CHECK_BATCH):
        batch = id_list[offset : offset + _LIVE_CHECK_BATCH]
        found = (
            (
                await db_session.execute(
                    select(model.id).where(
                        model.tenant_id == tenant_id,
                        model.id.in_(batch),
                        model.last_seen.is_not(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        live.update(found)
    return live


async def _fetch_non_removed_node_history(
    db_session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    live_node_ids: set[uuid.UUID],
    since: datetime,
) -> tuple[list[GraphNodeHistory], bool]:
    if not live_node_ids:
        return [], False
    rows: list[GraphNodeHistory] = []
    id_list = list(live_node_ids)
    for offset in range(0, len(id_list), _LIVE_CHECK_BATCH):
        remaining = (_MAX_HISTORY_SCAN + 1) - len(rows)
        if remaining <= 0:
            break
        batch = id_list[offset : offset + _LIVE_CHECK_BATCH]
        part = list(
            (
                await db_session.execute(
                    select(GraphNodeHistory)
                    .where(
                        GraphNodeHistory.tenant_id == tenant_id,
                        GraphNodeHistory.valid_from >= since,
                        GraphNodeHistory.change_kind != GraphHistoryChangeKind.REMOVED.value,
                        GraphNodeHistory.node_id.in_(batch),
                    )
                    .order_by(GraphNodeHistory.valid_from.asc(), GraphNodeHistory.history_id.asc())
                    .limit(remaining)
                )
            )
            .scalars()
            .all()
        )
        rows.extend(part)
    truncated = len(rows) > _MAX_HISTORY_SCAN
    return (rows[:_MAX_HISTORY_SCAN] if truncated else rows), truncated


async def _fetch_removed_node_history(
    db_session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    since: datetime,
) -> tuple[list[GraphNodeHistory], bool]:
    rows = list(
        (
            await db_session.execute(
                select(GraphNodeHistory)
                .where(
                    GraphNodeHistory.tenant_id == tenant_id,
                    GraphNodeHistory.change_kind == GraphHistoryChangeKind.REMOVED.value,
                    GraphNodeHistory.valid_from >= since,
                )
                .order_by(GraphNodeHistory.valid_from.desc(), GraphNodeHistory.history_id.desc())
                .limit(_MAX_HISTORY_SCAN + 1)
            )
        )
        .scalars()
        .all()
    )
    truncated = len(rows) > _MAX_HISTORY_SCAN
    return (rows[:_MAX_HISTORY_SCAN] if truncated else rows), truncated


async def _find_resurrected_node_ids(
    db_session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    candidates: dict[uuid.UUID, _RemovedCandidate],
    since: datetime,
) -> set[uuid.UUID]:
    if not candidates:
        return set()
    resurrected: set[uuid.UUID] = set()
    id_list = list(candidates.keys())
    for offset in range(0, len(id_list), _LIVE_CHECK_BATCH):
        batch = id_list[offset : offset + _LIVE_CHECK_BATCH]
        rows = (
            await db_session.execute(
                select(
                    GraphNodeHistory.node_id,
                    GraphNodeHistory.valid_from,
                    GraphNodeHistory.history_id,
                )
                .where(
                    GraphNodeHistory.tenant_id == tenant_id,
                    GraphNodeHistory.node_id.in_(batch),
                    GraphNodeHistory.change_kind != GraphHistoryChangeKind.REMOVED.value,
                    GraphNodeHistory.valid_from >= since,
                )
                .order_by(GraphNodeHistory.valid_from.desc(), GraphNodeHistory.history_id.desc())
                .limit(_MAX_HISTORY_SCAN + 1)
            )
        ).all()
        for row in rows:
            nid = row.node_id
            if nid is None or nid in resurrected or nid not in candidates:
                continue
            _, rem_vf, rem_hid = candidates[nid]
            if (_as_utc(row.valid_from), row.history_id) > (_as_utc(rem_vf), rem_hid):
                resurrected.add(nid)
    return resurrected


async def _fetch_non_removed_edge_history(
    db_session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    live_edge_ids: set[uuid.UUID],
    since: datetime,
) -> tuple[list[GraphEdgeHistory], bool]:
    if not live_edge_ids:
        return [], False
    rows: list[GraphEdgeHistory] = []
    id_list = list(live_edge_ids)
    for offset in range(0, len(id_list), _LIVE_CHECK_BATCH):
        remaining = (_MAX_HISTORY_SCAN + 1) - len(rows)
        if remaining <= 0:
            break
        batch = id_list[offset : offset + _LIVE_CHECK_BATCH]
        part = list(
            (
                await db_session.execute(
                    select(GraphEdgeHistory)
                    .where(
                        GraphEdgeHistory.tenant_id == tenant_id,
                        GraphEdgeHistory.valid_from >= since,
                        GraphEdgeHistory.change_kind != GraphHistoryChangeKind.REMOVED.value,
                        GraphEdgeHistory.edge_id.in_(batch),
                    )
                    .order_by(GraphEdgeHistory.valid_from.asc(), GraphEdgeHistory.history_id.asc())
                    .limit(remaining)
                )
            )
            .scalars()
            .all()
        )
        rows.extend(part)
    truncated = len(rows) > _MAX_HISTORY_SCAN
    return (rows[:_MAX_HISTORY_SCAN] if truncated else rows), truncated


async def _fetch_removed_edge_history(
    db_session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    since: datetime,
) -> tuple[list[GraphEdgeHistory], bool]:
    rows = list(
        (
            await db_session.execute(
                select(GraphEdgeHistory)
                .where(
                    GraphEdgeHistory.tenant_id == tenant_id,
                    GraphEdgeHistory.change_kind == GraphHistoryChangeKind.REMOVED.value,
                    GraphEdgeHistory.valid_from >= since,
                )
                .order_by(GraphEdgeHistory.valid_from.desc(), GraphEdgeHistory.history_id.desc())
                .limit(_MAX_HISTORY_SCAN + 1)
            )
        )
        .scalars()
        .all()
    )
    truncated = len(rows) > _MAX_HISTORY_SCAN
    return (rows[:_MAX_HISTORY_SCAN] if truncated else rows), truncated


async def _find_resurrected_edge_ids(
    db_session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    candidates: dict[uuid.UUID, _RemovedCandidate],
    since: datetime,
) -> set[uuid.UUID]:
    if not candidates:
        return set()
    resurrected: set[uuid.UUID] = set()
    id_list = list(candidates.keys())
    for offset in range(0, len(id_list), _LIVE_CHECK_BATCH):
        batch = id_list[offset : offset + _LIVE_CHECK_BATCH]
        rows = (
            await db_session.execute(
                select(
                    GraphEdgeHistory.edge_id,
                    GraphEdgeHistory.valid_from,
                    GraphEdgeHistory.history_id,
                )
                .where(
                    GraphEdgeHistory.tenant_id == tenant_id,
                    GraphEdgeHistory.edge_id.in_(batch),
                    GraphEdgeHistory.change_kind != GraphHistoryChangeKind.REMOVED.value,
                    GraphEdgeHistory.valid_from >= since,
                )
                .order_by(GraphEdgeHistory.valid_from.desc(), GraphEdgeHistory.history_id.desc())
                .limit(_MAX_HISTORY_SCAN + 1)
            )
        ).all()
        for row in rows:
            eid = row.edge_id
            if eid is None or eid in resurrected or eid not in candidates:
                continue
            _, rem_vf, rem_hid = candidates[eid]
            if (_as_utc(row.valid_from), row.history_id) > (_as_utc(rem_vf), rem_hid):
                resurrected.add(eid)
    return resurrected


def _fold_live_node_history(
    rows: list[GraphNodeHistory],
    live_node_ids: set[uuid.UUID],
) -> tuple[dict[uuid.UUID, str], dict[uuid.UUID, list[str]]]:
    first_before_by_node: dict[uuid.UUID, dict[str, Any] | None] = {}
    last_after_by_node: dict[uuid.UUID, dict[str, Any] | None] = {}
    saw_created_node: set[uuid.UUID] = set()

    for hrow in rows:
        snap: dict[str, Any] = dict(hrow.snapshot) if isinstance(hrow.snapshot, dict) else {}
        nid = hrow.node_id or _extract_snapshot_id(snap)
        if nid is None:
            continue
        raw_before = snap.get("before")
        raw_after = snap.get("after")
        before: dict[str, Any] | None = dict(raw_before) if isinstance(raw_before, dict) else None
        after: dict[str, Any] | None = dict(raw_after) if isinstance(raw_after, dict) else None
        if _is_legacy_snapshot(after) or _is_legacy_snapshot(before):
            continue
        if nid not in first_before_by_node:
            first_before_by_node[nid] = before
        last_after_by_node[nid] = after
        if hrow.change_kind == GraphHistoryChangeKind.CREATED.value:
            saw_created_node.add(nid)

    node_status: dict[uuid.UUID, str] = {}
    node_changed_keys: dict[uuid.UUID, list[str]] = {}
    for nid in live_node_ids:
        if nid not in first_before_by_node:
            continue
        first_before = first_before_by_node[nid]
        last_after = last_after_by_node.get(nid)
        if first_before is None or nid in saw_created_node:
            node_status[nid] = "added"
        else:
            keys = _meaningful_changed_keys(first_before, last_after)
            if keys:
                node_status[nid] = "modified"
                node_changed_keys[nid] = keys[:12]
    return node_status, node_changed_keys


def _collect_candidate_removed_nodes(
    rows: list[GraphNodeHistory],
    *,
    live_node_ids: set[uuid.UUID],
    kind: str | None,
    name_contains: str | None,
) -> dict[uuid.UUID, _RemovedCandidate]:
    candidates: dict[uuid.UUID, _RemovedCandidate] = {}
    needle = name_contains.lower() if name_contains else None
    for hrow in rows:
        snap: dict[str, Any] = dict(hrow.snapshot) if isinstance(hrow.snapshot, dict) else {}
        nid = hrow.node_id or _extract_snapshot_id(snap)
        if nid is None or nid in live_node_ids or nid in candidates:
            continue
        raw_before = snap.get("before")
        before: dict[str, Any] | None = dict(raw_before) if isinstance(raw_before, dict) else None
        if before is None or _is_legacy_snapshot(before):
            continue
        node_kind = str(before.get("kind") or "resource")
        node_name = str(before.get("name") or str(nid))
        if kind and node_kind != kind:
            continue
        if needle and needle not in node_name.lower():
            continue
        candidates[nid] = (before, hrow.valid_from, hrow.history_id)
    return candidates


def _build_removed_node_elements(
    candidates: dict[uuid.UUID, _RemovedCandidate],
    *,
    excluded_ids: set[uuid.UUID],
    target_group_by_id: dict[uuid.UUID, str],
) -> tuple[list[dict[str, object]], set[uuid.UUID], bool]:
    """Return the removed-node elements, their ids, and whether the limit cut the list."""
    removed_nodes: list[dict[str, object]] = []
    ghost_node_ids: set[uuid.UUID] = set()
    cut = False
    for nid, (before, removed_at, _) in candidates.items():
        if nid in excluded_ids:
            continue
        if len(removed_nodes) >= _MAX_GHOST_NODES:
            cut = True
            break
        node_kind = str(before.get("kind") or "resource")
        node_name = str(before.get("name") or str(nid))
        raw_tid = before.get("target_id")
        group_label: str | None = None
        if raw_tid:
            try:
                group_label = target_group_by_id.get(uuid.UUID(str(raw_tid)))
            except ValueError:
                group_label = None
        data: dict[str, object] = {
            "id": str(nid),
            "name": node_name,
            "kind": node_kind,
            "health": "none",
            "propagated_health": "none",
            "effective_health": "none",
            "sensor_count": 0,
            "failing_count": 0,
            "drift": "removed",
            "removed_at": _as_utc(removed_at).isoformat(),
        }
        if group_label:
            data["group_label"] = group_label
        removed_nodes.append(
            {
                "group": "nodes",
                "data": data,
                "classes": f"kind-{node_kind} drift-removed",
            }
        )
        ghost_node_ids.add(nid)
    return removed_nodes, ghost_node_ids, cut


def _fold_live_edge_history(
    rows: list[GraphEdgeHistory],
    live_edge_ids: set[uuid.UUID],
) -> dict[uuid.UUID, str]:
    first_before_by_edge: dict[uuid.UUID, dict[str, Any] | None] = {}
    saw_created_edge: set[uuid.UUID] = set()
    for erow in rows:
        esnap: dict[str, Any] = dict(erow.snapshot) if isinstance(erow.snapshot, dict) else {}
        eid = erow.edge_id or _extract_snapshot_id(esnap)
        if eid is None:
            continue
        raw_ebefore = esnap.get("before")
        ebefore: dict[str, Any] | None = (
            dict(raw_ebefore) if isinstance(raw_ebefore, dict) else None
        )
        if eid not in first_before_by_edge:
            first_before_by_edge[eid] = ebefore
        if erow.change_kind == GraphHistoryChangeKind.CREATED.value:
            saw_created_edge.add(eid)

    edge_status: dict[uuid.UUID, str] = {}
    for eid in live_edge_ids:
        if eid in saw_created_edge or (
            eid in first_before_by_edge and first_before_by_edge[eid] is None
        ):
            edge_status[eid] = "added"
    return edge_status


def _collect_candidate_removed_edges(
    rows: list[GraphEdgeHistory],
    *,
    live_edge_ids: set[uuid.UUID],
    all_visible_node_ids: set[uuid.UUID],
) -> dict[uuid.UUID, _RemovedCandidate]:
    candidates: dict[uuid.UUID, _RemovedCandidate] = {}
    for erow in rows:
        esnap: dict[str, Any] = dict(erow.snapshot) if isinstance(erow.snapshot, dict) else {}
        eid = erow.edge_id or _extract_snapshot_id(esnap)
        if eid is None or eid in live_edge_ids or eid in candidates:
            continue
        raw_ebefore = esnap.get("before")
        ebefore: dict[str, Any] | None = (
            dict(raw_ebefore) if isinstance(raw_ebefore, dict) else None
        )
        if ebefore is None:
            continue
        try:
            src_id = uuid.UUID(str(ebefore.get("from_node_id")))
            tgt_id = uuid.UUID(str(ebefore.get("to_node_id")))
        except (ValueError, TypeError):
            continue
        if src_id not in all_visible_node_ids or tgt_id not in all_visible_node_ids:
            continue
        candidates[eid] = (ebefore, erow.valid_from, erow.history_id)
    return candidates


def _build_removed_edge_elements(
    candidates: dict[uuid.UUID, _RemovedCandidate],
    *,
    excluded_ids: set[uuid.UUID],
) -> tuple[list[dict[str, object]], bool]:
    """Return the removed-edge elements and whether the limit cut the list."""
    removed_edges: list[dict[str, object]] = []
    cut = False
    for eid, (before, _, _) in candidates.items():
        if eid in excluded_ids:
            continue
        if len(removed_edges) >= _MAX_GHOST_EDGES:
            cut = True
            break
        src_id = uuid.UUID(str(before.get("from_node_id")))
        tgt_id = uuid.UUID(str(before.get("to_node_id")))
        ekind = str(before.get("kind") or "depends-on")
        stitched = before.get("discovered_by") == "stitcher"
        classes = f"kind-{ekind} drift-removed"
        if stitched:
            classes = f"{classes} stitched"
        removed_edges.append(
            {
                "group": "edges",
                "data": {
                    "id": str(eid),
                    "source": str(src_id),
                    "target": str(tgt_id),
                    "kind": ekind,
                    "stitched": stitched,
                    "drift": "removed",
                },
                "classes": classes,
            }
        )
    return removed_edges, cut


async def _compute_node_drift(
    db_session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    live_node_ids: set[uuid.UUID],
    since: datetime,
    target_group_by_id: dict[uuid.UUID, str],
    kind: str | None,
    name_contains: str | None,
) -> tuple[
    dict[uuid.UUID, str],
    dict[uuid.UUID, list[str]],
    list[dict[str, object]],
    set[uuid.UUID],
    bool,
]:
    non_removed, trunc_nr = await _fetch_non_removed_node_history(
        db_session, tenant_id=tenant_id, live_node_ids=live_node_ids, since=since
    )
    removed_rows, trunc_rem = await _fetch_removed_node_history(
        db_session, tenant_id=tenant_id, since=since
    )
    node_status, node_changed_keys = _fold_live_node_history(non_removed, live_node_ids)
    candidates = _collect_candidate_removed_nodes(
        removed_rows, live_node_ids=live_node_ids, kind=kind, name_contains=name_contains
    )
    live_candidates = await _fetch_live_ids(
        db_session, GraphNode, tenant_id=tenant_id, candidate_ids=set(candidates.keys())
    )
    remaining = {nid: val for nid, val in candidates.items() if nid not in live_candidates}
    resurrected = await _find_resurrected_node_ids(
        db_session, tenant_id=tenant_id, candidates=remaining, since=since
    )
    removed_nodes, ghost_node_ids, cut = _build_removed_node_elements(
        candidates,
        excluded_ids=live_candidates | resurrected,
        target_group_by_id=target_group_by_id,
    )
    truncated = trunc_nr or trunc_rem or cut
    return node_status, node_changed_keys, removed_nodes, ghost_node_ids, truncated


async def _compute_edge_drift(
    db_session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    live_edge_ids: set[uuid.UUID],
    all_visible_node_ids: set[uuid.UUID],
    since: datetime,
) -> tuple[dict[uuid.UUID, str], list[dict[str, object]], bool]:
    non_removed, trunc_nr = await _fetch_non_removed_edge_history(
        db_session, tenant_id=tenant_id, live_edge_ids=live_edge_ids, since=since
    )
    removed_rows, trunc_rem = await _fetch_removed_edge_history(
        db_session, tenant_id=tenant_id, since=since
    )
    edge_status = _fold_live_edge_history(non_removed, live_edge_ids)
    candidates = _collect_candidate_removed_edges(
        removed_rows, live_edge_ids=live_edge_ids, all_visible_node_ids=all_visible_node_ids
    )
    live_candidates = await _fetch_live_ids(
        db_session, GraphEdge, tenant_id=tenant_id, candidate_ids=set(candidates.keys())
    )
    remaining = {eid: val for eid, val in candidates.items() if eid not in live_candidates}
    resurrected = await _find_resurrected_edge_ids(
        db_session, tenant_id=tenant_id, candidates=remaining, since=since
    )
    removed_edges, cut = _build_removed_edge_elements(
        candidates, excluded_ids=live_candidates | resurrected
    )
    return edge_status, removed_edges, (trunc_nr or trunc_rem or cut)


async def compute_graph_drift(
    db_session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    live_node_ids: set[uuid.UUID],
    live_edge_ids: set[uuid.UUID],
    window: str,
    since: datetime,
    target_group_by_id: dict[uuid.UUID, str],
    kind: str | None = None,
    name_contains: str | None = None,
) -> DriftOverlay:
    """Compute node/edge drift status and ghost elements since *since*."""
    (
        node_status,
        node_changed_keys,
        removed_nodes,
        ghost_node_ids,
        trunc_nodes,
    ) = await _compute_node_drift(
        db_session,
        tenant_id=tenant_id,
        live_node_ids=live_node_ids,
        since=since,
        target_group_by_id=target_group_by_id,
        kind=kind,
        name_contains=name_contains,
    )
    edge_status, removed_edges, trunc_edges = await _compute_edge_drift(
        db_session,
        tenant_id=tenant_id,
        live_edge_ids=live_edge_ids,
        all_visible_node_ids=live_node_ids | ghost_node_ids,
        since=since,
    )
    added_cnt = sum(1 for v in node_status.values() if v == "added")
    modified_cnt = sum(1 for v in node_status.values() if v == "modified")
    summary = {
        "added": added_cnt,
        "modified": modified_cnt,
        "removed": len(removed_nodes),
        "edges_added": len(edge_status),
        "edges_removed": len(removed_edges),
        "total": added_cnt + modified_cnt + len(removed_nodes),
    }
    return DriftOverlay(
        window=window,
        since=since,
        node_status=node_status,
        node_changed_keys=node_changed_keys,
        edge_status=edge_status,
        removed_nodes=removed_nodes,
        removed_edges=removed_edges,
        summary=summary,
        truncated=trunc_nodes or trunc_edges,
    )
