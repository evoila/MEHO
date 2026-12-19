"""Pure helpers for the topology history reads in :mod:`.query`.

These functions turn history rows and their snapshots into one-line
summaries and net diff entries. They read no settings and open no
database session, so they are safe to test on plain values.
:mod:`meho_backplane.topology.query` imports every name back, so callers
keep using ``query._build_diff_entry`` and friends unchanged.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, Literal
from uuid import UUID

from sqlalchemy.engine import Row

from meho_backplane.topology.schemas import TopologyDiffEntry


def _format_node_summary(change_kind: str, snapshot: dict[str, Any] | None) -> str:
    """Render a one-line node-mutation summary from a snapshot.

    Picks the post-state for ``created`` / ``updated`` (the row as it
    exists after the mutation; more useful for "what's new" surveys)
    and the pre-state for ``removed`` (the row that just went away).
    Falls back to ``"<change_kind> node"`` when the snapshot is
    missing or malformed -- a tombstone whose ``ON DELETE SET NULL``
    cleared its ``node_id`` may still have a snapshot, but a legacy
    row from a pre-hook era might not.
    """
    if snapshot is None:
        return f"{change_kind} node"
    side = snapshot.get("before") if change_kind == "removed" else snapshot.get("after")
    if not isinstance(side, dict):
        return f"{change_kind} node"
    kind = side.get("kind") or "node"
    name = side.get("name") or "<unknown>"
    return f"{change_kind} {kind} {name}"


def _format_edge_summary(change_kind: str, snapshot: dict[str, Any] | None) -> str:
    """Render a one-line edge-mutation summary from a snapshot.

    Mirror of :func:`_format_node_summary` for the edge side.
    Endpoint names are not in the edge snapshot directly (the edge
    rows carry FK ids, not names) -- the renderer falls back to the
    ``kind`` field plus the change kind. Operators wanting the full
    endpoint detail use ``--json`` and look up the FKs themselves;
    the table view is a "what's new in the graph" survey, not a full
    reconstruction.
    """
    if snapshot is None:
        return f"{change_kind} edge"
    side = snapshot.get("before") if change_kind == "removed" else snapshot.get("after")
    if not isinstance(side, dict):
        return f"{change_kind} edge"
    edge_kind = side.get("kind") or "edge"
    return f"{change_kind} {edge_kind}"


def _deserialise_snapshot(snapshot_raw: Any) -> dict[str, Any] | None:
    """Coerce a snapshot column value into a dict-or-None.

    Asyncpg's JSONB codec returns ``dict``; SQLite (the test DB) returns
    a JSON-encoded string because the ``text()`` literal bypasses the
    ORM column-type round-trip. Mirrors
    :func:`~meho_backplane.topology.query._row_to_timeline_entry`'s
    snapshot coercion so the same deserialisation rule applies to every
    history-table read path.
    """
    if isinstance(snapshot_raw, dict):
        return snapshot_raw
    if isinstance(snapshot_raw, str):
        try:
            parsed = json.loads(snapshot_raw)
        except (TypeError, ValueError):
            return None
        if isinstance(parsed, dict):
            return parsed
        return None
    return None


def _snapshot_side(snapshot: dict[str, Any] | None, key: str) -> dict[str, Any] | None:
    """Pick the ``before`` or ``after`` side of a snapshot, or None.

    Returns the side as a plain dict; ``None`` when the side is absent
    or non-dict (e.g. ``created`` rows have ``before=None``).
    """
    if snapshot is None:
        return None
    side = snapshot.get(key)
    if isinstance(side, dict):
        return side
    return None


def _is_last_seen_only_change(snapshot: dict[str, Any] | None) -> bool:
    """Detect an ``updated`` row whose only diff is ``last_seen``.

    The refresh service emits an ``updated`` history row whenever a
    probed live row's column changes -- including ``last_seen``-only
    bumps from the periodic refresh ("I observed this row again at
    T+15m"). The ``--changed-only`` flag exists precisely to suppress
    these refresh heartbeats from a diff so the operator sees only
    substantive change.

    Returns ``True`` only when both snapshot sides are dicts that share
    every key with identical values *except* ``last_seen``. A snapshot
    missing either side (a ``created`` or ``removed`` row, where the
    flag is irrelevant in the first place) returns ``False`` so the
    caller never accidentally drops a non-``updated`` row.
    """
    before = _snapshot_side(snapshot, "before")
    after = _snapshot_side(snapshot, "after")
    if before is None or after is None:
        return False
    # Same key set -- if a key was added or removed that itself is a
    # substantive change worth surfacing.
    if set(before.keys()) != set(after.keys()):
        return False
    for key, before_value in before.items():
        if key == "last_seen":
            continue
        if before_value != after.get(key):
            return False
    return True


def _pick_kind_for_entry(rows: list[Row[Any]], net_kind: str) -> str:
    """Pick a renderable ``kind`` from a resource's in-window history rows.

    For a ``removed`` resource the operator wants to see what was
    removed -- pull the ``kind`` from the pre-state of the last row.
    For ``created`` / ``updated`` the post-state of the last row
    carries the current kind. Falls back to ``"unknown"`` only when
    both snapshot sides are missing (a legacy row from a pre-hook
    era), preserving the entry rather than dropping it.
    """
    last = rows[-1]
    snapshot = _deserialise_snapshot(last._mapping["snapshot"])
    if net_kind == "removed":
        side = _snapshot_side(snapshot, "before")
        if side is not None and "kind" in side:
            return str(side["kind"])
    side = _snapshot_side(snapshot, "after")
    if side is not None and "kind" in side:
        return str(side["kind"])
    side = _snapshot_side(snapshot, "before")
    if side is not None and "kind" in side:
        return str(side["kind"])
    return "unknown"


def _pick_name_for_node_entry(rows: list[Row[Any]], net_kind: str) -> str | None:
    """Pick a renderable ``name`` for a node entry from its history rows.

    Mirror of :func:`_pick_kind_for_entry` for the ``name`` column.
    Edges return ``None`` (the edge snapshot does not carry a name --
    only endpoint FKs).
    """
    last = rows[-1]
    snapshot = _deserialise_snapshot(last._mapping["snapshot"])
    if net_kind == "removed":
        side = _snapshot_side(snapshot, "before")
        if side is not None and "name" in side:
            return str(side["name"])
    side = _snapshot_side(snapshot, "after")
    if side is not None and "name" in side:
        return str(side["name"])
    side = _snapshot_side(snapshot, "before")
    if side is not None and "name" in side:
        return str(side["name"])
    return None


def _fold_to_net_kind(rows: list[Row[Any]]) -> Literal["created", "updated", "removed"]:
    """Fold a resource's in-window history rows into one net ``change_kind``.

    The fold rule per resource over the window ``(ts1, ts2]``:

    * First in-window row is ``created`` AND last is not ``removed``
      -> ``created``.
    * Last in-window row is ``removed`` -> ``removed`` (includes the
      created-and-removed-in-same-window case; the post-window state
      is "gone").
    * Otherwise -> ``updated`` (the resource existed before ``ts1`` and
      mutated in window).
    """
    first_kind = rows[0]._mapping["change_kind"]
    last_kind = rows[-1]._mapping["change_kind"]
    if last_kind == "removed":
        return "removed"
    if first_kind == "created":
        return "created"
    return "updated"


def _all_window_rows_are_last_seen_only(rows: list[Row[Any]]) -> bool:
    """True when every in-window ``updated`` row is a ``last_seen``-only bump.

    For ``--changed-only`` we suppress an entry whose net kind is
    ``updated`` AND every constituent in-window row is a ``last_seen``-only
    refresh heartbeat. If any in-window row is a substantive change
    (kind changed, properties changed, target_id moved, etc.) the entry
    survives because the operator does want to see the substantive
    column flip even if the cohort also includes refresh bumps. A
    ``created`` or ``removed`` entry is never a refresh heartbeat by
    construction, so this check is only relevant for the
    ``updated`` net-kind branch.
    """
    for row in rows:
        if row._mapping["change_kind"] != "updated":
            return False
        snapshot = _deserialise_snapshot(row._mapping["snapshot"])
        if not _is_last_seen_only_change(snapshot):
            return False
    return True


def _build_diff_entry(
    rows: list[Row[Any]],
    *,
    source: Literal["node", "edge"],
    resource_id: UUID | None,
    changed_only: bool,
) -> TopologyDiffEntry | None:
    """Fold one resource's history rows into a single :class:`TopologyDiffEntry`.

    Returns ``None`` when the entry should be suppressed under
    ``changed_only`` (an ``updated`` net-kind whose every in-window row
    is a ``last_seen``-only refresh heartbeat).

    Summary format mirrors :func:`_format_node_summary` /
    :func:`_format_edge_summary` so the diff and timeline surfaces read
    consistently: ``"<change_kind> <source> <kind>[ <name>]"``.
    """
    net_kind = _fold_to_net_kind(rows)
    if changed_only and net_kind == "updated" and _all_window_rows_are_last_seen_only(rows):
        return None
    domain_kind = _pick_kind_for_entry(rows, net_kind)
    name = _pick_name_for_node_entry(rows, net_kind) if source == "node" else None
    if name is None:
        summary = f"{net_kind} {source} {domain_kind}"
    else:
        summary = f"{net_kind} {source} {domain_kind} {name}"
    return TopologyDiffEntry(
        change_kind=net_kind,
        source=source,
        resource_id=resource_id,
        kind=domain_kind,
        name=name,
        summary=summary,
    )


def _recover_resource_id(row: Row[Any]) -> UUID | None:
    """Recover a tombstone row's resource id from its snapshot payload.

    A hard-deleted resource's history row carries ``resource_id``
    (``node_id`` / ``edge_id``) NULL because the FK is ``ON DELETE SET
    NULL`` (migration 0012) -- the cascade fires when the live row is
    deleted in the same flush. The deleted resource's own id survives in
    the snapshot (``before.id`` for the ``removed`` row; the
    ``_*_SNAPSHOT_COLUMNS`` include ``id`` for exactly this reason -- see
    :mod:`meho_backplane.topology.annotate`). Returns the UUID, or
    ``None`` when the snapshot is missing/malformed (e.g. a legacy
    pre-hook tombstone).
    """
    snapshot = _deserialise_snapshot(row._mapping["snapshot"])
    for key in ("before", "after"):
        side = _snapshot_side(snapshot, key)
        if side is not None:
            raw = side.get("id")
            if raw is not None:
                try:
                    return UUID(str(raw))
                except (ValueError, AttributeError):
                    return None
    return None


def _group_rows_by_resource(
    rows: Sequence[Row[Any]],
) -> list[tuple[UUID | None, list[Row[Any]]]]:
    """Group history rows by resource preserving first-occurrence order.

    The SQL returns rows in ``(valid_from ASC, history_id ASC)`` order;
    grouping per resource while keeping the first-seen order gives the
    substrate a deterministic per-resource ordering for the cap.

    Tombstone rows (``resource_id IS NULL`` after an ``ON DELETE SET
    NULL`` hard-delete) must NOT all collapse under a single ``None``
    key -- that would merge two distinct deletions into one diff entry,
    undercount the truncation cap, and drop the deleted resources'
    identities. Instead the resource id is recovered from the snapshot
    (:func:`_recover_resource_id`); a create-then-delete within the same
    window re-joins its pre-delete rows because the recovered id equals
    the original ``resource_id``. When the id is unrecoverable, the row
    is keyed on its unique ``history_id`` so each such tombstone still
    becomes its own entry rather than merging.

    Returns a list of ``(resource_id, rows)`` tuples in first-occurrence
    order, so a caller iterating it sees the same order in every call
    (important for the cap-stable truncation behaviour). ``resource_id``
    is the recovered UUID where known, else ``None``.
    """
    by_key: dict[tuple[str, object], list[Row[Any]]] = {}
    resource_id_for_key: dict[tuple[str, object], UUID | None] = {}
    order: list[tuple[str, object]] = []
    for row in rows:
        rid = row._mapping["resource_id"]
        if rid is not None:
            key: tuple[str, object] = ("id", rid)
            resource_id: UUID | None = rid
        else:
            recovered = _recover_resource_id(row)
            if recovered is not None:
                key = ("id", recovered)
                resource_id = recovered
            else:
                key = ("history", row._mapping["history_id"])
                resource_id = None
        if key not in by_key:
            by_key[key] = []
            resource_id_for_key[key] = resource_id
            order.append(key)
        by_key[key].append(row)
    return [(resource_id_for_key[key], by_key[key]) for key in order]
