# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the pure helpers in :mod:`meho_backplane.topology._query_helpers`.

The helpers moved out of :mod:`meho_backplane.topology.query` without a
change in behaviour. These tests check that every moved name is still
importable from ``query`` as the very same object, and pin the bad and
edge inputs: broken JSON, non-dict snapshot sides, bad ids, and deleted
rows that lost their resource id. Tenant scoping happens in the SQL
before rows reach these helpers; ``tests/test_topology_diff_query.py``
covers it with a second tenant.
"""

from __future__ import annotations

import json
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from meho_backplane.topology import _query_helpers as helpers
from meho_backplane.topology import query

_MOVED_NAMES = (
    "_all_window_rows_are_last_seen_only",
    "_build_diff_entry",
    "_deserialise_snapshot",
    "_fold_to_net_kind",
    "_format_edge_summary",
    "_format_node_summary",
    "_group_rows_by_resource",
    "_is_last_seen_only_change",
    "_pick_kind_for_entry",
    "_pick_name_for_node_entry",
    "_recover_resource_id",
    "_snapshot_side",
)


def _row(
    change_kind: str,
    snapshot: Any,
    *,
    resource_id: uuid.UUID | None = None,
    history_id: int = 1,
) -> Any:
    """A stand-in for a SQLAlchemy ``Row``: the helpers only read ``_mapping``."""
    return SimpleNamespace(
        _mapping={
            "change_kind": change_kind,
            "snapshot": snapshot,
            "resource_id": resource_id,
            "history_id": history_id,
        }
    )


@pytest.mark.parametrize("name", _MOVED_NAMES)
def test_query_still_exports_each_moved_helper(name: str) -> None:
    assert getattr(query, name) is getattr(helpers, name)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ({"after": {"kind": "pod"}}, {"after": {"kind": "pod"}}),
        ('{"after": {"kind": "pod"}}', {"after": {"kind": "pod"}}),
        ("{not json", None),
        ('["a list", "not a dict"]', None),
        ("", None),
        (None, None),
        (42, None),
        (["a", "list"], None),
    ],
)
def test_deserialise_snapshot_returns_dict_or_none(raw: Any, expected: Any) -> None:
    assert helpers._deserialise_snapshot(raw) == expected


def test_snapshot_side_ignores_missing_and_non_dict_sides() -> None:
    assert helpers._snapshot_side(None, "before") is None
    assert helpers._snapshot_side({"before": None}, "before") is None
    assert helpers._snapshot_side({"before": "text"}, "before") is None
    assert helpers._snapshot_side({"before": {"a": 1}}, "before") == {"a": 1}


def test_last_seen_only_change_is_true_only_for_a_last_seen_bump() -> None:
    bump = {"before": {"kind": "pod", "last_seen": 1}, "after": {"kind": "pod", "last_seen": 2}}
    real = {"before": {"kind": "pod", "last_seen": 1}, "after": {"kind": "vm", "last_seen": 2}}
    new_key = {"before": {"last_seen": 1}, "after": {"last_seen": 2, "kind": "pod"}}
    assert helpers._is_last_seen_only_change(bump) is True
    assert helpers._is_last_seen_only_change(real) is False
    assert helpers._is_last_seen_only_change(new_key) is False
    assert helpers._is_last_seen_only_change({"before": None, "after": {"a": 1}}) is False
    assert helpers._is_last_seen_only_change(None) is False


def test_format_summaries_fall_back_on_missing_or_broken_snapshots() -> None:
    removed = {"before": {"kind": "pod", "name": "web-1"}, "after": None}
    assert helpers._format_node_summary("removed", removed) == "removed pod web-1"
    assert helpers._format_node_summary("created", removed) == "created node"
    assert helpers._format_node_summary("created", None) == "created node"
    assert helpers._format_node_summary("created", {"after": {}}) == "created node <unknown>"
    assert helpers._format_edge_summary("updated", {"after": {"kind": "runs_on"}}) == (
        "updated runs_on"
    )
    assert helpers._format_edge_summary("updated", {"after": "text"}) == "updated edge"
    assert helpers._format_edge_summary("removed", None) == "removed edge"


@pytest.mark.parametrize(
    ("kinds", "expected"),
    [
        (["created"], "created"),
        (["created", "updated"], "created"),
        (["created", "removed"], "removed"),
        (["updated", "removed"], "removed"),
        (["updated"], "updated"),
        (["updated", "updated"], "updated"),
    ],
)
def test_fold_to_net_kind(kinds: list[str], expected: str) -> None:
    rows = [_row(kind, None) for kind in kinds]
    assert helpers._fold_to_net_kind(rows) == expected


def test_build_diff_entry_drops_last_seen_only_updates_when_asked() -> None:
    bump = {"before": {"kind": "pod", "last_seen": 1}, "after": {"kind": "pod", "last_seen": 2}}
    rows = [_row("updated", json.dumps(bump))]
    rid = uuid.uuid4()
    assert (
        helpers._build_diff_entry(rows, source="node", resource_id=rid, changed_only=True) is None
    )
    entry = helpers._build_diff_entry(rows, source="node", resource_id=rid, changed_only=False)
    assert entry is not None
    assert entry.change_kind == "updated"
    assert entry.summary == "updated node pod"


def test_build_diff_entry_keeps_a_row_with_a_broken_snapshot() -> None:
    rows = [_row("created", "{not json")]
    entry = helpers._build_diff_entry(rows, source="node", resource_id=None, changed_only=True)
    assert entry is not None
    assert entry.kind == "unknown"
    assert entry.name is None
    assert entry.summary == "created node unknown"


def test_build_diff_entry_names_a_removed_node_from_its_before_side() -> None:
    snapshot = {"before": {"kind": "vm", "name": "db-1"}, "after": None}
    entry = helpers._build_diff_entry(
        [_row("removed", snapshot)], source="node", resource_id=None, changed_only=False
    )
    assert entry is not None
    assert (entry.kind, entry.name, entry.summary) == ("vm", "db-1", "removed node vm db-1")


def test_build_diff_entry_gives_edges_no_name() -> None:
    snapshot = {"before": None, "after": {"kind": "runs_on", "name": "ignored"}}
    entry = helpers._build_diff_entry(
        [_row("created", snapshot)], source="edge", resource_id=None, changed_only=False
    )
    assert entry is not None
    assert entry.name is None
    assert entry.summary == "created edge runs_on"


@pytest.mark.parametrize(
    "snapshot",
    [None, "{not json", {"before": {"id": "not-a-uuid"}}, {"before": {"id": None}}, {}],
)
def test_recover_resource_id_returns_none_on_bad_input(snapshot: Any) -> None:
    assert helpers._recover_resource_id(_row("removed", snapshot)) is None


def test_recover_resource_id_reads_the_before_side() -> None:
    rid = uuid.uuid4()
    row = _row("removed", {"before": {"id": str(rid)}, "after": None})
    assert helpers._recover_resource_id(row) == rid


def test_group_rows_keeps_unrecoverable_deletes_apart() -> None:
    rows = [
        _row("removed", None, history_id=10),
        _row("removed", "{not json", history_id=11),
    ]
    groups = helpers._group_rows_by_resource(rows)
    assert [(rid, len(group)) for rid, group in groups] == [(None, 1), (None, 1)]


def test_group_rows_rejoins_a_deleted_resource_with_its_earlier_rows() -> None:
    rid = uuid.uuid4()
    other = uuid.uuid4()
    rows = [
        _row("created", {"after": {"id": str(rid)}}, resource_id=rid, history_id=1),
        _row("created", {"after": {"id": str(other)}}, resource_id=other, history_id=2),
        _row("removed", {"before": {"id": str(rid)}}, resource_id=None, history_id=3),
    ]
    groups = helpers._group_rows_by_resource(rows)
    assert [(group_id, len(group)) for group_id, group in groups] == [(rid, 2), (other, 1)]


def test_group_rows_of_no_rows_is_empty() -> None:
    assert helpers._group_rows_by_resource([]) == []
