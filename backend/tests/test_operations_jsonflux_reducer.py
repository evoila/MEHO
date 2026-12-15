# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""G0.6.1-T3 (#753) acceptance tests for :class:`JsonFluxReducer`.

Three axes, per the Task:

* **pass-through** — a payload at/under the threshold returns unchanged
  with ``handle is None`` (the v0.1-spec §4 boundary; the agent sees the
  full small list inline).
* **materialize** — a payload over the threshold returns a reduced
  summary plus a populated :class:`ResultHandle` whose real fields
  (``handle_id`` / ``summary_md`` / ``schema_`` / ``total_rows`` /
  ``sample_rows`` / ``ttl_seconds``) reflect the DuckDB-materialized
  table, not a synthetic placeholder.
* **delivery tolerance via the dispatcher** — a reducer that raises after a
  successful handler returns an ``ok`` :class:`OperationResult` with
  ``delivery="unavailable"`` through
  :func:`~meho_backplane.operations.dispatcher._reduce_or_error`; the audit
  row still commits, so callers do not repeat a completed operation.

The third test wires a deliberately-broken reducer through the real
dispatch path the same way :mod:`tests.test_operations_dispatcher` does
(register a typed op, install the reducer via
:func:`~meho_backplane.operations.dispatcher.set_default_reducer`,
dispatch, assert on the delivery signal + the persisted audit row).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.result_handle_store import ResultHandleStore, SpillResult
from meho_backplane.connectors.schemas import (
    FetchMore,
    FetchMoreDrillIn,
    FetchMoreNativePagination,
    FingerprintResult,
    PaginationHint,
    ProbeResult,
    ResultHandle,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.jsonflux.query import engine as query_engine
from meho_backplane.jsonflux.query import result_catalog as result_catalog_module
from meho_backplane.jsonflux.query.result_catalog import AdmissionGuard
from meho_backplane.operations import (
    dispatch,
    register_typed_operation,
    reset_dispatcher_caches,
)
from meho_backplane.operations import jsonflux_reducer as reducer_module
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.jsonflux_reducer import (
    JsonFluxReducer,
    _detect_collection,
    _fit_sample_to_budget,
    _preserved_objects,
    _preserved_scalars,
    _resolve_digest_hint,
    _row_digest,
    _sample_from_raw,
    _sample_from_tail,
    _serialize,
)
from meho_backplane.operations.reducer import PassThroughReducer, Reducer
from meho_backplane.settings import get_settings

# ---------------------------------------------------------------------------
# Unit tests — reducer in isolation (no dispatcher)
# ---------------------------------------------------------------------------


async def test_pass_through_for_small_payload() -> None:
    """A ≤threshold set returns unchanged with ``handle is None``.

    The default 50-row threshold is exclusive (``> 50`` materializes), so
    a 10-row collection passes straight through: identity-preserved
    payload, no handle. This is the v0.2 default the agent relies on for
    small lists.
    """
    reducer = JsonFluxReducer()
    # Structural-typing contract: the adapter satisfies the Protocol.
    assert isinstance(reducer, Reducer)

    payload = {"value": [{"vm": f"vm-{i}", "power": "on"} for i in range(10)]}

    reduced, handle = await reducer.reduce(payload, None)

    assert handle is None, f"≤threshold payload must not produce a handle; got {handle!r}"
    assert reduced is payload, "pass-through must return the exact input payload object"


async def test_materialize_handle_for_large_set() -> None:
    """A >threshold set returns a reduced summary + a real ResultHandle.

    Asserts the **real** materialization shape, not just field presence:

    * ``total_rows`` equals the full collection size (the count a future
      ``result_describe(handle)`` reports).
    * ``schema_`` is a JSON-Schema mapping inferred from the DuckDB
      table — ``type: array`` over ``items.properties`` with one entry
      per column, typed (``id`` → string, ``count`` → integer).
    * ``sample_rows`` is a bounded non-empty slice of real rows.
    * ``summary_md`` mentions the row count and is non-empty.
    * the inlined summary carries ``row_count`` and the sample *count*
      (``sample_rows_returned``) — never the full raw list, and never a
      duplicate copy of the sample rows (#134).
    """
    reducer = JsonFluxReducer(sample_size=5)
    rows = [{"id": f"seg-{i}", "name": f"canary-{i}", "count": i} for i in range(60)]
    payload = {"results": rows, "result_count": 60}

    reduced, handle = await reducer.reduce(payload, None)

    assert handle is not None, "a 60-row set is over the 50-row threshold; expected a handle"
    assert isinstance(handle, ResultHandle)

    # handle_id is a fresh UUID.
    assert isinstance(handle.handle_id, uuid.UUID)

    # total_rows reflects the materialized table, not the envelope.
    assert handle.total_rows == 60

    # summary_md is non-empty and names the row count.
    assert handle.summary_md
    assert "60" in handle.summary_md

    # schema_ is a frozen JSON-Schema mapping with typed columns.
    assert isinstance(handle.schema_, Mapping) and handle.schema_
    assert handle.schema_["type"] == "array"
    properties = handle.schema_["items"]["properties"]
    assert set(properties) == {"id", "name", "count"}
    assert properties["id"]["type"] == "string"
    assert properties["count"]["type"] == "integer"

    # sample_rows is a bounded non-empty slice of real rows.
    assert handle.sample_rows is not None
    assert 0 < len(handle.sample_rows) <= 5 < handle.total_rows
    first = handle.sample_rows[0]
    assert set(first) == {"id", "name", "count"}

    # ttl_seconds carries the configured default.
    assert handle.ttl_seconds == 3600

    # The inlined summary is the reduced view, not the raw 60-row list. The
    # inline sample is serialized once — it lives on ``handle.sample_rows``,
    # not duplicated into the summary (#134); the summary reports its count.
    assert isinstance(reduced, dict)
    assert reduced["row_count"] == 60
    assert "sample" not in reduced
    assert reduced["sample_rows_returned"] == len(handle.sample_rows)
    assert 0 < reduced["sample_rows_returned"] <= 5
    assert "results" not in reduced


async def test_materialize_handle_for_under_row_over_byte_threshold() -> None:
    """A set ≤ row_threshold but > byte_threshold materializes via the byte branch.

    Pins the *size*-triggered materialization path independently of the
    row-count path: ``_over_threshold`` returns True when
    ``len(_serialize(payload)) > byte_threshold`` even though
    ``len(rows) <= row_threshold``. This is the branch the production
    default exercises against vcsim's 50-VM seed (50 rows == the 50-row
    threshold, so ``50 > 50`` is False, but the serialized payload is
    ≈5 KB > the 4 KB ``byte_threshold``) — it had no dedicated unit
    coverage and broke the agent-flow e2e in CI (#962 B1) before this
    test was added.

    The fixture builds a 5-row set whose values are padded so the
    serialized JSON clears the default 4 KB ``byte_threshold`` while
    staying well under the 50-row default ``row_threshold``.
    """
    reducer = JsonFluxReducer()  # production defaults: row=50, byte=4096

    # Five rows, each carrying a ~1.2 KB blob → ~6 KB serialized: comfortably
    # over the 4 KB byte_threshold, comfortably under the 50-row threshold.
    rows = [{"id": f"seg-{i}", "blob": "x" * 1200} for i in range(5)]
    payload = {"value": rows}

    # Guard the test's own premise: row count is under the threshold, byte
    # count is over it — so only the byte branch can trigger materialization.
    assert len(rows) <= reducer._row_threshold
    assert len(json.dumps(payload).encode()) > reducer._byte_threshold

    reduced, handle = await reducer.reduce(payload, None)

    assert handle is not None, (
        "a 5-row set serializing over the 4 KB byte_threshold must "
        "materialize a handle even though it is under the row threshold"
    )
    assert isinstance(handle, ResultHandle)
    assert handle.total_rows == 5, (
        f"total_rows must reflect the 5-row collection; got {handle.total_rows}"
    )
    assert handle.sample_rows is not None and handle.sample_rows, (
        "the byte-triggered handle must still carry a bounded sample"
    )

    # The inlined summary is the reduced view, not the raw 5-row list.
    assert isinstance(reduced, dict)
    assert reduced["row_count"] == 5
    assert "value" not in reduced


# ---------------------------------------------------------------------------
# Single-serialization + byte-bounded inline sample (#134)
# ---------------------------------------------------------------------------


async def test_inline_sample_lives_in_exactly_one_location() -> None:
    """The sample is carried once — on ``handle.sample_rows``, not the summary.

    #134 acceptance criterion 1: a reduced ``call_operation`` envelope must
    not carry the inline sample in *both* ``result.sample`` and
    ``handle.sample_rows`` as full copies. The reducer keeps the preview on
    ``handle.sample_rows`` (the audit hoist + every connector e2e reads it
    there) and the compact summary reports only its *count*.
    """
    reducer = JsonFluxReducer(sample_size=5)
    rows = [{"id": f"seg-{i}", "name": f"canary-{i}"} for i in range(60)]

    reduced, handle = await reducer.reduce({"results": rows}, None)

    assert handle is not None
    # The handle carries the sample.
    assert handle.sample_rows is not None and len(handle.sample_rows) > 0
    # The summary does NOT duplicate it — no ``sample`` key at all.
    assert "sample" not in reduced
    # It reports the count instead, and the count agrees with the handle.
    assert reduced["sample_rows_returned"] == len(handle.sample_rows)


async def test_inline_sample_omits_an_oversized_selected_row_without_mutating_it() -> None:
    """An oversized raw preview is omitted instead of recursively clipped."""
    budget = 4096

    async def _sample_for_row_size(blob_bytes: int) -> tuple[dict[str, Any], ResultHandle]:
        reducer = JsonFluxReducer(sample_size=5, sample_byte_budget=budget)
        rows = [{"id": f"row-{i}", "blob": "x" * blob_bytes} for i in range(60)]
        reduced, handle = await reducer.reduce({"results": rows}, None)
        assert handle is not None
        return reduced, handle

    reduced_8k, handle_8k = await _sample_for_row_size(8 * 1024)
    reduced_50k, handle_50k = await _sample_for_row_size(50 * 1024)

    for reduced, handle in ((reduced_8k, handle_8k), (reduced_50k, handle_50k)):
        assert handle.sample_rows is None
        assert reduced["sample_rows_returned"] == 0
        assert reduced["sample_note"] == (
            "Preview omitted because the selected row exceeds the byte budget."
        )


def test_fit_sample_to_budget_drops_rows_then_omits_an_oversized_single_row() -> None:
    """``_fit_sample_to_budget`` preserves rows whole or returns no preview.

    Three regimes, all bounded by the budget:

    * a sample already under budget is returned unchanged;
    * a multi-row sample over budget drops rows down toward one;
    * a single row over budget is omitted rather than changed.
    """
    # Under budget — unchanged.
    small = [{"k": "v"}, {"k": "w"}]
    assert _fit_sample_to_budget(small, 4096) == small

    # Multi-row over budget — rows drop, result fits, and retained rows are exact.
    fat_rows = [{"id": i, "blob": "x" * 2000} for i in range(5)]
    fitted = _fit_sample_to_budget(fat_rows, 4096)
    assert 1 <= len(fitted) < len(fat_rows)
    assert len(_serialize(fitted)) <= 4096

    # A single row larger than the whole budget — omitted, never mutated.
    huge = [{"id": "only", "blob": "x" * 20000}]
    assert _fit_sample_to_budget(huge, 4096) == []

    # Empty input stays empty.
    assert _fit_sample_to_budget([], 4096) == []


def test_fit_tail_sample_to_budget_retains_newest_rows_in_chronological_order() -> None:
    """A byte-bounded tail preview discards its oldest selected rows first."""
    rows = [{"seq": index, "blob": "x" * 1500} for index in range(5)]

    fitted = _fit_sample_to_budget(rows, 4096, from_tail=True)

    assert [row["seq"] for row in fitted] == [3, 4]
    assert len(_serialize(fitted)) <= 4096


# ---------------------------------------------------------------------------
# Sample ordering — head (default) vs tail (G0.19-T1 #1479)
# ---------------------------------------------------------------------------


def test_raw_sample_default_returns_head() -> None:
    """Raw sampling returns the first N captured rows without an engine.

    The order-agnostic default: a Vault key list or topology set has no
    "more recent" end, so the head sample is the right preview. Pins the
    pre-#1479 behaviour so the tail path is strictly additive.
    """
    rows = [{"seq": index, "line": f"line-{index}"} for index in range(20)]
    sample = _sample_from_raw(rows, 5)

    assert [row["seq"] for row in sample] == [0, 1, 2, 3, 4]


def test_raw_sample_from_tail_returns_most_recent_in_chronological_order() -> None:
    """Raw tail sampling returns the last N rows in captured order.

    The #1479 fix: a ``k8s.logs(tail=500)`` reduce must preview the
    most-recent lines (the bottom of the window), not the oldest five
    (health-probe noise). The slice is the tail of the collection,
    re-sorted ascending so it reads like the bottom of a ``kubectl logs``
    window rather than reversed.
    """
    rows = [{"seq": index, "line": f"line-{index}"} for index in range(20)]
    sample = _sample_from_raw(rows, 5, from_tail=True)

    # The five most-recent rows (16..19 plus 15), in chronological order.
    assert [row["seq"] for row in sample] == [15, 16, 17, 18, 19]


def test_raw_sample_zero_size_returns_empty_in_both_modes() -> None:
    """``sample_size <= 0`` short-circuits to ``[]`` regardless of tail mode."""
    rows = [{"seq": index} for index in range(10)]
    assert _sample_from_raw(rows, 0) == []
    assert _sample_from_raw(rows, 0, from_tail=True) == []


def test_sample_from_tail_resolves_only_the_tail_ordering() -> None:
    """``_sample_from_tail`` is True only for ``{"sample": "tail"}``.

    Every other shape — no context, no hint, a non-dict value, a dict
    without ``sample``, or a different ``sample`` value — resolves to the
    head-first default. The hint is purely additive.
    """
    assert _sample_from_tail({"result_ordering": {"sample": "tail"}}) is True

    assert _sample_from_tail(None) is False
    assert _sample_from_tail({}) is False
    assert _sample_from_tail({"result_ordering": None}) is False
    assert _sample_from_tail({"result_ordering": {"sample": "head"}}) is False
    assert _sample_from_tail({"result_ordering": {}}) is False
    # Malformed (non-dict) value must not raise — falls back to head.
    assert _sample_from_tail({"op_id": "x", "result_ordering": "tail"}) is False


async def test_reduce_tail_op_samples_most_recent_lines() -> None:
    """A tail-ordered op's reduce surfaces the most-recent rows inline.

    The agent-facing acceptance path for a ``k8s.logs``-shaped response:
    the reducer materializes the >threshold ``lines`` collection and the
    inline ``sample`` carries the **most-recent** lines (the requested
    tail) rather than the oldest. This is the inline "obtain the requested
    tail" reachability the #1479 DoD requires for log-shaped ops.
    """
    reducer = JsonFluxReducer(sample_size=5)
    # Oldest-first, like k8s.logs ``lines``: line-0 is the oldest.
    lines = [f"line-{i:03d}" for i in range(495)]
    payload = {"lines": lines}
    context = {"op_id": "k8s.logs", "result_ordering": {"sample": "tail"}}

    reduced, handle = await reducer.reduce(payload, None, context)

    assert handle is not None
    assert handle.total_rows == 495
    # The inline sample lives once on ``handle.sample_rows`` (#134) and is
    # the five MOST-RECENT lines, chronological.
    assert handle.sample_rows is not None
    sample_values = [dict(row)["value"] for row in handle.sample_rows]
    assert sample_values == [
        "line-490",
        "line-491",
        "line-492",
        "line-493",
        "line-494",
    ]
    # The summary reports the preview count, not a duplicate copy.
    assert "sample" not in reduced
    assert reduced["sample_rows_returned"] == len(handle.sample_rows)


async def test_reduce_without_ordering_hint_keeps_oldest_first_sample() -> None:
    """No ``result_ordering`` hint → the sample stays head-first (oldest).

    Backwards-compat guard: an op that never declared the hint behaves
    exactly as it did before #1479 — the first N rows of the collection.
    """
    reducer = JsonFluxReducer(sample_size=5)
    lines = [f"line-{i:03d}" for i in range(495)]
    payload = {"lines": lines}

    _reduced, handle = await reducer.reduce(payload, None, {"op_id": "k8s.logs"})

    assert handle is not None
    assert handle.sample_rows is not None
    sample_values = [dict(row)["value"] for row in handle.sample_rows]
    assert sample_values == [
        "line-000",
        "line-001",
        "line-002",
        "line-003",
        "line-004",
    ]


async def test_reduce_keeps_oversized_string_shaped_payload_as_document() -> None:
    """An oversized string-shaped op output becomes a document handle (#3633).

    ``k8s.exec`` returns ``{stdout: str, stderr: str, exit_code, ...}`` — no
    list-shaped collection. Before #3633 a 200 KB ``stdout`` shipped inline
    with ``handle is None``. Now the whole payload is kept as a document
    record: the small scalars stay inline, the big string is named in the
    outline and read back with ``query={"path": "/stdout"}``. It is still
    never treated as a list (no ``source_key``, no row sample).
    """
    reducer = JsonFluxReducer(row_threshold=0)  # force-reduce any collection
    payload = {
        "stdout": "x" * 200_000,
        "stderr": "",
        "exit_code": 0,
        "timed_out": False,
        "truncated": False,
    }

    reduced, handle = await reducer.reduce(payload, None, {"op_id": "k8s.exec"})

    assert handle is not None
    assert handle.sample_rows is None
    assert "source_key" not in reduced
    assert reduced["result_record"] == "document"
    assert reduced["exit_code"] == 0
    assert reduced["timed_out"] is False
    assert reduced["stderr"] == ""
    assert "stdout" not in reduced, "the 200 KB string must not ride inline"
    assert reduced["omitted_scalar_count"] == 1
    assert reduced["top_level_fields"]["stdout"] == "string (200000 chars)"


async def test_reduce_result_document_always_stores_a_small_payload() -> None:
    """``result_document: {always: true}`` keeps even a small payload as a document.

    The migration inventory reads register the hint: other operations load
    the inventory by its handle, so a one-record inventory needs one too.
    Without the hint the same payload passes through inline, and its single
    list would make it a rows record.
    """
    store = ResultHandleStore(_ResultStoreRedis())  # type: ignore[arg-type]
    reducer = JsonFluxReducer(store=store)
    payload = {"schema_version": "1", "records": [{"source_id": "a:1"}], "counts": {"server": 1}}
    context = {
        "op_id": "vmware.migration.inventory",
        "tenant_id": str(uuid.uuid4()),
        "operator_sub": "operator:fixture",
    }

    plain, no_handle = await reducer.reduce(payload, None, context)
    reduced, handle = await reducer.reduce(
        payload, None, {**context, "result_document": {"always": True}}
    )

    assert (plain, no_handle) == (payload, None)
    assert handle is not None
    assert reduced["result_record"] == "document"
    assert reduced["schema_version"] == "1"
    assert handle.fetch_more.drill_in.available is True
    stored = await store.fetch_document(
        tenant_id=uuid.UUID(context["tenant_id"]),
        operator_sub=context["operator_sub"],
        handle_id=handle.handle_id,
    )
    assert stored is not None
    assert stored.document == payload


async def test_reduce_result_document_hint_malformed_or_false_keeps_the_size_rule() -> None:
    reducer = JsonFluxReducer()
    payload = {"schema_version": "1", "records": [{"source_id": "a:1"}]}
    base = {"op_id": "vmware.migration.inventory"}

    for hint in ({"always": False}, {"always": "yes"}, "always", {}):
        reduced, handle = await reducer.reduce(payload, None, {**base, "result_document": hint})
        assert (reduced, handle) == (payload, None), hint


async def test_reduce_result_document_small_payload_passes_through_when_not_stored() -> None:
    """Without a tenant in the context nothing is stored; a small payload still arrives whole."""
    reducer = JsonFluxReducer()
    payload = {"schema_version": "1", "records": []}

    reduced, handle = await reducer.reduce(
        payload, None, {"op_id": "vmware.migration.inventory", "result_document": {"always": True}}
    )

    assert (reduced, handle) == (payload, None)


async def test_reduce_rows_summary_stays_under_threshold_with_large_scalar_siblings() -> None:
    """A list plus many big scalar siblings: the summary stays small (#3633).

    The default scalar copy has a total budget and a per-value cap, so the
    inline summary can never grow past the 4 KB threshold that caused the
    reduction. Values that do not fit are counted, not copied.
    """
    reducer = JsonFluxReducer(sample_size=5)
    payload: dict[str, Any] = {f"note_{i}": "n" * 240 for i in range(32)}
    payload["big"] = "b" * 5_000
    payload["items"] = [{"id": i} for i in range(60)]

    reduced, handle = await reducer.reduce(payload, None, {"op_id": "k8s.pod.list"})

    assert handle is not None
    assert reduced["source_key"] == "items"
    assert "big" not in reduced
    assert len(_serialize(reduced)) < 4096
    assert len(_serialize(reduced)) < len(_serialize(payload))
    kept = [key for key in reduced if key.startswith("note_")]
    assert kept, "small scalars still ride inline"
    assert reduced["omitted_scalar_count"] == 33 - len(kept)


async def test_omitted_scalar_siblings_are_stored_with_the_rows() -> None:
    """A scalar the inline budget skips is kept with the rows, not lost (#3633).

    ``stderr`` (600 bytes) beside a ``stdout`` row list is over the
    per-value cap, so it is counted under ``omitted_scalar_count`` and left
    out of the summary. The spill stores it next to the rows and the store
    serves it back through ``fetch_document``, the same read a document
    handle uses. The drill-in rationale names that read. The rows are still
    paged as before.
    """
    store = ResultHandleStore(_ResultStoreRedis())  # type: ignore[arg-type]
    reducer = JsonFluxReducer(sample_size=5, store=store, max_spill_rows=10000)
    stderr = "e" * 600
    payload = {
        "stdout": [{"line": f"out-{i}"} for i in range(60)],
        "stderr": stderr,
        "exit_code": 1,
    }
    tenant_id = uuid.UUID("00000000-0000-0000-0000-00000000a0a0")
    context = {"op_id": "k8s.exec", "operator_sub": "op-a", "tenant_id": str(tenant_id)}

    reduced, handle = await reducer.reduce(payload, None, context)

    assert handle is not None
    assert reduced["source_key"] == "stdout"
    assert reduced["exit_code"] == 1
    assert "stderr" not in reduced
    assert reduced["omitted_scalar_count"] == 1
    rationale = handle.fetch_more.drill_in.rationale
    assert "1 top-level field(s) did not fit the inline summary" in rationale
    assert '"path": "/<field name>"' in rationale
    stored = await store.fetch_document(
        tenant_id=tenant_id, operator_sub="op-a", handle_id=handle.handle_id
    )
    assert stored is not None
    assert stored.document == {"stderr": stderr}
    window = await store.fetch_window(
        tenant_id=tenant_id, operator_sub="op-a", handle_id=handle.handle_id, offset=0, limit=100
    )
    assert window is not None
    assert len(window.rows) == 60


async def test_rows_handle_without_omitted_scalars_stores_no_document() -> None:
    """When every scalar fits inline, the rows record carries no document."""
    store = _FakeStore()
    reducer = JsonFluxReducer(sample_size=5, store=store, max_spill_rows=10000)
    payload = {"items": [{"i": i} for i in range(60)], "name": "small"}
    context = {
        "op_id": "example.list",
        "operator_sub": "op-a",
        "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
    }

    reduced, handle = await reducer.reduce(payload, None, context)

    assert handle is not None
    assert reduced["name"] == "small"
    assert "omitted_scalar_count" not in reduced
    assert store.spills[0]["document"] is None
    assert "did not fit the inline summary" not in handle.fetch_more.drill_in.rationale


async def test_reduce_scalar_hint_is_kept_outside_the_default_budget() -> None:
    """A ``result_scalars`` hint keeps a value the default rule would skip."""
    reducer = JsonFluxReducer(sample_size=5)
    payload = _validation_payload(60)
    payload["description"] = "d" * 2_000
    context = {"op_id": "installer.sddc.spec.validate", "result_scalars": {"keys": ["description"]}}

    reduced, handle = await reducer.reduce(payload, None, context)

    assert handle is not None
    assert reduced["description"] == payload["description"]
    assert reduced["executionStatus"] == "COMPLETED"
    assert "omitted_scalar_count" not in reduced


async def test_reduce_leaves_small_string_shaped_payload_untouched() -> None:
    """A string-shaped payload under the byte threshold still passes through."""
    reducer = JsonFluxReducer(row_threshold=0)
    payload = {"stdout": "ok", "stderr": "", "exit_code": 0}

    reduced, handle = await reducer.reduce(payload, None, {"op_id": "k8s.exec"})

    assert handle is None
    assert reduced is payload


# ---------------------------------------------------------------------------
# Preserved scalar siblings — the ``result_scalars`` hint (#3084)
# ---------------------------------------------------------------------------


def _validation_payload(check_count: int) -> dict[str, Any]:
    """A VCF Installer ``Validation``-shaped payload (#3084's live shape).

    Field names pinned by the vendored ``vcf-installer-9.1`` OpenAPI
    (``components.schemas.Validation``): four scalar siblings next to the
    set-shaped ``validationChecks[]`` the reducer materializes.
    """
    return {
        "id": "b2f5c0de-9a11-4c37-8f7e-3d2f6c1a9e55",
        "description": "SDDC specification validation",
        "executionStatus": "COMPLETED",
        "resultStatus": "SUCCEEDED",
        "validationChecks": [
            {"description": f"check-{i}", "resultStatus": "SUCCEEDED"} for i in range(check_count)
        ],
    }


_VALIDATION_SCALARS_CONTEXT: dict[str, Any] = {
    "op_id": "installer.sddc.spec.validate",
    "result_scalars": {"keys": ["id", "description", "executionStatus", "resultStatus"]},
}


async def test_reduce_preserves_hinted_scalars_alongside_reduction() -> None:
    """Hinted scalar siblings survive on the summary; the checks still reduce.

    #3084 acceptance: the live defect was a governed ``spec.validate``
    whose ``result`` carried *only* the reduction bookkeeping — the
    validation ``id`` needed to drive ``installer.sddc.validation.status``
    was swallowed, so the submit → poll loop was undrivable through MEHO
    alone. With the hint, the poll-relevant scalars ride the summary while
    the set-shaped ``validationChecks`` keeps the full reduction + handle
    drill-in contract.
    """
    reducer = JsonFluxReducer(sample_size=5)
    payload = _validation_payload(60)

    reduced, handle = await reducer.reduce(payload, None, dict(_VALIDATION_SCALARS_CONTEXT))

    # The reduction itself is unchanged: handle minted, checks not inline.
    assert handle is not None, "60 checks are over the 50-row threshold; expected a handle"
    assert handle.total_rows == 60
    assert "validationChecks" not in reduced

    # The hinted scalars are top-level on the summary.
    assert reduced["id"] == payload["id"]
    assert reduced["description"] == payload["description"]
    assert reduced["executionStatus"] == "COMPLETED"
    assert reduced["resultStatus"] == "SUCCEEDED"

    # The reducer-owned bookkeeping is intact next to them.
    assert reduced["row_count"] == 60
    assert reduced["total"] == 60
    assert reduced["source_key"] == "validationChecks"
    assert reduced["sample_rows_returned"] == len(handle.sample_rows or ())


async def test_reduce_without_scalar_hint_keeps_scalar_siblings_by_default() -> None:
    """No hint → the payload's scalar siblings still ride the summary (#3633).

    The default scalar-sibling rule (#3549): a non-credential op that never
    declared ``result_scalars`` keeps its top-level scalars next to the
    reduction bookkeeping. The collection itself is not copied.
    """
    reducer = JsonFluxReducer(sample_size=5)
    payload = _validation_payload(60)

    reduced, handle = await reducer.reduce(payload, None, {"op_id": "installer.sddc.spec.validate"})

    assert handle is not None
    assert set(reduced) == {
        "row_count",
        "total",
        "sample_rows_returned",
        "sample_bytes",
        "source_key",
        "id",
        "description",
        "executionStatus",
        "resultStatus",
    }
    assert "validationChecks" not in reduced


async def test_reduce_scalar_hint_skips_reserved_non_scalar_and_absent_keys() -> None:
    """Reserved / non-scalar / absent / collection keys never reach the summary.

    * ``total`` collides with reducer bookkeeping — the reduction contract
      wins (the vendor value is dropped with a warning).
    * ``additionalProperties`` is a nested object — the scalar hint skips it;
      the parts rule (#5139) keeps it whole instead.
    * ``missing`` is absent from the payload — a poll-shape variance, not
      an error.
    * ``validationChecks`` is the collection itself — already represented
      as ``source_key``.
    * a ``None``-valued scalar is preserved as ``None`` (shape stability).
    """
    reducer = JsonFluxReducer(sample_size=5)
    payload = _validation_payload(60)
    payload["total"] = "vendor-total"
    payload["additionalProperties"] = {"nested": "object"}
    payload["resultStatus"] = None
    context = {
        "op_id": "installer.sddc.spec.validate",
        "result_scalars": {
            "keys": [
                "id",
                "resultStatus",
                "total",
                "additionalProperties",
                "missing",
                "validationChecks",
            ]
        },
    }

    reduced, handle = await reducer.reduce(payload, None, context)

    assert handle is not None
    assert reduced["id"] == payload["id"]
    assert reduced["resultStatus"] is None
    assert reduced["total"] == 60, "reducer bookkeeping must win over a colliding vendor field"
    assert reduced["additionalProperties"] == {"nested": "object"}
    assert "missing" not in reduced
    assert "validationChecks" not in reduced


async def test_reduce_scalar_hint_malformed_is_ignored() -> None:
    """A malformed hint never raises and never leaks keys — bookkeeping only.

    Matches the never-raise discipline of the sibling ``pagination_hint`` /
    ``result_ordering`` paths: a connector author shipping a broken hint
    must not break the operator's read at runtime. A credential-class op is
    used so the default scalar rule (#3633) cannot add keys of its own.
    """
    reducer = JsonFluxReducer(sample_size=5)
    bookkeeping_keys = {"row_count", "total", "sample_rows_returned", "sample_bytes", "source_key"}

    for bad_hint in (
        "id,executionStatus",  # non-dict hint
        {"keys": "id"},  # keys not a list
        {"keys": ["id", 42]},  # keys not all strings
        {},  # no keys slot at all
    ):
        payload = _validation_payload(60)
        context: dict[str, Any] = {"op_id": "vault.kv.list", "result_scalars": bad_hint}
        reduced, handle = await reducer.reduce(payload, None, context)
        assert handle is not None
        assert set(reduced) == bookkeeping_keys, f"hint {bad_hint!r} must be ignored wholesale"


def test_preserved_scalars_noop_on_bare_list_payload_and_absent_hint() -> None:
    """A bare-list payload has no scalar siblings; no hint means no scalars."""
    hint_context = {"result_scalars": {"keys": ["id"]}}

    assert _preserved_scalars([{"id": "row"}] * 3, None, hint_context) == ({}, {})
    assert _preserved_scalars({"id": "x", "rows": []}, "rows", None) == ({}, {})
    assert _preserved_scalars({"id": "x", "rows": []}, "rows", {}) == ({}, {})


async def test_reduce_keeps_bounded_object_identity_and_spills_full_pem() -> None:
    """A PEM-heavy certificate chain reduces while leaf identity stays usable.

    The 4 KiB byte threshold, rather than row count, triggers reduction for
    the small presented chain. The inline result retains only the registered
    verdict and leaf identity; the full leaf PEM remains in the persisted
    handle rows for a later ``result_query`` retrieval.
    """
    leaf = {
        "subject": "CN=appliance.example.test",
        "san": ["appliance.example.test", "10.0.0.8"],
        "fingerprint_sha256": "a" * 64,
        "pem": "-----BEGIN CERTIFICATE-----\n" + "L" * 2600,
    }
    issuer = {
        "subject": "CN=Example Issuer",
        "san": [],
        "fingerprint_sha256": "b" * 64,
        "pem": "-----BEGIN CERTIFICATE-----\n" + "I" * 2600,
    }
    payload = {
        "handshake": True,
        "reason": None,
        "days_to_expiry": 24.5,
        "hostname_match": True,
        "chain_complete": False,
        "chain": [leaf, issuer],
        "leaf": leaf,
    }
    store = _FakeStore()
    context = {
        "op_id": "net.tls_inspect",
        "operator_sub": "op-a",
        "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
        "result_scalars": {
            "keys": [
                "handshake",
                "reason",
                "days_to_expiry",
                "hostname_match",
                "chain_complete",
            ]
        },
        "result_objects": {"objects": {"leaf": ["subject", "san", "fingerprint_sha256"]}},
    }

    reduced, handle = await JsonFluxReducer(store=store, max_spill_rows=100).reduce(
        payload, None, context
    )

    assert handle is not None
    assert reduced["handshake"] is True
    assert reduced["reason"] is None
    assert reduced["days_to_expiry"] == 24.5
    assert reduced["hostname_match"] is True
    assert reduced["chain_complete"] is False
    assert reduced["leaf"] == {
        "subject": leaf["subject"],
        "san": leaf["san"],
        "fingerprint_sha256": leaf["fingerprint_sha256"],
    }
    assert "pem" not in reduced["leaf"]
    assert "chain" not in reduced
    assert store.spills[0]["rows"][0]["pem"] == leaf["pem"]


async def test_single_small_certificate_payload_remains_inline() -> None:
    """A single certificate below 4 KiB is returned unchanged without a handle."""
    leaf = {
        "subject": "CN=appliance.example.test",
        "san": ["appliance.example.test"],
        "fingerprint_sha256": "a" * 64,
        "pem": "-----BEGIN CERTIFICATE-----\nsmall\n-----END CERTIFICATE-----",
    }
    payload = {"handshake": True, "chain": [leaf], "leaf": leaf}

    _reduced, handle = await JsonFluxReducer().reduce(payload, None)

    assert handle is None
    assert _reduced is payload
    assert _reduced["leaf"]["pem"] == leaf["pem"]


async def test_reduce_uses_no_query_engine_for_catalog_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A reducer handle derives from captured JSON without constructing DuckDB."""

    def fail_query_engine() -> None:
        raise AssertionError("the reducer must not construct QueryEngine")

    monkeypatch.setattr(query_engine, "QueryEngine", fail_query_engine)
    large_integer = 2**53 + 1
    rows = [
        {"truth": False, "shape": {"nested": "object"}, "number": large_integer},
        {"truth": "false", "shape": ["list"], "number": 1.5},
        {"truth": False, "shape": "scalar", "number": large_integer},
    ]
    reducer = JsonFluxReducer(row_threshold=0, sample_size=3, sample_byte_budget=4096)
    reduced, handle = await reducer.reduce({"results": rows}, None)

    assert handle is not None
    properties = handle.schema_["items"]["properties"]
    assert properties["truth"]["type"] == ["boolean", "string"]
    assert properties["shape"]["type"] == ["string", "array", "object"]
    assert properties["number"]["type"] == ["integer", "number"]
    assert handle.sample_rows is not None
    assert [dict(row) for row in handle.sample_rows] == rows
    assert reduced["sample_rows_returned"] == 3


async def test_reduce_late_field_and_final_field_catalog_is_permutation_stable() -> None:
    """All retained rows, including final-row keys, define the handle schema."""
    rows = [{"stable": index} for index in range(201)]
    rows.extend([{"stable": 201, "late": "row-201"}, {"stable": 202, "final": True}])
    reducer = JsonFluxReducer(row_threshold=0, sample_byte_budget=4096)

    _reduced, handle = await reducer.reduce({"results": rows}, None)
    _permuted_reduced, permuted_handle = await reducer.reduce(
        {"results": list(reversed(rows))}, None
    )

    assert handle is not None and permuted_handle is not None
    properties = handle.schema_["items"]["properties"]
    assert list(properties) == ["final", "late", "stable"]
    assert set(properties) == {"final", "late", "stable"}
    assert handle.schema_ == permuted_handle.schema_


async def test_reduce_coercion_preserves_raw_preview_values_and_kinds() -> None:
    """Schema and preview retain JSON kinds that Arrow conversion used to alter."""
    large_integer = 2**53 + 1
    rows = [
        {"truth": False, "value": {"kind": "object"}, "number": large_integer},
        {"truth": "false", "value": ["list"], "number": 1.5},
        {"truth": False, "value": "scalar", "number": large_integer},
    ]

    _reduced, handle = await JsonFluxReducer(
        row_threshold=0, sample_size=3, sample_byte_budget=4096
    ).reduce({"results": rows}, None)

    assert handle is not None and handle.sample_rows is not None
    assert [dict(row) for row in handle.sample_rows] == rows
    properties = handle.schema_["items"]["properties"]
    assert properties["truth"]["type"] == ["boolean", "string"]
    assert properties["value"]["type"] == ["string", "array", "object"]
    assert properties["number"]["type"] == ["integer", "number"]


async def test_admission_rejection_does_not_serialize_or_spill_raw_graph(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rejected collection returns an honest unprofiled no-spill handle."""

    def fail_serialize(value: object) -> bytes:
        raise AssertionError(f"rejected value was serialized: {type(value).__name__}")

    monkeypatch.setattr(reducer_module, "_serialize", fail_serialize)

    class _ThrowingStore:
        async def spill(self, **_: object) -> SpillResult:
            raise AssertionError("rejected graph reached spill")

    guard = AdmissionGuard(max_decoded_bytes=1024, max_depth=2, max_nodes=100)
    reducer = JsonFluxReducer(
        admission_guard=guard,
        sample_byte_budget=4096,
        store=_ThrowingStore(),  # type: ignore[arg-type]
    )
    deep: dict[str, object] = {"leaf": "value"}
    for index in range(3):
        deep = {f"level-{index}": deep}

    reduced, handle = await reducer.reduce(
        {"results": [deep]},
        None,
        context={
            "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
            "operator_sub": "admission-test",
        },
    )

    assert handle is not None
    assert handle.total_rows == 1
    assert handle.sample_rows is None
    assert handle.fetch_more.drill_in.reason == "admission_limit_exceeded"
    assert handle.schema_["items"]["properties"] == {}
    assert reduced["status"] == "unprofiled"
    assert reduced["reason"] == "admission_limit_exceeded"


async def test_admission_rejects_unencodable_huge_integer_before_serialization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An active Python decimal cap cannot be reached through `_serialize`."""

    def fail_serialize(value: object) -> bytes:
        raise AssertionError(f"unencodable integer reached serialization: {type(value).__name__}")

    monkeypatch.setattr(result_catalog_module.sys, "get_int_max_str_digits", lambda: 4300)
    monkeypatch.setattr(reducer_module, "_serialize", fail_serialize)
    reduced, handle = await JsonFluxReducer(sample_byte_budget=4096).reduce(
        {"results": [{"value": 1 << 15_000}]}, None
    )

    assert handle is not None
    assert handle.fetch_more.drill_in.reason == "admission_limit_exceeded"
    assert reduced["status"] == "unprofiled"


async def test_admission_guard_uses_configured_settings_limits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reducer-created guards read the configured work limits before reduction."""

    class _Settings:
        result_reduction_max_decoded_bytes = 67_108_864
        result_reduction_max_depth = 64
        result_reduction_max_nodes = 1

    monkeypatch.setattr(reducer_module, "get_settings", lambda: _Settings())
    reduced, handle = await JsonFluxReducer(sample_byte_budget=4096).reduce(
        {"results": [{"ok": 1}]}, None
    )

    assert handle is not None
    assert handle.fetch_more.drill_in.reason == "admission_limit_exceeded"
    assert reduced["reason"] == "admission_limit_exceeded"


async def test_admission_fallback_envelope_is_bounded_without_raw_values() -> None:
    """A normal JSON encoder sees only bounded fallback metadata, never input rows."""
    deep: dict[str, object] = {"leaf": "x" * 10_000}
    for index in range(3):
        deep = {f"level-{index}": deep}

    reduced, handle = await JsonFluxReducer(
        admission_guard=AdmissionGuard(max_decoded_bytes=128, max_depth=2, max_nodes=100),
        sample_byte_budget=4096,
    ).reduce({"results": [deep]}, None)

    assert handle is not None
    encoded = json.dumps({"result": reduced, "handle": handle.model_dump(mode="json")}).encode()
    assert len(encoded) < 2048
    assert b"level-" not in encoded
    assert b"x" * 100 not in encoded


@pytest.mark.parametrize("levels", [30, 61], ids=["depth-33", "depth-64"])
async def test_admission_depth_through_64_reduces_without_analyzer(
    levels: int,
) -> None:
    """Captured rows at depths 33 through 64 do not use Analyzer's depth-32 cap."""
    nested: object = None
    for _ in range(levels):
        nested = [nested]

    _reduced, handle = await JsonFluxReducer(row_threshold=0, sample_byte_budget=4096).reduce(
        {"results": [{"nested": nested}]}, None
    )

    assert handle is not None
    assert handle.schema_["items"]["properties"]["nested"]["type"] == "array"


async def test_admission_depth_65_returns_bounded_unprofiled_handle() -> None:
    """The first level above the default work limit follows the no-spill branch."""
    nested: object = None
    for _ in range(62):
        nested = [nested]

    reduced, handle = await JsonFluxReducer(sample_byte_budget=4096).reduce(
        {"results": [{"nested": nested}]}, None
    )

    assert handle is not None
    assert handle.fetch_more.drill_in.reason == "admission_limit_exceeded"
    assert reduced["status"] == "unprofiled"


@pytest.mark.parametrize("sibling", ["☃" * 1000, None], ids=["unicode", "cycle"])
async def test_admission_rejection_bounds_the_entire_detected_payload(
    sibling: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Envelope siblings cannot bypass the pre-threshold admission walk."""

    def fail_serialize(value: object) -> bytes:
        raise AssertionError(f"rejected value was serialized: {type(value).__name__}")

    monkeypatch.setattr(reducer_module, "_serialize", fail_serialize)
    payload: dict[str, object] = {"results": [{"ok": 1}]}
    if sibling is None:
        cycle: list[object] = []
        cycle.append(cycle)
        payload["metadata"] = cycle
    else:
        payload["metadata"] = sibling

    reduced, handle = await JsonFluxReducer(
        admission_guard=AdmissionGuard(max_decoded_bytes=128, max_depth=64, max_nodes=100),
        sample_byte_budget=4096,
    ).reduce(payload, None)

    assert handle is not None
    assert handle.total_rows == 1
    assert handle.sample_rows is None
    assert handle.fetch_more.drill_in.reason == "admission_limit_exceeded"
    assert reduced["status"] == "unprofiled"


def test_preserved_objects_rejects_nested_values_and_obeys_byte_budget() -> None:
    """Generic object projection cannot copy an arbitrary nested envelope."""
    payload = {
        "leaf": {"subject": "CN=ok", "nested": {"unbounded": "object"}, "san": ["x" * 2000]},
        "chain": [],
    }
    context = {"result_objects": {"objects": {"leaf": ["subject", "nested", "san"]}}}

    preserved = _preserved_objects(payload, "chain", context)
    assert preserved["leaf"]["subject"] == "CN=ok"
    assert preserved["leaf"]["san"] == ["x" * 1024]
    assert preserved["result_object_truncations"] == {"leaf": ["san"]}


def test_preserved_objects_keeps_a_short_list_of_flat_objects() -> None:
    """A VM question's ``choices`` (flat scalar objects) rides inline; deeper nesting does not."""
    payload = {
        "question": {
            "id": "_vmx1",
            "choices": [{"key": "0", "label": "Yes"}, {"key": "1", "label": "No"}],
            "deep": [{"key": "0", "detail": {"nested": True}}],
        },
        "running_tasks": [],
    }
    context = {"result_objects": {"objects": {"question": ["id", "choices", "deep"]}}}

    preserved = _preserved_objects(payload, "running_tasks", context)
    assert preserved == {
        "question": {
            "id": "_vmx1",
            "choices": [{"key": "0", "label": "Yes"}, {"key": "1", "label": "No"}],
        }
    }


def test_preserved_objects_cuts_a_long_list_of_flat_objects_and_says_so() -> None:
    payload = {
        "question": {"choices": [{"key": str(i), "label": "x" * 100} for i in range(40)]},
        "running_tasks": [],
    }
    context = {"result_objects": {"objects": {"question": ["choices"]}}}

    preserved = _preserved_objects(payload, "running_tasks", context)
    kept = preserved["question"]["choices"]
    assert 0 < len(kept) < 40
    assert kept[0] == {"key": "0", "label": "x" * 100}
    assert preserved["result_object_truncations"] == {"question": ["choices"]}
    assert preserved["result_object_note"] == (
        "question.choices was cut to fit inline, and the whole object could not be kept "
        "with the rows, so it is not retrievable from this handle."
    )


async def test_hinted_objects_are_stored_whole_with_the_rows() -> None:
    """A ``result_objects`` object is kept complete in the handle (#4841).

    The inline projection is bounded, so a question with many long choices
    comes back cut (``result_object_truncations``). The whole object is
    stored with the rows, like an omitted scalar (#3633), and the summary's
    ``result_object_note`` names the ``path`` read that returns it. The
    read goes through the real store code, over an in-memory Valkey double.
    """
    from meho_backplane.jsonflux.query.json_pointer import (
        parse_json_pointer,
        resolve_json_pointer,
    )

    store = ResultHandleStore(_ResultStoreRedis())  # type: ignore[arg-type]
    reducer = JsonFluxReducer(sample_size=5, store=store, max_spill_rows=10000)
    question = {
        "id": "_vmx1",
        "text": "Disconnect anyway?",
        "choices": [
            {"key": str(i), "label": f"choice {i}", "summary": "s" * 100} for i in range(40)
        ],
    }
    payload = {
        "vm": "vm-42",
        "question": question,
        "running_tasks": [{"task": f"task-{i}", "state": "running"} for i in range(60)],
    }
    tenant_id = uuid.UUID("00000000-0000-0000-0000-00000000a0a0")
    context = {
        "op_id": "vmware.vm.question.get",
        "operator_sub": "op-a",
        "tenant_id": str(tenant_id),
        "result_objects": {"objects": {"question": ["id", "text", "choices"]}},
    }

    reduced, handle = await reducer.reduce(payload, None, context)

    assert handle is not None
    assert reduced["source_key"] == "running_tasks"
    assert reduced["question"]["id"] == "_vmx1"
    assert 0 < len(reduced["question"]["choices"]) < 40
    assert reduced["result_object_truncations"] == {"question": ["choices"]}
    assert reduced["result_object_note"] == (
        "question.choices was cut to fit inline. The whole object is kept with the rows: "
        'read it with result_query, query={"path": "/question"}.'
    )
    assert "omitted_scalar_count" not in reduced, "the object is not an omitted scalar"
    stored = await store.fetch_document(
        tenant_id=tenant_id, operator_sub="op-a", handle_id=handle.handle_id
    )
    assert stored is not None
    assert stored.document == {"question": question}
    choices = resolve_json_pointer(stored.document, parse_json_pointer("/question/choices"))
    assert choices == question["choices"]
    assert resolve_json_pointer(stored.document, parse_json_pointer("/question/choices/39")) == {
        "key": "39",
        "label": "choice 39",
        "summary": "s" * 100,
    }
    window = await store.fetch_window(
        tenant_id=tenant_id, operator_sub="op-a", handle_id=handle.handle_id, offset=0, limit=100
    )
    assert window is not None
    assert len(window.rows) == 60


async def test_hinted_object_note_says_when_the_store_kept_no_copy() -> None:
    """When the store drops the kept fields, the note must not advertise a read that fails."""

    class _RowsOnlyStore(_FakeStore):
        async def spill(self, **kwargs: Any) -> SpillResult:
            result = await super().spill(**kwargs)
            return SpillResult(stored_rows=result.stored_rows, document_stored=False)

    store = _RowsOnlyStore()
    reducer = JsonFluxReducer(sample_size=5, store=store, max_spill_rows=10000)
    payload = {
        "question": {"choices": [{"key": str(i), "label": "x" * 100} for i in range(40)]},
        "running_tasks": [{"task": f"task-{i}"} for i in range(60)],
    }
    context = {
        "op_id": "vmware.vm.question.get",
        "operator_sub": "op-a",
        "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
        "result_objects": {"objects": {"question": ["choices"]}},
    }

    reduced, handle = await reducer.reduce(payload, None, context)

    assert handle is not None
    assert store.spills[0]["document"] == {"question": payload["question"]}
    assert reduced["result_object_truncations"] == {"question": ["choices"]}
    assert "not retrievable from this handle" in reduced["result_object_note"]
    assert "result_query" not in reduced["result_object_note"]


def test_preserved_objects_keeps_normal_leaf_identity_and_marks_huge_values() -> None:
    """Normal 1 KiB SANs stay verbatim; exceptional values remain recoverable."""
    normal_san = "dns:" + "a" * 990
    huge_san = "dns:" + "b" * 5000
    context = {"result_objects": {"objects": {"leaf": ["subject", "san", "fingerprint_sha256"]}}}
    normal = _preserved_objects(
        {
            "leaf": {"subject": "CN=normal", "san": [normal_san], "fingerprint_sha256": "f" * 64},
            "chain": [],
        },
        "chain",
        context,
    )
    assert normal["leaf"] == {
        "subject": "CN=normal",
        "san": [normal_san],
        "fingerprint_sha256": "f" * 64,
    }
    assert "result_object_truncations" not in normal
    huge = _preserved_objects(
        {
            "leaf": {"subject": "CN=huge", "san": [huge_san], "fingerprint_sha256": "f" * 64},
            "chain": [],
        },
        "chain",
        context,
    )
    assert huge["leaf"]["san"] == [huge_san[:1024]]
    assert huge["result_object_truncations"] == {"leaf": ["san"]}


def test_preserved_objects_bounds_a_long_san_list_without_silent_drop() -> None:
    san = [f"dns-{index}-" + "x" * 245 for index in range(16)]
    preserved = _preserved_objects(
        {"leaf": {"subject": "CN=normal", "san": san, "fingerprint_sha256": "f" * 64}, "chain": []},
        "chain",
        {"result_objects": {"objects": {"leaf": ["subject", "san", "fingerprint_sha256"]}}},
    )
    assert preserved["leaf"]["subject"] == "CN=normal"
    assert preserved["leaf"]["fingerprint_sha256"] == "f" * 64
    assert preserved["leaf"]["san"]
    assert preserved["result_object_truncations"] == {"leaf": ["san"]}


# ---------------------------------------------------------------------------
# Dispatcher integration — broken reducer → unavailable delivery
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires for the dispatch test."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    """Reset dispatcher caches + connector registry around every test."""
    reset_dispatcher_caches()
    clear_registry()
    yield
    reset_dispatcher_caches()
    clear_registry()


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    """Deterministic embedding stub so ``register_typed_operation`` skips ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


class _NoOpVaultConnector(Connector):
    """Connector class used to satisfy resolver lookups in the dispatch test."""

    product = "vault"
    version = "1.x"
    impl_id = "vault"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(  # type: ignore[override]
        self,
        target: Any,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        raise NotImplementedError


class _BrokenReducer:
    """Reducer that always raises — exercises the dispatcher's reduce guard."""

    async def reduce(
        self,
        payload: Any,
        schema: dict[str, Any] | None = None,
        context: dict[str, Any] | None = None,
    ) -> tuple[Any, ResultHandle | None]:
        del payload, schema, context
        raise RuntimeError("simulated reducer explosion")


class _FakeFingerprint:
    """Duck-typed fingerprint the resolver reads ``version`` off of."""

    def __init__(self, version: str | None = None) -> None:
        self.version = version


class _FakeTarget:
    """Minimal target the resolver / dispatcher reads from."""

    def __init__(self, *, product: str = "vault") -> None:
        self.product = product
        self.fingerprint = _FakeFingerprint(version=None)
        self.preferred_impl_id: str | None = None
        self.id = uuid.uuid4()
        self.name = "test-target"
        self.host = "test.example.com"
        self.port = 443
        self.auth_model = "shared_service_account"


def _make_operator() -> Operator:
    """Construct an :class:`Operator` directly — no JWT round-trip."""
    return Operator(
        sub="op-test",
        name="Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=uuid.UUID("00000000-0000-0000-0000-00000000a0a0"),
        tenant_role=TenantRole.OPERATOR,
    )


async def _module_handler(
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Typed handler returning a small set-shaped payload for the reducer."""
    del target
    return {"value": [{"echo": params}]}


@pytest.fixture
async def _registered_typed_op(
    stub_embedding_service: AsyncMock,
) -> AsyncIterator[None]:
    """Register the connector + a typed op the broken-reducer test dispatches."""
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.list",
        handler=_module_handler,
        summary="List secrets.",
        description="List secrets.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    yield


async def test_reducer_exception_marks_completed_delivery_unavailable_via_dispatcher(
    _registered_typed_op: None,
) -> None:
    """A reducer failure preserves completed execution and its committed receipt.

    The reducer runs only after the handler succeeds. Its exception must not
    relabel that completed operation as ``connector_error`` or expose the
    exception text. The single audit row keeps
    ``result_status == 'ok'`` for the completed dispatch.
    """
    set_default_reducer(_BrokenReducer())
    try:
        result = await dispatch(
            operator=_make_operator(),
            connector_id="vault-1.x",
            op_id="vault.kv.list",
            target=_FakeTarget(),
            params={"path": "/secret"},
        )
    finally:
        set_default_reducer(PassThroughReducer())

    assert result.status == "ok"
    assert result.delivery == "unavailable"
    assert result.result is None
    assert result.handle is None
    assert result.error is None
    assert result.audit_id is not None
    assert "already executed" in result.extras["remediation"]
    assert "Do not re-invoke" in result.extras["remediation"]
    assert "simulated reducer explosion" not in str(result.extras)
    assert "connector_error" not in str(result.extras)

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == "vault.kv.list")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].id == result.audit_id
    assert rows[0].payload["result_status"] == "ok"


# ---------------------------------------------------------------------------
# G0.15-T8 (#1219) — fetch_more envelope + audit-row handle metadata
# ---------------------------------------------------------------------------


async def test_handle_carries_fetch_more_unavailable_branches_without_context() -> None:
    """Every reducing-response handle ships a ``fetch_more`` block.

    With no ``pagination_hint`` in the reducer context, **both** branches
    return ``available=False`` with a non-empty rationale -- the contract
    is self-documenting regardless of whether a hint exists. This pins
    the v0.7.x state where the drill-in route is deferred to v0.8/0.9
    and most ops don't yet register a ``pagination_hint``.
    """
    reducer = JsonFluxReducer()
    rows = [{"id": f"row-{i}", "label": f"item-{i}"} for i in range(60)]
    payload = {"results": rows}

    _reduced, handle = await reducer.reduce(payload, None)

    assert handle is not None
    assert isinstance(handle.fetch_more, FetchMore)
    assert isinstance(handle.fetch_more.drill_in, FetchMoreDrillIn)
    assert handle.fetch_more.drill_in.available is False
    assert handle.fetch_more.drill_in.rationale, (
        "the drill_in branch must carry a non-empty rationale explaining the workaround"
    )
    # The unavailable branch names the narrower-params workaround (G0.20-T7
    # #1507: no spill happened because there is no tenant in the bare
    # reduce context), carries the machine-readable reason (#1629), and
    # leaves the available-only fields empty.
    assert "narrower" in handle.fetch_more.drill_in.rationale.lower()
    assert handle.fetch_more.drill_in.reason == "no_tenant_context"
    assert handle.fetch_more.drill_in.mcp_tool is None
    assert handle.fetch_more.drill_in.example_call is None
    assert handle.fetch_more.drill_in.expires_at is None

    assert isinstance(handle.fetch_more.native_pagination, FetchMoreNativePagination)
    assert handle.fetch_more.native_pagination.available is False
    assert handle.fetch_more.native_pagination.params is None
    assert handle.fetch_more.native_pagination.example_next_call is None
    assert handle.fetch_more.native_pagination.rationale, (
        "native_pagination must carry a rationale when available=False"
    )


async def test_handle_fetch_more_native_pagination_populated_from_context_hint() -> None:
    """``context['pagination_hint']`` populates the ``native_pagination`` branch verbatim.

    The reducer accepts both the validated :class:`PaginationHint` and a
    plain dict shape (the dispatcher reads ``llm_instructions`` as
    primitive JSON). Both paths produce ``available=True`` with the
    hint's ``params`` + ``example_next_call`` copied through.
    """
    reducer = JsonFluxReducer()
    rows = [{"vm": f"vm-{i}", "power": "on"} for i in range(80)]
    payload = {"value": rows}
    hint_dict = {
        "params": {
            "continue_token": "Server-emitted cursor.",
            "label_selector": "k8s label selector.",
        },
        "example_next_call": {
            "tool": "call_operation",
            "args": {"op_id": "k8s.pod.list", "params": {"all_namespaces": True}},
        },
    }

    # Dict path (the dispatcher's natural shape).
    _reduced, handle = await reducer.reduce(
        payload, None, {"op_id": "k8s.pod.list", "pagination_hint": hint_dict}
    )

    assert handle is not None
    native = handle.fetch_more.native_pagination
    assert native.available is True
    assert native.params is not None and dict(native.params) == hint_dict["params"]
    assert (
        native.example_next_call is not None
        and dict(native.example_next_call) == hint_dict["example_next_call"]
    )

    # Validated-instance path (callers that wire PaginationHint themselves).
    hint = PaginationHint.model_validate(hint_dict)
    _r2, handle2 = await reducer.reduce(
        payload, None, {"op_id": "k8s.pod.list", "pagination_hint": hint}
    )
    assert handle2 is not None
    assert handle2.fetch_more.native_pagination.available is True
    assert dict(handle2.fetch_more.native_pagination.params or {}) == hint_dict["params"]


async def test_handle_fetch_more_malformed_pagination_hint_falls_back_to_unavailable() -> None:
    """A malformed ``pagination_hint`` dict does not raise; the reducer logs and falls back.

    A reduce-time exception would otherwise convert into a
    ``connector_error`` ``OperationResult`` via the dispatcher's
    ``_reduce_or_error`` guard -- failing a real read because an
    operator-facing metadata field had a typo is the wrong fail mode.
    The validation surfaces at op-registration time when a connector
    author writes the hint as a :class:`PaginationHint` literal there.
    """
    reducer = JsonFluxReducer()
    rows = [{"id": i} for i in range(60)]
    payload = {"results": rows}

    # ``params`` must be a dict; the connector author typoed.
    bad_hint = {"params": "not-a-dict", "example_next_call": {"tool": "x"}}
    _reduced, handle = await reducer.reduce(
        payload, None, {"op_id": "broken.op", "pagination_hint": bad_hint}
    )

    assert handle is not None
    native = handle.fetch_more.native_pagination
    assert native.available is False, (
        "a malformed hint must collapse to the unavailable branch -- "
        "raising would lose the user-visible read result"
    )
    assert native.rationale, "unavailable branch must still carry a rationale"


# ---------------------------------------------------------------------------
# G0.20-T7 (#1507) — spill to the read-back store + drill-in availability
# ---------------------------------------------------------------------------


class _FakeStore:
    """In-memory stand-in for :class:`ResultHandleStore` the reducer spills into.

    Records every ``spill`` call so a test can assert the full rows (not
    just the inline sample) were persisted, and serves them back through
    ``fetch_window`` so the round-trip is exercised without Valkey.
    """

    def __init__(self) -> None:
        self.spills: list[dict[str, Any]] = []
        self._rows: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._totals: dict[tuple[str, str], int] = {}

    async def spill(
        self,
        *,
        tenant_id: Any,
        operator_sub: str,
        handle_id: Any,
        op_id: str | None,
        rows: list[dict[str, Any]],
        total_rows: int,
        ttl_seconds: int,
        max_rows: int,
        document: dict[str, Any] | None = None,
    ) -> SpillResult:
        stored = rows[:max_rows]
        self.spills.append(
            {
                "tenant_id": str(tenant_id),
                "operator_sub": operator_sub,
                "handle_id": str(handle_id),
                "op_id": op_id,
                "stored_rows": len(stored),
                "total_rows": total_rows,
                "ttl_seconds": ttl_seconds,
                "rows": stored,
                "document": document,
            }
        )
        self._rows[(str(tenant_id), str(handle_id))] = stored
        self._totals[(str(tenant_id), str(handle_id))] = total_rows
        return SpillResult(stored_rows=len(stored), document_stored=document is not None)

    async def fetch_window(
        self,
        *,
        tenant_id: Any,
        operator_sub: str,
        handle_id: Any,
        offset: int,
        limit: int,
    ) -> dict[str, Any] | None:
        """Serve a spilled window back, mirroring the real store's contract.

        Returns the ``[offset : offset+limit]`` slice plus ``total_rows`` /
        ``stored_rows`` / ``truncated`` so a test can page the spilled
        handle end-to-end and confirm recovery is unaffected by the inline
        sample's byte-budgeting (#134).
        """
        key = (str(tenant_id), str(handle_id))
        rows = self._rows.get(key)
        if rows is None:
            return None
        stored = len(rows)
        total = self._totals[key]
        window = rows[max(offset, 0) : max(offset, 0) + limit] if limit > 0 else []
        return {
            "rows": window,
            "total_rows": total,
            "stored_rows": stored,
            "truncated": stored < total,
        }


class _ResultStoreRedis:
    """Minimal async Valkey double for the real store integration test."""

    def __init__(self) -> None:
        self.values: dict[str, bytes] = {}

    async def set(self, name: str, value: Any, ex: int | None = None) -> None:
        del ex
        self.values[name] = value

    async def get(self, name: str) -> bytes | None:
        return self.values.get(name)


async def test_reduce_spills_full_rows_and_flips_drill_in_available() -> None:
    """A reducing dispatch spills the full set and marks drill-in available.

    The #1507 acceptance path in isolation: with a tenant + operator in
    context, the reducer persists the FULL 60-row set (not the 5-row
    sample) to the store and the handle's ``fetch_more.drill_in`` flips to
    ``available=True`` naming the ``result_query`` tool, an
    ``example_call`` carrying the handle id, and an ``expires_at``.
    """
    store = _FakeStore()
    reducer = JsonFluxReducer(sample_size=5, store=store, max_spill_rows=10000)
    rows = [{"id": f"seg-{i}", "v": i} for i in range(60)]
    payload = {"results": rows}
    context = {
        "op_id": "vault.kv.list.bulk",
        "operator_sub": "op-a",
        "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
    }

    _reduced, handle = await reducer.reduce(payload, None, context)

    assert handle is not None
    # The FULL set was spilled, keyed by the handle id, not just the sample.
    assert len(store.spills) == 1
    spill = store.spills[0]
    assert spill["stored_rows"] == 60
    assert spill["total_rows"] == 60
    assert spill["handle_id"] == str(handle.handle_id)
    assert spill["operator_sub"] == "op-a"
    assert spill["ttl_seconds"] == handle.ttl_seconds

    drill_in = handle.fetch_more.drill_in
    assert drill_in.available is True
    assert drill_in.reason is None, "#1629: the reason field is no-spill-only"
    assert drill_in.mcp_tool == "result_query"
    assert drill_in.example_call is not None
    assert drill_in.example_call["tool"] == "result_query"
    assert drill_in.example_call["args"]["handle_id"] == str(handle.handle_id)
    assert drill_in.expires_at is not None
    assert "result_query" in drill_in.rationale
    # #3179: the available-branch rationale names the REST read-back route
    # too, so a consumer that got the handle over REST (never touching MCP)
    # learns how to page it without a discovery dance.
    assert "POST /api/v1/operations/result-query" in drill_in.rationale
    # #3366: the rationale advertises the bounded structured-query surface —
    # the agent can return just the matching rows / per-group counts instead
    # of paging the whole set — naming the structured args, not raw SQL.
    assert "group_by" in drill_in.rationale
    assert "query" in drill_in.rationale


async def test_recovery_unchanged_when_inline_sample_is_byte_bounded() -> None:
    """Byte-budgeting the inline sample leaves the spilled full set intact (#134).

    #134 acceptance criterion 4: the recovery path is untouched. Even when
    the inline sample is omitted when its selected row exceeds the budget, the
    **full** object-heavy rows are spilled verbatim; paging the handle to
    its last row via the store returns the row byte-for-byte, with
    ``total_rows`` correct and ``truncated=False`` (no cap applied).
    """
    store = _FakeStore()
    reducer = JsonFluxReducer(
        sample_size=5, sample_byte_budget=4096, store=store, max_spill_rows=10000
    )
    # Object-heavy rows: each ~8 KB, so the selected preview row is omitted.
    rows = [{"id": f"row-{i}", "blob": f"{i}-" + "x" * 8000} for i in range(60)]
    context = {
        "op_id": "k8s.apps.list",
        "operator_sub": "op-a",
        "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
    }

    _reduced, handle = await reducer.reduce({"results": rows}, None, context)

    assert handle is not None
    # The inline preview is omitted rather than changing captured nested values.
    assert handle.sample_rows is None

    # The FULL, un-truncated rows were spilled — recovery is unaffected.
    window = await store.fetch_window(
        tenant_id=context["tenant_id"],
        operator_sub="op-a",
        handle_id=handle.handle_id,
        offset=59,
        limit=1,
    )
    assert window is not None
    assert window["total_rows"] == 60
    assert window["truncated"] is False
    # The last row round-trips byte-for-byte — the spill is full fidelity,
    # NOT a transformed inline preview.
    assert window["rows"] == [{"id": "row-59", "blob": "59-" + "x" * 8000}]


async def test_reduce_without_tenant_skips_spill_and_stays_unavailable() -> None:
    """No tenant in context → no spill, drill-in stays unavailable.

    A non-dispatch reduce (or an operator with no tenant) cannot key the
    spill, so the store is untouched and the handle keeps the
    narrower-params workaround branch — exactly the pre-#1507 behaviour,
    now with the explicit ``no_tenant_context`` reason (#1629).
    """
    store = _FakeStore()
    reducer = JsonFluxReducer(sample_size=5, store=store, max_spill_rows=10000)
    rows = [{"id": f"seg-{i}"} for i in range(60)]

    _reduced, handle = await reducer.reduce(
        {"results": rows}, None, {"op_id": "x", "operator_sub": "op-a"}
    )

    assert handle is not None
    assert store.spills == []
    assert handle.fetch_more.drill_in.available is False
    assert handle.fetch_more.drill_in.reason == "no_tenant_context"
    assert handle.fetch_more.drill_in.mcp_tool is None


async def test_reduce_with_malformed_tenant_id_reports_no_tenant_context() -> None:
    """A tenant_id that does not parse as a UUID is unusable context (#1629).

    The spill cannot be keyed, so the store stays untouched and the
    drill-in branch carries the same ``no_tenant_context`` reason as the
    absent-tenant case — the operator-facing taxonomy stays two-valued.
    """
    store = _FakeStore()
    reducer = JsonFluxReducer(sample_size=5, store=store, max_spill_rows=10000)
    rows = [{"id": f"seg-{i}"} for i in range(60)]
    context = {"op_id": "x", "operator_sub": "op-a", "tenant_id": "not-a-uuid"}

    _reduced, handle = await reducer.reduce({"results": rows}, None, context)

    assert handle is not None
    assert store.spills == []
    drill_in = handle.fetch_more.drill_in
    assert drill_in.available is False
    assert drill_in.reason == "no_tenant_context"


async def test_reduce_store_rejection_reports_result_store_unavailable() -> None:
    """A store that cannot persist the rows yields the store reason (#1629).

    The Valkey-backed store is fail-open: ``spill`` returns ``False`` on
    an unreachable backend / rejected write instead of raising. The
    reduce must still ship the inline sample, and the drill-in branch
    must say *why* paging is unavailable — ``result_store_unavailable``,
    not the ambiguous catch-all the RDC cycle-8 ``k8s.logs tail=300``
    operators hit.
    """

    class _DownStore:
        async def spill(self, **_kwargs: Any) -> SpillResult:
            return SpillResult(stored_rows=0)

    reducer = JsonFluxReducer(sample_size=5, store=_DownStore(), max_spill_rows=10000)
    rows = [{"id": f"seg-{i}"} for i in range(60)]
    context = {
        "op_id": "k8s.logs",
        "operator_sub": "op-a",
        "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
    }

    reduced, handle = await reducer.reduce({"results": rows}, None, context)

    assert handle is not None
    assert reduced["row_count"] == 60
    assert handle.sample_rows is not None and len(handle.sample_rows) == 5, (
        "the inline sample must still ship"
    )
    drill_in = handle.fetch_more.drill_in
    assert drill_in.available is False
    assert drill_in.reason == "result_store_unavailable"
    assert "store" in drill_in.rationale.lower()
    assert "narrower" in drill_in.rationale.lower()
    assert drill_in.mcp_tool is None
    assert drill_in.example_call is None


async def test_reduce_spill_capped_reports_truncated_tail() -> None:
    """A spill capped below total reports the truncation in the rationale."""
    store = _FakeStore()
    reducer = JsonFluxReducer(sample_size=5, store=store, max_spill_rows=40)
    rows = [{"id": i} for i in range(60)]
    context = {
        "op_id": "x",
        "operator_sub": "op-a",
        "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
    }

    _reduced, handle = await reducer.reduce({"results": rows}, None, context)

    assert handle is not None
    assert store.spills[0]["stored_rows"] == 40
    drill_in = handle.fetch_more.drill_in
    assert drill_in.available is True
    # The rationale flags that only the first 40 of 60 rows are retrievable.
    assert "40" in drill_in.rationale
    assert "60" in drill_in.rationale


async def test_reduce_advertises_the_real_byte_capped_store_prefix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reducer count/rationale and read-back match the persisted byte prefix."""
    monkeypatch.setenv("RESULT_HANDLE_MAX_RECORD_BYTES", "5000")
    get_settings.cache_clear()
    try:
        redis = _ResultStoreRedis()
        store = ResultHandleStore(redis)  # type: ignore[arg-type]
        rows = [{"seq": i, "blob": "x" * 2000} for i in range(5)]
        context = {
            "op_id": "inventory.list",
            "operator_sub": "op-a",
            "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
        }

        _reduced, handle = await JsonFluxReducer(store=store, max_spill_rows=100).reduce(
            {"results": rows}, None, context
        )

        assert handle is not None
        stored = await store.fetch_rows(
            tenant_id=uuid.UUID(context["tenant_id"]),
            operator_sub="op-a",
            handle_id=handle.handle_id,
        )
        assert stored is not None
        assert 0 < stored.stored_rows < len(rows)
        assert [row["seq"] for row in stored.rows] == list(range(stored.stored_rows))
        assert (
            f"Only the first {stored.stored_rows} of {len(rows)} rows were"
            in handle.fetch_more.drill_in.rationale
        )

        window = await store.fetch_window(
            tenant_id=uuid.UUID(context["tenant_id"]),
            operator_sub="op-a",
            handle_id=handle.handle_id,
            offset=0,
            limit=50,
        )
        assert window is not None
        assert window.stored_rows == stored.stored_rows
        assert window.truncated is True
    finally:
        get_settings.cache_clear()


# ---------------------------------------------------------------------------
# #1629 — k8s.logs tail=300 diagnosis repro (RDC cycle-8, reported as a
# #1507 regression; attribution disproved here)
# ---------------------------------------------------------------------------


def _k8s_logs_payload(line_count: int) -> dict[str, Any]:
    """The exact response shape ``k8s_logs`` returns for ``tail=N``.

    A flat dict whose ``lines`` list sits NEXT TO scalar keys — none of
    the reducer's priority envelope keys (``value`` / ``results`` / ...)
    match, so collection detection must fall through to the
    largest-list branch and report ``source_key="lines"``, exactly what
    the RDC cycle-8 consumer saw.
    """
    return {
        "pod": "argocd-server-7d8f9c-x2x9z",
        "namespace": "argocd",
        "container": "argocd-server",
        "lines": [f"2026-05-31T10:00:{i % 60:02d} log line {i}" for i in range(line_count)],
        "truncated": False,
    }


async def test_k8s_logs_shape_with_tenant_context_spills_and_pages() -> None:
    """The consumer's ``tail=300`` repro against a healthy store: NO shape gap.

    Diagnosis evidence for #1629 acceptance criterion 1: the full
    ``k8s.logs`` response shape (scalar siblings + a 300-element
    ``lines`` list + the tail ordering hint) reduces, spills, and flips
    drill-in available under a tenant-scoped context. The #1507 spill
    infrastructure handles the k8s.logs shape correctly — the RDC
    cycle-8 ``handle: null`` cannot be a k8s.logs-shape gap, leaving a
    runtime skip (store or context) as the only candidates, both of
    which now self-identify via ``drill_in.reason``.
    """
    store = _FakeStore()
    reducer = JsonFluxReducer(sample_size=5, store=store, max_spill_rows=10000)
    context = {
        "op_id": "k8s.logs",
        "operator_sub": "example-operator",
        "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
        "result_ordering": {"sample": "tail"},
    }

    reduced, handle = await reducer.reduce(_k8s_logs_payload(300), None, context)

    assert handle is not None, "a reducing k8s.logs response always mints a handle"
    assert reduced["row_count"] == 300
    assert reduced["total"] == 300
    assert reduced["source_key"] == "lines"
    assert handle.sample_rows is not None and len(handle.sample_rows) == 5
    # Tail ordering: the sample is the five most-recent lines.
    assert dict(handle.sample_rows[-1])["value"].endswith("log line 299")
    # The full 300 rows were spilled and the drill-in teaches the page-back.
    assert len(store.spills) == 1
    assert store.spills[0]["stored_rows"] == 300
    drill_in = handle.fetch_more.drill_in
    assert drill_in.available is True
    assert drill_in.reason is None
    assert drill_in.mcp_tool == "result_query"


async def test_k8s_logs_shape_store_down_states_the_reason() -> None:
    """The hardened #1629 envelope for the consumer's actual failure mode.

    Same ``tail=300`` payload, but the spill store cannot persist —
    the only no-spill branch reachable on a real authenticated dispatch
    (``Operator.tenant_id`` / ``sub`` are required fields, so the
    tenant-context branch cannot fire there). The 5-of-300 sample still
    ships, and the response now says *why* it cannot be paged instead
    of silently omitting the read-back route.
    """

    class _DownStore:
        async def spill(self, **_kwargs: Any) -> SpillResult:
            return SpillResult(stored_rows=0)

    reducer = JsonFluxReducer(sample_size=5, store=_DownStore(), max_spill_rows=10000)
    context = {
        "op_id": "k8s.logs",
        "operator_sub": "example-operator",
        "tenant_id": "00000000-0000-0000-0000-00000000a0a0",
        "result_ordering": {"sample": "tail"},
    }

    reduced, handle = await reducer.reduce(_k8s_logs_payload(300), None, context)

    assert handle is not None
    assert reduced["row_count"] == 300
    assert handle.sample_rows is not None and len(handle.sample_rows) == 5
    drill_in = handle.fetch_more.drill_in
    assert drill_in.available is False
    assert drill_in.reason == "result_store_unavailable"
    assert "store" in drill_in.rationale.lower()


# ---------------------------------------------------------------------------
# #2113 — single-object detail ops (dict-of-arrays) must not be reduced to
# one arbitrary sub-array. ``k8s.pod.info`` returns a flat detail object
# whose sibling arrays (containers / container_statuses / volumes /
# conditions) are coordinate fields, NOT pages of one collection. The
# pre-#2113 largest-list fallback materialized ``conditions`` (the longest,
# least useful array) and silently dropped ``container_statuses``.
# ---------------------------------------------------------------------------


def test_detect_collection_exempts_dict_of_arrays_detail_object() -> None:
    """A dict with >1 list-valued field is a detail object, not a collection.

    Unit-level anchor for the #2113 fix at the detection boundary: the
    ``k8s.pod.info`` shape (several sibling arrays next to scalar fields)
    must return ``(None, None)`` so the reducer passes it through verbatim
    instead of picking the longest array (``conditions``) and discarding
    ``container_statuses`` / ``containers`` / ``volumes``.
    """
    detail = {
        "name": "app-pod",
        "node": "node-1",
        "qos_class": "Burstable",
        "containers": [{"name": "app"}],
        "container_statuses": [{"name": "app", "ready": True}],
        "volumes": [{"name": "cfg"}],
        "conditions": [{"type": "Ready", "status": "True"}, {"type": "PodScheduled"}],
    }

    envelope_key, rows = _detect_collection(detail)

    assert (envelope_key, rows) == (None, None), (
        "a dict-of-arrays detail object must not be treated as a paginable "
        "collection — no sub-array may be selected as THE collection"
    )


def test_detect_collection_keeps_single_list_flat_dict_as_collection() -> None:
    """A flat dict with exactly ONE list field is still a real collection.

    The k8s.logs shape (``lines`` next to scalar siblings, no envelope
    key) must keep flowing through the largest-list fallback so genuine
    list ops still reduce — the #2113 fix narrows the fallback to the
    single-list case, it does not disable it.
    """
    payload = {"pod": "p", "namespace": "n", "lines": ["a", "b", "c"], "truncated": False}

    envelope_key, rows = _detect_collection(payload)

    assert envelope_key == "lines"
    assert rows == ["a", "b", "c"]


def test_detect_collection_reduces_paginated_collection_with_hateoas_metadata() -> None:
    """A ``{resourceList, pageInfo, links}`` payload still reduces (#2184).

    Regression guard for the vROps / VCF-operations resource-list shape:
    the single real collection (``resourceList``) is wrapped next to a
    ``pageInfo`` cursor block and a HATEOAS ``links`` array. Both are
    transport metadata, not coordinate fields of a detail object, so
    ``_detect_collection`` must exclude them from the list-field count and
    keep the payload classified as ONE real list field — otherwise
    (pre-#2184) the extra ``links`` array tipped it into the #2113
    multi-list detail exemption and a genuine large collection shipped
    UNREDUCED with ``handle=None``. Locks in that a future change can't
    silently re-break vROps pagination.
    """
    payload = {
        "resourceList": [{"identifier": f"r-{i}", "name": f"vm-{i}"} for i in range(10)],
        "pageInfo": {"totalCount": 10, "page": 0, "pageSize": 1000},
        "links": [{"href": "/suite-api/api/resources", "rel": "SELF", "name": "current"}],
    }

    envelope_key, rows = _detect_collection(payload)

    assert envelope_key == "resourceList", (
        "the paginated resource list must be detected as the collection, not "
        "exempted as a dict-of-arrays detail object because of the HATEOAS "
        "``links`` metadata array"
    )
    assert rows == payload["resourceList"]


# ---------------------------------------------------------------------------
# #3122 — result_digest hint: explicit collection override + inline digest
# ---------------------------------------------------------------------------


def test_detect_collection_digest_hint_overrides_multi_list_exemption() -> None:
    """A named collection reduces even when a sibling array would exempt it.

    Two real list fields normally hit the #2113 detail-object exemption
    (``(None, None)``). A ``result_digest`` hint naming one of them makes
    ``_detect_collection`` return that array directly — the opt-in that lets
    an SddcTask (``sddcSubTasks`` beside ``milestones``) reduce.
    """
    payload = {
        "id": "task-1",
        "sddcSubTasks": [{"name": f"s-{i}", "status": "PENDING"} for i in range(60)],
        "milestones": [{"name": "m-0", "status": "PENDING"}],
    }
    # Without the hint: exempt (two real lists).
    assert _detect_collection(payload) == (None, None)

    spec = _resolve_digest_hint(
        {"result_digest": {"collection": "sddcSubTasks", "status_field": "status"}}
    )
    envelope_key, rows = _detect_collection(payload, spec)

    assert envelope_key == "sddcSubTasks"
    assert rows == payload["sddcSubTasks"]


def test_detect_collection_digest_hint_absent_collection_falls_through() -> None:
    """A named collection that isn't present falls back to the heuristics.

    The hint is additive: if the named array is absent (or not a list) the
    reducer still reduces whatever single-list collection the payload does
    carry, rather than failing to detect anything.
    """
    payload = {"pod": "p", "lines": ["a", "b", "c"]}
    spec = _resolve_digest_hint(
        {"result_digest": {"collection": "sddcSubTasks", "status_field": "status"}}
    )

    envelope_key, rows = _detect_collection(payload, spec)

    assert envelope_key == "lines"
    assert rows == ["a", "b", "c"]


def test_row_digest_counts_active_and_failed_over_full_set() -> None:
    """The digest counts every row, lists active names, keeps failures whole."""
    rows = [
        {"name": "a", "status": "IN_PROGRESS"},
        {"name": "b", "status": "COMPLETED_WITH_SUCCESS"},
        {"name": "c", "status": "FAILED", "errors": [{"message": "boom"}]},
        {"name": "d", "status": "COMPLETED_WITH_FAILURE", "errors": [{"message": "bang"}]},
        {"name": "e"},  # missing status -> UNKNOWN bucket
    ]
    spec = _resolve_digest_hint(
        {
            "result_digest": {
                "collection": "subs",
                "status_field": "status",
                "name_field": "name",
                "active_states": ["IN_PROGRESS"],
                "failed_states": ["FAILED", "COMPLETED_WITH_FAILURE"],
            }
        }
    )

    digest = _row_digest(rows, "subs", spec)

    assert digest["status_counts"] == {
        "IN_PROGRESS": 1,
        "COMPLETED_WITH_SUCCESS": 1,
        "FAILED": 1,
        "COMPLETED_WITH_FAILURE": 1,
        "UNKNOWN": 1,
    }
    assert sum(digest["status_counts"].values()) == len(rows)
    assert digest["in_progress"] == ["a"]
    assert [row["name"] for row in digest["failed"]] == ["c", "d"]
    assert digest["failed"][0]["errors"] == [{"message": "boom"}]


def test_row_digest_skipped_when_reduced_collection_is_not_the_named_one() -> None:
    """A digest is not computed against the wrong rows.

    When the named collection was absent and a different array reduced, the
    envelope key won't match the hint's collection, so no digest is emitted.
    """
    spec = _resolve_digest_hint({"result_digest": {"collection": "subs", "status_field": "status"}})
    assert _row_digest([{"status": "X"}], "lines", spec) == {}
    assert _row_digest([{"status": "X"}], "subs", None) == {}


def test_resolve_digest_hint_rejects_missing_required_fields() -> None:
    """Missing/invalid collection or status_field disables the hint wholesale."""
    assert _resolve_digest_hint(None) is None
    assert _resolve_digest_hint({}) is None
    assert _resolve_digest_hint({"result_digest": "nope"}) is None
    assert _resolve_digest_hint({"result_digest": {"status_field": "status"}}) is None
    assert _resolve_digest_hint({"result_digest": {"collection": "subs"}}) is None
    assert _resolve_digest_hint({"result_digest": {"collection": "", "status_field": "s"}}) is None


def test_resolve_digest_hint_defaults_optional_fields() -> None:
    """name_field defaults to 'name'; malformed state lists degrade to empty."""
    spec = _resolve_digest_hint(
        {
            "result_digest": {
                "collection": "subs",
                "status_field": "status",
                "active_states": "IN_PROGRESS",  # not a list -> empty
            }
        }
    )
    assert spec is not None
    assert spec.name_field == "name"
    assert spec.active_states == frozenset()
    assert spec.failed_states == frozenset()


async def test_reduce_digest_hint_reduces_two_list_payload_end_to_end() -> None:
    """End-to-end: a two-list payload reduces the named array + emits the digest."""
    reducer = JsonFluxReducer(sample_size=5, sample_byte_budget=4096)
    payload = {
        "id": "task-1",
        "status": "IN_PROGRESS",
        "sddcSubTasks": [
            {"name": f"s-{i}", "status": "IN_PROGRESS" if i < 2 else "COMPLETED_WITH_SUCCESS"}
            for i in range(60)
        ],
        "milestones": [{"name": "m-0", "status": "PENDING"}],
    }
    context = {
        "op_id": "x",
        "result_scalars": {"keys": ["id", "status"]},
        "result_digest": {
            "collection": "sddcSubTasks",
            "status_field": "status",
            "name_field": "name",
            "active_states": ["IN_PROGRESS"],
            "failed_states": ["FAILED"],
        },
    }

    reduced, handle = await reducer.reduce(payload, None, context)

    assert handle is not None, "the named collection must reduce despite milestones"
    assert handle.total_rows == 60
    assert reduced["id"] == "task-1"
    assert reduced["source_key"] == "sddcSubTasks"
    assert "sddcSubTasks" not in reduced
    assert reduced["status_counts"] == {"IN_PROGRESS": 2, "COMPLETED_WITH_SUCCESS": 58}
    assert reduced["in_progress"] == ["s-0", "s-1"]
    assert reduced["failed"] == []  # failed_states configured -> key present, empty


async def test_reduce_digest_hint_malformed_falls_back_to_heuristics() -> None:
    """A malformed digest hint never raises; detection falls back, no digest.

    Matches the never-raise discipline of the sibling hints: a broken hint
    degrades to the pre-#3122 behavior (heuristic detection) rather than
    failing the read. A two-list payload then re-hits the exemption.
    """
    reducer = JsonFluxReducer(sample_size=5)
    payload = {
        "id": "task-1",
        "sddcSubTasks": [{"name": f"s-{i}", "status": "PENDING"} for i in range(60)],
        "milestones": [{"name": "m-0", "status": "PENDING"}],
    }
    context = {"op_id": "x", "result_digest": {"status_field": "status"}}  # no collection

    reduced, handle = await reducer.reduce(payload, None, context)

    assert handle is None, "malformed hint -> heuristic detection -> two-list exemption"
    assert reduced is payload


def _large_application_pod(now: datetime) -> Any:
    """A real Deployment pod whose ``pod_info`` projection trips the reducer.

    Mirrors reproduction case **B** in #2113: a populated ``env`` + multi
    container-status + several conditions, so the serialized detail clears
    the byte threshold. Returned via the real ``pod_info`` projection so
    the test asserts against the documented contract, not a hand-rolled
    dict.
    """
    from kubernetes_asyncio.client.models import (
        V1Container,
        V1ContainerState,
        V1ContainerStateRunning,
        V1ContainerStatus,
        V1EnvVar,
        V1ObjectMeta,
        V1Pod,
        V1PodCondition,
        V1PodSpec,
        V1PodStatus,
        V1Volume,
    )

    big_env = [V1EnvVar(name=f"CONFIG_KEY_{i}", value=f"value-{i}-" + "x" * 40) for i in range(60)]
    return V1Pod(
        metadata=V1ObjectMeta(
            name="payments-api-7d8f9c-x2x9z",
            namespace="payments",
            creation_timestamp=now - timedelta(seconds=3600),
            labels={"app": "payments-api"},
        ),
        spec=V1PodSpec(
            containers=[
                V1Container(name="payments-api", image="registry/payments-api:2.3.1", env=big_env),
            ],
            volumes=[V1Volume(name="cfg"), V1Volume(name="tls")],
            node_name="rke2-meho-03",
        ),
        status=V1PodStatus(
            phase="Running",
            pod_ip="10.0.4.7",
            qos_class="Burstable",
            container_statuses=[
                V1ContainerStatus(
                    name="payments-api",
                    image="registry/payments-api:2.3.1",
                    image_id="sha256:abc",
                    ready=True,
                    restart_count=2,
                    state=V1ContainerState(running=V1ContainerStateRunning()),
                )
            ],
            conditions=[
                V1PodCondition(type="PodReadyToStartContainers", status="True"),
                V1PodCondition(type="Initialized", status="True"),
                V1PodCondition(type="Ready", status="True"),
                V1PodCondition(type="ContainersReady", status="True"),
                V1PodCondition(type="PodScheduled", status="True"),
            ],
        ),
    )


async def test_pod_info_above_threshold_is_kept_whole_as_a_document() -> None:
    """#2113 + #3633: a big pod is never cut down to one sub-array.

    A populated application pod (case B) projected via ``pod_info`` clears
    the 4 KB byte threshold. Before #2113 the reducer collapsed it to
    ``source_key="conditions"`` and dropped everything else; #2113 passed it
    through whole. Since #3633 the whole object is kept as a document record:
    the inline summary names every top-level field, and every sibling array
    (``container_statuses`` included) is read back intact with a ``path``.
    """
    from meho_backplane.connectors.kubernetes.ops_workload import pod_info
    from meho_backplane.jsonflux.query.json_pointer import (
        parse_json_pointer,
        resolve_json_pointer,
    )

    now = datetime(2026, 7, 6, 12, 0, 0, tzinfo=UTC)
    projection = pod_info(_large_application_pod(now), now=now)
    store = ResultHandleStore(_ResultStoreRedis())  # type: ignore[arg-type]
    reducer = JsonFluxReducer(store=store)
    assert len(_serialize(projection)) > reducer._byte_threshold, (
        "test premise: the application-pod projection must exceed the byte "
        "threshold, otherwise it never reaches the reduction boundary"
    )
    tenant_id = uuid.UUID("00000000-0000-0000-0000-00000000a0a0")
    context = {"op_id": "k8s.pod.info", "operator_sub": "op-a", "tenant_id": str(tenant_id)}

    reduced, handle = await reducer.reduce(projection, None, context)

    assert handle is not None
    assert handle.fetch_more is not None
    assert handle.fetch_more.drill_in.available is True
    assert "source_key" not in reduced, "must NOT collapse to one sub-array (#2113)"
    for key in ("containers", "container_statuses", "volumes", "node", "qos_class"):
        assert key in reduced["top_level_fields"], f"field {key!r} missing from the outline"
    stored = await store.fetch_document(
        tenant_id=tenant_id, operator_sub="op-a", handle_id=handle.handle_id
    )
    assert stored is not None
    cs = resolve_json_pointer(stored.document, parse_json_pointer("/container_statuses/0"))
    assert cs["name"] == "payments-api"
    assert cs["image"] == "registry/payments-api:2.3.1"
    assert cs["ready"] is True
    assert cs["restart_count"] == 2
    assert cs["state"] == "running"


async def test_pod_info_below_threshold_still_returns_full_object_inline() -> None:
    """#2113 acceptance 4: the small-pod path is unchanged (full flat object).

    A trivial pod (empty env, one container, no volumes) is well under the
    threshold, so it always passed through inline. The fix must not alter
    that: full object, no handle.
    """
    from kubernetes_asyncio.client.models import (
        V1Container,
        V1ContainerStatus,
        V1ObjectMeta,
        V1Pod,
        V1PodCondition,
        V1PodSpec,
        V1PodStatus,
    )

    from meho_backplane.connectors.kubernetes.ops_workload import pod_info

    now = datetime(2026, 7, 6, 12, 0, 0, tzinfo=UTC)
    pod = V1Pod(
        metadata=V1ObjectMeta(
            name="mongo-0", namespace="db", creation_timestamp=now - timedelta(seconds=60)
        ),
        spec=V1PodSpec(
            containers=[V1Container(name="mongo", image="mongo:8.0")], node_name="node-1"
        ),
        status=V1PodStatus(
            phase="Running",
            qos_class="BestEffort",
            container_statuses=[
                V1ContainerStatus(
                    name="mongo",
                    image="docker.io/library/mongo:8.0",
                    image_id="sha256:def",
                    ready=True,
                    restart_count=0,
                )
            ],
            conditions=[V1PodCondition(type="Ready", status="True")],
        ),
    )
    projection = pod_info(pod, now=now)
    reducer = JsonFluxReducer()
    assert len(_serialize(projection)) <= reducer._byte_threshold

    reduced, handle = await reducer.reduce(projection, None)

    assert handle is None
    assert reduced is projection
    assert reduced["container_statuses"][0]["image"] == "docker.io/library/mongo:8.0"
    assert reduced["qos_class"] == "BestEffort"


def test_pod_info_docstring_documents_container_statuses_contract() -> None:
    """#2113 acceptance 5: the projection contract the reduced path preserves.

    The reduced-path response now exposes exactly what ``pod_info``'s
    docstring promises (per-container statuses with readiness + restart
    count + state). Pin the docstring so the contract this fix preserves
    cannot silently drift away from the code that produces it.
    """
    from kubernetes_asyncio.client.models import (
        V1ContainerState,
        V1ContainerStateRunning,
        V1ContainerStatus,
    )

    from meho_backplane.connectors.kubernetes.ops_workload import (
        container_status_row,
        pod_info,
    )

    doc = pod_info.__doc__ or ""
    assert "Container statuses" in doc
    assert "restartCount" in doc
    # The row projection the contract names actually emits exactly the
    # per-container fields #2113 asserts survive the reduced path.
    row = container_status_row(
        V1ContainerStatus(
            name="c",
            image="img:1",
            image_id="sha256:x",
            ready=True,
            restart_count=3,
            state=V1ContainerState(running=V1ContainerStateRunning()),
        )
    )
    assert {"name", "image", "ready", "restart_count", "state"} <= row.keys()
    assert row["restart_count"] == 3
    assert row["state"] == "running"


async def _set_shaped_handler(
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Module-level handler returning a 60-row set so JsonFluxReducer materializes."""
    del target, params
    return {"results": [{"k": f"k-{i}", "v": i} for i in range(60)]}


@pytest.fixture
async def _registered_set_shaped_op(
    stub_embedding_service: AsyncMock,
) -> AsyncIterator[None]:
    """Register the connector + a typed op the audit-hoist test dispatches.

    Returns a 60-row payload so the production-default
    :class:`JsonFluxReducer` actually materializes a handle (the
    fixture used by other dispatcher tests returns a 1-row payload
    that passes through). The op_id is intentionally distinct so it
    doesn't share state with :func:`_registered_typed_op`.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="vault.kv.list.bulk",
        handler=_set_shaped_handler,
        summary="List many secrets.",
        description="List many secrets.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    yield


async def test_reducing_dispatch_writes_handle_metadata_into_audit_payload(
    _registered_set_shaped_op: None,
) -> None:
    """A reducing dispatch hoists ``handle_id`` / ``total_rows`` / ``sample_rows_returned``.

    G0.15-T8 (#1219). After the reducer materializes, the dispatcher
    derives the audit-payload hoist dict via
    ``_handle_metadata_for_audit(handle)`` and threads it through
    ``audit_safe(..., handle_metadata=...)`` →
    ``write_audit_row(..., handle_metadata=...)`` →
    ``_build_audit_payload(..., handle_metadata=...)``, where
    ``payload.update(handle_metadata)`` merges the three keys onto the
    ``audit_log.payload`` JSON. A consumer reading the audit row
    attributes *"what the agent saw"* (the handle id + total rows +
    the bounded sample size) without joining against the reducer's
    in-memory state.
    """
    set_default_reducer(JsonFluxReducer(sample_size=5))
    try:
        result = await dispatch(
            operator=_make_operator(),
            connector_id="vault-1.x",
            op_id="vault.kv.list.bulk",
            target=_FakeTarget(),
            params={"path": "/secret"},
        )
    finally:
        set_default_reducer(PassThroughReducer())

    assert result.status == "ok", (
        f"expected ok; got status={result.status!r} error={result.error!r}"
    )
    assert result.handle is not None, "a 60-row response must materialize through JsonFluxReducer"

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == "vault.kv.list.bulk")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    payload = rows[0].payload
    assert payload["result_status"] == "ok"
    assert payload["handle_id"] == str(result.handle.handle_id)
    assert payload["total_rows"] == 60
    assert payload["sample_rows_returned"] == 5


async def _tail_log_handler(
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Module-level handler returning a 200-line oldest-first ``lines`` set.

    Mirrors ``k8s.logs``' output: ``lines`` is chronological (line-000 is
    the oldest, line-199 the most recent). 200 lines clears the 50-row
    materialization threshold so the dispatch path reduces it.
    """
    del target, params
    return {"lines": [f"line-{i:03d}" for i in range(200)]}


@pytest.fixture
async def _registered_tail_ordered_op(
    stub_embedding_service: AsyncMock,
) -> AsyncIterator[None]:
    """Register a typed op carrying ``llm_instructions.result_ordering = tail``.

    Exercises the dispatcher → reducer ordering wiring end to end: the
    descriptor's ``llm_instructions`` slot is what
    ``_result_ordering_from_descriptor`` lifts into the reducer context.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="k8s.logs.like",
        handler=_tail_log_handler,
        summary="Fetch many log lines.",
        description="Fetch many log lines.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        llm_instructions={"result_ordering": {"sample": "tail"}},
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    yield


async def test_reducing_dispatch_honours_result_ordering_tail_hint(
    _registered_tail_ordered_op: None,
) -> None:
    """A tail-ordered op dispatched end-to-end samples the most-recent lines.

    G0.19-T1 (#1479). The descriptor's
    ``llm_instructions["result_ordering"] = {"sample": "tail"}`` is lifted
    by ``dispatcher._result_ordering_from_descriptor`` into
    ``reducer_context["result_ordering"]``; ``JsonFluxReducer`` then samples
    the tail. This proves the whole wire — not just the reducer in
    isolation — surfaces the requested tail to the agent.
    """
    set_default_reducer(JsonFluxReducer(sample_size=5))
    try:
        result = await dispatch(
            operator=_make_operator(),
            connector_id="vault-1.x",
            op_id="k8s.logs.like",
            target=_FakeTarget(),
            params={},
        )
    finally:
        set_default_reducer(PassThroughReducer())

    assert result.status == "ok", (
        f"expected ok; got status={result.status!r} error={result.error!r}"
    )
    assert result.handle is not None, "a 200-line response must materialize a handle"
    assert result.handle.total_rows == 200
    assert result.handle.sample_rows is not None
    sample_values = [dict(row)["value"] for row in result.handle.sample_rows]
    assert sample_values == [
        "line-195",
        "line-196",
        "line-197",
        "line-198",
        "line-199",
    ], "the dispatched tail-ordered op must surface the most-recent lines inline"


async def _validation_shaped_handler(
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Module-level handler returning a 60-check ``Validation``-shaped object.

    Mirrors ``installer.sddc.spec.validate``'s vendor response: four scalar
    siblings next to the set-shaped ``validationChecks[]``, over the 50-row
    materialization threshold so the dispatch path reduces it.
    """
    del target, params
    return _validation_payload(60)


@pytest.fixture
async def _registered_scalar_hinted_op(
    stub_embedding_service: AsyncMock,
) -> AsyncIterator[None]:
    """Register a typed op carrying ``llm_instructions.result_scalars``.

    Exercises the dispatcher → reducer scalar wiring end to end: the
    descriptor's ``llm_instructions`` slot is what
    ``_result_scalars_from_descriptor`` lifts into the reducer context.
    """
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="installer.validate.like",
        handler=_validation_shaped_handler,
        summary="Submit a validation.",
        description="Submit a validation.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        llm_instructions={
            "result_scalars": {"keys": ["id", "description", "executionStatus", "resultStatus"]}
        },
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    yield


async def test_reducing_dispatch_preserves_registered_result_scalars(
    _registered_scalar_hinted_op: None,
) -> None:
    """A scalar-hinted op dispatched end-to-end keeps its poll keys top-level.

    #3084. The descriptor's ``llm_instructions["result_scalars"]`` is
    lifted by ``dispatcher._result_scalars_from_descriptor`` into
    ``reducer_context["result_scalars"]``; ``JsonFluxReducer`` then copies
    the listed scalar siblings onto the inline summary. This proves the
    whole wire — the exact live defect was a governed ``spec.validate``
    returning a summary without the validation ``id``, so the submit →
    poll loop could not be driven through the governed surface alone.
    """
    set_default_reducer(JsonFluxReducer(sample_size=5))
    try:
        result = await dispatch(
            operator=_make_operator(),
            connector_id="vault-1.x",
            op_id="installer.validate.like",
            target=_FakeTarget(),
            params={},
        )
    finally:
        set_default_reducer(PassThroughReducer())

    assert result.status == "ok", (
        f"expected ok; got status={result.status!r} error={result.error!r}"
    )
    assert result.handle is not None, "a 60-check response must materialize a handle"
    assert result.handle.total_rows == 60

    assert isinstance(result.result, dict)
    expected = _validation_payload(60)
    assert result.result["id"] == expected["id"]
    assert result.result["description"] == expected["description"]
    assert result.result["executionStatus"] == "COMPLETED"
    assert result.result["resultStatus"] == "SUCCEEDED"
    # The reduction contract is intact next to the preserved scalars.
    assert result.result["row_count"] == 60
    assert result.result["source_key"] == "validationChecks"
    assert "validationChecks" not in result.result


async def _tls_shaped_handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    leaf = {
        "subject": "CN=appliance.test",
        "san": ["appliance.test"],
        "fingerprint_sha256": "a" * 64,
        "pem": "L" * 3000,
    }
    return {
        "handshake": True,
        "reason": None,
        "days_to_expiry": 20.0,
        "hostname_match": True,
        "chain_complete": True,
        "leaf": leaf,
        "chain": [leaf, {**leaf, "pem": "I" * 3000}],
    }


async def test_registered_descriptor_forwards_tls_identity_to_reducer(
    stub_embedding_service: AsyncMock,
) -> None:
    """Persisted descriptor metadata, not hand-built context, drives reduction."""
    register_connector_v2(product="vault", version="", impl_id="", cls=_NoOpVaultConnector)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id="tls.shaped",
        handler=_tls_shaped_handler,
        summary="TLS",
        description="TLS",
        parameter_schema={"type": "object"},
        when_to_use=None,
        llm_instructions={
            "result_scalars": {
                "keys": [
                    "handshake",
                    "reason",
                    "days_to_expiry",
                    "hostname_match",
                    "chain_complete",
                ]
            },
            "result_objects": {"objects": {"leaf": ["subject", "san", "fingerprint_sha256"]}},
        },
        embedding_service=stub_embedding_service,
        # A high-risk target: the made-up operation declares no change of rights.
        changes_rights=False,
    )
    store = _FakeStore()
    set_default_reducer(JsonFluxReducer(store=store))
    try:
        result = await dispatch(
            operator=_make_operator(),
            connector_id="vault-1.x",
            op_id="tls.shaped",
            target=_FakeTarget(),
            params={},
        )
    finally:
        set_default_reducer(PassThroughReducer())
    assert result.status == "ok" and result.handle is not None
    assert result.result["leaf"] == {
        "subject": "CN=appliance.test",
        "san": ["appliance.test"],
        "fingerprint_sha256": "a" * 64,
    }
    assert result.result["handshake"] is True
    assert store.spills[0]["rows"][0]["pem"] == "L" * 3000


# ---------------------------------------------------------------------------
# Default scalar-sibling rule (#3633 / #3549)
# ---------------------------------------------------------------------------


def _script_run_payload(lines: int = 75) -> dict[str, Any]:
    """A ``linux.script.run``-shaped payload: a line list plus scalar siblings."""
    stdout = [f"line {i}" for i in range(lines)]
    return {
        "stdout": stdout,
        "total": len(stdout),
        "stderr": "warning: something minor\n",
        "exit_code": 1,
        "interpreter": "/bin/bash",
        "used_sudo": False,
    }


_SCRIPT_SIBLINGS = {
    "exit_code": 1,
    "stderr": "warning: something minor\n",
    "interpreter": "/bin/bash",
    "used_sudo": False,
}


async def test_default_rule_keeps_scalar_siblings_without_a_hint() -> None:
    """#3549: an over-threshold list + scalars keeps the scalars, no hint needed."""
    reducer = JsonFluxReducer(sample_size=5)

    reduced, handle = await reducer.reduce(_script_run_payload(), None, {"op_id": "example.run"})

    assert handle is not None
    assert reduced["source_key"] == "stdout"
    assert "stdout" not in reduced
    for key, value in _SCRIPT_SIBLINGS.items():
        assert reduced[key] == value, f"scalar sibling {key!r} was dropped"
    # ``total`` is reducer bookkeeping and keeps the reducer's value.
    assert reduced["total"] == 75
    assert "omitted_scalar_count" not in reduced


@pytest.mark.parametrize("op_id", ["vault.kv.list", "vault.token.create", "linux.script.run"])
async def test_default_rule_skips_credential_class_ops(op_id: str) -> None:
    """A credential-class op gets no default copy; it keeps the explicit opt-in."""
    reducer = JsonFluxReducer(sample_size=5)

    reduced, handle = await reducer.reduce(_script_run_payload(), None, {"op_id": op_id})

    assert handle is not None
    assert set(reduced) == {
        "row_count",
        "total",
        "sample_rows_returned",
        "sample_bytes",
        "source_key",
    }


async def test_default_rule_needs_an_op_id() -> None:
    """A reduce without an ``op_id`` cannot be classified, so it fails closed."""
    reducer = JsonFluxReducer(sample_size=5)

    reduced, _handle = await reducer.reduce(_script_run_payload(), None, None)

    assert "exit_code" not in reduced


async def test_linux_script_run_keeps_exit_code_through_its_hint() -> None:
    """#3549 acceptance: ``linux.script.run`` keeps its success signal on spill.

    The op is credential-class (its params may carry secrets), so it uses
    the explicit ``result_scalars`` hint it registers, read here from the
    real op definition the dispatcher threads into the context.
    """
    from meho_backplane.connectors.linux.ops_write import _SCRIPT_RUN_OP

    instructions = _SCRIPT_RUN_OP.llm_instructions
    assert isinstance(instructions, dict)
    context = {"op_id": "linux.script.run", "result_scalars": instructions["result_scalars"]}
    reducer = JsonFluxReducer(sample_size=5)

    reduced, handle = await reducer.reduce(_script_run_payload(), None, context)

    assert handle is not None
    for key, value in _SCRIPT_SIBLINGS.items():
        assert reduced[key] == value, f"scalar sibling {key!r} was dropped"


async def test_default_rule_is_bounded() -> None:
    """The default copy stops at its key and byte budgets and counts the rest."""
    payload: dict[str, Any] = {"items": [{"i": i} for i in range(60)]}
    payload["big"] = "y" * 20_000
    for i in range(40):
        payload[f"k{i:02d}"] = i
    reducer = JsonFluxReducer(sample_size=5)

    reduced, handle = await reducer.reduce(payload, None, {"op_id": "example.list"})

    assert handle is not None
    assert "big" not in reduced
    kept = [key for key in reduced if key.startswith("k")]
    assert len(kept) == reducer_module._DEFAULT_SCALAR_MAX_KEYS
    assert reduced["omitted_scalar_count"] == 1 + 40 - len(kept)
    scalars = {key: reduced[key] for key in kept}
    assert len(_serialize(scalars)) <= reducer_module._DEFAULT_SCALAR_BYTE_BUDGET


async def test_default_rule_copies_small_object_and_list_siblings_whole() -> None:
    """Small objects and lists next to the rows ride inline whole (#5139)."""
    payload = {
        "items": [{"i": i} for i in range(60)],
        "leaf": {"subject": "CN=x", "pem": "-----BEGIN CERTIFICATE-----"},
        "tags": ["a", "b"],
        "name": "inventory",
    }
    reducer = JsonFluxReducer(sample_size=5)

    reduced, _handle = await reducer.reduce(payload, None, {"op_id": "example.list"})

    assert reduced["name"] == "inventory"
    assert reduced["leaf"] == payload["leaf"]
    assert reduced["tags"] == ["a", "b"]
    assert "parts_not_inline" not in reduced


def test_object_seam_constants_are_unchanged() -> None:
    """#3592: the object seam's bounds are not widened by the scalar rule."""
    assert reducer_module._MAX_RESULT_OBJECTS == 8
    assert reducer_module._MAX_RESULT_OBJECT_FIELDS == 8
    assert reducer_module._RESULT_OBJECT_BYTE_BUDGET == 4096


async def test_default_rule_does_not_apply_to_a_bare_list() -> None:
    """A bare top-level list has no siblings; the summary is bookkeeping only."""
    reducer = JsonFluxReducer(sample_size=5)

    reduced, _handle = await reducer.reduce(
        [{"i": i} for i in range(60)], None, {"op_id": "x.list"}
    )

    assert set(reduced) == {"row_count", "total", "sample_rows_returned", "sample_bytes"}


async def test_hinted_scalars_are_kept_on_top_of_the_default_copy() -> None:
    """A hint keeps its keys outside the default budget; the rest still apply."""
    payload: dict[str, Any] = {"items": [{"i": i} for i in range(60)]}
    payload["report"] = "r" * 2_000  # over the default budget on its own
    payload["state"] = "done"
    context = {"op_id": "example.list", "result_scalars": {"keys": ["report"]}}
    reducer = JsonFluxReducer(sample_size=5)

    reduced, _handle = await reducer.reduce(payload, None, context)

    assert reduced["report"] == payload["report"]
    assert reduced["state"] == "done"
    assert "omitted_scalar_count" not in reduced


async def test_a_hinted_scalar_over_the_summary_limit_is_moved_out() -> None:
    """The whole summary stays under 4,096 bytes, hint or not (#5139).

    The hint lifts the default per-value and total budgets, not the limit of
    the whole summary. A hinted value that would push the summary over is
    counted under ``omitted_scalar_count`` and stored with the rows (see
    ``test_operations_jsonflux_reducer_parts.py`` for the read-back).
    """
    payload: dict[str, Any] = {"items": [{"i": i} for i in range(60)]}
    payload["report"] = "r" * 20_000
    payload["state"] = "done"
    context = {"op_id": "example.list", "result_scalars": {"keys": ["report"]}}
    reducer = JsonFluxReducer(sample_size=5)

    reduced, _handle = await reducer.reduce(payload, None, context)

    assert "report" not in reduced
    assert reduced["state"] == "done"
    assert reduced["omitted_scalar_count"] == 1
    assert len(_serialize(reduced)) < reducer_module._INLINE_SUMMARY_BYTE_LIMIT
