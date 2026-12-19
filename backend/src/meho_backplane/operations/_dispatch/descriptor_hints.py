# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Read the result hints an operation keeps in its ``llm_instructions``.

Each reader returns the hint as a plain dict, or ``None`` when the
operation has no such hint or the value is not a dict. The reducer checks
the dict when it uses it. Moved out of
:mod:`meho_backplane.operations.dispatcher`, which imports them back.
"""

from __future__ import annotations

from typing import Any

from meho_backplane.db.models import EndpointDescriptor


def _pagination_hint_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``pagination_hint`` from a descriptor's ``llm_instructions``.

    G0.15-T8 (#1219). Connectors that ship pagination-aware ops attach
    a :class:`~meho_backplane.connectors.schemas.PaginationHint`-shaped
    dict under ``llm_instructions.pagination_hint``; the reducer reads
    it via the dispatcher-supplied context to build the
    ``fetch_more.native_pagination`` envelope. Returning a plain dict
    (rather than the validated :class:`PaginationHint`) keeps this
    layer free of a Pydantic-import dependency on the connectors
    schema; the reducer validates at consumption time.

    ``None`` outcomes (op didn't register a hint, ``llm_instructions``
    itself is ``None``, or the slot's value is not a dict) all flow
    to the reducer as "no hint" -- the reducer emits the unavailable
    branch with a curated rationale.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("pagination_hint")
    if isinstance(raw, dict):
        return raw
    return None


def _result_ordering_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``result_ordering`` from a descriptor's ``llm_instructions``.

    G0.19-T1 (#1479). Connectors whose op returns a chronologically-ordered
    collection (``k8s.logs`` emits oldest-first log lines) attach
    ``{"sample": "tail"}`` under ``llm_instructions.result_ordering``; the
    reducer reads it via the dispatcher-supplied context and samples the
    *most-recent* rows for the inline preview instead of the oldest. Mirrors
    :func:`_pagination_hint_from_descriptor` exactly -- a plain dict is
    returned (not a validated model) so this layer stays free of a
    connectors-schema import; the reducer interprets it.

    ``None`` outcomes (op didn't register the hint, ``llm_instructions`` is
    ``None``, or the slot's value is not a dict) all flow to the reducer as
    "no ordering hint" -- it keeps the head-first default.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_ordering")
    if isinstance(raw, dict):
        return raw
    return None


def _result_scalars_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``result_scalars`` from a descriptor's ``llm_instructions``.

    #3084. Connectors whose op returns a dict carrying poll-relevant scalars
    next to the collection that reduces (the VCF Installer's ``Validation``:
    ``id`` / ``executionStatus`` / ``resultStatus`` beside
    ``validationChecks[]``) attach ``{"keys": [...]}`` under
    ``llm_instructions.result_scalars``; the reducer reads it via the
    dispatcher-supplied context and copies the listed scalar values into the
    inline summary so the reduction never swallows the id the caller must
    feed to the next call. Mirrors :func:`_result_ordering_from_descriptor`
    exactly -- a plain dict is returned (not a validated model) so this
    layer stays free of a connectors-schema import; the reducer interprets
    it.

    ``None`` outcomes (op didn't register the hint, ``llm_instructions`` is
    ``None``, or the slot's value is not a dict) all flow to the reducer as
    "no hint" -- the summary keeps its reduction-bookkeeping-only shape.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_scalars")
    if isinstance(raw, dict):
        return raw
    return None


def _result_objects_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract a bounded ``result_objects`` projection from an operation.

    Connectors use ``{"objects": {"leaf": ["subject", "san"]}}`` when a
    collection reduction needs to keep selected fields from a top-level object
    inline. The reducer validates and bounds the projection; this layer only
    keeps descriptor access out of the reducer, mirroring ``result_scalars``.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_objects")
    if isinstance(raw, dict):
        return raw
    return None


def _result_digest_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``result_digest`` from a descriptor's ``llm_instructions``.

    #3122. Connectors whose op returns a dict-of-arrays with one dominant
    collection that must reduce even though a sibling array is present (the VCF
    Installer's ``SddcTask``: ``sddcSubTasks[]`` beside a populated
    ``milestones[]``) attach ``{"collection": ..., "status_field": ...,
    "active_states": [...], "failed_states": [...]}`` under
    ``llm_instructions.result_digest``; the reducer reads it via the
    dispatcher-supplied context to (1) reduce the named array instead of hitting
    the multi-list detail-object exemption and (2) write a per-state count /
    active-names / failed-rows digest inline. Mirrors
    :func:`_result_scalars_from_descriptor` exactly — a plain dict is returned
    (not a validated model) so this layer stays free of a connectors-schema
    import; the reducer validates it.

    ``None`` outcomes (op didn't register the hint, ``llm_instructions`` is
    ``None``, or the slot's value is not a dict) all flow to the reducer as
    "no hint" — it detects the collection heuristically and writes no digest.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_digest")
    if isinstance(raw, dict):
        return raw
    return None


def _result_document_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``result_document`` from a descriptor's ``llm_instructions``.

    An op whose whole result other operations load by its handle (the
    migration inventory reads) attaches ``{"always": true}`` under
    ``llm_instructions.result_document``; the reducer then keeps the payload
    as a document record whatever its size. A plain dict is returned, as for
    the other hints; the reducer validates it. ``None`` when the op did not
    register the hint.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_document")
    if isinstance(raw, dict):
        return raw
    return None


def _result_handle_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``result_handle`` from a descriptor's ``llm_instructions`` (#5143).

    An op whose result other operations take by its handle registers
    ``{"always": true}``; the reducer then stores even a small result and
    returns a handle next to it. A plain dict is returned, as for the other
    hints; the reducer checks it. ``None`` when the op did not register it.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_handle")
    if isinstance(raw, dict):
        return raw
    return None
