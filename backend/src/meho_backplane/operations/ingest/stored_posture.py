# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The risk level and approval mark a fresh import gives a stored imported row.

The check of a stored row (:mod:`~meho_backplane.operations._version_label_refusal`)
compares a row with what a fresh import under its matched known label gives.
This module recomputes that from the stored row, with every input the import
uses for the level and the approval mark:

* the parser default from the method and the path;
* the import's saved delete decision (``deletes_at_import``): a delete that
  only the ``operationId`` names turns approval on. The ``operationId`` is
  not stored, so a row without the saved decision whose method and path do
  not show a delete cannot be decided;
* the connector's spec corrections, the one per operation and the one per
  file (given this row alone). A file correction that leaves the row out
  means a fresh import does not store it;
* the connector's safety floor, the class the package declares, the catalog
  safety overlay, and the credential and caller-address floors
  (:func:`~meho_backplane.operations.ingest.safety_floors.apply_safety_floor`).

A row that cannot be decided needs a fresh import, like a weaker one.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from meho_backplane.operations.ingest._upsert import without_source_marker
from meho_backplane.operations.ingest.openapi import default_safety_posture
from meho_backplane.operations.ingest.safety_floors import apply_safety_floor
from meho_backplane.operations.ingest.schemas import EndpointDescriptorProto, SafetyLevel
from meho_backplane.operations.ingest.spec_corrections import apply_spec_corrections

if TYPE_CHECKING:
    from meho_backplane.db.models import EndpointDescriptor

__all__ = ["MISSING_DELETE_DECISION", "FreshImportPosture", "fresh_import_posture"]

#: Why MEHO cannot decide a row that an import stored before it kept its delete decision.
MISSING_DELETE_DECISION: Final[str] = (
    "the import's delete decision is not stored with this operation"
)

_SAFETY_RANK: Final[dict[str, int]] = {"safe": 0, "caution": 1, "dangerous": 2, "destructive": 3}


@dataclass(frozen=True, slots=True)
class FreshImportPosture:
    """What a fresh import gives the row, or why MEHO cannot tell (*undecided*)."""

    safety_level: SafetyLevel = "safe"
    requires_approval: bool = False
    undecided: str | None = None


def fresh_import_posture(
    row: EndpointDescriptor, *, known: str, method: str, path: str
) -> FreshImportPosture:
    """The posture a fresh import under the known label *known* gives *row*."""
    safety_level, requires_approval = default_safety_posture(method, path=path)
    deletes = row.deletes_at_import
    if deletes is None and not requires_approval:
        return FreshImportPosture(undecided=MISSING_DELETE_DECISION)
    if deletes:
        requires_approval = True
        if _SAFETY_RANK[safety_level] < _SAFETY_RANK["dangerous"]:
            safety_level = "dangerous"
    proto = EndpointDescriptorProto(
        op_id=row.op_id,
        method=method,
        path=path,
        summary=row.summary or None,
        description=row.description or None,
        tags=without_source_marker(row.tags or []),
        parameter_schema=row.parameter_schema or {},
        response_schema=row.response_schema,
        safety_level=safety_level,
        requires_approval=requires_approval,
        deletes_at_import=deletes,
    )
    corrected = apply_spec_corrections(
        product=row.product, version=known, impl_id=row.impl_id, protos=[proto]
    )
    if not corrected:
        return FreshImportPosture(undecided="a fresh import leaves this operation out")
    floored = apply_safety_floor(
        product=row.product,
        version=known,
        impl_id=row.impl_id,
        proto=corrected[0],
        stored_row=row,
    )
    return FreshImportPosture(
        safety_level=floored.safety_level, requires_approval=floored.requires_approval
    )
