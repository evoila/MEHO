# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Refuse a stored imported operation whose version label the rules in code do not know.

An import under a label that matches none of the known labels of its
connector name is refused
(:mod:`~meho_backplane.operations.ingest.version_labels`). Rows that an
install stored under such a label stay stored, and the console lists
them. ``dispatch`` refuses each call of one before the target check, the
catalog guard, the policy gate and any vendor call, so no approval
request is made and nothing is sent. The refusal gets one
``policy_decision`` audit row, like a policy denial. ``preview_operation``
gives the same answer and writes no audit row, as every preview.
"""

from __future__ import annotations

import uuid
from typing import Any

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors import OperationResult
from meho_backplane.db.models import AuditEventClass, EndpointDescriptor
from meho_backplane.operations._audit import audit_safe, with_audit_receipt
from meho_backplane.operations.ingest.version_labels import (
    UNKNOWN_VERSION_LABEL,
    unknown_label_message,
)

__all__ = ["audit_unknown_version_label", "result_unknown_version_label"]


def result_unknown_version_label(
    descriptor: EndpointDescriptor, op_id: str, duration_ms: float
) -> OperationResult | None:
    """The ``unknown_version_label`` result of an imported row, or ``None``."""
    if descriptor.source_kind != "ingested":
        return None
    message = unknown_label_message(
        product=descriptor.product, version=descriptor.version, impl_id=descriptor.impl_id
    )
    if message is None:
        return None
    return OperationResult(
        status="error",
        op_id=op_id,
        error=message,
        duration_ms=duration_ms,
        extras={"error_code": UNKNOWN_VERSION_LABEL, "op_id": op_id},
    )


async def audit_unknown_version_label(
    result: OperationResult,
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params_hash: str,
) -> OperationResult:
    """Write the ``policy_decision`` row for *result*; return it with the row id.

    The write is fail-open, like every refusal row: when it fails, the
    error is logged and the caller still gets the refusal, without an
    ``audit_id``.
    """
    receipt = await audit_safe(
        audit_id=uuid.uuid4(),
        event_class=AuditEventClass.POLICY_DECISION,
        operator=operator,
        descriptor=descriptor,
        target=target,
        params_hash=params_hash,
        result_status="denied",
        duration_ms=result.duration_ms,
        error_extras=dict(result.extras) if result.extras else None,
    )
    return with_audit_receipt(result, receipt)
