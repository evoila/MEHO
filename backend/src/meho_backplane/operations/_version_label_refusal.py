# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Refuse a stored imported operation that the connector's rules in code do not let run.

The rules a connector keeps in code are found by product, connector name and
the known version label that a label matches
(:mod:`~meho_backplane.operations.ingest.version_labels`). A row an install
stored earlier can fall outside them. ``dispatch`` refuses each call of such
a row before the target check, the catalog guard, the policy gate and any
vendor call, so no approval request is made and nothing is sent. The refusal
gets one ``policy_decision`` audit row, like a policy denial.
``preview_operation`` gives the same answer and writes no audit row, as every
preview. Three cases, checked in this order:

* ``unknown_version_label``: the row's label matches none of the known labels
  of a connector name that has known labels.
* ``not_on_allow_list``: the connector's allow list leaves the operation out,
  so an import drops it; a row an earlier import stored is not run either.
* ``stored_weaker_than_rule``: the row's label is not itself a known label
  (it matches one by its line, for example ``9.0.2`` for ``9.0``), and its
  stored risk level is lower, or its approval mark is off where the rule
  turns it on, than a fresh import under the matched label gives
  (:mod:`~meho_backplane.operations.ingest.stored_posture`), or MEHO cannot
  tell what a fresh import gives. A fresh import corrects such a row. A row
  under a known label itself is not compared: its import ran the rules.

The rows stay stored and the console lists them. No stored level changes.
"""

from __future__ import annotations

import uuid
from typing import Any, Final

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors import OperationResult
from meho_backplane.db.models import AuditEventClass, EndpointDescriptor
from meho_backplane.operations._audit import audit_safe, with_audit_receipt

__all__ = [
    "STORED_WEAKER_THAN_RULE",
    "audit_unknown_version_label",
    "result_unknown_version_label",
]

#: The ``error_code`` of a row stored with a weaker rule than its connector gives.
STORED_WEAKER_THAN_RULE: Final = "stored_weaker_than_rule"

_SAFETY_RANK: Final = {"safe": 0, "caution": 1, "dangerous": 2, "destructive": 3}


def result_unknown_version_label(
    descriptor: EndpointDescriptor, op_id: str, duration_ms: float
) -> OperationResult | None:
    """The refusal of a stored imported row (one of the three cases), or ``None``."""
    if descriptor.source_kind != "ingested":
        return None
    # Imported here: the ingest package imports ``audit_cutover``, which loads
    # the dispatcher, which loads this module.
    from meho_backplane.operations.ingest.op_allowlist import (
        NOT_ON_ALLOW_LIST,
        outside_allow_list,
    )
    from meho_backplane.operations.ingest.stored_posture import MISSING_DELETE_DECISION
    from meho_backplane.operations.ingest.version_labels import (
        UNKNOWN_VERSION_LABEL,
        rules_label,
        unknown_label_message,
    )

    product, version, impl_id = descriptor.product, descriptor.version, descriptor.impl_id
    message = unknown_label_message(product=product, version=version, impl_id=impl_id)
    if message is not None:
        return _refusal(UNKNOWN_VERSION_LABEL, message, op_id, duration_ms)
    method, path = (descriptor.method or "").upper(), descriptor.path or ""
    if outside_allow_list(
        product=product, version=version, impl_id=impl_id, method=method, path=path
    ):
        return _refusal(
            NOT_ON_ALLOW_LIST,
            f"{NOT_ON_ALLOW_LIST}: the allow list of connector {product}/{impl_id} leaves "
            f"out {method} {path}, so MEHO does not run it. An import drops it too",
            op_id,
            duration_ms,
        )
    known = rules_label(product=product, version=version, impl_id=impl_id)
    if known == version:
        return None
    weaker = _weaker_than_rule(descriptor, known=known, method=method, path=path)
    if weaker is None:
        return None
    if weaker == MISSING_DELETE_DECISION:
        return _refusal(
            STORED_WEAKER_THAN_RULE,
            f"{STORED_WEAKER_THAN_RULE}: this operation of connector {product}/{impl_id} was "
            f"imported under the label {version!r} before MEHO kept the facts it needs to "
            f"check it against the rules its connector gives under {known!r}, so nothing "
            "runs. Import the description again: meho connector ingest --product "
            f"{product} --version {version} --impl {impl_id} --spec <the API description>. "
            "A change that a person made to its risk level or approval stays",
            op_id,
            duration_ms,
        )
    return _refusal(
        STORED_WEAKER_THAN_RULE,
        f"{STORED_WEAKER_THAN_RULE}: this operation of connector {product}/{impl_id} was "
        f"stored under the label {version!r} and does not hold the rule its connector "
        f"gives under {known!r}: {weaker}. Import this description again; nothing runs until "
        "then. A change that a person made to its risk level or approval stays",
        op_id,
        duration_ms,
    )


def _weaker_than_rule(
    descriptor: EndpointDescriptor, *, known: str, method: str, path: str
) -> str | None:
    """How the stored row is weaker than a fresh import under *known* gives, or ``None``.

    A row that MEHO cannot decide (``FreshImportPosture.undecided``) counts
    as weaker: it needs a fresh import too.
    """
    from meho_backplane.operations.ingest.stored_posture import fresh_import_posture

    if not method or not path:
        return None
    fresh = fresh_import_posture(descriptor, known=known, method=method, path=path)
    if fresh.undecided is not None:
        return fresh.undecided
    expected_level, expected_approval = fresh.safety_level, fresh.requires_approval
    # The code's own values: an override of a person sits on top of them.
    stored_level = descriptor.code_safety_level or descriptor.safety_level
    stored_approval = (
        descriptor.requires_approval
        if descriptor.code_requires_approval is None
        else descriptor.code_requires_approval
    )
    if _SAFETY_RANK[stored_level] < _SAFETY_RANK[expected_level]:
        return f"stored {stored_level}, the rule gives {expected_level}"
    if expected_approval and not stored_approval:
        return "stored without approval, the rule asks for it"
    return None


def _refusal(code: str, message: str, op_id: str, duration_ms: float) -> OperationResult:
    return OperationResult(
        status="error",
        op_id=op_id,
        error=message,
        duration_ms=duration_ms,
        extras={"error_code": code, "op_id": op_id},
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
