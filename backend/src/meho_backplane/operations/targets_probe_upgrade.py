# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Upgrade step: ``targets.probe`` needs no approval again.

Release 0.50 stored ``targets.probe`` as a change: risk level ``caution``
with approval on, so an agent waited for a person on every probe, also
right after a person approved the target's registration. It is now a read
at ``safe`` with no approval
(:mod:`meho_backplane.connectors.targets.probe`). Registration never
lowers a stored value, so on an existing install the row would keep
``caution``.

:func:`restore_targets_probe_defaults` sets that row to the values the
operation registers now. It changes the row only when all of this is true:

* the row is the built-in ``targets.probe`` row (no tenant);
* the row is enabled;
* the row holds exactly the values release 0.50 wrote: the effect
  ``change``, ``caution`` and approval on;
* the new values are ``safe`` with no approval.

Any other row keeps its values. So a disabled row, a stricter level or
other values set by hand stay as they are. Operator overrides live in
their own table and are not touched: an admin who wants the probe to wait
sets its risk level with ``meho connector edit-op``.
"""

from __future__ import annotations

from typing import Final

import structlog

from meho_backplane.db.models import EndpointDescriptor

__all__ = ["restore_targets_probe_defaults"]

_KEY: Final[tuple[str, str, str, str]] = ("targets", "1.x", "targets-registry", "targets.probe")


def restore_targets_probe_defaults(
    existing: EndpointDescriptor,
    *,
    safety_level: str,
    requires_approval: bool,
) -> bool:
    """Set the stored ``targets.probe`` row to its new values; return whether it changed.

    Runs before registration writes the new facts, so ``existing.effect``
    still holds the stored one.
    """
    key = (existing.product, existing.version, existing.impl_id, existing.op_id)
    if key != _KEY or existing.tenant_id is not None or not existing.is_enabled:
        return False
    if (safety_level, requires_approval) != ("safe", False):
        return False
    stored = (existing.effect, existing.safety_level, existing.requires_approval)
    if stored != ("change", "caution", True):
        return False
    existing.safety_level = safety_level
    existing.requires_approval = requires_approval
    structlog.get_logger().info(
        "targets_probe_defaults_restored",
        op_id=existing.op_id,
        safety_level=safety_level,
        requires_approval=requires_approval,
    )
    return True
