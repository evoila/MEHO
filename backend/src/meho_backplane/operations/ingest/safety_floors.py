# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Safety floors for ingested operations.

Four sources raise the parsed safety of an ingested operation:

* a connector-owned floor, registered in code by the connector module. It
  sees the full answer schema of the operation, with the shared schemas it
  uses, and it may set the op class of the operation (``op_class``): one of
  ``credential_read``, ``credential_write``, ``credential_mint`` or ``write``.
  MEHO stores the class on the row, so every process applies it. A class
  the package declared for this connector's operation
  (:func:`~meho_backplane.op_classes.declared_connector_op_class`) is set
  after the floor, unless the floor already set a secret class. When both
  set a secret class and the two differ, an ingest that stores the class
  stops; a read of a stored row takes the row's stored class;
* the per-spec ``safety_overlay`` declared on the catalog row; and
* the op class of the operation: a read whose answer holds credentials
  (``credential_read``, see :mod:`meho_backplane.operations.credential_read`)
  is at least ``caution`` and waits for a person's approval, and an
  operation that writes or makes a credential (``credential_write``,
  ``credential_mint``) waits for a person's approval; and
* the caller-address marker: an operation with a parameter that holds an
  address MEHO connects to (``x-meho-caller-address: true``, see
  :mod:`meho_backplane.operations.caller_address`) is at least ``caution``
  and waits for a person's approval. A connector's spec corrections set
  the marker.

Each floor runs after the one before it and only raises: it never lowers a
safety level and never clears ``requires_approval``. The op class floor and
the caller-address floor are the last and lowest bounds. They need no
catalog row and no overlay list: a marker on the operation is enough.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Final

from meho_backplane.broadcast.events import resolve_op_class
from meho_backplane.op_classes import (
    CONNECTOR_OP_CLASSES,
    CREDENTIAL_CHANGE_OP_CLASSES,
    CREDENTIAL_OP_CLASSES,
    declared_connector_op_class,
)
from meho_backplane.operations.caller_address import (
    has_caller_address,
    raise_for_caller_address,
)
from meho_backplane.operations.credential_read import (
    has_credential_read_floor,
    raise_for_credential_read,
)
from meho_backplane.operations.ingest.catalog import safety_overlay_for
from meho_backplane.operations.ingest.exceptions import InvalidOpClassError
from meho_backplane.operations.ingest.schemas import EndpointDescriptorProto, SafetyLevel
from meho_backplane.operations.ingest.version_labels import rules_label
from meho_backplane.operations.switch_registration import check_switch_names

if TYPE_CHECKING:
    from meho_backplane.db.models import EndpointDescriptor

__all__ = [
    "FLOOR_OP_CLASSES",
    "apply_safety_floor",
    "has_safety_floor",
    "register_ingest_safety_floor",
    "secret_classes_that_differ",
]

IngestSafetyFloor = Callable[[str, EndpointDescriptorProto], EndpointDescriptorProto]
_FLOORS: dict[tuple[str, str], IngestSafetyFloor] = {}

#: The classes a connector floor may set. Every place that reads the class of
#: an operation reads the class stored on the row first
#: (:mod:`meho_backplane.operations.op_class_of`), so MEHO has a rule for each
#: of them on every call.
FLOOR_OP_CLASSES: Final[frozenset[str]] = CONNECTOR_OP_CLASSES

_SAFETY_RANK: dict[SafetyLevel, int] = {"safe": 0, "caution": 1, "dangerous": 2, "destructive": 3}


def register_ingest_safety_floor(*, product: str, impl_id: str, floor: IngestSafetyFloor) -> None:
    """Register a connector-owned floor during the connector module import."""
    _FLOORS[(product, impl_id)] = floor


def _apply_catalog_overlay(
    *, product: str, version: str, proto: EndpointDescriptorProto
) -> EndpointDescriptorProto:
    """Raise *proto* by every matching catalog overlay rule.

    Returns *proto* itself when no rule matches, and a copy when at least one
    rule matches, so :func:`has_safety_floor` sees the op as governed.
    """
    rules = [
        rule
        for rule in safety_overlay_for(product, version)
        if rule.matches(proto.method, proto.path)
    ]
    if not rules:
        return proto
    safety_level = proto.safety_level
    requires_approval = proto.requires_approval
    for rule in rules:
        if _SAFETY_RANK[rule.safety_level] > _SAFETY_RANK[safety_level]:
            safety_level = rule.safety_level
        requires_approval = requires_approval or rule.requires_approval
    return proto.model_copy(
        update={"safety_level": safety_level, "requires_approval": requires_approval}
    )


def _apply_credential_read_floor(proto: EndpointDescriptorProto) -> EndpointDescriptorProto:
    """Raise a credential read to at least ``caution`` with approval.

    Returns *proto* itself when the op is not a credential read, and a copy
    otherwise, so :func:`has_safety_floor` sees every credential read as
    governed.
    """
    if not has_credential_read_floor(proto.op_id, stored_op_class=proto.op_class):
        return proto
    safety_level, requires_approval = raise_for_credential_read(
        proto.op_id,
        stored_op_class=proto.op_class,
        safety_level=proto.safety_level,
        requires_approval=proto.requires_approval,
    )
    return proto.model_copy(
        update={"safety_level": safety_level, "requires_approval": requires_approval}
    )


_CREDENTIAL_CHANGE_CLASSES: Final[frozenset[str]] = CREDENTIAL_CHANGE_OP_CLASSES


def _apply_credential_change_floor(proto: EndpointDescriptorProto) -> EndpointDescriptorProto:
    """Turn approval on for an operation that writes or makes a credential.

    Returns *proto* itself when the op is not such an operation, and a copy
    otherwise, so :func:`has_safety_floor` sees every such operation as
    governed. The risk level stays as it is.
    """
    if resolve_op_class(proto.op_id, proto.op_class) not in _CREDENTIAL_CHANGE_CLASSES:
        return proto
    return proto.model_copy(update={"requires_approval": True})


def _apply_caller_address_floor(proto: EndpointDescriptorProto) -> EndpointDescriptorProto:
    """Raise an op with a caller-address parameter to at least ``caution`` with approval.

    Returns *proto* itself when no parameter carries the marker, and a copy
    otherwise, so :func:`has_safety_floor` sees every marked op as governed.
    """
    if not has_caller_address(proto.parameter_schema):
        return proto
    safety_level, requires_approval = raise_for_caller_address(
        proto.parameter_schema,
        safety_level=proto.safety_level,
        requires_approval=proto.requires_approval,
    )
    return proto.model_copy(
        update={"safety_level": safety_level, "requires_approval": requires_approval}
    )


def _check_op_class(proto: EndpointDescriptorProto) -> None:
    """Refuse an op class that a connector floor set and that is not allowed."""
    if proto.op_class is not None and proto.op_class not in FLOOR_OP_CLASSES:
        raise InvalidOpClassError(
            f"operation {proto.op_id!r}: a safety floor set the op class "
            f"{proto.op_class!r}, which is not allowed. Allowed classes: "
            f"{', '.join(sorted(FLOOR_OP_CLASSES))}."
        )


def _two_secret_classes(floor_class: str | None, declared: str | None) -> bool:
    return (
        floor_class in CREDENTIAL_OP_CLASSES
        and declared in CREDENTIAL_OP_CLASSES
        and floor_class != declared
    )


def secret_classes_that_differ(
    *, product: str, version: str, impl_id: str, proto: EndpointDescriptorProto
) -> tuple[str, str] | None:
    """The connector floor's and the package's secret classes of *proto*, when they differ.

    An ingest of such an operation stops (:func:`apply_safety_floor`).
    ``None`` when the two agree or at most one of them is a secret class.
    """
    version = rules_label(product=product, version=version, impl_id=impl_id)
    floor = _FLOORS.get((product, impl_id))
    floor_class = (floor(version, proto) if floor is not None else proto).op_class
    declared = declared_connector_op_class(product, impl_id, proto.op_id)
    if floor_class is None or declared is None or not _two_secret_classes(floor_class, declared):
        return None
    return floor_class, declared


def _apply_declared_class(
    *,
    product: str,
    impl_id: str,
    proto: EndpointDescriptorProto,
    stored_row: EndpointDescriptor | None,
) -> EndpointDescriptorProto:
    """Set the class a package declared for this connector's operation.

    A secret class the floor set stays: a declared class never replaces it.
    When the floor and the package set two different secret classes, an
    ingest that stores the class stops with :class:`InvalidOpClassError`:
    one operation has one secret class. A read of a stored row
    (*stored_row*) never stops: it takes the row's stored class.
    """
    declared = declared_connector_op_class(product, impl_id, proto.op_id)
    if _two_secret_classes(proto.op_class, declared):
        if stored_row is not None:
            return proto.model_copy(update={"op_class": stored_row.op_class})
        raise InvalidOpClassError(
            f"operation {proto.op_id!r} of connector {product}/{impl_id}: the connector's "
            f"safety floor sets the secret class {proto.op_class!r}, and the package marks "
            f"the operation {declared!r}. One operation can have only one secret class. "
            "Change the floor or the mark so that they agree."
        )
    if declared is None or declared == proto.op_class or proto.op_class in CREDENTIAL_OP_CLASSES:
        return proto
    return proto.model_copy(update={"op_class": declared})


def has_safety_floor(
    *, product: str, version: str, impl_id: str, proto: EndpointDescriptorProto
) -> bool:
    """Return whether any of the five floors governs *proto*."""
    applied = apply_safety_floor(product=product, version=version, impl_id=impl_id, proto=proto)
    return applied is not proto


def apply_safety_floor(
    *,
    product: str,
    version: str,
    impl_id: str,
    proto: EndpointDescriptorProto,
    stored_row: EndpointDescriptor | None = None,
) -> EndpointDescriptorProto:
    """Apply the connector floor, the catalog overlay, then the three marker floors, to *proto*.

    An ingest that stores the class passes no *stored_row*: two different
    secret classes from the floor and the package stop it. A read of a
    stored row passes the row and never stops: the row's stored class
    counts, and the switch check of the schema is left to the caller.

    The floor and the overlay run with the known label that *version*
    matches (:func:`~meho_backplane.operations.ingest.version_labels.rules_label`).
    """
    version = rules_label(product=product, version=version, impl_id=impl_id)
    if stored_row is None:
        check_switch_names(proto.parameter_schema, op_id=proto.op_id)
    floor = _FLOORS.get((product, impl_id))
    floored = floor(version, proto) if floor is not None else proto
    _check_op_class(floored)
    floored = _apply_declared_class(
        product=product, impl_id=impl_id, proto=floored, stored_row=stored_row
    )
    overlaid = _apply_catalog_overlay(product=product, version=version, proto=floored)
    return _apply_caller_address_floor(
        _apply_credential_change_floor(_apply_credential_read_floor(overlaid))
    )
