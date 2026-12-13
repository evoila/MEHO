# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Ingested operations run only on a connector class that accepts them.

An ingested operation sends the method and path of its API file with the
login of the connector class the target resolves to. It runs none of the
checks that the hand-written operations of that class run. So a class
says whether ingested operations may run on it, with
:attr:`~meho_backplane.connectors.base.Connector.accepts_ingested_operations`
(default ``False``). The generic and profiled classes accept them, and so
do the hand-written classes built to serve an ingested catalog.

MEHO checks this in two places:

* **At ingest.** :meth:`~meho_backplane.operations.ingest.IngestionPipelineService.ingest`
  refuses an API file under the connector name of a class that does not
  accept ingested operations (:func:`assert_ingest_target_accepts`), before
  it reads the file or writes a row. REST answers 422, MCP ``-32602``.
* **At run time.** The dispatcher picks the class from the target. When the
  class does not accept ingested operations, the call is refused with
  ``ingested_ops_not_accepted``: before it waits for approval, again when
  an approved call runs, and in ``preview_operation``. No request reaches
  the vendor.

MEHO's code holds safety rules for an imported operation under a connector
name (product and implementation id, for the catalog also the version): a
safety floor, a per-operation or batch correction of the API file, the op
classes and per-call marks a connector declares, and the catalog's safety
overlay and operation allow list. MEHO applies them at import, by the name
of the import. So at run time a class that accepts ingested operations
runs an imported operation only when the import name holds the same rules
as one of the class's own names (:func:`import_name_refusal`). Otherwise
the call is refused with ``imported_under_another_name``, at the same
places and in the same way.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final

from meho_backplane.connectors import OperationResult

if TYPE_CHECKING:
    from meho_backplane.connectors.base import Connector

__all__ = [
    "IMPORTED_UNDER_ANOTHER_NAME",
    "INGESTED_OPS_NOT_ACCEPTED",
    "INGESTED_REFUSALS",
    "IngestedOperationsNotAccepted",
    "accepts_ingested_operations",
    "assert_ingest_target_accepts",
    "build_ingested_ops_not_accepted_detail",
    "import_name_refusal",
    "ingested_class_refusal",
    "ingested_ops_refusal_message",
    "result_ingested_ops_not_accepted",
    "result_ingested_refusal",
]

#: The ``error_code`` of a refused ingested operation.
INGESTED_OPS_NOT_ACCEPTED: Final = "ingested_ops_not_accepted"

#: The ``error_code`` of an imported operation whose import name does not hold
#: the safety rules of the connector class that would run it.
IMPORTED_UNDER_ANOTHER_NAME: Final = "imported_under_another_name"

#: Every ``error_code`` with which the class of the target refuses an ingested operation.
INGESTED_REFUSALS: Final = frozenset({INGESTED_OPS_NOT_ACCEPTED, IMPORTED_UNDER_ANOTHER_NAME})


def accepts_ingested_operations(cls: type[Connector]) -> bool:
    """True when ingested operations may run on *cls*."""
    return bool(cls.accepts_ingested_operations)


def ingested_ops_refusal_message(cls: type[Connector]) -> str:
    """The reason shown to the caller. It names the class, never a param."""
    return (
        f"connector {cls.__name__} runs only its own hand-written operations; "
        f"operations ingested from an API file do not run on it. Use the "
        f"connector's hand-written operations instead"
    )


def result_ingested_ops_not_accepted(
    op_id: str, message: str, duration_ms: float
) -> OperationResult:
    """The ``ingested_ops_not_accepted`` result: nothing was sent to the vendor."""
    return result_ingested_refusal(INGESTED_OPS_NOT_ACCEPTED, op_id, message, duration_ms)


def result_ingested_refusal(
    code: str, op_id: str, message: str, duration_ms: float
) -> OperationResult:
    """The result of a refusal in :data:`INGESTED_REFUSALS`: nothing was sent to the vendor."""
    return OperationResult(
        status="error",
        op_id=op_id,
        error=f"{code}: {message}",
        duration_ms=duration_ms,
        extras={"error_code": code, "op_id": op_id},
    )


_Rules = tuple[object, ...]


def _rules_under(product: str, version: str, impl_id: str) -> _Rules:
    """The safety rules MEHO's code holds for an import under this name.

    The connector floor, the two corrections of the API file, the op
    classes and per-call marks of the connector, and the catalog's safety
    overlay and operation allow list. Two names hold the same rules when
    these are equal: the same functions and the same marks.
    """
    from meho_backplane.op_classes import connector_marks_of
    from meho_backplane.operations.ingest.catalog import op_allowlist_for, safety_overlay_for
    from meho_backplane.operations.ingest.safety_floors import floor_registered_for
    from meho_backplane.operations.ingest.spec_corrections import corrections_registered_for

    return (
        floor_registered_for(product, impl_id),
        *corrections_registered_for(product, impl_id),
        *connector_marks_of(product, impl_id),
        safety_overlay_for(product, version),
        op_allowlist_for(product, version),
    )


_NO_RULES: Final[_Rules] = (None, None, None, frozenset(), frozenset(), (), None)


def _own_names(cls: type[Connector]) -> list[tuple[str, str, str]]:
    """The names *cls* is registered under: ``(product, version, impl_id)``."""
    from meho_backplane.connectors.registry import all_connectors_v2

    return sorted(key for key, registered in all_connectors_v2().items() if registered is cls)


def import_name_refusal(
    cls: type[Connector], *, product: str, version: str, impl_id: str
) -> str | None:
    """Why *cls* does not run an operation imported under this name, or ``None``.

    When MEHO's code holds safety rules under one of the names of *cls*,
    the import name must hold the same rules as one of them. Two names with
    the same rules (the same floor, the same corrections, the same marks)
    are both fine. A class with no rule under any of its names runs every
    import.
    """
    own = {name: _rules_under(*name) for name in _own_names(cls)}
    held = {name: rules for name, rules in own.items() if rules != _NO_RULES}
    if not held or _rules_under(product, version, impl_id) in held.values():
        return None
    names = ", ".join("/".join(part for part in name if part) for name in held)
    return (
        f"this operation was imported under the name {product}/{version}/{impl_id}; "
        f"on a target of connector {cls.__name__} it runs only when it is imported under "
        f"that connector's own name ({names}), because MEHO's safety rules for that "
        f"connector are kept under that name. Import the description under the "
        f"connector's own name"
    )


def ingested_class_refusal(
    cls: type[Connector], *, product: str, version: str, impl_id: str
) -> tuple[str, str] | None:
    """The code and the reason with which *cls* refuses an imported operation, or ``None``.

    The two checks of the module text, in this order: the class accepts
    ingested operations, and the import name holds the class's safety rules.
    """
    if not accepts_ingested_operations(cls):
        return INGESTED_OPS_NOT_ACCEPTED, ingested_ops_refusal_message(cls)
    reason = import_name_refusal(cls, product=product, version=version, impl_id=impl_id)
    if reason is not None:
        return IMPORTED_UNDER_ANOTHER_NAME, reason
    return None


class IngestedOperationsNotAccepted(ValueError):  # noqa: N818 -- the name states the refusal
    """An ingest names a connector whose class does not accept ingested operations.

    Raised by :func:`assert_ingest_target_accepts` before any spec fetch or
    DB write. Inherits from :class:`ValueError`, like the other caller-input
    ingest errors.
    """

    def __init__(self, *, product: str, version: str, impl_id: str, class_name: str) -> None:
        self.product = product
        self.version = version
        self.impl_id = impl_id
        self.class_name = class_name
        super().__init__(
            f"{INGESTED_OPS_NOT_ACCEPTED}: connector {product}/{version}/{impl_id} is "
            f"served by {class_name}, which runs only its own hand-written "
            f"operations. MEHO does not ingest an API file under its name"
        )


def build_ingested_ops_not_accepted_detail(exc: IngestedOperationsNotAccepted) -> dict[str, Any]:
    """Structured detail of the refusal, shared by the REST 422 and MCP ``-32602``."""
    return {
        "kind": INGESTED_OPS_NOT_ACCEPTED,
        "product": exc.product,
        "version": exc.version,
        "impl_id": exc.impl_id,
        "connector_class": exc.class_name,
        "message": str(exc),
    }


def assert_ingest_target_accepts(*, product: str, version: str, impl_id: str) -> None:
    """Refuse an ingest whose rows would run on a class that does not accept them.

    The rows of an ingest run on the class registered for the triple, or
    on the hand-written class that serves its ``(version, impl_id)`` (the
    ingest registers no shim then). When neither exists, the ingest
    registers a shim, which accepts ingested operations.
    """
    from meho_backplane.connectors.registry import all_connectors_v2
    from meho_backplane.operations.ingest.connector_registration import (
        handrolled_class_for_impl_id,
    )

    cls = all_connectors_v2().get((product, version, impl_id))
    if cls is None:
        cls = handrolled_class_for_impl_id(version=version, impl_id=impl_id)
    if cls is None or accepts_ingested_operations(cls):
        return
    raise IngestedOperationsNotAccepted(
        product=product, version=version, impl_id=impl_id, class_name=cls.__name__
    )
