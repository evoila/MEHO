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

MEHO's code keeps safety rules for imported operations under a connector
name (a safety floor, corrections of the API file, marks, and the catalog's
overlay and allow list) and applies them at import, by the name of the
import. So at run time a class that accepts ingested operations runs an
imported operation only when it was imported under one of the class's own
names: a product and connector name the class is registered under, in the
view of the target's tenant (:func:`import_name_refusal`). MEHO does not
compare rule sets. The name check passes for every version label of the
own name; which rules then hold is decided by the import's label. The
version label is checked by the class's version range, as before.
Otherwise the call is refused with ``imported_under_another_name``, at the
same places and in the same way.

The import runs the catalog's rules under the catalog version its label
belongs to and stores that version on each row (``rules_version``, see
:mod:`~meho_backplane.operations.ingest.rules_version`). A row that an older
release stored may not have had those rules (:func:`stored_rules_refusal`).
Such a row does not run until its API file is imported again, at the same
places and in the same way:

* ``unknown_version_label``: the row's label (or its stored catalog
  version) belongs to none of the product's catalog versions. MEHO cannot
  tell which rules hold for it.
* ``rules_not_applied``: the row was stored before MEHO kept the rules
  version, under a label more exact than its catalog version (``9.0.2``
  for ``9.0``). The rules of ``9.0`` did not run on it. The same code
  answers a row whose stored catalog version is not the one today's
  catalog gives its label: the catalog took a more exact row (``9.0.2``
  next to ``9.0``) after the import.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final
from uuid import UUID

from meho_backplane.connectors import OperationResult

if TYPE_CHECKING:
    from meho_backplane.connectors.base import Connector

__all__ = [
    "IMPORTED_UNDER_ANOTHER_NAME",
    "INGESTED_OPS_NOT_ACCEPTED",
    "INGESTED_REFUSALS",
    "RULES_NOT_APPLIED",
    "UNKNOWN_VERSION_LABEL",
    "IngestedOperationsNotAccepted",
    "accepts_ingested_operations",
    "assert_ingest_target_accepts",
    "build_ingested_ops_not_accepted_detail",
    "import_name_refusal",
    "ingested_class_refusal",
    "ingested_ops_refusal_message",
    "result_ingested_ops_not_accepted",
    "result_ingested_refusal",
    "stored_rules_refusal",
]

#: The ``error_code`` of a refused ingested operation.
INGESTED_OPS_NOT_ACCEPTED: Final = "ingested_ops_not_accepted"

#: The ``error_code`` of an imported operation whose import name is not a name
#: of the connector class that would run it.
IMPORTED_UNDER_ANOTHER_NAME: Final = "imported_under_another_name"

#: The ``error_code`` of an imported operation whose version label belongs to
#: none of its product's catalog versions.
UNKNOWN_VERSION_LABEL: Final = "unknown_version_label"

#: The ``error_code`` of an imported operation stored before the import ran the
#: catalog's rules under the catalog version its label belongs to.
RULES_NOT_APPLIED: Final = "rules_not_applied"

#: Every ``error_code`` with which MEHO refuses an ingested operation before it runs.
INGESTED_REFUSALS: Final = frozenset(
    {
        INGESTED_OPS_NOT_ACCEPTED,
        IMPORTED_UNDER_ANOTHER_NAME,
        UNKNOWN_VERSION_LABEL,
        RULES_NOT_APPLIED,
    }
)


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


def _own_names(cls: type[Connector], tenant_id: UUID | None) -> list[tuple[str, str]]:
    """The names *cls* is registered under in the view of *tenant_id*: ``(product, impl_id)``.

    The view is the one the resolver picks the class from
    (:func:`~meho_backplane.connectors.registry.connectors_for_tenant`). A
    product wildcard row (a product with no version and no impl id) gives
    the class the name it declares itself, only for that same product. A
    class registered under another explicit name does not own its declared
    name. The version label is not part of the name.
    """
    from meho_backplane.connectors.registry import connectors_for_tenant

    keys = [
        key for key, registered in connectors_for_tenant(tenant_id).items() if registered is cls
    ]
    names = {(product, impl_id) for product, _version, impl_id in keys if impl_id}
    wildcard_products = {
        product for product, version, impl_id in keys if not version and not impl_id
    }
    if cls.impl_id and cls.product in wildcard_products:
        names.add((cls.product, cls.impl_id))
    return sorted(names)


def import_name_refusal(
    cls: type[Connector], *, product: str, impl_id: str, tenant_id: UUID | None
) -> str | None:
    """Why *cls* does not run an operation imported under this name, or ``None``.

    The product and the connector name (``impl_id``) of the import must be
    one of the names of *cls* in the view of *tenant_id*, the tenant of the
    target. Any other name is refused. The name check passes for every
    version label of the own name.
    """
    own = _own_names(cls, tenant_id)
    if (product, impl_id) in own:
        return None
    names = ", ".join("/".join(name) for name in own) or "none"
    return (
        f"this operation was imported under the name {product}/{impl_id}; connector "
        f"{cls.__name__} runs an imported operation only under a name it registers "
        f"({names}). Import the description under a name the connector registers"
    )


def stored_rules_refusal(
    *, product: str, version: str, impl_id: str, rules_version: str | None
) -> tuple[str, str] | None:
    """The code and the reason why a stored imported row may lack its catalog rules, or ``None``.

    *version* is the row's label and *rules_version* the catalog version the
    import stored (``None`` for a product with no catalog row, and for a
    row stored before MEHO kept it).
    """
    # Imported here: the ingest package imports this module (a top-level
    # import would be circular).
    from meho_backplane.operations.ingest.rules_version import (
        UnknownRulesVersionError,
        catalog_versions,
        rules_version_for,
        stored_rules_version_for,
    )

    try:
        rules = stored_rules_version_for(
            product=product, version=version, impl_id=impl_id, stored=rules_version
        )
        # The rules the label gets from today's catalog. A stored rules
        # version must be these: a catalog that took a more exact row since
        # the import (``9.0.2`` next to ``9.0``) has rules that did not run.
        expected = rules_version_for(product=product, version=version, impl_id=impl_id)
    except UnknownRulesVersionError:
        versions = catalog_versions(product)
        known = (
            f"under the versions {', '.join(versions)} only"
            if versions
            else "under no version any more"
        )
        imported = (
            f"the version label {version!r}"
            if rules_version is None
            else f"the label {version!r} with the rules of version {rules_version!r}"
        )
        return UNKNOWN_VERSION_LABEL, (
            f"this operation was imported under {imported}, and MEHO has safety rules "
            f"for product {product!r} {known}. MEHO cannot tell "
            "which safety rules hold for it, so it does not run. Import the API file "
            "under a label that starts with one of these versions"
        )
    if rules_version is None and rules is not None and rules != version:
        return RULES_NOT_APPLIED, (
            f"this operation was imported under the label {version!r} before MEHO kept "
            "the catalog version whose safety rules an import uses, so the safety rules "
            f"of version {rules!r} did not run on it. It does not run until the API file "
            "is imported again under the same label"
        )
    if rules_version is not None and rules_version != expected:
        return RULES_NOT_APPLIED, (
            f"this operation was imported under the label {version!r} with the safety "
            f"rules of version {rules_version!r}, and MEHO now has safety rules of version "
            f"{expected!r} for this label. Those rules did not run on it. It does not run "
            "until the API file is imported again under the same label"
        )
    return None


def ingested_class_refusal(
    cls: type[Connector],
    *,
    product: str,
    version: str,
    impl_id: str,
    rules_version: str | None,
    tenant_id: UUID | None,
) -> tuple[str, str] | None:
    """The code and the reason with which MEHO refuses an imported operation on *cls*, or ``None``.

    The three checks of the module text, in this order: the class accepts
    ingested operations, the product and connector name of the import are
    one of the class's own names in the view of *tenant_id*, and the import
    ran the catalog's rules for its label (:func:`stored_rules_refusal`).
    """
    if not accepts_ingested_operations(cls):
        return INGESTED_OPS_NOT_ACCEPTED, ingested_ops_refusal_message(cls)
    reason = import_name_refusal(cls, product=product, impl_id=impl_id, tenant_id=tenant_id)
    if reason is not None:
        return IMPORTED_UNDER_ANOTHER_NAME, reason
    return stored_rules_refusal(
        product=product, version=version, impl_id=impl_id, rules_version=rules_version
    )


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
