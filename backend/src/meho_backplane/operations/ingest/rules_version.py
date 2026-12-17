# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The catalog rules version an import's version label belongs to (#8129).

The catalog keeps the safety overlay, the attributes overlay and the allow
list of a product under one version, for example ``9.0`` or ``1.x``. An
operator may import an API file under a more exact label, for example
``9.0.2``. MEHO keeps that label in the connector name, and reads the rules
under the catalog version that the label belongs to:

* A label belongs to a catalog version when it starts with the same
  numbers; ``x`` stands for any number. ``9.0.2`` belongs to ``9.0``,
  ``9.01`` does not, and ``1.29`` belongs to ``1.x``. A label with other
  signs (``8.0U3``) belongs only to a version written the same way.
* When more than one catalog version fits, the one with the most numbers
  wins. Between two with as many numbers, the one without ``x`` wins:
  ``1.5`` gets ``1`` before ``1.x``.
* A product with no catalog row has no rules version. Its rules run under
  the label, as before.
* A product with catalog rows whose versions all miss the label is refused
  (:class:`UnknownRulesVersionError`): MEHO cannot tell which rules hold,
  so it stores nothing.

The import stores the rules version on each operation row
(``endpoint_descriptor.rules_version``).
"""

from __future__ import annotations

import re
from typing import Final

from meho_backplane.operations.ingest import catalog
from meho_backplane.operations.ingest.exceptions import UncoveredVersionLabel

__all__ = [
    "UnknownRulesVersionError",
    "catalog_versions",
    "rules_version_for",
    "stored_rules_version_for",
]

_NUMBERS: Final = re.compile(r"\d+(\.\d+)*", re.ASCII)
_FAMILY: Final = re.compile(r"\d+(\.\d+)*(\.x)?", re.ASCII)


class UnknownRulesVersionError(UncoveredVersionLabel):
    """The label belongs to none of the product's catalog versions.

    A kind of :class:`UncoveredVersionLabel`, so REST answers 422 and MCP
    answers ``-32602`` with the same detail shape.
    """

    def __init__(self, *, product: str, version: str, impl_id: str, known: list[str]) -> None:
        self.product = product
        self.version = version
        self.impl_id = impl_id
        self.candidates = []
        known_text = ", ".join(known) if known else "none"
        ValueError.__init__(
            self,
            f"MEHO has safety rules for product {product!r} under the versions "
            f"{known_text}, and the label {version!r} belongs to none of them. "
            "A label belongs to a version when it starts with the same numbers; x "
            "stands for any number. MEHO cannot tell which safety rules hold, so it "
            "stores nothing. Import the API file under a label that starts with one "
            "of these versions.",
        )


def _belongs(label: str, family: str) -> bool:
    if label == family:
        return True
    if not _NUMBERS.fullmatch(label) or not _FAMILY.fullmatch(family):
        return False
    parts = label.split(".")
    for index, part in enumerate(family.split(".")):
        if part == "x":
            return True
        if index >= len(parts) or parts[index] != part:
            return False
    return True


def catalog_versions(product: str) -> list[str]:
    """The versions of *product*'s catalog rows, sorted."""
    return sorted({e.version for e in catalog.load_catalog().entries if e.product == product})


def rules_version_for(*, product: str, version: str, impl_id: str) -> str | None:
    """The catalog version whose rules hold for *version*, or ``None`` with no catalog row.

    Raises :class:`UnknownRulesVersionError` when the product has catalog
    rows and *version* belongs to none of them.
    """
    known = catalog_versions(product)
    if not known:
        return None
    fits = [family for family in known if _belongs(version, family)]
    if not fits:
        raise UnknownRulesVersionError(
            product=product, version=version, impl_id=impl_id, known=known
        )
    if version in fits:
        return version
    return max(fits, key=_exactness)


def _exactness(family: str) -> tuple[int, bool, str]:
    parts = family.split(".")
    return (sum(p != "x" for p in parts), "x" not in parts, family)


def stored_rules_version_for(
    *, product: str, version: str, impl_id: str, stored: str | None
) -> str | None:
    """Resolve the active catalog rules version for an already-stored row.

    A non-null *stored* rules version must still exist verbatim in the current
    catalog for *product*; if the catalog removed it (or removed all entries
    for *product*), raise :exc:`UnknownRulesVersionError` rather than falling
    back to ``None`` or a broader catalog family. Legacy rows with
    ``stored is None`` infer their rules version from *version*.
    """
    known = catalog_versions(product)
    if stored is not None:
        if stored in known:
            return stored
        raise UnknownRulesVersionError(
            product=product, version=stored, impl_id=impl_id, known=known
        )
    return rules_version_for(product=product, version=version, impl_id=impl_id)
