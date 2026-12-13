# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The version label under which MEHO finds a connector's rules in code.

A connector keeps rules in code for the operations of an API file it
imports: a safety floor, spec corrections, and catalog rows with a safety
overlay, an attributes overlay and an allow list. Some rules act for some
version labels only. So MEHO finds them by product and connector name
(``impl_id``) and by the **known label** that the import's label matches.

* The known labels of a name are the versions of its hand-written classes
  and of its catalog rows. Wildcard entries and the stand-in classes that
  an import makes are not counted.
* A label matches a known label when it starts with the same numbers; x
  stands for any number. The compare goes part by part, between the dots:
  ``9.0.2`` and ``9.0.0.0`` match ``9.0``, ``9.01`` does not, and ``2.11``
  matches ``2.x``. A label made of numbers and dots only can match; a
  label with other signs (``8.0U3``) matches only a known label that is
  written the same way.
* The rules run with the known label (:func:`rules_label`). When more than
  one known label matches, the one with the most numbers wins.
* An import whose label matches no known label of a name that has known
  labels is refused (:func:`assert_version_label_known`), and so is each
  call and preview of a stored row of such an import
  (:func:`unknown_label_message`). Nothing is sent. A name with no known
  labels is not checked, and its rules run with the label as it is.

This is not ``check_version_covered_by_registered_class`` (in
:mod:`~meho_backplane.operations.ingest.connector_registration`). That
check asks whether a class can serve the label (its version range, for
example ``>=8.5,<10.0`` for vCenter); this one asks whether the rules in
code know the label (vCenter: ``8.0`` and ``9.0``). The two answer
different questions, so they stay two functions.
"""

from __future__ import annotations

import re
from typing import Any, Final

__all__ = [
    "UNKNOWN_VERSION_LABEL",
    "UnknownVersionLabelError",
    "assert_version_label_known",
    "build_unknown_version_label_detail",
    "known_labels",
    "label_matches",
    "rules_label",
    "unknown_label_message",
]

#: The ``error_code`` of a refused import, call or preview.
UNKNOWN_VERSION_LABEL: Final = "unknown_version_label"

_NUMBERS: Final = re.compile(r"\d+(\.\d+)*")
_KNOWN_SHAPE: Final = re.compile(r"\d+(\.\d+)*(\.x)?")


def known_labels(*, product: str, impl_id: str) -> tuple[str, ...]:
    """The known labels of ``(product, impl_id)``, sorted."""
    from meho_backplane.connectors.registry import all_connectors_v2
    from meho_backplane.operations.ingest.catalog import load_catalog
    from meho_backplane.operations.ingest.connector_registration import is_ingest_stand_in

    labels = {
        version
        for (entry_product, version, entry_impl_id), cls in all_connectors_v2().items()
        if entry_product == product
        and entry_impl_id == impl_id
        and version
        and not is_ingest_stand_in(cls)
    }
    labels.update(
        entry.version
        for entry in load_catalog().entries
        if entry.product == product and entry.impl_id == impl_id
    )
    return tuple(sorted(labels))


def label_matches(label: str, known: str) -> bool:
    """True when *label* starts with the numbers of *known*; x stands for any number."""
    if label == known:
        return True
    if not _NUMBERS.fullmatch(label) or not _KNOWN_SHAPE.fullmatch(known):
        return False
    label_parts = label.split(".")
    for index, part in enumerate(known.split(".")):
        if part == "x":
            return True
        if index >= len(label_parts) or label_parts[index] != part:
            return False
    return True


def _numbers_in(known: str) -> int:
    return sum(1 for part in known.split(".") if part != "x")


def rules_label(*, product: str, version: str, impl_id: str) -> str:
    """The label the rules in code run with: the matching known label, or *version*."""
    matches = [
        known
        for known in known_labels(product=product, impl_id=impl_id)
        if label_matches(version, known)
    ]
    if version in matches or not matches:
        return version
    return max(matches, key=lambda known: (_numbers_in(known), known))


def unknown_label_message(*, product: str, version: str, impl_id: str) -> str | None:
    """The reason why MEHO refuses *version*, or ``None`` when MEHO knows it."""
    known = known_labels(product=product, impl_id=impl_id)
    if not known or any(label_matches(version, label) for label in known):
        return None
    return (
        f"{UNKNOWN_VERSION_LABEL}: MEHO has rules in code for connector "
        f"{product}/{impl_id} under the version labels {', '.join(known)}, and "
        f"{version!r} matches none of them. A label matches a known label when it "
        "starts with the same numbers; x stands for any number. MEHO cannot tell "
        "which rules hold for this label, so nothing runs. Import the API file "
        "under one of the known labels"
    )


class UnknownVersionLabelError(ValueError):
    """An import names a version label that the connector's rules in code do not know.

    Raised by :func:`assert_version_label_known` before any spec fetch or
    DB write. Inherits from :class:`ValueError`, like the other caller-input
    ingest errors.
    """

    def __init__(self, *, product: str, version: str, impl_id: str, message: str) -> None:
        self.product = product
        self.version = version
        self.impl_id = impl_id
        self.known = known_labels(product=product, impl_id=impl_id)
        super().__init__(message)


def assert_version_label_known(*, product: str, version: str, impl_id: str) -> None:
    """Refuse an import whose label matches no known label of its connector name.

    A label that no class's version range takes gets that answer first
    (``UncoveredVersionLabel`` from ``check_version_covered_by_registered_class``),
    so the caller learns that no class serves it.
    """
    from meho_backplane.operations.ingest.connector_registration import (
        check_version_covered_by_registered_class,
    )

    message = unknown_label_message(product=product, version=version, impl_id=impl_id)
    if message is not None:
        check_version_covered_by_registered_class(product=product, version=version, impl_id=impl_id)
        raise UnknownVersionLabelError(
            product=product, version=version, impl_id=impl_id, message=message
        )


def build_unknown_version_label_detail(exc: UnknownVersionLabelError) -> dict[str, Any]:
    """Structured detail of the refusal, shared by the REST 422 and MCP ``-32602``."""
    return {
        "kind": UNKNOWN_VERSION_LABEL,
        "product": exc.product,
        "version": exc.version,
        "impl_id": exc.impl_id,
        "known_labels": list(exc.known),
        "message": str(exc),
    }
