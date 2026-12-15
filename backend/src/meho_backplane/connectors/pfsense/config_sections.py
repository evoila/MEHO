# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The answer of ``pfsense.config.show``: the whole configuration, or one part of it.

MEHO keeps no result handle for this answer, so it must fit one answer; an
approved request keeps its answer. One answer is the delivery limit of one
call (``RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES``). The limit counts the
answer as it is sent: once as text and once as structured content.

:func:`config_answer` builds one of three answers:

* **The whole configuration**, when it fits the limit.
* **The list of its parts**, when it does not fit and the caller named no
  ``section``. The answer holds no XML. ``sections`` maps the name of each
  top-level element to its length in characters, and ``note`` says to call
  again with ``section``.
* **One part**, when the caller named a ``section``: the text of that
  top-level element only. When the name occurs more than once, the answer
  holds each of these elements, one after the other.

The parts are cut from the cleaned text of the whole file, in the pass that
cleans it
(:func:`~meho_backplane.connectors.pfsense.redaction.redact_config_sections`),
so a part hides exactly what the whole answer hides at that place.

A part that does not fit the limit by itself is not returned either: the
answer then holds no XML and a ``note`` with its size.
"""

from __future__ import annotations

import re
from typing import Any, Final

from meho_backplane.connectors.pfsense.redaction import ConfigSection
from meho_backplane.operations.delivery_budget import measure_delivered_wire_bytes

__all__ = [
    "ENVELOPE_RESERVE_BYTES",
    "SECTION_PATTERN",
    "UnknownSectionError",
    "answer_budget",
    "checked_section",
    "config_answer",
]

#: Bytes of the delivery limit left free for the fields MEHO puts around the
#: result of a call: the status, the op id, the audit id and the fixed notes.
#: At a small limit the bytes left free are half of the limit
#: (:func:`answer_budget`).
ENVELOPE_RESERVE_BYTES: Final[int] = 8192

#: What a ``section`` name may look like.
SECTION_PATTERN: Final[str] = r"^[A-Za-z0-9_.:-]{1,64}$"
_SECTION_RE: Final[re.Pattern[str]] = re.compile(SECTION_PATTERN)

#: The most element names an error text lists.
_MAX_NAMES_IN_ERROR: Final[int] = 100


class UnknownSectionError(ValueError):
    """The caller named a section this configuration does not have.

    The text names the top-level elements of the file and no value of it.
    """


def answer_budget(max_bytes: int) -> int:
    """Return the bytes the answer may take when the delivery limit is *max_bytes*.

    The rest stays free for the fields around the result:
    :data:`ENVELOPE_RESERVE_BYTES`, and never more than half of the limit.
    """
    return max(max_bytes - min(ENVELOPE_RESERVE_BYTES, max_bytes // 2), 0)


def _fits(answer: dict[str, Any], max_bytes: int) -> tuple[bool, int, int]:
    """Return whether *answer* fits, its size on the wire, and the bytes that fit."""
    size = measure_delivered_wire_bytes(answer)
    budget = answer_budget(max_bytes)
    return size <= budget, size, budget


def checked_section(value: Any) -> str | None:
    """Return the ``section`` parameter, or raise :exc:`ValueError` for a bad one."""
    if value is None:
        return None
    if not isinstance(value, str) or not _SECTION_RE.fullmatch(value):
        raise ValueError(
            "section must be the name of one top-level element of the configuration, "
            f"such as 'filter'; got {value!r}"
        )
    return value


def config_answer(
    cleaned: tuple[str, int, list[ConfigSection]], section: str | None, max_bytes: int
) -> dict[str, Any]:
    """Build the answer of ``pfsense.config.show`` from the *cleaned* configuration.

    *cleaned* is the answer of
    :func:`~meho_backplane.connectors.pfsense.redaction.redact_config_sections`,
    and *max_bytes* is the delivery limit of one call. See the module
    docstring for the three answers. Raises :exc:`UnknownSectionError` when
    *section* names no top-level element of this configuration.
    """
    redacted, redacted_count, sections = cleaned
    lengths: dict[str, int] = {}
    for part in sections:
        lengths[part.name] = lengths.get(part.name, 0) + len(part.xml)
    if section is None:
        whole = {"config_xml": redacted, "length": len(redacted), "redacted_count": redacted_count}
        fits, size, budget = _fits(whole, max_bytes)
        if fits:
            return whole
        return {
            "config_xml": None,
            "length": 0,
            "redacted_count": redacted_count,
            "sections": lengths,
            "note": (
                "The configuration is too large for one answer "
                f"({size} bytes as sent; {budget} bytes fit), so no XML is returned. "
                "sections lists each top-level element with its length in characters. "
                "Call again with section set to one of these names to read that part."
            ),
        }
    found = [part for part in sections if part.name == section]
    if not found:
        names = ", ".join(list(lengths)[:_MAX_NAMES_IN_ERROR]) or "none"
        raise UnknownSectionError(
            f"section {section!r} is not a top-level element of this configuration; "
            f"top-level elements: {names}"
        )
    text = "\n".join(part.xml for part in found)
    hidden = sum(part.redacted_count for part in found)
    part_answer = {
        "config_xml": text,
        "length": len(text),
        "redacted_count": hidden,
        "section": section,
    }
    fits, size, budget = _fits(part_answer, max_bytes)
    if fits:
        return part_answer
    return {
        "config_xml": None,
        "length": 0,
        "redacted_count": hidden,
        "section": section,
        "note": (
            f"The element {section!r} is too large for one answer "
            f"({size} bytes as sent; {budget} bytes fit), so no XML is returned."
        ),
    }
