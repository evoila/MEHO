# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Build a vendor URL path from a fixed template and the caller's values.

A connector puts values from the call (a name, an id) into the path of a
vendor request. A value such as ``../../admin`` or ``team%2F..`` can move the
request to another place on the system. :func:`vendor_path` is the one way a
connector fills such a path:

* Each ``{name}`` in the template takes one value, as one path segment: every
  character outside ``A-Z a-z 0-9 . _ - ~`` is percent-encoded.
* A value is refused (:class:`VendorPathError`) when it is empty or ``.``, is
  not a text or a whole number, holds ``/``, ``\\``, a control character, a
  ``..`` or an already-encoded ``%2F``, ``%5C`` or ``%2E`` (any case). A vendor
  that decodes the path twice would read those as a path step.
* A missing or an extra value is refused too, so a typo never sends a
  half-filled path.

Use::

    path = vendor_path("/api/v1/projects/{project}/repos/{repo}", project=p, repo=r)
"""

from __future__ import annotations

import re
from typing import Final
from urllib.parse import quote

from meho_backplane.own_message import ConnectorOwnMessage

__all__ = ["VendorPathError", "vendor_path"]

_PLACEHOLDER: Final = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_ENCODED_STEP: Final = re.compile(r"%(2f|5c|2e)", re.IGNORECASE)


class VendorPathError(ConnectorOwnMessage, ValueError):
    """A value cannot go into a vendor path. The message names the field, never the value."""


def _segment(name: str, value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise VendorPathError(f"{name} must be a text or a whole number")
    text = str(value)
    if text in ("", "."):
        raise VendorPathError(f"{name} must not be empty or '.'")
    if (
        "/" in text
        or "\\" in text
        or ".." in text
        or _ENCODED_STEP.search(text)
        or any(not ch.isprintable() for ch in text)
    ):
        raise VendorPathError(
            f"{name} must not hold '/', '\\', '..', an encoded '/', '\\' or '.', "
            "or a control character"
        )
    return quote(text, safe="")


def vendor_path(template: str, /, **values: object) -> str:
    """Return *template* with each ``{name}`` set to its value from *values*, encoded.

    Raises :class:`VendorPathError` for a value the module docstring
    refuses, and for a ``{name}`` with no value or a value with no
    ``{name}``.
    """
    names = set(_PLACEHOLDER.findall(template))
    missing = sorted(names - values.keys())
    extra = sorted(values.keys() - names)
    if missing or extra:
        raise VendorPathError(f"the path needs the values {missing} and has no place for {extra}")
    return _PLACEHOLDER.sub(lambda match: _segment(match[1], values[match[1]]), template)
