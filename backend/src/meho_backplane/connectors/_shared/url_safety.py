# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Check one value before it goes into a vendor URL path.

A connector often puts a value it got from the agent (a name, an id) into
the path of a vendor request, for example ``/api/vms/{id}``. If that value
holds ``..``, ``/`` or an encoded ``/`` (``%2f``), it can move the request
to another path on the vendor, outside the one the operation means to call.

:func:`vendor_segment` checks one value and refuses it unless it is a plain
path part. :func:`vendor_path` checks every part and joins them into one
path that starts with ``/``.

A value is refused when it:

* is not a ``str`` (``None``, ``bytes``, numbers and ``bool`` included),
* is empty, ``.`` or ``..``, also with a ``;`` part after it (``..;``,
  ``.;x``, ``;x``): some servers drop a ``;`` part and then read a dot part,
* is longer than :data:`MAX_SEGMENT_LENGTH` characters,
* holds ``/``, ``\\``, ``?``, ``#`` or ``%`` (so no encoded ``%2f`` or
  ``%2e%2e`` gets through; callers pass raw values, never encoded ones),
* holds a space, a tab, a line break, a null byte or another control
  character,
* holds a non-ASCII character.

A refused value raises :class:`UnsafePathSegmentError`. Its message is fixed and
never holds the value, because the value may be a secret the caller passed
by mistake. The ``reason`` field says which rule refused it. The error is
raised ``from None``, so an error the caller is handling at that moment does
not show up in its traceback.

The value is never changed to make it pass. A value that passes is
percent-encoded (``urllib.parse.quote`` with ``safe=""``), so a character
such as ``:``, ``;`` or ``@`` stays inside its one path part.
"""

from __future__ import annotations

from typing import Final, Literal
from urllib.parse import quote

from meho_backplane.own_message import ConnectorOwnMessage

__all__ = ["MAX_SEGMENT_LENGTH", "UnsafePathSegmentError", "vendor_path", "vendor_segment"]

Reason = Literal[
    "wrong_type",
    "empty",
    "too_long",
    "dot_segment",
    "separator",
    "encoded",
    "whitespace_or_control",
    "non_ascii",
]

#: The longest value one path part may have, in characters. It is checked
#: before any other rule, so a huge value is refused without a scan.
MAX_SEGMENT_LENGTH: Final = 2048

# Characters that end a path part or start a query or a fragment.
_SEPARATORS: Final = frozenset("/\\?#")

_MESSAGE: Final = "a URL path part is not safe to send to the vendor"


class UnsafePathSegmentError(ConnectorOwnMessage, ValueError):
    """A value was refused as a URL path part.

    The message is the same for every refused value and never holds the
    value. ``reason`` names the rule that refused it. The
    :class:`~meho_backplane.own_message.ConnectorOwnMessage` mark lets an
    operation that sends a secret still show this fixed message.
    """

    def __init__(self, reason: Reason) -> None:
        super().__init__(f"{_MESSAGE} ({reason})")
        self.reason: Reason = reason


def _refuse_reason(value: str) -> Reason | None:
    if len(value) > MAX_SEGMENT_LENGTH:
        return "too_long"
    if value == "":
        return "empty"
    # A server may drop everything from the first ``;`` (a matrix parameter),
    # so ``..;x`` can act as ``..`` and ``;x`` as an empty part.
    name = value.split(";", 1)[0]
    if name in (".", ".."):
        return "dot_segment"
    if name == "":
        return "empty"
    for char in value:
        if char in _SEPARATORS:
            return "separator"
        if char == "%":
            return "encoded"
        if not char.isascii():
            return "non_ascii"
        if not char.isprintable() or char.isspace():
            return "whitespace_or_control"
    return None


def vendor_segment(value: object) -> str:
    """Check *value* as one URL path part and return it percent-encoded.

    Raises :class:`UnsafePathSegmentError` when *value* is refused (see the
    module docstring for the rules).
    """
    if not isinstance(value, str):
        raise UnsafePathSegmentError("wrong_type") from None
    reason = _refuse_reason(value)
    if reason is not None:
        raise UnsafePathSegmentError(reason) from None
    return quote(value, safe="")


def vendor_path(*segments: object) -> str:
    """Check every part in *segments* and join them into one path.

    The result starts with ``/``, for example
    ``vendor_path("api", "vms", vm_id)`` gives ``/api/vms/<vm_id>``. Fixed
    parts are checked too, so a caller cannot slip a ``/`` into one. No
    parts at all raises :class:`UnsafePathSegmentError` with reason ``empty``.
    """
    if not segments:
        raise UnsafePathSegmentError("empty") from None
    return "/" + "/".join(vendor_segment(segment) for segment in segments)
