# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Find a ``.`` or ``..`` segment in a request path, also when it is hidden.

A read-only passthrough (``prometheus.get``, ``tempo.get``) checks that a
caller's path starts with the allowed prefix. A ``..`` segment can still
leave that prefix once the path is cleaned. The client cleans a plain
``..``. Many servers (Go's ``net/http`` among them) first decode
``%2e%2e`` and then clean the path. So the check decodes the path until it
stops changing, then looks at every segment. A backslash counts as a
slash, empty segments (``//``) are dropped, and a segment ends at the
first ``;``, ``?`` or ``#`` (so ``..;``, ``..%3f`` and ``..%23`` count as
``..``).
"""

from __future__ import annotations

import re
from urllib.parse import unquote

__all__ = ["cleaned_path", "has_dot_segment"]

#: Decode rounds. A path that still changes after this many rounds is
#: treated as hiding a dot segment.
_MAX_DECODE_ROUNDS = 5

_DOT_SEGMENTS = frozenset({".", ".."})

#: Where a segment ends: a ``;`` parameter, or a decoded ``?`` / ``#``.
_SEGMENT_END = re.compile(r"[;?#]")


def _decoded_path(path: str) -> str | None:
    """Percent-decode *path* until it stops changing.

    ``None`` when it still changes after :data:`_MAX_DECODE_ROUNDS` rounds.
    """
    current = path
    for _ in range(_MAX_DECODE_ROUNDS):
        decoded = unquote(current)
        if decoded == current:
            return current
        current = decoded
    return None


def _segments(path: str) -> list[str] | None:
    """The decoded, non-empty segments of *path*; ``None`` when decoding never settles."""
    decoded = _decoded_path(path)
    if decoded is None:
        return None
    segments = (
        _SEGMENT_END.split(seg, maxsplit=1)[0] for seg in decoded.replace("\\", "/").split("/")
    )
    return [seg for seg in segments if seg]


def has_dot_segment(path: str) -> bool:
    """True when *path* holds a ``.`` or ``..`` segment in any spelling."""
    segments = _segments(path)
    return segments is None or any(seg in _DOT_SEGMENTS for seg in segments)


def cleaned_path(path: str) -> str | None:
    """*path* as the server routes it: decoded, ``//`` and ``;`` parameters dropped.

    ``/api/v1//%2fadmin;x/tsdb`` becomes ``/api/v1/admin/tsdb``. ``None``
    when decoding never settles.
    """
    segments = _segments(path)
    return None if segments is None else "/" + "/".join(segments)
