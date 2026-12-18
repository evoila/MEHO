# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Find a ``.`` or ``..`` segment in a request path, also when it is hidden.

A read-only passthrough (``prometheus.get``, ``tempo.get``) checks that a
caller's path starts with the allowed prefix. A ``..`` segment can still
leave that prefix once the path is cleaned. The client cleans a plain
``..``. Many servers (Go's ``net/http`` among them) first decode
``%2e%2e`` and then clean the path. So the check decodes the path until it
stops changing, then looks at every segment. A backslash counts as a
slash, and a ``;`` parameter on a segment (``..;``) is ignored.
"""

from __future__ import annotations

from urllib.parse import unquote

__all__ = ["decoded_path", "has_dot_segment"]

#: Decode rounds. A path that still changes after this many rounds is
#: treated as hiding a dot segment.
_MAX_DECODE_ROUNDS = 5

_DOT_SEGMENTS = frozenset({".", ".."})


def decoded_path(path: str) -> str | None:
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


def has_dot_segment(path: str) -> bool:
    """True when *path* holds a ``.`` or ``..`` segment in any spelling."""
    decoded = decoded_path(path)
    if decoded is None:
        return True
    segments = decoded.replace("\\", "/").split("/")
    return any(segment.split(";", 1)[0] in _DOT_SEGMENTS for segment in segments)
