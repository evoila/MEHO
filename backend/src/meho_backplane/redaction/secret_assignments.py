# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Hide secret-named values in ``key = value`` lines (INI, ``.env``, properties).

A vendor config export or a ConfigMap value often holds an INI file sent
as one string. A ``password = ...`` line in it is neither a JSON pair, a
YAML entry nor an XML element, so the steps of
:mod:`.secret_text` do not see it. :func:`hide_secret_assignments` reads
each line that starts with a key and an ``=``:

* The key may hold spaces (``db password = ...``) and may follow
  ``export`` (``export DB_PASSWORD=...``). It is checked with the shared
  name rule :func:`~meho_backplane.broadcast.events.is_secret_param_name`.
* A commented-out line (``# password = ...`` or ``; password = ...``) is
  read too.
* The whole rest of the line is the value, quotes and a note after it
  included: an INI value may hold ``#`` or ``;``, so a note is not split
  off. The lines below that are indented deeper than the key go on with
  the value (an INI value over more lines) and are hidden with it.
* ``==`` is no assignment.

A hidden value becomes :data:`~.secret_fields.SECRET_FIELD_MARKER`. Like
the other steps, an empty value, ``true``, ``false``, ``null`` and a value
an earlier step already masked stay, so the step gives the same text when
run twice.

The scan reads each line a fixed number of times, so the time it takes
grows in line with the size of the text.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

from meho_backplane.redaction.secret_fields import SECRET_FIELD_MARKER
from meho_backplane.redaction.secret_markup import _keeps

__all__ = ["hide_secret_assignment_leaves", "hide_secret_assignments"]

#: One ``key = value`` line: an indent, an optional comment mark, the key
#: (name characters and inner spaces) and one ``=`` that is not ``==``.
_ASSIGNMENT_LINE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<indent>[ \t]*+)(?:[#;][ \t#;]*+)?"
    r"(?P<key>[A-Za-z0-9_.\-][A-Za-z0-9_.\- \t]*+)=(?!=)[ \t]*+(?P<value>[^\r\n]*)",
    re.MULTILINE,
)

#: ``export`` in front of a shell-style key.
_EXPORT: Final[re.Pattern[str]] = re.compile(r"export[ \t]++")


def _is_secret_name(name: str) -> bool:
    # Imported here: the broadcast package imports the redaction package.
    from meho_backplane.broadcast.events import is_secret_param_name

    return is_secret_param_name(name)


def _key_name(raw: str) -> str:
    key = raw.strip(" \t")
    export = _EXPORT.match(key)
    return key[export.end() :] if export else key


def _value_end(text: str, match: re.Match[str]) -> tuple[int, list[str]]:
    """The end of the value and its parts: its own line and the deeper lines below.

    A blank line or a line indented no deeper than the key ends the value.
    """
    column = len(match["indent"])
    parts = [match["value"].rstrip(" \t\r")]
    end = match.start("value") + len(parts[0])
    cursor = text.find("\n", match.end())
    while cursor != -1:
        start = cursor + 1
        cursor = text.find("\n", start)
        line = text[start : len(text) if cursor == -1 else cursor].rstrip(" \t\r")
        content = line.lstrip(" \t")
        if not content or len(line) - len(content) <= column:
            break
        parts.append(content)
        end = start + len(line)
    return end, parts


def hide_secret_assignments(text: str) -> str:
    """Return *text* with the value of each secret-named ``key = value`` line hidden."""
    if "=" not in text:
        return text
    pieces: list[str] = []
    cursor = 0
    for match in _ASSIGNMENT_LINE.finditer(text):
        if match.start() < cursor or not _is_secret_name(_key_name(match["key"])):
            continue
        end, parts = _value_end(text, match)
        if _keeps(" ".join(parts)):
            continue
        pieces.append(text[cursor : match.start("value")])
        pieces.append(SECRET_FIELD_MARKER)
        cursor = end
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


def hide_secret_assignment_leaves(node: Any) -> Any:
    """Return a copy of *node* with :func:`hide_secret_assignments` run over every string."""
    if isinstance(node, str):
        return hide_secret_assignments(node)
    if isinstance(node, Mapping):
        return {key: hide_secret_assignment_leaves(value) for key, value in node.items()}
    if isinstance(node, Sequence) and not isinstance(node, (bytes, bytearray)):
        return [hide_secret_assignment_leaves(item) for item in node]
    return node
