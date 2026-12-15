# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""One rule for the params of every call: a text with a NUL character is bad input.

PostgreSQL cannot store a NUL character (the character with code 0) in a
text or JSON column. A call that waits for approval is stored with its
params, so MEHO could not store such a call. This rule finds each text
and each key name in the params that holds the character.

:func:`~meho_backplane.operations._validate.validate_params` runs the rule
first, for every operation of every connector, before anything of the call
is stored. The caller gets ``invalid_params`` with one entry per bad spot.
The answer holds the first ten entries and says how many it left out
(``validation_errors_suppressed``). The preview of the call gives the same
entries and the same count. An entry names the param by its path.
It never holds the text itself, and a key name that holds the character is
named by its place (``<key 2>``), so the answer can always be sent and
stored.

Every other control character (a newline, a tab) passes: the database
stores them.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping, Sequence
from typing import Any, Final

from meho_backplane.input_refusal import key_place
from meho_backplane.operations._errors import _MAX_VALIDATION_ERRORS, _sanitize_free_text
from meho_backplane.operations._param_errors import _key_step

__all__ = [
    "MAX_ENTRIES",
    "NUL_CHARACTER_VALIDATOR",
    "are_nul_character_errors",
    "nul_character_errors",
]

#: The ``validator`` of an entry of this rule.
NUL_CHARACTER_VALIDATOR: Final[str] = "nul_character"

#: Most entries that name their spot by its path: as many as the answer
#: holds. Each later bad spot is counted with :data:`_COUNTED_ENTRY`, so a
#: huge list of bad texts stays cheap.
MAX_ENTRIES: Final[int] = _MAX_VALIDATION_ERRORS

_NUL: Final[str] = "\x00"

_VALUE_TEXT: Final[tuple[str, str]] = (
    "text without a NUL character (the character with code 0)",
    "remove the NUL character from this value; MEHO cannot store it",
)
_KEY_TEXT: Final[tuple[str, str]] = (
    "key name without a NUL character (the character with code 0)",
    "remove the NUL character from this key name; MEHO cannot store it",
)

#: The entry of one bad spot after the first :data:`MAX_ENTRIES`. It makes the
#: count right. The answer of a call and the preview count it as left out.
_COUNTED_ENTRY: Final[Mapping[str, str]] = {
    "path": "$",
    "validator": NUL_CHARACTER_VALIDATOR,
    "expected": "params without a NUL character (the character with code 0)",
    "remediation": (
        "remove the NUL character from one more text or key name; its path is not listed"
    ),
}

#: Marks a stack entry of :func:`_bad_spots` that stands for a key name.
_KEY_NAME: Final[object] = object()

_Steps = tuple[object, ...]


def _bad_spots(params: object) -> Iterator[tuple[_Steps, bool]]:
    """Yield ``(steps, is_key)`` for each text and key name with a NUL character.

    *steps* are the keys and list indexes from the params down to the spot,
    in the order the caller sent them. The walk keeps its own stack, so
    params nested very deep cannot end it with a ``RecursionError``.
    """
    stack: list[tuple[_Steps, object]] = [((), params)]
    while stack:
        steps, node = stack.pop()
        if node is _KEY_NAME:
            yield steps, True
        elif isinstance(node, str):
            if _NUL in node:
                yield steps, False
        elif isinstance(node, Mapping):
            children: list[tuple[_Steps, object]] = []
            for key, item in node.items():
                child = (*steps, key)
                if isinstance(key, str) and _NUL in key:
                    children.append((child, _KEY_NAME))
                children.append((child, item))
            stack.extend(reversed(children))
        elif isinstance(node, list | tuple):
            stack.extend(reversed([((*steps, index), item) for index, item in enumerate(node)]))


def _path(steps: _Steps, params: object, *, stored: bool, fields: Collection[str]) -> str:
    """The JSON path of one spot (``$.spec.names[0]``), built like a schema error's path.

    A key name with a NUL character is named by its place in its map. With
    *stored* (the entries are stored), every key the caller sent is named
    by its place, except a top-level name in *fields*.
    """
    path = "$"
    node: Any = params
    for depth, step in enumerate(steps):
        if isinstance(node, Mapping):
            key = str(step)
            by_text = _NUL not in key and (not stored or (depth == 0 and key in fields))
            path += _key_step(key) if by_text else "." + key_place(node, step)
        else:
            path += f"[{step}]"
        node = node[step]
    return path


def nul_character_errors(
    params: object,
    *,
    stored: bool = False,
    fields: Collection[str] = (),
) -> list[dict[str, Any]]:
    """The ``validation_errors`` entries for each NUL character in *params*; ``[]`` without one.

    Same keys as a schema entry: ``path``, ``validator``
    (:data:`NUL_CHARACTER_VALIDATOR`), ``expected`` and ``remediation``. No
    entry holds the character or the text around it.

    Every bad spot gets one entry, so the length of the list is the number
    of bad spots. The first :data:`MAX_ENTRIES` entries name their spot by
    its path. Each later one is the same short entry without a path of its
    own. :func:`~meho_backplane.operations._errors.result_invalid_params`
    keeps the first entries in the answer and counts the others in
    ``validation_errors_suppressed``. The preview builds its answer with the
    same function (:func:`are_nul_character_errors` tells it when).

    Pass *stored* and *fields* (the top-level names the schema declares)
    as :func:`~meho_backplane.operations._validate.validate_params` gets
    them, for entries that MEHO stores.
    """
    entries: list[dict[str, Any]] = []
    counted = 0
    for steps, is_key in _bad_spots(params):
        if len(entries) == MAX_ENTRIES:
            counted += 1
            continue
        expected, remediation = _KEY_TEXT if is_key else _VALUE_TEXT
        entries.append(
            {
                "path": _sanitize_free_text(_path(steps, params, stored=stored, fields=fields)),
                "validator": NUL_CHARACTER_VALIDATOR,
                "expected": expected,
                "remediation": remediation,
            }
        )
    if counted:
        entries.extend([dict(_COUNTED_ENTRY)] * counted)
    return entries


def are_nul_character_errors(validation_errors: Sequence[Mapping[str, Any]]) -> bool:
    """Whether *validation_errors* is the list of this rule.

    The entries of this rule are always the whole list of a call
    (:func:`~meho_backplane.operations._validate.validate_params` checks
    nothing else then), so the first entry tells.
    """
    return bool(validation_errors) and (
        validation_errors[0].get("validator") == NUL_CHARACTER_VALIDATOR
    )
