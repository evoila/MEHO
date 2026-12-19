# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Replace the values of secret-named fields, in data and in text (#5031).

The Tier-1 engine (:mod:`.engine`) finds a secret by its shape inside one
string: ``password=...``, ``Bearer ...``. A vendor answer often holds a secret
in a field instead: ``{"password": "..."}``. The value has no label of its
own, so the engine keeps it. The same happens when that answer comes back as
text, for example in a vendor error body: ``"password": "..."`` has a quote
between the name and the colon, so the ``api_key`` pattern does not see it.

This module closes both cases with one name rule: the shared
:func:`~meho_backplane.broadcast.events.is_secret_param_name`, which the
broadcast scrub and the approval echo already use.

* :func:`scrub_secret_fields` walks a dict / list / str. A dict entry with a
  secret name gets :data:`SECRET_FIELD_MARKER` in place of its value (a whole
  sub-tree, too). Each string goes through :func:`scrub_secret_fields_in_text`.
* :func:`scrub_secret_fields_in_text` finds quoted name-value pairs in text
  and replaces the value when the name is a secret name. The name and the
  value may each use ``"`` or ``'`` (JSON ``"name": "value"``, Python
  ``'name': 'value'`` and Python's ``'name': "it's"``), and the pair may be
  escaped JSON inside a JSON string (``\\"name\\": \\"value\\"``).
  The value may also be an object or a list (``"credentials": {"value":
  "..."}``, ``"passwords": ["..."]``): the whole object or list is then
  replaced, as the walk does for data. :func:`iter_quoted_secret_fields`
  lists those pairs; the capture check (``tests/test_capture_secret_scan.py``)
  uses it too.
* Both know the name/value pair shape too, ``{"name": "PASSWORD", "value":
  "..."}``, in which a vendor lists the fields of an object. The ``value``
  of a pair whose ``name`` is a secret name is hidden like the value of a
  secret-named key. For data the rule is
  :func:`~meho_backplane.broadcast.events.is_secret_name_value_pair`. In
  text the scanner finds the ``name`` member, reads its string, and when
  that is a secret name looks for the ``value`` member of the same object:
  the two may come in either order, with other members between them
  (:func:`_pair_value_field`).
* Both know the validation error shape too, ``{"loc": ["body",
  "password"], "msg": "...", "input": "..."}``: a FastAPI or pydantic API
  repeats the refused value in ``input``. The ``input`` of an object whose
  ``loc`` list holds a secret name is hidden, in data and in text, with
  ``loc`` before or after ``input`` (:func:`_validation_input_field`).
* A name is checked by what it says, not by how it is written. JSON may
  write a character as an escape (``"\\u0050ASSWORD"`` is ``"PASSWORD"``),
  so each name is decoded before the check (:func:`_decode_name`): the key
  of a field, the ``name`` string of a pair, and the ``name`` and ``value``
  member keys of a pair object.

The value is read by a small scanner, not by a pattern: it walks the text
from the opening quote to the closing quote and steps over each escape, so
a quote inside the value does not end it, and a value has no length limit.
An object or a list is walked to its closing bracket; a bracket inside a
quoted string does not count. A value with no closing quote or bracket (a
diagnostic cut by a length cap) is replaced up to the end of the text.

Numbers, booleans and ``null`` under a secret name stay (``bind_secret_id:
true`` is a flag, not a secret). With ``hide_numbers=True`` the walk also
replaces a number under a secret name (a PIN or a password stored as a
number), as the normal answer does; the flight-recorder trace scrub uses it.
A value that an earlier step already masked (``[REDACTED:...]``, a trace
marker, ``***``) stays, so its label is kept.

Used by the dispatch error path (``operations/_errors.py`` and
``operations/_vendor_text.py``) and by the flight-recorder trace scrub
(``flight_recorder/_content.py``). The normal result path uses only the text
step, through :mod:`.secret_text`: there ``operations/_secret_values.py``
hides a field like ``password`` in every answer, with the fields an
operation declared as plain left in place, and then hides the secret-named
fields inside each text value (``docs/codebase/redaction.md``).
"""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Iterator, Mapping, Sequence
from typing import Any, Final, NamedTuple

__all__ = [
    "SECRET_FIELD_MARKER",
    "QuotedSecretField",
    "iter_quoted_secret_fields",
    "scrub_secret_fields",
    "scrub_secret_fields_in_text",
]

#: The text put in place of a secret-named value. The same text as the
#: broadcast scrub, so a reader sees one word for "a field with a secret name".
SECRET_FIELD_MARKER: Final[str] = "[REDACTED:param_name]"

#: A name: name characters and ``\uXXXX`` escapes (``\\uXXXX`` in escaped
#: JSON). Only a ``\u`` escape can stand for a name character, so the other
#: JSON escapes are not part of a name.
_NAME: Final[str] = r"(?:[A-Za-z0-9_.\-]|\\+u[0-9A-Fa-f]{4}){1,128}"

#: The start of a quoted name-value pair, up to and including what opens
#: the value: the quote of a string (``"``, ``'`` or escaped JSON's ``\"``)
#: or the bracket of an object or a list (``{`` or ``[``). The name is in
#: ``"`` or ``'``, or escaped JSON's ``\"``. The value itself is read by a
#: scanner (:func:`_plain_value_end`, :func:`_escaped_value_end`,
#: :func:`_bracket_value_end`).
_PAIR_START: Final[re.Pattern[str]] = re.compile(
    r"\\\"(?P<escaped_name>" + _NAME + r")\\\"\s*:\s*(?P<escaped_open>\\\"|[{\[])"
    r"|(?P<name_quote>[\"'])(?P<name>" + _NAME + r")(?P=name_quote)\s*:\s*(?P<open>[\"'{\[])"
)

_BRACKETS: Final = "{["

#: The most characters a validation error's ``loc`` list is read for
#: (:func:`_loc_field`).
_MAX_LOC_LEN: Final = 4096

#: What can start a member key or a string: a quote, or the ``\\`` of
#: escaped JSON's ``\\"``.
_KEY_STARTS: Final = "\"'\\"


#: The start of one member of an object, up to what opens its value: the
#: same shape as :data:`_PAIR_START`, for one mode, with the key under
#: ``key``. :func:`_sibling_member` matches it at each key of an object.
_MEMBER: Final[re.Pattern[str]] = re.compile(
    r"(?P<key_quote>[\"'])(?P<key>" + _NAME + r")(?P=key_quote)\s*:\s*(?P<open>[\"'{\[])"
)
_ESCAPED_MEMBER: Final[re.Pattern[str]] = re.compile(
    r"\\\"(?P<key>" + _NAME + r")\\\"\s*:\s*(?P<open>\\\"|[{\[])"
)

#: A value some earlier step already masked: ``[REDACTED:...]``, the trace
#: markers ``[MEHO-REDACTED:...]`` / ``[MEHO-OMITTED:...]`` and ``[redacted]``.
#: A connector's own ``***`` or ``***REDACTED***`` is checked in
#: :func:`_is_placeholder`. A masked value stays, so the reader still sees
#: which step masked it.
_PLACEHOLDER: Final[re.Pattern[str]] = re.compile(
    r"\[(?:MEHO-)?(?:REDACTED|OMITTED):[^\[\]\s'\"]+\]|\[redacted\]"
)


def _is_placeholder(value: str) -> bool:
    core = value.strip("*")
    if core == "":
        return len(value) >= 2
    if core == "REDACTED":
        return value.startswith("*") and value.endswith("*")
    return _PLACEHOLDER.fullmatch(value) is not None


def _decode_name(raw: str, *, escaped: bool) -> str:
    """The string the JSON-written name *raw* stands for: ``\\u0050ASSWORD`` is ``PASSWORD``.

    In escaped JSON inside a JSON string the escapes are escaped once more
    (``\\\\u0050ASSWORD``), so the text is decoded twice. Text that is not a
    JSON string (Python's ``'it\\'s'``) is kept as it is.
    """
    name = raw
    for _ in range(2 if escaped else 1):
        if "\\" not in name:
            break
        try:
            decoded = json.loads(f'"{name}"', strict=False)
        except ValueError:
            break
        if not isinstance(decoded, str):
            break
        name = decoded
    return name


def _is_secret_name(name: str) -> bool:
    # Imported here: the broadcast package imports the redaction package, so
    # a module-level import would make a cycle.
    from meho_backplane.broadcast.events import is_secret_param_name

    return is_secret_param_name(name)


def _is_secret_pair_name(name: str) -> bool:
    from meho_backplane.broadcast.events import is_secret_pair_name

    return is_secret_pair_name(name)


def _is_snmp_community(node: Mapping[Any, Any], key: Any, *, in_snmp: bool) -> bool:
    from meho_backplane.broadcast.events import is_snmp_community_key

    return is_snmp_community_key(node, key, in_snmp=in_snmp)


def _has_snmp_word(name: Any) -> bool:
    from meho_backplane.broadcast.events import has_snmp_word

    return has_snmp_word(name)


def _is_secret_pair(node: Mapping[Any, Any]) -> bool:
    from meho_backplane.broadcast.events import is_secret_name_value_pair

    return is_secret_name_value_pair(node)


class QuotedSecretField(NamedTuple):
    """A pair with a secret name: ``text[start:end]`` is the value.

    For a quoted string, ``start`` is after the opening quote and ``end`` is
    the closing quote. For an object or a list (``bracketed``), ``start`` is
    the opening bracket and ``end`` is after the closing bracket, so the
    value holds its brackets. ``escaped`` says the pair is escaped JSON
    inside a JSON string.
    """

    name: str
    value: str
    start: int
    end: int
    bracketed: bool = False
    escaped: bool = False


def _plain_value_end(text: str, start: int, quote: str) -> int:
    """The index of the closing *quote*, stepping over ``\\x`` escapes; -1 when none."""
    index = start
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
        elif char == quote:
            return index
        else:
            index += 1
    return -1


def _escaped_value_end(text: str, start: int) -> int:
    """The index of the closing ``\\"`` of an escaped JSON value; -1 when none.

    Inside a JSON string, the inner JSON's own escapes are escaped once more:
    an inner ``\\"`` (a quote in the value) is ``\\\\\\"``, an inner ``\\\\`` is
    ``\\\\\\\\``, an inner ``\\n`` is ``\\\\n``. Each is stepped over as one unit.
    """
    index = start
    while index < len(text):
        if text[index] != "\\":
            index += 1
            continue
        following = text[index + 1 : index + 2]
        if following == '"':
            return index
        index += 2
        if following == "\\" and text[index : index + 2] in ("\\\\", '\\"'):
            index += 2
    return -1


def _after_string_or_escape(text: str, index: int, *, escaped: bool) -> int:
    """The index after the quoted string or ``\\x`` escape at *index*; *index* when neither.

    A string is stepped over whole, so a bracket or a key inside it does not
    count. In escaped JSON the strings are delimited by ``\\"``; a string
    with no closing quote runs to the end of *text*.
    """
    char = text[index]
    if char == "\\":
        if escaped and text[index + 1 : index + 2] == '"':
            end = _escaped_value_end(text, index + 2)
            return len(text) if end == -1 else end + 2
        return index + 2
    if not escaped and char in ('"', "'"):
        end = _plain_value_end(text, index + 1, char)
        return len(text) if end == -1 else end + 1
    return index


def _bracket_value_end(text: str, start: int, *, escaped: bool) -> int:
    """The index after the bracket that closes the object or list at *start*; -1 when none."""
    depth = 0
    index = start
    while index < len(text):
        after = _after_string_or_escape(text, index, escaped=escaped)
        if after != index:
            index = after
            continue
        char = text[index]
        if char in _BRACKETS:
            depth += 1
        elif char in "}]":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return -1


def _value_end(text: str, match: re.Match[str], *, bracketed: bool, escaped: bool) -> int:
    start = match.end()
    if bracketed:
        return _bracket_value_end(text, start - 1, escaped=escaped)
    if escaped:
        return _escaped_value_end(text, start)
    return _plain_value_end(text, start, match.group("open"))


def _field_of(
    text: str, match: re.Match[str], name: str, opener: str, *, escaped: bool
) -> QuotedSecretField:
    """The field whose value opens at the end of *match*, under *name*."""
    bracketed = opener in _BRACKETS
    start = match.end() - 1 if bracketed else match.end()
    end = _value_end(text, match, bracketed=bracketed, escaped=escaped)
    if end == -1:
        end = len(text)
    return QuotedSecretField(name, text[start:end], start, end, bracketed, escaped)


def _after_field(text: str, field: QuotedSecretField) -> int:
    """The index after the closing quote or bracket of *field*."""
    if field.bracketed or field.end == len(text):
        return field.end
    return field.end + (2 if field.escaped else 1)


def _sibling_member(
    text: str,
    index: int,
    *,
    want: str,
    stop: str,
    escaped: bool,
) -> re.Match[str] | None:
    """The first member with the key *want* from *index* on, in the same object; ``None`` when none.

    Nested objects, lists and strings are stepped over. The search ends at
    the bracket that closes the object, and at a *stop* member: a second
    member with the key of the one the search started from, so that member
    starts its own search and each stretch of the text is walked once. A
    key is compared by what it says (:func:`_decode_name`).
    """
    pattern = _ESCAPED_MEMBER if escaped else _MEMBER
    depth = 0
    while index < len(text):
        char = text[index]
        if depth == 0 and char in _KEY_STARTS and (member := pattern.match(text, index)):
            key = _decode_name(member.group("key"), escaped=escaped)
            if key == want:
                return member
            if key == stop:
                return None
        after = _after_string_or_escape(text, index, escaped=escaped)
        if after != index:
            index = after
            continue
        if char in _BRACKETS:
            depth += 1
        elif char in "}]":
            if depth == 0:
                return None
            depth -= 1
        index += 1
    return None


def _pair_name(text: str, match: re.Match[str], opener: str, *, escaped: bool) -> str | None:
    """The string under the ``name`` member *match* when it is a secret name; else ``None``."""
    if opener in _BRACKETS:
        return None
    end = _value_end(text, match, bracketed=False, escaped=escaped)
    if end == -1:
        return None
    name = _decode_name(text[match.end() : end], escaped=escaped)
    return name if _is_secret_pair_name(name) else None


def _pair_value_field(
    text: str, match: re.Match[str], key: str, opener: str, *, escaped: bool
) -> QuotedSecretField | None:
    """The ``value`` of a name/value pair object whose ``name`` is a secret name.

    *match* is the ``name`` or the ``value`` member of the object (*key* says
    which); the other member is looked up in the same object, after it. So
    ``{"name": "PASSWORD", "value": "..."}`` is found from its ``name`` and
    ``{"value": "...", "name": "PASSWORD"}`` from its ``value``, with other
    members between the two. ``None`` when the object is not such a pair.
    """
    if key == "name":
        name = _pair_name(text, match, opener, escaped=escaped)
        if name is None:
            return None
        after = _value_end(text, match, bracketed=False, escaped=escaped) + (2 if escaped else 1)
        value = _sibling_member(text, after, want="value", stop="name", escaped=escaped)
        if value is None:
            return None
        return _field_of(text, value, name, value.group("open"), escaped=escaped)
    field = _field_of(text, match, key, opener, escaped=escaped)
    after = _after_field(text, field)
    name_member = _sibling_member(text, after, want="name", stop="value", escaped=escaped)
    if name_member is None:
        return None
    name = _pair_name(text, name_member, name_member.group("open"), escaped=escaped)
    return None if name is None else field._replace(name=name)


def _loc_field(
    text: str, match: re.Match[str], opener: str, *, escaped: bool
) -> QuotedSecretField | None:
    """The ``loc`` list that opens at the end of *match*; else ``None``.

    ``None`` too when the list does not close within :data:`_MAX_LOC_LEN`
    characters: a real ``loc`` is a short path, and the cap keeps text full
    of unclosed ``"loc": [`` from being read to its end once per ``loc``.
    """
    if opener != "[":
        return None
    start = match.end() - 1
    window = text[start : start + _MAX_LOC_LEN]
    length = _bracket_value_end(window, 0, escaped=escaped)
    if length == -1:
        return None
    end = start + length
    return QuotedSecretField("loc", text[start:end], start, end, True, escaped)


def _secret_loc_name(raw: str, *, escaped: bool) -> str | None:
    """The first secret name in the ``loc`` list *raw*; ``None`` when none or on a parse error."""
    try:
        parts = json.loads(json.loads(f'"{raw}"') if escaped else raw)
    except (ValueError, RecursionError):
        if escaped:
            return None
        try:  # Python's form: ['body', 'password']
            parts = ast.literal_eval(raw)
        except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
            return None
    if not isinstance(parts, list):
        return None
    return next((p for p in parts if isinstance(p, str) and _is_secret_name(p)), None)


def _validation_input_field(
    text: str, match: re.Match[str], key: str, opener: str, *, escaped: bool
) -> QuotedSecretField | None:
    """The ``input`` of a validation error object whose ``loc`` holds a secret name.

    *match* is the ``loc`` or the ``input`` member (*key* says which); the
    other member is looked up after it in the same object, as
    :func:`_pair_value_field` does for a name/value pair. ``None`` when the
    object is not such an error.
    """
    if key == "loc":
        loc = _loc_field(text, match, opener, escaped=escaped)
        name = None if loc is None else _secret_loc_name(loc.value, escaped=escaped)
        if loc is None or name is None:
            return None
        member = _sibling_member(
            text, _after_field(text, loc), want="input", stop="loc", escaped=escaped
        )
        if member is None:
            return None
        return _field_of(text, member, name, member.group("open"), escaped=escaped)
    field = _field_of(text, match, key, opener, escaped=escaped)
    member = _sibling_member(
        text, _after_field(text, field), want="loc", stop="input", escaped=escaped
    )
    if member is None:
        return None
    loc = _loc_field(text, member, member.group("open"), escaped=escaped)
    name = None if loc is None else _secret_loc_name(loc.value, escaped=escaped)
    return None if name is None else field._replace(name=name)


def _find_secret_fields(text: str) -> Iterator[QuotedSecretField]:
    """Every secret-named field of *text*, in the order of the keys that find them.

    The ``value`` of a pair object may come before its ``name``, and a
    secret-named key may sit between the two, so the fields are not yet in
    order of position and may repeat; :func:`iter_quoted_secret_fields`
    sorts them.
    """
    cursor = 0
    for match in _PAIR_START.finditer(text):
        if match.start() < cursor:
            continue
        escaped = match.group("escaped_name") is not None
        name = _decode_name(match.group("escaped_name" if escaped else "name"), escaped=escaped)
        opener = match.group("escaped_open" if escaped else "open")
        if name in ("name", "value"):
            pair_value = _pair_value_field(text, match, name, opener, escaped=escaped)
            if pair_value is not None:
                yield pair_value
            continue
        if name in ("loc", "input"):
            input_field = _validation_input_field(text, match, name, opener, escaped=escaped)
            if input_field is not None:
                yield input_field
            continue
        if not _is_secret_name(name):
            continue
        field = _field_of(text, match, name, opener, escaped=escaped)
        yield field
        cursor = field.end


def iter_quoted_secret_fields(text: str) -> Iterator[QuotedSecretField]:
    """Yield each pair in *text* whose name is a secret name, in order.

    A pair inside the value of an earlier secret-named pair is not yielded
    again. A value with no closing quote or bracket runs to the end of *text*.
    The ``value`` of a name/value pair object whose ``name`` is a secret name
    is yielded under that name (:func:`_pair_value_field`).
    """
    cursor = 0
    spans: set[tuple[int, int]] = set()
    for field in sorted(_find_secret_fields(text), key=lambda field: field.start):
        if field.start < cursor or (field.start, field.end) in spans:
            continue
        spans.add((field.start, field.end))
        yield field
        cursor = field.end


def scrub_secret_fields_in_text(text: str) -> str:
    """Return *text* with the value of each quoted secret-named pair replaced.

    A quoted value keeps its quotes around the marker. An object or a list is
    replaced whole by the quoted marker, as the walk does for data.
    """
    parts: list[str] = []
    cursor = 0
    for field in iter_quoted_secret_fields(text):
        if _is_empty(field) or _is_placeholder(field.value):
            continue
        parts.append(text[cursor : field.start])
        if field.bracketed:
            quote = '\\"' if field.escaped else '"'
            parts.append(f"{quote}{SECRET_FIELD_MARKER}{quote}")
        else:
            parts.append(SECRET_FIELD_MARKER)
        cursor = field.end
    parts.append(text[cursor:])
    return "".join(parts)


def _is_empty(field: QuotedSecretField) -> bool:
    """Nothing to hide: ``""``, ``{}`` or ``[]``."""
    if field.bracketed:
        return field.value[1:-1].strip() == "" and field.value[-1:] in "}]"
    return field.value == ""


def scrub_secret_fields(node: Any, *, hide_numbers: bool = False) -> Any:
    """Return a copy of *node* with every secret-named value replaced.

    A dict entry whose key is a secret name and whose value is a string, a
    dict or a list gets :data:`SECRET_FIELD_MARKER`; so does the ``value``
    of a name/value pair whose ``name`` is a secret name
    (:func:`~meho_backplane.broadcast.events.is_secret_name_value_pair`),
    and the ``input`` of a validation error whose ``loc`` holds a secret name.
    With *hide_numbers* a number there is replaced too; booleans and
    ``None`` stay. Every other string goes through
    :func:`scrub_secret_fields_in_text`. Other values stay as they are.
    A bare ``community`` is hidden in an SNMP place
    (:func:`~meho_backplane.broadcast.events.is_snmp_community_key`).
    """
    return _scrub(node, hide_numbers=hide_numbers, in_snmp=False)


def _scrub(node: Any, *, hide_numbers: bool, in_snmp: bool) -> Any:
    if isinstance(node, str):
        return scrub_secret_fields_in_text(node)
    if isinstance(node, Mapping):
        hide_pair_value = _is_secret_pair(node)
        hide_input = _has_secret_loc(node)
        return {
            key: (
                SECRET_FIELD_MARKER
                if (
                    _is_secret_name(str(key))
                    or _is_snmp_community(node, key, in_snmp=in_snmp)
                    or (hide_pair_value and key == "value")
                    or (hide_input and key == "input")
                )
                and _can_hold_secret(value, hide_numbers)
                else _scrub(
                    value, hide_numbers=hide_numbers, in_snmp=in_snmp or _has_snmp_word(key)
                )
            )
            for key, value in node.items()
        }
    if isinstance(node, Sequence) and not isinstance(node, (bytes, bytearray)):
        return [_scrub(item, hide_numbers=hide_numbers, in_snmp=in_snmp) for item in node]
    return node


def _has_secret_loc(node: Mapping[Any, Any]) -> bool:
    """True when *node* is a validation error whose ``loc`` list holds a secret name."""
    loc = node.get("loc")
    if not isinstance(loc, Sequence) or isinstance(loc, (str, bytes, bytearray)):
        return False
    return any(isinstance(part, str) and _is_secret_name(part) for part in loc)


def _can_hold_secret(value: Any, hide_numbers: bool) -> bool:
    if isinstance(value, str):
        return not _is_placeholder(value)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return hide_numbers
    return isinstance(value, (Mapping, Sequence)) and not isinstance(value, (bytes, bytearray))
