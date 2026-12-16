# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Find and hide the secret parts of an address in the inputs of a call.

A stored approval request holds no secret that is part of an address.
This module reads every text of an input tree, the values and the keys
of a map, and finds these parts:

* the user part before the host of an address with a scheme, and the
  value of a query parameter with a secret name (the rule of
  :data:`~meho_backplane.redaction.url_secret.URL_SECRET`);
* a user name and a password before the host, also in an address that
  starts with two slashes and in an address with no scheme; after two
  slashes a user part alone counts too;
* the value of a query parameter with a secret name
  (:func:`~meho_backplane.redaction.url_secret.is_secret_query_name`),
  with ``&`` or ``;`` between the parameters, also in an address with
  no scheme.

An operation that takes a secret in any other part of an address
declares that param with
:func:`~meho_backplane.op_classes.declare_hidden_stored_param`.

A text that only looks like an address with a password counts too (a
``mailto:`` link). The call then keeps its inputs in the encrypted
one-time store. An image name with a tag and a digest
(``name:tag@sha256:...``) is not an address with a user part, so it
keeps its text, also after an address with a login in a list.

Every scan is linear in the length of the text.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Final
from urllib.parse import unquote_plus

from meho_backplane.redaction.url_secret import URL_SECRET, is_secret_query_name

__all__ = [
    "ADDRESS_SECRET_MARKER",
    "address_texts",
    "distinct_keys",
    "hide_address_secrets",
    "holds_address_secret",
    "secret_parts",
]

#: What replaces a secret part of an address. The same text as the
#: ``url_secret`` rule of the redaction engine writes.
ADDRESS_SECRET_MARKER: Final = "[REDACTED:url_secret]"

#: One word of a text. An address holds no white space, no double quote
#: and no angle bracket. An apostrophe stays in the word: a password may
#: hold one.
_WORD: Final = re.compile(r"[^\s\"<>]+")

#: The marks that matter for a user name and a password before a host.
#: A host part ends at ``/``, ``?`` or ``#``. In a list of addresses a new
#: one starts after ``,``, ``;`` or ``|``.
_LOGIN_MARK: Final = re.compile(r"[/?#,;|:@]")
#: The marks that end a query parameter: the separators ``&`` and ``;``,
#: the ``?`` of the next address of a list, and the ``#`` of a fragment.
_QUERY_MARK: Final = re.compile(r"[?&;#]")

#: One complete placeholder of the redaction engine.
_PLACEHOLDER: Final = re.compile(r"\[REDACTED:[^\]\s'\"]+\]")

#: The digest of an image name: ``sha256:`` and a long hex text.
_DIGEST: Final = re.compile(r"[A-Za-z][A-Za-z0-9+._\-]*:[0-9A-Fa-f]{32,}")


def _is_secret_value(value: str) -> bool:
    return bool(value) and _PLACEHOLDER.fullmatch(value) is None


def _is_digest(word: str, at: int, end: int) -> bool:
    """True when the host after the ``@`` at *at* is an image digest.

    The host ends at *end* or at the next list mark (``,``, ``;`` or ``|``).
    """
    match = _DIGEST.match(word, at + 1, end)
    return match is not None and (match.end() == end or word[match.end()] in ",;|")


def _login_spans(word: str, offset: int) -> list[tuple[int, int]]:
    """A user part before a host in *word*.

    A host part starts at the start of the word and after each ``//``. In a
    list of addresses it also starts after ``,``, ``;`` or ``|``, once the
    host part before it has ended. Inside a host part these three marks
    belong to the password, so the whole login is found. After ``//`` a
    user part alone counts. With no ``//`` only a user name with a password
    counts: a user name alone before a host is a mail address.

    The login ends at the last ``@`` of the host part whose host is not an
    image digest, so a digest later in a list does not hide the login
    before it.
    """
    spans: list[tuple[int, int]] = []
    start: int | None = 0
    colon = False
    slashes = False
    ats: list[int] = []

    def close(end: int) -> None:
        if start is None:
            return
        at = next((at for at in reversed(ats) if not _is_digest(word, at, end)), -1)
        if at > start and _is_secret_value(word[start:at]):
            spans.append((offset + start, offset + at))

    for mark in _LOGIN_MARK.finditer(word):
        pos, char = mark.start(), mark.group()
        if char in "/?#":
            close(pos)
            slashes = char == "/" and pos > 0 and word[pos - 1] == "/"
            start, colon, ats = (pos + 1 if slashes else None), False, []
        elif start is None:
            if char in ",;|":
                start, colon, slashes, ats = pos + 1, False, False, []
        elif char == ":":
            colon = True
        elif char == "@" and (colon or slashes):
            ats.append(pos)
    close(len(word))
    return spans


def _query_spans(word: str, offset: int) -> list[tuple[int, int]]:
    """The value of each query parameter of *word* with a secret name.

    A query starts at the first ``?`` and ends at ``#``. Inside a query, a
    later ``?`` is part of the parameter value when the current parameter has
    a secret name (so ``?token=prefix,?secret`` hides the whole value) or when
    no list separator (``,`` or ``|``) has appeared since the last parameter
    mark; otherwise it starts the query of the next address in the list.
    """
    spans: list[tuple[int, int]] = []
    in_query = False
    start = 0
    checked = 0
    sep_in_segment = False
    secret_param: bool | None = None
    ends = [(mark.start(), mark.group()) for mark in _QUERY_MARK.finditer(word)]
    for pos, char in (*ends, (len(word), "")):
        if in_query and char == "?":
            if secret_param is None:
                eq = word.find("=", start, pos)
                if eq != -1:
                    raw_name = word[start:eq]
                    raw_name = raw_name[max(raw_name.rfind(","), raw_name.rfind("|")) + 1 :]
                    secret_param = is_secret_query_name(unquote_plus(raw_name))
            if secret_param:
                continue
            if not sep_in_segment:
                segment = word[checked:pos]
                sep_in_segment = "," in segment or "|" in segment
                checked = pos
            if not sep_in_segment:
                continue
        if in_query:
            name, equals, value = word[start:pos].partition("=")
            name = name[max(name.rfind(","), name.rfind("|")) + 1 :]
            if equals and _is_secret_value(value) and is_secret_query_name(unquote_plus(name)):
                spans.append((offset + pos - len(value), offset + pos))
        if char == "?":
            in_query = True
        elif char == "#":
            in_query = False
        start = pos + 1
        checked = start
        sep_in_segment = False
        secret_param = None
    return spans


def _spans(text: str) -> list[tuple[int, int]]:
    """Every secret part of an address in *text*, left to right, overlaps joined."""
    found = list(URL_SECRET.secret_spans(text))
    for match in _WORD.finditer(text):
        found.extend(_login_spans(match.group(), match.start()))
        found.extend(_query_spans(match.group(), match.start()))
    joined: list[tuple[int, int]] = []
    for start, end in sorted(found):
        if joined and start <= joined[-1][1]:
            joined[-1] = (joined[-1][0], max(joined[-1][1], end))
        else:
            joined.append((start, end))
    return joined


def _hide_text(text: str) -> tuple[str, bool]:
    spans = _spans(text)
    if not spans:
        return text, False
    parts: list[str] = []
    last = 0
    for start, end in spans:
        parts.append(text[last:start])
        parts.append(ADDRESS_SECRET_MARKER)
        last = end
    parts.append(text[last:])
    return "".join(parts), True


def distinct_keys(keys: list[tuple[Any, bool]]) -> list[Any]:
    """The key names of a map after hiding, every one different from the others.

    *keys* holds each shown key and whether hiding changed it. A key that
    hiding did not change keeps its name. A changed key that now reads the
    same as another key gets a number at its end: `` (2)``, `` (3)``.
    """
    taken = {key for key, changed in keys if not changed}
    next_number: dict[Any, int] = {}
    shown: list[Any] = []
    for key, changed in keys:
        name = key
        if changed:
            number = next_number.get(key, 1)
            while name in taken:
                number += 1
                name = f"{key} ({number})"
            next_number[key] = number
            taken.add(name)
        shown.append(name)
    return shown


def hide_address_secrets(node: Any) -> tuple[Any, bool]:
    """*node* with each secret part of an address replaced, and whether one was found.

    Reads every text at any depth: the values, and the keys of a map. The
    input is never changed. When nothing was found, *node* itself comes
    back; else a map comes back as a ``dict`` and a tuple as a ``list``.
    A map keeps every entry: two keys that read the same after hiding stay
    two keys (:func:`distinct_keys`).
    """
    if isinstance(node, str):
        return _hide_text(node)
    if isinstance(node, Mapping):
        keys: list[tuple[Any, bool]] = []
        values: list[Any] = []
        found = False
        for key, value in node.items():
            shown_key, key_found = _hide_text(key) if isinstance(key, str) else (key, False)
            shown_value, value_found = hide_address_secrets(value)
            keys.append((shown_key, key_found))
            values.append(shown_value)
            found = found or key_found or value_found
        if not found:
            return node, False
        return dict(zip(distinct_keys(keys), values, strict=True)), True
    if isinstance(node, (list, tuple)):
        shown = [hide_address_secrets(item) for item in node]
        if any(item_found for _, item_found in shown):
            return [item for item, _ in shown], True
        return node, False
    return node, False


def holds_address_secret(node: Any) -> bool:
    """True when a text in *node* holds a secret part of an address.

    Reads the values and the keys of a map, at any depth.
    """
    if isinstance(node, str):
        return bool(_spans(node))
    if isinstance(node, Mapping):
        return any(
            (isinstance(key, str) and bool(_spans(key))) or holds_address_secret(value)
            for key, value in node.items()
        )
    if isinstance(node, (list, tuple)):
        return any(holds_address_secret(item) for item in node)
    return False


def address_texts(node: Any, found: dict[str, str] | None = None) -> dict[str, str]:
    """Each text of *node* that holds a secret part of an address, with its shown form.

    Reads the values and the keys of a map, at any depth. A text with such
    a part counts as a whole, and each of its words with such a part counts
    too: another text may repeat only the address, not the whole text.
    """
    found = {} if found is None else found
    if isinstance(node, str):
        if node not in found:
            shown, hit = _hide_text(node)
            if hit:
                found[node] = shown
                for match in _WORD.finditer(node):
                    word_shown, word_hit = _hide_text(match.group())
                    if word_hit:
                        found.setdefault(match.group(), word_shown)
    elif isinstance(node, Mapping):
        for key, value in node.items():
            address_texts(key, found)
            address_texts(value, found)
    elif isinstance(node, (list, tuple)):
        for item in node:
            address_texts(item, found)
    return found


def secret_parts(node: Any, found: set[str] | None = None) -> set[str]:
    """Each secret part of an address in the texts of *node*, as it is written there.

    Reads the values and the keys of a map, at any depth.
    """
    found = set() if found is None else found
    if isinstance(node, str):
        found.update(node[start:end] for start, end in _spans(node))
    elif isinstance(node, Mapping):
        for key, value in node.items():
            secret_parts(key, found)
            secret_parts(value, found)
    elif isinstance(node, (list, tuple)):
        for item in node:
            secret_parts(item, found)
    return found
