# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Remove a target's own login secret from what a call gives back.

A connector logs in to a system with the secret MEHO read from the secret
store for the target. A system can repeat that secret in an answer or an
error text: a debug field, a login URL with the password in it, a failed
``Authorization: Basic ...`` header quoted back. The connector may not
notice. This module is the net under every connector:

* The secret-store read (:mod:`~meho_backplane.connectors._shared.vault_creds`)
  calls :func:`remember_target_secrets` with the fields it read. Each field
  with a secret name (``password``, ``token``, ``api_key``, ...) is kept in
  memory for the target, and so is the Basic login text
  (``base64(username:password)``) when both fields are there.
* The dispatcher calls :func:`scrub_target_secrets` on the connector's answer
  and :func:`scrub_error_result` on every error result, before the redaction,
  the audit row and the caller see them.

Each target keeps the values of its last :data:`MAX_READS_PER_TARGET`
different reads, so a value of a secret that was just changed is still
removed. At most :data:`MAX_TARGETS` targets are kept; the one used longest
ago is dropped first. The values stay until then, so a call that uses a
cached login is covered too: it reads no secret itself. They are kept per
target (tenant and target id), so a call never scrubs, and so never shows, a
value of another tenant's target.

Each value is looked for as is, JSON-escaped, URL-encoded and HTML-escaped
(:func:`~meho_backplane.connectors._shared.secret_echo.secret_forms`), and
also without the spaces and line ends around it (a secret store value often
ends with a line end that the connector cuts off). A value of
:data:`MIN_SUBSTRING_CHARS` characters or more is replaced wherever it stands
in a text. A shorter value is replaced where no letter, digit or ``_`` stands
right before or after it, so the password ``admin`` is removed from
``"user admin"`` but does not cut ``administrator``. Text keys of a mapping
are scrubbed like values. A connector that gives back an
:class:`~meho_backplane.connectors.schemas.OperationResult` gets its
``result``, ``error`` and ``extras`` scrubbed.
"""

from __future__ import annotations

import base64
import threading
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from meho_backplane.broadcast.events import is_secret_param_name
from meho_backplane.connectors._shared.secret_echo import secret_forms
from meho_backplane.connectors.schemas import OperationResult

__all__ = [
    "ACTIVE_SECRET_MARK",
    "MAX_READS_PER_TARGET",
    "MAX_TARGETS",
    "MIN_SUBSTRING_CHARS",
    "forget_all_target_secrets",
    "forget_target_secrets",
    "remember_target_secrets",
    "scrub_error_result",
    "scrub_target_secrets",
]

#: What a target's secret is replaced with.
ACTIVE_SECRET_MARK: Final[str] = "[REDACTED:target_secret]"

#: A value this long or longer is replaced anywhere in a text.
MIN_SUBSTRING_CHARS: Final[int] = 8

#: How many targets keep values; the one used longest ago is dropped first.
MAX_TARGETS: Final[int] = 4096

#: How many different reads of one target keep their values.
MAX_READS_PER_TARGET: Final[int] = 4


@dataclass(frozen=True)
class _Kept:
    """The kept reads of one target and the forms to look for."""

    reads: tuple[frozenset[str], ...]
    #: Forms replaced anywhere, longest first.
    anywhere: tuple[str, ...]
    #: Short forms, replaced only with no word character next to them.
    standalone: tuple[str, ...]


_lock = threading.Lock()
#: ``(tenant_id, target_id)`` -> the kept values; the last used at the end.
_kept_by_target: OrderedDict[tuple[str, str], _Kept] = OrderedDict()


def _target_key(target: object) -> tuple[str, str] | None:
    """``(tenant_id, target_id)``, or ``None`` for no target or a target without both."""
    tenant_id = getattr(target, "tenant_id", None)
    target_id = getattr(target, "id", None)
    if tenant_id is None or target_id is None:
        return None
    return (str(tenant_id), str(target_id))


def _as_is_and_stripped(value: object) -> set[str]:
    """*value* and *value* without the spaces around it; nothing for a blank or non-text value."""
    if not isinstance(value, str) or not value.strip():
        return set()
    return {value, value.strip()}


def _secret_values(fields: Mapping[str, object]) -> set[str]:
    """The secret-named text values of *fields*, and the Basic login texts."""
    values: set[str] = set()
    for name, value in fields.items():
        if is_secret_param_name(str(name)):
            values |= _as_is_and_stripped(value)
    username = fields.get("username")
    usernames = _as_is_and_stripped(username) or (
        {username} if isinstance(username, str) else set()
    )
    for user in usernames:
        for password in _as_is_and_stripped(fields.get("password")):
            values.add(base64.b64encode(f"{user}:{password}".encode()).decode("ascii"))
    return values


def _kept(reads: tuple[frozenset[str], ...]) -> _Kept:
    forms = frozenset().union(*reads)
    return _Kept(
        reads=reads,
        anywhere=tuple(
            sorted((f for f in forms if len(f) >= MIN_SUBSTRING_CHARS), key=len, reverse=True)
        ),
        standalone=tuple(f for f in forms if len(f) < MIN_SUBSTRING_CHARS),
    )


def remember_target_secrets(target: object, fields: Mapping[str, object]) -> None:
    """Keep the secret values of *fields* (read for *target*) for the scrub.

    The values of the last :data:`MAX_READS_PER_TARGET` different reads stay,
    so a value of a secret that was just changed is still removed. Does
    nothing without a target key.
    """
    key = _target_key(target)
    if key is None:
        return
    read = frozenset(form for value in _secret_values(fields) for form in secret_forms(value))
    if not read:
        return
    with _lock:
        old = _kept_by_target.get(key)
        earlier = tuple(r for r in (old.reads if old else ()) if r != read)
        _kept_by_target[key] = _kept((*earlier, read)[-MAX_READS_PER_TARGET:])
        _kept_by_target.move_to_end(key)
        while len(_kept_by_target) > MAX_TARGETS:
            _kept_by_target.popitem(last=False)


def forget_target_secrets(target: object) -> None:
    """Forget the kept values of *target* (for example when it is removed)."""
    key = _target_key(target)
    if key is None:
        return
    with _lock:
        _kept_by_target.pop(key, None)


def forget_all_target_secrets() -> None:
    """Forget every kept value (for tests)."""
    with _lock:
        _kept_by_target.clear()


def _is_word_char(text: str, index: int) -> bool:
    return 0 <= index < len(text) and (text[index].isalnum() or text[index] == "_")


def _scrub_text(text: str, kept: _Kept) -> str:
    """*text* with every place a kept form stands replaced by one mark.

    Places of all forms are found first and joined where they overlap, so a
    mark never cuts a secret in two and a form is never looked for inside a
    mark.
    """
    spans: list[tuple[int, int]] = []
    for form, standalone in [(f, False) for f in kept.anywhere] + [
        (f, True) for f in kept.standalone
    ]:
        start = text.find(form)
        while start != -1:
            end = start + len(form)
            if not standalone or not (_is_word_char(text, start - 1) or _is_word_char(text, end)):
                spans.append((start, end))
            start = text.find(form, start + 1)
    if not spans:
        return text
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    out: list[str] = []
    done = 0
    for start, end in merged:
        out.extend((text[done:start], ACTIVE_SECRET_MARK))
        done = end
    out.append(text[done:])
    return "".join(out)


def _scrub_mapping(node: Mapping[Any, Any], kept: _Kept) -> dict[Any, Any]:
    """*node* with keys and values scrubbed.

    Two keys that become the same text both stay: the later one gets
    `` (2)``, `` (3)``, ... after it.
    """
    out: dict[Any, Any] = {}
    for key, value in node.items():
        new_key = _scrub_text(key, kept) if isinstance(key, str) else key
        if new_key != key:
            base, n = new_key, 2
            while new_key in out or new_key in node:
                new_key, n = f"{base} ({n})", n + 1
        out[new_key] = _scrub(value, kept)
    return out


def _scrub(node: Any, kept: _Kept) -> Any:
    if isinstance(node, str):
        return _scrub_text(node, kept)
    if isinstance(node, OperationResult):
        return node.model_copy(
            update={
                "error": _scrub(node.error, kept),
                "extras": _scrub(dict(node.extras), kept),
                "result": _scrub(node.result, kept),
            }
        )
    if isinstance(node, Mapping):
        return _scrub_mapping(node, kept)
    if isinstance(node, list):
        return [_scrub(item, kept) for item in node]
    if isinstance(node, tuple):
        return tuple(_scrub(item, kept) for item in node)
    return node


def scrub_target_secrets(node: Any, target: object) -> Any:
    """Return *node* with every kept secret of *target* replaced by :data:`ACTIVE_SECRET_MARK`.

    *node* is an answer: a mapping, a list, a text, an
    :class:`~meho_backplane.connectors.schemas.OperationResult` or any other
    value. Only texts change. Without kept values *node* is returned as is.
    """
    key = _target_key(target)
    if key is None:
        return node
    with _lock:
        kept = _kept_by_target.get(key)
        if kept is not None:
            _kept_by_target.move_to_end(key)
    if kept is None:
        return node
    return _scrub(node, kept)


def scrub_error_result(result: OperationResult, target: object) -> OperationResult:
    """Return *result* with the kept secrets of *target* removed.

    ``error``, ``extras`` and ``result`` are scrubbed; the other fields stay.
    """
    scrubbed: OperationResult = scrub_target_secrets(result, target)
    return scrubbed
