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

The kept values stay until the process ends, so a call that uses a cached
login is covered too: it reads no secret itself. They are kept per target
(tenant and target id), so a call never scrubs, and so never shows, a value
of another tenant's target.

Each value is looked for as is, JSON-escaped, URL-encoded and HTML-escaped
(:func:`~meho_backplane.connectors._shared.secret_echo.secret_forms`). A value
of :data:`MIN_SUBSTRING_CHARS` characters or more is replaced wherever it
stands in a text. A shorter value is replaced only when a whole text equals
it, so a password such as ``admin`` does not cut ``administrator``.
"""

from __future__ import annotations

import base64
import threading
from collections.abc import Mapping
from typing import Any, Final

from meho_backplane.broadcast.events import is_secret_param_name
from meho_backplane.connectors._shared.secret_echo import secret_forms
from meho_backplane.connectors.schemas import OperationResult

__all__ = [
    "ACTIVE_SECRET_MARK",
    "MIN_SUBSTRING_CHARS",
    "forget_all_target_secrets",
    "remember_target_secrets",
    "scrub_error_result",
    "scrub_target_secrets",
]

#: What a target's secret is replaced with.
ACTIVE_SECRET_MARK: Final[str] = "[REDACTED:target_secret]"

#: A value this long or longer is replaced anywhere in a text.
MIN_SUBSTRING_CHARS: Final[int] = 8

_lock = threading.Lock()
#: ``(tenant_id, target_id)`` -> every secret form kept for that target.
_forms_by_target: dict[tuple[str, str], frozenset[str]] = {}


def _target_key(target: object) -> tuple[str, str] | None:
    """``(tenant_id, target_id)``, or ``None`` for no target or a target without both."""
    tenant_id = getattr(target, "tenant_id", None)
    target_id = getattr(target, "id", None)
    if tenant_id is None or target_id is None:
        return None
    return (str(tenant_id), str(target_id))


def _secret_values(fields: Mapping[str, object]) -> set[str]:
    """The secret-named text values of *fields*, and the Basic login text."""
    values = {
        value
        for name, value in fields.items()
        if isinstance(value, str) and value and is_secret_param_name(str(name))
    }
    username, password = fields.get("username"), fields.get("password")
    if isinstance(username, str) and isinstance(password, str) and password:
        values.add(base64.b64encode(f"{username}:{password}".encode()).decode("ascii"))
    return values


def remember_target_secrets(target: object, fields: Mapping[str, object]) -> None:
    """Keep the secret values of *fields* (read for *target*) for the scrub.

    Values kept earlier for the target stay, so a value of an older secret
    reference is still removed. Does nothing without a target key.
    """
    key = _target_key(target)
    if key is None:
        return
    forms = frozenset(form for value in _secret_values(fields) for form in secret_forms(value))
    if not forms:
        return
    with _lock:
        _forms_by_target[key] = _forms_by_target.get(key, frozenset()) | forms


def forget_all_target_secrets() -> None:
    """Forget every kept value (for tests)."""
    with _lock:
        _forms_by_target.clear()


def _scrub_text(text: str, exact: frozenset[str], anywhere: list[str]) -> str:
    if text in exact:
        return ACTIVE_SECRET_MARK
    for form in anywhere:
        if form in text:
            text = text.replace(form, ACTIVE_SECRET_MARK)
    return text


def _scrub(node: Any, exact: frozenset[str], anywhere: list[str]) -> Any:
    if isinstance(node, str):
        return _scrub_text(node, exact, anywhere)
    if isinstance(node, Mapping):
        return {key: _scrub(value, exact, anywhere) for key, value in node.items()}
    if isinstance(node, list):
        return [_scrub(item, exact, anywhere) for item in node]
    if isinstance(node, tuple):
        return tuple(_scrub(item, exact, anywhere) for item in node)
    return node


def scrub_target_secrets(node: Any, target: object) -> Any:
    """Return *node* with every kept secret of *target* replaced by :data:`ACTIVE_SECRET_MARK`.

    *node* is an answer: a mapping, a list, a text or any other value. Only
    texts change. Without kept values *node*
    is returned as is.
    """
    key = _target_key(target)
    forms = _forms_by_target.get(key) if key is not None else None
    if not forms:
        return node
    # Longest first, so a form that holds a shorter one is replaced whole.
    anywhere = sorted(
        (form for form in forms if len(form) >= MIN_SUBSTRING_CHARS), key=len, reverse=True
    )
    return _scrub(node, forms, anywhere)


def scrub_error_result(result: OperationResult, target: object) -> OperationResult:
    """Return *result* with the kept secrets of *target* removed.

    ``error``, ``extras`` and ``result`` are scrubbed; the other fields stay.
    """
    return result.model_copy(
        update={
            "error": scrub_target_secrets(result.error, target),
            "extras": scrub_target_secrets(dict(result.extras), target),
            "result": scrub_target_secrets(result.result, target),
        }
    )
