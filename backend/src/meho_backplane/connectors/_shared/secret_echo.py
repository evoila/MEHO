# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Find a secret that a vendor error answer repeats.

Some vendors quote the value they refused in an error answer, for example
a new password that does not meet the password policy. A connector that
sends a secret calls :func:`mentions_secret` on the answer's texts before
any of them leave the connector. When a secret is in them, the connector
drops all vendor text.
"""

from __future__ import annotations

import html
import json
from collections.abc import Iterable
from urllib.parse import unquote, unquote_plus

import httpx

__all__ = ["mentions_secret", "response_text"]


def response_text(response: httpx.Response) -> str:
    """The body of *response* as text, or ``""`` when it cannot be read."""
    try:
        return response.text
    except (UnicodeDecodeError, httpx.StreamError):
        return ""


def _decoded(text: str) -> set[str]:
    """*text* as is and with URL, form and HTML encoding undone, also one inside the other.

    Undoing the encoding of the text, not encoding the secret, catches every
    way an encoder can differ: lower-case ``%2f``, a ``*`` left as is, a
    ``/`` kept, ``&#39;`` or ``&apos;`` for a quote.
    """
    url = unquote_plus(text)
    page = html.unescape(text)
    return {text, unquote(text), url, page, html.unescape(url), unquote_plus(page)}


def mentions_secret(texts: Iterable[str], secret: str) -> bool:
    """True when any text holds *secret* as is, JSON-escaped, URL-encoded or HTML-escaped.

    URL, form and HTML encoding are undone on the text (:func:`_decoded`),
    so only the JSON forms of the secret are built. The JSON form comes
    three times: with a non-ASCII character as ``\\uXXXX``, as it is, and
    with ``/`` as ``\\/``. All escape ``\\`` and ``"``.
    """
    if not secret:
        return False
    escaped = json.dumps(secret)[1:-1]
    forms = {
        secret,
        escaped,
        escaped.replace("/", "\\/"),
        json.dumps(secret, ensure_ascii=False)[1:-1],
    }
    return any(form in seen for text in texts for seen in _decoded(text) for form in forms)
