"""The text of a Kubernetes API error answer, without the response headers.

``str()`` of a :class:`kubernetes_asyncio.client.exceptions.ApiException`
puts the whole ``HTTP response headers`` dump before the body. The length
cap of an error text then cuts off the API server's own message, and the
headers can hold a cookie or a token. :func:`kubernetes_api_error_text`
builds the text from the status, the reason phrase and the ``message`` of
the ``Status`` body instead. The headers are never part of it.

The callers still redact and cap the text.
"""

from __future__ import annotations

import json
from typing import Any

from kubernetes_asyncio.client.exceptions import ApiException

__all__ = ["kubernetes_api_error_text", "kubernetes_status_message"]


def kubernetes_status_message(body: Any) -> str | None:
    """Return the message of a Kubernetes ``Status`` body.

    The ``message`` of the JSON body, else its ``reason``. A body that is not
    JSON, or JSON without either, gives its own text. An empty or missing
    body gives ``None``.
    """
    if isinstance(body, bytes | bytearray):
        body = bytes(body).decode("utf-8", errors="replace")
    if not isinstance(body, str):
        return None
    text = body.strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except ValueError:
        return text
    if isinstance(parsed, dict):
        for key in ("message", "reason"):
            value = parsed.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return text


def kubernetes_api_error_text(exc: ApiException) -> str:
    """Return ``HTTP <status> <reason>: <message>`` for *exc*, without headers."""
    parts = ["HTTP", str(exc.status) if exc.status is not None else "error"]
    if isinstance(exc.reason, str) and exc.reason.strip():
        parts.append(exc.reason.strip())
    text = " ".join(parts)
    message = kubernetes_status_message(exc.body)
    return f"{text}: {message}" if message else text
