# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Refuse a Kubernetes request whose URL path does not point at one object.

The Kubernetes client percent-encodes every value it puts into a URL path
(a name, a namespace, a resource), so ``/``, ``?``, ``#`` and ``%`` stay
inside one part. It leaves ``.`` and ``..`` as they are, and the HTTP layer
then resolves them: a Secret delete with ``name=".."`` would go to
``/api/v1/namespaces/<ns>/``, the namespace itself, not to the Secret the
approver saw. An empty value does the same: ``name=""`` sends
``DELETE .../secrets/``. :func:`refuse_unsafe_path` stops such a request
before it is sent. It refuses a path part that is empty, ``.`` or ``..``
(also once decoded), that holds ``/``, ``\\`` or a control character once
decoded, or that holds an encoded ``.``, ``/`` or ``\\``. No Kubernetes
name, namespace or resource looks like that. Only a GET to an API list
(``/api/``, ``/apis/<group>/<version>/``, ``/version/``, ``/logs/``) may
end with ``/``. It runs on every request of the REST client
(:func:`~meho_backplane.connectors.kubernetes._wire_span.instrument_api_client`)
and of the exec client (:func:`guard_ws_api_client`).
"""

from __future__ import annotations

from typing import Any, Final, cast
from urllib.parse import unquote, urlsplit

from meho_backplane.own_message import ConnectorOwnMessage

__all__ = ["KubernetesPathValueError", "guard_ws_api_client", "refuse_unsafe_path"]

_DOT_SEGMENTS: Final[frozenset[str]] = frozenset({".", ".."})
_ENCODED_SEPARATORS: Final[tuple[str, ...]] = ("%2e", "%2f", "%5c")

#: Marker attribute so a client is never wrapped twice.
_GUARDED_ATTR: Final[str] = "_meho_path_guarded"


class KubernetesPathValueError(ConnectorOwnMessage, ValueError):
    """A name, namespace or resource for the request URL is empty or not one path part."""


def _is_api_list(method: str | None, parts: list[str]) -> bool:
    """True for a GET to an API list path, the only kind that ends with ``/``."""
    if method is None or method.upper() != "GET" or not parts:
        return False
    head = parts[0]
    if head in {"version", "logs"}:
        return len(parts) == 1
    if head == "api":
        return len(parts) <= 2
    return head == "apis" and len(parts) <= 3


def _part_is_unsafe(part: str) -> bool:
    decoded = unquote(part)
    if part in _DOT_SEGMENTS or decoded in _DOT_SEGMENTS:
        return True
    if any(code in part.lower() or code in decoded.lower() for code in _ENCODED_SEPARATORS):
        return True
    if "/" in decoded or "\\" in decoded:
        return True
    return any(ord(char) < 0x20 or ord(char) == 0x7F for char in part + decoded)


def refuse_unsafe_path(url: str, method: str | None = None) -> None:
    """Raise :class:`KubernetesPathValueError` when *url*'s path does not point at one object.

    *method* is the HTTP method; only a ``GET`` to an API list path may end
    with ``/``.
    """
    path = urlsplit(str(url)).path
    if not path.startswith("/"):
        raise KubernetesPathValueError("the Kubernetes request path does not start with '/'")
    parts = path[1:].split("/")
    if parts[-1] == "" and _is_api_list(method, parts[:-1]):
        parts = parts[:-1]
    if any(part == "" for part in parts):
        raise KubernetesPathValueError(
            "a name, namespace or resource in the Kubernetes request is empty"
        )
    if any(_part_is_unsafe(part) for part in parts):
        raise KubernetesPathValueError(
            "a name, namespace or resource in the Kubernetes request is '.' or '..', "
            "or holds '/', '\\', an encoded dot or a control character"
        )


def guard_ws_api_client[C](ws_client: C) -> C:
    """Wrap the exec client's ``request`` with :func:`refuse_unsafe_path`. Returns *ws_client*."""
    if getattr(ws_client, _GUARDED_ATTR, False):
        return ws_client
    original = cast("Any", ws_client).request

    async def _guarded_request(method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        refuse_unsafe_path(url, method)
        return await original(method, url, *args, **kwargs)

    cast("Any", ws_client).request = _guarded_request
    setattr(ws_client, _GUARDED_ATTR, True)
    return ws_client
