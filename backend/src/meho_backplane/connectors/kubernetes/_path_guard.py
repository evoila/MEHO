# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Refuse a Kubernetes request whose URL path has a ``.`` or ``..`` part.

The Kubernetes client percent-encodes every value it puts into a URL path
(a name, a namespace, a resource), so ``/``, ``?``, ``#`` and ``%`` stay
inside one part. It leaves ``.`` and ``..`` as they are, and the HTTP layer
then resolves them: a Secret delete with ``name=".."`` would go to
``/api/v1/namespaces/<ns>/``, the namespace itself, not to the Secret the
approver saw. No Kubernetes name, namespace or resource is ``.`` or
``..``, so :func:`refuse_dot_segments` stops such a request before it is
sent. It runs on every request of the REST client
(:func:`~meho_backplane.connectors.kubernetes._wire_span.instrument_api_client`)
and of the exec client (:func:`guard_ws_api_client`).
"""

from __future__ import annotations

from typing import Any, Final, cast
from urllib.parse import urlsplit

from meho_backplane.own_message import ConnectorOwnMessage

__all__ = ["KubernetesPathValueError", "guard_ws_api_client", "refuse_dot_segments"]

_DOT_SEGMENTS: Final[frozenset[str]] = frozenset({".", ".."})

#: Marker attribute so a client is never wrapped twice.
_GUARDED_ATTR: Final[str] = "_meho_path_guarded"


class KubernetesPathValueError(ConnectorOwnMessage, ValueError):
    """A name, namespace or resource for the request URL is ``.`` or ``..``."""


def refuse_dot_segments(url: str) -> None:
    """Raise :class:`KubernetesPathValueError` when *url*'s path has a ``.`` or ``..`` part."""
    if any(part in _DOT_SEGMENTS for part in urlsplit(str(url)).path.split("/")):
        raise KubernetesPathValueError(
            "a name, namespace or resource in the Kubernetes request is '.' or '..'"
        )


def guard_ws_api_client[C](ws_client: C) -> C:
    """Wrap the exec client's ``request`` with :func:`refuse_dot_segments`. Returns *ws_client*."""
    if getattr(ws_client, _GUARDED_ATTR, False):
        return ws_client
    original = cast("Any", ws_client).request

    async def _guarded_request(method: str, url: str, *args: Any, **kwargs: Any) -> Any:
        refuse_dot_segments(url)
        return await original(method, url, *args, **kwargs)

    cast("Any", ws_client).request = _guarded_request
    setattr(ws_client, _GUARDED_ATTR, True)
    return ws_client
