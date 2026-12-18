# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Refuse a Kubernetes API path where a value would add or drop path parts.

The Kubernetes client puts each value (an object name, a namespace, a
plural) into the path with ``/`` encoded as ``%2F``. The API server decodes
the path before it splits it into parts, so a name such as
``node-a/proxy/configz`` reaches ``/api/v1/nodes/node-a/proxy/configz``: the
node proxy, not the node. A ``.`` or ``..`` part is removed before the
request goes out, so it reaches a different object too. Either way the call
reaches an endpoint that the policy check and the approver never saw.

A Kubernetes object name never holds ``/`` and is never ``.`` or ``..``
(the API server refuses such names), so a path with an encoded ``/`` or a
dot part is refused before it is sent.
"""

from __future__ import annotations

from urllib.parse import unquote, urlsplit

__all__ = ["HiddenPathPartError", "check_path_parts"]


class HiddenPathPartError(ValueError):
    """A value in the request path would add or drop a path part."""


def check_path_parts(url: str) -> None:
    """Raise :class:`HiddenPathPartError` when *url*'s path hides a path part.

    That is an encoded ``/`` (``%2F``) or a part that is ``.`` or ``..``
    after the path is decoded once.
    """
    path = urlsplit(url).path
    if "%2f" in path.lower():
        raise HiddenPathPartError(
            "A value in the Kubernetes API path holds '/'. "
            "A Kubernetes name has no '/', so MEHO did not send the request."
        )
    if any(part in (".", "..") for part in unquote(path).split("/")):
        raise HiddenPathPartError(
            "A value in the Kubernetes API path is '.' or '..'. "
            "A Kubernetes name is never '.' or '..', so MEHO did not send the request."
        )
