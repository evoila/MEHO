# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Read a Vault LIST answer, and tell an empty list from a missing mount.

Vault answers a LIST that finds nothing with ``404`` and the body
``{"errors": []}``. A LIST on a mount that does not exist is a ``404`` too,
but the body names the error (``no handler for route ...``). hvac raises
both as :class:`hvac.exceptions.InvalidPath`, so a handler that turns every
``404`` into ``[]`` reports a typo in the mount name as "nothing here".

:func:`list_or_empty` returns ``[]`` only for the empty answer. Any other
``404`` raises a new ``InvalidPath`` with a fixed text: the list is unknown,
not empty. :func:`list_keys` raises :class:`VaultListAnswerError` when a
``200`` answer has no ``data.keys`` list of names. Neither error holds any
part of the Vault answer, so no value from it reaches a log, an audit row or
a traceback.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import hvac.exceptions

from meho_backplane.auth.send_check import to_thread_checked

__all__ = ["VaultListAnswerError", "list_keys", "list_or_empty"]


class VaultListAnswerError(Exception):
    """A Vault LIST answer is not ``{"data": {"keys": [<name>, ...]}}``.

    The message names the part that is wrong, never a value from the answer.
    """


def list_keys(payload: Any) -> list[str]:
    """Return the names in a Vault LIST answer, or raise :class:`VaultListAnswerError`."""
    if not isinstance(payload, dict):
        raise VaultListAnswerError("the Vault list answer is not an object")
    data = payload.get("data")
    if not isinstance(data, dict):
        raise VaultListAnswerError("the Vault list answer has no 'data' object")
    keys = data.get("keys")
    if not isinstance(keys, list):
        raise VaultListAnswerError("the Vault list answer has no 'data.keys' list")
    if not all(isinstance(key, str) for key in keys):
        raise VaultListAnswerError(
            "the Vault list answer has a name in 'data.keys' that is not text"
        )
    return list(keys)


async def list_or_empty(call: Callable[..., Any], *args: Any, **kwargs: Any) -> list[str]:
    """Run the hvac LIST *call* and return the names it lists.

    A ``404`` with the body ``{"errors": []}`` is an empty list. Any other
    ``404`` (a missing mount, a wrong path, a body that is no JSON) raises a
    new ``InvalidPath`` with the method and address only. It is raised
    outside the ``except`` block, so it holds no link to the first error and
    its body. Every other error is raised unchanged.
    """
    try:
        payload = await to_thread_checked(call, *args, **kwargs)
    except hvac.exceptions.InvalidPath as error:
        if error.json == {"errors": []}:
            return []
        refused = hvac.exceptions.InvalidPath(
            "Vault answered 404 with an error: the mount or the path does not "
            "exist, so the list is unknown, not empty. Check the mount name",
            method=error.method,
            url=error.url,
        )
    else:
        return list_keys(payload)
    raise refused from None
