# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""MCP session ids that belong to one login (B-031).

The audit replay of a session (``meho_audit_replay``, the REST replay route
and the console) shows every audit row stored under that session id. MEHO
keeps no table of open sessions, so without a check a caller could send the
session id of another person in the ``Mcp-Session-Id`` header, and its calls
would show up in that person's replay.

So the server signs each session id it gives out: the id is a version-8 UUID
whose first 8 bytes are random and whose last 8 bytes are a keyed hash
(HMAC-SHA256 under a server key) of those random bytes, the tenant the
caller works in and the login (``Operator.sub``). On every request the server
computes the hash again for the calling login and tenant. An id that was
given to another login, to the same login in another tenant, or that the
server never gave out, does not match, and the request is refused before it
runs.

The key comes from :func:`~meho_backplane.operations._validate.derive_server_key`,
so every pod of an install checks the ids the same way.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator

__all__ = [
    "issue_session_id",
    "session_id_belongs_to",
]

_KEY_LABEL: Final[bytes] = b"meho/mcp-session-id/v1"


def _key() -> bytes:
    from meho_backplane.operations._validate import derive_server_key

    return derive_server_key(_KEY_LABEL)


def _owner(operator: Operator) -> bytes:
    """Return the tenant and login a session id is signed for.

    A status answer with no chosen tenant (``tenant_chosen`` is ``False``)
    signs with an empty tenant, so its id does not work in any tenant.
    """
    tenant = str(operator.tenant_id) if operator.tenant_chosen else ""
    return f"{tenant}\x00{operator.sub}".encode()


def _signed_id(operator: Operator, random_part: bytes) -> uuid.UUID:
    """Return the session id for *operator* made from the 8 bytes *random_part*.

    The version and variant bits of a version-8 UUID are set on both halves,
    so the same 8 random bytes always give the same id.
    """
    head = bytearray(random_part)
    head[6] = (head[6] & 0x0F) | 0x80
    mac = bytearray(
        hmac.new(_key(), _owner(operator) + b"\x00" + bytes(head), hashlib.sha256).digest()[:8]
    )
    mac[0] = (mac[0] & 0x3F) | 0x80
    return uuid.UUID(bytes=bytes(head + mac))


def issue_session_id(operator: Operator) -> uuid.UUID:
    """Return a new session id that only *operator*, in its tenant, can use."""
    return _signed_id(operator, secrets.token_bytes(8))


def session_id_belongs_to(session_id: uuid.UUID, operator: Operator) -> bool:
    """Return whether *session_id* was given out to *operator* in its tenant."""
    expected = _signed_id(operator, session_id.bytes[:8])
    return hmac.compare_digest(expected.bytes, session_id.bytes)
