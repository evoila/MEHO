# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""One login token per target, shared by callers who each read the secret.

A connector logs in to a vendor with a target's secret and keeps the
token (or a client, or the credential itself) so the next call does not
log in again. :class:`BaseTokenCache` is that cache, the same for every
connector:

* One entry per target and secret reference
  (:func:`~meho_backplane.connectors._shared.cache_key.target_secret_cache_key`),
  so a call never uses a login made from another secret reference than
  its own target's.
* A caller gets the kept entry only after their own Vault read of the
  secret passed, in the last ``reader_ttl_seconds``
  (:class:`~meho_backplane.connectors._shared.secret_readers.SecretReaders`).
  A refused read raises and the caller gets nothing. A caller without
  a token of their own (an empty ``raw_jwt``) is refused before the
  cache is looked at, with
  :class:`~meho_backplane.connectors._shared.vault_creds.OperatorTokenRequiredError`.
* A caller counts as a reader only after the login passed, so a failed
  login leaves no read behind.
* A probe (the synthesised system operator, see
  :func:`~meho_backplane.connectors._shared.system_operator.is_system_operator`)
  reads the secret and logs in every time. Its token is never kept, and it
  never gets a caller's token, so a probe and a caller never share a login.

Use::

    self._tokens: BaseTokenCache[str] = BaseTokenCache()

    token = await self._tokens.get(
        target,
        operator,
        read_secret=lambda: self._credentials_loader(target, operator),
        login=lambda creds: self._login(target, creds),
    )

    # After the vendor refused the token, or the target changed:
    await self._tokens.forget(target)
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.cache_key import (
    TenantScopedTargetLike,
    target_entry_keys,
    target_secret_cache_key,
)
from meho_backplane.connectors._shared.secret_readers import (
    DEFAULT_READ_TTL_SECONDS,
    SecretReaders,
)
from meho_backplane.connectors._shared.system_operator import is_system_operator
from meho_backplane.connectors._shared.vault_creds import OperatorTokenRequiredError

__all__ = ["BaseTokenCache"]


class BaseTokenCache[S, T]:
    """Login tokens kept per target and secret reference; see the module text.

    ``S`` is what *read_secret* returns (the credential), ``T`` the kept
    token. A connector whose token is the credential itself passes a
    *login* that returns it.
    """

    def __init__(
        self,
        *,
        reader_ttl_seconds: float = DEFAULT_READ_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._entries: dict[tuple[str, str, str], T] = {}
        self._readers = SecretReaders(ttl_seconds=reader_ttl_seconds, clock=clock)
        self._lock = asyncio.Lock()

    async def get(
        self,
        target: TenantScopedTargetLike,
        operator: Operator,
        *,
        read_secret: Callable[[], Awaitable[S]],
        login: Callable[[S], Awaitable[T]],
    ) -> T:
        """Return the token of *target* for *operator*.

        *read_secret* reads the target's secret under *operator*'s own
        login; *login* makes a token from it. A kept token is returned after
        the caller's read passed (once per ``reader_ttl_seconds``). With no
        kept token both run and the token is kept. An error of either raises
        and nothing is kept for the caller. A caller without a token of
        their own gets :class:`OperatorTokenRequiredError`.
        """
        if is_system_operator(operator):
            return await login(await read_secret())
        if not operator.raw_jwt:
            raise OperatorTokenRequiredError(
                "operator-context credential read requires an authenticated operator; "
                f"target={getattr(target, 'name', '?')!r} has no operator JWT "
                "(system-initiated calls cannot read per-target vendor credentials)"
            )
        key = target_secret_cache_key(target)
        async with self._lock:
            if key in self._entries:
                await self._readers.ensure_read(target, operator, read_secret)
                return self._entries[key]
            secret = await read_secret()
            token = await login(secret)
            self._entries[key] = token
            self._readers.record(target, operator)
            return token

    async def forget(self, target: TenantScopedTargetLike) -> None:
        """Drop every token and every read of *target*, for every secret reference."""
        async with self._lock:
            for key in target_entry_keys(self._entries, target):
                del self._entries[key]
            self._readers.forget(target)

    async def clear(self) -> None:
        """Drop every token and every read."""
        async with self._lock:
            self._entries.clear()
            self._readers.clear()
