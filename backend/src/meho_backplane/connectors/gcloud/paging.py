# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Reading every page of a Google list call, with a page limit.

A Google list call answers one page and, when more rows exist, a
``nextPageToken``. :func:`pages` sends the token back until Google gives
none. It stops at :data:`MAX_PAGES` pages, or when Google sends a token it
already sent (a loop), and raises :exc:`GcloudPagingError` then. A list is
never returned with pages left out.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any, Final

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.gcloud.session import GcloudTargetLike

if TYPE_CHECKING:
    from meho_backplane.connectors.gcloud.connector import GcloudConnector

__all__ = ["MAX_PAGES", "GcloudPagingError", "pages"]

#: Most pages one list reads.
MAX_PAGES: Final[int] = 50


class GcloudPagingError(RuntimeError):
    """A Google list call did not end within the page limit, or looped."""


async def pages(
    connector: GcloudConnector,
    target: GcloudTargetLike,
    abs_url: str,
    *,
    operator: Operator,
    params: dict[str, Any] | None = None,
) -> AsyncIterator[dict[str, Any]]:
    """GET *abs_url* and yield each page until Google gives no ``nextPageToken``.

    *params* are sent with every page; the page token is added to a copy.
    Raises :exc:`GcloudPagingError` when Google still has pages after
    :data:`MAX_PAGES`, sends a token it already sent, or sends a token that
    is not a string.
    """
    query = dict(params or {})
    seen: set[str] = set()
    for _ in range(MAX_PAGES):
        payload = await connector._get_json_abs(
            target, abs_url, operator=operator, params=query or None
        )
        yield payload
        token = payload.get("nextPageToken")
        if not token:
            return
        if not isinstance(token, str) or token in seen:
            raise GcloudPagingError(
                f"Google sent a page token for {target.name!r} that MEHO cannot follow "
                "(not text, or the same token again), so the list is not complete."
            )
        seen.add(token)
        query["pageToken"] = token
    raise GcloudPagingError(
        f"Google still has more pages for {target.name!r} after {MAX_PAGES} pages, "
        "so the list is not complete. Narrow the request (for example one zone or "
        "one region) and ask again."
    )
