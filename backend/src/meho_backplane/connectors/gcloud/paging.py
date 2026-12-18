# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Follow Google's ``nextPageToken`` paging to the end, with a page limit.

Every gcloud list call reads its pages through :func:`all_pages`. It stops
with :exc:`GcloudListIncompleteError` when the list has more than
:data:`MAX_PAGES` pages, or when Google sends the same page token twice
(a loop). The caller then gets an error, never a part of the list that
looks complete. Each page is read with the shared byte cap
(:meth:`~meho_backplane.connectors.gcloud.connector.GcloudConnector._get_json_abs`).
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.gcloud.connector import GcloudConnector
    from meho_backplane.connectors.gcloud.session import GcloudTargetLike

__all__ = ["MAX_PAGES", "GcloudListIncompleteError", "all_pages"]

#: Most pages one list call reads. Google's list pages hold up to 500 items
#: (Compute) or 100 (IAM, Service Usage), so a real project stays far below it.
MAX_PAGES: Final[int] = 100


class GcloudListIncompleteError(RuntimeError):
    """A Google list could not be read to the end."""


async def all_pages(
    connector: GcloudConnector,
    target: GcloudTargetLike,
    abs_url: str,
    *,
    operator: Operator,
    params: dict[str, Any] | None = None,
) -> AsyncIterator[dict[str, Any]]:
    """Yield every page of a Google list call, in order.

    *params* is not changed; each page gets its own copy with ``pageToken``.
    """
    query: dict[str, Any] = dict(params or {})
    seen: set[str] = set()
    for _ in range(MAX_PAGES):
        payload = await connector._get_json_abs(
            target, abs_url, operator=operator, params=query or None
        )
        yield payload
        page_token = payload.get("nextPageToken")
        if not page_token:
            return
        if not isinstance(page_token, str) or page_token in seen:
            raise GcloudListIncompleteError(
                f"Google sent a page token for {abs_url} that was already used or is "
                "not text, so the list cannot be read to the end."
            )
        seen.add(page_token)
        query["pageToken"] = page_token
    raise GcloudListIncompleteError(
        f"The list at {abs_url} has more than {MAX_PAGES} pages. MEHO stops here "
        "and returns no part of it. Narrow the call (for example by zone or "
        "region) and try again."
    )
