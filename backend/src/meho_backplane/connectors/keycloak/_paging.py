# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Read every page of a Keycloak Admin REST list (``first`` / ``max``).

Keycloak answers a list one page at a time. Some lists have a small default
page (a group's children: 10 rows), so a lookup that reads only the first
page can miss a row that exists. :func:`read_all_pages` asks for
:data:`PAGE_SIZE` rows per page and reads until a page is short.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.keycloak.connector import KeycloakConnector
    from meho_backplane.connectors.keycloak.session import KeycloakTargetLike

__all__ = ["MAX_PAGES", "PAGE_SIZE", "read_all_pages"]

#: Rows asked for per page.
PAGE_SIZE: Final = 100

#: The most pages one read follows. More pages make the answer incomplete.
MAX_PAGES: Final = 50


async def read_all_pages(
    connector: KeycloakConnector,
    target: KeycloakTargetLike,
    path: str,
    *,
    operator: Operator,
    params: dict[str, Any] | None = None,
) -> tuple[list[Any], bool]:
    """Return ``(rows, complete)`` for the list at *path*.

    ``complete`` is false when the list has more than :data:`MAX_PAGES`
    pages. An answer that is not a JSON array raises :exc:`ValueError`, and
    so does a page Keycloak sends twice (the endpoint does not page, so the
    rows after it are not known).
    """
    rows: list[Any] = []
    previous: list[Any] | None = None
    for page in range(MAX_PAGES):
        batch = await connector._get_admin_list(
            target,
            path,
            operator=operator,
            params={**(params or {}), "first": str(page * PAGE_SIZE), "max": str(PAGE_SIZE)},
            strict=True,
        )
        if batch and batch == previous:
            raise ValueError(
                "Keycloak sent the same page of the list twice; the list is not complete"
            )
        rows.extend(batch)
        if len(batch) < PAGE_SIZE:
            return rows, True
        previous = batch
    return rows, False
