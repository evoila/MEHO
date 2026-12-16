# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Read the standing grants of a login, for the standing-grant case of ``policy_plan_e2e.py``.

A standing-grant case counts only when a read shows, before the call, a
grant that is active and covers this login, this operation and this
target. :func:`read_grants` reads every page of the login's grants;
:func:`grant_covers` says whether one grant covers the call, the way MEHO
matches a grant when it decides a call (``find_live_grant`` and
``consult_and_record_grant`` in
``backend/src/meho_backplane/operations/service_grants.py``):

the grant names the connector that MEHO picks for the call. MEHO may pick
another version than the call names, so the connector comes from MEHO's own
preview of the call (``connector_id``), not from the stand-in file.

MEHO has no delete grant any more (``delete_grant`` is always false), and no
grant lets a ``destructive`` call run. So for a ``destructive`` operation an
ordinary grant counts here too: the case then checks that the call still
waits, with the grant in place.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Any
from urllib.parse import urlencode

from policy_plan_install import Reply

GRANTS_PATH = "/api/v1/service-principals/grants"
#: Rows per page of the grants read.
PAGE = 100


def read_grants(rest: Callable[[str], Reply], sub: str) -> tuple[list[Any] | None, Reply | None]:
    """Every active grant of *sub*, read page by page; or None and the answer that failed.

    *rest* sends one GET to a path. The read goes on until a page with fewer
    rows than :data:`PAGE` arrives: that page, also an empty one, is the last.
    A full page that holds the same rows as the page before means the
    answer does not move on: it gives (None, None).
    """
    grants: list[Any] = []
    last_page: list[Any] | None = None
    offset = 0
    while True:
        query = {
            "principal_sub": sub,
            "include_revoked": "false",
            "include_expired": "false",
            "limit": PAGE,
            "offset": offset,
        }
        reply = rest(f"{GRANTS_PATH}?{urlencode(query)}")
        rows = reply.body.get("grants") if reply.ok else None
        if not isinstance(rows, list):
            return None, reply
        if len(rows) < PAGE:
            return grants + rows, reply
        if rows == last_page:
            return None, None
        grants.extend(rows)
        last_page = rows
        offset += PAGE


def _active(grant: Mapping[str, Any], now: datetime) -> bool:
    if grant.get("revoked_at"):
        return False
    ends = grant.get("expires_at")
    if ends is None:
        return True
    try:
        return datetime.fromisoformat(str(ends)) > now
    except ValueError:
        return False


def _covers_target(grant: Mapping[str, Any], target: Mapping[str, Any] | None) -> bool:
    """MEHO's target match: none for a call without a target; else the ID, then the selector."""
    target_id = grant.get("target_id")
    product = grant.get("target_product")
    pattern = grant.get("target_name_pattern")
    if target is None:
        return target_id is None and product is None and pattern is None
    if target_id is not None:
        return bool(target_id == target.get("id"))
    if product is None and pattern is None:
        return False
    name = target.get("name")
    product_ok = product is None or product == target.get("product")
    name_ok = pattern is None or (
        isinstance(name, str) and isinstance(pattern, str) and fnmatchcase(name, pattern)
    )
    return product_ok and name_ok


def grant_covers(
    grant: Any,
    sub: str,
    op_id: str,
    connector: str,
    target: Mapping[str, Any] | None,
    now: datetime,
) -> bool:
    """Whether *grant* is active and covers the call of *sub* to *op_id* on *target*.

    *connector* is the connector that MEHO picks for the call (the
    ``connector_id`` of its preview). *target* is MEHO's read of the
    operation's target (its ``id``, ``name`` and ``product``), or None when
    the operation has no target. The field ``delete_grant`` is not read.
    """
    if not isinstance(grant, dict) or not _active(grant, now):
        return False
    if grant.get("principal_sub") != sub:
        return False
    if grant.get("op_id") != op_id or grant.get("connector_id") != connector:
        return False
    return _covers_target(grant, target)
