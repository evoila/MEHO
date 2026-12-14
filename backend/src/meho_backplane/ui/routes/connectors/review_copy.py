# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The choice of copy in the connector review drawer.

One connector id can be stored in more than one copy: the tenant's own
import, an install-wide import, and a tenant copy under a former product
name (:mod:`~meho_backplane.operations.ingest.connector_copies`). When the
drawer request names no copy, the drawer asks the shared copy lookup first.
With two or more copies it answers ``409`` with the dialog
``_review_pick_copy.html``: one button per copy the person may read. With one
copy it opens as before. A click opens the drawer again with
``?prefer=<copy>``, and every part of the drawer (groups, the "not confirmed"
table, the line "Operations in no group", the confirm steps, the
single-operation edit) sends the ``prefer`` value of the copy it loaded
(:func:`picked_copy`).

A console read or write of the drawer that names no copy gets the same
dialog when the id has more than one copy (the drawer was opened on the only
copy, and a second copy came after), shown in place of the drawer. A write
stores nothing then.

The groups, the line "Operations in no group" and the confirm steps work on
the picked copy only. The risk level and the approval setting of an
operation are stored for the operation in the tenant, so they hold for the
tenant copy and the install-wide copy alike. When the id has both, the
drawer shows no control for them, and the console refuses such an edit. A
copy under a former product name has a rule of its own and does not count
(:func:`op_policy_shared`).

htmx 2.0.9 does not swap an error answer, so the dialog carries the header
``Meho-Review-Pick-Copy``; ``static/src/app/review-pick-copy.js`` turns the
swap on for it.

Who sees which copy: an Operator or an Admin of the tenant sees every copy,
also in the dialog of a refused confirm. A platform admin counts as an Admin
of the tenant, whatever their role group there is. The role of each step
stays where it was: the read checks it on the picked copy, the confirm step
checks the Admin role on the picked copy.
"""

from __future__ import annotations

from typing import Final
from uuid import UUID

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.operations.ingest.connector_copies import (
    ConnectorCopy,
    CopyName,
    loaded_copy,
    op_policy_is_shared,
)
from meho_backplane.operations.ingest.exceptions import ConnectorNotFoundError
from meho_backplane.operations.ingest.service import ReviewService
from meho_backplane.ui.templating import get_templates

__all__ = [
    "COPY_LABELS",
    "PICK_COPY_HEADER",
    "copy_query",
    "names_several_copies",
    "op_policy_shared",
    "picked_copy",
    "readable_copies",
    "render_pick_copy",
]

#: Set on the dialog that lists the copies, so ``review-pick-copy.js`` swaps it in.
PICK_COPY_HEADER: Final[str] = "Meho-Review-Pick-Copy"

#: The name of each copy, as the drawer shows it.
COPY_LABELS: Final[dict[CopyName, str]] = {
    "tenant": "This tenant's import",
    "builtin": "Install-wide import",
    "legacy": "This tenant's import under a former product name",
}


def copy_query(prefer: CopyName | None) -> str:
    """The query string that names the picked copy in a drawer URL; empty for none."""
    return f"?prefer={prefer}" if prefer else ""


def names_several_copies(exc: HTTPException) -> bool:
    """Whether *exc* is the ``409`` of a write that named no copy of an id with several copies."""
    detail = exc.detail
    return (
        exc.status_code == 409
        and isinstance(detail, dict)
        and detail.get("detail") == "connector_scope_ambiguous"
    )


def picked_copy(
    prefer: CopyName | None, connector_id: str, tenant_id: UUID | None, product: str
) -> CopyName | None:
    """The copy the drawer loaded when the person picked one; ``None`` without a pick.

    *tenant_id* and *product* are those of the loaded rows: ``prefer=tenant``
    loads a copy under a former product name when the tenant has no current
    copy, and that copy is read-only.
    """
    if prefer is None:
        return None
    return loaded_copy(connector_id, tenant_id, product)


def readable_copies(operator: Operator, copies: list[ConnectorCopy]) -> list[ConnectorCopy]:
    """The copies of *copies* the person may read.

    An Operator or an Admin of the tenant reads every copy. A platform admin
    counts as an Admin, whatever their role group in the tenant is. Anyone
    else reads none.
    """
    if operator.effective_tenant_role in (TenantRole.OPERATOR, TenantRole.TENANT_ADMIN):
        return copies
    return []


async def op_policy_shared(connector_id: str, operator: Operator) -> bool:
    """Whether a risk level or approval edit of *connector_id* would reach more than one copy.

    True when the id has a tenant copy and an install-wide copy
    (:func:`~meho_backplane.operations.ingest.connector_copies.op_policy_is_shared`).
    A copy under a former product name does not count.
    """
    try:
        copies = await ReviewService(operator).connector_copies(connector_id, operator.tenant_id)
    except ConnectorNotFoundError:
        return False
    return op_policy_is_shared(copies)


async def render_pick_copy(
    request: Request,
    *,
    connector_id: str,
    operator: Operator,
    refused: bool = False,
) -> HTMLResponse | None:
    """The ``409`` dialog that lists the copies of *connector_id* the person may read.

    ``None`` when the id has fewer than two copies, or the person may read
    none of them; the caller then answers as before. The dialog replaces the
    drawer in the modal container, and each button opens the drawer of one
    copy with ``?prefer=<copy>`` there. *refused* is for a write that named
    no copy: the dialog says nothing was stored.
    """
    try:
        copies = await ReviewService(operator).connector_copies(connector_id, operator.tenant_id)
    except ConnectorNotFoundError:
        return None
    shown = readable_copies(operator, copies)
    if len(copies) < 2 or not shown:
        return None
    response = get_templates().TemplateResponse(
        request,
        "connectors/_review_pick_copy.html",
        {
            "connector_id": connector_id,
            "copies": [
                {"prefer": copy.prefer, "product": copy.product, "label": COPY_LABELS[copy.prefer]}
                for copy in shown
            ],
            "pick_url": f"/ui/connectors/registry/{connector_id}/review",
            "refused": refused,
        },
        status_code=409,
    )
    response.headers[PICK_COPY_HEADER] = "1"
    response.headers["HX-Retarget"] = "#connectors-modal-container"
    response.headers["HX-Reswap"] = "innerHTML"
    return response
