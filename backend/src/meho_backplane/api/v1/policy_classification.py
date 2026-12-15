# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""REST routes to read and edit the classification of operations.

A tenant admin gives connectors, operation groups and operations a
category and labels (see ``docs/codebase/policy-classification.md``). The
stored "always wait" mark of an entry decides nothing; the routes take it
off, and refuse a new one. The routes:

* ``GET /api/v1/policy/classification`` -- the taxonomy and the stored
  entries that apply to the caller's tenant.
* ``POST /api/v1/policy/classification/preview`` -- the dry run of one
  edit: every operation it matches, with the values before and after.
  Nothing is written.
* ``POST /api/v1/policy/classification`` -- ask for the edit. It is a
  change of rights, so the answer is ``202`` with the id of the approval
  request: a tenant admin must approve it in the web console.
* ``PATCH /api/v1/connectors/{connector_id}/classification`` -- the same
  request for one whole connector.

The operation and group PATCH routes in
:mod:`meho_backplane.api.v1.connectors_ingest` take ``category`` and
``labels`` too and answer with :func:`classification_request_response`.
All of them use :mod:`meho_backplane.policy.bulk`, like the CLI, the
console and the admin MCP tool.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi import status as http_status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import require_role
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.policy.bulk import (
    ClassificationEditError,
    one_thing_refusal,
    preview_classification_edit,
    request_classification_edit,
)
from meho_backplane.policy.classification import label_text_ok
from meho_backplane.policy.store import (
    ALWAYS_WAIT_FIELD_TEXT,
    ClassificationEdit,
    load_classification,
)

__all__ = [
    "CLASSIFICATION_PATCH_RESPONSES",
    "ClassificationEditBody",
    "ClassificationInForce",
    "ClassificationRequestResponse",
    "ConnectorClassificationBody",
    "classification_patch",
    "classification_request_response",
    "connector_router",
    "router",
]

router = APIRouter(prefix="/api/v1/policy/classification", tags=["policy"])
connector_router = APIRouter(prefix="/api/v1/connectors", tags=["connectors"])

_require_operator = Depends(require_role(TenantRole.OPERATOR))
_require_admin = Depends(require_role(TenantRole.TENANT_ADMIN))

_PATTERN_HINT = "`*` is any text, `?` is one character, no wildcard is an exact match."
_CATEGORY_FIELD = Field(
    default=None,
    pattern="^[a-z][a-z0-9_-]{0,62}$",
    description="A category of the taxonomy, for example network or storage.",
)
_LABELS_FIELD = Field(
    default=None,
    max_length=32,
    description="Free key=value text. Replaces the labels of this entry.",
)
_ALWAYS_WAIT_FIELD = Field(default=None, description=ALWAYS_WAIT_FIELD_TEXT)
_RISK_FIELD = Field(
    default=None,
    max_length=32,
    description=(
        "Always refused: a classification entry sets no risk level. Use a raise of "
        "the operation's level instead."
    ),
)


class ClassificationMatch(BaseModel):
    """What an entry matches. Every field given must match."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    connector: str | None = Field(
        default=None,
        min_length=1,
        max_length=200,
        description=f"Connector id pattern, for example vault-1.x. {_PATTERN_HINT}",
    )
    group: str | None = Field(
        default=None,
        min_length=1,
        max_length=200,
        description=f"Operation group key pattern. {_PATTERN_HINT}",
    )
    op: str | None = Field(
        default=None,
        min_length=1,
        max_length=200,
        description=f"Operation id pattern, for example k8s.deployment.*. {_PATTERN_HINT}",
    )


class ClassificationEditBody(BaseModel):
    """One edit: the match and the values it sets. Set at least one value."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    match: ClassificationMatch
    category: str | None = _CATEGORY_FIELD
    labels: dict[str, str] | None = _LABELS_FIELD
    always_wait: bool | None = _ALWAYS_WAIT_FIELD

    risk: str | None = _RISK_FIELD

    def to_edit(self) -> ClassificationEdit:
        """The edit this body asks for."""
        return ClassificationEdit(
            match=self.match.model_dump(exclude_none=True),
            category=self.category,
            labels=self.labels,
            always_wait=self.always_wait,
            risk=self.risk,
        )


class ConnectorClassificationBody(BaseModel):
    """The values for one whole connector. Set at least one."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    category: str | None = _CATEGORY_FIELD
    labels: dict[str, str] | None = _LABELS_FIELD
    always_wait: bool | None = _ALWAYS_WAIT_FIELD
    risk: str | None = _RISK_FIELD


class ClassificationInForce(BaseModel):
    """What applies to one operation: the code's value, overrides, classification, floors.

    A floor (a minimum-level rule in the code) can keep a wait or a level
    that the classification alone would not set.
    """

    risk: str
    waits: bool


class ClassificationValues(BaseModel):
    """The classified values of one operation, before the floors, and what is in force.

    ``in_force`` is ``null`` when the operation's row is gone.
    """

    category: str | None
    labels: dict[str, str]
    risk: str | None
    always_wait: bool
    rule_ref: str
    in_force: ClassificationInForce | None


class ClassificationPreviewRow(BaseModel):
    """One matched operation, with its values before and after the edit."""

    connector_id: str
    group_key: str | None
    op_id: str
    before: ClassificationValues
    after: ClassificationValues
    changes: bool


class ClassificationPreviewResponse(BaseModel):
    """The dry run of one edit. Lists every matched operation; nothing is written.

    ``conflict`` is the reason the edit would be refused, or ``null``.
    """

    match: dict[str, str]
    rule_ref: str
    entry: dict[str, Any]
    matched_operations: int
    changed_operations: int
    conflict: str | None
    operations: list[ClassificationPreviewRow]


class ClassificationRequestResponse(BaseModel):
    """The answer to an edit request: it waits until a tenant admin approves it in the console."""

    status: str
    approval_request_id: str | None
    message: str
    matched_operations: int
    changed_operations: int


class ClassificationEntryOut(BaseModel):
    """One stored entry. ``ref`` names it, for example ``tenant:classifications[0]``."""

    ref: str
    scope: str
    match: dict[str, str]
    category: str | None
    labels: dict[str, str]
    risk: str | None
    always_wait: bool | None


class ClassificationTaxonomyOut(BaseModel):
    """The categories an entry may use, and the category of an unclassified operation."""

    categories: list[str]
    default: str


class ClassificationListResponse(BaseModel):
    """The taxonomy and the stored entries of the caller's tenant and of the install."""

    taxonomy: ClassificationTaxonomyOut
    entries: list[ClassificationEntryOut]


def _refused_400(exc: ClassificationEditError) -> HTTPException:
    return HTTPException(
        status_code=http_status.HTTP_400_BAD_REQUEST,
        detail=f"classification_refused: {exc}",
    )


_STATUS_CODES = {"awaiting_approval": 202, "ok": 200, "denied": 403}


async def classification_request_response(
    operator: Operator, edit: ClassificationEdit
) -> JSONResponse:
    """Ask for *edit* and map the answer to HTTP.

    ``202`` with the approval request id when it waits (the normal case),
    ``403`` when the call is refused (for example a missing role), ``400``
    for a refused edit or a call error.
    """
    try:
        result = await request_classification_edit(operator, edit)
    except ClassificationEditError as exc:
        raise _refused_400(exc) from exc
    status = str(result.get("status"))
    extras = result.get("extras") or {}
    body = ClassificationRequestResponse(
        status=status,
        approval_request_id=extras.get("approval_request_id"),
        message=(
            "The change waits until a tenant admin approves it in the web console."
            if status == "awaiting_approval"
            else str(result.get("error") or "The change is stored.")
        ),
        matched_operations=int(result["matched_operations"]),
        changed_operations=int(result["changed_operations"]),
    )
    return JSONResponse(
        status_code=_STATUS_CODES.get(status, 400), content=body.model_dump(mode="json")
    )


def _entry_out(entry: Any) -> ClassificationEntryOut:
    match = {
        key: value
        for key, value in (("connector", entry.connector), ("group", entry.group), ("op", entry.op))
        if value is not None
    }
    return ClassificationEntryOut(
        ref=entry.ref,
        scope=entry.scope,
        match=match,
        category=entry.category,
        labels={k: v for k, v in entry.labels.items() if label_text_ok(k, v)},
        risk=entry.risk,
        always_wait=entry.always_wait,
    )


#: The extra answer of the operation and group PATCH routes for a classification edit.
CLASSIFICATION_PATCH_RESPONSES: dict[int | str, dict[str, Any]] = {
    202: {
        "model": ClassificationRequestResponse,
        "description": (
            "category / labels were sent: the change waits until a tenant admin "
            "approves it in the web console."
        ),
    },
}


def classification_patch(
    match: dict[str, str], body: BaseModel, *, other_fields: tuple[str, ...]
) -> ClassificationEdit | None:
    """The classification edit in a PATCH *body*, or ``None`` when it sets none.

    ``category`` and ``labels`` are a change of rights that waits for an
    admin's approval, so they cannot ride along with fields that are stored at
    once: a body with both is refused with ``400``. The route edits one
    group or operation, so an id with ``*``, ``?`` or ``[`` is refused with
    ``400`` too.
    """
    category = getattr(body, "category", None)
    labels = getattr(body, "labels", None)
    if category is None and labels is None:
        return None
    mixed = [name for name in other_fields if getattr(body, name, None) is not None]
    if mixed:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail=(
                "classification_mixed: category and labels wait for a tenant admin's approval, "
                f"so send them in a request of their own, without {', '.join(mixed)}."
            ),
        )
    _refuse_a_pattern(match)
    return ClassificationEdit(match=match, category=category, labels=labels, always_wait=None)


def _refuse_a_pattern(match: dict[str, str]) -> None:
    """``400`` when an id in the path of a one-thing route holds a wildcard."""
    refusal = one_thing_refusal(match)
    if refusal is not None:
        raise HTTPException(
            status_code=http_status.HTTP_400_BAD_REQUEST,
            detail=f"classification_wildcard: {refusal}",
        )


@router.get("", response_model=ClassificationListResponse)
async def list_classification(operator: Operator = _require_operator) -> ClassificationListResponse:
    """Return the taxonomy and the stored entries that apply to the caller's tenant."""
    async with get_sessionmaker()() as session:
        taxonomy, entries = await load_classification(session, operator.tenant_id)
    return ClassificationListResponse(
        taxonomy=ClassificationTaxonomyOut(
            categories=list(taxonomy.categories), default=taxonomy.default
        ),
        entries=[_entry_out(entry) for entry in entries],
    )


@router.post("/preview", response_model=ClassificationPreviewResponse)
async def preview_classification(
    body: ClassificationEditBody, operator: Operator = _require_admin
) -> ClassificationPreviewResponse:
    """Dry run of one edit: every matched operation, before and after. Writes nothing."""
    try:
        preview = await preview_classification_edit(operator, body.to_edit())
    except ClassificationEditError as exc:
        raise _refused_400(exc) from exc
    return ClassificationPreviewResponse.model_validate(preview.to_dict())


_REQUEST_RESPONSES: dict[int | str, dict[str, Any]] = {
    202: {
        "model": ClassificationRequestResponse,
        "description": "The change waits until a tenant admin approves it in the web console.",
    },
}


@router.post(
    "",
    status_code=http_status.HTTP_202_ACCEPTED,
    response_model=ClassificationRequestResponse,
    responses=_REQUEST_RESPONSES,
)
async def request_classification(
    body: ClassificationEditBody, operator: Operator = _require_admin
) -> JSONResponse:
    """Ask for one edit. It waits until a tenant admin approves it in the web console.

    Refused with ``400`` (nothing asked) when the edit is not valid, matches
    no operation, or would give an operation a conflict: run the preview
    first to see why.
    """
    return await classification_request_response(operator, body.to_edit())


@connector_router.patch(
    "/{connector_id}/classification",
    status_code=http_status.HTTP_202_ACCEPTED,
    response_model=ClassificationRequestResponse,
    responses=_REQUEST_RESPONSES,
)
async def classify_connector(
    connector_id: str,
    body: ConnectorClassificationBody,
    operator: Operator = _require_admin,
) -> JSONResponse:
    """Ask to set the category or labels of one whole connector.

    Its groups and operations take these values unless they have their own.
    A new "always wait" mark is refused: it decides nothing.
    Waits until a tenant admin approves it in the web console. A connector id with
    ``*``, ``?`` or ``[`` is refused with ``400``: this route edits one
    connector, never a pattern.
    """
    _refuse_a_pattern({"connector": connector_id})
    edit = ClassificationEdit(
        match={"connector": connector_id},
        category=body.category,
        labels=body.labels,
        always_wait=body.always_wait,
        risk=body.risk,
    )
    return await classification_request_response(operator, edit)
