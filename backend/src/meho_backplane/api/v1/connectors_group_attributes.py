# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``POST /api/v1/connectors/{connector_id}/groups/{group_key}/confirm-attributes``.

A person confirms the nine attributes of every imported operation of one
group: as MEHO suggests them (``{"as_suggested": true}``), or with their own
answer per operation (``{"operations": [...]}``, all nine attributes each).
MEHO stores the attributes on each row, and who confirmed the group and when
on the group. One audit row names the group, the person and the count.

Who may confirm: an Admin of the tenant for a tenant import, a platform admin
for an install import, and only a person (a machine login is refused). See
``docs/codebase/spec-ingestion.md``, "Confirm the attributes of a group".
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi import status as http_status
from pydantic import BaseModel, ConfigDict, ValidationError, WithJsonSchema, model_validator

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.rbac import ensure_human_principal, require_role
from meho_backplane.operations.ingest.connector_copies import CopyName
from meho_backplane.operations.ingest.declared_attributes import DeclaredAttributes
from meho_backplane.operations.ingest.error_envelopes import (
    build_connector_legacy_tenant_copy_detail,
    build_connector_scope_ambiguous_detail,
)
from meho_backplane.operations.ingest.exceptions import (
    AmbiguousConnectorScopeError,
    BuiltinConnectorWriteForbiddenError,
    ConnectorNotFoundError,
    LegacyTenantConnectorCopyError,
)
from meho_backplane.operations.ingest.group_attributes import (
    AttributesNotConfirmableError,
    ConfirmNeedsTenantAdminError,
)
from meho_backplane.operations.ingest.service import ReviewService

__all__ = [
    "ConfirmGroupAttributesBody",
    "ConfirmGroupAttributesResponse",
    "OperationAttributesAnswer",
    "confirm_group_attributes",
    "confirm_group_attributes_endpoint",
    "router",
]

router = APIRouter(prefix="/api/v1/connectors", tags=["connectors"])

#: An Operator of the tenant, as in the console's review drawer; the role
#: the confirm needs is checked against the resolved copy, in the service.
_require_operator = Depends(require_role(TenantRole.OPERATOR))

#: The copy to confirm, when the connector id matches more than one copy:
#: the same value as the ``prefer`` of the review and of the console.
_PREFER_QUERY = Query(
    default=None,
    description=(
        "The copy to confirm when the connector id matches two copies: 'tenant' "
        "(your tenant's copy), 'builtin' (the install-wide copy) or 'legacy' (your "
        "tenant's old copy under a former product name, which is refused). Without "
        "it, two matching copies give 409 connector_scope_ambiguous, which names both."
    ),
)

#: The text of a refused machine login.
PERSON_ONLY_CONFIRM = (
    "a person confirms the attributes of a group. Sign in as yourself and use "
    "`meho connector confirm-group` or the console review drawer."
)


#: The published schema of an attribute that a person must send. The runtime
#: type keeps ``None`` so a missing attribute reaches :func:`_declared_answer`,
#: whose ``400`` names the op id and the attribute.
_Flag = Annotated[bool | None, WithJsonSchema({"type": "boolean"})]
_ATTRIBUTE_NAMES = (
    "effect",
    "credential",
    "changes_rights",
    "caller_address",
    "cannot_be_undone",
    "runs_caller_code",
    "turns_off_safeguard",
    "interrupts_service",
    "deletes",
)


class OperationAttributesAnswer(BaseModel):
    """A person's answer for one imported operation of the group: its op id and its attributes.

    All nine attributes are needed. The route checks them
    (:func:`_declared_answer`), so a missing one is refused with the op id.
    """

    model_config = ConfigDict(
        extra="forbid", json_schema_extra={"required": ["op_id", *_ATTRIBUTE_NAMES]}
    )

    op_id: str
    effect: Annotated[
        Literal["read", "change"] | None,
        WithJsonSchema({"type": "string", "enum": ["read", "change"]}),
    ] = None
    credential: Literal["read", "mint", "write", "use"] | None = None
    changes_rights: _Flag = None
    caller_address: _Flag = None
    cannot_be_undone: _Flag = None
    runs_caller_code: _Flag = None
    turns_off_safeguard: _Flag = None
    interrupts_service: _Flag = None
    deletes: _Flag = None


def _declared_answer(answer: OperationAttributesAnswer) -> DeclaredAttributes:
    """The nine attributes of *answer*. A missing or empty one is refused with the op id."""
    sent = answer.model_dump(exclude={"op_id"}, exclude_unset=True)
    try:
        return DeclaredAttributes.model_validate(sent)
    except ValidationError as exc:
        fields = sorted({str(error["loc"][0]) for error in exc.errors() if error["loc"]})
        raise AttributesNotConfirmableError(
            f"operation {answer.op_id!r}: the answer has no value for {', '.join(fields)}. "
            "Send all nine attributes for every imported operation of the group.",
            op_id=answer.op_id,
        ) from None


class ConfirmGroupAttributesBody(BaseModel):
    """Either ``as_suggested: true``, or one answer per imported operation of the group."""

    model_config = ConfigDict(extra="forbid")

    as_suggested: bool = False
    operations: list[OperationAttributesAnswer] | None = None

    @model_validator(mode="after")
    def _one_way(self) -> ConfirmGroupAttributesBody:
        if self.as_suggested == (self.operations is not None):
            raise ValueError('send either "as_suggested": true or a list "operations", not both')
        if self.operations is not None:
            op_ids = [answer.op_id for answer in self.operations]
            if len(set(op_ids)) != len(op_ids):
                raise ValueError("each op_id may appear only once in operations")
        return self


class ConfirmGroupAttributesResponse(BaseModel):
    """What the confirmation stored."""

    model_config = ConfigDict(frozen=True)

    connector_id: str
    group_key: str
    operations_confirmed: int
    attributes_confirmed_by: str
    attributes_confirmed_at: datetime


@router.post(
    "/{connector_id}/groups/{group_key}/confirm-attributes",
    response_model=ConfirmGroupAttributesResponse,
)
async def confirm_group_attributes_endpoint(
    connector_id: str,
    group_key: str,
    body: ConfirmGroupAttributesBody,
    operator: Operator = _require_operator,
    prefer: CopyName | None = _PREFER_QUERY,
) -> ConfirmGroupAttributesResponse:
    """Confirm the nine attributes of every imported operation of one group.

    ``400`` names the op id when an operation of the group has no answer, an
    answer lacks an attribute, an answer names an operation that is not in
    the group, or an answer's credential class or caller-address mark
    differs from what the connector sets. ``400`` also refuses
    ``"as_suggested": true`` when MEHO does not know whether an operation of
    the group deletes (it was imported before MEHO stored the import's delete
    decision): the text says how many operations, names the first ten, and
    gives the two ways out, a new import of the API file or explicit answers.
    Nothing is written on a ``400``. ``403 insufficient_role`` for a person
    below Operator in the tenant (a platform admin counts as an Admin), before
    any copy is named. ``403``
    for a machine login, for a person without ``platform_admin`` on an
    install import, and for a person who is not an Admin of the tenant on a
    tenant import. ``404`` for
    an unknown connector or group. ``409`` when the tenant holds the
    connector only under a former product name. ``409
    connector_scope_ambiguous`` names both copies when the id matches two
    copies and *prefer* names none, as in the console.

    The confirm takes the import lock of the connector, as the console does,
    so it waits while an import of that connector runs.
    """
    return await confirm_group_attributes(
        connector_id, group_key, body, operator, prefer=prefer, one_copy_only=True
    )


async def confirm_group_attributes(
    connector_id: str,
    group_key: str,
    body: ConfirmGroupAttributesBody,
    operator: Operator,
    *,
    prefer: CopyName | None = None,
    one_copy_only: bool = False,
) -> ConfirmGroupAttributesResponse:
    """Run one group confirmation and map the service errors to HTTP errors.

    Shared by the REST route and the console review drawer. Both name the
    copy with *prefer* (``tenant``, ``builtin`` or ``legacy``, as on the
    review read). A copy under a former product name is refused with the
    ``409`` of the route. *one_copy_only* (both doors) refuses a confirm
    that names no copy of an id stored in more than one copy with ``409
    connector_scope_ambiguous``.
    """
    ensure_human_principal(operator, remediation=PERSON_ONLY_CONFIRM)
    try:
        answers = None
        if body.operations is not None:
            answers = {answer.op_id: _declared_answer(answer) for answer in body.operations}
        result = await ReviewService(operator).confirm_group_attributes(
            connector_id,
            group_key,
            tenant_id=operator.tenant_id,
            answers=answers,
            prefer=prefer,
            one_copy_only=one_copy_only,
        )
    except AttributesNotConfirmableError as exc:
        raise HTTPException(status_code=http_status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ConfirmNeedsTenantAdminError as exc:
        raise HTTPException(status_code=http_status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except BuiltinConnectorWriteForbiddenError as exc:
        raise HTTPException(status_code=http_status.HTTP_403_FORBIDDEN, detail=exc.detail) from exc
    except LegacyTenantConnectorCopyError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=build_connector_legacy_tenant_copy_detail(exc),
        ) from exc
    except AmbiguousConnectorScopeError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=build_connector_scope_ambiguous_detail(exc),
        ) from exc
    except ConnectorNotFoundError as exc:
        raise HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return ConfirmGroupAttributesResponse(
        connector_id=connector_id,
        group_key=group_key,
        operations_confirmed=result.operations_confirmed,
        attributes_confirmed_by=result.confirmed_by,
        attributes_confirmed_at=result.confirmed_at,
    )
