# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/principals/blocked*`` -- the admin block list.

An admin blocks a login by its login id (``sub``), or an agent by the
name MEHO shows for it (``agent:<name>``, the ``keycloak_client_id`` of
the agent list). MEHO then refuses every request of that login within a
few seconds on every process (the refresh time of the block list,
``BLOCK_CACHE_SECONDS``; :mod:`meho_backplane.auth.principal_block`). A
block of an agent name stops every token of that agent.

Routes (REST and CLI only; there is no MCP tool):

* ``GET /api/v1/principals/blocked`` -- the block list. A platform admin
  sees every block, a tenant admin sees the blocks of their tenant.
* ``POST /api/v1/principals/blocked`` -- block a login, with a reason.
  A platform admin blocks in every tenant. A tenant admin blocks in their
  own tenant only. Nobody blocks their own login (422). A text that
  starts with ``agent:`` must name an agent registered in the admin's
  reach, else 422 with no block stored: ``detail`` is a list of field
  errors, as for a body that is not valid, with one error of type
  ``unknown_login``. Every other text is a login id, and MEHO stores its
  block. The answer says in one sentence that the block is stored
  (``message``). The answer and the list name the agent of a block of an
  agent name (``agent``). The block revokes every live run approval that
  the person approved in the block's scope, and the answer says how many
  (``run_approvals_ended``).
* ``DELETE /api/v1/principals/blocked/{sub}`` -- unblock. 404 when there
  is no block the admin may remove. A tenant admin removes the blocks of
  their tenant; a platform admin removes every block of another person's
  login, whatever their role group in the tenant is. A platform admin
  whom a tenant admin blocked
  in this tenant removes that block on their own login: this is their
  way back, also on an install with one tenant. On their own login the
  call needs a reason (JSON body ``{"reason": "..."}``, 1 to 500
  characters, else 422 ``unblock_reason_required``) and a fresh approval
  sign-in: a token of the approval client, at most
  ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old (else 401
  ``fresh_sign_in_required``). Both are checked before any block is read.
  The route then removes only the block of this tenant, and it reads the
  table first. A block that a platform admin made (every tenant) stays
  until another platform admin removes it. A tenant admin who is blocked
  cannot remove a block. When a block of the login is changed while the
  route removes it, the route removes nothing and answers 409
  ``principal_block_changed``.

Block, list and unblock need ``tenant_admin``; a platform admin counts as
one in every tenant
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`). A
platform admin who is blocked in this tenant still reaches the unblock
route, and removes only their own block there. Every route needs a person's
login: an agent, service or runner login is refused with 403. Block and
unblock write one audit row each, with the admin, the login and the
reason; the unblock of the caller's own login also holds the sign-in
(``sign_in``).
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Final

import structlog
from fastapi import APIRouter, Depends, HTTPException, Path
from fastapi import status as http_status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from meho_backplane.auth.approval_sign_in import (
    check_fresh_approval_sign_in,
    fresh_sign_in_required,
)
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.auth.principal_block import (
    PRINCIPAL_BLOCKED_MESSAGE,
    REASON_MAX_LENGTH,
    BlockedPerson,
    BlockSetChangedError,
    CannotBlockSelfError,
    OwnBlockStaysError,
    PrincipalBlockUnavailableError,
    PrincipalNotBlockedError,
    SignInAlreadyUsedError,
    UnknownLoginError,
    block_principal,
    is_principal_blocked,
    list_blocked,
    reason_is_valid,
    unblock_principal,
)
from meho_backplane.auth.principal_block_agents import stored_sentence
from meho_backplane.auth.rbac import ensure_human_principal, require_role
from meho_backplane.middleware import verify_jwt_and_bind_platform_admin_way_back
from meho_backplane.settings import get_settings

__all__ = ["router"]

router = APIRouter(prefix="/api/v1/principals/blocked", tags=["principals"])

_SUB_MAX_LENGTH: Final[int] = 255
_PEOPLE_ONLY: Final[str] = (
    "only a person can block or unblock a login. Use the CLI (meho principal) or the REST API."
)
_REASON_RULE: Final[str] = (
    f"1 to {REASON_MAX_LENGTH} characters, with at least one character that is not a blank"
)
_REASON_REQUIRED_OWN: Final[str] = (
    f"unblock_reason_required: Removing a block on your own login needs a reason: {_REASON_RULE}. "
    "Add --reason <text>."
)
_REASON_REQUIRED_OTHER: Final[str] = (
    f"unblock_reason_required: A reason has {_REASON_RULE}. Leave out --reason, or fix the text."
)
_UNBLOCK_FRESH_SIGN_IN: Final[str] = (
    "sign in again: removing a block on your own login needs a fresh approval sign-in. "
    "`meho principal unblock <sub> --reason <text>` opens the browser sign-in for you. "
    "A stored `meho login` token is not enough for it."
)


_require_admin = Depends(require_role(TenantRole.TENANT_ADMIN))


def _require_person_admin(operator: Operator = _require_admin) -> Operator:
    """``tenant_admin`` who signed in as a person."""
    ensure_human_principal(operator, remediation=_PEOPLE_ONLY)
    return operator


async def _require_unblock_caller(
    operator: Operator = Depends(verify_jwt_and_bind_platform_admin_way_back),
) -> Operator:
    """A person who is an Admin of the tenant. A platform admin is one in every tenant."""
    structlog.contextvars.bind_contextvars(
        audit_op_id="principal.unblock", audit_op_class="write", row_is_audit_query=False
    )
    if operator.effective_tenant_role is not TenantRole.TENANT_ADMIN:
        raise HTTPException(status_code=http_status.HTTP_403_FORBIDDEN, detail="insufficient_role")
    ensure_human_principal(operator, remediation=_PEOPLE_ONLY)
    return operator


def _own_login_sign_in(operator: Operator) -> dict[str, Any]:
    """The proof of a fresh approval sign-in, or the ``401`` challenge.

    :func:`check_fresh_approval_sign_in`: a person's token of the approval
    client, credentials asked, and a sign-in at most
    ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old.
    """
    proof = check_fresh_approval_sign_in(
        operator, get_settings(), remediation=_UNBLOCK_FRESH_SIGN_IN
    )
    return proof.audit_payload(operator.sub)


class BlockCreate(BaseModel):
    """Body of ``POST /api/v1/principals/blocked``."""

    model_config = ConfigDict(extra="forbid")

    sub: str = Field(
        min_length=1,
        max_length=_SUB_MAX_LENGTH,
        description="The login id (sub), or the agent name agent:<name> from the agent list.",
    )
    reason: str = Field(min_length=1, max_length=REASON_MAX_LENGTH)

    @field_validator("reason")
    @classmethod
    def _reason_has_text(cls, value: str) -> str:
        if not reason_is_valid(value):
            raise ValueError(f"a reason needs {_REASON_RULE}")
        return value


class UnblockBody(BaseModel):
    """Body of ``DELETE /api/v1/principals/blocked/{sub}``.

    The reason is needed when the login is the caller's own. On another
    person's login it is optional and goes into the audit row.
    """

    model_config = ConfigDict(extra="forbid")

    reason: str | None = None


class BlockRead(BaseModel):
    """One block of the list."""

    model_config = ConfigDict(frozen=True)

    sub: str
    scope: str
    reason: str
    blocked_by_sub: str
    blocked_at: datetime
    agent: str | None = Field(
        default=None,
        description="The agent name (agent:<name>) the block names, or null for a login id.",
    )


class BlockCreated(BlockRead):
    """Response of ``POST /api/v1/principals/blocked``."""

    message: str = Field(description="One sentence that says the block is stored.")
    run_approvals_ended: int = Field(
        description="How many run approvals that this person approved the block revoked."
    )


class BlockListResponse(BaseModel):
    """Response of ``GET /api/v1/principals/blocked``."""

    model_config = ConfigDict(frozen=True)

    blocked: list[BlockRead]


class UnblockResponse(BaseModel):
    """Response of ``DELETE /api/v1/principals/blocked/{sub}``."""

    model_config = ConfigDict(frozen=True)

    sub: str
    removed: int


def _read(person: BlockedPerson) -> BlockRead:
    return BlockRead(
        sub=person.sub,
        scope=person.scope,
        reason=person.reason,
        blocked_by_sub=person.blocked_by_sub,
        blocked_at=person.blocked_at,
        agent=person.agent,
    )


@router.get("", response_model=BlockListResponse)
async def list_blocked_principals(
    operator: Operator = Depends(_require_person_admin),
) -> BlockListResponse:
    """List the blocked logins the admin may see."""
    structlog.contextvars.bind_contextvars(
        audit_op_id="principal.blocked.list", audit_op_class="read", row_is_audit_query=False
    )
    return BlockListResponse(blocked=[_read(p) for p in await list_blocked(operator)])


@router.post("", response_model=BlockCreated, status_code=http_status.HTTP_201_CREATED)
async def block_principal_route(
    body: BlockCreate,
    operator: Operator = Depends(_require_person_admin),
) -> BlockCreated:
    """Block a login. Blocking again in the same scope updates the reason."""
    structlog.contextvars.bind_contextvars(
        audit_op_id="principal.block", audit_op_class="write", row_is_audit_query=False
    )
    try:
        person, ended = await block_principal(operator, body.sub, body.reason)
    except CannotBlockSelfError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="cannot_block_self: you cannot block your own login.",
        ) from exc
    except UnknownLoginError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=[{"type": "unknown_login", "loc": ["body", "sub"], "msg": str(exc)}],
        ) from exc
    except PrincipalBlockUnavailableError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="principal_block_check_unavailable",
        ) from exc
    return BlockCreated(
        **_read(person).model_dump(),
        message=stored_sentence(person.sub),
        run_approvals_ended=ended,
    )


@router.delete("/{sub}", response_model=UnblockResponse)
async def unblock_principal_route(
    sub: Annotated[str, Path(min_length=1, max_length=_SUB_MAX_LENGTH)],
    body: UnblockBody | None = None,
    operator: Operator = Depends(_require_unblock_caller),
) -> UnblockResponse:
    """Unblock a login. On their own login an admin removes this tenant's block only."""
    own_login = sub == operator.sub
    reason = body.reason if body is not None else None
    if (reason is None and own_login) or (reason is not None and not reason_is_valid(reason)):
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=_REASON_REQUIRED_OWN if own_login else _REASON_REQUIRED_OTHER,
        )
    sign_in = _own_login_sign_in(operator) if own_login else None
    # A caller who is blocked in this tenant may remove only their own
    # block, and only as a platform admin: a blocked tenant admin never
    # reaches this point.
    try:
        if not own_login and await is_principal_blocked(operator.sub, operator.tenant_id):
            raise _blocked()
        removed = await unblock_principal(operator, sub, reason=reason, sign_in=sign_in)
    except PrincipalBlockUnavailableError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="principal_block_check_unavailable",
        ) from exc
    except OwnBlockStaysError as exc:
        raise _blocked() from exc
    except SignInAlreadyUsedError as exc:
        raise fresh_sign_in_required(
            reason="fresh_sign_in_already_used", remediation=_UNBLOCK_FRESH_SIGN_IN
        ) from exc
    except PrincipalNotBlockedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail="principal_not_blocked",
        ) from exc
    except BlockSetChangedError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail="principal_block_changed: a block of this login changed. Read the list again.",
        ) from exc
    return UnblockResponse(sub=sub, removed=removed)


def _blocked() -> HTTPException:
    return HTTPException(
        status_code=http_status.HTTP_403_FORBIDDEN,
        detail=f"principal_blocked: {PRINCIPAL_BLOCKED_MESSAGE}",
    )
