# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``AgentGrantService`` — tenant-scoped CRUD over ``agent_permission``.

G11.2-T6 (#819) under Initiative #803 (the P3 agent identity + RBAC +
approval gate). The single code path the REST routes
(:mod:`meho_backplane.api.v1.agent_grants`), MCP verbs
(:mod:`meho_backplane.mcp.tools.agent_grants`), and Go CLI verbs
(``cli/internal/cmd/agent/grant.go``) all dispatch through, so the
tenant boundary and the ``expires_at`` validation contract are enforced
in one place.

What this service does
----------------------

* **Grant** — insert one ``agent_permission`` row for a principal with a
  verdict and an optional expiry (time-bounded elevation).
* **Revoke** — delete one row by id; cross-tenant revoke returns
  ``False`` (404 at the boundary) without revealing whether the row
  exists in another tenant.
* **List** — page through grants for a tenant (optionally filtered by
  ``principal_sub``). Active-only by default (``expires_at IS NULL OR
  expires_at > now()``).

Default-deny contract
---------------------

A new agent (principal) has **no** ``agent_permission`` rows by default.
The permission resolver (G11.2-T3, ``auth/permissions.py``) falls back
to ``safety_level``-based defaults when no rows match:

* ``safe`` → ``auto-execute``
* ``caution`` → ``needs-approval``
* ``dangerous`` → ``deny``

Until a ``tenant_admin`` issues a grant, the agent is effectively
read-only — admin-class (dangerous) ops are never auto-granted.

Elevation pattern
-----------------

A grant with ``expires_at`` set is a time-bounded elevation (change
window). The grant-expiry sweeper
(:mod:`meho_backplane.agents.grant_expiry`) periodically deletes rows
whose ``expires_at < now()``, reverting the agent to its baseline
permissions without any operator action.

Tenant scoping
--------------

Every public method takes ``tenant_id`` as the first parameter — no
contextvar resolution. Every query starts with
``WHERE tenant_id = :tenant_id``.

RBAC
----

This service does **not** enforce roles — callers own the
``require_role(TenantRole.TENANT_ADMIN)`` gate. The design mirrors
:class:`~meho_backplane.agents.service.AgentDefinitionService`.

Enforcement-scope contract
--------------------------

The per-(principal, op, target) verdict a grant carries is only ever
consulted for tokens whose ``principal_kind`` claim is ``agent``
(G11.2-T3, ``operations/_validate.py`` — non-agent principals
short-circuit to the default-allow / needs-approval branch before any
``agent_permission`` row is loaded, by deliberate design). A grant
whose ``principal_sub`` does not name a registered, non-revoked agent
principal in the tenant is therefore *unenforceable*: no token will
ever authenticate under that sub with ``principal_kind=agent``, so the
row would sit inert forever. :meth:`AgentGrantService.grant` rejects
such a grant at create/elevate time (mirroring the write-boundary
hygiene of :func:`meho_backplane.agents.identity_ref.validate_identity_ref`)
rather than silently accepting it. ``principal_sub`` is matched exactly
against :attr:`~meho_backplane.db.models.AgentPrincipal.keycloak_client_id`
(the ``agent:<name>`` handle the register verb assigns) inside a
tenant-scoped query.

Error contract
--------------

* :exc:`GrantValidationError` — ``expires_at`` is in the past;
  ``target_scope`` is neither ``None``, ``"*"``, nor a valid UUID
  string; the grant duplicates an existing one; or ``principal_sub``
  names no registered, non-revoked agent principal in the tenant. The
  boundary maps this to 422 (MCP ``-32602``).
* ``None`` / ``False`` signals absence on get / revoke so the boundary
  renders 404 without revealing cross-tenant existence.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from datetime import UTC, datetime

import structlog
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.agents.grant_schemas import (
    AgentGrantCreate,
    AgentGrantRead,
    GrantPrincipalKind,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission, AgentPrincipal, PermissionVerdict
from meho_backplane.policy.explain_asker import WHAT_IF_SUB, WHAT_IF_SUB_REFUSAL

__all__ = [
    "AgentGrantService",
    "GrantRevokeNeedsPersonError",
    "GrantValidationError",
    "validate_target_scope",
]

_log = structlog.get_logger(__name__)

#: Default paging cap for :meth:`AgentGrantService.list_`.
DEFAULT_LIST_LIMIT: int = 100


class GrantValidationError(Exception):
    """Raised for semantic validation failures on grant creation.

    Covers:
    * ``expires_at`` is in the past.
    * ``target_scope`` is neither ``None``, ``"*"``, nor a valid UUID.
    * ``op_pattern`` is empty.
    * the grant duplicates an existing ``(tenant, principal, op_pattern,
      target_scope)`` row.
    * ``principal_sub`` names no registered, non-revoked agent principal
      in the tenant (the grant would be unenforceable — see the module
      "Enforcement-scope contract").

    The REST route maps this to HTTP 422; the MCP tool maps it to
    ``McpInvalidParamsError`` (JSON-RPC ``-32602``).
    """

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


class GrantRevokeNeedsPersonError(Exception):
    """Raised when a revoke limited to ``auto-execute`` rows meets another verdict.

    A ``deny`` or ``needs-approval`` row limits what an agent may do.
    Removing it can let a broader ``auto-execute`` row apply again, so
    only a person removes it. The REST route maps this to HTTP 403
    ``human_principal_required``; the MCP tool and the console do the same.
    The row stays.
    """

    def __init__(self, grant_id: uuid.UUID, verdict: str) -> None:
        self.grant_id = grant_id
        self.verdict = verdict
        super().__init__(f"grant {grant_id} has verdict {verdict!r}; only a person removes it")


async def _validate_principal_registered(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    principal_sub: str,
) -> None:
    """Reject a grant whose *principal_sub* names no live agent principal.

    A grant is only ever consulted for tokens carrying
    ``principal_kind=agent`` (G11.2-T3); those tokens belong exclusively
    to principals registered via ``meho agent-principal register``, whose
    handle is :attr:`~meho_backplane.db.models.AgentPrincipal.keycloak_client_id`
    (``agent:<name>``). A *principal_sub* that matches no such row — or a
    row whose kill switch has been pulled (``revoked=true``) — can never
    authenticate as an agent, so the grant would sit inert. Reject it at
    write time rather than accept a silently-unenforceable row.

    Matches exactly against ``keycloak_client_id`` inside a tenant-scoped
    ``WHERE`` — same shape as
    :func:`meho_backplane.agents.identity_ref.validate_identity_ref`, so a
    cross-tenant probe is invisible to the query. The check runs inside
    the caller's session so validate + insert share one transaction
    (a revoke landing in between is visible under READ COMMITTED — the
    enforcement-time gate is authoritative; this is write-boundary
    hygiene).
    """
    result = await session.execute(
        select(AgentPrincipal.revoked).where(
            AgentPrincipal.tenant_id == tenant_id,
            AgentPrincipal.keycloak_client_id == principal_sub,
        )
    )
    revoked = result.scalar_one_or_none()
    if revoked is None or revoked:
        reason = "unknown" if revoked is None else "revoked"
        _log.warning(
            "agent_grant_principal_unregistered",
            tenant_id=str(tenant_id),
            principal_sub=principal_sub,
            reason=reason,
        )
        raise GrantValidationError(
            f"principal_sub {principal_sub!r} does not name a registered, "
            f"non-revoked agent principal in this tenant (reason={reason}); "
            "grants are enforced only for tokens carrying principal_kind=agent "
            "(a registered agent principal), so a grant for this sub would "
            "never be evaluated. Register it first with "
            "`meho agent-principal register <name> --grants none`."
        )


async def _resolve_principal_names(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    principal_subs: Collection[str],
) -> dict[str, str]:
    """Resolve grant ``principal_sub`` values to agent-principal handles.

    A grant's ``principal_sub`` names a registered agent principal by its
    :attr:`~meho_backplane.db.models.AgentPrincipal.keycloak_client_id`
    (the write path enforces this, #2489, and the resolver matches grants
    on the same ``operator.sub`` == ``agent:<name>`` client id), so the
    operator-facing handle (:attr:`AgentPrincipal.name`) is a direct,
    tenant-scoped join -- the display name the grants surfaces render
    **alongside** the sub (#3337). This is deliberately not the
    hoisted-name path the audit / approvals surfaces use (there the token
    ``sub`` has no principal row): a grant sub *is* a client id, so the
    registry itself is the name source and needs no migration.

    Returns a ``{sub: name}`` map holding only the subs that resolved; a
    sub naming no principal -- a legacy pre-#2489 row, or a handle
    hard-deleted since -- is simply absent, so the caller fails open to
    the raw sub. Revoked principals are **not** filtered: a lingering
    grant should still show whose handle it was. Never raises: resolution
    must never fail or slow the surface it feeds.
    """
    subs = {sub for sub in principal_subs if sub}
    if not subs:
        return {}
    result = await session.execute(
        select(AgentPrincipal.keycloak_client_id, AgentPrincipal.name).where(
            AgentPrincipal.tenant_id == tenant_id,
            AgentPrincipal.keycloak_client_id.in_(subs),
        )
    )
    return dict(result.tuples().all())


def validate_target_scope(target_scope: str | None) -> None:
    """Raise :exc:`GrantValidationError` when *target_scope* is invalid.

    Valid values: ``None`` (= any target), ``"*"`` (explicit any-target),
    or a UUID-parseable string (exactly one target).
    """
    if target_scope is None or target_scope == "*":
        return
    try:
        uuid.UUID(target_scope)
    except ValueError:
        raise GrantValidationError(
            f"target_scope {target_scope!r} is not a valid UUID string or '*'; "
            "use '*' for any target or a UUID for a specific one"
        ) from None


def _validate_op_pattern(op_pattern: str) -> None:
    """Raise :exc:`GrantValidationError` when *op_pattern* is structurally invalid.

    The only structural check is that the pattern is non-empty:
    ``fnmatch`` evaluates any string (an unclosed ``[`` is treated as a
    literal, never an error), so there is nothing else to fail-fast on.
    Operational correctness (does this pattern match what you think it
    matches?) is the caller's responsibility.
    """
    if not op_pattern:
        raise GrantValidationError("op_pattern must be a non-empty string")


def _refuse_credential_auto_execute(payload: AgentGrantCreate) -> None:
    """Refuse an ``auto-execute`` grant whose pattern is the op id of a credential call.

    An agent's call that reads, writes or makes a credential waits for a
    person, whatever its grants say
    (:func:`~meho_backplane.operations.service_grants.credential_call_waits`,
    checked by the policy gate). So such a grant would never run a call at
    once. Not refused, because the grant then tells no lie:

    * a pattern with a glob character: the gate keeps the credential calls
      it matches waiting;
    * a ``needs-approval`` or ``deny`` grant: it never runs a call at once;
    * a credential read that is marked in code as one that returns no
      secret value: its calls run at once, and an agent needs a grant for
      them.
    """
    from meho_backplane.operations.service_grants import credential_call_waits, credential_refusal

    if payload.verdict is not PermissionVerdict.AUTO_EXECUTE:
        return
    if any(char in payload.op_pattern for char in "*?["):
        return
    if not credential_call_waits(payload.op_pattern):
        return
    refusal = credential_refusal(payload.op_pattern)
    if refusal is not None:
        raise GrantValidationError(refusal)


def _validate_expires_at(expires_at: datetime | None) -> None:
    """Raise :exc:`GrantValidationError` when *expires_at* is in the past."""
    if expires_at is None:
        return
    # Normalise to UTC for the comparison; naive datetimes are rejected.
    if expires_at.tzinfo is None:
        raise GrantValidationError("expires_at must be a timezone-aware datetime (UTC preferred)")
    if expires_at <= datetime.now(UTC):
        raise GrantValidationError(
            f"expires_at {expires_at.isoformat()} is in the past; "
            "a time-bounded elevation must expire in the future"
        )


class AgentGrantService:
    """Tenant-scoped grant management over :class:`~meho_backplane.db.models.AgentPermission`.

    Stateless and async; instantiate once and call freely. Each public
    method opens its own DB session, commits, and closes — no shared
    transaction state. The class has no constructor parameters (mirrors
    :class:`~meho_backplane.agents.service.AgentDefinitionService`).
    """

    def __init__(self) -> None:
        self._log = structlog.get_logger()

    async def grant(
        self,
        tenant_id: uuid.UUID,
        created_by_sub: str,
        payload: AgentGrantCreate,
    ) -> AgentGrantRead:
        """Create one permission grant row.

        Validates ``expires_at``, ``target_scope``, and ``op_pattern``
        at the service boundary before inserting.

        Parameters
        ----------
        tenant_id:
            Tenant the grant belongs to (from the operator's JWT).
        created_by_sub:
            JWT ``sub`` of the issuing ``tenant_admin``.
        payload:
            Validated :class:`~meho_backplane.agents.grant_schemas.AgentGrantCreate`.

        Returns
        -------
        AgentGrantRead
            The freshly inserted row, refreshed so DB-side defaults
            (``created_at`` on PG) are visible.

        Raises
        ------
        GrantValidationError
            When semantic validation fails (past expiry, bad UUID scope,
            empty op_pattern, duplicate grant), or when ``principal_sub``
            names no registered, non-revoked agent principal in the
            tenant (the grant would be unenforceable).
        """
        if payload.principal_sub == WHAT_IF_SUB:
            raise GrantValidationError(WHAT_IF_SUB_REFUSAL)
        _validate_op_pattern(payload.op_pattern)
        _refuse_credential_auto_execute(payload)
        validate_target_scope(payload.target_scope)
        _validate_expires_at(payload.expires_at)

        row = AgentPermission(
            tenant_id=tenant_id,
            principal_sub=payload.principal_sub,
            op_pattern=payload.op_pattern,
            target_scope=payload.target_scope,
            verdict=payload.verdict.value,
            created_by_sub=created_by_sub,
            expires_at=payload.expires_at,
        )
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            if payload.principal_kind is GrantPrincipalKind.USER_AGENT:
                # The sub is a human user authenticating with
                # principal_kind=agent through a public client (#3795); no
                # AgentPrincipal row is keyed on it, so skip the registry
                # check. Enforcement matches on the token ``sub`` directly.
                # This is a deliberate, explicit operator opt-in (the default
                # AGENT path rejects an unregistered sub to catch typos).
                self._log.info(
                    "agent_grant_user_agent_principal",
                    tenant_id=str(tenant_id),
                    principal_sub=payload.principal_sub,
                    created_by_sub=created_by_sub,
                )
            else:
                await _validate_principal_registered(session, tenant_id, payload.principal_sub)
            session.add(row)
            try:
                await session.flush()
            except IntegrityError as exc:
                # A grant is keyed by (tenant, principal, op_pattern,
                # target_scope) via uq_agent_permission_grant. A duplicate
                # is an operator error, not a 500 — surface it as a clean
                # validation failure (422) the way the other guards do.
                await session.rollback()
                raise GrantValidationError(
                    f"a grant for principal {payload.principal_sub!r} on "
                    f"op_pattern {payload.op_pattern!r} / target_scope "
                    f"{row.target_scope!r} already exists; revoke it first "
                    "or revise the existing grant"
                ) from exc
            await session.refresh(row)
            entry = AgentGrantRead.model_validate(row)
            await session.commit()

        self._log.info(
            "agent_grant_created",
            tenant_id=str(tenant_id),
            principal_sub=payload.principal_sub,
            op_pattern=payload.op_pattern,
            verdict=payload.verdict.value,
            expires_at=payload.expires_at.isoformat() if payload.expires_at else None,
            grant_id=str(entry.id),
            created_by_sub=created_by_sub,
        )
        return entry

    async def revoke(
        self,
        tenant_id: uuid.UUID,
        grant_id: uuid.UUID,
        *,
        auto_execute_only: bool = False,
    ) -> bool:
        """Delete the grant matching ``(tenant_id, grant_id)``.

        Returns ``True`` when a row was deleted, ``False`` when none
        matched (absent or cross-tenant). The boundary translates
        ``False`` to 404.

        Cross-tenant revoke attempts silently return ``False`` — the
        ``tenant_id`` WHERE clause excludes other tenants' rows so
        existence is not leaked.

        With *auto_execute_only* (the caller is a machine login) the
        delete matches only an ``auto-execute`` row: removing it only
        narrows the agent. A ``deny`` or ``needs-approval`` row of the
        tenant raises :class:`GrantRevokeNeedsPersonError` and stays. The
        verdict is part of the ``DELETE`` statement, so the check and the
        delete are one step.
        """
        conditions = [AgentPermission.tenant_id == tenant_id, AgentPermission.id == grant_id]
        if auto_execute_only:
            conditions.append(AgentPermission.verdict == PermissionVerdict.AUTO_EXECUTE.value)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(
                delete(AgentPermission).where(*conditions).returning(AgentPermission.id)
            )
            deleted = result.scalar_one_or_none() is not None
            if not deleted and auto_execute_only:
                kept = await session.scalar(
                    select(AgentPermission.verdict).where(
                        AgentPermission.tenant_id == tenant_id,
                        AgentPermission.id == grant_id,
                    )
                )
                if kept is not None:
                    raise GrantRevokeNeedsPersonError(grant_id, kept)
            await session.commit()

        self._log.info(
            "agent_grant_revoked",
            tenant_id=str(tenant_id),
            grant_id=str(grant_id),
            deleted=deleted,
        )
        return deleted

    async def get(
        self,
        tenant_id: uuid.UUID,
        grant_id: uuid.UUID,
    ) -> AgentGrantRead | None:
        """Fetch one grant by ``(tenant_id, grant_id)``; ``None`` if absent."""
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(
                select(AgentPermission).where(
                    AgentPermission.tenant_id == tenant_id,
                    AgentPermission.id == grant_id,
                )
            )
            row = result.scalar_one_or_none()
            if row is None:
                return None
            entry = AgentGrantRead.model_validate(row)
            names = await _resolve_principal_names(session, tenant_id, [entry.principal_sub])
        return entry.model_copy(update={"principal_name": names.get(entry.principal_sub)})

    async def list_(
        self,
        tenant_id: uuid.UUID,
        *,
        principal_sub: str | None = None,
        include_expired: bool = False,
        limit: int = DEFAULT_LIST_LIMIT,
        offset: int = 0,
    ) -> list[AgentGrantRead]:
        """Return up to *limit* grants for *tenant_id*, newest-first.

        Parameters
        ----------
        tenant_id:
            Tenant to list grants for.
        principal_sub:
            Optional filter — only return grants for this principal.
        include_expired:
            When ``False`` (default), rows with ``expires_at < now()``
            are excluded. When ``True``, all rows (including past
            elevations) are returned.
        limit:
            Page size cap (default 100).
        offset:
            Page offset (default 0).
        """
        if limit < 0:
            raise ValueError(f"limit must be >= 0; got {limit}")
        if offset < 0:
            raise ValueError(f"offset must be >= 0; got {offset}")
        if limit == 0:
            return []

        now = datetime.now(UTC)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            stmt = (
                select(AgentPermission)
                .where(AgentPermission.tenant_id == tenant_id)
                .order_by(AgentPermission.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
            if principal_sub is not None:
                stmt = stmt.where(AgentPermission.principal_sub == principal_sub)
            if not include_expired:
                # Include permanent grants (expires_at IS NULL) and
                # still-active elevations (expires_at > now).
                stmt = stmt.where(
                    (AgentPermission.expires_at.is_(None)) | (AgentPermission.expires_at > now)
                )
            result = await session.execute(stmt)
            rows = result.scalars().all()
            entries = [AgentGrantRead.model_validate(row) for row in rows]
            names = await _resolve_principal_names(
                session, tenant_id, [entry.principal_sub for entry in entries]
            )
        return [
            entry.model_copy(update={"principal_name": names.get(entry.principal_sub)})
            for entry in entries
        ]
