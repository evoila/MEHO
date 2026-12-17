# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``AgentDefinitionService`` -- tenant-scoped CRUD over ``agent_definition``.

G11.1-T2 (#809) under Initiative #802. The single code path the REST
routes (:mod:`meho_backplane.api.v1.agents`), MCP verbs
(:mod:`meho_backplane.mcp.tools.agents`), and Go CLI verbs
(``cli/internal/cmd/agent``) all dispatch through, so the tenant
boundary and the per-tenant name natural-key contract are enforced in
one place.

Concurrency model
-----------------

The service is **stateless and method-scoped**: each public method
opens its own :class:`~sqlalchemy.ext.asyncio.AsyncSession` via
:func:`~meho_backplane.db.engine.get_sessionmaker`, commits, and
closes -- no shared transaction state across calls. This mirrors the
:class:`~meho_backplane.memory.service.MemoryService` /
:class:`~meho_backplane.kb.service.KbService` precedents: instantiate
once per request (or once per long-running CLI session) and call
freely.

Tenant scoping
--------------

Every public method takes ``tenant_id`` as the first parameter -- no
contextvar resolution. The caller (route / MCP handler / CLI) binds it
from the operator's JWT. Every query starts with
``WHERE tenant_id = :tenant_id`` so cross-tenant rows are structurally
invisible: a ``get`` / ``update`` / ``delete`` against another
tenant's definition returns ``None`` / ``False`` (the 404 the route
renders), never the other tenant's row.

RBAC
----

This service does **not** enforce roles -- it assumes the caller has
already validated the tenant role (``tenant_admin`` for writes,
``operator`` for reads). Splitting RBAC out keeps the service callable
from contexts where the role discipline differs (an unattended
provisioning job, a future seeding migration). The REST routes / MCP
tools / CLI verbs own the :func:`~meho_backplane.auth.rbac.require_role`
gate.

Error contract
--------------

* :class:`AgentDefinitionExistsError` -- a create collided with an
  existing ``(tenant_id, name)`` row (the
  ``agent_definition_tenant_name_idx`` unique-index violation). The
  REST route maps it to 409; the MCP tool to an invalid-params error.
* :class:`AgentIdentityRefInvalidError` -- the ``identity_ref`` value
  does not resolve to a registered, non-revoked agent principal in
  the operator's tenant (G11.2-T8 #1099). The REST route maps it to
  422 ``identity_ref_unknown``; the MCP tool to an invalid-params
  error with the same code. Validating at the write boundary makes
  the G11.2-T2 (#816) contracts -- ``actor_sub = identity_ref`` on
  user-initiated runs, ``identity_ref == agent_client_id`` enforcement
  on ``run_scheduled`` -- well-formed by construction: a typo'd
  ``identity_ref`` can never produce a meaningless ``actor_sub`` or a
  confusing scheduled-run rejection later.
* Read / update / delete signal *absence* via ``None`` / ``False``
  rather than an exception, so the 404-vs-existence-leak collapse stays
  trivial at the boundary.
"""

from __future__ import annotations

import uuid

import structlog
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.agents.grant_sets import (
    StartingGrants,
    StartingGrantsError,
    has_live_grant,
    refuse_rows_without_touch,
    require_pick,
    resolve_scopes,
    write_starting_grants,
)
from meho_backplane.agents.identity_ref import (
    AgentIdentityRefInvalidError,
)
from meho_backplane.agents.identity_ref import (
    validate_identity_ref as _validate_identity_ref,
)
from meho_backplane.agents.live_grants import load_live_grants
from meho_backplane.agents.mapping import apply_changes, build_definition_row
from meho_backplane.agents.schemas import (
    AgentDefinitionCreate,
    AgentDefinitionRead,
    AgentDefinitionSaved,
    AgentDefinitionUpdate,
    validate_name,
)
from meho_backplane.auth.machine_logins import is_machine_login
from meho_backplane.db.connector_usage_lock import lock_connector_usage_shared
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentDefinition

__all__ = [
    "AgentDefinitionExistsError",
    "AgentDefinitionService",
    # Re-exported from :mod:`meho_backplane.agents.identity_ref` so existing
    # callers (REST routes, MCP tools, tests) keep their
    # ``from meho_backplane.agents.service import AgentIdentityRefInvalidError``
    # import path; the validator was extracted in G11.2-T9 (#1112) and
    # ``_validate_identity_ref`` below is the alias internal call sites use.
    "AgentIdentityRefInvalidError",
    "StartingGrantsError",
    "with_live_grants",
]


#: Default per-call paging cap for :meth:`AgentDefinitionService.list_`.
#: Agent corpora per tenant are small (a handful of named agents), so
#: the default returns every row in one shot; the cap stays in place so
#: a tenant that grows past it doesn't accidentally stream the whole
#: table back to a casual ``meho agent list``.
DEFAULT_LIST_LIMIT: int = 100


async def with_live_grants(
    tenant_id: uuid.UUID, entry: AgentDefinitionRead
) -> AgentDefinitionSaved:
    """Return *entry* with the live grants of its agent (the create and edit answers).

    Read after the save, so the list also holds the grants a starting
    grant pick just wrote.
    """
    live = await load_live_grants(tenant_id, entry.identity_ref)
    return AgentDefinitionSaved(
        **entry.model_dump(), live_grants=live.grants, live_grants_truncated=live.truncated
    )


class AgentDefinitionExistsError(Exception):
    """Raised when a create collides with an existing ``(tenant_id, name)``.

    Carries the conflicting *name* so the boundary layer can render a
    precise message. The REST route maps this to 409 Conflict; the MCP
    tool maps it to an invalid-params error.
    """

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(f"agent definition {name!r} already exists for this tenant")


def _is_unique_violation(exc: IntegrityError) -> bool:
    """Return whether *exc* is a unique-constraint violation.

    Both dialects covered, mirroring
    :func:`~meho_backplane.api.v1.broadcast_overrides.create_override_impl`'s
    detection: PG (asyncpg) exposes the SQLSTATE code via
    ``orig.sqlstate`` -- ``23505`` is ``unique_violation``; SQLite emits
    the documented ``UNIQUE constraint failed`` substring. The
    ``pgcode`` fallback survives in case a future psycopg-based wiring
    shows up. A non-unique :class:`IntegrityError` (e.g. an FK
    violation for a typo'd tenant id) returns ``False`` so it propagates
    as a 500 rather than being misreported as a duplicate.
    """
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    orig_msg = str(orig or exc)
    return sqlstate == "23505" or "UNIQUE constraint failed" in orig_msg


class AgentDefinitionService:
    """Tenant-scoped CRUD over :class:`~meho_backplane.db.models.AgentDefinition`.

    Stateless and async; instantiate once and call freely. Each public
    method opens its own DB session, commits, and closes -- no shared
    transaction state across calls. The class ships with no constructor
    parameters: the session-per-method shape rules out a caller-owned
    session, and the engine is bound via the module-level singleton the
    chassis already set up.
    """

    def __init__(self) -> None:
        self._log = structlog.get_logger()

    async def create(
        self,
        tenant_id: uuid.UUID,
        created_by_sub: str,
        payload: AgentDefinitionCreate,
    ) -> AgentDefinitionRead:
        """Create one agent definition under *tenant_id*.

        Validates the name at the service boundary (in addition to the
        :class:`AgentDefinitionCreate` field pattern) so a direct,
        non-Pydantic caller cannot smuggle a path-breaking name past
        the gate.

        Raises
        ------
        AgentDefinitionExistsError
            When ``(tenant_id, name)`` already exists -- the
            ``agent_definition_tenant_name_idx`` unique-index violation,
            narrowed from a generic :class:`IntegrityError`.
        AgentIdentityRefInvalidError
            When ``identity_ref`` does not resolve to a registered,
            non-revoked agent principal in *tenant_id* (G11.2-T8 #1099).
        StartingGrantsError
            No starting grant pick while the agent has no live grant, or
            a target name that does not resolve (#6191). Nothing is
            written.
        ValueError
            When *name* contains characters outside the safe set.
        """
        validate_name(payload.name)
        refuse_rows_without_touch(payload.starting_grants)
        row = build_definition_row(tenant_id, created_by_sub, payload)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            # #5027: a connector delete must not run between its in-use
            # check and its row delete while this agent is saved.
            await lock_connector_usage_shared(session)
            # Validate identity_ref inside the caller's session so the
            # SELECT and the write share one transaction. The TOCTOU
            # window (READ COMMITTED, not REPEATABLE READ) and the
            # authoritative runtime gate are explained in the new
            # :mod:`meho_backplane.agents.identity_ref` module docstring.
            await _validate_identity_ref(session, tenant_id, payload.identity_ref)
            grant_scopes = await self._starting_grant_scopes(
                session, tenant_id, payload.identity_ref, payload.starting_grants
            )
            session.add(row)
            try:
                await session.flush()
            except IntegrityError as exc:
                await session.rollback()
                if _is_unique_violation(exc):
                    raise AgentDefinitionExistsError(payload.name) from exc
                raise
            await write_starting_grants(
                session,
                tenant_id=tenant_id,
                principal_sub=payload.identity_ref,
                created_by_sub=created_by_sub,
                scopes=grant_scopes,
            )
            # Refresh so DB-side defaults (created_at / updated_at on PG)
            # are visible on the returned row before the session closes.
            await session.refresh(row)
            entry = AgentDefinitionRead.model_validate(row)
            await session.commit()
        self._log.info(
            "agent_definition_create",
            tenant_id=str(tenant_id),
            name=payload.name,
            created_by_sub=created_by_sub,
        )
        return entry

    @staticmethod
    async def _starting_grant_scopes(
        session: AsyncSession,
        tenant_id: uuid.UUID,
        identity_ref: str,
        starting: StartingGrants | None,
        *,
        outcome: str = "Nothing was created.",
    ) -> list[str]:
        """Check the starting grant pick and return the scopes of its rows (#6191).

        The pick is required only when the agent has no live grant yet.
        """
        if starting is None and not await has_live_grant(session, tenant_id, identity_ref):
            require_pick(None)
        return await resolve_scopes(session, tenant_id, starting, outcome=outcome)

    async def list_(
        self,
        tenant_id: uuid.UUID,
        *,
        limit: int = DEFAULT_LIST_LIMIT,
        offset: int = 0,
    ) -> list[AgentDefinitionRead]:
        """Return up to *limit* definitions for *tenant_id*, name-sorted.

        Pure list -- the ``meho agent list`` / ``GET /api/v1/agents``
        backend. Sorted by name so output is predictable across runs.
        Tenant scoping is the first WHERE clause: a tenant only ever
        sees its own definitions.

        ``limit`` / ``offset`` raise :class:`ValueError` on negative
        values so a misconfigured caller surfaces at the boundary rather
        than silently truncating.
        """
        if limit < 0:
            raise ValueError(f"limit must be >= 0; got {limit}")
        if offset < 0:
            raise ValueError(f"offset must be >= 0; got {offset}")
        if limit == 0:
            return []
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(
                select(AgentDefinition)
                .where(AgentDefinition.tenant_id == tenant_id)
                .order_by(AgentDefinition.name)
                .limit(limit)
                .offset(offset)
            )
            rows = result.scalars().all()
        return [AgentDefinitionRead.model_validate(row) for row in rows]

    async def get(
        self,
        tenant_id: uuid.UUID,
        name: str,
    ) -> AgentDefinitionRead | None:
        """Fetch one definition by ``(tenant_id, name)``; ``None`` if absent.

        Backs ``meho agent show`` / ``GET /api/v1/agents/{name}``. Name
        is not re-validated -- an out-of-shape name simply matches no
        row and yields ``None``; the boundary renders that as 404. The
        ``None`` return is also what a cross-tenant probe receives (the
        ``tenant_id`` WHERE clause excludes other tenants' rows), so
        existence is never leaked across the tenant boundary.
        """
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(
                select(AgentDefinition).where(
                    AgentDefinition.tenant_id == tenant_id,
                    AgentDefinition.name == name,
                )
            )
            row = result.scalar_one_or_none()
        if row is None:
            return None
        return AgentDefinitionRead.model_validate(row)

    async def update(
        self,
        tenant_id: uuid.UUID,
        name: str,
        payload: AgentDefinitionUpdate,
        *,
        updated_by_sub: str | None = None,
    ) -> AgentDefinitionRead | None:
        """Apply a partial update to ``(tenant_id, name)``; ``None`` if absent.

        Only fields the caller set to a value are applied
        (``model_dump(exclude_unset=True, exclude_none=True)``). A field
        sent as ``null`` is treated like a missing field: every editable
        column except ``output_schema`` is NOT NULL, and the Go CLI sends
        ``null`` for each flag the operator did not pass (#4235).
        ``name`` is not updatable
        (it is the natural key, absent from :class:`AgentDefinitionUpdate`).
        Returns ``None`` when no row matches (absent or cross-tenant) so
        the boundary renders 404; the ``onupdate`` ORM hook bumps
        ``updated_at`` on any column change.

        Raises :class:`AgentIdentityRefInvalidError` when the PATCH body
        includes a new ``identity_ref`` that does not resolve to a
        registered, non-revoked agent principal in *tenant_id*
        (G11.2-T8 #1099). Updates that don't touch ``identity_ref`` skip
        the validation -- the existing value was already validated when
        the definition was created or last identity-ref'd. The runtime
        check that the principal is still live at invocation time is
        G11.3's responsibility, not this validator's.

        *updated_by_sub* becomes ``updated_by_sub`` of the row, the person who
        last changed the definition. An edit by a login that MEHO knows as a
        machine login keeps the person who was there
        (:mod:`meho_backplane.auth.machine_logins`).

        A new ``identity_ref`` that names another agent with no live grant
        needs a starting grant pick, the same rule as :meth:`create`
        (#6389). A pick that adds
        rows writes them to that agent, with ``created_by_sub`` =
        *updated_by_sub*, in the same transaction. Raises
        :class:`StartingGrantsError` and writes nothing when the pick is
        missing or names a target that does not resolve.
        """
        refuse_rows_without_touch(payload.starting_grants, outcome="Nothing was changed.")
        changes = payload.model_dump(
            exclude_unset=True, exclude_none=True, exclude={"starting_grants"}
        )
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            await lock_connector_usage_shared(session)  # #5027, see create
            result = await session.execute(
                select(AgentDefinition).where(
                    AgentDefinition.tenant_id == tenant_id,
                    AgentDefinition.name == name,
                )
            )
            row = result.scalar_one_or_none()
            if row is None:
                return None
            # Re-validate identity_ref only when the PATCH body sets it.
            new_identity_ref = changes.get("identity_ref")
            grant_scopes: list[str] = []
            if new_identity_ref is not None:
                await _validate_identity_ref(session, tenant_id, new_identity_ref)
                if new_identity_ref != row.identity_ref or payload.starting_grants is not None:
                    grant_scopes = await self._starting_grant_scopes(
                        session,
                        tenant_id,
                        new_identity_ref,
                        payload.starting_grants,
                        outcome="Nothing was changed.",
                    )
            apply_changes(row, changes)
            if updated_by_sub is not None and not await is_machine_login(
                session, tenant_id, updated_by_sub
            ):
                # A machine edit keeps the person who last changed the definition.
                row.updated_by_sub = updated_by_sub
            await session.flush()
            if grant_scopes and new_identity_ref is not None:
                if updated_by_sub is None:
                    raise ValueError("updated_by_sub is needed to write starting grants")
                await write_starting_grants(
                    session,
                    tenant_id=tenant_id,
                    principal_sub=new_identity_ref,
                    created_by_sub=updated_by_sub,
                    scopes=grant_scopes,
                )
            await session.refresh(row)
            entry = AgentDefinitionRead.model_validate(row)
            await session.commit()
        self._log.info(
            "agent_definition_update",
            tenant_id=str(tenant_id),
            name=name,
            fields=sorted(changes.keys()),
        )
        return entry

    async def delete(
        self,
        tenant_id: uuid.UUID,
        name: str,
    ) -> bool:
        """Delete the definition matching ``(tenant_id, name)``.

        Returns ``True`` when a row was deleted, ``False`` when none
        matched (absent or cross-tenant). The boundary translates
        ``False`` to 404 -- never 403, so the existence of a definition
        is not leaked across the tenant boundary.

        Uses ``DELETE ... RETURNING name`` to detect the no-row case
        without relying on the dialect-specific ``CursorResult.rowcount``
        (the async :class:`~sqlalchemy.engine.Result` typing surface
        mypy sees does not expose ``rowcount``; SQLite + PG both support
        ``DELETE ... RETURNING``).
        """
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(
                delete(AgentDefinition)
                .where(
                    AgentDefinition.tenant_id == tenant_id,
                    AgentDefinition.name == name,
                )
                .returning(AgentDefinition.name)
            )
            deleted = result.scalar_one_or_none() is not None
            await session.commit()
        self._log.info(
            "agent_definition_delete",
            tenant_id=str(tenant_id),
            name=name,
            deleted=deleted,
        )
        return deleted
