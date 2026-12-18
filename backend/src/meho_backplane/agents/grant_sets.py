# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Starting grant sets: the first grants a person picks for a new agent.

When a person registers an agent principal
(:meth:`~meho_backplane.auth.agent_principals.AgentPrincipalService.register`)
or creates an agent definition
(:meth:`~meho_backplane.agents.service.AgentDefinitionService.create`),
they pick one of three sets (#6191):

* ``none`` -- no row. An agent with no grant runs nothing until an admin
  adds one.
* ``read-everything`` -- one row: ``op_pattern="*"``, ``target_scope="*"``,
  ``auto-execute``.
* ``read-targets`` -- one row per named target: ``op_pattern="*"``,
  ``target_scope=<target id>``, ``auto-execute``. The rows cover only
  those targets.

A pick only adds rows. It never takes a grant away: an agent that already
has a wider grant keeps it, also after a pick of ``read-targets`` or
``none``. To narrow such an agent, an admin revokes the wider grant
(``meho agent grant revoke``).

A row alone never makes a call run or wait. The policy decides that
(:func:`meho_backplane.policy.model.decide`): ``safe`` calls run at once
by default; ``caution`` and ``dangerous`` calls wait for a person with the
default policy, and an admin's policy can let agents run them at once;
``destructive`` calls always wait. The rows are ordinary
``agent_permission`` rows: they show in ``meho agent grant list`` and an
admin removes them like any other grant.

The pick is required. For a definition it is required only when its agent
has no live grant yet: at
create, and when an edit points ``identity_ref`` at another agent.

With ``APPROVAL_PRESENCE_TOUCH=required`` a pick that adds rows is
refused before anything is made (:func:`refuse_rows_without_touch`): a
standing grant then needs a passkey touch, which only the Permission
grants page makes. ``none`` still works.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Final, Self

import structlog
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.db.models import AgentPermission
from meho_backplane.operations.grant_touch import GRANT_TOUCH_URL, grant_touch_required
from meho_backplane.targets.resolver import (
    AmbiguousTargetError,
    TargetNotFoundError,
    resolve_target,
)

__all__ = [
    "AGENT_SETUP_PERSON_ONLY",
    "MAX_STARTING_TARGETS",
    "NOT_CHOSEN",
    "PERSON_ONLY_REMEDIATION",
    "STARTING_GRANTS_JSON_SCHEMA",
    "STARTING_GRANT_SETS_TEXT",
    "StartingGrantSet",
    "StartingGrants",
    "StartingGrantsError",
    "audit_fields",
    "has_live_grant",
    "refuse_rows_without_touch",
    "require_pick",
    "resolve_scopes",
    "write_starting_grants",
    "writes_rows",
]

_log = structlog.get_logger(__name__)

#: The audit value when no set was picked (the definition's agent already
#: has a grant).
NOT_CHOSEN: Final[str] = "not-chosen"

#: Upper bound on the target names of one ``read-targets`` pick.
MAX_STARTING_TARGETS: Final[int] = 100

_OP_PATTERN: Final[str] = "*"
_VERDICT: Final[str] = "auto-execute"


class StartingGrantSet(StrEnum):
    """The three starting grant sets a person can pick."""

    NONE = "none"
    READ_EVERYTHING = "read-everything"
    READ_TARGETS = "read-targets"


#: What each set does.
STARTING_GRANT_SETS_TEXT: Final[str] = (
    "'none': MEHO writes no grant. An agent with no grant runs nothing until "
    "an admin adds one. "
    "'read-everything': one grant for every operation on every target. Safe "
    "calls run at once by default. The policy decides if caution and "
    "dangerous calls wait; with the default policy they wait for a person. "
    "Destructive calls always wait. "
    "'read-targets': one such grant for each target in 'targets'; it covers "
    "only that target. "
    "A pick adds grants and never takes one away: to narrow an agent that "
    "already has a wider grant, revoke that grant (meho agent grant revoke)."
)


class StartingGrants(BaseModel):
    """The first grants of a new agent, picked when it is registered or defined."""

    model_config = ConfigDict(extra="forbid")

    set: StartingGrantSet = Field(description=STARTING_GRANT_SETS_TEXT)
    targets: list[str] = Field(
        default_factory=list,
        max_length=MAX_STARTING_TARGETS,
        description="Target names. Only for 'read-targets', and required there.",
    )

    @model_validator(mode="after")
    def _targets_match_set(self) -> Self:
        if self.set is StartingGrantSet.READ_TARGETS:
            if not self.targets:
                raise ValueError("'read-targets' needs at least one target name in 'targets'")
            if any(not name.strip() for name in self.targets):
                raise ValueError("a target name in 'targets' must not be empty")
        elif self.targets:
            raise ValueError(
                f"'targets' is only used with 'read-targets', not with '{self.set.value}'"
            )
        return self


#: The ``starting_grants`` property of the admin MCP tools' input schemas.
STARTING_GRANTS_JSON_SCHEMA: Final[dict[str, object]] = {
    "type": "object",
    "description": (
        "The agent's first grants. Required (for an agent definition: only "
        "when its agent has no grant yet). "
        "The values of 'set': " + STARTING_GRANT_SETS_TEXT
    ),
    "properties": {
        "set": {"type": "string", "enum": [member.value for member in StartingGrantSet]},
        "targets": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
            "maxItems": MAX_STARTING_TARGETS,
            "description": "Target names. Only for set='read-targets', and required there.",
        },
    },
    "required": ["set"],
    "additionalProperties": False,
}


#: What a machine login can do instead when it sends a pick that adds
#: rows. Only a person may create grants, the same rule as the grant
#: routes (``api/v1/agent_grants.py``).
PERSON_ONLY_REMEDIATION: Final[str] = (
    "Only a person may pick starting grants that add grants. Send "
    "starting_grants with set='none', or ask a person to create the agent "
    "definition."
)


#: Why a machine login may not create, change or delete an agent
#: definition or a scheduled trigger. A definition names the agent login
#: a run uses (``identity_ref``) and a trigger says when it runs, so a
#: machine login could otherwise start runs as a sibling agent with that
#: agent's grants. The REST routes and the MCP tools both send this text.
AGENT_SETUP_PERSON_ONLY: Final[str] = (
    "Only a person may create, change or delete agent definitions and "
    "scheduled triggers, because they decide which agent login runs and "
    "when. Ask a person to do it in the operator console or with the meho CLI."
)


def writes_rows(starting: StartingGrants | None) -> bool:
    """Return whether the pick adds grant rows (any set but ``none``)."""
    return starting is not None and starting.set is not StartingGrantSet.NONE


class StartingGrantsError(ValueError):
    """The starting grant pick is missing or names a target that does not resolve.

    ``code`` is the stable error code; ``str(exc)`` is ``"<code>: <text>"``.
    The REST routes answer 422, the MCP tools ``-32602``. Nothing is written.
    """

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


_READ_EVERYTHING_TEXT: Final[str] = (
    "'read-everything' (one grant for every operation on every target: safe "
    "calls run at once by default; the policy decides if caution and "
    "dangerous calls wait, and with the default policy they wait for a "
    "person; destructive calls always wait)"
)


def refuse_rows_without_touch(
    starting: StartingGrants | None, *, outcome: str = "Nothing was created."
) -> None:
    """Raise ``touch_required`` for a pick that adds rows while the touch is required.

    With ``APPROVAL_PRESENCE_TOUCH=required`` every new standing grant
    needs a passkey touch, and a starting grant pick carries none. So only
    ``none`` (or no pick) goes through. Callers run this before they make
    anything: no Keycloak client, no definition row, no grant row.
    """
    if writes_rows(starting) and grant_touch_required():
        raise StartingGrantsError(
            "touch_required",
            "with the passkey touch required, a new agent starts with "
            "set='none'. Then add its grants on the Permission grants page "
            f"({GRANT_TOUCH_URL}) with your passkey. {outcome}",
        )


def require_pick(starting: StartingGrants | None) -> None:
    """Raise ``starting_grants_required`` when no set was picked."""
    if starting is not None:
        return
    choices = (
        "Choose 'none' (the agent runs nothing until an admin adds a grant), "
        f"{_READ_EVERYTHING_TEXT}, or 'read-targets' with a list of target "
        "names (the same, only on those targets)."
    )
    raise StartingGrantsError(
        "starting_grants_required",
        f"pick the agent's starting grants in 'starting_grants'. {choices}",
    )


async def resolve_scopes(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    starting: StartingGrants | None,
    *,
    outcome: str = "Nothing was created.",
) -> list[str]:
    """Return the ``target_scope`` of each row the set writes, in the caller's tenant.

    ``none`` (or no pick) gives no row, ``read-everything`` gives ``["*"]``,
    ``read-targets`` gives the target ids, once each. An unknown or
    ambiguous name raises :class:`StartingGrantsError`; its text ends with
    *outcome* (an edit passes "Nothing was changed.").
    """
    if starting is None or starting.set is StartingGrantSet.NONE:
        return []
    if starting.set is StartingGrantSet.READ_EVERYTHING:
        return ["*"]
    scopes: list[str] = []
    # resolve_target binds target_id / target_name for the audit row of a
    # dispatch. Here the audit row is about the agent, so drop them after.
    with structlog.contextvars.bound_contextvars(target_id=None, target_name=None):
        for name in starting.targets:
            try:
                target = await resolve_target(session, tenant_id, name)
            except TargetNotFoundError as exc:
                raise StartingGrantsError(
                    "starting_grants_target_unknown",
                    f"no target named {name!r} in this tenant. {outcome}",
                ) from exc
            except AmbiguousTargetError as exc:
                raise StartingGrantsError(
                    "starting_grants_target_ambiguous",
                    f"the name {name!r} matches more than one target. "
                    f"Use the target's exact name. {outcome}",
                ) from exc
            scope = str(target.id)
            if scope not in scopes:
                scopes.append(scope)
    return scopes


async def has_live_grant(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    principal_sub: str,
) -> bool:
    """Return whether *principal_sub* has a grant row that has not expired."""
    result = await session.execute(
        select(AgentPermission.id)
        .where(
            AgentPermission.tenant_id == tenant_id,
            AgentPermission.principal_sub == principal_sub,
            (AgentPermission.expires_at.is_(None))
            | (AgentPermission.expires_at > datetime.now(UTC)),
        )
        .limit(1)
    )
    return result.scalar_one_or_none() is not None


async def write_starting_grants(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    principal_sub: str,
    created_by_sub: str,
    scopes: list[str],
) -> int:
    """Add the rows for *scopes* in the caller's transaction; return how many were written.

    A live row the agent already has (same operation pattern and target)
    is skipped, so a pick never fails on an existing grant. A ``deny`` row
    is skipped too: a pick never removes a deny. An expired row is
    renewed with the picked verdict and no end date, because an expired
    row grants nothing. The caller commits.
    """
    if not scopes:
        return 0
    result = await session.execute(
        select(AgentPermission).where(
            AgentPermission.tenant_id == tenant_id,
            AgentPermission.principal_sub == principal_sub,
            AgentPermission.op_pattern == _OP_PATTERN,
            AgentPermission.target_scope.in_(scopes),
        )
    )
    existing = {row.target_scope: row for row in result.scalars().all()}
    now = datetime.now(UTC)
    written = 0
    for scope in scopes:
        row = existing.get(scope)
        if row is None:
            session.add(
                AgentPermission(
                    tenant_id=tenant_id,
                    principal_sub=principal_sub,
                    op_pattern=_OP_PATTERN,
                    target_scope=scope,
                    verdict=_VERDICT,
                    created_by_sub=created_by_sub,
                )
            )
        elif row.verdict != "deny" and _has_expired(row.expires_at, now):
            row.verdict = _VERDICT
            row.expires_at = None
            row.created_by_sub = created_by_sub
        else:
            continue
        written += 1
    await session.flush()
    _log.info(
        "agent_starting_grants_written",
        tenant_id=str(tenant_id),
        principal_sub=principal_sub,
        rows=written,
        skipped=len(scopes) - written,
        created_by_sub=created_by_sub,
    )
    return written


def _has_expired(expires_at: datetime | None, now: datetime) -> bool:
    if expires_at is None:
        return False
    # SQLite gives back a naive datetime; the column stores UTC.
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    return expires_at <= now


def audit_fields(starting: StartingGrants | None, *, agent: str | None = None) -> dict[str, object]:
    """The ``audit_*`` values that name the picked set on the creation's audit row.

    A definition create or edit passes *agent*, the ``identity_ref`` of
    the definition, so its audit row also names the agent that gets the
    grants.
    """
    fields: dict[str, object] = {}
    if agent is not None:
        fields["audit_starting_grant_agent"] = agent
    if starting is None:
        fields["audit_starting_grants"] = NOT_CHOSEN
        return fields
    fields["audit_starting_grants"] = starting.set.value
    if starting.set is StartingGrantSet.READ_TARGETS:
        fields["audit_starting_grant_targets"] = list(starting.targets)
    return fields
