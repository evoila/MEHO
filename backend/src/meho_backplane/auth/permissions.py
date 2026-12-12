# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Per-(principal, op, target) permission resolver — G11.2-T3 (#820).

The resolver answers one question at dispatch time: **what is the
effective verdict for this principal dispatching this op against this
target?** Verdict is one of
:attr:`~meho_backplane.db.models.PermissionVerdict.AUTO_EXECUTE`,
:attr:`~meho_backplane.db.models.PermissionVerdict.NEEDS_APPROVAL`, or
:attr:`~meho_backplane.db.models.PermissionVerdict.DENY`.

Effective authz = user-role-allows ∩ agent-permission ∩ op-requirement
-----------------------------------------------------------------------

Three independent gates, evaluated in order. The final verdict is the
most restrictive across all three:

1. **User-role gate.** The RBAC role ladder (``require_role``) already
   blocks the route at the HTTP/MCP layer for roles below the route's
   floor. What we check here is whether the *calling role* admits any
   operation at all: ``READ_ONLY`` principals are limited to
   ``auto-execute`` on safe ops by policy — they cannot self-grant
   ``needs-approval`` access, only a tenant-admin can do that by
   inserting an explicit row. The role gate never *widens* — it can only
   tighten or leave unchanged. An op can also carry its own role floor
   (:mod:`meho_backplane.operations.role_floors`); the policy gate's
   non-agent branch refuses a person below it on every dispatch path.

2. **Agent-permission gate.** Load all :class:`AgentPermission` rows
   for ``(tenant_id, principal_sub)``. Evaluate every row's
   ``op_pattern`` (fnmatch glob) against the ``op_id``, and every row's
   ``target_scope`` against the ``target_id``. Among matching rows, pick
   the one with the **most specific op_pattern** (longest literal prefix
   before the first glob metacharacter ``*``/``?``/``[``) — more specific
   grants override broader defaults. On a specificity tie, fold to the
   most-restrictive verdict (fail-closed). When no row matches, use the
   ``safety_level`` default. An agent login with no matching row gets
   ``deny`` on every level instead, with a reason that starts with
   ``agent_no_grant:`` (#6189).

3. **Op-requirement gate.** The op's ``safety_level`` drives the
   default verdict (used when no row matches) and a ceiling on how
   permissive this resolver's verdict can be: above ``safe`` it is at
   most ``needs-approval``. A row can make an agent stricter (``deny``).
   This verdict alone does not decide whether an agent's call runs or
   waits. The call decision
   (:mod:`meho_backplane.operations.decide_call`) takes a ``deny`` from
   here, and a row's own ``needs-approval`` for a ``safe`` call. The
   policy (:func:`meho_backplane.policy.model.decide`) decides run or
   wait: ``safe`` calls run at once by default; ``caution`` and
   ``dangerous`` calls wait for a person with the default policy, and an
   admin's policy can let agents run them at once; ``destructive`` calls
   always wait.

   Safety-level defaults (no matching permission row):

   * ``safe`` → ``auto-execute``
   * ``caution`` → ``needs-approval``
   * ``dangerous`` → ``needs-approval``
   * ``destructive`` → ``needs-approval`` (the call must still carry the
     preview hash before it can wait, #3197)
   * an unknown level → ``deny`` (fail closed)

   Safety-level ceilings (hard upper-bound on what a row can grant):

   * ``safe`` — no ceiling (any verdict is valid).
   * ``caution``, ``dangerous``, ``destructive`` — ceiling is
     ``needs-approval``; ``auto-execute`` from a row is tightened to
     ``needs-approval``.

   The same rule holds for a person's call made with a token
   (:mod:`meho_backplane.operations._validate`); only the web interface
   counts as a person.

Role-gate interaction
---------------------

``READ_ONLY`` operators have a role-level ceiling of
``needs-approval``: a ``READ_ONLY`` principal can never reach an op
that a permission row marks ``auto-execute`` on a ``caution`` op,
because the effective verdict is the intersection's most restrictive
element. The role gate does **not** affect ``safe`` ops — read-only
principals can auto-execute safe ops by default.

Sync vs async
-------------

The resolver is **async** — it queries the DB for permission rows on
every call. The dispatcher's ``policy_gate`` is already awaited (the
dispatcher is fully async); promoting the gate from sync to async is
the backward-compatible change the ``_validate.py`` docstring
anticipated.

Pattern matching
----------------

``fnmatch.fnmatch(op_id, pattern)`` from the Python stdlib. Glob rules:
``*`` matches anything including ``/`` and ``.``, which lets
``"GET:/repos/*"`` match ``"GET:/repos/{owner}/{repo}/issues"`` and
``"vault.kv.*"`` match ``"vault.kv.read"``. Quoted in the module-level
``__all__`` so callers can import the function directly for testing.

References
----------

* G11.2-T3 task (#820).
* ``policy_gate`` caller: :mod:`meho_backplane.operations._validate`.
* Row model: :class:`~meho_backplane.db.models.AgentPermission`.
* Verdict enum: :class:`~meho_backplane.db.models.PermissionVerdict`.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection
from datetime import UTC, datetime
from fnmatch import fnmatch
from typing import Any

import structlog
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.models import AgentPermission, PermissionVerdict

__all__ = [
    "agent_grant_name",
    "matched_grant",
    "resolve_verdict",
]

_log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Safety-level helpers
# ---------------------------------------------------------------------------

#: Default verdict when no AgentPermission row matches, keyed by
#: safety_level value (#3980). ``safe`` → auto-execute; ``caution``,
#: ``dangerous`` and ``destructive`` → needs-approval: they wait for a
#: person's approval. Unknown safety_level falls back to deny (fail-closed).
_SAFETY_DEFAULT: dict[str, PermissionVerdict] = {
    "safe": PermissionVerdict.AUTO_EXECUTE,
    "caution": PermissionVerdict.NEEDS_APPROVAL,
    "dangerous": PermissionVerdict.NEEDS_APPROVAL,
    "destructive": PermissionVerdict.NEEDS_APPROVAL,
}

#: Hard upper-bound ceiling for each safety_level.  A permission row
#: carrying a verdict more permissive than the ceiling is tightened
#: to the ceiling value.  ``safe`` has no ceiling (any verdict is
#: valid -- the ``None`` sentinel is handled in ``_apply_ceiling``).
#: Every other level is capped at ``needs-approval`` in this resolver's
#: verdict (#3980). Whether an agent's ``caution`` or ``dangerous`` call
#: runs at once or waits is the policy's answer
#: (:func:`meho_backplane.policy.model.decide`): with the default policy
#: it waits for a person. ``destructive`` always waits for a person's
#: approval, after the preview check (#3197). Agents never approve.
_SAFETY_CEILING: dict[str, PermissionVerdict | None] = {
    "safe": None,
    "caution": PermissionVerdict.NEEDS_APPROVAL,
    "dangerous": PermissionVerdict.NEEDS_APPROVAL,
    "destructive": PermissionVerdict.NEEDS_APPROVAL,
}

# Verdict ordering: lower index = more permissive. Used to compare
# two verdicts and return the more restrictive one.
_VERDICT_ORDER: tuple[PermissionVerdict, ...] = (
    PermissionVerdict.AUTO_EXECUTE,
    PermissionVerdict.NEEDS_APPROVAL,
    PermissionVerdict.DENY,
)


def _more_restrictive(a: PermissionVerdict, b: PermissionVerdict) -> PermissionVerdict:
    """Return whichever of *a* / *b* is more restrictive (higher rank)."""
    return a if _VERDICT_ORDER.index(a) >= _VERDICT_ORDER.index(b) else b


def _apply_ceiling(
    verdict: PermissionVerdict,
    safety_level: str,
) -> PermissionVerdict:
    """Tighten *verdict* to the safety_level ceiling when needed.

    Returns *verdict* unchanged when the ceiling is ``None`` (safe ops
    have no ceiling) or when *verdict* is already at or above the
    ceiling's restrictiveness.
    """
    ceiling = _SAFETY_CEILING.get(safety_level)
    if ceiling is None:
        return verdict
    return _more_restrictive(verdict, ceiling)


def _role_ceiling(role: TenantRole) -> PermissionVerdict | None:
    """Return the verdict ceiling imposed by the operator's tenant role.

    ``TENANT_ADMIN`` and ``OPERATOR`` have no ceiling (they can reach any
    verdict their permission rows and the op-level ceiling allow).
    ``READ_ONLY`` is limited to ``needs-approval`` at most — they cannot
    auto-execute anything a permission row or safety_level would put
    above that threshold.

    Returns ``None`` meaning "no ceiling" for TENANT_ADMIN / OPERATOR.
    """
    if role == TenantRole.READ_ONLY:
        return PermissionVerdict.NEEDS_APPROVAL
    return None


# ---------------------------------------------------------------------------
# Pattern specificity
# ---------------------------------------------------------------------------


#: fnmatch glob metacharacters. The literal prefix that drives
#: specificity ends at the first occurrence of any of these — not just
#: ``*`` — so an over-matching pattern like ``"vault.k?.read"`` does not
#: masquerade as a full-length literal and out-rank a narrower grant.
_GLOB_METACHARS: frozenset[str] = frozenset("*?[")


def _pattern_specificity(pattern: str) -> int:
    """Return an integer specificity score for *pattern*.

    Higher score = more specific = takes priority over less-specific
    patterns. The score is the length of the literal prefix before the
    first glob metacharacter (``*``, ``?`` or ``[``):
    ``"vault.kv.read"`` (no wildcard) scores its full length;
    ``"vault.kv.*"`` scores 9 (``"vault.kv."``); ``"vault.k?.read"``
    scores 7 (``"vault.k"``); ``"*"`` scores 0.
    """
    for i, ch in enumerate(pattern):
        if ch in _GLOB_METACHARS:
            return i
    return len(pattern)


# ---------------------------------------------------------------------------
# DB query
# ---------------------------------------------------------------------------


async def _load_rows(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    principal_subs: Collection[str],
) -> list[AgentPermission]:
    """Load all AgentPermission rows for *(tenant_id, principal_sub ∈ subs)*.

    The DB index ``agent_permission_tenant_principal_idx`` makes this
    query fast.  Pattern matching and target scoping are done in
    Python after loading; the result set for a single principal is
    expected to be small (tens of rows, not thousands).

    *principal_subs* is a small set (#3795): an agent grant is keyed on the
    agent client's ``clientId`` (``agent:<name>``) at create time but the
    token's ``sub`` is the service-account UUID, so both identifiers are
    matched here. For every other principal the set is the single
    ``operator.sub``, preserving the original single-principal query.

    Expired time-bounded elevations (G11.2-T6 #819) are excluded here:
    a row with a non-null ``expires_at`` at or before *now* no longer
    grants, so the agent reverts to baseline **immediately at expiry**
    even before the grant-expiry sweeper deletes the row (the sweep is
    eventual; this filter makes the revert exact).
    """
    now = datetime.now(UTC)
    result = await session.execute(
        select(AgentPermission)
        .where(
            AgentPermission.tenant_id == tenant_id,
            AgentPermission.principal_sub.in_(principal_subs),
            or_(
                AgentPermission.expires_at.is_(None),
                AgentPermission.expires_at > now,
            ),
        )
        # Stable ORDER BY so logged row ordering is deterministic across
        # runs/DBs. Verdict selection itself does not depend on row order
        # (ties fold to the most-restrictive verdict), but a stable order
        # keeps the debug log reproducible.
        .order_by(AgentPermission.op_pattern, AgentPermission.target_scope)
    )
    return list(result.scalars().all())


def _grant_principal_subs(operator: Operator) -> set[str]:
    """Return the set of ``principal_sub`` values a grant may be keyed on.

    Always includes the token ``sub``. For an **agent** principal (#3795)
    it additionally includes the token's client identity
    (:attr:`Operator.client_id`, the ``agent:<name>`` clientId recovered
    from the ``azp`` / ``client_id`` claim) when present, because
    ``AgentGrantService`` keys a grant on that clientId while the agent
    token's ``sub`` is the service-account UUID. Matching on both aligns
    the enforce side with the create side.

    The clientId is added **only** for ``principal_kind == agent`` so a
    ``service`` principal (whose ``client_id`` is populated from the #3178
    username marker for the add-on-linkage seam) is unaffected — service
    principals are gated by ``ServicePrincipalGrant``, never this table.
    """
    subs = {operator.sub}
    if operator.principal_kind is PrincipalKind.AGENT and operator.client_id:
        subs.add(operator.client_id)
    return subs


def _pick_raw_verdict(
    matching: list[AgentPermission],
    safety_level: str,
) -> tuple[PermissionVerdict, str]:
    """Pick the raw (pre-ceiling) verdict from *matching* rows.

    Among matching rows, the most specific ``op_pattern`` wins. When
    several rows tie on specificity (e.g. two catch-all ``"*"`` grants with
    conflicting verdicts), fold to the **most restrictive** verdict —
    fail-closed, and deterministic regardless of row order. A duplicate key
    is prevented at the DB layer (``uq_agent_permission_grant``), but a
    genuine tie across *different* equally-specific patterns can still
    occur, so the tie-break must not depend on unordered ``select()`` order.
    When no row matches, fall back to the ``safety_level`` default.

    Returns ``(raw_verdict, source_string)``.
    """
    if not matching:
        return (
            _SAFETY_DEFAULT.get(safety_level, PermissionVerdict.DENY),
            f"safety_level default ({safety_level})",
        )
    top_specificity = max(_pattern_specificity(r.op_pattern) for r in matching)
    top_rows = [r for r in matching if _pattern_specificity(r.op_pattern) == top_specificity]
    raw_verdict = PermissionVerdict(top_rows[0].verdict)
    for r in top_rows[1:]:
        raw_verdict = _more_restrictive(raw_verdict, PermissionVerdict(r.verdict))
    patterns = ", ".join(sorted(r.op_pattern for r in top_rows))
    source = (
        f"permission row (pattern={top_rows[0].op_pattern!r})"
        if len(top_rows) == 1
        else f"most-restrictive of tied rows (patterns={patterns})"
    )
    return raw_verdict, source


# ---------------------------------------------------------------------------
# No grant at all (#6189)
# ---------------------------------------------------------------------------


def agent_grant_name(operator: Operator) -> str:
    """The name a grant for *operator* is keyed on: ``agent:<name>`` when known."""
    if operator.client_id and operator.client_id.startswith("agent:"):
        return operator.client_id
    return operator.sub


def _no_grant_refusal(*, operator: Operator, op_id: str) -> tuple[PermissionVerdict, str] | None:
    """Refuse an agent call that no grant matches.

    Returns a ``deny`` whose reason starts with ``agent_no_grant:``. Only
    agent logins are checked: for a person, a service account or a runner
    it returns ``None``, and the risk-level default applies.
    """
    if operator.principal_kind is not PrincipalKind.AGENT:
        return None
    agent = agent_grant_name(operator)
    reason = (
        f"agent_no_grant: agent {agent} has no grant that covers operation "
        f"{op_id!r}, and MEHO requires a grant for every agent call. "
        f"An admin adds a grant with `meho agent grant create --principal {agent} "
        "--op <pattern> --verdict <verdict>`, or in the console under Agents."
    )
    return PermissionVerdict.DENY, reason


# ---------------------------------------------------------------------------
# Main resolver
# ---------------------------------------------------------------------------


def _target_str(target_id: Any | None) -> str | None:
    """*target_id* (a UUID or an object with ``.id``) as a plain string, or ``None``."""
    if target_id is None:
        return None
    return str(getattr(target_id, "id", target_id))


async def _matching_rows(
    session: AsyncSession, *, operator: Operator, op_id: str, target_str: str | None
) -> tuple[list[AgentPermission], list[AgentPermission]]:
    """Load the grant rows of *operator*; return ``(all rows, the rows that match)``.

    Rows are matched on the token ``sub`` and, for an agent, its client
    identity (``agent:<name>``), the name a grant is keyed on (#3795). A
    row matches when its ``op_pattern`` matches *op_id* and its
    ``target_scope`` is empty, ``"*"`` or *target_str*.
    """
    rows = await _load_rows(session, operator.tenant_id, _grant_principal_subs(operator))
    matching = [
        row
        for row in rows
        if fnmatch(op_id, row.op_pattern)
        and (not row.target_scope or row.target_scope == "*" or target_str == row.target_scope)
    ]
    return rows, matching


async def matched_grant(
    *,
    session: AsyncSession,
    operator: Operator,
    op_id: str,
    target_id: Any | None,
) -> tuple[PermissionVerdict, str] | None:
    """The verdict of the agent grant that covers this call, before any ceiling.

    Returns ``(verdict, source)`` of the most specific matching row (ties
    fold to the strictest), or ``None`` when no row matches. It only reads:
    no ceiling, and no refusal of an agent with no grant. The caller applies
    those itself.
    """
    _, matching = await _matching_rows(
        session, operator=operator, op_id=op_id, target_str=_target_str(target_id)
    )
    if not matching:
        return None
    return _pick_raw_verdict(matching, "safe")


def _finalize_verdict(
    *,
    raw_verdict: PermissionVerdict,
    safety_level: str,
    role_ceil: PermissionVerdict | None,
    tenant_role: TenantRole,
    source: str,
) -> tuple[PermissionVerdict, str]:
    """Apply the safety_level + role ceilings and build the reason string.

    The op-requirement (safety_level) ceiling is applied first, then the
    operator's role ceiling; the final verdict is the most restrictive of
    the three. The reason names each tightening step so an agent can
    diagnose the refusal.
    """
    after_op_ceil = _apply_ceiling(raw_verdict, safety_level)

    if role_ceil is not None:
        final_verdict = _more_restrictive(after_op_ceil, role_ceil)
        ceil_applied = after_op_ceil != final_verdict
    else:
        final_verdict = after_op_ceil
        ceil_applied = False

    reason_parts = [f"verdict={final_verdict.value}", f"source={source}"]
    if after_op_ceil != raw_verdict:
        reason_parts.append(
            f"tightened by safety_level ceiling ({safety_level}→{after_op_ceil.value})"
        )
    if ceil_applied:
        reason_parts.append(
            f"tightened by role ceiling ({tenant_role.value}→{final_verdict.value})"
        )
    return final_verdict, "; ".join(reason_parts)


async def resolve_verdict(
    *,
    session: AsyncSession,
    operator: Operator,
    op_id: str,
    safety_level: str,
    target_id: Any | None,
) -> tuple[PermissionVerdict, str]:
    """Resolve the effective verdict for a single dispatch attempt.

    Parameters
    ----------
    session:
        Live async DB session (already in a transaction).
    operator:
        The resolved operator identity carrying ``sub``, ``tenant_id``,
        and ``tenant_role``.
    op_id:
        The canonical operation identifier (e.g. ``"GET:/repos/{owner}/{repo}/issues"``,
        ``"vault.kv.read"``).
    safety_level:
        The op's :attr:`~meho_backplane.db.models.EndpointDescriptor.safety_level`
        column value: one of ``"safe"``, ``"caution"``, ``"dangerous"``,
        ``"destructive"``.
    target_id:
        The dispatch target's identifier (UUID or any object with a
        ``.id`` attribute), or ``None`` when the op is target-agnostic.
        Used for target-scoped row matching.

    Returns
    -------
    tuple[PermissionVerdict, str]
        ``(verdict, reason_string)`` where *reason* is a short
        human/agent-readable explanation of *why* this verdict was
        reached.  Callers log + forward the reason to the structured
        error payload.
    """
    target_str = _target_str(target_id)

    # --- Gate 1: user role ceiling ------------------------------------
    role_ceil = _role_ceiling(operator.effective_tenant_role)

    # --- Gate 2: agent-permission rows --------------------------------
    rows, matching = await _matching_rows(
        session, operator=operator, op_id=op_id, target_str=target_str
    )

    # --- Gate 3: pick verdict -----------------------------------------
    if not matching:
        refusal = _no_grant_refusal(operator=operator, op_id=op_id)
        if refusal is not None:
            return refusal
    raw_verdict, source = _pick_raw_verdict(matching, safety_level)

    # Apply the safety_level + role ceilings and build the reason string.
    final_verdict, reason = _finalize_verdict(
        raw_verdict=raw_verdict,
        safety_level=safety_level,
        role_ceil=role_ceil,
        tenant_role=operator.effective_tenant_role,
        source=source,
    )

    _log.debug(
        "permission_resolved",
        operator_sub=operator.sub,
        tenant_id=str(operator.tenant_id),
        op_id=op_id,
        safety_level=safety_level,
        target_id=target_str,
        verdict=final_verdict.value,
        source=source,
        rows_loaded=len(rows),
        rows_matched=len(matching),
    )

    return final_verdict, reason
