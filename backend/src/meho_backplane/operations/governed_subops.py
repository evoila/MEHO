# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Governed-subop discovery registry + classification (#3349).

A composite fans out to child ops, and child gating consults the grant
plane on the **child** op id with no parent→child inheritance (by design —
``docs/architecture/operations-substrate.md``), so a service principal that
runs a composite unattended needs a standing grant for **each** governed
child op. Before #3349 an operator had to read the connector's
``_SUB_OPS_*`` / ``_VIM_SUB_OPS_*`` manifests in source to learn that child
set. This module is the supported alternative: a connector registers, per
composite op id, the child op ids it may dispatch (the manifest tuples,
referenced — never re-typed), and the operator reads them off a discovery
surface (``GET /api/v1/operations/governed-subops``).

It is deliberately connector-agnostic — it knows nothing about vmware; it
only holds op-id → child-op-id tuples a connector declared. Three parts:

* :func:`register_governed_subops` — the declaration seam a connector calls
  once per composite at registration time, passing its manifest tuple.
* :func:`declare_no_governed_subops` — the declaration of a composite
  that makes its change without a step that MEHO checks on its own. With
  :func:`composites_without_declared_steps`, a CI check makes sure every
  composite that changes something declares its steps one way or the
  other (#6285): the up-front step check of an agent call
  (:mod:`~meho_backplane.operations._preview_steps`) reads this list.
* :func:`classify_subop_grantability` — the per-child grantability verdict.
  It single-sources the delete-shaped classification through
  :mod:`meho_backplane.operations.service_grants` (the same rule
  ``ServicePrincipalGrantService.create`` refuses on), so a rollback / delete
  leg (e.g. a ``DELETE:/repos/{owner}/{repo}`` clean-up step) is flagged
  **un-grantable** on the discovery surface exactly as it would be refused at
  grant-create time — telling the operator up front that a partial failure of
  that composite will still require a human.

Two or more lists for one operation id
--------------------------------------

The rule:

    When two or more connectors declare steps for the same operation id,
    MEHO cannot tell which list a call runs, so it counts the stricter
    answer: the steps of every declared list count for the call, each step
    is checked on the connector of the call and on the connector its list
    names, and the higher level counts. A step is left off the card as
    'waits for its own approval' only when it waits on every connector it
    is checked on. A declaration that an operation has no steps counts only
    when no connector declared a list for that operation id; it never
    cancels a list.

On the same level, the check that waits on every call counts.

For each step, each connector gives its own answer with its own rule for a
missing row; the step counts as a write when either connector says write,
its level is the higher of the two, and it waits on every call when either
says so.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final, NamedTuple
from uuid import UUID

import structlog
from pydantic import BaseModel, ConfigDict

__all__ = [
    "GovernedSubop",
    "GovernedSubopSurface",
    "GovernedSubopsResponse",
    "SubopGrantability",
    "build_governed_subops_response",
    "classify_subop_grantability",
    "composites_without_declared_steps",
    "declare_no_governed_subops",
    "governed_subops_for",
    "register_governed_subops",
    "registered_governed_subop_surfaces",
    "reset_governed_subop_registry",
    "steps_declared",
]

_log = structlog.get_logger(__name__)


class GovernedSubopSurface(NamedTuple):
    """The governed child-op surface of one composite.

    Attributes
    ----------
    connector_id:
        The connector the composite dispatches against (``"gh-rest-3"``)
        — used to resolve each child's descriptor for a best-effort
        ``safety_level`` on the discovery surface.
    sub_op_ids:
        The child op ids the composite may dispatch, in declaration order,
        de-duplicated. Sourced verbatim from the connector's
        ``_SUB_OPS_*`` / ``_VIM_SUB_OPS_*`` manifests (rollback / delete legs
        included — they are governed dispatches too).
    """

    connector_id: str
    sub_op_ids: tuple[str, ...]


class SubopGrantability(NamedTuple):
    """One child op's grantability verdict for the discovery surface."""

    op_id: str
    grantable: bool
    ungrantable_reason: str | None


#: Every declared step list: by composite op id, then by the connector that
#: declared it, in the order of registration. Populated at connector
#: import/registration time. Two connectors can declare a list for the same
#: op id (for example two versions of one product): every list is kept, and
#: the module text says how they count.
_REGISTRY: Final[dict[str, dict[str, GovernedSubopSurface]]] = {}


def register_governed_subops(
    *,
    composite_op_id: str,
    connector_id: str,
    sub_op_ids: tuple[str, ...],
) -> None:
    """Register a composite's governed child-op surface for discovery.

    Idempotent per payload; a re-registration that changes the payload
    overwrites and logs (a copy-paste of a shared op_id constant surfaces in
    the structured log rather than silently shadowing). Empty ``sub_op_ids``
    registers nothing — a composite with no governed children has no grant
    set to discover.
    """
    if not sub_op_ids:
        return
    # De-duplicate while preserving first-seen order (a child op can appear in
    # both the REST and vim manifest halves of one composite).
    deduped = tuple(dict.fromkeys(sub_op_ids))
    surface = GovernedSubopSurface(connector_id=connector_id, sub_op_ids=deduped)
    lists = _REGISTRY.setdefault(composite_op_id, {})
    existing = lists.get(connector_id)
    if existing is not None and existing != surface:
        _log.warning(
            "governed_subop_surface_reregistered",
            composite_op_id=composite_op_id,
            connector_id=connector_id,
        )
    lists[connector_id] = surface


def governed_subops_for(composite_op_id: str) -> tuple[GovernedSubopSurface, ...]:
    """Every step list declared for *composite_op_id*, in the order of registration.

    ``()`` when no connector declared one. Each list keeps the connector
    that declared it. The module text says how two lists count.
    """
    return tuple(_REGISTRY.get(composite_op_id, {}).values())


def registered_governed_subop_surfaces() -> dict[str, tuple[GovernedSubopSurface, ...]]:
    """Return a snapshot copy of the whole registry: every list, keyed by composite op_id."""
    return {op_id: tuple(lists.values()) for op_id, lists in _REGISTRY.items()}


def reset_governed_subop_registry() -> None:
    """Clear the registry. Test seam only — never called in production."""
    _REGISTRY.clear()


#: Composites that declared they have no step MEHO checks on its own.
#: Filled at connector import. Not cleared by
#: :func:`reset_governed_subop_registry`: it is fixed by the code, and a
#: test that clears the step lists must not lose it.
_NO_STEPS: Final[set[str]] = set()


def declare_no_governed_subops(composite_op_ids: Iterable[str]) -> None:
    """Declare composites that make their change without a checked step.

    Such a composite does its work in calls on the connector's own
    session and never calls
    :func:`~meho_backplane.operations.composite.enforce_subop_policy`.
    MEHO checks policy once, for the whole call, so there is no step that
    can be refused half-way. Safe to call twice.
    """
    _NO_STEPS.update(composite_op_ids)


def composites_without_declared_steps(composite_op_ids: Iterable[str]) -> list[str]:
    """Return the composites in *composite_op_ids* that declared no steps, sorted.

    A composite declares its steps with :func:`register_governed_subops`,
    or declares that it has none with :func:`declare_no_governed_subops`.
    The CI check passes the composites that change something.
    """
    return sorted(
        op_id
        for op_id in set(composite_op_ids)
        if op_id not in _REGISTRY and op_id not in _NO_STEPS
    )


def steps_declared(composite_op_id: str) -> bool:
    """Say whether *composite_op_id* declared its steps, or declared it has none.

    The up-front step check of an agent call refuses a multi-step
    operation that changes something and declared neither (#6298).
    """
    return composite_op_id in _REGISTRY or composite_op_id in _NO_STEPS


def classify_subop_grantability(op_id: str) -> SubopGrantability:
    """Return whether *op_id* is grantable, and why not when it is not.

    Single-sources the delete-shaped classification through
    :func:`meho_backplane.operations.service_grants.delete_shaped_refusal_reason`
    — the exact rule ``ServicePrincipalGrantService.create`` refuses on — so
    an un-grantable rollback / delete leg is flagged on the discovery surface
    identically to how it would be refused at grant-create time. Op-id only
    here (no descriptor lookup): a name pattern of the built-in list
    (:data:`~meho_backplane.delete_names.STANDING_GRANT_DELETE_PATTERNS`)
    or a vendor delete
    action name such as ``POST:/VirtualMachine/{moId}/Destroy_Task`` (#4632).
    A child that reads, writes or makes a credential is never grantable
    either (:func:`~meho_backplane.operations.service_grants.credential_grant_reason`,
    by op id: a step has no stored row).
    The caller layers a best-effort descriptor ``safety_level`` on top.
    """
    from meho_backplane.delete_names import STANDING_GRANT_DELETE_PATTERNS
    from meho_backplane.operations.service_grants import (
        credential_grant_reason,
        delete_shaped_refusal_reason,
    )

    credential = credential_grant_reason(op_id)
    if credential is not None:
        return SubopGrantability(op_id=op_id, grantable=False, ungrantable_reason=credential)
    reason = delete_shaped_refusal_reason(op_id, STANDING_GRANT_DELETE_PATTERNS)
    return SubopGrantability(op_id=op_id, grantable=reason is None, ungrantable_reason=reason)


# ---------------------------------------------------------------------------
# Discovery-surface view (GET /api/v1/operations/governed-subops, #3349)
# ---------------------------------------------------------------------------


class GovernedSubop(BaseModel):
    """One governed child op of a composite (#3349).

    ``safety_level`` is best-effort — resolved from the child's descriptor
    when one is ingested for the connector, ``None`` for a code-shipped vim
    control-plane sub-op that carries no descriptor. ``grantable`` is
    ``False`` for a delete-shaped child (a rollback / delete leg): such a
    child can never carry a standing grant, so a partial failure of the
    composite still requires a human.
    """

    model_config = ConfigDict(frozen=True)

    op_id: str
    safety_level: str | None
    grantable: bool
    ungrantable_reason: str | None


class GovernedSubopsResponse(BaseModel):
    """Response for ``GET /api/v1/operations/governed-subops`` (#3349)."""

    model_config = ConfigDict(frozen=True)

    op_id: str
    connector_id: str
    governed_subops: list[GovernedSubop]


async def build_governed_subops_response(
    *,
    tenant_id: UUID,
    op_id: str,
    connector_id_override: str | None = None,
) -> GovernedSubopsResponse | None:
    """Build the discovery view for *op_id*, or ``None`` when none is registered.

    Enumerates the composite's governed child ops (from the registry, derived
    from the connector's manifests), classifying each: a best-effort
    ``safety_level`` from the child's descriptor (``None`` for a code-shipped
    vim sub-op with no descriptor) and a ``grantable`` flag from the
    delete-shaped classifier (an un-grantable rollback / delete leg carries
    its refusal reason). ``None`` when *op_id* has no registered child
    surface — the caller maps that to a 404. When more than one connector
    declared a list, every declared step is listed once.
    """
    from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id

    lists = governed_subops_for(op_id)
    if not lists:
        return None

    # Every declared list counts (the module text): each step once, in
    # the order of registration.
    child_op_ids = tuple(dict.fromkeys(step for surface in lists for step in surface.sub_op_ids))
    effective_connector_id = connector_id_override or lists[0].connector_id
    product, version, impl_id = parse_connector_id(effective_connector_id)

    subops: list[GovernedSubop] = []
    for child_op_id in child_op_ids:
        grantability = classify_subop_grantability(child_op_id)
        descriptor = await lookup_descriptor(
            tenant_id=tenant_id,
            product=product,
            version=version,
            impl_id=impl_id,
            op_id=child_op_id,
        )
        subops.append(
            GovernedSubop(
                op_id=child_op_id,
                safety_level=descriptor.safety_level if descriptor is not None else None,
                grantable=grantability.grantable,
                ungrantable_reason=grantability.ungrantable_reason,
            )
        )
    return GovernedSubopsResponse(
        op_id=op_id,
        connector_id=effective_connector_id,
        governed_subops=subops,
    )
