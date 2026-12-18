# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``/api/v1/targets`` — CRUD surface for the targets registry.

7 routes (G0.3-T3 / Task #254; extended by G9.1-T5 / G0.14-T4):

* ``GET  /api/v1/targets``                — list, keyset-paginated. ``operator`` role.
* ``GET  /api/v1/targets/discover``       — discover candidates. ``operator`` role.
* ``GET  /api/v1/targets/{name}``         — describe (name, alias or id). ``operator`` role.
* ``POST /api/v1/targets/{name}/probe``   — invoke connector probe. ``operator`` role.
* ``POST /api/v1/targets``                — create. ``tenant_admin`` role.
* ``PATCH /api/v1/targets/{name}``        — update (partial). ``tenant_admin`` role.
  On both, the Vault login role keys of ``extras`` (``vault_role``,
  ``vault_mount``) need ``platform_admin``; see
  :mod:`meho_backplane.targets.vault_login_extras`.
* ``DELETE /api/v1/targets/{name}``       — soft-delete. ``tenant_admin`` role.

The three writes (``POST``, ``PATCH``, ``DELETE``) are for people only.
A service or runner login with ``tenant_admin`` gets 403
``human_principal_required``; an agent login, capped at ``operator``, gets
403 ``insufficient_role``. A machine login registers, changes and removes
targets with the ``targets.register``, ``targets.update`` and
``targets.remove`` operations, which go through the approval check
(:mod:`meho_backplane.connectors.targets.ops`).

A person's write runs at once only in the web interface. A person's call
made with a token (the ``meho`` CLI, scripts) goes to the same typed
operation through the dispatcher and waits for approval: the route answers
202 with the approval request id (:mod:`meho_backplane.api.v1._wait_for_approval`).

All routes are tenant-scoped via ``operator.tenant_id`` extracted from the
JWT by :func:`~meho_backplane.middleware.verify_jwt_and_bind`. Cross-tenant
reads are impossible — the WHERE clause always includes ``tenant_id``.

Alias resolution
----------------

``GET``, ``PATCH``, ``POST .../probe`` and ``DELETE`` on ``/{name}`` pass the
caller-supplied value to :func:`resolve_route_target`. It calls
:func:`~meho_backplane.targets.resolver.resolve_target` (exact name → alias
element-equality → near-miss 404) and, when that finds nothing and the value
is a UUID, looks the target up by id. Callers can address a target by its
name, any of its aliases or its id and get the same result. Other callers of
``resolve_target`` (``call_operation`` and the rest) do not take an id.

Audit enrichment
----------------

Routes that call ``resolve_target`` get the resolved target's id bound
into structlog contextvars at the resolver's single exit point (an id
lookup in :func:`resolve_route_target` binds the same keys);
:class:`~meho_backplane.audit.AuditMiddleware` reads ``target_id`` via
:func:`~meho_backplane.audit._resolve_target_id` and writes it to
``audit_log.target_id``. ``create_target`` does not call
``resolve_target`` (it creates a row rather than looking one up), so
it binds ``target_id`` directly after ``session.add(t)``.

Probe route
-----------

The probe route delegates to the product's registered
:class:`~meho_backplane.connectors.base.Connector`. Per the 2026-05-14
amendment to Initiative #224 (G0.3-T1.5 / Task #477) the probe verb
calls :meth:`Connector.fingerprint` (returning
:class:`~meho_backplane.connectors.schemas.FingerprintResult`), persists
the result to ``targets.fingerprint`` (server-managed; never writeable
via PATCH), and returns the fingerprint to the caller. The G0.6
resolver (#388) reads the persisted column to pick a connector
implementation without re-probing the live target.

The route routes connector lookup through
:func:`~meho_backplane.connectors.resolver.resolve_connector_or_label`
— the same helper the dispatcher's connector-resolution step
(:func:`~meho_backplane.operations.dispatcher._resolve_connector_instance`)
uses. This closes the pre-G0.14 asymmetry where ``/probe`` consulted
the v1 :func:`~meho_backplane.connectors.registry.get_connector` lookup
while dispatch consulted v2's
:func:`~meho_backplane.connectors.resolve_connector`, producing
disagreeing yes/no answers for the same target (consumer feedback
signal 19 in consumer feedback — a target got 501
from ``/probe`` while ``POST /operations/call`` resolved the same
target's connector cleanly).

Resolver outcomes map to HTTP status as follows:

* **resolved** — fingerprint the target and return the
  :class:`FingerprintResult` (200, current behavior).
* **no_connector** — no registered impl matches the target's
  ``(product, version)``. 501 with the resolver's exception message
  in ``detail`` (which already names ``target.product`` and the
  absence of a versioned candidate).
* **ambiguous_connector** — two or more impls remain after the
  full tie-break ladder. 409 with the resolver's exception message
  in ``detail`` — the message already names the candidate set and
  the remediation step (set ``target.preferred_impl_id`` to one of
  them).

Neither error branch touches the DB row; any previously-cached
fingerprint survives. A connector that raises is caught at the route
boundary and converted to a structured **500** with the
``fingerprint_failed`` envelope (G0.15-T1 #1210); with the switch
``TARGETS_PROBE_REASON`` on, an error of the target gets a stored
``reachable=False`` result with a ``reason`` in place of the 500
(:func:`~meho_backplane.connectors._shared.fingerprint.fingerprint_or_unreachable`). The outer
``session.begin()`` in :func:`~meho_backplane.db.engine.get_session`
still rolls back on the structured raise (nothing has been flushed —
the ``t.fingerprint`` / ``t.updated_at`` writes only happen on the
success path), again leaving the row untouched. An error answer
therefore keeps the last stored probe result. The target must exist
for the probe to fire — a non-existent target returns 404 via
``resolve_target``.

DELETE + product PATCH (G0.14-T4 #1145)
----------------------------------------

The G0.14-T4 amendment closes the
*"misregistered target cannot be recovered"* hole the v0.6.0 dogfood
exercise surfaced (signal 6):

* **``DELETE /api/v1/targets/{name}``** soft-deletes the row by
  stamping ``deleted_at``; the row stays queryable from the
  ``audit_log.target_id`` soft-FK (audit is append-only per
  v0.1-spec §6) but is invisible to every dispatch path that goes
  through :func:`~meho_backplane.targets.resolver.resolve_target`.
  A cascade check counts ``graph_node.target_id`` references and
  defaults to **409 with the count + a `?force=true` hint** when
  the target is wired into the topology graph; ``?force=true``
  proceeds with the soft-delete anyway (the FK is
  ``ON DELETE SET NULL`` so the graph rows are safe). Active
  audit references are not counted in the cascade check — they
  exist for every authenticated request against the target by
  design and would always block the DELETE.
* **``PATCH /api/v1/targets/{name}``** now accepts ``product`` so
  an operator who misregisters ``product='kubernetes'`` (the real
  ``rke2-ops`` typo from the dogfood) can correct it to ``'k8s'``
  in-place instead of deleting and re-creating. The new value is
  validated at request time against the registered connector
  products; an unknown product yields a structured 422 listing the
  ``valid_products`` so an agent / CLI can branch on the
  diagnostic without re-parsing prose (T3 #1144 ships the same
  validator at POST time; the two share the resolver-product
  helper in :mod:`meho_backplane.connectors.registry`).

Both pair with each other: an operator can either correct the
``product`` in-place (PATCH) or delete the broken row and re-create
a fresh one (DELETE + POST). Either recovery path works; both
available is the strongest answer.
"""

from __future__ import annotations

import asyncio
import hashlib
import sys
import uuid
from datetime import UTC, datetime
from typing import Any, Final, NoReturn

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import event, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import object_session
from sqlalchemy.orm.attributes import flag_modified

from meho_backplane.api.v1._wait_for_approval import (
    AWAITING_APPROVAL_RESPONSES,
    dispatch_rest_write,
    runs_at_once,
)
from meho_backplane.auth.operator import Operator, TenantRole, is_human_principal
from meho_backplane.auth.rbac import ensure_human_principal, require_role
from meho_backplane.auth.store_errors import (
    log_store_error,
    logs_without_store_text,
    store_text_for_log,
)
from meho_backplane.connectors._shared.credential_backend import (
    SecretReadFailure,
    split_credential_ref,
)
from meho_backplane.connectors._shared.fingerprint import (
    CaughtSecretReadError,
    fingerprint_or_unreachable,
    secret_read_answer,
)
from meho_backplane.connectors._shared.gsm_creds import (
    ALLOWED_PROJECTS_SETTING,
    gsm_project_of,
    is_gsm_project_allowed,
)
from meho_backplane.connectors._shared.vault_creds import (
    DEFAULT_KV_MOUNT,
    TargetSecretForbiddenError,
    TargetSecretNotFoundError,
)
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import (
    all_connectors_v2,
    registered_product_tokens,
)
from meho_backplane.connectors.resolver import resolve_connector_or_label
from meho_backplane.connectors.schemas import AuthModel, CandidateHint, FingerprintResult
from meho_backplane.connectors.vault.target_auth import check_target_login_mount
from meho_backplane.connectors.vault.tenant_paths import is_derived_secret_ref, tenant_secret_ref
from meho_backplane.connectors.vault.tenant_scope import (
    effective_tenant_scope_template,
    is_plain_kv_path,
    rendered_tenant_prefix,
)
from meho_backplane.db.after_commit import clear_now_and_after_commit
from meho_backplane.db.engine import get_session
from meho_backplane.db.models import GraphNode
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.flight_recorder.config import invalidate_target_override_cache
from meho_backplane.operations._errors import connector_failure_text
from meho_backplane.operations._errors_target_secret import target_secret_error_detail
from meho_backplane.operations._handler_resolve import (
    forget_target_if_changed,
    forget_target_in_connectors,
    get_or_create_connector_instance,
)
from meho_backplane.operations.approval_resume_checks import TARGET_HASH_FIELDS, compute_target_hash
from meho_backplane.operations.live_read_gate import LiveReadDeniedError, ensure_live_read_allowed
from meho_backplane.settings import get_settings
from meho_backplane.targets.extras_changes import extras_change_keys, merge_extras_changes
from meho_backplane.targets.high_risk import (
    drop_lowering_if_moved,
    high_risk_view,
    lowering_address,
    mark_after_write,
    mark_meho_own,
)
from meho_backplane.targets.keycloak_realm_warnings import keycloak_realm_warnings
from meho_backplane.targets.required_extras import check_keycloak_managed_realm
from meho_backplane.targets.resolver import (
    TargetNotFoundError,
    resolve_target,
    resolve_target_by_id,
)
from meho_backplane.targets.schemas import (
    Target,
    TargetCreate,
    TargetListResponse,
    TargetUpdate,
    TargetWriteResult,
    project_target_to_summary,
)
from meho_backplane.targets.secret_field_map import (
    check_secret_field_map_sources,
    merge_secret_field_map,
)
from meho_backplane.targets.ssrf_guard import (
    TargetDestinationBlockedError,
    assert_public_destination,
)
from meho_backplane.targets.vault_login_extras import enforce_vault_login_extras_platform_admin

__all__ = [
    "PROBE_SETTINGS_CHANGED",
    "count_graph_node_refs",
    "finish_probe",
    "probe_and_store_fingerprint",
    "probe_facts",
    "resolve_route_target",
    "router",
    "soft_delete_target",
]

_log = structlog.get_logger(__name__)

router = APIRouter(prefix="/api/v1/targets", tags=["targets"])

#: Module-level Depends closures — required to satisfy ruff B008 (mutable
#: calls in default argument positions are disallowed). Pattern matches
#: :mod:`meho_backplane.api.v1.retrieve`.
_require_operator = Depends(require_role(TenantRole.OPERATOR))
_require_admin = Depends(require_role(TenantRole.TENANT_ADMIN))

#: The 403 text a machine login gets on a target write.
MACHINE_TARGET_WRITE_REMEDIATION: Final[str] = (
    "target writes on REST are for people. A machine login (agent, service "
    "or runner) registers a target with call_operation(connector_id="
    "'targets-registry-1.x', op_id='targets.register'), changes one with "
    "op_id='targets.update' and removes one with op_id='targets.remove'; "
    "MEHO checks each against the approval rules. A "
    "person changes a target in the operator console or with the meho CLI."
)


def _require_admin_person(operator: Operator = _require_admin) -> Operator:
    """The gate of ``POST``, ``PATCH`` and ``DELETE``: ``tenant_admin``, then a person.

    The role check runs first, so a login with a lower role (also an
    agent, whose role MEHO caps at ``operator``) gets ``insufficient_role``.
    A machine login with ``tenant_admin`` then gets 403
    ``human_principal_required``.
    """
    ensure_human_principal(operator, remediation=MACHINE_TARGET_WRITE_REMEDIATION)
    return operator


_require_admin_person_dep = Depends(_require_admin_person)

#: Canonical op id for the discover route's audit row + broadcast.
#: ``.discover`` is not one of the broadcast classifier's read/write
#: verb suffixes, so the explicit ``audit_op_class="read"`` override
#: this constant pairs with is load-bearing (mirrors the ``kb.show``
#: rationale in :mod:`meho_backplane.api.v1.kb`).
_DISCOVER_OP_ID = "targets.discover"

#: Canonical op id for the DELETE route's audit row. Mirrors the
#: ``meho_connector_edit_*`` audit precedent (``api/v1/connectors_ingest.py``)
#: and the ``conventions.delete`` shape so cross-tenant audit
#: queries (G8) can filter on ``audit_op_id LIKE 'targets.%'``
#: without a special case.
_DELETE_OP_ID: Final[str] = "targets.delete"

#: Cap on the exception-message length recorded in the
#: ``fingerprint_failed`` 500 detail (G0.15-T1 #1210). Mirrors
#: :data:`meho_backplane.operations._errors._EXC_MESSAGE_CAP` — a
#: misbehaving connector could embed a credential into a stringified
#: exception; 256 chars is enough for an operator to recognise the
#: failure shape while capping the leak surface.
_PROBE_EXC_MESSAGE_CAP: Final[int] = 256


def _connector_id_for(cls: type[Connector]) -> str:
    """Build the canonical ``connector_id`` string for a resolved connector.

    Matches the dispatcher's ``connector_id`` form (e.g. ``"k8s-1.x"``,
    ``"harbor-rest-2.x"``) — used in the ``fingerprint_failed`` 500
    envelope (G0.15-T1 #1210) and the structured log line so operator-
    facing diagnostics name the *specific* impl that failed, not just
    the product slug. Falls back to the bare product token when
    ``impl_id`` is empty (the v1-style unversioned shape preserved by
    the registry — see :class:`~meho_backplane.connectors.base.Connector`).
    """
    base = cls.impl_id or cls.product
    if cls.version:
        return f"{base}-{cls.version}"
    return base


def _build_fingerprint_failed_detail(
    *,
    exc: BaseException,
    cls: type[Connector],
    target_name: str,
) -> dict[str, str]:
    """Build the T11-compliant ``fingerprint_failed`` 500 detail.

    G0.15-T1 (#1210). Mirrors the dispatcher's ``_execute_and_audit``
    ``connector_error`` envelope (`operations._errors.result_connector_error`)
    at the route boundary so the probe surface and the dispatch surface
    agree on what a connector failure looks like. The detail follows
    the convention codified in ``docs/codebase/error-message-shape.md``
    (T11 #1141): a stable ``error`` code, the failing ``connector_id``
    + ``target_name``, the underlying ``exception_class`` /
    ``exception_message`` (redacted and capped, and a sentence MEHO wrote
    for a secret store error, as in ``connector_error``), and a ``docs``
    back-reference for the operator.

    The caller logs the failure. Only the store's part of it is logged
    here, by :func:`connector_failure_text`.
    """
    message = connector_failure_text(exc, op_id="targets.probe", cap=_PROBE_EXC_MESSAGE_CAP)
    return {
        "error": "fingerprint_failed",
        "connector_id": _connector_id_for(cls),
        "target_name": target_name,
        "exception_class": type(exc).__name__,
        "exception_message": message,
        "docs": "docs/codebase/error-message-shape.md",
    }


class SkippedConnector(BaseModel):
    """One connector that did not contribute candidates for a product.

    ``name`` is the connector implementation key (the ``impl_id`` from
    the v2 registry, or the class name for a v1-only registration).
    ``reason`` is a short human string — ``"no candidates"`` when the
    connector ran cleanly but inferred nothing, or the exception class
    + message when ``list_candidates`` raised (one bad connector must
    not fail the whole discover sweep).
    """

    model_config = ConfigDict(frozen=True)

    name: str
    reason: str


class TargetsDiscoverResult(BaseModel):
    """Aggregated discover output across every connector for a product.

    ``discovered`` is the merged candidate list from every connector
    registered for the requested product; ``skipped`` records the
    connectors that contributed nothing (clean-but-empty or errored).
    The verb never auto-creates ``targets`` rows — the operator reviews
    ``discovered`` and runs ``meho targets import`` (Initiative #363:
    one-shot auto-registration is not yet available).
    """

    model_config = ConfigDict(frozen=True)

    discovered: list[CandidateHint]
    skipped: list[SkippedConnector]


# G0.16-T6 review-iter-1 m1 (#1312). The ORM→TargetSummary projection
# was previously duplicated byte-for-byte on this module and on
# :mod:`meho_backplane.targets.resolver`; the duplication was the
# drift class that produced Finding D (list silently masking version
# / secret_ref / preferred_impl_id while detail returned them).
# Single canonical helper now lives at
# :func:`meho_backplane.targets.schemas.project_target_to_summary`;
# both sites import + call it directly.


def _build_unknown_product_detail(
    product: str,
    valid_products: list[str],
) -> dict[str, object]:
    """Build the T11-compliant ``unknown_product`` 422 detail.

    G0.14-T3 (#1144). Mirrors the ``/probe`` 501's diagnostic shape
    but moves it forward to the POST / PATCH validation boundary so
    the operator sees the actionable error at create time instead of
    after committing a permanent broken row. The detail follows the
    convention codified in ``docs/codebase/error-message-shape.md``
    (T11 #1141): a stable ``kind`` code, a ``message`` naming the
    offending value + remediation + a doc reference, and a machine-
    actionable ``valid_products`` list the client can branch on.

    Pure builder — no I/O, no logging. Called from both
    :func:`create_target` (POST) and (after T4 #1145 consolidation)
    :func:`update_target` (PATCH); the shared shape is what lets a
    CLI / agent handle the two surfaces identically.
    """
    return {
        "kind": "unknown_product",
        "product": product,
        "valid_products": valid_products,
        "message": (
            f"product={product!r} is not registered; "
            f"pick one of {valid_products!r} or register a "
            f"connector for it before retrying. "
            f"See docs/codebase/error-message-shape.md for "
            f"the convention."
        ),
    }


def _canonicalise_and_validate_product(supplied: str) -> str:
    """Validate ``supplied`` against the registered product tokens or raise 422.

    G0.18-T2 (#1355); G0.27 / T3 (#1817). Shared enum-validation step for
    the POST / PATCH write surfaces. Every shipped connector now registers
    under the short, dispatch-canonical product token the connector
    listing emits (the VCF family realigned by #1814 / Initiative #1810,
    vRLI by #1798), so a token copied out of ``meho connector list``
    validates directly — the ``PRODUCT_ALIASES`` / ``canonical_product_token``
    write-time alias bridge that once normalised the lone ``"sddc"`` ->
    ``"sddc-manager"`` split was retired by #1817 and the function no
    longer canonicalises; it validates the supplied token as-is.

    The 422 detail names the supplied token so the operator's error
    message shows what they actually typed, matching the T11 contract that
    ``unknown_product.product`` echoes the user's input. The validator's
    "valid set" is the registered-token set (``valid_products``, exposed
    on Swagger via the same source-of-truth helper).

    The validator is skipped when the registry is empty — that state
    means "no connectors imported" (test isolation, or a deploy
    booted before :func:`_eager_import_connectors` ran). In
    production the lifespan populates the registry before the first
    request arrives.

    Returns the validated token unchanged (the caller stores it).
    """
    valid_products = sorted(registered_product_tokens())
    if valid_products and supplied not in valid_products:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=_build_unknown_product_detail(supplied, valid_products),
        )
    return supplied


def _to_full(t: TargetORM) -> Target:
    high_risk, high_risk_source = high_risk_view(t)
    return Target(
        id=t.id,
        tenant_id=t.tenant_id,
        name=t.name,
        aliases=tuple(t.aliases),
        product=t.product,
        version=t.version,
        host=t.host,
        port=t.port,
        fqdn=t.fqdn,
        secret_ref=t.secret_ref,
        secret_ref_derived=is_derived_secret_ref(
            t.secret_ref, tenant_id=t.tenant_id, target_name=t.name
        ),
        auth_model=AuthModel(t.auth_model),
        vpn_required=t.vpn_required,
        verify_tls=t.verify_tls,
        tls_ca_pin=t.tls_ca_pin,
        tls_server_name=t.tls_server_name,
        secret_field_map=t.secret_field_map or {},
        extras=t.extras,
        notes=t.notes,
        fingerprint=t.fingerprint,
        preferred_impl_id=t.preferred_impl_id,
        flight_recorder_capture=t.flight_recorder_capture,
        high_risk=high_risk,
        high_risk_source=high_risk_source,
        created_at=t.created_at,
        updated_at=t.updated_at,
        deleted_at=t.deleted_at,
    )


_NO_TARGET_BY_ID_MESSAGE: Final[str] = "No target has this name, alias or id."


async def resolve_route_target(
    session: AsyncSession, tenant_id: uuid.UUID, value: str
) -> TargetORM:
    """Find one target for the describe, update, probe and delete routes.

    Order: exact name, then alias (both through :func:`resolve_target`),
    then id. The id step runs only when the name and alias steps found
    nothing and *value* is a valid UUID, so a target named like a UUID
    is still found by its name first. The id step loads only a live
    target of *tenant_id*: the id of another tenant's target, or of a
    deleted one, gives the same 404 as an unknown name.

    :func:`resolve_target_by_id` does not bind ``target_id`` /
    ``target_name`` for the audit row, so this helper binds them the
    same way :func:`resolve_target` does. Other callers of
    :func:`resolve_target` (``call_operation`` and the rest) keep the
    name-or-alias-only lookup.
    """
    try:
        return await resolve_target(session, tenant_id, value)
    except TargetNotFoundError as not_found:
        try:
            target_id = uuid.UUID(value)
        except ValueError:
            raise not_found from None
        t = await resolve_target_by_id(session, tenant_id, target_id)
        if t is None:
            raise TargetNotFoundError(
                value, not_found.matches, message=_NO_TARGET_BY_ID_MESSAGE
            ) from None
    structlog.contextvars.bind_contextvars(target_id=str(t.id), target_name=t.name)
    _log.info("target_resolved_by_id", target_id=str(t.id), name=t.name)
    return t


#: The 409 answer of a probe whose target changed while MEHO probed it.
PROBE_SETTINGS_CHANGED: Final[str] = (
    "The target changed while MEHO probed it. Nothing was stored. Probe the target again."
)

#: The fields that pick the connector of a probe, beside the product.
_PROBE_CONNECTOR_FIELDS: Final[tuple[str, ...]] = ("preferred_impl_id", "version")


def probe_facts(target: TargetORM) -> tuple[str, tuple[Any, ...]]:
    """The settings hash an approval request stores, the :data:`_PROBE_CONNECTOR_FIELDS`,
    the stored detected product and version, and ``connection_changed_at``.
    """
    settings = compute_target_hash({field: getattr(target, field) for field in TARGET_HASH_FIELDS})
    found = target.fingerprint if isinstance(target.fingerprint, dict) else {}
    picks = tuple(getattr(target, field) for field in _PROBE_CONNECTOR_FIELDS)
    changed = utc_moment(target.connection_changed_at)
    return settings, (*picks, found.get("product"), found.get("version"), changed)


def utc_moment(moment: datetime | None) -> datetime | None:
    """*moment* in UTC with no zone; a time with no zone counts as UTC already."""
    utc = moment.astimezone(UTC) if moment is not None and moment.tzinfo else moment
    return None if utc is None else utc.replace(tzinfo=None)


async def _raise_if_not_seen(
    session: AsyncSession, target: TargetORM, operator: Operator, asked_as: str
) -> None:
    """Raise the answer of a new lookup of *asked_as* when *target*, read again, is not in view."""
    # Imported here: the targets connector package imports this module.
    from meho_backplane.connectors.targets.probe import gone_target_answer

    if await resolve_target_by_id(session, target.tenant_id, target.id, for_update=True) is None:
        raise await gone_target_answer(operator, asked_as) from None


async def finish_probe(
    session: AsyncSession,
    target: TargetORM,
    facts: tuple[str, tuple[Any, ...]],
    fp: FingerprintResult,
    *,
    operator: Operator,
    asked_as: str,
) -> None:
    """End a probe of *target*: store *fp* on it, or store nothing and raise the one answer.

    Every probe ends here: the REST route, the ``targets.probe`` operation,
    the console connection check and the console re-probe. *facts* are the
    :func:`probe_facts` read before the probe; *asked_as* is the name, alias
    or id the caller typed. In this order:

    1. The target is read again under a row lock, through the bound view of
       the caller. A target that is gone or outside the view gets the answer
       of a new lookup of *asked_as*, as a first call with it gets, also
       when it changed too. The audit row then names no target.
    2. A target in the view whose facts changed gets the 409
       :data:`PROBE_SETTINGS_CHANGED`.
    """
    # Imported here: the targets connector package imports this module.
    from meho_backplane.connectors.targets.probe import gone_target_answer

    locked = await resolve_target_by_id(session, target.tenant_id, target.id, for_update=True)
    if locked is None:
        raise await gone_target_answer(operator, asked_as)
    if probe_facts(locked) != facts:
        raise HTTPException(status_code=409, detail=PROBE_SETTINGS_CHANGED)
    # A JSON-safe dict for the JSON column; ``updated_at`` moves as with every write.
    locked.fingerprint = fp.model_dump(mode="json")
    locked.updated_at = datetime.now(UTC)
    await session.flush()


def _bind_tls_audit(
    *,
    target_id: uuid.UUID,
    name: str,
    tenant_id: uuid.UUID,
    before: bool,
    after: bool,
) -> None:
    """Record a ``verify_tls`` change on the request's audit row + log a WARN.

    T1 (#1780). Setting a target's TLS verification off (or toggling it
    at all) is a security-relevant config change that must leave a
    durable, queryable trail. Both write routes call this after applying
    the change:

    * ``create_target`` -- only when the new target lands with
      ``verify_tls=False`` (``before=True``, the secure default the
      column would otherwise carry).
    * ``update_target`` -- whenever the PATCH body sent ``verify_tls``,
      with the real before/after transition.

    The ``audit_*`` prefix is load-bearing:
    :func:`~meho_backplane.audit._resolve_audit_payload` reads every
    ``audit_*`` contextvar at audit-write time, strips the prefix, and
    merges the result into ``audit_log.payload`` -- so the bound keys
    land as ``tls_verification_disabled`` / ``target_id`` /
    ``verify_tls_before`` / ``verify_tls_after`` in the payload. The
    payload ``target_id`` is intentionally distinct from the bare
    ``target_id`` contextvar the middleware reads into the
    ``audit_log.target_id`` **column** (the soft-FK
    :func:`~meho_backplane.audit._resolve_target_id` consults) -- both
    coexist. ``tls_verification_disabled`` tracks the *resulting* state
    (``after is False``) so an audit query for disabled-TLS targets
    keys off a single boolean.

    The WARN log mirrors the payload so the same signal is visible in
    the structured log stream without a DB query.
    """
    structlog.contextvars.bind_contextvars(
        audit_tls_verification_disabled=(after is False),
        audit_target_id=str(target_id),
        audit_verify_tls_before=before,
        audit_verify_tls_after=after,
    )
    _log.warning(
        "target_tls_verification_changed",
        target_id=str(target_id),
        name=name,
        tenant_id=str(tenant_id),
        verify_tls_before=before,
        verify_tls_after=after,
        tls_verification_disabled=(after is False),
    )


def _bind_extras_changes_audit(changes: dict[str, Any]) -> None:
    """Name the extras keys a change sets and removes on the audit row.

    Only key names are recorded, never values. The ``audit_*`` prefix works as
    in :func:`_bind_tls_audit`.
    """
    structlog.contextvars.bind_contextvars(
        **{f"audit_{key}": names for key, names in extras_change_keys(changes).items()}
    )


def _ca_pin_digest(pem: str | None) -> str | None:
    """Return a short SHA-256 hex digest of *pem*, or ``None`` when unset.

    The audit trail records *which* CA was pinned without storing the PEM
    body in the ``audit_log`` payload (the full certificate is neither a
    secret nor a useful audit field; a stable digest is the queryable
    identity -- "the pin changed from X to Y"). The same digest seeds the
    client-pool cache key in
    :meth:`~meho_backplane.connectors.adapters.http.HttpConnector.extra_cache_dimensions`,
    so the audit log and the pool agree on what counts as "a different
    pin".
    """
    if pem is None:
        return None
    return hashlib.sha256(pem.encode("utf-8")).hexdigest()[:16]


def _bind_ca_pin_audit(
    *,
    target_id: uuid.UUID,
    name: str,
    tenant_id: uuid.UUID,
    before: str | None,
    after: str | None,
) -> None:
    """Record a ``tls_ca_pin`` set / change / clear on the audit row + WARN.

    T5 (#1784). Pinning (or re-pinning / un-pinning) a target's trusted CA
    changes *what the connector trusts on the wire*, so -- like the
    ``verify_tls`` toggle (:func:`_bind_tls_audit`) -- it must leave a
    durable, queryable trail rather than a silent config write. Both write
    routes call this whenever the persisted pin actually changed:

    * ``create_target`` -- when a target lands with a non-null pin.
    * ``update_target`` -- when the PATCH body sent ``tls_ca_pin`` and the
      value differs from the persisted one (set, rotate, or clear).

    The ``audit_*`` prefix folds the keys into this request's
    ``audit_log.payload``. The PEM body is **not** bound -- only the short
    :func:`_ca_pin_digest` of before/after and a ``tls_ca_pinned`` boolean
    tracking the resulting state -- so the audit row stays small and an
    operator can query "which targets have a CA pinned" off one boolean
    and "did the pin change" off the digest pair.

    The before/after digests are coerced to the empty string when there is
    no pin (rather than ``None``), because
    :func:`~meho_backplane.audit._resolve_audit_payload` **drops** ``None``
    contextvars from the persisted payload -- so a ``None`` "before" on a
    fresh-set, or a ``None`` "after" on a clear, would silently vanish from
    the audit row, defeating the never-silent goal. ``""`` is the explicit
    "unpinned" marker, and the ``tls_ca_pinned`` boolean is the primary
    queryable signal regardless.
    """
    before_digest = _ca_pin_digest(before) or ""
    after_digest = _ca_pin_digest(after) or ""
    structlog.contextvars.bind_contextvars(
        audit_tls_ca_pinned=(after is not None),
        audit_target_id=str(target_id),
        audit_tls_ca_pin_before=before_digest,
        audit_tls_ca_pin_after=after_digest,
    )
    _log.warning(
        "target_tls_ca_pin_changed",
        target_id=str(target_id),
        name=name,
        tenant_id=str(tenant_id),
        tls_ca_pin_before=before_digest,
        tls_ca_pin_after=after_digest,
        tls_ca_pinned=(after is not None),
    )


def _enforce_merged_tls_trust_exclusion(t: TargetORM, updates: dict[str, Any]) -> None:
    """Run :func:`_enforce_tls_trust_exclusion` on the stored row with the sent fields.

    *updates* holds only the sent fields (``exclude_unset``), so a field not
    sent keeps the value of *t*.
    """
    _enforce_tls_trust_exclusion(
        updates.get("tls_ca_pin", t.tls_ca_pin), updates.get("verify_tls", t.verify_tls)
    )


#: The 422 text of a CA-pin sent with ``verify_tls=false``. It is fixed text.
TLS_PIN_EXCLUSION_DETAIL = (
    "tls_ca_pin and verify_tls=false are mutually exclusive: a "
    "CA-pin already reaches a self-signed / internal-CA endpoint "
    "securely (verification stays on against the pinned CA), so "
    "disabling verification as well is contradictory. Clear one "
    "of the two."
)


def _enforce_tls_trust_exclusion(ca_pin: str | None, verify_tls: bool) -> None:
    """Reject the contradictory ``tls_ca_pin`` + ``verify_tls=false`` combo.

    T5 (#1784). A CA-pin is the *secure* way to reach a self-signed /
    internal-CA endpoint (verification stays on against the pinned CA), so
    pairing it with ``verify_tls=false`` (verification off) is an operator
    error -- the insecure flag would silently win at dispatch and throw
    away the pin's protection. Called by both write routes with the
    *effective* (merged) post-write values, since the schema-level
    validator only sees one request body and can't reason about the
    persisted row. Raises a structured 422; a no-op otherwise.
    """
    if ca_pin is not None and verify_tls is False:
        raise HTTPException(status_code=422, detail=TLS_PIN_EXCLUSION_DETAIL)


def _audit_target_tls_writes(
    *,
    t: TargetORM,
    tenant_id: uuid.UUID,
    verify_tls_changed: bool,
    verify_tls_before: bool,
    ca_pin_changed: bool,
    ca_pin_before: str | None,
) -> None:
    """Fold any ``verify_tls`` / ``tls_ca_pin`` change into the audit row.

    Shared by ``create_target`` and ``update_target`` (T1 #1780 / T5
    #1784): security-relevant TLS-trust changes must leave a durable,
    queryable trail rather than a silent config write. The caller decides
    *whether* each field changed (create: "landed non-default"; update:
    "sent and differs from the persisted value") and passes the
    pre-change values; this helper binds the matching ``audit_*``
    contextvars (which :class:`~meho_backplane.audit.AuditMiddleware` folds
    into the payload) + emits the WARN, gated so an unchanged field binds
    nothing -- no audit noise on the common path.
    """
    if verify_tls_changed:
        _bind_tls_audit(
            target_id=t.id,
            name=t.name,
            tenant_id=tenant_id,
            before=verify_tls_before,
            after=t.verify_tls,
        )
    if ca_pin_changed:
        _bind_ca_pin_audit(
            target_id=t.id,
            name=t.name,
            tenant_id=tenant_id,
            before=ca_pin_before,
            after=t.tls_ca_pin,
        )


def _fr_capture_audit_value(value: bool | None) -> str:
    """Render the tri-state capture override for the audit payload (#3272).

    ``None`` (inherit) becomes the ``"inherit"`` sentinel rather than being
    left as ``None`` -- :func:`~meho_backplane.audit._resolve_audit_payload`
    drops ``None`` contextvars, so a clear-to-inherit transition would
    otherwise silently vanish from the ``audit_log`` payload (the same reason
    the CA-pin audit coerces its "unpinned" state to ``""``).
    """
    if value is None:
        return "inherit"
    return "on" if value else "off"


def _audit_flight_recorder_capture_write(
    t: TargetORM,
    *,
    tenant_id: uuid.UUID,
    before: bool | None,
) -> None:
    """Record a per-target flight-recorder capture-override change (#3272).

    Governance-relevant config write, so it must leave a durable, queryable
    trail rather than a silent column update -- the same never-silent posture
    as the ``verify_tls`` / ``tls_ca_pin`` audits. Reads the post-write value
    off *t* (``t.flight_recorder_capture``), folds the tri-state before/after
    into this request's ``audit_log`` payload (via ``audit_*`` contextvars the
    :class:`~meho_backplane.audit.AuditMiddleware` reads) + a WARN, and evicts
    the resolver's per-target cache, now and after the commit, so the flip
    takes effect on the next dispatch. Called by ``create_target`` (a non-inherit initial value) and
    ``update_target`` (the override sent AND changed).
    """
    after = t.flight_recorder_capture
    structlog.contextvars.bind_contextvars(
        audit_flight_recorder_capture_changed=True,
        audit_target_id=str(t.id),
        audit_flight_recorder_capture_before=_fr_capture_audit_value(before),
        audit_flight_recorder_capture_after=_fr_capture_audit_value(after),
    )
    _log.warning(
        "target_flight_recorder_capture_changed",
        target_id=str(t.id),
        name=t.name,
        tenant_id=str(tenant_id),
        flight_recorder_capture_before=_fr_capture_audit_value(before),
        flight_recorder_capture_after=_fr_capture_audit_value(after),
    )
    # Evict the resolver's per-target override cache so the change is visible on
    # the next dispatch instead of waiting out the 60s TTL: now, and again after
    # the request's session commits, so a read between the two cannot keep the
    # old override. Harmless no-op on a freshly-created target id (not yet cached).
    target_id = t.id
    clear_now_and_after_commit(
        object_session(t), lambda: invalidate_target_override_cache(target_id)
    )


def _registered_products() -> set[str]:
    """Return the set of products advertised by registered connector classes.

    Read from the v2 registry snapshot (which subsumes v1 entries
    as ``(product, "", "")``) and dropped of empty-string entries so
    only meaningful product slugs surface. The set drives the
    ``product``-on-PATCH validator and matches the resolver's notion
    of "valid product" at probe / dispatch time so a PATCH that
    passes here does not surprise the operator with a 501 on the
    next probe.

    Inline at the PATCH site rather than imported from a sibling
    helper because T3 #1144 (which ships the same enum at POST time)
    has not yet merged at the time of writing; the two sites will
    consolidate against a shared helper once both land (see PR
    description on #1145).

    TODO: consolidate with sibling PR #1166's
    ``registered_product_tokens()`` helper in
    ``connectors/registry.py`` once it merges — scheduled for a
    Wave 5 follow-up so the duplication does not race the parallel
    PRs.
    """
    return {product for (product, _version, _impl_id) in all_connectors_v2() if product}


def _registered_impl_ids(product: str) -> set[str]:
    """Return the impl_ids advertised by connectors registered for *product*.

    G0.15-T6 (#1215). The v0.7.0 dogfood (RDC #753, signal 6) caught a
    UX foot-gun where PATCH accepted any string for ``preferred_impl_id``
    and the resolver silently ignored unknown values (the override is
    consulted only as step 3 of the tie-break ladder, and zero matches
    means the override never fires). The operator believed they had
    pinned an implementation but every dispatch continued resolving via
    the tie-break ladder's earlier steps. This validator runs at
    create / update time and rejects an unknown impl_id with a
    structured 422 so the operator gets the same actionable diagnostic
    at write time that the resolver would give if it surfaced the
    silent-ignore.

    G0.16-T6 review-iter-1 B1 (#1312). The set is **product-scoped**.
    A global allowlist (the pre-B1 shape) accepted any impl_id
    registered for *any* product, so a ``k8s`` target could pass
    validation with ``preferred_impl_id="harbor-rest-2.x"`` and the
    resolver would silently ignore it at dispatch time -- the exact
    foot-gun G0.15-T6 (#1215) was created to close. The filter is
    consulted at both POST (``body.product``) and PATCH (the
    effective patched product, post-update) so the validator and the
    resolver see the same impl set for the same target.

    Read from the v2 registry snapshot (which subsumes v1 entries as
    ``(product, "", "")``); the empty-string placeholder is excluded
    because a bare ``""`` impl_id has no addressable meaning at the
    PATCH surface (an operator setting ``preferred_impl_id=""`` is
    equivalent to clearing the override, and we model that via
    ``None``, not the empty string). Returned as a fresh ``set`` so
    callers can mutate / sort without affecting the underlying
    registry.

    G0.16-T6 Finding C (#1312). The set includes BOTH the base
    ``impl_id`` (``"harbor-rest"``) AND the versioned form
    ``"{impl_id}-{version}"`` (``"harbor-rest-2.x"``) for every triple
    with a non-empty ``version``. The versioned form is the canonical
    shape per ``docs/codebase/api-shape-conventions.md`` §3 because
    it's more specific (disambiguates when multiple connector versions
    ship in one release) and it matches the ``connector_id`` string
    the dispatcher's ``parse_connector_id`` round-trips through. The
    base form stays accepted so existing operators / fixtures that
    pin ``preferred_impl_id="harbor-rest"`` aren't broken. The resolver
    (:func:`meho_backplane.connectors.resolver._run_tie_break_ladder`)
    normalizes both forms to the base ``impl_id`` before matching
    candidates, so picking either form selects the same connector
    when only one version is registered.
    """
    scoped = [
        (reg_product, version, impl_id)
        for (reg_product, version, impl_id) in all_connectors_v2()
        if reg_product == product
    ]
    base_ids = {impl_id for (_p, _version, impl_id) in scoped if impl_id}
    versioned_ids = {
        f"{impl_id}-{version}" for (_p, version, impl_id) in scoped if impl_id and version
    }
    return base_ids | versioned_ids


def _build_unknown_preferred_impl_detail(
    preferred_impl_id: str,
    valid_impl_ids: list[str],
) -> dict[str, object]:
    """Build the structured 422 detail for an unknown ``preferred_impl_id``.

    Mirrors :func:`_build_unknown_product_detail` and the convention in
    ``docs/codebase/error-message-shape.md`` -- a snake_case ``kind``
    discriminator, the offending value, a machine-actionable list of
    valid alternatives, and a human-readable ``message`` carrying the
    remediation step. The 422 status (vs 404) matches the rest of the
    targets surface: a body field carried a value the server cannot
    honour, so the request was unprocessable.

    G0.16-T6 Finding C (#1312). ``valid_impl_ids`` carries BOTH the
    base ``impl_id`` and the canonical versioned
    ``"{impl_id}-{version}"`` form per
    ``docs/codebase/api-shape-conventions.md`` §3, so an operator
    typing either shape gets the same actionable diagnostic listing
    both alternatives.
    """
    return {
        "kind": "unknown_preferred_impl_id",
        "preferred_impl_id": preferred_impl_id,
        "valid_impl_ids": valid_impl_ids,
        "message": (
            f"preferred_impl_id={preferred_impl_id!r} is not registered; "
            f"pick one of {valid_impl_ids!r} or register a connector for "
            f"it before retrying. The canonical form is versioned "
            f"(e.g. 'harbor-rest-2.x'); the base form ('harbor-rest') stays "
            f"accepted for backward compatibility. The resolver silently "
            f"ignores unknown impl_id overrides; this 422 surfaces the "
            f"foot-gun at write time. See "
            f"docs/codebase/error-message-shape.md for the convention "
            f"and docs/codebase/api-shape-conventions.md §3 for the "
            f"versioned-vs-base impl-id discipline."
        ),
    }


def _validate_preferred_impl_id(preferred_impl_id: str | None, product: str) -> None:
    """Reject a ``preferred_impl_id`` not registered for ``product`` with a 422.

    G0.15-T6 (#1215). Surfaces the resolver-silently-ignores-unknown-id
    foot-gun at write time. ``None`` is the absent / cleared state and is
    always valid; a non-``None`` value must match an impl_id registered in
    the v2 connector registry **for the target's product** (G0.16-T6
    review-iter-1 B1 #1312 -- a cross-product allowlist let a ``k8s``
    target pin ``harbor-rest-2.x`` and the resolver would silently ignore
    it at dispatch). ``valid_impl_ids`` is empty when no connector is
    registered for the product (test isolation / pre-lifespan state, or a
    not-yet-registered product); validation is skipped in that case for
    parity with the ``product`` validator -- the operator already saw a
    structured 422 from the product check if their product is unknown.

    Shared by ``create_target`` and ``update_target`` so the two write
    paths cannot drift on the impl-id contract. Callers pass the
    validated product token (the registered, dispatch-canonical spelling)
    so the impl set is resolved under the spelling the registry keys on.
    """
    if preferred_impl_id is None:
        return
    valid_impl_ids = sorted(_registered_impl_ids(product))
    if valid_impl_ids and preferred_impl_id not in valid_impl_ids:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=_build_unknown_preferred_impl_detail(preferred_impl_id, valid_impl_ids),
        )


def _require_keycloak_managed_realm(
    product: str, extras: Any, name: str, *, quote_value: bool = True
) -> None:
    """Reject a Keycloak target that names no managed realm, with a 422.

    Runs on create and on update, on the target as it will be after the
    write. See :mod:`meho_backplane.targets.required_extras`.
    """
    try:
        check_keycloak_managed_realm(product, extras, name, quote_value=quote_value)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc


def _require_plain_vault_login_mount(product: str, extras: Any) -> None:
    """Reject a Vault target whose login mount is not a plain mount path, with a 422.

    Runs on create and on update, on the target as it will be after the
    write. See :func:`~meho_backplane.connectors.vault.target_auth.check_target_login_mount`.
    """
    try:
        check_target_login_mount(product, extras)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc


def _with_warnings(target: Target) -> TargetWriteResult:
    """Add the warnings of a risky but allowed setting to a create or update answer."""
    warnings = keycloak_realm_warnings(target.product, target.extras)
    return TargetWriteResult.model_validate({**target.model_dump(), "warnings": warnings})


def _apply_product_patch(updates: dict[str, Any], current_product: str) -> str:
    """Validate a PATCH's ``product`` field; return the effective product.

    G0.14-T4 (#1145) / G0.18-T2 (#1355) / G0.27 / T3 (#1817). The PATCH
    ``product`` handling for ``update_target``, extracted so the handler
    stays under the function-size budget. Two steps:

    1. Reject ``{"product": null}`` with a T11-compliant ``invalid_null``
       422. ``Field(default=None)`` on ``TargetUpdate.product`` is the
       absent-marker for "client did not send this field"; without this
       guard the ``setattr`` loop would assign ``None`` to the NOT NULL
       column and surface an opaque 500.
    2. Validate against the registered products **only when the value
       actually changes** -- a same-value PATCH short-circuits (pinned by
       ``test_patch_product_same_value_passes_without_validator``). The
       supplied token is stored as-is: every connector now registers under
       the short, dispatch-canonical token the listing emits, so the
       write-time alias bridge was retired by #1817 and there is nothing
       to normalise.

    Returns the effective product for the post-update row -- the supplied
    token when the PATCH changes ``product``, else the row's current
    product -- which scopes the ``preferred_impl_id`` validator.
    """
    if "product" in updates and updates["product"] is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "kind": "invalid_null",
                "field": "product",
                "message": (
                    "product cannot be null; targets.product is NOT NULL. "
                    "Omit the field to leave it unchanged, or pass a "
                    "valid product token instead. "
                    "See docs/codebase/error-message-shape.md for the "
                    "convention."
                ),
            },
        )
    new_product = updates.get("product")
    if new_product is not None and new_product != current_product:
        # new_product is the operator's literal input; the validator
        # echoes it in the 422 detail and (post-#1817) stores it as-is.
        _canonicalise_and_validate_product(new_product)
    return new_product if new_product is not None else current_product


def _build_secret_ref_outside_tenant_scope_detail(
    *,
    secret_ref: str,
    tenant_prefix: str,
    expected_secret_ref: str,
    plain_path: bool = True,
) -> dict[str, object]:
    """Build the T11-compliant ``secret_ref_outside_tenant_scope`` 422 detail.

    ``plain_path=False`` means the ref holds a ``.`` / ``..`` segment, a
    ``%`` or a backslash. The message then names that rule instead of the
    tenant subtree, because that refusal does not depend on a prefix
    (``tenant_prefix`` is empty when the prefix setting is empty).

    #2091 (Initiative #2150). Mirrors :func:`_build_unknown_product_detail`
    and the ``docs/codebase/error-message-shape.md`` convention: a stable
    snake_case ``kind`` discriminator, the offending value, the
    machine-actionable expected alternative, and a human ``message``
    naming the constraint + the ``tenants/<tenant_id>/<name>`` convention
    + the remediation. ``tenant_prefix`` is the operator's rendered,
    mount-pinned tenant-scope prefix (e.g. ``secret/tenants/<uuid>/``) —
    the operator's own tenant identity rendered onto the deploy's
    configured template, not secret material.

    Pure builder — no I/O, no logging. Shared by the POST and PATCH
    write surfaces via :func:`_enforce_secret_ref_tenant_scope` so the
    two cannot drift on the constraint's diagnostic shape.
    """
    if not plain_path:
        message = (
            f"secret_ref={secret_ref!r} has a '.' or '..' segment, a '%' or a "
            f"backslash, which the backplane refuses in a KV path: Vault or "
            f"the HTTP client could resolve it to a different place than the "
            f"one written. Stage the credential at {expected_secret_ref!r} "
            f"and re-run the import, or omit secret_ref to let the server "
            f"derive that path. See "
            f"docs/codebase/connectors-vault-tenant-scope.md for the path "
            f"rules and docs/codebase/error-message-shape.md for the error "
            f"convention."
        )
    else:
        message = (
            f"secret_ref={secret_ref!r} is outside the operator's readable "
            f"tenant subtree {tenant_prefix!r}. At dispatch the backplane "
            f"resolves the target's credential on the {DEFAULT_KV_MOUNT!r} "
            f"KV-v2 mount under the operator's Vault identity, whose "
            f"readable subtree follows the per-tenant convention "
            f"'tenants/<tenant_id>/<name>' — a target with this secret_ref "
            f"can never dispatch (Vault answers 'permission denied'). "
            f"Stage the credential at {expected_secret_ref!r} and re-run "
            f"the import, or omit secret_ref to let the server derive "
            f"that path. Do NOT widen the backplane's Vault policy — it "
            f"is deploy-owned and re-applied on every upgrade. See "
            f"docs/codebase/connectors-vault-tenant-scope.md for the "
            f"namespace convention and "
            f"docs/codebase/error-message-shape.md for the error "
            f"convention."
        )
    return {
        "kind": "secret_ref_outside_tenant_scope",
        "secret_ref": secret_ref,
        "tenant_prefix": tenant_prefix,
        "expected_secret_ref": expected_secret_ref,
        "message": message,
    }


def _tenant_prefix_or_empty(operator: Operator) -> str:
    """Render *operator*'s tenant prefix, normalised; ``""`` when the prefix check is off.

    The prefix check is off when ``VAULT_KV_TENANT_SCOPE_PREFIX`` is empty
    and the tenant has no Vault login role of its own; then only the
    plain-path rule applies, as at dispatch time.
    """
    template = effective_tenant_scope_template(operator)
    if not template:
        return ""
    return rendered_tenant_prefix(operator, template=template).strip().strip("/")


def _resolve_store(secret_ref: str) -> tuple[str, str]:
    """Split *secret_ref* into ``(kind, store_ref)`` as the dispatch-time read does.

    Surrounding whitespace is cut before the scheme is read, as the
    dispatch-time read cuts it, so a leading blank cannot hide the scheme.
    A schemeless ref resolves through the deploy default
    (``CREDENTIAL_BACKEND``).
    """
    return split_credential_ref(
        secret_ref.strip(), default_backend=get_settings().credential_backend
    )


def _vault_kv_candidate(secret_ref: str) -> str | None:
    """Return the normalised ``<mount>/<path>`` the Vault read of *secret_ref* addresses.

    ``None`` when the ref resolves through a non-Vault store (explicit
    ``gsm:`` scheme, or the deploy default on a GSM install): the Vault
    tenant-subtree convention does not apply there. The path is the
    scheme-stripped store ref, the same one the dispatch-time read sends
    to Vault, so a ``vault:`` scheme on the ref cannot hide a ``.`` or
    ``..`` in the first segment.
    """
    kind, store_ref = _resolve_store(secret_ref)
    if kind != "vault":
        return None
    return f"{DEFAULT_KV_MOUNT}/{store_ref.strip('/')}"


def _build_secret_ref_project_not_allowed_detail(
    *, secret_ref: str, project: str
) -> dict[str, object]:
    """Build the structured 422 detail for a ``gsm:`` ref in a project not allowed.

    Same shape convention as :func:`_build_secret_ref_outside_tenant_scope_detail`:
    a stable snake_case ``kind``, the offending value, the project it
    names, the setting that lists the allowed projects, and a human
    ``message`` with the remediation. Pure builder, no I/O.
    """
    return {
        "kind": "secret_ref_project_not_allowed",
        "secret_ref": secret_ref,
        "project": project,
        "setting": ALLOWED_PROJECTS_SETTING,
        "message": (
            f"secret_ref={secret_ref!r} names the Google Cloud project {project!r}, "
            f"which {ALLOWED_PROJECTS_SETTING} does not list. MEHO reads a target's "
            f"Google Secret Manager login only from a listed project, so this "
            f"target could never dispatch. List the project in "
            f"{ALLOWED_PROJECTS_SETTING} (comma-separated project ids) and restart "
            f"the backplane, or point secret_ref at a secret in a listed project. "
            f"See docs/codebase/connectors-vault-tenant-scope.md for the rule and "
            f"docs/codebase/error-message-shape.md for the error convention."
        ),
    }


def _enforce_gsm_project_allowed(secret_ref: str, store_ref: str) -> None:
    """Reject a ``gsm:`` ``secret_ref`` whose project is not in the allowed list.

    The dispatch-time read of a target's ``gsm:`` login runs the same check
    (:func:`~meho_backplane.connectors._shared.gsm_creds.check_gsm_target_ref`),
    so a target that would be refused at every read is refused when it is
    saved instead. Raises a structured 422
    (``kind="secret_ref_project_not_allowed"``) on violation.
    """
    project = gsm_project_of(store_ref)
    if is_gsm_project_allowed(project):
        return
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=_build_secret_ref_project_not_allowed_detail(secret_ref=secret_ref, project=project),
    )


def _enforce_secret_ref_tenant_scope(
    secret_ref: str,
    operator: Operator,
    target_name: str,
) -> None:
    """Reject an explicit ``secret_ref`` outside the operator's tenant subtree.

    #2091 (Initiative #2150). A target whose ``secret_ref`` points outside
    the per-tenant subtree imports clean but can never dispatch — the
    dispatch-time credential read
    (:func:`~meho_backplane.connectors._shared.vault_creds.load_basic_credentials`)
    runs under the operator's Vault identity, whose ACL policy is aligned
    to the per-tenant layout (#1723), so Vault answers an opaque
    ``permission denied`` at first use. This write-time gate surfaces the
    misconfiguration at POST / PATCH instead, with a structured 422
    naming the constraint and the ``tenants/<tenant_id>/<name>``
    convention (:func:`_build_secret_ref_outside_tenant_scope_detail`).

    Semantics mirror
    :func:`~meho_backplane.connectors.vault.tenant_scope.enforce_tenant_scope`
    exactly, so the write-time gate and the ``vault.kv.*`` runtime guard
    agree on what "inside the tenant namespace" means:

    * the match candidate is the normalised mount-pinned
      ``<mount>/<secret_ref>`` — ``secret_ref`` is a logical KV-v2 path
      relative to the mount, and the dispatch-time read addresses the
      default ``secret`` mount
      (:data:`~meho_backplane.connectors._shared.vault_creds.DEFAULT_KV_MOUNT`);
    * the operator's prefix comes from :func:`_tenant_prefix_or_empty`;
    * matching is on a path-segment boundary, so a ``tenants/<id>``
      prefix cannot be satisfied by ``tenants/<id>-evil/...``;
    * a ref with a ``.`` / ``..`` segment, a ``%`` or a backslash is
      refused with any prefix setting, also an empty one
      (:func:`~meho_backplane.connectors.vault.tenant_scope.is_plain_kv_path`);
    * an **empty** ``VAULT_KV_TENANT_SCOPE_PREFIX`` turns off only the
      prefix match, and only for a tenant without its own Vault login role
      (no entry in ``VAULT_OIDC_ROLE_BY_TENANT``): any plain ref passes.

    Only an *explicitly supplied* ``secret_ref`` is checked. The
    server-derived default
    (:func:`~meho_backplane.connectors.vault.tenant_paths.tenant_secret_ref`)
    lands inside the rendered prefix by construction (#1723) and is never
    routed through this gate, so the happy path cannot regress. Clearing
    the ref (``{"secret_ref": null}``) is likewise untouched — an
    unconfigured target fails dispatch with the existing actionable
    "no secret_ref configured" error, not a Vault denial.

    The tenant-subtree rule only applies to refs that resolve through the
    **Vault** backend (#2585: it is a Vault KV path convention). A ref
    that resolves through **Google Secret Manager** (``gsm:`` scheme, or
    any ref on a ``CREDENTIAL_BACKEND=gsm`` deploy) must instead name a
    project listed in ``GSM_PARAM_ALLOWED_PROJECTS``
    (:func:`_enforce_gsm_project_allowed`), as the dispatch-time read
    requires. :func:`_resolve_store` splits the ref the way dispatch does
    (:func:`~meho_backplane.connectors._shared.vault_creds.load_basic_credentials`),
    so the gate checks the same backend and path.

    Raises a structured 422 (``kind="secret_ref_outside_tenant_scope"`` or
    ``kind="secret_ref_project_not_allowed"``) on violation; returns
    ``None`` otherwise.
    """
    kind, store_ref = _resolve_store(secret_ref)
    if kind == "gsm":
        _enforce_gsm_project_allowed(secret_ref, store_ref)
        return
    candidate = _vault_kv_candidate(secret_ref)
    if candidate is None:
        return

    plain_path = is_plain_kv_path(candidate)
    normalised_prefix = _tenant_prefix_or_empty(operator)
    in_prefix = (
        not normalised_prefix
        or candidate == normalised_prefix
        or candidate.startswith(normalised_prefix + "/")
    )
    if in_prefix and plain_path:
        return

    try:
        expected_secret_ref = tenant_secret_ref(operator.tenant_id, target_name)
    except ValueError:
        # A whitespace/slash-only name has no derivable leaf; fall back to
        # the convention template so the 422 detail stays renderable
        # (never a 500 out of the diagnostic path).
        expected_secret_ref = f"tenants/{operator.tenant_id}/<target-name>"
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        detail=_build_secret_ref_outside_tenant_scope_detail(
            secret_ref=secret_ref,
            # Re-append the trailing "/" for readability: the prefix names
            # a subtree, and the rendered template carries it too. Empty
            # when the prefix check is off.
            tenant_prefix=normalised_prefix + "/" if normalised_prefix else "",
            expected_secret_ref=expected_secret_ref,
            plain_path=plain_path,
        ),
    )


@router.get("", response_model=TargetListResponse)
async def list_targets(
    product: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    cursor: str | None = Query(default=None),
    operator: Operator = _require_operator,
    session: AsyncSession = Depends(get_session),
) -> TargetListResponse:
    """List targets for the requesting tenant.

    Results are keyset-paginated by ``name`` (lexicographic order).
    Pass ``cursor=<last-name-seen>`` to fetch the next page. The
    ``product`` filter is exact-match; pass it to narrow by product
    slug. ``limit`` defaults to 100, max 500.

    Soft-deleted targets (``deleted_at IS NOT NULL``, G0.14-T4 #1145)
    are excluded from the list — the same filter the resolver applies
    so list and dispatch never disagree about which targets are
    visible to the tenant.

    Returns the unified ``{"items": [...], "next_cursor": <opaque str |
    null>}`` list envelope per ``docs/codebase/api-shape-conventions.md``
    §2 (#2338 breaking pass — the response shape converged from the
    v0.8.0 bare list onto the reference envelope; the ``?envelope=v2``
    opt-in that bridged the migration was retired). ``next_cursor`` is
    the last-row ``name`` of the page when the page filled to ``limit``
    (so a re-issue carries pagination), and ``None`` when the page
    exhausted the matching set (so callers see "no more pages" without
    inspecting list length).
    """
    stmt = select(TargetORM).where(
        TargetORM.tenant_id == operator.tenant_id,
        TargetORM.deleted_at.is_(None),
    )
    if product is not None:
        stmt = stmt.where(TargetORM.product == product)
    if cursor is not None:
        stmt = stmt.where(TargetORM.name > cursor)
    # G0.16-T6 review-iter-1 M1 (#1312). Over-fetch ``limit + 1`` so the
    # presence of an extra row directly proves there's another page,
    # rather than inferring from ``len(rows) >= limit`` (which produces
    # a false-positive non-null ``next_cursor`` on the terminal page
    # when the matching set size is an exact multiple of ``limit``).
    stmt = stmt.order_by(TargetORM.name).limit(limit + 1)
    result = await session.execute(stmt)
    fetched = list(result.scalars().all())
    has_more = len(fetched) > limit
    rows = fetched[:limit]
    summaries = [project_target_to_summary(t) for t in rows]
    next_cursor = rows[-1].name if has_more else None
    return TargetListResponse(items=summaries, next_cursor=next_cursor)


@router.get("/discover", response_model=TargetsDiscoverResult)
async def discover_targets(
    product: str = Query(...),
    seed_target: str | None = Query(default=None),
    operator: Operator = _require_operator,
    session: AsyncSession = Depends(get_session),
) -> TargetsDiscoverResult:
    """Discover potentially-reachable targets for a *product*.

    Iterates every connector implementation registered for *product*
    and calls
    :meth:`~meho_backplane.connectors.base.Connector.list_candidates`
    on each, merging the results. ``seed_target`` (optional) scopes the
    discovery to one already-registered target's reach (e.g. peer
    Kubernetes clusters in the same kubeconfig context tree); it is
    resolved tenant-scoped via
    :func:`~meho_backplane.targets.resolver.resolve_target` so a
    principal can only seed from a target in their own tenant
    (cross-tenant seeding is impossible). 404 with near-misses when the
    seed name does not resolve.

    The verb is **read-only** — it returns candidates, never creates
    ``targets`` rows (Initiative #363: one-shot auto-registration is not
    yet available; the operator runs ``meho targets import`` after
    review). One
    connector raising does not fail the sweep: it is recorded in
    ``skipped`` with the exception summary and the rest still run.

    Registered **before** ``GET /{name}`` on the same router so the
    literal ``/discover`` segment is matched as this route rather than
    captured as a target name by the parametrised describe route
    (FastAPI resolves routes in declaration order).

    Before any connector runs, an agent needs a grant that lets it run
    ``targets.discover`` at once (on the seed target when one is given);
    else it gets 403 ``agent_no_grant`` or ``agent_grant_denied``. In a
    hosted agent run, the run's agent needs that grant. A revoked agent
    login gets 403 ``policy_denied``. A service login with a read scope gets 403 ``read_scope_denied`` when
    the scope does not cover the seed target, or, with no seed, when the
    scope has no "no target" entry.
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_DISCOVER_OP_ID,
        audit_op_class="read",
        row_is_audit_query=False,
    )

    seed: TargetORM | None = None
    if seed_target is not None:
        # resolve_target raises HTTPException(404/409) directly and
        # binds target_id into contextvars for the audit row.
        seed = await resolve_target(session, operator.tenant_id, seed_target)
    # The connectors below call the vendor system: check the caller's agent
    # grants or service read scope first.
    try:
        await ensure_live_read_allowed(operator, op_id=_DISCOVER_OP_ID, target=seed)
    except LiveReadDeniedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": exc.code, "message": exc.reason},
        ) from exc
    if seed is not None:
        # A connector may log in to the seed below. When a person changed the
        # seed since this process last saw it, drop the logins kept for its
        # old values first, the same as a dispatch does.
        await forget_target_if_changed(seed)

    # Enumerate every connector implementation registered for the
    # product. The v2 registry keys on (product, version, impl_id) and
    # subsumes v1 registrations (as (product, "", "")), so one pass
    # covers connectors registered by either entry point. Dedupe by
    # connector class so a product with one impl registered under both
    # registry layers is not probed twice.
    impls: dict[type[Connector], str] = {}
    for (reg_product, version, impl_id), cls in all_connectors_v2().items():
        if reg_product != product:
            continue
        # Human-meaningful label: prefer impl_id, fall back to a
        # version tag, then the class name (v1-only registration keys
        # both fields empty).
        label = impl_id or version or cls.__name__
        impls.setdefault(cls, label)

    discovered: list[CandidateHint] = []
    skipped: list[SkippedConnector] = []

    for cls, label in impls.items():
        connector = get_or_create_connector_instance(cls)
        try:
            candidates = await connector.list_candidates(seed, operator=operator)
        except Exception as exc:
            # One bad connector must not abort the whole sweep — record
            # the failure and continue with the remaining connectors.
            _log.warning(
                "targets_discover_connector_failed",
                product=product,
                connector=label,
                tenant_id=str(operator.tenant_id),
                error_class=type(exc).__name__,
                error=store_text_for_log(exc),
            )
            # No cap here: the reason is the connector's whole message.
            reason = connector_failure_text(exc, op_id=_DISCOVER_OP_ID, cap=sys.maxsize)
            skipped.append(SkippedConnector(name=label, reason=f"{type(exc).__name__}: {reason}"))
            continue
        if candidates:
            discovered.extend(candidates)
        else:
            skipped.append(SkippedConnector(name=label, reason="no candidates"))

    _log.info(
        "targets_discover_completed",
        product=product,
        tenant_id=str(operator.tenant_id),
        connectors=len(impls),
        discovered=len(discovered),
        skipped=len(skipped),
    )
    return TargetsDiscoverResult(discovered=discovered, skipped=skipped)


@router.get("/{name}", response_model=Target)
async def describe_target(
    name: str,
    operator: Operator = _require_operator,
    session: AsyncSession = Depends(get_session),
) -> Target:
    """Describe a target by name, alias or id.

    Uses :func:`resolve_route_target`: exact name, then alias, then
    id (only when the value is a UUID). Returns 404 with near-misses
    when nothing matches.
    """
    t = await resolve_route_target(session, operator.tenant_id, name)
    return _to_full(t)


class FingerprintFailed(HTTPException):
    """The ``fingerprint_failed`` 500. ``probe_result`` is the unstored result, if any."""

    def __init__(self, detail: dict[str, str], *, probe_result: FingerprintResult | None) -> None:
        super().__init__(status_code=500, detail=detail)
        self.probe_result = probe_result


def _raise_fingerprint_failed(
    exc: Exception,
    *,
    cls: type[Connector],
    t: TargetORM,
    operator: Operator,
    result: FingerprintResult | None = None,
) -> NoReturn:
    """Turn a probe error into the structured ``fingerprint_failed`` 500; nothing is stored.

    Two kinds of error reach it. MEHO's own failure, which
    :func:`~meho_backplane.connectors._shared.fingerprint.fingerprint_or_unreachable`
    raises again: an error that left MEHO's read of the target's secret
    (also a :class:`CaughtSecretReadError` when the connector caught it and
    returned "not reachable": the answer then holds the kind of the store's
    error and the fixed message), a class of ``SECRET_READ_PATH_ERRORS``,
    or an error of the secret field map check. And, when the caller stores
    no target error (the switch ``TARGETS_PROBE_REASON`` off, or the "Test
    connection" card), an error of the target that v0.49.0 answered as an
    error; *result* is then the unstored result, kept on the error as
    ``probe_result``.

    G0.15-T1 #1210: a connector that raises mid-fingerprint used to bubble
    past the route and surface as FastAPI's bare 500 with a ``text/plain``
    body. Catch + convert to a structured 500 via
    :func:`_build_fingerprint_failed_detail` (the builder mirrors the
    dispatcher's ``connector_error`` envelope). The log line has the class
    of the exception and a fixed reason, never the exception's text or its
    stacktrace: a connector's error text can hold a credential. A secret
    store error is logged once more as ``vault_request_failed``. During a
    probe that line holds no text of the store's error: its ``store_text``
    field is empty.
    """
    detail = _build_fingerprint_failed_detail(exc=exc, cls=cls, target_name=t.name)
    if isinstance(exc, CaughtSecretReadError):
        detail["exception_class"] = exc.kind
    _log.error(
        "probe_fingerprint_failed",
        reason="the connector raised an error during the probe",
        target_id=str(t.id),
        target_name=t.name,
        tenant_id=str(operator.tenant_id),
        connector_id=detail["connector_id"],
        exception_class=detail["exception_class"],
    )
    raise FingerprintFailed(detail, probe_result=result) from exc


def _raise_target_secret_error(
    exc: TargetSecretNotFoundError | TargetSecretForbiddenError, *, operator: Operator
) -> NoReturn:
    """Turn a target secret MEHO cannot read into a 422 with a clear error code.

    ``detail.error`` is ``target_secret_not_found`` (Vault has no secret at
    the ref) or ``connector_vault_forbidden`` (Vault refused the read). The
    detail is the answer a call gets (:func:`target_secret_error_detail`):
    the target, the ref, whether MEHO built the ref from the target name,
    and the fix. It has no Vault text and no Vault address.
    """
    detail = target_secret_error_detail(exc, tenant_id=operator.tenant_id)
    _log.warning(
        "target_probe_secret_unreadable",
        target_name=exc.target_name,
        tenant_id=str(operator.tenant_id),
        operator_sub=operator.sub,
        error_code=detail["error"],
        secret_ref=exc.secret_ref,
    )
    raise HTTPException(status_code=422, detail=detail) from exc


@router.post("/{name}/probe", response_model=FingerprintResult)
@logs_without_store_text  # the whole probe: no log line holds store text
async def probe_target(
    name: str,
    operator: Operator = _require_operator,
    session: AsyncSession = Depends(get_session),
) -> FingerprintResult:
    """Invoke the registered connector's ``fingerprint`` method for a target.

    The probe verb returns the connector's
    :class:`~meho_backplane.connectors.schemas.FingerprintResult` and
    persists it to ``targets.fingerprint`` so the G0.6 resolver (#388)
    can pick an implementation without re-probing the live target.
    Connector selection uses
    :func:`~meho_backplane.connectors.resolver.resolve_connector_or_label`
    so this route and the dispatcher consult the same v2 registry
    through the same tie-break ladder (G0.14-T1 #1142). Returns:

    * **501** when the resolver reports ``no_connector``. ``detail``
      carries the resolver's exception message naming the target's
      product slug + the absence of a matching candidate.
    * **409** when the resolver reports ``ambiguous_connector``.
      ``detail`` carries the resolver's exception message naming the
      candidate set and the remediation step (set
      ``target.preferred_impl_id`` to one of them).
    * **500** with the structured ``fingerprint_failed`` envelope from
      :func:`_build_fingerprint_failed_detail` when the resolved
      connector's :meth:`fingerprint` raises (as in v0.49.0), or when MEHO's
      own read of the target's secret fails. Nothing is stored.
    * **200** with ``reachable: false`` and a ``reason`` in place of that
      500 for an error of the target, only when the switch
      ``TARGETS_PROBE_REASON`` is on; the result is then stored. With the
      switch off no answer holds ``reason`` or ``refusal``.
    * **422** when MEHO cannot read the target's secret.
      ``detail.error`` is ``target_secret_not_found`` when Vault has no
      secret at the target's ``secret_ref``, and
      ``connector_vault_forbidden`` when Vault refuses the read. The
      detail names the target and the ref, says whether MEHO built the
      ref from the target name (``secret_ref_derived``), and gives the
      fix in ``message``. It has no Vault text and no Vault address.

    No error branch writes to the DB row, so a 4xx or 5xx answer
    keeps the stored result. The path value is a name,
    an alias or an id (:func:`resolve_route_target`); no match is 404.
    The work is done by :func:`probe_and_store_fingerprint`, which the
    ``targets.probe`` operation calls too.
    """
    t = await resolve_route_target(session, operator.tenant_id, name)
    if not is_human_principal(operator):
        # Imported here: the targets connector package imports this module.
        from meho_backplane.connectors.targets.probe import (
            TARGETS_PROBE_OP_ID,
            probe_policy_refusal,
        )

        refusal = await probe_policy_refusal(operator, t)
        if refusal is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": "denied",
                    "op_id": TARGETS_PROBE_OP_ID,
                    "message": f"{refusal}. Nothing was probed or stored.",
                },
            )
    # Imported here: the targets connector package imports this module.
    from meho_backplane.connectors.targets.probe import probe_reason_on

    switch_on = probe_reason_on()
    try:
        # With the switch off, an error of the target that v0.49.0 answered as
        # an error raises the ``fingerprint_failed`` 500 and stores nothing.
        fp = await probe_and_store_fingerprint(
            session, t, operator=operator, asked_as=name, store_target_errors=switch_on
        )
    except (TargetSecretNotFoundError, TargetSecretForbiddenError) as secret_exc:
        _raise_target_secret_error(secret_exc, operator=operator)
    if switch_on:
        return fp
    # With the switch off the answer holds no ``reason`` and no ``refusal``.
    return fp.model_copy(update={"reason": None, "refusal": None})


async def probe_and_store_fingerprint(
    session: AsyncSession,
    t: TargetORM,
    *,
    operator: Operator,
    asked_as: str,
    store_target_errors: bool,
) -> FingerprintResult:
    """Detect a target's product and version and store it on the target row.

    The one code path behind ``POST /api/v1/targets/{name}/probe`` and the
    ``targets.probe`` operation. *t* is the target row, found with
    :func:`resolve_route_target`. The caller finds the row first, so the
    operation can check MEHO's policy for that target before the system
    is contacted. Returns the detected fingerprint. Raises
    :class:`HTTPException` with the status codes :func:`probe_target`
    lists, except for a target secret MEHO cannot read:
    :class:`TargetSecretNotFoundError` and
    :class:`TargetSecretForbiddenError` pass to the caller unchanged. The
    route turns them into its 422; the ``targets.probe`` operation lets
    the dispatcher turn them into the result a call gets. The caller owns
    the transaction: this function only ``flush``-es.

    An error of the target that v0.49.0 answered as an error (one a
    connector lets out, or one of a catch this change added; see
    :func:`fingerprint_or_unreachable`): with *store_target_errors* it is
    stored as ``reachable=False`` with its reason and returned; without it,
    nothing is stored and the ``fingerprint_failed`` 500 of v0.49.0 is
    raised. The REST probe and ``targets.probe`` pass the switch
    ``TARGETS_PROBE_REASON``; the "Test connection" card passes ``False``,
    as it stored nothing for such an error before this change. The raised
    500 carries the unstored result as ``probe_result``, so the card can
    show its reason.

    It stores through :func:`finish_probe`, with *asked_as*: the name,
    alias or id the caller typed.
    """
    facts = probe_facts(t)
    cls, label, exception_message = resolve_connector_or_label(t, for_probe=True)
    if label == "no_connector":
        raise HTTPException(
            status_code=501,
            detail=exception_message or f"no connector registered for product={t.product!r}",
        )
    if label == "ambiguous_connector":
        raise HTTPException(
            status_code=409,
            detail=exception_message
            or (
                f"connector resolution ambiguous for product={t.product!r}; "
                f"set target.preferred_impl_id to disambiguate"
            ),
        )
    # label is None ⇒ cls is set (contract of resolve_connector_or_label).
    assert cls is not None
    try:
        # Forward the route operator so the connector's fingerprint reads
        # per-target Vault credentials under the operator's identity, the
        # same code path the dispatch surface uses (G0.16-T4 #1306).
        # Connectors whose fingerprint does not touch Vault ignore it.
        # #3711: a mis-mapped secret_field_map fails here with a 422 naming
        # the missing source fields, not later in the middle of a dispatch.
        # The check reads the secret too, so it runs under the probe's watch.
        # An error of the target ends as a ``reachable=False`` result.
        # Only MEHO's own failure raises here (see the helper).
        caught: list[Exception] = []
        failed_reads: list[SecretReadFailure] = []
        answer: Exception | None = None
        try:
            fp = await fingerprint_or_unreachable(
                cls(),
                t,
                operator,
                target_errors=caught,
                failed_reads=failed_reads,
                check_first=lambda: check_secret_field_map_sources(t, operator),
            )
        except Exception as exc:
            # A failed read at the store: the answer is built from its record.
            answer = secret_read_answer(exc, failed_reads)
            if answer is None:
                raise
        if answer is not None:
            raise answer  # outside the handler, so it has no link to the store's error
    except HTTPException:
        await _raise_if_not_seen(session, t, operator, asked_as)
        raise
    except (TargetSecretNotFoundError, TargetSecretForbiddenError) as exc:
        await _raise_if_not_seen(session, t, operator, asked_as)
        # Logged here once, inside the probe's log guard, so the line has no store text.
        log_store_error(exc, op_id="targets.probe")
        raise
    except Exception as exc:
        await _raise_if_not_seen(session, t, operator, asked_as)
        _raise_fingerprint_failed(exc, cls=cls, t=t, operator=operator)
    if caught and not store_target_errors:
        await _raise_if_not_seen(session, t, operator, asked_as)
        # The answer of v0.49.0: the error, and the stored result stays.
        _raise_fingerprint_failed(caught[0], cls=cls, t=t, operator=operator, result=fp)
    await finish_probe(session, t, facts, fp, operator=operator, asked_as=asked_as)
    return fp


def _resolve_create_secret_ref(body: TargetCreate, operator: Operator) -> str | None:
    """Resolve the ``secret_ref`` to persist for a new target (#1723 / #2872).

    Distinguishes an *omitted* ``secret_ref`` (derive the #1723 per-tenant
    default ``tenants/<tenant_id>/<name>``) from an explicit
    ``{"secret_ref": null}`` (persist ``NULL`` so the #2234 auth-optional
    dispatch branch — an unauthenticated, network-scoped target such as a
    port-forwarded Prometheus — is reachable in one request). The two
    collapse to ``None`` under ``model_dump``; ``model_fields_set`` is the
    only signal that separates them (the established in-repo pattern:
    ``conventions/_internal.py``, ``memory/ttl.py``, ``mcp/tools/memory.py``).
    A non-null explicit ref is honoured only inside the operator's tenant
    subtree (#2091, see :func:`_enforce_secret_ref_tenant_scope`). Post-fix,
    ``secret_ref IS NULL`` unambiguously means "operator chose no credential".
    """
    if "secret_ref" not in body.model_fields_set:
        return tenant_secret_ref(operator.tenant_id, body.name)
    if body.secret_ref is not None:
        _enforce_secret_ref_tenant_scope(body.secret_ref, operator, body.name)
    return body.secret_ref


def _validate_create_body_fields(body: TargetCreate, operator: Operator) -> str:
    """Run the write-time validators for a target POST; return the product token.

    Mirrors :func:`_validate_update_body_fields`. Three checks, all raising
    before any row is built:

    * **product** — G0.18-T2 (#1355) / G0.27 / T3 (#1817). Validate the
      incoming product token against the registered set so a value copied
      straight out of ``meho connector list`` is accept-equivalent here.
      Every connector registers under the short, dispatch-canonical token
      the listing emits, so the token is stored as-is (the write-time alias
      bridge was retired by #1817). See
      :func:`_canonicalise_and_validate_product`.
    * **preferred_impl_id** — G0.15-T6 (#1215). Reject an unknown
      ``preferred_impl_id`` at write time (the validated product token
      scopes the valid set). See :func:`_validate_preferred_impl_id`.
    * **extras** — a Vault target's login mount (``vault_mount``) must be
      a plain mount path (:func:`_require_plain_vault_login_mount`), and the
      Vault login role keys (``vault_role`` / ``vault_mount``) need a
      platform admin. See
      :func:`~meho_backplane.targets.vault_login_extras.enforce_vault_login_extras_platform_admin`.
    """
    product = _canonicalise_and_validate_product(body.product)
    _require_keycloak_managed_realm(product, body.extras, body.name)
    _validate_preferred_impl_id(body.preferred_impl_id, product)
    enforce_vault_login_extras_platform_admin(
        operator, before=None, after=body.extras, target_name=body.name
    )
    _require_plain_vault_login_mount(product, body.extras)
    return product


async def create_target(
    body: TargetCreate,
    operator: Operator = _require_admin_person_dep,
    session: AsyncSession = Depends(get_session),
) -> TargetWriteResult:
    """Create a new target in the requesting tenant.

    Returns 409 when a target with the same ``name`` already exists in
    the tenant. The ``id`` and timestamps are generated server-side.
    ``tenant_id`` is always taken from the JWT — the body cannot override
    it.

    G0.14-T3 (#1144). The ``product`` field is validated at request time
    against :func:`~meho_backplane.connectors.registry.registered_product_tokens`.
    An unknown product yields a structured 422 (see
    :func:`_build_unknown_product_detail`); the OpenAPI schema also
    exposes the enum (see :func:`meho_backplane.main.build_openapi_schema`)
    so Swagger / generator tooling surfaces the valid set before the
    request leaves the editor. Both layers share the same source-of-
    truth helper so they cannot drift.

    Validation is skipped when the registry is empty — that state means
    "no connectors imported" (test isolation, or a deploy booted before
    :func:`_eager_import_connectors` ran). In production the lifespan
    populates the registry before the first request arrives, so the
    skip branch never fires; a misregistered deploy that *did* hit it
    is recoverable via T4 #1145's PATCH-product or DELETE path.

    #2091. An explicit ``secret_ref`` outside the operator's tenant
    subtree is rejected with a structured 422
    (``kind="secret_ref_outside_tenant_scope"``) — such a target would
    import clean and then fail every dispatch with an opaque Vault
    ``permission denied``. Omitting ``secret_ref`` derives the
    per-tenant default (#1723) and always passes; no-op when the guard
    is disabled. See :func:`_enforce_secret_ref_tenant_scope`.
    """
    # Write-time validators (product / impl-id / Vault login role keys) all
    # raise before the row is built. See :func:`_validate_create_body_fields`.
    product = _validate_create_body_fields(body, operator)
    now = datetime.now(UTC)
    create_fields = body.model_dump()
    # Persist the validated product token so the stored row matches the
    # registry / resolver spelling (G0.18-T2 #1355).
    create_fields["product"] = product
    # #1723 / #2872: an omitted ``secret_ref`` derives the per-tenant
    # default; an explicit ``{"secret_ref": null}`` persists verbatim. See
    # :func:`_resolve_create_secret_ref`.
    create_fields["secret_ref"] = _resolve_create_secret_ref(body, operator)
    # #3711: an empty map is stored as NULL ("no map").
    create_fields["secret_field_map"] = body.secret_field_map or None
    t = TargetORM(
        id=uuid.uuid4(),
        tenant_id=operator.tenant_id,
        created_at=now,
        updated_at=now,
        **create_fields,
    )
    session.add(t)
    try:
        await session.flush()
    except IntegrityError as exc:
        raise HTTPException(
            status_code=409,
            detail=f"target {body.name!r} already exists in tenant",
        ) from exc
    await mark_after_write(session, t)
    # Bind target_id so AuditMiddleware writes audit_log.target_id (G0.3-T4).
    # For create, resolve_target is not called, so we bind directly here.
    structlog.contextvars.bind_contextvars(target_id=str(t.id))
    _log.info(
        "target_created",
        target_id=str(t.id),
        name=t.name,
        tenant_id=str(operator.tenant_id),
    )
    # T1 (#1780) / T5 (#1784). A target created with TLS verification *off*
    # or with a CA-pin is a security-relevant config choice that must leave
    # a durable, queryable trail. A fresh row has no prior pin (``before``
    # = ``None``) and would otherwise carry the secure ``verify_tls=True``
    # default; a create that lands at the default + unpinned binds nothing
    # (no audit noise on the common path). See :func:`_audit_target_tls_writes`.
    _audit_target_tls_writes(
        t=t,
        tenant_id=operator.tenant_id,
        verify_tls_changed=t.verify_tls is False,
        verify_tls_before=True,
        ca_pin_changed=t.tls_ca_pin is not None,
        ca_pin_before=None,
    )
    if t.flight_recorder_capture is not None:  # #3272: audit a seeded override
        _audit_flight_recorder_capture_write(t, tenant_id=operator.tenant_id, before=None)
    return _with_warnings(_to_full(t))


#: PATCH fields that change how MEHO reaches or logs in to a target. Sending
#: any of them makes connectors drop what they keep for the target (#3879).
#: The check is "field sent", not "value changed": re-sending the same
#: ``secret_ref`` is how an operator makes MEHO read a secret again after it
#: was changed only in Vault.
_CONNECTION_FIELDS = frozenset(
    {
        "product",
        "version",
        "preferred_impl_id",
        "host",
        "port",
        "fqdn",
        "secret_ref",
        "secret_field_map",
        "auth_model",
        "verify_tls",
        "tls_ca_pin",
        "tls_server_name",
        "extras",
    }
)


#: Post-commit drop tasks, kept here so the event loop does not lose them
#: before they finish (``asyncio`` holds only weak references to tasks).
_AFTER_COMMIT_DROP_TASKS: set[asyncio.Task[None]] = set()


def _drop_again_after_commit(session: AsyncSession, t: TargetORM) -> None:
    """Run :func:`forget_target_in_connectors` once more after *session* commits.

    #3879. The handler does not commit on its own: the request's session
    commits after the response is sent, and the UI import updates many
    targets in one transaction. A dispatch that reads the target before that
    commit still sees the old row and can keep a new login made with the old
    values. A one-time ``after_commit`` listener drops the kept login again
    once the new row is saved. SQLAlchemy session events are sync, so the
    listener starts the drop as a task on the running event loop. A rollback
    never fires the listener, and the session is closed at the end of the
    request, so nothing is left behind.
    """

    @event.listens_for(session.sync_session, "after_commit", once=True)
    def _schedule_drop(_session: Any) -> None:
        task = asyncio.get_running_loop().create_task(forget_target_in_connectors(t))
        _AFTER_COMMIT_DROP_TASKS.add(task)
        task.add_done_callback(_AFTER_COMMIT_DROP_TASKS.discard)


async def _drop_kept_logins_on_connection_change(
    session: AsyncSession, t: TargetORM, updates: dict[str, Any]
) -> None:
    """Make connectors drop the login they keep for *t* after a connection change.

    #3879. Runs only when the PATCH sent a field in :data:`_CONNECTION_FIELDS`.
    Every connector drops the login and credentials it keeps for the target,
    so the next dispatch logs in with the new values. The drop runs now, and
    once more after the transaction commits (see
    :func:`_drop_again_after_commit`).
    """
    if _CONNECTION_FIELDS.intersection(updates):
        await forget_target_in_connectors(t)
        _drop_again_after_commit(session, t)


def screen_destination_change(updates: dict[str, Any], t: TargetORM) -> None:
    """Run the SSRF guard on the destination a PATCH leaves, when it changes.

    *updates* holds only the sent fields (``exclude_unset``). The new
    destination is each sent ``host`` / ``fqdn`` / ``port``, else the stored
    one. A sent host or fqdn is screened with the new port. A sent port
    (also ``null``, which clears it) screens the stored host and fqdn
    again, because a ``host:port`` allowlist entry admits one port only.
    Raises :class:`TargetDestinationBlockedError`.
    """
    port_sent = "port" in updates
    port = updates["port"] if port_sent else t.port
    for key in ("host", "fqdn"):
        if key not in updates and not port_sent:
            continue
        value = updates[key] if key in updates else getattr(t, key)
        if value is not None:
            assert_public_destination(value, port)


def _screen_sent_destination(updates: dict[str, Any], t: TargetORM) -> None:
    """:func:`screen_destination_change` with the route's 422 answer."""
    try:
        screen_destination_change(updates, t)
    except TargetDestinationBlockedError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _validate_update_body_fields(
    updates: dict[str, Any],
    t: TargetORM,
    operator: Operator,
) -> None:
    """Run the pre-``setattr`` structured-422 validators for a target PATCH.

    Extracted from :func:`update_target` so the handler stays within the
    function-size budget while the validation phase reads as one unit.
    Five checks, all raising *before* the row is mutated:

    * **product** — G0.14-T4 (#1145) / G0.18-T2 (#1355). Reject
      ``{"product": null}`` and validate a changed product against the
      registered tokens; resolves the effective product for the impl-id
      scope. See :func:`_apply_product_patch`.
    * **preferred_impl_id** — G0.15-T6 (#1215). Same rejection as on
      POST. When the PATCH also changes ``product``, the new product is
      the relevant scope — the validator must agree with the post-update
      row state, otherwise a single PATCH could land an impl_id the
      resolver silently ignores at the next dispatch. See
      :func:`_validate_preferred_impl_id`.
    * **secret_ref** — #2091. Same tenant-subtree rejection as on POST
      for an explicit non-null ``secret_ref``; an explicit null (clear)
      and an absent field pass through. See
      :func:`_enforce_secret_ref_tenant_scope`.
    * **secret_field_map** — #3711. The sent entries are merged into the
      stored map (``null`` entry removes, ``null`` map clears) and
      ``updates`` is rewritten to the merged result; a merged map above
      the entry limit is a 422. See :func:`merge_secret_field_map`.
    * **extras_changes** — the sent keys are merged into the stored
      ``extras`` (``null`` removes a key) and ``updates`` is rewritten to the
      merged ``extras``, so the three checks of ``extras`` below run on the
      merged map. See :func:`~meho_backplane.targets.extras_changes.merge_extras_changes`.
    * **vault_mount** — a Vault target's login mount must be a plain mount
      path, the same 422 as on POST. See :func:`_require_plain_vault_login_mount`.
    * **extras** — a sent ``extras`` that adds, changes or removes the
      Vault login role or auth mount (``vault_role`` / ``vault_mount``)
      is a 403 unless the operator is a platform admin. See
      :func:`~meho_backplane.targets.vault_login_extras.enforce_vault_login_extras_platform_admin`.
    """
    # The refusal of an extras_changes call names the field and the reason,
    # not the value: its error is stored with the audit row and the request.
    sends_changes = "extras_changes" in updates
    if sends_changes:
        updates["extras"] = merge_extras_changes(t.extras, updates.pop("extras_changes"))
    effective_product = _apply_product_patch(updates, t.product)
    _require_keycloak_managed_realm(
        effective_product,
        updates.get("extras", t.extras),
        t.name,
        quote_value=not sends_changes,
    )
    _screen_sent_destination(updates, t)
    _validate_preferred_impl_id(updates.get("preferred_impl_id"), effective_product)
    if updates.get("secret_ref") is not None:
        _enforce_secret_ref_tenant_scope(updates["secret_ref"], operator, t.name)
    if "extras" in updates:
        enforce_vault_login_extras_platform_admin(
            operator, before=t.extras, after=updates["extras"], target_name=t.name
        )
    _require_plain_vault_login_mount(effective_product, updates.get("extras", t.extras))
    if "secret_field_map" in updates:
        updates["secret_field_map"] = merge_secret_field_map(
            t.secret_field_map, updates["secret_field_map"]
        )


async def update_target(
    name: str,
    body: TargetUpdate,
    operator: Operator = _require_admin_person_dep,
    session: AsyncSession = Depends(get_session),
) -> TargetWriteResult:
    """Partially update a target.

    Only fields present in the request body are modified (Pydantic
    ``exclude_unset``). ``name`` is not patchable — rename a target by
    deleting and re-creating it (v0.2 decision). ``product`` is patchable
    as of G0.14-T4 (#1145); the new value is validated against the
    registered connector products and an unknown product yields a
    structured 422 listing the ``valid_products`` so an operator
    typo-correcting a misregistered target sees the same actionable
    diagnostic at PATCH time that they would see at probe time.
    ``updated_at`` is always refreshed on a successful write.

    #2091. An explicit non-null ``secret_ref`` outside the operator's tenant subtree
    is rejected with a structured 422 (``kind="secret_ref_outside_tenant_scope"``) — the
    same write-time gate as POST. An explicit ``{"secret_ref": null}`` (clear) and a
    PATCH not sending the field are untouched; no-op when the guard is disabled. See
    :func:`_enforce_secret_ref_tenant_scope`. The path value is a name, an alias or an
    id (:func:`resolve_route_target`). The change itself is
    :func:`apply_target_update`.
    """
    found = await resolve_route_target(session, operator.tenant_id, name)
    # Lock the row and read it again, so a change of the same target that
    # commits meanwhile is not overwritten: extras_changes merges into the
    # extras stored when the lock is taken.
    t = await resolve_target_by_id(session, operator.tenant_id, found.id, for_update=True)
    if t is None:
        raise TargetNotFoundError(name, [])
    return _with_warnings(await apply_target_update(t, body, operator, session))


async def apply_target_update(
    t: TargetORM, body: TargetUpdate, operator: Operator, session: AsyncSession
) -> Target:
    """Apply the sent fields of *body* to the loaded row *t*, with every check of PATCH.

    The caller finds the row. REST ``PATCH`` finds it by name, alias or id;
    the ``targets.update`` op finds it by id only and locks it. Nothing is
    looked up by name here, so the change lands on the row the caller found.
    """
    updates = body.model_dump(exclude_unset=True)
    extras_changes = updates.get("extras_changes")
    # T1 (#1780). Snapshot the pre-patch TLS-verification state *before*
    # the ``setattr`` loop below mutates the row, so the audit fold-in
    # can record the before/after transition. ``exclude_unset=True``
    # means ``"verify_tls" in updates`` is true only when the client
    # actually sent the field, which is the gate for binding any TLS
    # audit keys -- a PATCH that does not touch ``verify_tls`` binds
    # none.
    verify_tls_sent = "verify_tls" in updates
    verify_tls_before = t.verify_tls
    # T5 (#1784). Snapshot the pre-patch CA-pin the same way, and enforce
    # the CA-pin / verify_tls=false mutual exclusion across the *merged*
    # post-patch state (the schema validator only sees the request body, so
    # it catches "both sent in one body" but not "PATCH sets a pin on a row
    # already at verify_tls=false", nor the reverse). Compute the effective
    # post-patch values from the body where sent, falling back to the
    # persisted row, and reject the contradiction with a 422 before the
    # ``setattr`` loop mutates anything.
    ca_pin_sent = "tls_ca_pin" in updates
    ca_pin_before = t.tls_ca_pin
    # #3272. Snapshot the tri-state capture override; ``in updates`` is the
    # null-vs-absent gate (``exclude_unset``), the same one the TLS fields use.
    fr_capture_sent = "flight_recorder_capture" in updates
    fr_capture_before = t.flight_recorder_capture
    _enforce_merged_tls_trust_exclusion(t, updates)
    # Structured-422 write validators (product / impl-id / secret_ref) —
    # all raise before the ``setattr`` loop so a rejected PATCH mutates
    # nothing. See :func:`_validate_update_body_fields`.
    _validate_update_body_fields(updates, t, operator)
    if extras_changes:
        _bind_extras_changes_audit(extras_changes)
    # A row from before the mark keeps MEHO's mark when its address changes.
    mark_meho_own(t)
    address_before = lowering_address(t)
    for k, v in updates.items():
        setattr(t, k, v)
    drop_lowering_if_moved(t, address_before)
    if "extras" in updates:
        # Python counts 1 == True == 1.0, so without this a change of only
        # the JSON type of a value (1 to true) would not be written.
        flag_modified(t, "extras")
    # #2872: PATCH no longer re-homes an unset ``secret_ref``. The #1723
    # auto-home branch that used to derive ``tenants/<tenant_id>/<name>``
    # here — on any PATCH omitting ``secret_ref`` over a NULL row — was
    # removed: post-fix a DB NULL is unambiguous, meaning the operator
    # deliberately chose no credential (created with an explicit null, or
    # cleared it later) to reach the #2234 auth-optional dispatch branch. An
    # unrelated PATCH (e.g. one touching only ``verify_tls``) must not
    # resurrect a credential path. The per-tenant default is derived once,
    # at create time, and only when ``secret_ref`` is omitted (see
    # :func:`create_target`).
    t.updated_at = datetime.now(UTC)
    if _CONNECTION_FIELDS.intersection(updates):
        # Other processes drop their kept logins when this moves, also when
        # the same values were sent again (#3879). A probe does not move it.
        t.connection_changed_at = t.updated_at
    _log.info(
        "target_updated",
        target_id=str(t.id),
        name=t.name,
        tenant_id=str(operator.tenant_id),
        fields=list(updates.keys()),
    )
    # T1 (#1780) / T5 (#1784). Fold any TLS-trust change into this
    # request's ``audit_log`` payload via ``audit_*`` contextvars + a WARN.
    # This closes the never-silent gap the initiative flagged: a target
    # PATCH wrote an *empty* audit payload today, so flipping a
    # security-relevant control left no durable record. ``verify_tls`` is
    # gated on the field being sent; ``tls_ca_pin`` additionally on a real
    # value change so a no-op re-send of the same pin doesn't spam the
    # audit log. See :func:`_audit_target_tls_writes`.
    _audit_target_tls_writes(
        t=t,
        tenant_id=operator.tenant_id,
        verify_tls_changed=verify_tls_sent,
        verify_tls_before=verify_tls_before,
        ca_pin_changed=ca_pin_sent and t.tls_ca_pin != ca_pin_before,
        ca_pin_before=ca_pin_before,
    )
    # #3272. Audit + cache-invalidate a capture-override change (sent + changed).
    if fr_capture_sent and t.flight_recorder_capture != fr_capture_before:
        _audit_flight_recorder_capture_write(
            t, tenant_id=operator.tenant_id, before=fr_capture_before
        )
    await mark_after_write(session, t)
    await _drop_kept_logins_on_connection_change(session, t, updates)
    return _to_full(t)


async def delete_target(
    name: str,
    force: bool = Query(default=False),
    operator: Operator = _require_admin_person_dep,
    session: AsyncSession = Depends(get_session),
) -> Response:
    """Soft-delete a target.

    G0.14-T4 (#1145) — recovery path for misregistered targets
    (signal 6 in consumer feedback). Stamps
    ``deleted_at`` on the row instead of removing it so the
    append-only :attr:`AuditLog.target_id` soft-FK keeps pointing
    at *something* (audit is append-only per v0.1-spec §6); every
    read path filters ``deleted_at IS NULL`` so the row is
    invisible to dispatch / probe / list / discover after the
    DELETE returns.

    Cascade-check: counts ``graph_node.target_id`` references
    (G9.1-T1 #448 substrate) and defaults to **409 with the
    count + a ``?force=true`` hint** when the target is wired
    into the topology graph. ``?force=true`` proceeds with the
    soft-delete anyway — the FK is
    ``ON DELETE SET NULL`` so the graph rows survive the delete
    safely; the operator confirms by passing ``force=true``.
    Audit references are not counted because the audit table
    accumulates a row per authenticated request against the
    target and would always block the delete.

    Returns 204 on success. The audit row is written by the
    :class:`~meho_backplane.audit.AuditMiddleware` with
    ``audit_op_id='targets.delete'`` (mirrors the
    ``meho_connector_edit_*`` precedent so cross-tenant audit
    queries can filter by op id prefix).

    The path value is a name, an alias or an id (see
    :func:`resolve_route_target`). Re-deletes collapse to 404 —
    every lookup step filters ``deleted_at IS NULL``, so the row no
    longer resolves once the first DELETE flushes.

    ``tenant_admin`` role required (cross-tenant DELETE, by name or
    by id, returns the standard 404).
    """
    structlog.contextvars.bind_contextvars(
        audit_op_id=_DELETE_OP_ID,
        audit_op_class="write",
        row_is_audit_query=False,
    )
    t = await resolve_route_target(session, operator.tenant_id, name)
    await soft_delete_target(session, t, operator=operator, force=force)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def count_graph_node_refs(session: AsyncSession, target_id: uuid.UUID) -> int:
    """Count the ``graph_node`` rows that point at *target_id*.

    The cascade check of :func:`soft_delete_target` uses this count, and
    the ``targets.remove`` preview shows it. Audit rows are not counted:
    every authenticated request against a target writes one, so counting
    them would block every delete.
    """
    count_stmt = select(func.count()).select_from(GraphNode).where(GraphNode.target_id == target_id)
    return int((await session.execute(count_stmt)).scalar_one())


def _raise_target_has_references(t: TargetORM, graph_node_ref_count: int) -> NoReturn:
    """Raise the 409 ``target_has_references`` of a delete without ``force``."""
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail={
            "kind": "target_has_references",
            "graph_node_refs": graph_node_ref_count,
            "message": (
                f"target {t.name!r} is referenced by "
                f"{graph_node_ref_count} graph_node row(s); "
                f"retry with ?force=true to delete anyway "
                f"(graph_node.target_id is ON DELETE SET NULL "
                f"so the topology rows survive). "
                f"See docs/codebase/error-message-shape.md for "
                f"the convention."
            ),
        },
    )


async def soft_delete_target(
    session: AsyncSession,
    t: TargetORM,
    *,
    operator: Operator,
    force: bool,
) -> int:
    """Soft-delete the live target row *t* and return its ``graph_node`` count.

    The one delete service. ``DELETE /api/v1/targets/{name}`` and the
    ``targets.remove`` typed op both call it after they have looked the row
    up in the caller's tenant, so the checks cannot drift apart.

    When ``graph_node`` rows point at the target and *force* is false, it
    raises a 409 :class:`fastapi.HTTPException` with the count and the
    ``force=true`` hint. Otherwise it stamps ``deleted_at`` and flushes; the
    caller owns the transaction. The row, its Vault secret and the system
    itself stay; only the registry entry stops resolving.
    """
    graph_node_ref_count = await count_graph_node_refs(session, t.id)

    if graph_node_ref_count > 0 and not force:
        _raise_target_has_references(t, graph_node_ref_count)

    t.deleted_at = datetime.now(UTC)
    await session.flush()
    _log.info(
        "target_deleted",
        target_id=str(t.id),
        name=t.name,
        tenant_id=str(operator.tenant_id),
        graph_node_refs=graph_node_ref_count,
        force=force,
    )
    return graph_node_ref_count


# ---------------------------------------------------------------------------
# The REST write routes. A person in the web interface runs a write at once;
# every call made with a token waits for approval, like ``call_operation``
# (``api/v1/_wait_for_approval.py``). The console and the typed operations
# call the functions above in process, so this check does not apply to them.
# ---------------------------------------------------------------------------


async def _raise_if_name_taken(session: AsyncSession, tenant_id: uuid.UUID, name: str) -> None:
    """Answer 409 now when a live target of the tenant has *name*.

    The same 409 as :func:`create_target`, so a token call does not wait for
    approval only to fail after it. The unique index still guards the write.
    """
    taken = await session.scalar(
        select(TargetORM.id).where(
            TargetORM.tenant_id == tenant_id,
            TargetORM.name == name,
            TargetORM.deleted_at.is_(None),
        )
    )
    if taken is not None:
        raise HTTPException(status_code=409, detail=f"target {name!r} already exists in tenant")


async def _dispatch_targets_write(
    operator: Operator, op_id: str, params: dict[str, Any]
) -> JSONResponse:
    """Send a token call to the matching ``targets.*`` typed operation."""
    # Imported here: connectors.targets.ops imports this module.
    from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID

    return await dispatch_rest_write(
        operator, connector_id=TARGETS_REGISTRY_CONNECTOR_ID, op_id=op_id, params=params
    )


@router.post(
    "",
    response_model=TargetWriteResult,
    status_code=201,
    operation_id="create_target_api_v1_targets_post",
    summary="Create Target",
    responses=AWAITING_APPROVAL_RESPONSES,
)
async def create_target_route(
    body: TargetCreate,
    operator: Operator = _require_admin_person_dep,
    session: AsyncSession = Depends(get_session),
) -> TargetWriteResult | JSONResponse:
    """Create a new target in the requesting tenant (``tenant_admin``, a person).

    A person in the web interface creates it at once (201). A call made
    with a token is checked first (product, ``preferred_impl_id``,
    ``secret_ref`` scope, Vault login keys) and then waits for approval as
    ``targets.register`` (202 with the approval request id). Returns 409
    when the name already exists in the tenant.
    """
    if runs_at_once(operator):
        return await create_target(body=body, operator=operator, session=session)
    _validate_create_body_fields(body, operator)
    _resolve_create_secret_ref(body, operator)
    await _raise_if_name_taken(session, operator.tenant_id, body.name)
    return await _dispatch_targets_write(
        operator, "targets.register", body.model_dump(mode="json", exclude_unset=True)
    )


@router.patch(
    "/{name}",
    response_model=TargetWriteResult,
    operation_id="update_target_api_v1_targets__name__patch",
    summary="Update Target",
    responses=AWAITING_APPROVAL_RESPONSES,
)
async def update_target_route(
    name: str,
    body: TargetUpdate,
    operator: Operator = _require_admin_person_dep,
    session: AsyncSession = Depends(get_session),
) -> TargetWriteResult | JSONResponse:
    """Change a target (``tenant_admin``, a person). Only the sent fields change.

    The path value is a name, an alias or an id. A person in the web
    interface changes the target at once (200). A call made with a token is
    checked first (a body with no field answers 422) and then waits for
    approval as ``targets.update``, with the id of the target, so the
    approved change goes to this target even when a name or alias changes
    later (202 with the approval request id).
    """
    if runs_at_once(operator):
        return await update_target(name=name, body=body, operator=operator, session=session)
    updates = body.model_dump(mode="json", exclude_unset=True)
    if not updates:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "error": "no_fields",
                "message": "send at least one field to change; nothing was changed",
            },
        )
    t = await resolve_route_target(session, operator.tenant_id, name)
    _enforce_merged_tls_trust_exclusion(t, updates)
    _validate_update_body_fields(dict(updates), t, operator)
    return await _dispatch_targets_write(
        operator, "targets.update", {"target_id": str(t.id), **updates}
    )


@router.delete(
    "/{name}",
    operation_id="delete_target_api_v1_targets__name__delete",
    summary="Delete Target",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
    responses={
        **AWAITING_APPROVAL_RESPONSES,
        # 409 ``target_has_references`` -- declared explicitly so
        # FastAPI's autogen OpenAPI surfaces the cascade-conflict shape
        # to SDK clients. The route handler below raises ``HTTPException(
        # 409, detail={"kind": "target_has_references", ...})`` when the
        # target is wired into the topology graph and ``?force=true`` is
        # not set. Without this declaration the spec only lists 204 + 422
        # and clients have no schema-driven signal for the recoverable
        # cascade-conflict (the operator's first-line "retry with
        # ?force=true" remediation). Mirrors the
        # ``GET /api/v1/topology/history/{name}`` convention from
        # ``api/v1/topology.py`` -- structured ``detail`` shape with a
        # snake_case ``kind`` discriminator and an inline content schema
        # so the regen'd Go client lands a typed JSON409 wrapper.
        409: {
            "description": (
                "Target is referenced by ``graph_node`` rows; "
                "retry with ``?force=true`` to soft-delete anyway "
                "(``graph_node.target_id`` is ``ON DELETE SET NULL`` so "
                "the topology rows survive). See "
                "``docs/codebase/error-message-shape.md`` for the "
                "convention."
            ),
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "detail": {
                                "type": "object",
                                "properties": {
                                    "kind": {
                                        "type": "string",
                                        "enum": ["target_has_references"],
                                    },
                                    "graph_node_refs": {
                                        "type": "integer",
                                        "minimum": 1,
                                    },
                                    "message": {"type": "string"},
                                },
                                "required": [
                                    "kind",
                                    "graph_node_refs",
                                    "message",
                                ],
                            },
                        },
                        "required": ["detail"],
                    },
                },
            },
        },
    },
)
async def delete_target_route(
    name: str,
    force: bool = Query(default=False),
    operator: Operator = _require_admin_person_dep,
    session: AsyncSession = Depends(get_session),
) -> Response:
    """Soft-delete a target (``tenant_admin``, a person).

    The path value is a name, an alias or an id. A person in the web
    interface deletes it at once (204). A call made with a token waits for
    approval as ``targets.remove``, with the id of the target (202 with the
    approval request id). Both answer 409 ``target_has_references`` first
    when topology rows point at the target and ``force`` is not set.
    """
    if runs_at_once(operator):
        return await delete_target(name=name, force=force, operator=operator, session=session)
    t = await resolve_route_target(session, operator.tenant_id, name)
    refs = await count_graph_node_refs(session, t.id)
    if refs > 0 and not force:
        _raise_target_has_references(t, refs)
    return await _dispatch_targets_write(
        operator, "targets.remove", {"target_id": str(t.id), "force": force}
    )
