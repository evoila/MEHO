# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Create + probe write-back + operator lifecycle service for doc collections.

Three write paths against a :class:`~meho_backplane.db.models.DocCollection`
row. :func:`create_doc_collection` (#1739) registers a new row, modelled on
``create_target``: ``tenant_id`` from the operator (never the body), the
``backend.type`` validated against the search-backend registry with a
structured 422 (the ``create_target`` unknown-product shape), an
``IntegrityError`` on a cross-scope ``collection_key`` collision mapped to
409, and the ``meho.docs.collections.create`` audit op bound so the write
joins the ``op_id="meho.docs.*"`` who-touched trail. The other two are
modelled on the ``probe_target`` / connector-enable precedents:

* :func:`probe_collection` — resolve the row's backend, read its typed
  :class:`~meho_backplane.docs_search.backends.base.BackendReadiness`, and
  persist ``readiness`` / ``doc_count`` / ``last_ingested_at`` + the
  ``status`` transition **on success only**. A probe that raises
  :class:`~meho_backplane.auth.corpus.CorpusUnavailable` leaves the row
  untouched — the same success-only write-back ``probe_target`` uses for
  ``Target.fingerprint`` (``api/v1/targets.py``). The caller (the probe
  route) owns the transaction boundary; this function flushes but never
  commits, so the route's ``async with session.begin()`` is the commit /
  rollback unit.
* :func:`set_collection_enabled` — the operator enable/disable transition,
  guarded by :data:`~meho_backplane.docs_collections.lifecycle.OPERATOR_TRANSITIONS`
  and idempotent (a re-call against an already-at-target row writes
  nothing).

Both change a global (``tenant_id IS NULL``) row only for a platform admin,
the same rule :func:`update_doc_collection` applies.

Both reflect state the backend / operator owns; neither triggers ingest
or a rebuild (out of scope per #1555 — the heavy ingest is the ops side,
meho probes + reflects).
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Final

import structlog
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.corpus import assert_corpus_host_allowed, corpus_endpoint_host
from meho_backplane.auth.operator import Operator
from meho_backplane.db.models import DocCollection as DocCollectionORM
from meho_backplane.docs_collections.lifecycle import (
    STATUS_DISABLED,
    STATUS_PROVISIONING,
    apply_operator_transition,
    apply_probe_transition,
    status_for_readiness,
)
from meho_backplane.docs_collections.schemas import (
    DocCollectionBackend,
    DocCollectionCreate,
    DocCollectionUpdate,
)
from meho_backplane.docs_search.backends import BackendReadiness, resolve_backend
from meho_backplane.docs_search.backends.corpus_http import CORPUS_HTTP_BACKEND_TYPE
from meho_backplane.docs_search.backends.registry import all_backends
from meho_backplane.settings import get_settings
from meho_backplane.targets.ssrf_guard import (
    TargetDestinationBlockedError,
    assert_public_destination_async,
)

__all__ = [
    "DocCollectionBackendTypeError",
    "DocCollectionConflictError",
    "DocCollectionEndpointError",
    "DocCollectionGlobalError",
    "DocCollectionGlobalUpdateForbiddenError",
    "DocCollectionNotDisabledError",
    "create_doc_collection",
    "delete_doc_collection",
    "probe_collection",
    "set_collection_enabled",
    "update_doc_collection",
]

_log = structlog.get_logger(__name__)

#: Canonical audit op_id for the create — the SAME ``meho.docs.*`` family
#: the list route / lifecycle verbs bind, so a ``query_audit`` filter on
#: ``op_id="meho.docs.*"`` catches the registration transport-independently
#: (G4.5-T8 #1549). ``op_class="write"`` — create mutates the registry.
_CREATE_OP_ID = "meho.docs.collections.create"

#: Canonical audit op_id for the delete (#2487). Same ``meho.docs.*``
#: family as create / list / the lifecycle verbs, so a deregistration is
#: caught by the same ``op_id="meho.docs.*"`` who-touched filter.
#: ``op_class="write"`` — a delete mutates the registry.
_DELETE_OP_ID = "meho.docs.collections.delete"

#: Canonical audit op_id for the in-place backend-ref update (#3601). Same
#: ``meho.docs.*`` family as create / delete / list / the lifecycle verbs,
#: so a repoint is caught by the same ``op_id="meho.docs.*"`` who-touched
#: filter. ``op_class="write"`` — an update mutates the registry.
_UPDATE_OP_ID = "meho.docs.collections.update"


class DocCollectionBackendTypeError(Exception):
    """The ``backend.type`` is not a registered search backend.

    Carries the structured 422 ``detail`` the create fronts surface so an
    operator who typed an unroutable backend type sees the registered set
    at create time instead of an opaque 503 at probe/search time. The
    detail shape mirrors ``create_target``'s ``unknown_product`` 422 (a
    stable ``kind`` code + the offending value + the valid set + a human
    ``message``).
    """

    def __init__(self, backend_type: str, valid_types: list[str]) -> None:
        self.backend_type = backend_type
        self.valid_types = valid_types
        self.detail: dict[str, object] = {
            "kind": "unknown_backend_type",
            "backend_type": backend_type,
            "valid_backend_types": valid_types,
            "message": (
                f"backend.type={backend_type!r} is not a registered search "
                f"backend; pick one of {valid_types!r}. An unroutable "
                f"collection would commit but fail every probe / search with "
                f"a 503."
            ),
        }
        super().__init__(self.detail["message"])


class DocCollectionConflictError(Exception):
    """A collection with this ``collection_key`` already exists in the scope.

    Raised when the create's flush hits one of the two partial-unique
    indexes (global ``collection_key`` / per-tenant
    ``(tenant_id, collection_key)``). The fronts map it to 409 (REST) /
    ``-32602`` (MCP) so a cross-scope collision is a typed conflict, not
    an opaque 500 / IntegrityError.
    """

    def __init__(self, collection_key: str, *, tenant_scoped: bool) -> None:
        self.collection_key = collection_key
        self.tenant_scoped = tenant_scoped
        scope = "tenant" if tenant_scoped else "global"
        super().__init__(f"doc collection {collection_key!r} already exists in the {scope} scope")


class DocCollectionEndpointError(Exception):
    """The ``backend.ref`` corpus endpoint is not an allowed destination.

    A ``corpus-http`` collection's ``backend.ref["endpoint"]`` (alias
    ``url``) is the URL the federation transport later dials with a
    credential attached. Left unscreened, a ``tenant_admin`` could point it
    at ``http://``, loopback, RFC 1918 space, or ``169.254.169.254`` (cloud
    metadata) — a credential-capture + SSRF path. The create rejects a non-``https`` or
    non-public endpoint here so it never persists, mirroring the
    ``create_target`` SSRF screen. Carries a structured 422 ``detail`` (a
    stable ``kind`` + a human ``message``); it never echoes any resolved
    address, so the error is not an internal-DNS oracle.
    """

    def __init__(self, endpoint: str, reason: str) -> None:
        self.endpoint = endpoint
        self.detail: dict[str, object] = {
            "kind": "endpoint_not_allowed",
            "endpoint": endpoint,
            "message": (
                f"backend.ref endpoint {endpoint!r} is not allowed: {reason}. "
                f"The corpus endpoint must be an https:// URL that resolves to "
                f"a public address; an on-prem corpus on private space is opted "
                f"in via MEHO_TARGET_SSRF_ALLOWLIST."
            ),
        }
        super().__init__(self.detail["message"])


class DocCollectionGlobalUpdateForbiddenError(Exception):
    """Changing a global (platform-owned) collection needs the platform seat.

    A row with ``tenant_id IS NULL`` is a shared platform-catalogue entry
    every tenant sees; repointing its backend, turning it off or on, or
    probing it (the probe writes its status) is a platform action, not a
    tenant one. Raised by :func:`update_doc_collection`,
    :func:`set_collection_enabled` and :func:`probe_collection` through
    :func:`_require_platform_seat_for_global`. The routes' ``tenant_admin``
    floor authorises a
    tenant to edit *its own* rows; crossing into the platform catalogue is
    the orthogonal ``platform_admin`` capability — the same seat
    :func:`~meho_backplane.auth.rbac.authorize_tenant_scope` requires for a
    cross-tenant claim (#1638). A ``tenant_admin`` without ``platform_admin``
    is refused here so a tenant admin is never silently widened to the
    all-tenant catalogue (evoila/meho#3601). Carries a structured ``detail``
    the fronts map to a typed refusal (REST 403 / MCP ``-32602``); it never
    echoes a resolved address, so it is not an internal-topology oracle.
    """

    def __init__(self, collection_key: str) -> None:
        self.collection_key = collection_key
        self.detail: dict[str, object] = {
            "error": "global_collection_update_forbidden",
            "collection_key": collection_key,
            "message": (
                f"doc collection {collection_key!r} is a global "
                f"(platform-owned) row; changing it (update, enable, "
                f"disable, probe) requires the platform_admin capability, "
                f"not tenant_admin alone. A tenant-owned collection is "
                f"changeable by its tenant_admin."
            ),
        }
        super().__init__(self.detail["message"])


def _require_platform_seat_for_global(operator: Operator, collection: DocCollectionORM) -> None:
    """Refuse a change to a global row unless *operator* is a platform admin.

    A tenant-owned row passes. A global row (``tenant_id IS NULL``) passes
    only for ``operator.platform_admin``; otherwise this raises
    :class:`DocCollectionGlobalUpdateForbiddenError` (REST 403 / MCP
    ``-32602``) before the row is touched. Every service function that
    writes a row it did not create calls this first, so each front (REST,
    console, MCP) gets the same check.
    """
    if collection.tenant_id is None and not operator.platform_admin:
        raise DocCollectionGlobalUpdateForbiddenError(collection.collection_key)


def _validate_backend_type(backend_type: str) -> None:
    """Reject a ``backend.type`` that is not a registered search backend.

    Validates against
    :func:`~meho_backplane.docs_search.backends.registry.all_backends` so an
    unroutable type is a structured 422 (:class:`DocCollectionBackendTypeError`)
    at write time, not a deferred probe-time 503. ``all_backends`` is
    populated at import time (the adapters self-register), so the set is
    non-empty in every real deploy; an empty registry would be a boot-order
    bug, and validating against an empty set would reject every write, so —
    matching ``create_target``'s empty-registry skip — enforcement only fires
    when the registry is populated. Shared by the create and update paths so
    both apply the identical registry gate.
    """
    valid_types = sorted(all_backends())
    if valid_types and backend_type not in valid_types:
        raise DocCollectionBackendTypeError(backend_type, valid_types)


async def _screen_backend_endpoint(backend: DocCollectionBackend) -> None:
    """Reject a ``corpus-http`` backend whose endpoint MEHO would not dial.

    Extracts the corpus endpoint from ``backend.ref`` (the ``endpoint`` key,
    alias ``url``) and screens it with the shared target SSRF guard —
    ``https`` scheme + a public, allowlist-aware host — the same
    :func:`~meho_backplane.targets.ssrf_guard.assert_public_destination_async`
    the connector target dial uses. The host must also be one the deployment
    named as a docs service
    (:func:`~meho_backplane.auth.corpus.assert_corpus_host_allowed`: the host
    of ``CORPUS_URL`` or an entry of ``CORPUS_ALLOWED_HOSTS``), so a tenant
    cannot point a collection at any other server. An explicit ``answer_endpoint`` (#3911,
    the opted-in answer endpoint) or ``read_endpoint`` (#3948, the opted-in
    read endpoint) is a dialed URL too and is screened the same way. Absent
    endpoint (the legacy global
    ``settings.corpus_url`` deploy, or a deliberate ``ref={}`` repoint that
    falls back to it) is nothing to screen here; that global is
    deployment-owned and screened at dial time. Only ``corpus-http`` names a
    dialed URL, so the screen is scoped to that backend type. Shared by the
    create and update paths so a repoint is screened identically to a create.
    """
    if backend.type != CORPUS_HTTP_BACKEND_TYPE:
        return
    ref = backend.ref
    dialed = (
        ref.get("endpoint") or ref.get("url"),
        ref.get("answer_endpoint"),
        ref.get("read_endpoint"),
    )
    for raw in dialed:
        endpoint = raw.strip() if isinstance(raw, str) else None
        if not endpoint:
            continue
        try:
            host = corpus_endpoint_host(endpoint)
            assert_corpus_host_allowed(host, get_settings())
            await assert_public_destination_async(host)
        except TargetDestinationBlockedError as exc:
            raise DocCollectionEndpointError(endpoint, str(exc)) from exc


async def create_doc_collection(
    session: AsyncSession,
    operator: Operator,
    body: DocCollectionCreate,
) -> DocCollectionORM:
    """Register a new doc collection in the operator's tenant.

    Mirrors :func:`~meho_backplane.api.v1.targets.create_target`:
    ``tenant_id`` is always the operator's (the body cannot override it);
    ``id`` / timestamps are generated server-side; ``status`` defaults to
    ``provisioning`` (a follow-up probe promotes it to ``ready``).
    ``backend.type`` is validated against
    :func:`~meho_backplane.docs_search.backends.registry.all_backends`
    before the insert so an unroutable type is a structured 422
    (:class:`DocCollectionBackendTypeError`), not a deferred probe-time
    503. A cross-scope ``collection_key`` collision surfaces as a typed
    :class:`DocCollectionConflictError` (409), not an opaque IntegrityError.

    The caller owns the transaction boundary (the route's
    ``async with session.begin()``); this function flushes but never
    commits, so a downstream failure rolls the insert back.

    Args:
        session: Active async session inside the front's open transaction.
        operator: The verified operator; ``operator.tenant_id`` is the
            row's tenant — the body's ``tenant_id`` (if any) is ignored
            (the schema forbids it).
        body: The validated create request.

    Returns:
        The flushed :class:`DocCollectionORM` row (``id`` / timestamps
        populated).

    Raises:
        DocCollectionBackendTypeError: ``backend.type`` is not registered;
            the front maps it to 422.
        DocCollectionConflictError: a collection with this ``collection_key``
            already exists in the operator's scope; the front maps it to 409.
        DocCollectionEndpointError: the ``corpus-http`` ``backend.ref``
            endpoint is not an ``https`` public destination; the front maps
            it to 422.
    """
    # Bind the canonical op_id up-front so a persisted audit row is
    # filterable by ``op_id="meho.docs.*"`` even if the insert raises
    # below (G4.5-T8 #1549). ``op_class="write"`` — create mutates the
    # registry.
    structlog.contextvars.bind_contextvars(
        audit_op_id=_CREATE_OP_ID,
        audit_op_class="write",
        row_is_audit_query=False,
    )

    # Validate ``backend.type`` against the registry BEFORE the insert so
    # the operator sees the registered set at create time (see
    # :func:`_validate_backend_type`).
    _validate_backend_type(body.backend.type)

    # Screen the corpus endpoint BEFORE the insert so a non-https / non-public
    # destination is rejected at create (a structured 422), never persisted
    # and never dialed with a credential (#290).
    await _screen_backend_endpoint(body.backend)

    now = datetime.now(UTC)
    row = DocCollectionORM(
        id=uuid.uuid4(),
        tenant_id=operator.tenant_id,
        collection_key=body.collection_key,
        vendor=body.vendor,
        products=list(body.products),
        description=body.description,
        when_to_use=body.when_to_use,
        backend={"type": body.backend.type, "ref": dict(body.backend.ref)},
        status=STATUS_PROVISIONING,
        last_ingested_at=None,
        doc_count=None,
        readiness=None,
        extras=dict(body.extras),
        created_at=now,
        updated_at=now,
    )
    session.add(row)
    try:
        await session.flush()
    except IntegrityError as exc:
        raise DocCollectionConflictError(
            body.collection_key,
            tenant_scoped=operator.tenant_id is not None,
        ) from exc

    _log.info(
        "doc_collection_created",
        collection_key=row.collection_key,
        tenant_scope="tenant" if row.tenant_id is not None else "global",
        backend_type=body.backend.type,
        status=row.status,
    )
    return row


async def _apply_backend_repoint(
    collection: DocCollectionORM,
    backend: DocCollectionBackend,
) -> bool:
    """Validate + screen a replacement backend, writing it when it changed.

    Runs the SAME ``backend.type`` registry check and ``https`` / SSRF
    endpoint screen the create path runs — both raise *before* the row is
    mutated (:class:`DocCollectionBackendTypeError` / :class:`DocCollectionEndpointError`)
    so a rejected repoint leaves the row untouched — then writes the new
    binding only when it differs from the stored one. Returns whether the
    backend actually changed; the caller resets readiness on a change.
    """
    _validate_backend_type(backend.type)
    await _screen_backend_endpoint(backend)
    new_backend: dict[str, object] = {"type": backend.type, "ref": dict(backend.ref)}
    if new_backend == collection.backend:
        return False
    collection.backend = new_backend
    return True


#: ``backend.ref`` keys that turn on an optional backend method, not *which*
#: corpus the collection reads: the upstream-answer opt-in and its explicit
#: endpoint (#3911), and the read opt-in and its explicit endpoint (#3948).
#: Changing only these leaves the probed liveness valid.
_ANSWER_REF_KEYS: Final[frozenset[str]] = frozenset(
    {"answer", "answer_endpoint", "read", "read_endpoint"}
)


def _is_answer_only_change(previous: object, current: Mapping[str, Any]) -> bool:
    """Whether a backend repoint changed only the opt-in keys (#3911, #3948).

    ``True`` when the backend ``type`` is the same and every ``ref`` key that
    differs is in :data:`_ANSWER_REF_KEYS`. Such an update toggles where
    ``ask_docs`` answers come from or whether ``read_docs`` may read, not the
    corpus the readiness probe checked, so it must not reset the row to
    ``provisioning``. A change to
    the type, endpoint, audience or any other ref key still does.
    """
    if not isinstance(previous, Mapping) or previous.get("type") != current.get("type"):
        return False
    previous_ref = previous.get("ref")
    current_ref = current.get("ref")
    old = previous_ref if isinstance(previous_ref, Mapping) else {}
    new = current_ref if isinstance(current_ref, Mapping) else {}
    changed = {key for key in old.keys() | new.keys() if old.get(key) != new.get(key)}
    return bool(changed) and changed <= _ANSWER_REF_KEYS


def _reset_readiness_after_repoint(collection: DocCollectionORM) -> None:
    """Clear the stale probe-written liveness and re-provision (unless disabled).

    The cached ``readiness`` / ``doc_count`` / ``last_ingested_at`` described
    the OLD endpoint, so they are always stale after a repoint. A
    non-``disabled`` collection returns to ``provisioning`` so a follow-up
    probe re-validates against the new endpoint (mirroring create's status
    semantics); an operator's explicit ``disabled`` is preserved — a repoint
    never silently re-enables it, the same "operator intent outranks a
    liveness signal" rule the probe machine enforces.
    """
    collection.readiness = None
    collection.doc_count = None
    collection.last_ingested_at = None
    if collection.status != STATUS_DISABLED:
        collection.status = STATUS_PROVISIONING


async def update_doc_collection(
    session: AsyncSession,
    operator: Operator,
    collection: DocCollectionORM,
    body: DocCollectionUpdate,
) -> DocCollectionORM:
    """Update the mutable fields of an existing doc collection in place (#3601).

    The in-place repoint half of the registry — the counterpart to
    :func:`create_doc_collection` for a row that already exists. A migration-
    seeded collection carrying its own ``backend.ref["endpoint"]`` keeps
    dialing the old endpoint when a deployment moves its corpus (create 409s
    on the key, delete refuses a global row, and repointing the global
    ``CORPUS_URL`` env does not touch a row that carries its own ref), so
    ``search_docs`` / ``ask_docs`` fail closed. This writes the new binding.

    Only fields present in *body* are changed (``model_dump(exclude_unset=True)``
    — the ``update_target`` PATCH precedent); ``collection_key`` / ``tenant_id``
    / ``id`` / timestamps / probe-written liveness are never client-set.
    Editing a **global** (``tenant_id IS NULL``) row requires
    ``operator.platform_admin`` (:class:`DocCollectionGlobalUpdateForbiddenError`
    → 403 / ``-32602``) — the shared-catalogue platform seat — checked before
    any field validation. A supplied ``backend`` runs the create path's
    registry + endpoint screen (:func:`_apply_backend_repoint`) and, on an
    actual change, resets readiness (:func:`_reset_readiness_after_repoint`)
    -- unless only the ``answer`` / ``answer_endpoint`` (#3911) or ``read`` /
    ``read_endpoint`` (#3948) opt-in keys changed, which keeps ``status`` +
    liveness like a metadata-only change. The caller
    owns the transaction (the route's ``session.begin()``); this flushes but
    does not commit, so a downstream failure rolls the update back.
    """
    # Bind the canonical op_id up-front so the persisted audit row is
    # filterable by ``op_id="meho.docs.*"`` even when the guard refuses below
    # (create / delete bind identically). ``op_class="write"`` — an update
    # mutates the registry.
    structlog.contextvars.bind_contextvars(
        audit_op_id=_UPDATE_OP_ID,
        audit_op_class="write",
        row_is_audit_query=False,
    )

    # Platform-seat gate for the shared catalogue, checked first: a
    # tenant_admin editing a global row they are not entitled to must be told
    # *that*, before any field-level validation runs.
    _require_platform_seat_for_global(operator, collection)

    updates = body.model_dump(exclude_unset=True)

    backend_changed = False
    readiness_reset = False
    if "backend" in updates and body.backend is not None:
        previous_backend = collection.backend
        backend_changed = await _apply_backend_repoint(collection, body.backend)
        readiness_reset = backend_changed and not _is_answer_only_change(
            previous_backend, collection.backend
        )
    if "description" in updates:
        collection.description = body.description
    if "when_to_use" in updates:
        collection.when_to_use = body.when_to_use
    if "products" in updates and body.products is not None:
        collection.products = list(body.products)
    if readiness_reset:
        _reset_readiness_after_repoint(collection)

    collection.updated_at = datetime.now(UTC)
    await session.flush()

    _log.info(
        "doc_collection_updated",
        collection_key=collection.collection_key,
        tenant_scope="tenant" if collection.tenant_id is not None else "global",
        fields=sorted(updates.keys()),
        backend_changed=backend_changed,
        readiness_reset=readiness_reset,
        status=collection.status,
    )
    return collection


class DocCollectionGlobalError(Exception):
    """A tenant admin cannot delete a global (platform-owned) collection row.

    A row with ``tenant_id IS NULL`` is a shared platform-catalogue entry
    every tenant sees; removing it is an ops/platform action, out of the
    tenant API (#2487). Carries a structured ``detail`` the fronts map to a
    typed refusal (REST 403 / MCP ``-32602``) so the caller sees *why* the
    delete was refused, not an opaque conflict. The tenant-owned row that
    *shadows* a global key is deletable — deleting it simply un-shadows the
    global row (the resolver is tenant-first).
    """

    def __init__(self, collection_key: str) -> None:
        self.collection_key = collection_key
        self.detail: dict[str, object] = {
            "error": "global_collection",
            "collection_key": collection_key,
            "message": (
                f"doc collection {collection_key!r} is a global "
                f"(platform-owned) row; a tenant admin cannot delete it. "
                f"Only tenant-owned collections are deletable via this API."
            ),
        }
        super().__init__(self.detail["message"])


class DocCollectionNotDisabledError(Exception):
    """Only a disabled collection can be deleted — disable it first (#2487).

    The delete is a two-step (``disable`` → ``delete``): disabling first
    keeps the existing typed ``collection_disabled`` search rejection as the
    operator-visible warning window before the key 404s. Carries a
    structured ``detail`` (including the current ``status``) the fronts map
    to a typed refusal (REST 409 / MCP ``-32602``).
    """

    def __init__(self, collection_key: str, status: str) -> None:
        self.collection_key = collection_key
        self.status = status
        self.detail: dict[str, object] = {
            "error": "collection_not_disabled",
            "collection_key": collection_key,
            "status": status,
            "message": (
                f"doc collection {collection_key!r} is {status!r}, not "
                f"'disabled'; disable it first, then delete. The disable → "
                f"delete two-step gives searchers a terminal "
                f"'collection_disabled' warning window before the key 404s."
            ),
        }
        super().__init__(self.detail["message"])


async def delete_doc_collection(
    session: AsyncSession,
    operator: Operator,
    collection: DocCollectionORM,
) -> None:
    """Deregister a disabled, tenant-owned collection, freeing its key (#2487).

    The delete half of the registry, the counterpart to
    :func:`create_doc_collection`. Hard-deletes the resolved row (nothing
    FK-references ``doc_collections``, so there is no cascade to reason
    about) which frees its ``collection_key`` for a re-``create`` under the
    same key — the recovery loop that motivated the issue (a collection
    mis-registered under the wrong ``backend.type`` / ``ref`` could never be
    fixed under its own key while ``disable`` only flipped ``status``).

    Two guards, checked in order:

    1. **Tenant-owned only.** A global row (``tenant_id IS NULL``) is a
       shared platform-catalogue entry; a tenant admin removing it would
       delete a row every tenant sees. Refused with
       :class:`DocCollectionGlobalError` (REST 403 / MCP ``-32602``). This
       is checked first: a tenant admin must never be told "disable it
       first" for a global row they cannot delete at all.
    2. **Disabled-first.** A collection that is not ``disabled`` is refused
       with :class:`DocCollectionNotDisabledError` (REST 409 / MCP
       ``-32602``). The disable → delete two-step keeps the typed
       ``collection_disabled`` search rejection as the warning window before
       the key 404s.

    The caller owns the transaction boundary (the route's ``get_session``
    ``session.begin()``); this function flushes the delete but does not
    commit, so a downstream failure rolls it back.

    Args:
        session: Active async session inside the front's open transaction.
        operator: The verified operator (tenant scope already applied by the
            resolver that produced *collection*); bound for audit
            attribution.
        collection: The resolved ORM row to deregister.

    Raises:
        DocCollectionGlobalError: *collection* is a global row; the front
            maps it to 403 / ``-32602``.
        DocCollectionNotDisabledError: *collection* is not ``disabled``;
            the front maps it to 409 / ``-32602``.
    """
    # Bind the canonical op_id up-front so the persisted audit row is
    # filterable by ``op_id="meho.docs.*"`` even when a guard refuses below
    # (the create binds identically). ``op_class="write"`` — a delete
    # mutates the registry.
    structlog.contextvars.bind_contextvars(
        audit_op_id=_DELETE_OP_ID,
        audit_op_class="write",
        row_is_audit_query=False,
    )

    if collection.tenant_id is None:
        raise DocCollectionGlobalError(collection.collection_key)
    if collection.status != STATUS_DISABLED:
        raise DocCollectionNotDisabledError(collection.collection_key, collection.status)

    await session.delete(collection)
    await session.flush()

    _log.info(
        "doc_collection_deleted",
        collection_key=collection.collection_key,
        tenant_scope="tenant",
        status=collection.status,
    )


async def probe_collection(
    session: AsyncSession,
    operator: Operator,
    collection: DocCollectionORM,
) -> BackendReadiness:
    """Probe *collection*'s backend and persist its liveness on success.

    Resolves the row's ``backend{type, ref}`` to its concrete adapter
    (:func:`~meho_backplane.docs_search.backends.resolve_backend`), reads
    the typed :class:`BackendReadiness`, then — **only when the probe
    succeeds** — writes ``readiness`` / ``doc_count`` / ``last_ingested_at``
    and transitions ``status`` (``provisioning`` / ``rebuilding`` →
    ``ready`` once the index is built, ``ready`` → ``rebuilding`` when it
    is not).

    Args:
        session: Active async session inside the route's open
            transaction. This function flushes the row write but does not
            commit; the route's ``session.begin()`` owns commit / rollback.
        operator: The verified operator whose JWT the backend adapter
            forwards to probe under the operator identity.
        collection: The resolved ORM row to probe and write back to.

    Returns:
        The :class:`BackendReadiness` snapshot that was persisted.

    Raises:
        DocCollectionGlobalUpdateForbiddenError: *collection* is a global
            row and *operator* is not a platform admin. Checked before the
            backend is called; the row is left untouched; HTTP 403.
        CorpusUnavailable: the backend is unconfigured / unreachable /
            non-2xx / malformed, **or** the row routes to no registered
            backend. The row is left untouched (success-only write-back);
            the route maps this to HTTP 503.
        DocCollectionStateError: the readiness implies a status the
            lifecycle forbids from the current state (e.g. a probe against
            a ``disabled`` row). The row is left untouched; HTTP 409.
    """
    _require_platform_seat_for_global(operator, collection)

    # ``resolve_backend`` raises CorpusUnavailable for an unroutable row —
    # the same 503 arm the search path uses, no new taxonomy. Bundles the
    # adapter with the row's ``backend.ref``.
    resolved = resolve_backend(collection)
    readiness = await resolved.backend.probe(operator, backend_ref=resolved.ref)

    target_status = status_for_readiness(readiness)
    new_status = apply_probe_transition(
        collection_key=collection.collection_key,
        from_status=collection.status,
        to_status=target_status,
    )

    # Success-only write-back. Everything below this line runs only after
    # the probe returned (a raise above left the row untouched).
    collection.readiness = dict(readiness.detail)
    collection.doc_count = readiness.doc_count
    collection.last_ingested_at = readiness.last_ingested_at
    collection.status = new_status
    collection.updated_at = datetime.now(UTC)
    await session.flush()

    _log.info(
        "doc_collection_probed",
        collection_key=collection.collection_key,
        tenant_scope="tenant" if collection.tenant_id is not None else "global",
        index_built=readiness.index_built,
        doc_count=readiness.doc_count,
        status=new_status,
    )
    return readiness


async def set_collection_enabled(
    session: AsyncSession,
    operator: Operator,
    collection: DocCollectionORM,
    *,
    enabled: bool,
) -> bool:
    """Enable or disable *collection*, guarded + idempotent.

    ``enabled=False`` transitions any live state to ``disabled``;
    ``enabled=True`` returns a disabled collection to ``provisioning`` (a
    follow-up probe promotes it to ``ready``). A re-call against an
    already-at-target row is a no-op — no write, no timestamp bump.

    A global row (``tenant_id IS NULL``) is turned off or on only by a
    platform admin, the same rule as :func:`update_doc_collection`. The
    check runs first, so a tenant admin is refused even when the row is
    already at the target status.

    Args:
        session: Active async session inside the route's transaction.
        operator: The verified operator making the change.
        collection: The resolved ORM row to transition.
        enabled: ``True`` → enable (→ ``provisioning``); ``False`` →
            ``disabled``.

    Returns:
        ``True`` when the row's status actually changed (a write
        happened), ``False`` on the idempotent no-op path.

    Raises:
        DocCollectionGlobalUpdateForbiddenError: *collection* is a global
            row and *operator* is not a platform admin; HTTP 403. The row is
            left untouched.
        DocCollectionStateError: the move is forbidden from the current
            state; HTTP 409. The row is left untouched.
    """
    _require_platform_seat_for_global(operator, collection)
    target_status = STATUS_PROVISIONING if enabled else STATUS_DISABLED
    new_status = apply_operator_transition(
        collection_key=collection.collection_key,
        from_status=collection.status,
        to_status=target_status,
    )
    if new_status == collection.status:
        # Idempotent no-op — already at target.
        return False
    collection.status = new_status
    collection.updated_at = datetime.now(UTC)
    await session.flush()
    _log.info(
        "doc_collection_lifecycle_set",
        collection_key=collection.collection_key,
        tenant_scope="tenant" if collection.tenant_id is not None else "global",
        enabled=enabled,
        status=new_status,
    )
    return True
