# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``SensorAdminService`` -- tenant-scoped CRUD over the ``sensor`` table.

Task #2503 under Initiative #2416 (parent goal #221). The single code
path the REST routes (:mod:`meho_backplane.api.v1.sensors`), MCP verbs
(:mod:`meho_backplane.mcp.tools.sensors`), and Go CLI verbs
(``cli/internal/cmd/sensor``) all dispatch through, so the tenant
boundary, the safe-only create guard, and the audit contract are enforced
in one place. Mirrors :class:`~meho_backplane.scheduler.service.SchedulerAdminService`.

Concurrency model
-----------------

Stateless and method-scoped: each public method opens its own
:class:`~sqlalchemy.ext.asyncio.AsyncSession` via
:func:`~meho_backplane.db.engine.get_sessionmaker`, commits, and closes.
No shared transaction state across calls.

Tenant scoping
--------------

Every public method takes ``tenant_id`` as the first parameter and every
query starts with ``WHERE tenant_id = :tenant_id`` so cross-tenant rows
are structurally invisible: a ``get`` / ``delete`` against another
tenant's sensor returns ``None`` / ``False`` (the 404 the route renders),
never the other tenant's row.

RBAC
----

This service does **not** enforce roles -- the REST routes / MCP tools /
CLI verbs own the :func:`~meho_backplane.auth.rbac.require_role` gate
(``operator`` for list, ``tenant_admin`` for create / delete).

Error contract
--------------

* :class:`SensorIdentitySubForbiddenError` -- ``identity_sub`` names a
  principal the creator does not own (neither the ``"__sensor__"`` sentinel
  nor ``created_by_sub``). Mapped to 422.
* :class:`SensorOperationNotFoundError` -- ``(connector_id, op_id)`` does
  not resolve to a descriptor visible to *tenant_id*. Mapped to 422.
* :class:`SensorRequiresSafeOperationError` -- the resolved descriptor's
  ``safety_level`` is not ``safe``. Mapped to 422.
* :class:`SensorNameConflictError` -- the ``(tenant_id, name)`` pair is
  already taken. Mapped to 409.
* :class:`SensorConnectorMismatchError` -- the connector does not fit the
  target's product and version, and the create did not set ``force``.
  Mapped to 422.
* :class:`SensorTargetNeverAnsweredError` -- the target's last probe failed
  and no call to it has worked yet, and the create did not set ``force``.
  Mapped to 422.
* List / get / delete signal *absence* via ``None`` / ``False`` rather
  than an exception, so the 404-vs-existence-leak collapse stays trivial
  at the boundary.
"""

from __future__ import annotations

import base64
import binascii
import uuid
from collections.abc import Sequence
from datetime import datetime

import structlog
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.checks.connector_fit import (
    connector_fit_for_target,
    target_never_answered,
    with_connector_fit,
)
from meho_backplane.checks.repository import create_sensor, list_sensor_results
from meho_backplane.checks.runner_binding import bind_sensor_to_runner, require_runner_can_run
from meho_backplane.checks.schemas import (
    SensorConnectorFit,
    SensorCreate,
    SensorRead,
    SensorResultListResponse,
    SensorResultRead,
    SensorResultsQuery,
)
from meho_backplane.db.connector_usage_lock import lock_connector_usage_shared
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    EndpointDescriptor,
    GraphNode,
    GraphNodeIdentity,
    Sensor,
    SensorResult,
)
from meho_backplane.op_classes import call_always_waits, is_safe_write
from meho_backplane.operations._lookup import (
    lookup_descriptor,
    parse_connector_id,
    visible_scope_clause,
)
from meho_backplane.operations.secret_ref import call_sets_secret_ref
from meho_backplane.targets.never_answered import NEVER_ANSWERED_TEXT

__all__ = [
    "SensorAdminService",
    "SensorConnectorMismatchError",
    "SensorGraphNodeNotFoundError",
    "SensorIdentitySubForbiddenError",
    "SensorNameConflictError",
    "SensorOperationNotFoundError",
    "SensorRequiresNoPersonError",
    "SensorRequiresReadOperationError",
    "SensorRequiresSafeOperationError",
    "SensorResultsCursorError",
    "SensorTargetNeverAnsweredError",
    "resolve_sensor_graph_node_id",
]


#: The sentinel ``sub`` a Sensor dispatches under when the creator names no
#: identity of their own. Mirrors :attr:`SensorCreate.identity_sub`'s default
#: and the ``sensor.identity_sub`` column default in ``db/models/checks.py``.
SENSOR_IDENTITY_SENTINEL: str = "__sensor__"


#: Default per-call paging cap for :meth:`SensorAdminService.list_`.
#: Mirrors the scheduler admin service.
DEFAULT_LIST_LIMIT: int = 100

#: Hard upper bound on the paging cap. Mirrors the scheduler admin service
#: so an operator scripting a bulk fetch can pass ``--limit 500``.
MAX_LIST_LIMIT: int = 500


class SensorOperationNotFoundError(Exception):
    """Raised when ``(connector_id, op_id)`` resolves to no descriptor.

    The ``connector_id`` is parsed into ``(product, version, impl_id)``
    and, with ``op_id``, looked up against ``endpoint_descriptor`` (tenant
    -scoped then global). No enabled descriptor -> the op is unknown or
    disabled; the boundary maps this to 422 ``sensor_operation_not_found``.
    """

    #: Machine-readable error code the boundary surfaces on every transport
    #: so a caller branches on the string, not on prose.
    error_code = "sensor_operation_not_found"

    def __init__(self, connector_id: str, op_id: str) -> None:
        self.connector_id = connector_id
        self.op_id = op_id
        super().__init__(
            f"no enabled operation {op_id!r} on connector {connector_id!r} "
            "is visible to this tenant",
        )


class SensorRequiresSafeOperationError(Exception):
    """Raised when a Sensor's op is not ``safety_level='safe'`` (#2503).

    A Sensor registration accepts only operations whose ``safety_level``
    is ``safe``: a Sensor is evaluated unattended on a schedule, so
    binding a ``caution`` / ``dangerous`` op to it would run a
    side-effecting or destructive op without a human in the loop. Refused
    at create; the boundary maps it to 422 ``sensor_requires_safe_operation``
    (the MCP transport surfaces the same code as an invalid-params error).

    This is a **create-time honesty guard**. The dispatch-time policy gate
    (:func:`meho_backplane.operations.dispatcher.dispatch`) does run on every
    #2505 evaluation, but for the sensor runner's synthetic ``USER`` operator it
    fails closed at dispatch only for the ``destructive`` and
    ``requires_approval`` tiers -- it does not re-consult ``safety_level`` for
    the ``caution`` / ``dangerous`` tiers on that path. The safe-tier floor for
    a re-ingested op is re-asserted separately by the runner itself
    (:func:`meho_backplane.checks.runner._run_evaluation`, #303): a sensored op
    re-classified above ``safe`` after create records ``unknown`` instead of
    dispatching.
    """

    #: Machine-readable error code surfaced on every transport.
    error_code = "sensor_requires_safe_operation"

    def __init__(self, connector_id: str, op_id: str, safety_level: str) -> None:
        self.connector_id = connector_id
        self.op_id = op_id
        self.safety_level = safety_level
        super().__init__(
            f"operation {op_id!r} on connector {connector_id!r} has "
            f"safety_level={safety_level!r}; a Sensor may reference only "
            "safe operations (it is evaluated unattended)",
        )


class SensorRequiresReadOperationError(SensorRequiresSafeOperationError):
    """Raised when a Sensor's op is ``safe`` but changes something.

    A few writes are ``safe`` because they need no approval, for example the
    GitHub ticket writes (``docs/decisions/2026-11-02-github-ticket-writes-are-safe.md``).
    Their connector marks them as safe writes
    (:func:`meho_backplane.op_classes.is_safe_write`). A Sensor would run
    such a write on every tick with no person, so it is refused like any other
    non-read. Same error code and status as the parent class.
    """

    def __init__(self, connector_id: str, op_id: str, safety_level: str) -> None:
        super().__init__(connector_id, op_id, safety_level)
        self.args = (
            f"operation {op_id!r} on connector {connector_id!r} is a write "
            f"(safety_level={safety_level!r}, but it changes the target); a Sensor "
            "may reference only reads (it is evaluated unattended)",
        )


class SensorRequiresNoPersonError(SensorRequiresSafeOperationError):
    """Raised when a Sensor's call waits for a person on every call.

    A ``safe`` read can still wait for a person because of what it reads,
    for example a ``proxmox.api.get`` of a file inside a guest
    (:func:`meho_backplane.op_classes.call_always_waits`). A Sensor runs with
    no person, so such a call is refused like a non-read. Same error code
    and status as the parent class.
    """

    def __init__(self, connector_id: str, op_id: str, safety_level: str) -> None:
        super().__init__(connector_id, op_id, safety_level)
        self.args = (
            f"operation {op_id!r} on connector {connector_id!r} with these params "
            "waits for a person on every call; a Sensor runs with no person, so it "
            "may reference only calls that run at once",
        )


class SensorNameConflictError(Exception):
    """Raised when the ``(tenant_id, name)`` pair is already taken.

    Sensors are referenced by name from Dashboards (#2506), so the name is
    unique per tenant (the ``sensor_tenant_name_idx`` unique index). A
    duplicate surfaces here after the flush-time
    :class:`~sqlalchemy.exc.IntegrityError`; the boundary maps it to 409
    ``sensor_name_conflict``.
    """

    #: Machine-readable error code surfaced on every transport.
    error_code = "sensor_name_conflict"

    def __init__(self, name: str) -> None:
        self.name = name
        super().__init__(f"a sensor named {name!r} already exists in this tenant")


class SensorConnectorMismatchError(Exception):
    """Raised when a new Sensor's connector does not fit its target.

    The target's detected product and version are outside what the
    connector declares, so the Sensor would read ``unknown`` at its first
    run. The create is refused unless it sets ``force``. The message is the
    plain warning, and names the connector that fits the target when there
    is one. The boundary maps it to 422 ``sensor_connector_mismatch``.
    """

    #: Machine-readable error code surfaced on every transport.
    error_code = "sensor_connector_mismatch"

    def __init__(
        self, warning: str, matching_connector_id: str | None, *, never_answered: bool = False
    ) -> None:
        self.warning = warning
        self.matching_connector_id = matching_connector_id
        self.never_answered = never_answered
        # A target that has never answered is named in the same refusal, so a
        # retry with force does not hide it.
        extra = f" {NEVER_ANSWERED_TEXT}" if never_answered else ""
        super().__init__(f"{warning}{extra} Set force to create the Sensor anyway.")


class SensorTargetNeverAnsweredError(Exception):
    """Raised when a new Sensor's target has never answered.

    The target's last probe failed and no call to it has worked yet, so the
    Sensor may never get a good result. The create is refused unless it sets
    ``force``. The boundary maps it to 422 ``sensor_target_never_answered``.
    """

    #: Machine-readable error code surfaced on every transport.
    error_code = "sensor_target_never_answered"

    def __init__(self) -> None:
        super().__init__(f"{NEVER_ANSWERED_TEXT} Set force to create the Sensor anyway.")


class SensorIdentitySubForbiddenError(Exception):
    """Raised when ``identity_sub`` names a principal the creator does not own.

    ``identity_sub`` is the ``sub`` the check runner dispatches every
    evaluation under (#2505), and it becomes the ``operator_sub`` on the audit
    row and the ``principal_sub`` on the broadcast event for a high-volume
    recurring stream. Left as caller-supplied free text (#2699) it let one
    operator attribute the sensor's dispatches to *any* principal they named,
    corrupting the audit ledger. The create choke point now accepts only the
    ``"__sensor__"`` sentinel or the creating operator's own sub
    (``created_by_sub``); any other value is refused here. The boundary maps it
    to 422 ``sensor_identity_sub_forbidden`` (the MCP transport surfaces the
    same code as an invalid-params error).

    This is **attribution-only**, not privilege escalation: ``identity_sub``
    selects no credentials (the credential cache keys on
    ``(tenant_id, target_id)`` with no identity component; the runner's
    downstream service-principal token is a separate axis, #2642), so the guard
    exists purely to keep the audit ledger honest.
    """

    #: Machine-readable error code surfaced on every transport.
    error_code = "sensor_identity_sub_forbidden"

    def __init__(self, identity_sub: str) -> None:
        self.identity_sub = identity_sub
        super().__init__(
            f"identity_sub {identity_sub!r} must be the {SENSOR_IDENTITY_SENTINEL!r} "
            "sentinel or the creating operator's own sub",
        )


class SensorResultsCursorError(Exception):
    """Raised when the evidence trend query's ``cursor`` is malformed (#2756).

    The trend query paginates by an opaque keyset ``cursor`` (base64url of the
    last row's ``evaluated_at``). A token that is not valid base64, or whose
    payload is not an ISO-8601 timestamp, is a client error -- surfaced here so
    the boundary renders a 422 ``sensor_results_invalid_cursor`` rather than
    silently ignoring the corrupt cursor and returning page one (which would
    make a scripted pager loop forever on the first page).
    """

    #: Machine-readable error code surfaced on every transport.
    error_code = "sensor_results_invalid_cursor"

    def __init__(self, cursor: str) -> None:
        self.cursor = cursor
        super().__init__("cursor is not a valid pagination token")


def _is_unique_violation(exc: IntegrityError) -> bool:
    """Return whether *exc* is a unique-constraint violation.

    Mirrors :func:`meho_backplane.agents.service._is_unique_violation` and
    the convention service: PG (asyncpg) exposes the SQLSTATE via
    ``orig.sqlstate`` -- ``23505`` is ``unique_violation``; SQLite emits the
    documented ``UNIQUE constraint failed`` substring. The ``pgcode``
    fallback survives a future psycopg wiring.

    Narrowing matters here because :meth:`SensorAdminService.create` can pass
    a cross-tenant ``tenant_id`` (platform-admin path): a bogus one trips the
    tenant FK, and a future tightening migration could add a CHECK. Those are
    genuine integrity failures, not a duplicate name -- returning ``False``
    lets them propagate as a 500 rather than a misleading 409
    ``sensor_name_conflict``.
    """
    orig = getattr(exc, "orig", None)
    sqlstate = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None)
    orig_msg = str(orig or exc)
    return sqlstate == "23505" or "UNIQUE constraint failed" in orig_msg


def _require_owned_identity_sub(identity_sub: str, created_by_sub: str) -> None:
    """Refuse an ``identity_sub`` the creator does not own (#2699).

    ``identity_sub`` is the ``sub`` the runner dispatches every evaluation under
    and the value audit-stamped as ``AuditLog.operator_sub`` / broadcast
    ``principal_sub``, so a caller may name only the ``"__sensor__"`` sentinel or
    their own sub. A pure in-memory ownership check that
    :meth:`SensorAdminService.create` runs before any DB read; it lives at the
    service (not the :class:`~meho_backplane.checks.schemas.SensorCreate`
    Pydantic model, which has no access to the authenticated operator) so REST,
    MCP, and the Go CLI are all covered in one place.
    """
    if identity_sub not in (SENSOR_IDENTITY_SENTINEL, created_by_sub):
        raise SensorIdentitySubForbiddenError(identity_sub)


def _row_to_read(row: Sensor) -> SensorRead:
    """Materialise a :class:`Sensor` ORM row as the wire shape.

    The ORM stores ``DateTime(timezone=True)`` columns as naive on
    aiosqlite (the unit-test path) and aware on PG; the schema accepts
    both. We do **not** force-attach UTC here -- that would lie about
    timezone on the SQLite path.
    """
    return SensorRead.model_validate(row, from_attributes=True)


def _result_to_read(row: SensorResult) -> SensorResultRead:
    """Materialise a :class:`SensorResult` ORM row as the wire shape (#2756).

    Same ``from_attributes`` posture as :func:`_row_to_read`: no force-attached
    UTC (the SQLite unit-test path stores naive), and the stored ``state`` is
    validated against the wire Literal on the way out (always valid -- the
    ``ck_sensor_results_state`` CHECK guarantees it).
    """
    return SensorResultRead.model_validate(row, from_attributes=True)


def _encode_results_cursor(evaluated_at: datetime) -> str:
    """Encode a keyset pagination cursor from a row's ``evaluated_at`` (#2756).

    The cursor is the last returned row's ``evaluated_at`` -- a total order
    within one sensor's history (:func:`record_sensor_result`'s monotonicity
    guard) -- base64url-encoded so it is opaque and URL-safe. Encoding the
    ISO-8601 string (not exposing the raw timestamp) signals it is a token to
    echo back verbatim, not a field to hand-edit into an aggregation knob.
    """
    return base64.urlsafe_b64encode(evaluated_at.isoformat().encode("utf-8")).decode("ascii")


def _decode_results_cursor(cursor: str | None) -> datetime | None:
    """Decode a keyset cursor to its ``evaluated_at`` boundary; ``None`` passes through.

    Raises
    ------
    SensorResultsCursorError
        The token is not valid base64url, or its payload is not an ISO-8601
        timestamp. The boundary maps it to 422 so a corrupt cursor fails loud
        rather than silently resetting the pager to page one.
    """
    if cursor is None:
        return None
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        return datetime.fromisoformat(raw.decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise SensorResultsCursorError(cursor) from exc


async def _lock_and_require_operation(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    payload: SensorCreate,
) -> None:
    """Take the shared connector-usage lock, then read the sensor's op again (#5027).

    Runs first in the sensor's write transaction. A connector delete holds
    the same lock in exclusive mode from its in-use check to its commit, so
    this waits for it; once it has committed, the op is gone and the create
    fails cleanly with :class:`SensorOperationNotFoundError` instead of
    saving a sensor for a deleted connector. Same scope rule as
    :func:`lookup_descriptor`.
    """
    await lock_connector_usage_shared(session)
    product, version, impl_id = parse_connector_id(payload.connector_id)
    found = await session.scalar(
        select(EndpointDescriptor.id)
        .where(
            visible_scope_clause(
                EndpointDescriptor,
                tenant_id=tenant_id,
                product=product,
                version=version,
                impl_id=impl_id,
            ),
            EndpointDescriptor.product == product,
            EndpointDescriptor.version == version,
            EndpointDescriptor.impl_id == impl_id,
            EndpointDescriptor.op_id == payload.op_id,
            EndpointDescriptor.is_enabled.is_(True),
        )
        .limit(1)
    )
    if found is None:
        raise SensorOperationNotFoundError(payload.connector_id, payload.op_id)


def _require_read(payload: SensorCreate, descriptor: EndpointDescriptor) -> None:
    """Refuse a Sensor whose op is not ``safe``, or is a ``safe`` write.

    Raises :class:`SensorRequiresSafeOperationError` for a non-safe op,
    :class:`SensorRequiresReadOperationError` for a safe op its connector
    marks as a safe write (:func:`~meho_backplane.op_classes.is_safe_write`)
    and :class:`SensorRequiresNoPersonError` for a call that waits for a
    person on every call (:func:`~meho_backplane.op_classes.call_always_waits`).
    """
    if descriptor.safety_level != "safe":
        raise SensorRequiresSafeOperationError(
            payload.connector_id, payload.op_id, descriptor.safety_level
        )
    if is_safe_write(payload.op_id):
        raise SensorRequiresReadOperationError(
            payload.connector_id, payload.op_id, descriptor.safety_level
        )
    if call_always_waits(payload.op_id, payload.params) or call_sets_secret_ref(
        descriptor, payload.params
    ):
        raise SensorRequiresNoPersonError(
            payload.connector_id, payload.op_id, descriptor.safety_level
        )


async def _precheck_create(
    tenant_id: uuid.UUID,
    created_by_sub: str,
    payload: SensorCreate,
) -> SensorConnectorFit | None:
    """The checks that run before :meth:`SensorAdminService.create` writes a row.

    Refuses a foreign ``identity_sub`` (#2699, a pure in-memory ownership
    check, so it runs first), an unknown or non-safe op, and a connector that
    does not fit the target unless ``force`` is set, and a target that has
    never answered unless ``force`` is set. When both are true, the mismatch
    refusal names the never-answered warning too. Returns the connector fit.
    """
    _require_owned_identity_sub(payload.identity_sub, created_by_sub)
    product, version, impl_id = parse_connector_id(payload.connector_id)
    descriptor = await lookup_descriptor(
        tenant_id=tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=payload.op_id,
    )
    if descriptor is None:
        raise SensorOperationNotFoundError(payload.connector_id, payload.op_id)
    _require_read(payload, descriptor)
    if payload.runner_name is not None:
        require_runner_can_run(descriptor, payload.op_id, payload.params)
    fit = await connector_fit_for_target(tenant_id, payload.connector_id, payload.target)
    if payload.force:
        return fit
    never_answered = await target_never_answered(tenant_id, payload.target)
    if fit is not None and fit.warning is not None:
        raise SensorConnectorMismatchError(
            fit.warning, fit.matching_connector_id, never_answered=never_answered
        )
    if never_answered:
        raise SensorTargetNeverAnsweredError()
    return fit


class SensorGraphNodeNotFoundError(Exception):
    """Raised when ``graph_node_id`` or ``graph_node`` does not match a live node in the tenant."""

    error_code = "sensor_graph_node_not_found"

    def __init__(self, ref: str) -> None:
        self.ref = ref
        super().__init__(f"topology node not found in tenant: {ref!r}")


async def resolve_sensor_graph_node_id(
    session: AsyncSession,
    tenant_id: uuid.UUID,
    *,
    graph_node_id: uuid.UUID | None = None,
    graph_node: str | None = None,
) -> uuid.UUID | None:
    """Resolve and tenant-verify a sensor's pinned live non-legacy topology node UUID."""
    not_legacy = or_(
        GraphNode.source_scope.is_(None),
        GraphNode.source_scope.not_like("legacy:%"),
    )

    if graph_node_id is not None:
        exists = await session.scalar(
            select(GraphNode.id).where(
                GraphNode.tenant_id == tenant_id,
                GraphNode.id == graph_node_id,
                GraphNode.last_seen.is_not(None),
                not_legacy,
            )
        )
        if exists is None:
            raise SensorGraphNodeNotFoundError(str(graph_node_id))
        return exists

    if graph_node is None:
        return None

    ref = graph_node.strip()
    if not ref:
        raise SensorGraphNodeNotFoundError(graph_node)
    # 1. Try UUID string directly
    try:
        parsed = uuid.UUID(ref)
    except ValueError:
        parsed = None
    if parsed is not None:
        exists_by_uuid = await session.scalar(
            select(GraphNode.id).where(
                GraphNode.tenant_id == tenant_id,
                GraphNode.id == parsed,
                GraphNode.last_seen.is_not(None),
                not_legacy,
            )
        )
        if exists_by_uuid is not None:
            return exists_by_uuid

    # 2. Exact live node name (case-insensitive) in SQL — fail closed on ambiguity
    ref_l = ref.lower()
    name_matches = list(
        (
            await session.execute(
                select(GraphNode.id)
                .where(
                    GraphNode.tenant_id == tenant_id,
                    GraphNode.last_seen.is_not(None),
                    not_legacy,
                    func.lower(GraphNode.name) == ref_l,
                )
                .limit(2)
            )
        )
        .scalars()
        .all()
    )
    if len(name_matches) == 1:
        return name_matches[0]
    if len(name_matches) > 1:
        raise SensorGraphNodeNotFoundError(f"ambiguous topology node name: {ref}")

    # 3. Canonical identity lookup (IP / FQDN / MAC / BIOS UUID)
    from meho_backplane.topology.identity import normalize_identity

    candidate_vals = {ref_l}
    for kt in ("ip", "fqdn", "mac", "bios-uuid"):
        norm = normalize_identity(kt, ref)
        if norm is not None:
            candidate_vals.add(norm[1])

    ident_matches = list(
        (
            await session.execute(
                select(GraphNodeIdentity.node_id)
                .join(GraphNode, GraphNode.id == GraphNodeIdentity.node_id)
                .where(
                    GraphNodeIdentity.tenant_id == tenant_id,
                    GraphNode.tenant_id == tenant_id,
                    GraphNodeIdentity.key_value.in_(candidate_vals),
                    GraphNode.last_seen.is_not(None),
                    not_legacy,
                )
                .distinct()
                .limit(2)
            )
        )
        .scalars()
        .all()
    )
    if len(ident_matches) == 1:
        return ident_matches[0]
    if len(ident_matches) > 1:
        raise SensorGraphNodeNotFoundError(f"ambiguous topology identity: {ref}")

    raise SensorGraphNodeNotFoundError(ref)


class SensorAdminService:
    """Tenant-scoped CRUD over :class:`Sensor`.

    Stateless and async; instantiate once and call freely. Each public
    method opens its own DB session, commits, and closes -- no shared
    transaction state across calls.
    """

    def __init__(self) -> None:
        self._log = structlog.get_logger(__name__)

    async def create(
        self,
        tenant_id: uuid.UUID,
        created_by_sub: str,
        payload: SensorCreate,
    ) -> SensorRead:
        """Create one sensor under *tenant_id*.

        Resolves ``(connector_id, op_id)`` to an
        :class:`~meho_backplane.db.models.EndpointDescriptor` and refuses
        the create unless the descriptor exists and is ``safety_level='safe'``
        (the safe-only guard). The assertion payload was already validated
        at the Pydantic layer (parsed into
        :class:`~meho_backplane.checks.assertions.AssertionSpec`); this
        method stores its serialised form.

        Raises
        ------
        SensorIdentitySubForbiddenError
            ``payload.identity_sub`` is neither the ``"__sensor__"`` sentinel
            nor *created_by_sub* -- the caller tried to attribute the sensor's
            dispatch stream to a principal they do not own. The boundary maps
            this to 422 ``sensor_identity_sub_forbidden``.
        SensorOperationNotFoundError
            ``(connector_id, op_id)`` resolves to no enabled descriptor.
            The boundary maps this to 422 ``sensor_operation_not_found``.
        SensorRequiresSafeOperationError
            The descriptor's ``safety_level`` is not ``safe``. The boundary
            maps this to 422 ``sensor_requires_safe_operation``.
        SensorConnectorMismatchError
            The connector does not fit the target's product and version and
            ``payload.force`` is not set. The boundary maps this to 422
            ``sensor_connector_mismatch``.
        SensorTargetNeverAnsweredError
            The target's last probe failed, no call to it has worked yet and
            ``payload.force`` is not set. The boundary maps this to 422
            ``sensor_target_never_answered``.
        SensorNameConflictError
            The ``(tenant_id, name)`` pair is already taken. The boundary
            maps this to 409 ``sensor_name_conflict``.
        sqlalchemy.exc.IntegrityError
            Any *other* integrity failure (a tenant-FK violation from a
            bogus cross-tenant ``tenant_id``, a CHECK from a future
            tightening migration) propagates rather than being misreported
            as a name conflict -- the boundary maps it to a 500.
        """
        fit = await _precheck_create(tenant_id, created_by_sub, payload)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            await _lock_and_require_operation(session, tenant_id, payload)
            if payload.runner_name is not None:
                await bind_sensor_to_runner(
                    session, tenant_id=tenant_id, runner_name=payload.runner_name
                )
            resolved_graph_node_id = await resolve_sensor_graph_node_id(
                session,
                tenant_id,
                graph_node_id=payload.graph_node_id,
                graph_node=payload.graph_node,
            )
            try:
                row = await create_sensor(
                    session,
                    tenant_id=tenant_id,
                    name=payload.name,
                    connector_id=payload.connector_id,
                    op_id=payload.op_id,
                    target=payload.target,
                    graph_node_id=resolved_graph_node_id,
                    params=payload.params,
                    assertion=payload.assertion.model_dump(mode="json"),
                    cadence_kind=payload.cadence_kind,
                    interval_seconds=payload.interval_seconds,
                    cron_expr=payload.cron_expr,
                    timezone=payload.timezone,
                    severity=payload.severity.value,
                    for_seconds=payload.for_seconds,
                    retry_times=payload.retry_times,
                    retry_backoff_seconds=payload.retry_backoff_seconds,
                    identity_sub=payload.identity_sub,
                    created_by_sub=created_by_sub,
                    runner_name=payload.runner_name,
                )
                await session.commit()
            except IntegrityError as exc:
                await session.rollback()
                if _is_unique_violation(exc):
                    # The unique (tenant_id, name) index rejected a duplicate.
                    raise SensorNameConflictError(payload.name) from exc
                # Any other integrity failure (a tenant-FK violation from a
                # bogus cross-tenant tenant_id, a CHECK from a future
                # tightening migration) is not a name conflict -- re-raise so
                # it surfaces as a 500 rather than a misleading 409.
                raise
            await session.refresh(row)
            return _row_to_read(row).model_copy(update={"connector_fit": fit})

    async def list_(
        self,
        tenant_id: uuid.UUID,
        *,
        status: str | None = None,
        cadence_kind: str | None = None,
        limit: int = DEFAULT_LIST_LIMIT,
        offset: int = 0,
    ) -> Sequence[SensorRead]:
        """List sensors under *tenant_id*; newest-first.

        Each Sensor carries ``connector_fit``: its target's current product
        and version, and a warning when the connector does not fit them.

        Optional *status* / *cadence_kind* filters narrow the result by the
        respective columns. The route layer validates the values against
        the closed enums; this method accepts the raw string so a future
        widening does not require lock-step changes.
        """
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            stmt = (
                select(Sensor)
                .where(Sensor.tenant_id == tenant_id)
                .order_by(Sensor.created_at.desc(), Sensor.id)
                .limit(limit)
                .offset(offset)
            )
            if status is not None:
                stmt = stmt.where(Sensor.status == status)
            if cadence_kind is not None:
                stmt = stmt.where(Sensor.cadence_kind == cadence_kind)
            result = await session.execute(stmt)
            rows = list(result.scalars().all())
        return await with_connector_fit(tenant_id, [_row_to_read(r) for r in rows])

    async def list_results(
        self,
        tenant_id: uuid.UUID,
        sensor_id: uuid.UUID,
        query: SensorResultsQuery,
    ) -> SensorResultListResponse | None:
        """Return a page of a sensor's per-tick evidence history (#2756).

        The forensic trend query. Tenant scoping is enforced first: the sensor
        is resolved ``WHERE tenant_id = :tenant_id AND id = :sensor_id`` before
        any history is read, so a probe for another tenant's sensor id returns
        ``None`` (the 404 the boundary renders) and never that tenant's
        history -- the same 404-vs-existence-leak collapse
        :meth:`get` / :meth:`delete` use. A sensor that exists but has no rows
        (or none in the window) returns an empty ``{items: [], next_cursor:
        None}`` page (200), distinct from the ``None`` absence signal.

        Filters are binary only (``from`` / ``to`` inclusive window, exact
        ``state``, bounded ``limit``) with deterministic ``evaluated_at ASC``
        ordering and opaque keyset ``cursor`` pagination -- no smoothing,
        downsampling, or scoring (#2756's determinism bound; the query model's
        ``extra="forbid"`` rejects unknown params at the wire).

        Raises
        ------
        SensorResultsCursorError
            ``query.cursor`` is a malformed pagination token. The boundary maps
            it to 422 ``sensor_results_invalid_cursor``.
        """
        after = _decode_results_cursor(query.cursor)
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            owner = await session.execute(
                select(Sensor.id).where(
                    Sensor.tenant_id == tenant_id,
                    Sensor.id == sensor_id,
                )
            )
            if owner.scalar_one_or_none() is None:
                return None
            rows, next_key = await list_sensor_results(
                session,
                sensor_id=sensor_id,
                from_ts=query.from_,
                to_ts=query.to,
                state=query.state,
                limit=query.limit,
                after=after,
            )
        return SensorResultListResponse(
            items=[_result_to_read(r) for r in rows],
            next_cursor=(_encode_results_cursor(next_key) if next_key is not None else None),
        )

    async def get(
        self,
        tenant_id: uuid.UUID,
        sensor_id: uuid.UUID,
    ) -> SensorRead | None:
        """Return one sensor by id; ``None`` on absence / cross-tenant.

        The tenant filter is the first WHERE clause so a probe for another
        tenant's sensor id surfaces as ``None`` (404 at the boundary),
        never as the other tenant's row.
        """
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            stmt = select(Sensor).where(
                Sensor.tenant_id == tenant_id,
                Sensor.id == sensor_id,
            )
            result = await session.execute(stmt)
            row = result.scalar_one_or_none()
            if row is None:
                return None
            return _row_to_read(row)

    async def delete(
        self,
        tenant_id: uuid.UUID,
        sensor_id: uuid.UUID,
    ) -> bool:
        """Hard-delete a sensor by id; return ``True`` when a row was removed.

        Unlike trigger cancel-and-retain, a sensor row carries no
        fire-history the audit trail needs post-delete (create / delete are
        audited via the ``audit_op_id`` contextvar), so the delete is a
        hard ``DELETE``. Tenant-scoped: a cross-tenant / absent id removes
        nothing and returns ``False`` (the 404 the boundary renders).
        """
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            stmt = delete(Sensor).where(
                Sensor.tenant_id == tenant_id,
                Sensor.id == sensor_id,
            )
            result = await session.execute(stmt)
            await session.commit()
            return int(result.rowcount) > 0  # type: ignore[attr-defined]
