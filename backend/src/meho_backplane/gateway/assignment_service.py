# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Assignment validation + materialisation for the gateway checks API (#2499).

Two concerns, sharing the same per-item resolution but differing in how
they treat a failure:

* **PUT-time validation** (:func:`store_assignment`) — every authored item
  must resolve to a live target and an *enabled*, ``safety_level == 'safe'``
  endpoint descriptor. The first failure raises a typed
  :mod:`meho_backplane.gateway.errors` exception (the route maps it to a
  structured 422) and **nothing is stored** — an assignment PUT is a
  full-document replace, so a partial store is never acceptable.

* **GET-time materialisation** (:func:`materialize_assignment`) — each
  stored authored item is materialised into a wire
  :class:`~meho_backplane.runner.wire.RunnerWorkItem` against the **live**
  target row and op descriptor, so target-row drift (a rotated
  ``tls_ca_pin``, a changed ``host``) is picked up on the next poll. An
  item whose target was soft-deleted, whose connector no longer resolves,
  or whose op is no longer a runnable safe descriptor is **dropped** with a
  structured warning (the digest changes, so the runner self-heals) rather
  than failing the whole fetch.

  An item for an op that a connector package provides (#5038) carries
  central's package set digest in ``package_set``. When the runner sent
  another digest, the item is left out of that runner's assignment and the
  warning names both digests: the runner cannot run code it does not have.

The ``assignment_version`` is a sha256 over the canonical JSON of the fully
materialised work items — not a stored counter — so "unchanged" means the
materialisation is byte-identical, catching live target-row drift a counter
would miss.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.resolver import resolve_connector_or_label
from meho_backplane.db.models import EndpointDescriptor, Sensor, SensorCadenceKind, SensorStatus
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.gateway import repository
from meho_backplane.gateway.errors import (
    AssignmentOpNotSafeError,
    AssignmentOpUnknownError,
    AssignmentTargetUnknownError,
)
from meho_backplane.gateway.schemas import AssignmentDocument, AuthoredCheckItem
from meho_backplane.op_classes import call_always_waits, is_safe_write
from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id
from meho_backplane.operations._secret_values import split_reveal_secret
from meho_backplane.operations.secret_ref import call_sets_secret_ref
from meho_backplane.runner import wire
from meho_backplane.runner.package_set import local_package_set, package_set_mismatch_message
from meho_backplane.runner.satellite_tier import SatelliteMintTier, classify_satellite_tier
from meho_backplane.settings import get_settings
from meho_backplane.targets.host_name import TARGET_HOST_INVALID, is_plain_host_name
from meho_backplane.targets.resolver import (
    AmbiguousTargetError,
    TargetNotFoundError,
    resolve_target,
)

__all__ = [
    "compute_assignment_version",
    "descriptor_from_target",
    "materialize_assignment",
    "runner_op_refusal",
    "store_assignment",
]

_log = structlog.get_logger(__name__)


def _is_safe_tier(descriptor: EndpointDescriptor) -> bool:
    """True when *descriptor* sits in the satellite-mint ``SAFE`` tier (#3188).

    The recurring assignment authorises only the read-only ``SAFE`` tier;
    ``remote-write`` (``caution``) work rides the one-shot capability-mint path
    (``mint_gateway_command``), not this document, and the ``EXCLUDED``
    (``dangerous`` / ``destructive``) tier never rides a runner at all.
    Classified against the ladder shared with the central mint and the edge
    executor — the three-layer mirror.
    """
    return (
        classify_satellite_tier(descriptor.safety_level, op_id=descriptor.op_id)
        is SatelliteMintTier.SAFE
    )


def descriptor_from_target(target: TargetORM) -> wire.ResolvedTargetDescriptor:
    """Project a live ``Target`` row into the wire descriptor the runner reads.

    Carries the resolver inputs + connection-routing fields a connector
    handler duck-reads; ``secret_ref`` is the reference only, never a
    credential value.
    """
    return wire.ResolvedTargetDescriptor(
        id=target.id,
        tenant_id=target.tenant_id,
        name=target.name,
        aliases=tuple(target.aliases or ()),
        product=target.product,
        version=target.version,
        fingerprint=dict(target.fingerprint) if target.fingerprint is not None else None,
        preferred_impl_id=target.preferred_impl_id,
        host=target.host,
        port=target.port,
        fqdn=target.fqdn,
        secret_ref=target.secret_ref,
        auth_model=target.auth_model,
        verify_tls=target.verify_tls,
        tls_ca_pin=target.tls_ca_pin,
        tls_server_name=target.tls_server_name,
        secret_field_map=dict(target.secret_field_map or {}),
        extras=dict(target.extras or {}),
        updated_at=target.updated_at,
        connection_changed_at=target.connection_changed_at,
    )


def compute_assignment_version(items: list[wire.RunnerWorkItem]) -> str:
    """Return the sha256 hex digest over the canonical JSON of *items*.

    ``sort_keys`` canonicalises dict key order; the item order is the
    stable authored order. 64-char lowercase hex — an opaque cache key on
    the runner, digest semantics owned here.
    """
    payload = [item.model_dump(mode="json") for item in items]
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _resolved_connector(target: TargetORM) -> type[Connector] | None:
    """Return the target's resolved connector class, or ``None`` on a miss."""
    cls, label, _message = resolve_connector_or_label(target)
    if label is not None:
        return None
    # resolver contract: label is None ⇔ cls is set.
    assert cls is not None
    return cls


async def store_assignment(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    runner_name: str,
    document: AssignmentDocument,
) -> None:
    """Validate every authored item, then replace the runner's document.

    Raises a typed :mod:`meho_backplane.gateway.errors` exception on the
    first invalid item — before any write — so a rejected PUT stores
    nothing. Does not commit; the caller owns the transaction.
    """
    for item in document.items:
        await _validate_authored_item(session, tenant_id=tenant_id, item=item)
    items_json: list[dict[str, Any]] = [item.model_dump(mode="json") for item in document.items]
    await repository.upsert_assignment_row(
        session, tenant_id=tenant_id, runner_name=runner_name, items=items_json
    )


async def _validate_authored_item(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    item: AuthoredCheckItem,
) -> None:
    """Raise the appropriate typed error when an authored item is unauthorable."""
    try:
        target = await resolve_target(session, tenant_id, item.target_name)
    except (TargetNotFoundError, AmbiguousTargetError) as exc:
        raise AssignmentTargetUnknownError(
            check_ref=item.check_ref, target_name=item.target_name
        ) from exc

    cls = _resolved_connector(target)
    if cls is None:
        raise AssignmentOpUnknownError(
            check_ref=item.check_ref,
            op=item.op,
            reason=f"target {item.target_name!r} resolves no connector",
        )

    descriptor = await lookup_descriptor(
        tenant_id=tenant_id,
        product=cls.product,
        version=cls.version,
        impl_id=cls.impl_id,
        op_id=item.op,
    )
    if descriptor is None:
        raise AssignmentOpUnknownError(
            check_ref=item.check_ref,
            op=item.op,
            reason=f"no enabled descriptor for connector "
            f"({cls.product}, {cls.version}, {cls.impl_id})",
        )
    if not _is_safe_tier(descriptor):
        raise AssignmentOpNotSafeError(
            check_ref=item.check_ref, op=item.op, safety_level=descriptor.safety_level
        )


async def materialize_assignment(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    runner_name: str,
    principal: wire.RunnerPrincipal,
    runner_package_set: str,
    runner_features: frozenset[str] = frozenset(),
    left_off: dict[UUID, str] | None = None,
) -> wire.RunnerAssignment:
    """Materialise the runner's stored document into the versioned wire shape.

    Resolves each authored item against the live target + op descriptor;
    drops (with a warning) any item that no longer resolves to a runnable
    safe op so the runner self-heals on the next poll. Also drops an item
    for a connector package op when *runner_package_set* (the digest the
    runner sent) differs from central's own (#5038). The returned
    ``assignment_version`` is the content digest over the surviving items.

    With ``RUNNER_CHECKS_ENABLED`` on, the Sensors bound to the runner are
    added, but only when *runner_features* (what the runner named in its
    request) holds :data:`~meho_backplane.runner.wire.FEATURE_SCHEDULED_CHECKS`.
    An older runner would run them on every poll, so it gets none of them
    and a warning is logged.

    While a stored policy part of the tenant cannot be read, the assignment
    is empty (:func:`_stored_policy_not_readable`).

    When *left_off* is given, it gets one entry for each bound Sensor that is
    not in the assignment: the Sensor id and the reason. The caller records
    the reason on the Sensor (:func:`~meho_backplane.gateway.runner_checks.mark_left_off_sensors`).
    """
    if await _stored_policy_not_readable(session, tenant_id, runner_name, left_off):
        return wire.RunnerAssignment(assignment_version=compute_assignment_version([]), items=[])
    row = await repository.get_assignment_row(session, tenant_id=tenant_id, runner_name=runner_name)
    raw_items: list[dict[str, Any]] = list(row.items) if row is not None else []

    work_items: list[wire.RunnerWorkItem] = []
    for raw in raw_items:
        authored = AuthoredCheckItem.model_validate(raw)
        work_item = await _materialize_item(
            session, tenant_id=tenant_id, authored=authored, principal=principal
        )
        if work_item is not None and _package_set_matches(work_item, runner_package_set):
            work_items.append(work_item)

    if get_settings().runner_checks_enabled:
        sensors = await _active_runner_sensors(session, tenant_id, runner_name)
        if sensors and wire.FEATURE_SCHEDULED_CHECKS not in runner_features:
            _log.warning(
                "assignment_sensor_items_withheld",
                reason="runner_cannot_schedule",
                runner=runner_name,
                sensors=len(sensors),
            )
            if left_off is not None:
                left_off.update({sensor.id: "runner_cannot_schedule" for sensor in sensors})
            sensors = []
        for sensor in sensors:
            reasons: dict[UUID, str] = {}
            sensor_item = await _materialize_sensor(
                session,
                tenant_id=tenant_id,
                sensor=sensor,
                principal=principal,
                dropped=reasons,
            )
            if sensor_item is not None and _package_set_matches(sensor_item, runner_package_set):
                work_items.append(sensor_item)
            elif left_off is not None:
                left_off[sensor.id] = reasons.get(sensor.id, "connector_package_set_mismatch")

    return wire.RunnerAssignment(
        assignment_version=compute_assignment_version(work_items),
        items=work_items,
    )


async def _stored_policy_not_readable(
    session: AsyncSession, tenant_id: UUID, runner_name: str, left_off: dict[UUID, str] | None
) -> bool:
    """True when a stored policy part of *tenant_id* cannot be read: the runner gets no work.

    Every call of the tenant waits for a person then, so MEHO issues no
    recurring work. Each bound Sensor is left off with the reason
    ``stored_policy_not_readable``.
    """
    from meho_backplane.checks.runner import STORED_POLICY_NOT_READABLE
    from meho_backplane.operations.approval_queue import load_approve_policy

    if not (await load_approve_policy(tenant_id, session)).not_readable_in():
        return False
    _log.warning("assignment_withheld", reason=STORED_POLICY_NOT_READABLE, runner=runner_name)
    if left_off is not None and get_settings().runner_checks_enabled:
        sensors = await _active_runner_sensors(session, tenant_id, runner_name)
        left_off.update({sensor.id: STORED_POLICY_NOT_READABLE for sensor in sensors})
    return True


async def _active_runner_sensors(
    session: AsyncSession, tenant_id: UUID, runner_name: str
) -> list[Sensor]:
    """The active Sensors of *tenant_id* that run on *runner_name*, oldest first."""
    result = await session.execute(
        select(Sensor)
        .where(
            Sensor.tenant_id == tenant_id,
            Sensor.runner_name == runner_name,
            Sensor.status == SensorStatus.ACTIVE.value,
        )
        .order_by(Sensor.created_at, Sensor.id)
    )
    return list(result.scalars().all())


async def _materialize_item(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    authored: AuthoredCheckItem,
    principal: wire.RunnerPrincipal,
) -> wire.RunnerWorkItem | None:
    """Materialise one authored item, or ``None`` (logged) if it no longer resolves."""
    try:
        target = await resolve_target(session, tenant_id, authored.target_name)
    except (TargetNotFoundError, AmbiguousTargetError):
        _log.warning(
            "assignment_item_dropped",
            reason="target_unresolved",
            check_ref=authored.check_ref,
            target_name=authored.target_name,
        )
        return None

    cls = _resolved_connector(target)
    if cls is None:
        _log.warning(
            "assignment_item_dropped",
            reason="connector_unresolved",
            check_ref=authored.check_ref,
            target_name=authored.target_name,
        )
        return None

    descriptor = await lookup_descriptor(
        tenant_id=tenant_id,
        product=cls.product,
        version=cls.version,
        impl_id=cls.impl_id,
        op_id=authored.op,
    )
    refusal = runner_op_refusal(descriptor, authored.op, authored.params)
    if refusal is not None:
        _log.warning(
            "assignment_item_dropped",
            reason=refusal,
            check_ref=authored.check_ref,
            op=authored.op,
        )
        return None
    return _work_item(
        check_ref=authored.check_ref,
        op=authored.op,
        params=dict(authored.params),
        target=target,
        product=cls.product,
        version=cls.version,
        impl_id=cls.impl_id,
        descriptor=descriptor,
        principal=principal,
    )


def _work_item(
    *,
    check_ref: str,
    op: str,
    params: dict[str, Any],
    target: TargetORM | None,
    product: str,
    version: str,
    impl_id: str,
    descriptor: EndpointDescriptor | None,
    principal: wire.RunnerPrincipal,
) -> wire.RunnerWorkItem:
    """Build the wire work item for a runnable, safe *descriptor*."""
    assert descriptor is not None and descriptor.handler_ref is not None
    package_set = local_package_set()
    needs_package_set = (
        package_set.digest
        if package_set.package_for_handler(descriptor.handler_ref) is not None
        else None
    )
    return wire.RunnerWorkItem(
        check_ref=check_ref,
        op_id=op,
        product=product,
        version=version,
        impl_id=impl_id,
        handler_ref=descriptor.handler_ref,
        params=params,
        safety_level=descriptor.safety_level,
        principal=principal,
        target_descriptor=descriptor_from_target(target) if target is not None else None,
        package_set=needs_package_set,
    )


async def _materialize_sensor(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    sensor: Sensor,
    principal: wire.RunnerPrincipal,
    dropped: dict[UUID, str],
) -> wire.RunnerWorkItem | None:
    """Materialise one Sensor bound to a runner, or ``None`` (logged) if it cannot run.

    When it cannot run, ``dropped[sensor.id]`` holds the reason.

    ``check_ref`` is the Sensor id. The connector comes from the Sensor, the
    target from its stored target name. Secret-reveal params are taken off,
    like in the central check loop.
    """
    target: TargetORM | None = None
    target_name = _sensor_target_name(sensor)
    # The same host rule as a central check run: a per-call host that is not
    # a plain host name never reaches a runner.
    if isinstance(sensor.target, dict) and not is_plain_host_name(sensor.target.get("fqdn")):
        dropped[sensor.id] = TARGET_HOST_INVALID
        _log.warning(
            "assignment_item_dropped", reason=TARGET_HOST_INVALID, sensor_id=str(sensor.id)
        )
        return None
    if sensor.target is not None:
        if target_name is None:
            dropped[sensor.id] = "sensor_target_unreadable"
            _log.warning(
                "assignment_item_dropped",
                reason="sensor_target_unreadable",
                sensor_id=str(sensor.id),
            )
            return None
        try:
            target = await resolve_target(session, tenant_id, target_name)
        except (TargetNotFoundError, AmbiguousTargetError):
            dropped[sensor.id] = "target_unresolved"
            _log.warning(
                "assignment_item_dropped",
                reason="target_unresolved",
                sensor_id=str(sensor.id),
                target_name=target_name,
            )
            return None
    product, version, impl_id = parse_connector_id(sensor.connector_id)
    descriptor = await lookup_descriptor(
        tenant_id=tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=sensor.op_id,
    )
    refusal = runner_op_refusal(descriptor, sensor.op_id, sensor.params)
    if refusal is not None:
        dropped[sensor.id] = refusal
        _log.warning(
            "assignment_item_dropped",
            reason=refusal,
            sensor_id=str(sensor.id),
            op=sensor.op_id,
        )
        return None
    params, _ = split_reveal_secret(dict(sensor.params))
    item = _work_item(
        check_ref=str(sensor.id),
        op=sensor.op_id,
        params=params,
        target=target,
        product=product,
        version=version,
        impl_id=impl_id,
        descriptor=descriptor,
        principal=principal,
    )
    # The per-call host the check names (a plain host name, checked above)
    # goes onto the assignment, as a central check run applies it to the target.
    host = sensor.target.get("fqdn") if isinstance(sensor.target, dict) else None
    if item.target_descriptor is not None and isinstance(host, str) and host:
        item = item.model_copy(
            update={"target_descriptor": item.target_descriptor.model_copy(update={"fqdn": host})}
        )
    return item.model_copy(update=_sensor_schedule(sensor))


def _sensor_schedule(sensor: Sensor) -> dict[str, Any]:
    """The cadence and next due time of *sensor* as work item fields.

    The runner runs the item only when it is due. A Sensor without a stored
    due time is due at once (its create time is in the past). The due time
    is sent in UTC: SQLite gives the stored time back without a time zone.
    """
    due_at = sensor.next_fire_at or sensor.created_at
    if due_at.tzinfo is None:
        due_at = due_at.replace(tzinfo=UTC)
    due = {"next_due_at": due_at.astimezone(UTC)}
    if sensor.cadence_kind == SensorCadenceKind.CRON.value and sensor.cron_expr:
        return {**due, "cron_expr": sensor.cron_expr, "timezone": sensor.timezone}
    return {**due, "interval_seconds": sensor.interval_seconds}


def _sensor_target_name(sensor: Sensor) -> str | None:
    """The target name stored on *sensor* (``{"name": ...}``), or ``None``."""
    name = sensor.target.get("name") if sensor.target is not None else None
    return name if isinstance(name, str) and name else None


def _package_set_matches(item: wire.RunnerWorkItem, runner_package_set: str) -> bool:
    """True when the runner has the package set *item* needs; logs both digests when not."""
    if item.package_set is None or item.package_set == runner_package_set:
        return True
    _log.warning(
        "assignment_item_dropped",
        reason="connector_package_set_mismatch",
        check_ref=item.check_ref,
        op=item.op_id,
        package=local_package_set().package_for_handler(item.handler_ref),
        runner_package_set=runner_package_set,
        central_package_set=item.package_set,
        message=package_set_mismatch_message(runner_package_set, item.package_set),
    )
    return False


def runner_op_refusal(
    descriptor: EndpointDescriptor | None, op_id: str, params: dict[str, Any]
) -> str | None:
    """Why a runner cannot run *op_id* unattended, or ``None`` when it can.

    *descriptor* carries the effective policy of the tenant
    (:func:`~meho_backplane.operations._lookup.lookup_descriptor`), so an
    operator's rule that makes the op wait for approval counts at once. The
    rules are those of the central check loop, plus a handler the runner can
    import: the op is ``safe``, needs no approval, is not a write, and is not
    a call that waits for a person on every call (also one that names its
    own secret in Vault, :mod:`~meho_backplane.operations.secret_ref`).
    """
    if not _is_runnable_safe(descriptor):
        return "op_unresolved_or_unsafe"
    assert descriptor is not None
    if descriptor.requires_approval:
        return "op_requires_approval"
    if is_safe_write(op_id):
        return "op_is_write"
    if call_always_waits(op_id, params) or call_sets_secret_ref(descriptor, params):
        return "op_waits_for_person"
    return None


def _is_runnable_safe(descriptor: EndpointDescriptor | None) -> bool:
    """True when *descriptor* is an enabled, ``SAFE``-tier op the runner can execute.

    Requires a non-empty ``handler_ref``: the runner executes an op by
    importing that dotted handler, so a descriptor without one (an
    ingested/generic op) is not remotely runnable and is dropped. The tier
    check routes through the shared satellite-mint ladder (#3188) so a
    ``remote-write`` or ``EXCLUDED`` op is never materialised into the
    recurring assignment.
    """
    return descriptor is not None and _is_safe_tier(descriptor) and bool(descriptor.handler_ref)
