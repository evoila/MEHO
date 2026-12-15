# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Each tenant turns a built-in connector's operations on or off for itself (#5029).

A built-in operation row (``endpoint_descriptor.tenant_id IS NULL``) is
shared by every tenant, so its ``is_enabled`` flag is the **install
default**. This module stores one tenant's own choice next to it, in
:class:`~meho_backplane.db.models.TenantOperationSetting`:

* ``enabled=True`` -- the operation is on for this tenant, even when the
  install default is off.
* ``enabled=False`` -- the operation is off for this tenant, even when the
  install default is on.
* no row -- the tenant uses the install default.

Dispatch, ``search_operations``, ``list_operation_groups`` and the console
read the effective value through
:func:`~meho_backplane.operations._lookup.enabled_for_tenant_clause`.

Only built-in operations take a tenant setting, and a tenant setting is
taken exactly where a call of the tenant runs the built-in operation. The
rows a call uses are decided by one predicate,
:func:`~meho_backplane.operations._lookup.visible_scope_clause`, and this
module asks the same predicate (:func:`_resolve_builtin_connector`):

* The tenant has an operation row of its own for the connector. A call runs
  the tenant's rows, so the write is refused with
  :class:`TenantOwnsConnectorError`: the tenant turns its own operations on
  or off.
* The tenant has no operation row of its own (also when it has a group of
  its own). A call runs the built-in operation, so the tenant can turn it
  off, or on, with a tenant setting.

One function finds the connector of an id, :func:`connector_of_a_call`. The
REST routes and the console review drawer both call it, for a read and for
a write, and it reads the id with the function a call uses
(:func:`~meho_backplane.operations._lookup.parse_connector_id`). So a
setting is stored for the connector that a call of the same id runs. The
function also counts the stored connectors the tenant can see that have
exactly this id text (``<implementation>-<version>``):

* none, or one that a call of the id does not reach:
  :class:`TenantOperationSettingNotFoundError`;
* one, the connector a call of the id runs: that connector;
* two or more (``acme-2`` with version ``2026-04`` and ``acme-2-2026``
  with version ``04`` are both ``acme-2-2026-04``):
  :class:`ConnectorIdAmbiguousError`, which names each of them, and nothing
  is stored.

The console review drawer sends, with a switch of one operation, the install
default and the tenant setting its page showed (:class:`ShownSetting`). The
write stores the switch only while the stored values are the shown ones;
else it raises :class:`TenantSettingChangedError` and stores nothing.

Every write of a tenant setting, from a REST route or from the drawer, first
takes a row lock on the built-in row of each operation it writes for
(:func:`_load_builtin_ops`), and reads the tenant's stored setting after it.
So two writes for one operation run one after the other.

Who may change a setting is decided by the REST route: a ``tenant_admin``
for their own tenant, a ``platform_admin`` for any tenant
(:func:`~meho_backplane.auth.rbac.authorize_tenant_scope`). The install
default stays the existing ``edit-op`` / ``enable`` paths, which need
``platform_admin`` for a built-in row.

Every change writes one audit row in the same transaction. A call that
changes nothing writes no row, like the other connector review actions.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from pydantic import BaseModel, ConfigDict
from sqlalchemy import and_, case, delete, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditEventClass,
    EndpointDescriptor,
    OperationGroup,
    TenantOperationSetting,
)
from meho_backplane.operations._lookup import parse_connector_id, visible_scope_clause

__all__ = [
    "OP_TENANT_OPERATION_SETTING",
    "ConnectorIdAmbiguousError",
    "DrawerCannotShowConnectorError",
    "OperationDisallowedByAllowlistError",
    "ShownSetting",
    "TenantOperationSettingItem",
    "TenantOperationSettingNotFoundError",
    "TenantOperationSettingsResponse",
    "TenantOwnsConnectorError",
    "TenantSettingChangedError",
    "connector_of_a_call",
    "list_operation_settings",
    "load_tenant_settings",
    "set_group_setting",
    "set_operation_setting",
    "tenant_setting_reaches",
]

#: Audit op id for a change of a tenant's own on/off setting.
OP_TENANT_OPERATION_SETTING: Final[str] = "meho_connector_tenant_setting"


class TenantOperationSettingNotFoundError(LookupError):
    """The connector, operation or group has no built-in row."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class OperationDisallowedByAllowlistError(ValueError):
    """Enabling (or resetting to an enabled default) a forbidden ingested op is refused."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class TenantOwnsConnectorError(Exception):
    """The tenant has its own copy of the connector; its own rows are the switch."""

    def __init__(self, connector_id: str) -> None:
        self.message = (
            f"this tenant has its own copy of connector {connector_id!r}. "
            "Its own operations are turned on or off with `meho connector edit-op` "
            "(or enable / disable); a tenant setting applies only to built-in operations."
        )
        super().__init__(self.message)


class ConnectorIdAmbiguousError(Exception):
    """The connector id is the id text of two or more stored connectors."""

    def __init__(self, connector_id: str, connectors: list[tuple[str, str]]) -> None:
        named = ", and ".join(
            f"{name!r} with version {version!r}" if version else f"{name!r} with no version"
            for name, version in connectors
        )
        self.message = (
            f"connector id {connector_id!r} is the id of {len(connectors)} stored "
            f"connectors: {named}. MEHO reads and stores no tenant setting under an id "
            "that names more than one connector."
        )
        super().__init__(self.message)


@dataclass(frozen=True)
class ShownSetting:
    """What a page showed for one operation when the person clicked its tenant switch."""

    #: The install default the page showed.
    default_enabled: bool
    #: The tenant's own setting the page showed; ``None`` is "uses the install default".
    tenant_enabled: bool | None


class TenantSettingChangedError(Exception):
    """The stored state of an operation is not the state the page showed."""

    message: Final[str] = (
        "The setting changed after you opened this page. Check the new state and click again."
    )

    def __init__(self) -> None:
        super().__init__(self.message)


class DrawerCannotShowConnectorError(Exception):
    """The review drawer reads the connector id as another connector than a call does."""

    message: Final[str] = (
        "The review drawer cannot show this connector, so nothing was changed. "
        "You can make this setting through the REST route of the tenant settings."
    )

    def __init__(self) -> None:
        super().__init__(self.message)


class TenantOperationSettingItem(BaseModel):
    """One built-in operation with its install default and the tenant's own setting."""

    model_config = ConfigDict(frozen=True)

    op_id: str
    group_key: str | None
    default_enabled: bool
    tenant_enabled: bool | None
    enabled: bool


class TenantOperationSettingsResponse(BaseModel):
    """The tenant settings of one connector, for one tenant."""

    model_config = ConfigDict(frozen=True)

    connector_id: str
    tenant_id: uuid.UUID
    items: list[TenantOperationSettingItem]


def _item(
    op_id: str,
    group_key: str | None,
    default_enabled: bool,
    tenant_enabled: bool | None,
) -> TenantOperationSettingItem:
    return TenantOperationSettingItem(
        op_id=op_id,
        group_key=group_key,
        default_enabled=default_enabled,
        tenant_enabled=tenant_enabled,
        enabled=default_enabled if tenant_enabled is None else tenant_enabled,
    )


async def load_tenant_settings(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    product: str,
    version: str,
    impl_id: str,
) -> dict[str, bool]:
    """Return ``{op_id: enabled}`` for every setting *tenant_id* has on the connector."""
    rows = await session.execute(
        select(TenantOperationSetting.op_id, TenantOperationSetting.enabled).where(
            TenantOperationSetting.tenant_id == tenant_id,
            TenantOperationSetting.product == product,
            TenantOperationSetting.version == version,
            TenantOperationSetting.impl_id == impl_id,
        )
    )
    return dict(rows.tuples().all())


async def _stored_connectors_with_id(
    session: AsyncSession, *, tenant_id: uuid.UUID, connector_id: str
) -> list[tuple[str, str]]:
    """Return ``(name, version)`` of each stored connector whose id text is *connector_id*.

    A stored connector is one that has a group or an operation the tenant
    can see: an install-wide row, or a row of the tenant. Its id text is
    ``<implementation>-<version>``, or the product for a connector with no
    version. No part of *connector_id* is split off here: the text of each
    stored connector is compared with it as a whole. Copies of one
    connector (the install-wide one, the tenant's own, one under a former
    product name) have one name and one version, so they count once.
    """
    connectors: set[tuple[str, str]] = set()
    for model in (EndpointDescriptor, OperationGroup):
        versioned = and_(model.impl_id != "", model.version != "")
        id_text = case(
            (versioned, model.impl_id + "-" + model.version),
            else_=model.product,
        )
        rows = await session.execute(
            select(
                case((versioned, model.impl_id), else_=model.product),
                model.version,
            )
            .where(
                or_(model.tenant_id.is_(None), model.tenant_id == tenant_id),
                id_text == connector_id,
            )
            .distinct()
        )
        connectors.update((str(name), str(version)) for name, version in rows.all())
    return sorted(connectors)


async def connector_of_a_call(
    session: AsyncSession, *, tenant_id: uuid.UUID, connector_id: str
) -> tuple[str, str, str]:
    """Return the ``(product, version, impl_id)`` of the stored connector *connector_id* names.

    The one way to find the connector of a tenant setting: the REST routes
    and the console review drawer call it for every read and write. The id
    is read with the function a call uses
    (:func:`~meho_backplane.operations._lookup.parse_connector_id`), so the
    answer is the connector that a call of the same id runs.

    The stored connectors the tenant can see that have exactly this id
    text are counted (:func:`_stored_connectors_with_id`):

    * two or more: :class:`ConnectorIdAmbiguousError`, which names each;
    * none, or one that is not the connector a call of the id reads:
      :class:`TenantOperationSettingNotFoundError`;
    * one, and a call of the id reads it: that connector.
    """
    stored = await _stored_connectors_with_id(
        session, tenant_id=tenant_id, connector_id=connector_id
    )
    if len(stored) > 1:
        raise ConnectorIdAmbiguousError(connector_id, stored)
    product, version, impl_id = parse_connector_id(connector_id)
    if (impl_id or product, version) not in stored:
        raise TenantOperationSettingNotFoundError(
            f"connector {connector_id!r} not found: a call of this id finds no connector"
        )
    return product, version, impl_id


async def tenant_setting_reaches(
    *, tenant_id: uuid.UUID, connector_id: str, connector: tuple[str, str, str]
) -> bool:
    """Whether a tenant setting under *connector_id* is one for *connector*.

    *connector* is the ``(product, version, impl_id)`` a page loaded. The
    console review drawer shows its tenant switches only when this is
    true, so it shows none for a connector that no call of the id reaches,
    and none for an id that names two stored connectors.
    """
    async with get_sessionmaker()() as session:
        try:
            found = await connector_of_a_call(
                session, tenant_id=tenant_id, connector_id=connector_id
            )
        except (ConnectorIdAmbiguousError, TenantOperationSettingNotFoundError):
            return False
    return found == connector


async def _resolve_builtin_connector(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    connector_id: str,
) -> tuple[str, str, str]:
    """Return the connector triple; refuse where a call does not run the built-in rows.

    The connector is found by :func:`connector_of_a_call`, which refuses an
    id that names no stored connector, or more than one.

    Which rows a call of the tenant uses is asked from the predicate of
    dispatch itself
    (:func:`~meho_backplane.operations._lookup.visible_scope_clause`): the
    tenant's own operation rows when it has one, else the built-in rows.

    * The tenant's own rows: :class:`TenantOwnsConnectorError`.
    * No row at all: :class:`TenantOperationSettingNotFoundError`.
    * The built-in rows: the triple is returned. So a tenant that a call
      runs a built-in operation for can always turn that operation off.
    """
    product, version, impl_id = await connector_of_a_call(
        session, tenant_id=tenant_id, connector_id=connector_id
    )
    used_by_a_call = await session.execute(
        select(EndpointDescriptor.tenant_id)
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
        )
        .limit(1)
    )
    row = used_by_a_call.first()
    if row is None:
        raise TenantOperationSettingNotFoundError(
            f"connector {connector_id!r} has no built-in operations"
        )
    if row[0] is not None:
        raise TenantOwnsConnectorError(connector_id)
    return product, version, impl_id


async def _require_state_as_shown(
    session: AsyncSession,
    *,
    tenant_id: uuid.UUID,
    triple: tuple[str, str, str],
    op_id: str,
    default_enabled: bool,
    shown: ShownSetting,
) -> None:
    """Refuse unless the stored state of *op_id* is the state the page showed.

    *default_enabled* is the install default as the write read it with its
    row lock (:func:`_load_builtin_ops`). The tenant's own setting is read
    here, after that lock, so it is the value the write then changes.
    Raises :class:`TenantSettingChangedError`.
    """
    product, version, impl_id = triple
    stored = await load_tenant_settings(
        session, tenant_id=tenant_id, product=product, version=version, impl_id=impl_id
    )
    if ShownSetting(default_enabled, stored.get(op_id)) != shown:
        raise TenantSettingChangedError


async def _load_builtin_ops(
    session: AsyncSession,
    *,
    product: str,
    version: str,
    impl_id: str,
    op_ids: list[str] | None = None,
    group_id: uuid.UUID | None = None,
    lock: bool = False,
) -> list[tuple[str, str | None, bool]]:
    """Return ``(op_id, group_key, install default)`` for the matching built-in ops.

    With *lock*, each matching built-in row is read with a row lock, in the
    order of the op ids. Every write of a tenant setting takes this lock
    before it reads the tenant's stored setting: the two REST writes and
    the console review drawer. So two writes for one operation run one
    after the other, and the second one reads what the first one stored.
    The lock also keeps the install default as read until the write
    commits.
    """
    stmt = (
        select(EndpointDescriptor.op_id, OperationGroup.group_key, EndpointDescriptor.is_enabled)
        .outerjoin(OperationGroup, EndpointDescriptor.group_id == OperationGroup.id)
        .where(
            EndpointDescriptor.tenant_id.is_(None),
            EndpointDescriptor.product == product,
            EndpointDescriptor.version == version,
            EndpointDescriptor.impl_id == impl_id,
        )
        .order_by(EndpointDescriptor.op_id)
    )
    if op_ids is not None:
        stmt = stmt.where(EndpointDescriptor.op_id.in_(op_ids))
    if group_id is not None:
        stmt = stmt.where(EndpointDescriptor.group_id == group_id)
    if lock:
        stmt = stmt.with_for_update(of=EndpointDescriptor)
    rows = await session.execute(stmt)
    return [(op_id, group_key, bool(is_enabled)) for op_id, group_key, is_enabled in rows.all()]


async def _apply(
    session: AsyncSession,
    *,
    operator: Operator,
    tenant_id: uuid.UUID,
    triple: tuple[str, str, str],
    op_ids: list[str],
    enabled: bool | None,
) -> list[str]:
    """Write *enabled* for every op in *op_ids*; return the op ids that changed."""
    product, version, impl_id = triple
    current = await load_tenant_settings(
        session, tenant_id=tenant_id, product=product, version=version, impl_id=impl_id
    )
    changed = [op_id for op_id in op_ids if current.get(op_id) != enabled]
    if not changed:
        return []
    await session.execute(
        delete(TenantOperationSetting).where(
            TenantOperationSetting.tenant_id == tenant_id,
            TenantOperationSetting.product == product,
            TenantOperationSetting.version == version,
            TenantOperationSetting.impl_id == impl_id,
            TenantOperationSetting.op_id.in_(changed),
        )
    )
    if enabled is not None:
        now = datetime.now(UTC)
        session.add_all(
            TenantOperationSetting(
                tenant_id=tenant_id,
                product=product,
                version=version,
                impl_id=impl_id,
                op_id=op_id,
                enabled=enabled,
                set_by_sub=operator.sub,
                set_at=now,
            )
            for op_id in changed
        )
    return changed


async def _audit(
    session: AsyncSession,
    *,
    operator: Operator,
    payload: dict[str, Any],
) -> None:
    # Imported here: the ingest package imports this module for the review
    # payload, so a top-level import would be circular.
    from meho_backplane.operations.ingest._internals import write_audit_row

    await write_audit_row(
        session,
        operator_sub=operator.sub,
        operator_tenant_id=operator.tenant_id,
        op_id=OP_TENANT_OPERATION_SETTING,
        payload=payload,
        # A settings change, not a run (#5864).
        event_class=AuditEventClass.CONFIG_CHANGE,
    )


async def _disallowed_builtin_op_ids(
    session: AsyncSession, *, product: str, version: str, impl_id: str
) -> set[str]:
    """Load disallowed built-in ingested op_ids without a top-level ingest import cycle."""
    from meho_backplane.operations.ingest.op_allowlist import disallowed_ingested_op_ids
    from meho_backplane.operations.ingest.rules_version import UnknownRulesVersionError

    try:
        return set(
            await disallowed_ingested_op_ids(
                session,
                tenant_id=None,
                product=product,
                version=version,
                impl_id=impl_id,
            )
        )
    except UnknownRulesVersionError as exc:
        raise OperationDisallowedByAllowlistError(str(exc)) from exc


async def set_operation_setting(
    operator: Operator,
    *,
    tenant_id: uuid.UUID,
    connector_id: str,
    op_id: str,
    enabled: bool | None,
    session: AsyncSession | None = None,
    shown: ShownSetting | None = None,
) -> TenantOperationSettingItem:
    """Set *tenant_id*'s own setting for one built-in operation.

    ``enabled=None`` removes the setting, so the tenant uses the install
    default again. The caller has already checked that *operator* may act
    on *tenant_id*. Returns the operation with both values. The connector
    is the one :func:`connector_of_a_call` finds for *connector_id*.
    With *session*, the write and its audit row go into the caller's
    transaction, and the caller commits (the console review drawer).
    With *shown* (the values a page showed), the write stores nothing and
    raises :class:`TenantSettingChangedError` when the stored install
    default or tenant setting is another one.
    """
    if session is None:
        async with get_sessionmaker()() as own:
            item = await set_operation_setting(
                operator,
                tenant_id=tenant_id,
                connector_id=connector_id,
                op_id=op_id,
                enabled=enabled,
                session=own,
                shown=shown,
            )
            await own.commit()
        return item
    triple = await _resolve_builtin_connector(
        session, tenant_id=tenant_id, connector_id=connector_id
    )
    ops = await _load_builtin_ops(
        session,
        product=triple[0],
        version=triple[1],
        impl_id=triple[2],
        op_ids=[op_id],
        lock=True,
    )
    if not ops:
        raise TenantOperationSettingNotFoundError(
            f"operation {op_id!r} not found on connector {connector_id!r}"
        )
    _, group_key, default_enabled = ops[0]
    effective_enabled = default_enabled if enabled is None else enabled
    if effective_enabled:
        disallowed = await _disallowed_builtin_op_ids(
            session, product=triple[0], version=triple[1], impl_id=triple[2]
        )
        if op_id in disallowed:
            raise OperationDisallowedByAllowlistError(
                f"Cannot enable ingested operation {op_id!r}: it is excluded by "
                "the product's catalog allowlist or has an unknown rules version."
            )
    if shown is not None:
        await _require_state_as_shown(
            session,
            tenant_id=tenant_id,
            triple=triple,
            op_id=op_id,
            default_enabled=default_enabled,
            shown=shown,
        )
    changed = await _apply(
        session,
        operator=operator,
        tenant_id=tenant_id,
        triple=triple,
        op_ids=[op_id],
        enabled=enabled,
    )
    if changed:
        await _audit(
            session,
            operator=operator,
            payload={
                "connector_id": connector_id,
                "target_tenant_id": str(tenant_id),
                "op_id": op_id,
                "tenant_enabled": enabled,
            },
        )
    return _item(op_id, group_key, default_enabled, enabled)


async def set_group_setting(
    operator: Operator,
    *,
    tenant_id: uuid.UUID,
    connector_id: str,
    group_key: str,
    enabled: bool | None,
    session: AsyncSession | None = None,
) -> list[TenantOperationSettingItem]:
    """Set *tenant_id*'s own setting for every built-in operation in one group.

    A group setting is the same per-operation setting written for each
    operation in the group, the way the install-default group enable
    cascades onto each operation. ``enabled=None`` removes the settings.
    One audit row covers the whole group. Returns the group's operations.
    The connector is the one :func:`connector_of_a_call` finds for
    *connector_id*.
    With *session*, the write and its audit row go into the caller's
    transaction, and the caller commits (the console review drawer).
    """
    if session is None:
        async with get_sessionmaker()() as own:
            items = await set_group_setting(
                operator,
                tenant_id=tenant_id,
                connector_id=connector_id,
                group_key=group_key,
                enabled=enabled,
                session=own,
            )
            await own.commit()
        return items
    product, version, impl_id = await _resolve_builtin_connector(
        session, tenant_id=tenant_id, connector_id=connector_id
    )
    group_id = (
        await session.execute(
            select(OperationGroup.id).where(
                OperationGroup.tenant_id.is_(None),
                OperationGroup.product == product,
                OperationGroup.version == version,
                OperationGroup.impl_id == impl_id,
                OperationGroup.group_key == group_key,
            )
        )
    ).scalar_one_or_none()
    if group_id is None:
        raise TenantOperationSettingNotFoundError(
            f"group {group_key!r} not found on connector {connector_id!r}"
        )
    ops = await _load_builtin_ops(
        session, product=product, version=version, impl_id=impl_id, group_id=group_id, lock=True
    )
    would_enable_any = enabled is True or (
        enabled is None and any(default for _, _, default in ops)
    )
    disallowed = (
        await _disallowed_builtin_op_ids(session, product=product, version=version, impl_id=impl_id)
        if would_enable_any
        else set()
    )
    blocked_op_ids = {
        op_id
        for op_id, _, default in ops
        if op_id in disallowed and (default if enabled is None else enabled)
    }
    target_op_ids = [op_id for op_id, _, _ in ops if op_id not in blocked_op_ids]
    changed = await _apply(
        session,
        operator=operator,
        tenant_id=tenant_id,
        triple=(product, version, impl_id),
        op_ids=target_op_ids,
        enabled=enabled,
    )
    if changed:
        await _audit(
            session,
            operator=operator,
            payload={
                "connector_id": connector_id,
                "target_tenant_id": str(tenant_id),
                "group_key": group_key,
                "tenant_enabled": enabled,
                "ops_changed_count": len(changed),
            },
        )
    existing = (
        await load_tenant_settings(
            session, tenant_id=tenant_id, product=product, version=version, impl_id=impl_id
        )
        if blocked_op_ids
        else {}
    )
    return [
        _item(op_id, key, default, existing.get(op_id) if op_id in blocked_op_ids else enabled)
        for op_id, key, default in ops
    ]


async def list_operation_settings(
    *,
    tenant_id: uuid.UUID,
    connector_id: str,
) -> TenantOperationSettingsResponse:
    """Return every built-in operation of the connector that *tenant_id* has a setting for.

    Operations without a setting use the install default; the review
    payload (``GET /api/v1/connectors/{id}/review``) shows those.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        product, version, impl_id = await _resolve_builtin_connector(
            session, tenant_id=tenant_id, connector_id=connector_id
        )
        settings = await load_tenant_settings(
            session, tenant_id=tenant_id, product=product, version=version, impl_id=impl_id
        )
        ops = (
            await _load_builtin_ops(
                session,
                product=product,
                version=version,
                impl_id=impl_id,
                op_ids=sorted(settings),
            )
            if settings
            else []
        )
    return TenantOperationSettingsResponse(
        connector_id=connector_id,
        tenant_id=tenant_id,
        items=[_item(op_id, key, default, settings[op_id]) for op_id, key, default in ops],
    )
