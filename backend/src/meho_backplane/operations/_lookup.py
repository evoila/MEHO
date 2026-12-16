# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Connector-id parsing + ``endpoint_descriptor`` lookup helpers.

The G0.6 dispatcher (T5, #396) takes a ``connector_id`` string of the
form ``"<impl_id>-<version>"`` and resolves it into the
``(product, version, impl_id)`` natural-key triple the
``endpoint_descriptor`` table is keyed on. This module owns:

* :func:`parse_connector_id` -- the parser. See its docstring for the
  encoding contract and the v1-style backward-compatible fallback.
* :func:`lookup_descriptor` -- descriptor lookup in the caller's
  *visible scope* (see :func:`visible_scope_clause`). Returns ``None``
  if no enabled descriptor matches.
* :func:`visible_scope_clause` -- the one tenant-scope predicate that
  dispatch, preview, ``list_operation_groups`` and ``search_operations``
  share, so they always agree on which rows a tenant can use.
* :func:`installed_owner_clause` / :func:`package_visible_group_clause`
  -- hide the rows (and groups) of a connector package that is not
  installed (#5037), and the row of an operation that registration left
  out (:mod:`meho_backplane.operations._left_out`). The lookups below apply it, except
  :func:`count_known_ops` (see there).
* :func:`find_uninstalled_package_owner` -- names the missing package
  for the ``connector_package_not_installed`` error.
* :func:`enabled_for_tenant_clause` -- the one "is this operation on for
  this tenant" predicate the same callers share: the tenant's own setting
  for a built-in operation first, then the install default (#5029).
* :func:`group_visible_for_tenant_clause` -- which operation groups
  ``list_operation_groups`` and a group-scoped ``search_operations`` show.
* :func:`descriptor_exists_any_state` -- ``is_enabled``-agnostic
  presence probe. Used only to classify a non-dispatchable sub-op as
  *present-but-disabled* versus *truly absent*; never used to dispatch.
* :func:`count_known_ops` -- count of enabled descriptors for a given
  ``(product, version, impl_id)``. Returned in the ``unknown_op`` error
  payload so the operator has a "did you mean…" signal without the
  full enumeration the meta-tools (T8) provide.
* :func:`find_connectors_with_op` -- the other connectors the caller can
  see that have the same ``op_id`` enabled. Named in the ``unknown_op``
  error so a caller who picked the wrong connector version learns where
  the op lives (#4031).
* :func:`close_connector_ids` / :func:`connector_product_known` -- the
  "did you mean" ids and the product check behind every
  unknown-connector error (#4136).

The split lets the dispatcher's :func:`dispatch` body keep step 2's
descriptor resolution one helper call instead of three.
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Callable
from typing import Any, Final, cast
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy import ColumnElement, SQLColumnExpression, and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from meho_backplane.connector_packages import installed_connector_package_names
from meho_backplane.connectors.base import shim_kind
from meho_backplane.connectors.registry import all_connectors_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup, TenantOperationSetting
from meho_backplane.operations._left_out import left_out_row_clause
from meho_backplane.operations.card_reads import NOT_LOADED, card_usable_row, remembered
from meho_backplane.operations.op_policy import apply_effective_policy

__all__ = [
    "close_connector_ids",
    "connector_class_registered",
    "connector_exists",
    "connector_key",
    "connector_product_known",
    "connector_triples_visible_to",
    "count_known_ops",
    "descriptor_exists_any_state",
    "enabled_for_tenant_clause",
    "find_connectors_with_op",
    "find_uninstalled_package_owner",
    "group_visible_for_tenant_clause",
    "installed_owner_clause",
    "lookup_descriptor",
    "package_missing_clause",
    "package_visible_group_clause",
    "parse_connector_id",
    "shipped_profile_triples",
    "usable_row",
    "visible_scope_clause",
    "why_not_usable",
]


# Pattern for connector ids of the form ``"<head>-<version>"`` where
# ``head`` may itself contain hyphens (``"harbor-rest"`` etc.) and
# ``version`` is the tail segment. The version segment is pinned to
# ``[0-9][A-Za-z0-9._]*`` so it always starts with a digit -- this
# avoids ambiguous splits like ``"foo-bar"`` (no version) and keeps
# ``"vault-1.x"`` parsing into ``head="vault"`` / ``version="1.x"``.
_CONNECTOR_ID_TAIL_VERSION = re.compile(r"^(?P<head>.+)-(?P<version>[0-9][A-Za-z0-9._]*)$")


def parse_connector_id(connector_id: str) -> tuple[str, str, str]:
    """Split ``connector_id`` into ``(product, version, impl_id)``.

    The connector_id convention from the parent Initiative (#388):

    * ``"harbor-rest-2.x"`` -> product=``"harbor"``, version=``"2.x"``,
      impl_id=``"harbor-rest"``.
    * ``"vault"`` (v1-style, single-key product) -> product=``"vault"``,
      version=``""``, impl_id=``""``. Backward-compatible with the
      shipped v1 registrations.
    * ``"k8s-1.x"`` -> product=``"k8s"``, version=``"1.x"``,
      impl_id=``"k8s"``.

    The parser is forgiving: an unparseable id falls back to
    ``(connector_id, "", "")`` so the lookup just misses cleanly with
    ``unknown_op`` rather than throwing on input that the operator
    typo-ed. The natural-key index on ``endpoint_descriptor`` is what
    actually catches "no such connector" -- the parser is just a
    canonicaliser.
    """
    match = _CONNECTOR_ID_TAIL_VERSION.match(connector_id)
    if match is None:
        # No version suffix -- treat as v1-style single-product slug.
        return connector_id, "", ""
    head = match.group("head")
    version = match.group("version")
    # ``head`` is the full impl_id including a possible product prefix
    # (``"harbor-rest"``). The product is the first hyphen segment of
    # the impl_id (``"harbor"``); the rest carries the impl
    # discriminator. Single-segment heads (``"vault-1.x"``) produce
    # impl_id == product, matching how typed registrations encode the
    # single-impl case.
    product = head.split("-", 1)[0] if "-" in head else head
    return product, version, head


def connector_key(product: str, version: str, impl_id: str) -> str:
    """The connector id of a row's triple, as dispatch names it.

    ``<impl_id>-<version>`` for a connector with a version, and the product
    name for a connector with no version (``"vault"``).
    :func:`parse_connector_id` reads it back.
    """
    return f"{impl_id}-{version}" if impl_id and version else product


def visible_scope_clause(
    model: Any,
    *,
    tenant_id: UUID | None,
    product: str | SQLColumnExpression[str],
    version: str | SQLColumnExpression[str],
    impl_id: str | SQLColumnExpression[str],
) -> ColumnElement[bool]:
    """Return the ``tenant_id`` predicate for the rows a tenant may use.

    *model* is :class:`EndpointDescriptor` or :class:`OperationGroup`
    (any mapped class with a ``tenant_id`` column) and the predicate
    applies to that class's rows for *(product, version, impl_id)*.

    The tenant's own connector row is authoritative (#3870). When the
    tenant has **any** ``endpoint_descriptor`` row for the connector
    triple, in any ``is_enabled`` state, only the tenant's rows are
    visible. The built-in rows (``tenant_id IS NULL``) for that triple
    are not used at all. An op that is disabled or absent on the
    tenant's row is therefore not usable, even if the built-in row has
    it enabled. When the tenant has no row for the triple, the built-in
    rows are visible as before.

    So at most one of the two buckets is visible for a given triple.
    Dispatch, preview, ``list_operation_groups`` and
    ``search_operations`` all filter on this one predicate, so they
    cannot disagree.

    ``tenant_id=None`` is the operator-less chassis path: only built-in
    rows are visible.

    *product* / *version* / *impl_id* are usually plain strings. They may
    also be the columns of *model* itself; the ownership probe then
    correlates per row, so one query can span many connectors and still
    apply the same rule to each one (:func:`find_connectors_with_op`).

    The ownership probe runs over an alias of ``endpoint_descriptor`` so
    it never correlates with an outer query over the same table.
    """
    if tenant_id is None:
        return model.tenant_id.is_(None)  # type: ignore[no-any-return]
    owned = aliased(EndpointDescriptor)
    tenant_owns_connector = (
        select(owned.id)
        .where(
            owned.tenant_id == tenant_id,
            owned.product == product,
            owned.version == version,
            owned.impl_id == impl_id,
        )
        .exists()
    )
    return (model.tenant_id == tenant_id) | and_(  # type: ignore[no-any-return]
        model.tenant_id.is_(None), ~tenant_owns_connector
    )


def installed_owner_clause() -> ColumnElement[bool]:
    """Return the predicate for descriptor rows whose code is here and not left out.

    A row with ``owner_package IS NULL`` is built in and passes. A row
    written by a connector package passes only while that package is
    installed in this process
    (:func:`~meho_backplane.connector_packages.installed_connector_package_names`).
    The rows of a removed package are hidden, not deleted, so the
    operator's settings on them come back with the package (#5037).

    The built-in row of an operation that registration left out in this
    start is hidden the same way (:func:`left_out_row_clause`): only the
    row of the code that registered it, under that key and kind.
    """
    return _package_installed_clause() & left_out_row_clause()


def package_missing_clause() -> ColumnElement[bool]:
    """Return the predicate for descriptor rows of a connector package that is not installed."""
    return ~_package_installed_clause()


def _package_installed_clause() -> ColumnElement[bool]:
    return EndpointDescriptor.owner_package.is_(None) | EndpointDescriptor.owner_package.in_(
        sorted(installed_connector_package_names())
    )


def package_visible_group_clause() -> ColumnElement[bool]:
    """Return the predicate for :class:`OperationGroup` rows not hidden by a missing package.

    A group is hidden when it holds rows of a package that is not
    installed and no row that is visible. A group with no rows, or with at
    least one built-in or installed row, is not hidden by this rule.
    """
    in_group = EndpointDescriptor.group_id == OperationGroup.id
    hidden_row = select(EndpointDescriptor.id).where(in_group, ~installed_owner_clause()).exists()
    shown_row = select(EndpointDescriptor.id).where(in_group, installed_owner_clause()).exists()
    return ~hidden_row | shown_row


async def find_uninstalled_package_owner(
    *,
    tenant_id: UUID,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
) -> str | None:
    """Return the missing package that owns the enabled op, else ``None``.

    Runs only after :func:`lookup_descriptor` found nothing. It looks for
    the same caller-visible, enabled row without the installed-package
    filter. A hit means the op exists but its connector package is not
    installed, so the caller gets ``connector_package_not_installed``
    rather than ``unknown_op``.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(EndpointDescriptor.owner_package)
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
                EndpointDescriptor.op_id == op_id,
                enabled_for_tenant_clause(tenant_id=tenant_id),
                package_missing_clause(),
            )
            .limit(1)
        )
        return result.scalar_one_or_none()


def enabled_for_tenant_clause(*, tenant_id: UUID | None) -> ColumnElement[bool]:
    """Return the predicate "this ``endpoint_descriptor`` row is on for *tenant_id*".

    A built-in row (``tenant_id IS NULL``) is shared by every tenant, so its
    ``is_enabled`` flag is only the install default. A tenant may turn a
    built-in operation on or off for itself with a
    :class:`~meho_backplane.db.models.TenantOperationSetting` row (#5029).
    For a built-in row the tenant's setting wins; without a setting the
    install default applies. A tenant's own row (a connector it imported
    for itself) uses its own ``is_enabled`` flag, as before.

    ``tenant_id=None`` is the operator-less chassis path: only the install
    default counts.

    The setting is looked up by the row's own natural key columns, so the
    predicate works in any query over :class:`EndpointDescriptor`, also one
    that spans many connectors, and inside a correlated ``EXISTS``.
    """
    if tenant_id is None:
        return EndpointDescriptor.is_enabled.is_(True)
    tenant_setting = (
        select(TenantOperationSetting.enabled)
        .where(
            TenantOperationSetting.tenant_id == tenant_id,
            TenantOperationSetting.product == EndpointDescriptor.product,
            TenantOperationSetting.version == EndpointDescriptor.version,
            TenantOperationSetting.impl_id == EndpointDescriptor.impl_id,
            TenantOperationSetting.op_id == EndpointDescriptor.op_id,
        )
        .scalar_subquery()
    )
    builtin_enabled = sa.func.coalesce(
        tenant_setting, EndpointDescriptor.is_enabled, type_=sa.Boolean
    )
    return or_(
        and_(EndpointDescriptor.tenant_id.is_not(None), EndpointDescriptor.is_enabled.is_(True)),
        and_(EndpointDescriptor.tenant_id.is_(None), builtin_enabled.is_(True)),
    )


def imported_and_off_clause(*, tenant_id: UUID | None) -> ColumnElement[bool]:
    """Return the predicate "this row was imported from a spec and its own switch is off".

    Such a row (``source_kind='ingested'``, ``is_enabled`` false) is off
    because nobody switched it on after the import, or because a person
    switched it off; the row does not tell which, so its reason says only
    what is true of both (:data:`IMPORTED_NOT_SWITCHED_ON`). A built-in row
    that the tenant turned off with its own setting is not such a row: that
    "off" is the tenant's own choice (:data:`TURNED_OFF`).
    """
    off = and_(
        EndpointDescriptor.source_kind == "ingested", EndpointDescriptor.is_enabled.is_(False)
    )
    if tenant_id is None:
        return off
    tenant_off = (
        select(TenantOperationSetting.id)
        .where(
            TenantOperationSetting.tenant_id == tenant_id,
            TenantOperationSetting.product == EndpointDescriptor.product,
            TenantOperationSetting.version == EndpointDescriptor.version,
            TenantOperationSetting.impl_id == EndpointDescriptor.impl_id,
            TenantOperationSetting.op_id == EndpointDescriptor.op_id,
            TenantOperationSetting.enabled.is_(False),
        )
        .exists()
    )
    return and_(off, or_(EndpointDescriptor.tenant_id.is_not(None), ~tenant_off))


def group_visible_for_tenant_clause(*, tenant_id: UUID | None) -> ColumnElement[bool]:
    """Return the predicate "this ``operation_group`` row is shown to *tenant_id*".

    A group shows when it is fully enabled (``review_status='enabled'``) or
    when at least one of its operations is on for the tenant
    (:func:`enabled_for_tenant_clause`).

    A fully enabled group is hidden when the tenant turned operations in it
    off for itself and none of its operations is still on for the tenant
    (#5029). Without that, turning a whole group off would leave an empty
    group in the list.

    Rows of a connector package that is not installed do not count, and a
    group that holds only such rows is hidden (#5037,
    :func:`package_visible_group_clause`).
    """
    has_enabled_op = (
        select(EndpointDescriptor.id)
        .where(
            EndpointDescriptor.group_id == OperationGroup.id,
            enabled_for_tenant_clause(tenant_id=tenant_id),
            installed_owner_clause(),
        )
        .exists()
    )
    fully_enabled = (OperationGroup.review_status == "enabled") & package_visible_group_clause()
    if tenant_id is None:
        return fully_enabled | has_enabled_op
    tenant_turned_op_off = (
        select(EndpointDescriptor.id)
        .join(
            TenantOperationSetting,
            and_(
                TenantOperationSetting.tenant_id == tenant_id,
                TenantOperationSetting.product == EndpointDescriptor.product,
                TenantOperationSetting.version == EndpointDescriptor.version,
                TenantOperationSetting.impl_id == EndpointDescriptor.impl_id,
                TenantOperationSetting.op_id == EndpointDescriptor.op_id,
                TenantOperationSetting.enabled.is_(False),
            ),
        )
        .where(
            EndpointDescriptor.group_id == OperationGroup.id,
            EndpointDescriptor.tenant_id.is_(None),
        )
        .exists()
    )
    return (fully_enabled & ~tenant_turned_op_off) | has_enabled_op


async def lookup_descriptor(
    *,
    tenant_id: UUID,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
) -> EndpointDescriptor | None:
    """Look up an :class:`EndpointDescriptor` for *(product, version, impl_id, op_id)*.

    Tenant scoping is :func:`visible_scope_clause`: when the tenant has
    its own row for the connector, only that row counts and a disabled
    or absent op there resolves to ``None``. There is no fallback to the
    built-in row (#3870). Otherwise the built-in row is used. Because
    only one bucket is ever visible, one SELECT finds at most one row.

    The returned row carries the *effective* ``safety_level`` and
    ``requires_approval`` for *tenant_id*: the operator overrides are
    applied (#4711, :func:`~meho_backplane.operations.op_policy.apply_effective_policy`).
    The row is detached from its session, so those values are never
    written back.

    A row of a connector package that is not installed is not found
    (:func:`installed_owner_clause`). Nor is a row of a connector whose
    code is not in this MEHO
    (:func:`~meho_backplane.operations._code_presence.row_code_missing`,
    #5585).
    "Enabled" is :func:`enabled_for_tenant_clause`: for a built-in row the
    tenant's own on/off setting wins over the install default (#5029).
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        row = await usable_row(
            session,
            tenant_id=tenant_id,
            product=product,
            version=version,
            impl_id=impl_id,
            op_id=op_id,
        )
        if row is None:
            return None
        return await apply_effective_policy(session, tenant_id=tenant_id, row=row)


async def usable_row(
    session: AsyncSession,
    *,
    tenant_id: UUID | None,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
) -> EndpointDescriptor | None:
    """The stored row of *op_id* that *tenant_id* may use, or ``None``.

    The one way MEHO finds the row of an operation, for a direct call
    (:func:`lookup_descriptor`) and for a step of a multi-step operation:
    the tenant's view of the connector (:func:`visible_scope_clause`), the
    tenant's on/off setting (:func:`enabled_for_tenant_clause`), an
    installed package (:func:`installed_owner_clause`), and the code of the
    connector (:func:`~meho_backplane.operations._code_presence.row_code_missing`).
    The row is the stored one, with no operator override applied.
    """
    result = await session.execute(
        select(EndpointDescriptor).where(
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
            EndpointDescriptor.op_id == op_id,
            enabled_for_tenant_clause(tenant_id=tenant_id),
            installed_owner_clause(),
        )
    )
    row = result.scalar_one_or_none()
    if row is None:
        return None
    # Imported here: the module imports this one.
    from meho_backplane.operations._code_presence import row_code_missing

    if await row_code_missing(session, tenant_id=tenant_id, row=row):
        return None
    return row


#: Why a stored row of an operation is not one the tenant may use.
TURNED_OFF: Final[str] = "the tenant turned this operation off"
IMPORTED_NOT_SWITCHED_ON: Final[str] = "this operation is imported and not switched on"
PACKAGE_NOT_INSTALLED: Final[str] = "the package of this operation is not installed"
CODE_MISSING: Final[str] = "the code of this operation is not in this MEHO"
LEFT_OUT_AT_START: Final[str] = "MEHO left this operation out when it started"
NOT_IN_TENANT_COPY: Final[str] = (
    "the tenant's own copy of the connector does not have this operation"
)
#: A stored row the tenant may not use, for no reason MEHO knows by name.
NOT_USABLE_HERE: Final[str] = "this operation cannot be used here"


async def why_not_usable(
    session: AsyncSession,
    *,
    tenant_id: UUID | None,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
) -> str | None:
    """Why the tenant may not use a stored row of *op_id*, or ``None``.

    ``None`` when the tenant may use the row (:func:`usable_row` finds it),
    and when neither a built-in row nor a row of the tenant itself is stored
    for the operation, in any state or any package: a row of another tenant
    never counts. Otherwise one of :data:`TURNED_OFF` (only for the tenant's
    own "off" setting of a built-in row), :data:`IMPORTED_NOT_SWITCHED_ON`
    (a row imported from a spec whose own switch is off,
    :func:`imported_and_off_clause`), :data:`PACKAGE_NOT_INSTALLED`, :data:`LEFT_OUT_AT_START`,
    :data:`CODE_MISSING`, :data:`NOT_IN_TENANT_COPY` and, for a row no
    named reason covers, :data:`NOT_USABLE_HERE`: a check that cannot tell
    why refuses.

    While the import card is open (:mod:`~meho_backplane.operations.card_reads`),
    a row the tenant can use needs no read, and each other answer is read once.
    """
    found = card_usable_row(tenant_id, product, version, impl_id, op_id)
    if found is NOT_LOADED:
        return await _why_not_usable(
            session,
            tenant_id=tenant_id,
            product=product,
            version=version,
            impl_id=impl_id,
            op_id=op_id,
        )
    if found is not None:
        return None
    return cast(
        "str | None",
        await remembered(
            ("why_not_usable", tenant_id, product, version, impl_id, op_id),
            lambda: _why_not_usable(
                session,
                tenant_id=tenant_id,
                product=product,
                version=version,
                impl_id=impl_id,
                op_id=op_id,
            ),
        ),
    )


async def _why_not_usable(
    session: AsyncSession,
    *,
    tenant_id: UUID | None,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
) -> str | None:
    key = (
        EndpointDescriptor.product == product,
        EndpointDescriptor.version == version,
        EndpointDescriptor.impl_id == impl_id,
        EndpointDescriptor.op_id == op_id,
    )
    if await usable_row(
        session,
        tenant_id=tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
    ):
        return None
    own_or_built_in = or_(
        EndpointDescriptor.tenant_id.is_(None), EndpointDescriptor.tenant_id == tenant_id
    )
    stored = select(EndpointDescriptor.id).where(own_or_built_in, *key).limit(1)
    if (await session.execute(stored)).first() is None:
        return None
    scope = visible_scope_clause(
        EndpointDescriptor,
        tenant_id=tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
    )
    seen = (
        await session.execute(select(EndpointDescriptor).where(scope, *key).limit(1))
    ).scalar_one_or_none()
    if seen is None:
        return NOT_IN_TENANT_COPY
    one_row = EndpointDescriptor.id == seen.id
    turned_on = select(EndpointDescriptor.id).where(
        one_row, enabled_for_tenant_clause(tenant_id=tenant_id)
    )
    if (await session.execute(turned_on)).first() is None:
        imported = select(EndpointDescriptor.id).where(
            one_row, imported_and_off_clause(tenant_id=tenant_id)
        )
        if (await session.execute(imported)).first() is not None:
            return IMPORTED_NOT_SWITCHED_ON
        # The tenant's sentence only for the tenant's own "off" setting: a
        # built-in row that is off for the whole install gets the general one.
        own_off = select(TenantOperationSetting.id).where(
            TenantOperationSetting.tenant_id == tenant_id,
            TenantOperationSetting.product == product,
            TenantOperationSetting.version == version,
            TenantOperationSetting.impl_id == impl_id,
            TenantOperationSetting.op_id == op_id,
            TenantOperationSetting.enabled.is_(False),
        )
        if seen.tenant_id is None and (await session.execute(own_off)).first() is not None:
            return TURNED_OFF
        return NOT_USABLE_HERE
    installed = select(EndpointDescriptor.id).where(one_row, _package_installed_clause())
    if (await session.execute(installed)).first() is None:
        return PACKAGE_NOT_INSTALLED
    kept = select(EndpointDescriptor.id).where(one_row, left_out_row_clause())
    if (await session.execute(kept)).first() is None:
        return LEFT_OUT_AT_START
    # Imported here: the module imports this one.
    from meho_backplane.operations._code_presence import row_code_missing

    if await row_code_missing(session, tenant_id=tenant_id, row=seen):
        return CODE_MISSING
    return NOT_USABLE_HERE


async def descriptor_exists_any_state(
    *,
    tenant_id: UUID,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
) -> bool:
    """Return whether a descriptor row exists for the op id, **ignoring** ``is_enabled``.

    The ``is_enabled``-agnostic sibling of :func:`lookup_descriptor`,
    used **only to classify** a sub-op that :func:`lookup_descriptor`
    could not resolve. It never returns a descriptor and is never used
    to dispatch -- a disabled op stays non-dispatchable. Its job is to
    tell *present-but-disabled* (a row exists, ``is_enabled = false``)
    apart from *truly absent* (no row at all) for callers that need to
    distinguish the two remediation paths (re-enable vs ingest).

    Scoping is the same :func:`visible_scope_clause` that
    :func:`lookup_descriptor` uses: the tenant's own rows when it has a
    row for the connector, the built-in rows otherwise. A single
    ``LIMIT 1`` existence probe -- the caller has already established
    (via :func:`lookup_descriptor` returning ``None``) that no *enabled*
    row matches, so the only open question is presence in any state.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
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
                EndpointDescriptor.op_id == op_id,
                installed_owner_clause(),
            )
            .limit(1)
        )
        return result.first() is not None


async def count_known_ops(
    *,
    tenant_id: UUID | None,
    product: str,
    version: str,
    impl_id: str,
) -> int:
    """Count *caller-visible* enabled descriptors for *(product, version, impl_id)*.

    Returned in the ``unknown_op`` error's ``extras`` so the caller has
    a "did you mean…" signal without enumerating every op id (the
    actual enumeration belongs to the ``list_operation_groups`` /
    ``search_operations`` meta-tools shipped in T8 #399).

    The count is scoped to what the calling operator can dispatch: the
    same :func:`visible_scope_clause` :func:`lookup_descriptor` uses (the
    tenant's own rows when it has a row for the connector, the built-in
    rows otherwise). It never counts another tenant's rows. Without that
    the count is a cross-tenant oracle — a connector private to tenant B
    would leak its enabled-op count into a tenant-A caller's
    ``unknown_op`` error payload.

    The count does not apply :func:`installed_owner_clause`: it is only a
    hint in an error, and the migration tests call it against databases
    from before the ``owner_package`` column existed. So it can include
    the hidden rows of a connector package that is not installed.

    ``tenant_id=None`` is the operator-less chassis / CLI dispatch path
    (the typed-connector ``execute`` shims, which resolve descriptors
    against global rows only): the predicate collapses to global rows —
    matching those callers' own ``tenant_id IS NULL`` descriptor query.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(EndpointDescriptor.id).where(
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
                enabled_for_tenant_clause(tenant_id=tenant_id),
            )
        )
        return len(result.all())


#: Cap on how many other connectors an ``unknown_op`` error names. A
#: handful is enough to point the caller at the right one; the cap keeps
#: the error small when an op id is shared by many connectors.
_CONNECTORS_WITH_OP_CAP: int = 10


async def find_connectors_with_op(
    *,
    tenant_id: UUID | None,
    op_id: str,
    exclude: tuple[str, str, str],
    skip: Callable[[EndpointDescriptor], bool] | None = None,
) -> list[str]:
    """Return the ids of other caller-visible connectors that have *op_id* enabled.

    Runs only on the ``unknown_op`` error path (#4031). It finds the
    connectors a caller probably meant, for example the other version of
    the same product. *exclude* is the parsed *(product, version,
    impl_id)* triple of the connector the caller named.

    Tenant scope is :func:`visible_scope_clause`, applied per connector:
    the tenant's own rows when it has a row for that connector, the
    built-in rows otherwise. Another tenant's connector is never named.
    ``tenant_id=None`` sees built-in rows only, the same as
    :func:`count_known_ops`.

    Each id is rendered as ``<impl_id>-<version>`` (``<product>`` for a
    v1-style row with no version) and kept only when it parses back to
    the same triple, so every named id can be passed to dispatch as is.
    A row for which *skip* returns true is left out, before the cap
    (#5069: a connector that refuses the caller's target). The list is
    sorted and capped at :data:`_CONNECTORS_WITH_OP_CAP`.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(
            select(EndpointDescriptor).where(
                visible_scope_clause(
                    EndpointDescriptor,
                    tenant_id=tenant_id,
                    product=EndpointDescriptor.product,
                    version=EndpointDescriptor.version,
                    impl_id=EndpointDescriptor.impl_id,
                ),
                EndpointDescriptor.op_id == op_id,
                enabled_for_tenant_clause(tenant_id=tenant_id),
                installed_owner_clause(),
            )
        )
        triples = {
            (row.product, row.version, row.impl_id)
            for row in result.scalars()
            if skip is None or not skip(row)
        }
    triples.discard(exclude)
    rendered = {_render_connector_id(*triple) for triple in triples}
    return sorted(cid for cid in rendered if cid is not None)[:_CONNECTORS_WITH_OP_CAP]


def _render_connector_id(product: str, version: str, impl_id: str) -> str | None:
    """Render a row's triple as a connector id, or ``None`` if it does not parse back.

    ``<impl_id>-<version>``, or ``<product>`` for a v1-style row with no
    version. Only an id that :func:`parse_connector_id` maps back to the
    same triple is returned, so every rendered id can be passed to
    dispatch as is.
    """
    connector_id = connector_key(product, version, impl_id)
    if parse_connector_id(connector_id) == (product, version, impl_id):
        return connector_id
    return None


async def _visible_connector_triples(tenant_id: UUID) -> set[tuple[str, str, str]]:
    """Return the *(product, version, impl_id)* of every connector the caller can see.

    Same tenant rule as :func:`connector_exists`: built-in rows plus the
    caller's own tenant rows, from ``endpoint_descriptor`` and
    ``operation_group``. A connector of another tenant is never returned.
    """
    sessionmaker = get_sessionmaker()
    triples: set[tuple[str, str, str]] = set()
    async with sessionmaker() as session:
        for model in (EndpointDescriptor, OperationGroup):
            result = await session.execute(
                select(model.product, model.version, model.impl_id)
                .where((model.tenant_id.is_(None)) | (model.tenant_id == tenant_id))
                .distinct()
            )
            triples.update((row.product, row.version, row.impl_id) for row in result)
    return triples


def shipped_profile_triples() -> set[tuple[str, str, str]]:
    """Return the parsed triple of every catalog row shipped with an execution profile.

    Startup stamps a profiled connector class for each such row under
    the built-in scope
    (:func:`~meho_backplane.operations.ingest.boot_stamp.stamp_catalog_profiled_connectors`).
    The triple is derived the way that stamp derives it: from the row's
    ``<impl_id>-<version>`` id, so a catalog product that does not round
    trip (for example one with a leading ``_``) still matches the registry
    entry.
    """
    # Local import: the ingest package imports this module at load time.
    from meho_backplane.operations.ingest.catalog import load_catalog

    return {
        parse_connector_id(f"{entry.impl_id}-{entry.version}")
        for entry in load_catalog().entries
        if entry.profile_resource is not None
    }


def _builtin_registered_triples() -> set[tuple[str, str, str]]:
    """Return the parsed *(product, version, impl_id)* of every built-in connector class.

    Two kinds of registered class are built-in: a hand-coded class
    (``shim_kind == "none"``), and the profiled class startup stamps for
    a catalog row shipped with a profile (``mehoauto-rest-0.1.0``; see
    :func:`shipped_profile_triples`). Before its first ingest such a
    connector has no operation rows, yet ``meho_connector_list`` shows
    it, so its id is named here too.

    Ingest also registers a class, a bare auto-shim or a profiled class
    for a triple the catalog does not ship a profile for, and it does so
    for a tenant-scoped ingest too. Such a connector is known only through
    its rows, which :func:`_visible_connector_triples` filters by tenant.
    Naming it from the registry would tell a caller of another tenant
    that it exists. The v1-compat ``(product, "", "")`` entries are
    skipped, and each entry is rendered and parsed back, the same round
    trip :func:`connector_class_registered` uses.
    """
    shipped_profiles = shipped_profile_triples()
    triples: set[tuple[str, str, str]] = set()
    for (_product, version, impl_id), cls in all_connectors_v2().items():
        if not version or not impl_id:
            continue
        kind = shim_kind(cls)
        if kind == "bare":
            continue
        parsed = parse_connector_id(f"{impl_id}-{version}")
        if kind == "none" or parsed in shipped_profiles:
            triples.add(parsed)
    return triples


#: Most ids one "did you mean" answer names (#4136).
_DID_YOU_MEAN_CAP: int = 5

#: Lowest :class:`difflib.SequenceMatcher` ratio that counts as a close spelling.
_DID_YOU_MEAN_CUTOFF: float = 0.6


async def close_connector_ids(*, tenant_id: UUID, connector_id: str) -> list[str]:
    """Return up to 5 caller-visible connector ids close to *connector_id* (#4136).

    Runs only on the unknown-connector error path. A close id is one that
    starts with the given text (``harbor-rest`` -> ``harbor-rest-2.x``) or
    has a close spelling (``linux-ssh-1.0`` -> ``linux-ssh-1.x``). The
    match ignores case. Closest ids come first.

    Only ids the caller can see are named: built-in connectors and the
    caller's own tenant, the same rule as :func:`connector_exists`. A
    built-in connector class with no rows yet, hand-coded or stamped at
    startup from a shipped profile, is named too
    (:func:`_builtin_registered_triples`).
    """
    needle = connector_id.strip().lower()
    if not needle:
        return []
    triples = await _visible_connector_triples(tenant_id) | _builtin_registered_triples()
    rendered = {_render_connector_id(*t) for t in triples}
    known = {cid.lower(): cid for cid in rendered if cid is not None}
    candidates = {key for key in known if key.startswith(needle)}
    candidates.update(
        difflib.get_close_matches(
            needle, list(known), n=_DID_YOU_MEAN_CAP, cutoff=_DID_YOU_MEAN_CUTOFF
        )
    )
    ranked = sorted(
        candidates,
        key=lambda key: (-difflib.SequenceMatcher(None, needle, key).ratio(), key),
    )
    return [known[key] for key in ranked[:_DID_YOU_MEAN_CAP]]


async def connector_product_known(*, tenant_id: UUID, product: str) -> bool:
    """Return whether any connector the caller can see has *product*.

    ``list_targets`` uses this when its ``connector_id`` filter finds no
    target (#4136): a product no connector has means the id is wrong, not
    that the tenant has no targets of that kind. A built-in connector
    class with no rows yet, hand-coded or stamped at startup from a
    shipped profile, also counts. A class that ingest registered counts
    only through its rows, so a connector of another tenant stays
    unknown (:func:`_builtin_registered_triples`).
    """
    triples = await _visible_connector_triples(tenant_id) | _builtin_registered_triples()
    return any(row_product == product for row_product, _version, _impl_id in triples)


async def connector_triples_visible_to(tenant_id: UUID) -> set[tuple[str, str, str]]:
    """Return the *(product, version, impl_id)* of every connector the caller can see.

    The same rule as :func:`connector_product_known`: the built-in
    connector classes, plus the connectors whose rows are built in or
    belong to the caller's tenant. A connector that another tenant
    imported is never in the set.
    """
    return await _visible_connector_triples(tenant_id) | _builtin_registered_triples()


async def connector_exists(
    *,
    tenant_id: UUID,
    product: str,
    version: str,
    impl_id: str,
) -> bool:
    """Return whether *caller-visible* operations data exists for *(product, version, impl_id)*.

    "Exists" is deliberately decoupled from ``is_enabled`` /
    ``review_status``: a connector that has registered descriptors or
    groups but has none *enabled* yet is still a *known* connector. The
    meta-tools use this to tell "unknown connector_id" (no rows at all
    for the triple — surface a 404 so a malformed/mis-shaped id fails
    loud) apart from "known connector, zero enabled groups" (rows exist
    but none enabled — a meaningful empty list, ``200 []``).

    Existence is scoped to what the calling operator can see: built-in /
    global rows (``tenant_id IS NULL``) plus this tenant's own rows
    (``tenant_id == tenant_id``). This mirrors the tenant boundary the
    data-returning queries enforce (``list_operation_groups`` /
    ``search_operations`` in ``meta_tools``). Without it the existence
    probe would be a cross-tenant presence oracle — a connector private
    to tenant B would make the gate return ``True`` for a tenant-A
    caller, yielding ``200 []`` where the caller-visible answer is
    "unknown" and the correct response is ``404``.

    The DB is the source of truth rather than the in-memory connector
    registry: every registered connector (typed, v1-compat, and
    ingested generic) writes ``endpoint_descriptor`` / ``operation_group``
    rows, and the registry is process-local while the rows are durable.
    Two cheap ``LIMIT 1`` existence probes — descriptors first (the
    common case), groups as the fallback for a connector whose groups
    were seeded ahead of its operations.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        descriptor_hit = await session.execute(
            select(EndpointDescriptor.id)
            .where(
                (EndpointDescriptor.tenant_id.is_(None))
                | (EndpointDescriptor.tenant_id == tenant_id),
                EndpointDescriptor.product == product,
                EndpointDescriptor.version == version,
                EndpointDescriptor.impl_id == impl_id,
            )
            .limit(1)
        )
        if descriptor_hit.first() is not None:
            return True
        group_hit = await session.execute(
            select(OperationGroup.id)
            .where(
                (OperationGroup.tenant_id.is_(None)) | (OperationGroup.tenant_id == tenant_id),
                OperationGroup.product == product,
                OperationGroup.version == version,
                OperationGroup.impl_id == impl_id,
            )
            .limit(1)
        )
        return group_hit.first() is not None


def connector_class_registered(
    *,
    product: str,
    version: str,
    impl_id: str,
) -> bool:
    """Return whether a v2 connector *class* is registered for the parsed triple.

    The discriminator behind the "registered but not ingested" signal.
    :func:`connector_exists` probes only DB rows (``endpoint_descriptor`` /
    ``operation_group``); a connector whose class is registered via
    :func:`~meho_backplane.connectors.registry.register_connector_v2` but
    has not yet had operations ingested / typed-registered has *zero* DB
    rows, so ``connector_exists`` returns ``False`` for it. That case is
    not "unknown connector" — it is "known class, awaiting ingest". This
    helper tells the two apart so the meta-tools can return an
    operator-actionable ``connector_not_ingested`` hint instead of an
    opaque unknown-connector error.

    *(product, version, impl_id)* is the triple
    :func:`parse_connector_id` derived from the caller's ``connector_id``.
    The v2 registry is keyed on the *registration* triple, which for most
    connectors equals the parsed triple but for SDDC differs (registry
    ``product="sddc-manager"`` vs parsed ``product="sddc"``). To match the
    exact rows ``GET /api/v1/connectors`` labels ``state="registered"``
    (see :func:`~meho_backplane.operations.ingest.list_connectors._class_side_only_items`),
    each registry entry is rendered to its ``connector_id`` and re-parsed;
    a registry entry counts as a hit only when its re-parsed triple equals
    the caller's. This mirrors the listing's lossless-round-trip contract
    (#773) so a ``connector_not_ingested`` answer here implies a
    ``state="registered"`` row there, and vice versa.

    v1-compat shim entries (the registry's ``(product, "", "")`` rows the
    v1 :func:`~meho_backplane.connectors.registry.register_connector`
    writes) are skipped: an empty ``version`` / ``impl_id`` is a
    resolver-internal compatibility detail, never a separately registered
    connector, and never the source of a ``state="registered"`` listing
    row.

    Registry-only (in-memory, process-local), so no DB round-trip — the
    caller has already established (via :func:`connector_exists`) that the
    DB has no rows for the triple.
    """
    for _reg_product, reg_version, reg_impl_id in all_connectors_v2():
        if not reg_version or not reg_impl_id:
            # v1-compat shim (product, "", "") — not a registered connector.
            continue
        connector_id = f"{reg_impl_id}-{reg_version}"
        parsed_product, parsed_version, parsed_impl_id = parse_connector_id(connector_id)
        if (parsed_product, parsed_version, parsed_impl_id) == (product, version, impl_id):
            return True
    return False
