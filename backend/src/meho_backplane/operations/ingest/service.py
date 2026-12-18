# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Review-queue state machine for ingested connectors (G0.7-T4).

A newly-ingested connector lands in ``review_status='staged'``: every
:class:`~meho_backplane.db.models.OperationGroup` row is staged and
every child :class:`~meho_backplane.db.models.EndpointDescriptor` row
is ``is_enabled=False``. The agent never sees staged operations. An
operator must review the LLM-generated groups + per-op metadata and
then flip the connector to ``review_status='enabled'`` before any of
its operations become dispatchable. Regressions roll back via
``review_status='disabled'``.

State machine
-------------

::

    staged    → enabled   via enable_connector / enable_group
    staged    → disabled  via disable_connector  (bad-ingest reset; rare)
    enabled   → disabled  via disable_connector  (regression rollback)
    disabled  → enabled   via enable_connector / enable_group  (re-enable after fix)
    enabled   → staged    NOT ALLOWED — operators cannot downgrade to
                          "needs review again". If a re-review is required,
                          disable, then re-ingest from scratch.

The ``is_enabled`` flag on each child
:class:`~meho_backplane.db.models.EndpointDescriptor` row is tied to
its group's ``review_status`` by default: a group moving to
``enabled`` cascades ``is_enabled=True`` onto every child row, and
a group moving to ``disabled`` (or being created in ``staged``)
cascades ``is_enabled=False``. There is **one** explicit exception:
when an operator has set ``is_enabled=False`` on a single op via
:meth:`ReviewService.edit_op` (a "per-op override"), a subsequent
``enable_connector`` does NOT clobber that operator override. The
override is recovered from the audit log
(:func:`~meho_backplane.operations.ingest._internals.operator_disabled_op_ids`)
rather than tracked in a dedicated column — the latter is the
v0.2.next refinement once audit growth makes the per-call scan
expensive.

Audit emission
--------------

Every state-mutating method writes exactly **one**
:class:`~meho_backplane.db.models.AuditLog` row when at least one DB
row actually changes. An idempotent re-invocation is a true no-op:
no rows change, no audit row written.

API authorisation
-----------------

The service is constructed with an
:class:`~meho_backplane.auth.operator.Operator`. Every method takes
an explicit ``tenant_id: UUID | None`` parameter naming the scope to
operate on:

* ``tenant_id == operator.tenant_id`` — always allowed.
* ``tenant_id is None`` (built-in scope) — allowed iff the operator
  carries :class:`~meho_backplane.auth.operator.TenantRole.TENANT_ADMIN`.
* Any other ``tenant_id`` — raises :class:`ConnectorNotFoundError`,
  regardless of role. Cross-tenant probing surfaces no information.

The originating Task (#402) shows
:meth:`get_review_payload` taking an explicit ``tenant_id`` parameter
but the other methods omitting it. This implementation adds
``tenant_id`` to **every** method as a keyword-only argument so
built-in and tenant-curated mutations have a uniform call shape —
without it, no caller could disambiguate between built-in and
operator's-tenant rows when both exist.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, NoReturn, TypedDict, Unpack
from uuid import UUID

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from meho_backplane.auth.operator import Operator, TenantRole, is_human_principal
from meho_backplane.db.connector_usage_lock import lock_connector_usage_exclusive
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass
from meho_backplane.operations.caller_waits import token_call_waits
from meho_backplane.operations.change_reason import reason_refusal
from meho_backplane.operations.ingest._internals import (
    _UNSET,
    OP_DELETE_CONNECTOR,
    OP_DISABLE_CONNECTOR,
    OP_EDIT_GROUP,
    OP_EDIT_OP,
    OP_ENABLE_CONNECTOR,
    OP_ENABLE_GROUP,
    OP_ENABLE_READS,
    ConnectorScope,
    LoginType,
    _UnsetType,
    apply_op_overrides,
    audit_profile_stamp,
    cascade_is_enabled,
    count_needs_reingest_in_scope,
    count_ops_in_scope,
    enable_time_auto_shim_warnings,
    legacy_tenant_products,
    load_group,
    load_groups,
    load_ingested_rows_in_scope,
    load_op,
    load_ops_in_groups,
    load_ops_outside_groups,
    login_type_of,
    operator_disabled_op_ids,
    refresh_op_embedding,
    scope_has_groups,
    scope_has_rows,
    select_groups,
    validate_edit_op_args,
    write_audit_row,
)
from meho_backplane.operations.ingest.api_schemas import EditOpWarning
from meho_backplane.operations.ingest.bulk_confirm import (
    WaitingGroup,
    confirm_groups_as_suggested,
    waiting_groups,
)
from meho_backplane.operations.ingest.connector_copies import (
    ConnectorCopy,
    CopyName,
    find_copies,
    op_policy_is_shared,
    tenant_holds_copy,
)
from meho_backplane.operations.ingest.connector_op_classes import lock_connector_op_classes
from meho_backplane.operations.ingest.connector_registration import (
    resolve_authoring_kind,
    synthesise_profiled_class,
)
from meho_backplane.operations.ingest.declared_attributes import DeclaredAttributes
from meho_backplane.operations.ingest.delete_connector import (
    DeleteConnectorResult,
    deregister_staged_auto_shims,
    stage_connector_delete,
)
from meho_backplane.operations.ingest.delete_review import build_delete_review
from meho_backplane.operations.ingest.exceptions import (
    READS_BY_VERB_REFUSAL,
    AmbiguousConnectorScopeError,
    BuiltinConnectorWriteForbiddenError,
    ConnectorNotFoundError,
    ConnectorScopeCandidate,
    InvalidStateTransitionError,
    LegacyTenantConnectorCopyError,
    ReadsByVerbRetiredError,
)
from meho_backplane.operations.ingest.group_attributes import (
    OP_CONFIRM_GROUP_ATTRIBUTES,
    AttributesNotConfirmableError,
    ConfirmNeedsPersonError,
    ConfirmNeedsTenantAdminError,
    GroupConfirmation,
    confirm_group,
)
from meho_backplane.operations.ingest.group_truth import build_group_advisory
from meho_backplane.operations.ingest.ingest_auth_store import save_ingest_auth_profile
from meho_backplane.operations.ingest.login_setup import (
    LOGIN_SETUP_APPLIED,
    LoginSetupChange,
    LoginSetupOutcome,
    apply_login_setup,
    plan_login_setup,
)
from meho_backplane.operations.ingest.parser import parse_connector_id
from meho_backplane.operations.ingest.payload import (
    ConnectorReviewGroup,
    ConnectorReviewOp,
    ConnectorReviewPayload,
    ConnectorReviewProvenance,
)
from meho_backplane.operations.ingest.shown_rows import require_row_as_shown
from meho_backplane.operations.ingest.spec_provenance import load_spec_provenance
from meho_backplane.operations.ingest.ungrouped_confirm import (
    OP_CONFIRM_UNGROUPED_ATTRIBUTES,
    BulkConfirmed,
    UngroupedConfirmNeedsPersonError,
    UngroupedOperation,
    WaitingUngrouped,
    confirm_ungrouped_as_suggested,
    ungrouped_line_and_operations,
    ungrouped_operations,
)
from meho_backplane.operations.op_policy import (
    EffectivePolicy,
    OpKey,
    OpPolicyEditError,
    PolicyEditResult,
    _scope_descriptor,
    apply_policy_edit,
    effective_policy,
    effective_policy_map,
    load_overrides,
    remove_override,
)
from meho_backplane.operations.tenant_operation_settings import (
    DrawerCannotShowConnectorError,
    ShownSetting,
    TenantOwnsConnectorError,
    connector_of_a_call,
    load_tenant_settings,
    set_group_setting,
    set_operation_setting,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping

    from meho_backplane.connectors.base import Connector
    from meho_backplane.connectors.profile import ExecutionProfile
    from meho_backplane.db.models import EndpointDescriptor
    from meho_backplane.operations.ingest.api_schemas import ConnectorAuthoringKind

__all__ = ["ConsoleWriteArgs", "ReviewService"]

_log = structlog.get_logger(__name__)


def _scope_name(tenant_id: UUID | None) -> Literal["tenant", "install"]:
    """Name the scope of a change for the audit row: one tenant or the whole install."""
    return "install" if tenant_id is None else "tenant"


def _several_copies_error(
    connector_id: str, scope: ConnectorScope, copies: list[ConnectorCopy]
) -> AmbiguousConnectorScopeError:
    """The ``409`` of a console write that names no copy of an id with several *copies*."""
    return AmbiguousConnectorScopeError(
        connector_id=connector_id,
        candidates=[
            ConnectorScopeCandidate(
                product=copy.product,
                version=scope.version,
                impl_id=scope.impl_id,
                tenant_id=None if copy.prefer == "builtin" else scope.tenant_id,
            )
            for copy in copies
        ],
    )


def _review_op(
    op: EndpointDescriptor,
    policies: dict[OpKey, EffectivePolicy] | None = None,
    tenant_settings: Mapping[str, bool] | None = None,
) -> ConnectorReviewOp:
    """Project one descriptor row into its review-payload shape.

    ``safety_level`` / ``requires_approval`` are the effective values from
    *policies* (the operator's overrides applied, #4711); the
    ``classified_*`` fields keep the value in code or in the API description.
    *tenant_settings* is the reading tenant's own ``{op_id: enabled}``
    settings for a built-in connector (#5029); empty otherwise.
    """
    policy = (policies or {}).get(OpKey.of(op))
    safety_level = policy.safety_level if policy else op.safety_level
    requires_approval = policy.requires_approval if policy else op.requires_approval
    return ConnectorReviewOp(
        op_id=op.op_id,
        summary=op.summary,
        description=op.description,
        custom_description=op.custom_description,
        safety_level=safety_level,
        requires_approval=requires_approval,
        classified_safety_level=op.safety_level,
        classified_requires_approval=op.requires_approval,
        token_call_waits=token_call_waits(safety_level, requires_approval),
        is_enabled=op.is_enabled,
        tags=list(op.tags),
        needs_reingest=op.needs_reingest,
        tenant_enabled=(tenant_settings or {}).get(op.op_id),
        category=policy.category if policy else None,
        labels=dict(policy.labels) if policy else {},
    )


def _authoring_kind_for_payload(
    scope: ConnectorScope,
    rendered_groups: list[ConnectorReviewGroup],
    *,
    has_code_shipped_op: bool,
) -> tuple[ConnectorAuthoringKind, bool]:
    """Project the review payload's ``(kind, dispatchable)`` for *scope* (#1979).

    The review gate (#1971) is "cleared" once any op is enabled; the
    enabled-op count is derived from the already-rendered groups so no
    second DB round-trip is needed. *has_code_shipped_op* rides in from
    the caller's loaded descriptor rows (their ``source_kind``) so the
    class-less typed mold (``net.*`` / ``secret.*``) projects as
    dispatchable typed rather than the ingested-shim dead end (#2496).
    Delegates the resolver replay + tier mapping to
    :func:`resolve_authoring_kind`.
    """
    enabled_op_count = sum(1 for group in rendered_groups for op in group.ops if op.is_enabled)
    return resolve_authoring_kind(
        product=scope.product,
        version=scope.version,
        enabled_operation_count=enabled_op_count,
        has_code_shipped_op=has_code_shipped_op,
        tenant_id=scope.tenant_id,
    )


def _render_groups(
    groups: list[Any],
    ops: list[Any],
    policies: dict[OpKey, EffectivePolicy],
    tenant_settings: Mapping[str, bool] | None = None,
) -> list[ConnectorReviewGroup]:
    """Pack *ops* under their group rows for the review payload.

    Each group also gets its review advice (#3671), built from the ops
    already loaded here, so it costs no extra query.
    """
    ops_by_group: dict[UUID, list[Any]] = {group.id: [] for group in groups}
    for op in ops:
        if op.group_id is not None and op.group_id in ops_by_group:
            ops_by_group[op.group_id].append(op)
    rendered: list[ConnectorReviewGroup] = []
    for group in groups:
        group_ops = [_review_op(op, policies, tenant_settings) for op in ops_by_group[group.id]]
        rendered.append(
            ConnectorReviewGroup(
                group_key=group.group_key,
                name=group.name,
                when_to_use=group.when_to_use,
                review_status=group.review_status,
                op_count=len(group_ops),
                ops=group_ops,
                advisory=build_group_advisory(group.when_to_use, group_ops),
            )
        )
    return rendered


async def _reading_tenant_settings(
    session: AsyncSession,
    scope: ConnectorScope,
    reading_tenant_id: UUID | None,
) -> dict[str, bool]:
    """Return the reading tenant's own on/off settings for a built-in connector (#5029).

    Shown next to the install default in the review payload. Empty for a
    tenant's own connector copy or when no tenant reads.
    """
    if scope.tenant_id is not None or reading_tenant_id is None:
        return {}
    return await load_tenant_settings(
        session,
        tenant_id=reading_tenant_id,
        product=scope.product,
        version=scope.version,
        impl_id=scope.impl_id,
    )


def _require_login_setup_class(connector_class: type[Connector]) -> None:
    """Raise :class:`TypeError` unless *connector_class* is a login setup class."""
    from meho_backplane.connectors.base import shim_kind

    if shim_kind(connector_class) != "profiled":
        raise TypeError(
            f"record_profile_stamp requires a ProfiledRestConnector "
            f"(shim_kind == 'profiled'); got {connector_class.__name__!r} "
            f"(shim_kind == {shim_kind(connector_class)!r})"
        )


def _ingested_login_setup_outcome(
    planned: LoginSetupChange,
    previous: LoginType | None,
    new_login_type: LoginType,
) -> tuple[LoginSetupOutcome, LoginType | None]:
    """Return the outcome of an ingest's login setup and the old login type for its audit row.

    *planned* is what this replica's table would do, *previous* the
    scope's saved login type before the ingest. A saved row with the same
    login type is ``"unchanged"`` only when the table needs no change too;
    else the table's outcome counts, so the class gets its audit row.
    """
    if planned.outcome in ("served_by_connector_code", "served_by_builtin_login_setup"):
        return planned.outcome, None
    if previous is None:
        return "registered", None
    if previous != new_login_type:
        return "replaced", previous
    if planned.outcome in LOGIN_SETUP_APPLIED:
        old = login_type_of(planned.previous) if planned.previous is not None else None
        return planned.outcome, old
    return "unchanged", None


async def _load_edit_row(
    session: AsyncSession,
    scope: ConnectorScope,
    connector_id: str,
    op_id: str,
    in_no_group_only: bool,
) -> EndpointDescriptor:
    """The row of a per-op edit.

    *in_no_group_only* refuses an operation that is not a row of the list
    "Operations in no group" at this moment
    (:func:`~meho_backplane.operations.ingest.shown_rows.require_row_as_shown`).
    """
    row = await load_op(session, scope, connector_id, op_id)
    if in_no_group_only:
        await require_row_as_shown(session, scope, op_id, None)
    return row


class ConsoleWriteArgs(TypedDict, total=False):
    """How a console edit of one operation picks its copy and its row.

    :meth:`ReviewService.edit_op` takes them as keywords.

    *prefer* names the copy; *one_copy_only* refuses a write that names no
    copy of an id with several copies (:meth:`ReviewService._resolve_writable_scope`);
    *in_no_group_only* refuses an operation that is not a row of the list
    "Operations in no group" at the moment of the write
    (:meth:`ReviewService._write_op_edit`).
    """

    prefer: CopyName | None
    one_copy_only: bool
    in_no_group_only: bool


class ReviewService:
    """Manage the review-queue state machine for ingested connectors.

    Constructed with an :class:`Operator` and, optionally, a
    sessionmaker. The default sessionmaker comes from
    :func:`~meho_backplane.db.engine.get_sessionmaker`; tests pass a
    per-test maker that points at the SQLite tmp DB.

    Every state-mutating method opens its own transaction. State
    changes and the audit-log row commit together: if either
    fails, neither lands. Read-only :meth:`get_review_payload`
    opens its own read transaction and writes no service-level
    audit row — the surrounding HTTP / MCP request is audited by
    the chassis middleware.
    """

    def __init__(
        self,
        operator: Operator,
        *,
        sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self._operator = operator
        # Resolve lazily on first use rather than at construction:
        # the chassis engine cache is reset between tests, and a
        # service constructed in fixture setup would otherwise
        # hold a sessionmaker pointing at a disposed engine.
        self._explicit_sessionmaker = sessionmaker

    def _sessionmaker(self) -> async_sessionmaker[AsyncSession]:
        if self._explicit_sessionmaker is not None:
            return self._explicit_sessionmaker
        return get_sessionmaker()

    # -- scope resolution --------------------------------------------------

    def _authorize_scope(
        self,
        connector_id: str,
        tenant_id: UUID | None,
        *,
        allow_platform_admin_cross_tenant: bool = False,
    ) -> None:
        """Raise :class:`ConnectorNotFoundError` if the operator can't act on the scope.

        Three failure modes collapse into one exception: built-in
        scope without tenant_admin, cross-tenant access, and the
        "connector genuinely doesn't exist" case (detected later
        at the DB-query site). The unified exception class prevents
        an unprivileged operator from enumerating other tenants
        via status-code differential.

        ``allow_platform_admin_cross_tenant`` lets a ``platform_admin``
        act on another tenant's scope. Only :meth:`record_profile_stamp`
        sets it: the ingest pipeline has already allowed that write
        (#3800). Every review and enable path keeps the strict check.
        """
        if tenant_id is None:
            if self._operator.effective_tenant_role is not TenantRole.TENANT_ADMIN:
                raise ConnectorNotFoundError(
                    connector_id=connector_id,
                    tenant_id=tenant_id,
                )
            return
        if allow_platform_admin_cross_tenant and self._operator.platform_admin:
            return
        if tenant_id != self._operator.tenant_id:
            raise ConnectorNotFoundError(
                connector_id=connector_id,
                tenant_id=tenant_id,
            )

    def _resolve_scope(
        self,
        connector_id: str,
        tenant_id: UUID | None,
        *,
        allow_platform_admin_cross_tenant: bool = False,
    ) -> ConnectorScope:
        """Authorise + parse a ``(connector_id, tenant_id)`` pair.

        A parse failure surfaces as :class:`ConnectorNotFoundError`
        rather than the raw :class:`ValueError`: from the operator's
        perspective, an unparseable identifier is indistinguishable
        from a non-existent connector.
        """
        self._authorize_scope(
            connector_id,
            tenant_id,
            allow_platform_admin_cross_tenant=allow_platform_admin_cross_tenant,
        )
        try:
            product, version, impl_id = parse_connector_id(connector_id)
        except ValueError:
            _log.info(
                "review_service_parse_failed",
                connector_id=connector_id,
            )
            raise ConnectorNotFoundError(
                connector_id=connector_id,
                tenant_id=tenant_id,
            ) from None
        return ConnectorScope(
            product=product,
            version=version,
            impl_id=impl_id,
            tenant_id=tenant_id,
        )

    async def _find_legacy_tenant_copy(
        self,
        scope: ConnectorScope,
        session: AsyncSession,
    ) -> ConnectorScope | None:
        """Return the tenant's old copy of *scope* stored under a former product name.

        Most callers have already found no tenant rows under
        ``scope.product``; :meth:`delete_connector` asks first, because it
        removes an old copy before the current one. The probe keys on
        ``(tenant_id, version, impl_id)`` only
        (:func:`legacy_tenant_products`); when it finds rows under another
        product, the same scope with that product is returned so review
        and delete can reach the copy (#4889). ``None`` for the built-in
        scope or when no such rows exist. Should more than one former
        product exist (not seen in practice), the first in sorted order
        is used; a delete of that copy exposes the next one.
        """
        products = await legacy_tenant_products(session, scope)
        if not products:
            return None
        return replace(scope, product=products[0])

    async def _refuse_legacy_tenant_copy(
        self,
        connector_id: str,
        scope: ConnectorScope,
        session: AsyncSession,
    ) -> None:
        """Raise :class:`LegacyTenantConnectorCopyError` when the tenant's only copy is an old one.

        A no-op when *scope* is built-in, when the tenant has rows under
        the current product (its own copy is then the one to act on), or
        when no rows exist under a former product name. Otherwise the
        caller must not fall back to the built-in row or answer a
        "not ingested" 404: the operator has an old copy that can never
        be called, and the error says how to review or delete it (#4889).
        """
        if scope.tenant_id is None or await scope_has_rows(session, scope):
            return
        legacy = await self._find_legacy_tenant_copy(scope, session)
        if legacy is None:
            return
        raise LegacyTenantConnectorCopyError(
            connector_id=connector_id,
            legacy_product=legacy.product,
            product=scope.product,
            tenant_id=scope.tenant_id,
        )

    async def _resolve_preferred_scope(
        self,
        connector_id: str,
        tenant_id: UUID | None,
        scope: ConnectorScope,
        session: AsyncSession,
        *,
        prefer: Literal["tenant", "builtin", "legacy"],
        allow_legacy_tenant_copy: bool,
    ) -> ConnectorScope:
        """Resolve a connector to the explicitly-``prefer``-named scope (#2029).

        The operator passed ``prefer`` to disambiguate a label that maps
        to both a tenant-curated row and a built-in row, so this skips
        the ambiguity probe entirely and resolves directly to the named
        scope. *scope* is the already-parsed tenant scope from
        :meth:`_resolve_scope` (carrying the operator's *tenant_id*).

        * ``prefer == "tenant"`` — the tenant scope. ``tenant_id is None``
          has no tenant row to prefer, so it is a miss; otherwise the
          tenant row must hold rows or :class:`ConnectorNotFoundError` is
          raised. There is **no** built-in fall-back: an explicit
          ``prefer=tenant`` against a built-in-only label is a genuine
          miss, not a silent slide to the built-in row. When the tenant
          has rows for the id only under a former product name (#4889),
          *allow_legacy_tenant_copy* decides: ``True`` (the review read)
          resolves to that old copy so the operator can look at it;
          ``False`` raises :class:`LegacyTenantConnectorCopyError`,
          because enabling ops on a copy dispatch never uses would only
          mislead.
        * ``prefer == "legacy"`` — the tenant's old copy under a former
          product name, and only that (#4889). ``prefer="tenant"`` cannot
          reach it once the tenant also has a copy under the current
          product, yet :meth:`delete_connector` removes the old copy
          first, so the operator needs a selector that shows the copy
          the delete will remove. No old copy (or ``tenant_id is None``)
          is a :class:`ConnectorNotFoundError`; *allow_legacy_tenant_copy*
          decides between the copy and the refusal exactly as above.
        * ``prefer == "builtin"`` — the built-in (``tenant_id IS NULL``)
          scope, which must hold rows or :class:`ConnectorNotFoundError`.
          No scope selection happens beyond naming the built-in row:
          this mirrors the un-preferred built-in fall-back in
          :meth:`_resolve_existing_scope`, which returns the built-in scope
          to a tenant operator. Built-in *reads* are operator-level by
          design (matching the list endpoint + the #1135 read fall-back);
          a built-in *write* would additionally require
          ``platform_admin`` — the caller applies
          :meth:`_require_platform_admin_for_builtin` to whatever scope
          this returns, so ``prefer=builtin`` grants no write access a
          plain ``tenant_admin`` did not already have (it is refused with
          :class:`BuiltinConnectorWriteForbiddenError`).
        """
        if prefer == "builtin":
            builtin_scope = ConnectorScope(
                product=scope.product,
                version=scope.version,
                impl_id=scope.impl_id,
                tenant_id=None,
            )
            if await scope_has_rows(session, builtin_scope):
                return builtin_scope
            raise ConnectorNotFoundError(
                connector_id=connector_id,
                tenant_id=None,
            )
        # prefer == "tenant" or "legacy"
        if tenant_id is None:
            raise ConnectorNotFoundError(connector_id=connector_id, tenant_id=None)
        if prefer == "tenant" and await scope_has_rows(session, scope):
            return scope
        legacy = await self._find_legacy_tenant_copy(scope, session)
        if legacy is None:
            raise ConnectorNotFoundError(
                connector_id=connector_id,
                tenant_id=tenant_id,
            )
        if allow_legacy_tenant_copy:
            return legacy
        raise LegacyTenantConnectorCopyError(
            connector_id=connector_id,
            legacy_product=legacy.product,
            product=scope.product,
            tenant_id=tenant_id,
        )

    async def _resolve_existing_scope(
        self,
        connector_id: str,
        tenant_id: UUID | None,
        session: AsyncSession,
        *,
        prefer: Literal["tenant", "builtin", "legacy"] | None = None,
        allow_legacy_tenant_copy: bool = False,
    ) -> ConnectorScope:
        """Resolve ``(connector_id, tenant_id)`` to the one row-scope to act on.

        The resolution path of the review read (:meth:`get_review_payload`)
        (G0.26-T1 #1801). Authorises +
        parses via :meth:`_resolve_scope`, then probes the database for
        which scope actually holds rows:

        * ``tenant_id is None`` (the MCP admin path's explicit built-in
          probe) — single-pass: the built-in scope when rows exist, else
          :class:`ConnectorNotFoundError`. No tenant fall-back, no
          ambiguity.
        * ``tenant_id == operator.tenant_id`` (the daily-driver path) —
          two-scope probe: both a tenant-curated **and** a built-in row
          exist → :class:`AmbiguousConnectorScopeError` (no silent pick —
          the footgun #1801 closes); only one exists → that scope (the
          built-in-only case is the G0.13-T5 #1135 global fall-back,
          now shared with writes and intentionally operator-readable —
          built-in writes are additionally ``platform_admin``-gated by
          the caller, see :meth:`_require_platform_admin_for_builtin`);
          neither →
          :class:`ConnectorNotFoundError`.

        ``prefer`` (G0.26-T? #2029) makes the ambiguity *actionable*
        without weakening the #1801 fail-loud default: when set it routes
        through :meth:`_resolve_preferred_scope` (which skips the probe
        and resolves directly to the named scope); when ``None`` the
        probe + fail-loud raise below is byte-identical to the pre-#2029
        resolver.

        An old tenant copy under a former product name (#4889) is
        neither of the two scopes: the tenant has no rows under the
        parsed product, so without a guard the probe would fall back to
        the built-in row and hide the copy. When ``prefer`` is ``None``
        and such a copy exists, :class:`LegacyTenantConnectorCopyError`
        is raised instead (whether or not a built-in row exists). With
        ``prefer="tenant"`` (no current tenant copy) or
        ``prefer="legacy"`` (always), *allow_legacy_tenant_copy* decides
        between resolving to the old copy (the review read) and refusing;
        see :meth:`_resolve_preferred_scope`.

        A cross-tenant ``tenant_id`` (≠ the operator's, not ``None``)
        never reaches this method: :meth:`_resolve_scope` ->
        :meth:`_authorize_scope` already collapsed it into
        :class:`ConnectorNotFoundError`, preserving the cross-tenant
        404 conflation.
        """
        scope = self._resolve_scope(connector_id, tenant_id)
        if prefer is not None:
            return await self._resolve_preferred_scope(
                connector_id,
                tenant_id,
                scope,
                session,
                prefer=prefer,
                allow_legacy_tenant_copy=allow_legacy_tenant_copy,
            )
        return await self._resolve_probed_scope(connector_id, scope, session)

    async def _resolve_probed_scope(
        self,
        connector_id: str,
        scope: ConnectorScope,
        session: AsyncSession,
    ) -> ConnectorScope:
        """The un-preferred half of :meth:`_resolve_existing_scope`.

        Built-in *scope* (``tenant_id is None``): single-pass, no
        fall-back. Tenant *scope*: probe both the tenant row and the
        built-in row; both → :class:`AmbiguousConnectorScopeError`, one →
        that row, neither → :class:`ConnectorNotFoundError`. A missing
        tenant row is first checked for an old copy under a former product
        name (#4889), which raises instead of sliding to the built-in row.
        """
        if scope.tenant_id is None:
            if await scope_has_rows(session, scope):
                return scope
            raise ConnectorNotFoundError(connector_id=connector_id, tenant_id=None)
        builtin_scope = replace(scope, tenant_id=None)
        tenant_exists = await scope_has_rows(session, scope)
        if not tenant_exists:
            await self._refuse_legacy_tenant_copy(connector_id, scope, session)
        builtin_exists = await scope_has_rows(session, builtin_scope)
        if tenant_exists and builtin_exists:
            raise AmbiguousConnectorScopeError(
                connector_id=connector_id,
                candidates=[
                    ConnectorScopeCandidate(
                        product=scope.product,
                        version=scope.version,
                        impl_id=scope.impl_id,
                        tenant_id=scope.tenant_id,
                    ),
                    ConnectorScopeCandidate(
                        product=builtin_scope.product,
                        version=builtin_scope.version,
                        impl_id=builtin_scope.impl_id,
                        tenant_id=None,
                    ),
                ],
            )
        if tenant_exists:
            return scope
        if builtin_exists:
            return builtin_scope
        raise ConnectorNotFoundError(connector_id=connector_id, tenant_id=scope.tenant_id)

    def _require_platform_admin_for_builtin(
        self,
        connector_id: str,
        scope: ConnectorScope,
    ) -> None:
        """Gate a mutating action on a built-in (``tenant_id IS NULL``) row.

        A built-in connector row is a shared, global-catalogue entry every
        tenant sees, so mutating it (enable / disable /
        edit-group / edit-op / delete) affects every tenant and is a platform
        action.
        Mirrors :func:`~meho_backplane.docs_collections.service.update_doc_collection`'s
        global-row seat (#3616): a ``tenant_admin`` without
        ``platform_admin`` is refused with
        :class:`BuiltinConnectorWriteForbiddenError` (the fronts map it to
        REST ``403`` / MCP ``-32602``), never the historical ``404``. A
        tenant-scoped row (``scope.tenant_id`` is a UUID) is a no-op here:
        the route's ``tenant_admin`` floor already authorises it.
        """
        if scope.tenant_id is None and not self._operator.platform_admin:
            raise BuiltinConnectorWriteForbiddenError(connector_id=connector_id)

    async def _resolve_writable_scope(
        self,
        connector_id: str,
        tenant_id: UUID | None,
        session: AsyncSession,
        *,
        probe: Callable[[AsyncSession, ConnectorScope], Awaitable[bool]] = scope_has_groups,
        builtin_needs_platform_admin: bool = True,
        prefer: CopyName | None = None,
        one_copy_only: bool = False,
    ) -> ConnectorScope:
        """Resolve ``(connector_id, tenant_id)`` for a mutating state/edit action.

        *prefer* names the copy; *one_copy_only* (the console's writes and the
        REST group confirm) picks the only copy of a write that names none
        (:meth:`_resolve_picked_copy`).

        *builtin_needs_platform_admin* ``False`` skips the ``platform_admin``
        gate on a built-in row. :meth:`edit_op` passes it for an edit of only
        the risk level and approval flag (#4711): that edit does not change
        the shared row, it stores an override for the operator's tenant.

        The write counterpart to :meth:`_resolve_existing_scope` for the
        transition + edit paths (:meth:`enable_connector`,
        :meth:`disable_connector`, :meth:`edit_op`, :meth:`edit_group`),
        which historically resolved strictly inside the caller's tenant via
        :meth:`_resolve_scope` and so ``404``'d on a built-in-only label
        that no tenant had shadow-copied. Authorises + parses via
        :meth:`_resolve_scope`, then resolves **tenant-preferring** with a
        built-in fall-back:

        * the operator's own tenant row when it holds rows — today's
          behaviour, unchanged, including the #2085 shadow-copy case: a
          tenant shadow of a built-in is still enabled / edited in tenant
          scope, gated by the route's ``tenant_admin`` floor.
        * else the built-in (``tenant_id IS NULL``) row when it holds
          rows — the G0.13-T5 #1135 global fall-back these write paths
          lacked. Mutating it requires ``operator.platform_admin``
          (:meth:`_require_platform_admin_for_builtin` ->
          :class:`BuiltinConnectorWriteForbiddenError`, a ``403`` not a
          ``404``), mirroring the doc-collection global-row gate (#3616).
        * neither → :class:`ConnectorNotFoundError` (the ``404``
          conflation every sibling method uses).

        With *one_copy_only*, two or more copies raise
        :class:`AmbiguousConnectorScopeError`, as :meth:`_resolve_existing_scope`
        does. Without it, when both a tenant row and a built-in row exist, the
        write acts on the tenant row: the REST and MCP enable, disable and edit
        paths. When ``tenant_id is None`` (the MCP admin path's explicit built-in
        probe) the tenant branch is skipped and the built-in row is resolved (still
        behind the ``platform_admin`` gate). A cross-tenant ``tenant_id`` never
        reaches here: :meth:`_resolve_scope` -> :meth:`_authorize_scope` already
        collapsed it into :class:`ConnectorNotFoundError`.

        *probe* decides what counts as "the scope holds rows". The
        default :func:`scope_has_groups` fits the group transitions and
        :meth:`edit_group`, which have nothing to act on without group
        rows. :meth:`edit_op` passes :func:`scope_has_rows` (a group row
        **or** an operation row) because a per-op edit needs only the
        op row: a connector whose grouping pass produced no groups still
        has operations that :meth:`edit_op` switches on and dispatch
        serves (in earlier releases ``enable-reads`` switched such
        operations on), so an operator must be able to disable one of
        them again (#3870). With the group-only probe that edit either
        ``404``'d or slid to the built-in row while the tenant op stayed
        enabled.

        When the tenant has rows for the id only under a former product
        name (#4889), :class:`LegacyTenantConnectorCopyError` is raised
        before the built-in fall-back: the old copy can never be called,
        so enabling or editing the built-in row in its place would hide it
        and, for a ``platform_admin``, change a row every tenant shares.
        """
        scope = self._resolve_scope(connector_id, tenant_id)
        await self._lock_copies_for_console_write(session, scope, one_copy_only)
        if prefer is not None or one_copy_only:
            return await self._resolve_picked_copy(
                connector_id, scope, session, prefer, probe, builtin_needs_platform_admin
            )
        if tenant_id is not None:
            if await probe(session, scope):
                return scope
            # #4889: an old tenant copy under a former product name must
            # not slide to the built-in row; refuse with the way out.
            await self._refuse_legacy_tenant_copy(connector_id, scope, session)
        builtin_scope = ConnectorScope(
            product=scope.product,
            version=scope.version,
            impl_id=scope.impl_id,
            tenant_id=None,
        )
        if await probe(session, builtin_scope):
            if builtin_needs_platform_admin:
                self._require_platform_admin_for_builtin(connector_id, builtin_scope)
            return builtin_scope
        raise ConnectorNotFoundError(
            connector_id=connector_id,
            tenant_id=tenant_id,
        )

    @staticmethod
    async def _lock_copies_for_console_write(
        session: AsyncSession, scope: ConnectorScope, one_copy_only: bool
    ) -> None:
        """Lock the connector's product and implementation for a write with *one_copy_only*.

        An import of the connector and the start step take this lock too
        (:func:`lock_connector_op_classes`), so no copy of the id comes or
        goes until the write commits.
        """
        if one_copy_only:
            await lock_connector_op_classes(session, product=scope.product, impl_id=scope.impl_id)

    async def _resolve_named_writable_scope(
        self,
        connector_id: str,
        scope: ConnectorScope,
        session: AsyncSession,
        prefer: CopyName,
        builtin_needs_platform_admin: bool,
    ) -> ConnectorScope:
        """The copy *prefer* names, for a write: the console's choice of copy.

        Resolves as the review read does (:meth:`_resolve_preferred_scope`),
        but a copy under a former product name is refused, and an
        install-wide copy keeps the ``platform_admin`` gate of
        :meth:`_resolve_writable_scope`.
        """
        named = await self._resolve_preferred_scope(
            connector_id,
            scope.tenant_id,
            scope,
            session,
            prefer=prefer,
            allow_legacy_tenant_copy=False,
        )
        if builtin_needs_platform_admin:
            self._require_platform_admin_for_builtin(connector_id, named)
        return named

    async def _resolve_picked_copy(
        self,
        connector_id: str,
        scope: ConnectorScope,
        session: AsyncSession,
        prefer: CopyName | None,
        probe: Callable[[AsyncSession, ConnectorScope], Awaitable[bool]],
        builtin_needs_platform_admin: bool,
    ) -> ConnectorScope:
        """The copy of a write with *one_copy_only*: the one *prefer* names, else the only copy.

        A named copy resolves as :meth:`_resolve_named_writable_scope` does.
        For a write that names no copy, one read of the copies
        (:func:`find_copies`) in the session of the write picks the copy, and
        the write goes to exactly that copy: no second query chooses one. Two
        or more copies raise :class:`AmbiguousConnectorScopeError` (the
        ``409`` of the drawer). A copy under a former product name is refused
        as on the other write paths. Such a write holds the lock of an
        import of the connector from before this read until its commit
        (:meth:`_resolve_writable_scope`), so an import of a second copy
        commits before the read or after the write.
        """
        if prefer is not None:
            return await self._resolve_named_writable_scope(
                connector_id, scope, session, prefer, builtin_needs_platform_admin
            )
        copies = await find_copies(session, scope)
        if len(copies) > 1:
            raise _several_copies_error(connector_id, scope, copies)
        picked: ConnectorScope | None = None
        if copies and copies[0].prefer == "legacy":
            await self._refuse_legacy_tenant_copy(connector_id, scope, session)
        elif copies:
            picked = scope if copies[0].prefer == "tenant" else replace(scope, tenant_id=None)
        if picked is None or not await probe(session, picked):
            raise ConnectorNotFoundError(connector_id=connector_id, tenant_id=scope.tenant_id)
        if picked.tenant_id is None and builtin_needs_platform_admin:
            self._require_platform_admin_for_builtin(connector_id, picked)
        return picked

    async def _check_copies_before_commit(
        self,
        connector_id: str,
        tenant_id: UUID | None,
        session: AsyncSession,
        one_copy_only: bool,
        prefer: CopyName | None,
        *,
        policy_edit: bool = False,
        scope: ConnectorScope | None = None,
    ) -> None:
        """Refuse a write with *one_copy_only*, before its commit, that the copies forbid.

        *scope* is the tenant scope of a write that found its connector
        already; without it the id is read here (:meth:`_resolve_scope`).

        * *prefer* is ``None``: the write named no copy, and the id has more
          than one copy. :class:`AmbiguousConnectorScopeError` rolls the write
          back.
        * *policy_edit*: the write changes the risk level or the approval
          setting, which is stored for the operation in the tenant and so
          holds for the tenant copy and the install-wide copy alike. When the
          id has both, the console does not change it
          (:class:`OpPolicyEditError`, code ``policy_holds_for_every_copy``).
          A copy under a former product name has a rule of its own
          (:func:`op_policy_is_shared`), so it does not count here.
        """
        if not one_copy_only or (prefer is not None and not policy_edit):
            return
        scope = scope or self._resolve_scope(connector_id, tenant_id)
        copies = await find_copies(session, scope)
        if len(copies) < 2:
            return
        if prefer is None:
            raise _several_copies_error(connector_id, scope, copies)
        if not op_policy_is_shared(copies):
            return
        raise OpPolicyEditError(
            "policy_holds_for_every_copy",
            "The risk level and the approval setting hold for the tenant copy and the "
            "install-wide copy of this operation. This connector id is stored in both, "
            "so the review drawer does not change them.",
        )

    # -- public read API ---------------------------------------------------

    async def get_review_payload(
        self,
        connector_id: str,
        tenant_id: UUID | None,
        *,
        prefer: Literal["tenant", "builtin", "legacy"] | None = None,
    ) -> ConnectorReviewPayload:
        """Return the review payload for *connector_id* in *tenant_id*.

        Loads every group + every child op and packs them into a
        :class:`ConnectorReviewPayload`. Groups are sorted by
        ``group_key`` and ops by ``op_id`` so consecutive calls
        produce identical payloads.

        No group row **and** no descriptor row →
        :class:`ConnectorNotFoundError`. A group with zero ops is legal
        and renders as ``op_count=0, ops=[]``; a connector with ops but
        no groups renders ``groups=[]`` and lists every op in
        ``ungrouped_ops`` (#3870).

        No audit row is written; the surrounding HTTP / MCP request
        already audits the read at the chassis layer.

        Visibility scope mirrors :func:`list_ingested_connectors`:
        an operator sees rows under their own tenant **and** built-in
        (``tenant_id IS NULL``) rows. Resolution runs through the
        :meth:`_resolve_existing_scope`, which resolves one row for the
        same ``(connector_id, tenant_id)`` — including the global
        fallback. When *tenant_id* equals the operator's tenant and only
        the built-in row exists, the lookup resolves to ``tenant_id IS
        NULL`` so a ``GET /api/v1/connectors/{id}/review`` against a
        global connector returns 200 (G0.13-T5 #1135). When **both** a
        tenant row and a built-in row exist for the label,
        :class:`AmbiguousConnectorScopeError` is raised rather than silently
        picking one (G0.26-T1 #1801). When *tenant_id* is passed
        explicitly as ``None`` (MCP admin path), the existing admin-only
        gate stays and the probe is single-pass; a cross-tenant probe
        keeps the 404 conflation.

        *prefer* (G0.26-T? #2029) disambiguates that 409 without
        weakening the default: ``prefer="tenant"`` returns the tenant
        row directly, ``prefer="builtin"`` the built-in row, and
        ``prefer=None`` (the default) keeps the fail-loud probe. See
        :meth:`_resolve_existing_scope`.

        An old tenant copy stored under a former product name (#4889) is
        reviewable with ``prefer="legacy"``, also when the tenant has a
        current copy too; ``prefer="tenant"`` reaches it only while no
        current copy exists. The payload then carries the former name in
        ``product``. Without ``prefer`` the resolver raises
        :class:`LegacyTenantConnectorCopyError` rather than showing the
        built-in row as if the tenant had nothing.
        """
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            scope = await self._resolve_existing_scope(
                connector_id,
                tenant_id,
                session,
                prefer=prefer,
                allow_legacy_tenant_copy=True,
            )
            return await self._render_payload(
                connector_id, scope, session, reading_tenant_id=tenant_id
            )

    async def get_setup_file(
        self,
        connector_id: str,
        tenant_id: UUID | None,
        *,
        prefer: Literal["tenant", "builtin", "legacy"] | None = None,
        with_agent_instructions: bool,
    ) -> bytes:
        """Return the setup file of the imported operations of *connector_id*.

        The connector is found as in :meth:`get_review_payload`, with the
        same errors. Every read runs in one database snapshot. With
        *with_agent_instructions* ``False`` the agent instructions are left
        out. Raises
        :class:`~meho_backplane.operations.ingest.setup_file.NoImportedOperationsError`
        when it has no imported operation, and
        :class:`~meho_backplane.operations.ingest.setup_file.InstallValueInTextError`
        when a text holds a value of the install or a credential. See
        ``docs/codebase/connector-setup-file.md``.
        """
        from meho_backplane.operations.ingest.setup_file import (
            begin_one_snapshot,
            build_setup_file,
            render_setup_file,
        )

        async with self._sessionmaker()() as session:
            await begin_one_snapshot(session)
            scope = await self._resolve_existing_scope(
                connector_id,
                tenant_id,
                session,
                prefer=prefer,
                allow_legacy_tenant_copy=True,
            )
            content = await build_setup_file(
                session,
                connector_id=connector_id,
                scope=scope,
                reading_tenant_id=self._operator.tenant_id,
                reading_sub=self._operator.sub,
                with_agent_instructions=with_agent_instructions,
            )
        return render_setup_file(content)

    async def _render_payload(
        self,
        connector_id: str,
        scope: ConnectorScope,
        session: AsyncSession,
        *,
        reading_tenant_id: UUID | None = None,
    ) -> ConnectorReviewPayload:
        """Load groups + ops for *scope* and pack them into the payload.

        A scope with descriptor rows but no group rows (the grouping
        pass produced no buckets) renders ``groups=[]`` with every op
        in ``ungrouped_ops`` (#3870); the caller has already checked
        via :meth:`_resolve_existing_scope` that the scope holds rows.
        The caller owns the open *session* / transaction so scope
        resolution and payload rendering observe one consistent
        snapshot.
        """
        groups = await select_groups(session, scope)
        ops = await load_ops_in_groups(
            session,
            scope,
            [group.id for group in groups],
        )
        tenant_settings = await _reading_tenant_settings(session, scope, reading_tenant_id)
        # #3870: list every op outside the rendered groups too, with its
        # enabled state and safety level, so the review shows the whole
        # op set dispatch can serve — not only the grouped part.
        ungrouped_ops = await load_ops_outside_groups(
            session,
            scope,
            [group.id for group in groups],
        )
        # #4711: show the risk level and approval the operator's tenant
        # actually gets, with the operator's overrides applied.
        policies = await effective_policy_map(
            session, tenant_id=self._operator.tenant_id, rows=[*ops, *ungrouped_ops]
        )
        rendered_groups = _render_groups(groups, ops, policies, tenant_settings)
        has_code_shipped_op = any(op.source_kind in ("typed", "composite") for op in ops)
        kind, dispatchable = _authoring_kind_for_payload(
            scope, rendered_groups, has_code_shipped_op=has_code_shipped_op
        )
        grouped_op_count = sum(group.op_count for group in rendered_groups)
        # #125: count the full descriptor universe (the same one the
        # ``GET /api/v1/connectors`` listing counts) so ops not in a rendered
        # group aren't silently dropped from the connector's reported total.
        # ``ungrouped_op_count`` is the reconciling remainder:
        # ``total_op_count + ungrouped_op_count == listing.operation_count``.
        all_op_count = await count_ops_in_scope(session, scope)
        # #3102: full-universe count of rows whose stored schema cannot
        # self-resolve — the operator's "how much of this connector needs
        # a same-spec re-ingest" signal, including ungrouped ops the
        # rendered groups never show.
        needs_reingest_op_count = await count_needs_reingest_in_scope(session, scope)
        # #3827: the stored deletes below ``destructive``, with the posture a
        # fresh ingest would give, so an operator sees which rows still run
        # without approval before one of them is hit live.
        delete_review = build_delete_review(
            await load_ingested_rows_in_scope(session, scope), scope
        )
        # #2291: durable per-spec provenance for this connector scope,
        # ordered by ``uri``. Empty for connectors ingested before the
        # provenance table landed — the surfaces render that gap rather
        # than fabricating a record.
        provenance_rows = await load_spec_provenance(
            session,
            tenant_id=scope.tenant_id,
            product=scope.product,
            version=scope.version,
            impl_id=scope.impl_id,
        )
        return ConnectorReviewPayload(
            connector_id=connector_id,
            product=scope.product,
            version=scope.version,
            impl_id=scope.impl_id,
            tenant_id=scope.tenant_id,
            groups=rendered_groups,
            total_op_count=grouped_op_count,
            ungrouped_op_count=max(all_op_count - grouped_op_count, 0),
            ungrouped_ops=[_review_op(op, policies, tenant_settings) for op in ungrouped_ops],
            needs_reingest_op_count=needs_reingest_op_count,
            delete_ops_below_destructive=delete_review,
            delete_ops_needing_correction_count=sum(
                1 for entry in delete_review if entry.needs_correction
            ),
            kind=kind,
            dispatchable=dispatchable,
            provenance=[
                ConnectorReviewProvenance(
                    uri=row.uri,
                    sha256=row.sha256,
                    origin=row.origin,
                    operator_sub=row.operator_sub,
                    ingested_at=row.ingested_at,
                )
                for row in provenance_rows
            ],
        )

    # -- public write API: edits ------------------------------------------

    async def edit_group(
        self,
        connector_id: str,
        group_key: str,
        *,
        tenant_id: UUID | None,
        when_to_use: str | None = None,
        name: str | None = None,
    ) -> None:
        """Update the operator-editable fields on one :class:`OperationGroup`.

        Passing neither ``when_to_use`` nor ``name`` raises
        :class:`ValueError`. ``None`` for a single field leaves it
        unchanged. Writes one audit row with payload
        ``{connector_id, group_key, fields_updated}``. The new
        values are deliberately NOT echoed into the payload
        (operator-authored prose can be long enough to bloat the
        audit table without value).
        """
        if when_to_use is None and name is None:
            raise ValueError(
                "edit_group requires at least one of when_to_use or name",
            )
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            scope = await self._resolve_writable_scope(connector_id, tenant_id, session)
            group = await load_group(session, scope, connector_id, group_key)
            fields_updated: list[str] = []
            if when_to_use is not None:
                group.when_to_use = when_to_use
                fields_updated.append("when_to_use")
            if name is not None:
                group.name = name
                fields_updated.append("name")
            await write_audit_row(
                session,
                operator_sub=self._operator.sub,
                operator_tenant_id=self._operator.tenant_id,
                op_id=OP_EDIT_GROUP,
                payload={
                    "connector_id": connector_id,
                    "group_key": group_key,
                    "fields_updated": fields_updated,
                },
            )
            await session.commit()

    async def edit_op(
        self,
        connector_id: str,
        op_id: str,
        *,
        tenant_id: UUID | None,
        custom_description: str | _UnsetType | None = _UNSET,
        safety_level: Literal["safe", "caution", "dangerous", "destructive"] | None = None,
        requires_approval: bool | None = None,
        is_enabled: bool | None = None,
        llm_instructions: dict[str, object] | None = None,
        reason: str | None = None,
        tighten_only: bool = False,
        policy_scope_tenant_id: UUID | _UnsetType | None = _UNSET,
        card_check: Callable[[PolicyEditResult, UUID | None, UUID | None], None] | None = None,
        **console: Unpack[ConsoleWriteArgs],
    ) -> list[EditOpWarning]:
        """Update operator-controlled overrides on one :class:`EndpointDescriptor`.

        ``safety_level`` / ``requires_approval`` go to an override (#4711): see
        :meth:`_apply_policy_edit`, and :meth:`_write_op_edit` for the rest.

        ``custom_description`` also honours a clear (#2488): the :data:`_UNSET`
        default leaves it untouched, an explicit ``None`` writes SQL NULL (the MCP
        tool's ``null`` arg), a string sets it. REST forwards it only when supplied
        (``EditOpBody`` min_length=1). It also rebuilds the op's search vector (#5321).

        Returns :class:`EditOpWarning` advisories — empty on the common path.
        ``is_enabled=True`` runs the enable-time auto-shim probe (G0.23-T4 #1630):
        a shim-resolved op is a guaranteed ``connector_unsupported`` /
        ``cause='unreplaced_auto_shim'`` dispatch dead end (G0.23-T1 #1627), so the
        advisory names the missing per-product subclass up-front. Never blocks the
        write — flag set, audit row written, warnings or not.

        ``is_enabled`` override is load-bearing for post-enable
        behaviour: once an operator sets ``is_enabled=False`` on a
        single op, a subsequent :meth:`enable_connector` MUST NOT
        clobber it back to True. The cascade in
        :meth:`enable_connector` consults the audit log to find
        operator-set False rows and skips them.

        ``llm_instructions`` is the agent-facing per-op guidance blob ingested rows
        land with as ``NULL``. The typed connectors populate it at
        ``register_typed_operation`` time (see e.g.
        :mod:`meho_backplane.connectors.vault.ops` and
        :mod:`meho_backplane.connectors.bind9.ops_zone`); for ingested connectors the
        operator-review pass writes the same shape via this method. An agent sees
        the prose keys only in the exact-op contract of :func:`search_operations`,
        and only while the ``OPERATION_CONTRACT_GUIDANCE`` switch is on (#4757).
        Ranked hits never carry it, and ``call_operation`` reads only the machine
        keys (``pagination_hint``, ``result_*``). The argument is a plain ``dict`` (the model's
        ``llm_instructions`` column is ``JSON``); the helper persists it as-is. Passing
        ``{}`` clears the column to an empty mapping rather than re-deleting it —
        operators wanting to un-author the field should disable the op instead.

        Writes one audit row with payload
        ``{connector_id, op_id, fields_updated, changes, scope, reason,
        is_enabled_set_to?}``. ``changes`` holds ``{"old", "new"}`` for the
        risk level, the approval flag and ``is_enabled`` (#4711); ``scope``
        is ``"tenant"`` or ``"install"``; ``approval_ended_for_tenants``
        lists the tenants whose own copy of a built-in operation lost its
        approval requirement through an install-wide change.
        The ``is_enabled_set_to`` key is included verbatim only
        when ``is_enabled`` was edited — that's the key the cascade
        query reads. The ``llm_instructions`` value itself is NOT
        echoed into the payload (operator-authored blobs are big
        enough to bloat the audit table without value, same
        rationale ``edit_group`` uses for ``when_to_use``).
        """
        validate_edit_op_args(
            custom_description=custom_description,
            safety_level=safety_level,
            requires_approval=requires_approval,
            is_enabled=is_enabled,
            llm_instructions=llm_instructions,
        )
        scope = await self._write_op_edit(
            connector_id,
            op_id,
            tenant_id,
            custom_description=custom_description,
            safety_level=safety_level,
            requires_approval=requires_approval,
            is_enabled=is_enabled,
            llm_instructions=llm_instructions,
            reason=reason,
            tighten_only=tighten_only,
            policy_scope_tenant_id=policy_scope_tenant_id,
            card_check=card_check,
            **console,
        )
        # Probe only after the write landed: a 404/400 path above must
        # never emit an advisory for an edit that didn't happen.
        if is_enabled is True:
            return enable_time_auto_shim_warnings(connector_id, op_id, scope)
        return []

    async def _write_op_edit(
        self,
        connector_id: str,
        op_id: str,
        tenant_id: UUID | None,
        *,
        custom_description: str | _UnsetType | None,
        safety_level: str | None,
        requires_approval: bool | None,
        is_enabled: bool | None,
        llm_instructions: dict[str, object] | None,
        reason: str | None,
        tighten_only: bool,
        policy_scope_tenant_id: UUID | _UnsetType | None,
        card_check: Callable[[PolicyEditResult, UUID | None, UUID | None], None] | None,
        prefer: CopyName | None = None,
        one_copy_only: bool = False,
        in_no_group_only: bool = False,
    ) -> ConnectorScope:
        """Apply one :meth:`edit_op` and its audit row in one transaction; return the scope.

        *card_check*, when given, gets the effect of the edit (both values,
        the scope of the override, the tenant of the row) in this transaction,
        before the commit; an error it raises writes nothing. *prefer* and
        *one_copy_only* name the copy (:meth:`_resolve_writable_scope`).
        *in_no_group_only*: see :func:`_load_edit_row`, read after that lock.
        """
        row_edit = custom_description is not _UNSET or is_enabled is not None
        row_edit = row_edit or llm_instructions is not None
        policy_edit = safety_level is not None or requires_approval is not None
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            scope = await self._resolve_writable_scope(
                connector_id,
                tenant_id,
                session,
                probe=scope_has_rows,
                builtin_needs_platform_admin=row_edit,
                prefer=prefer,
                one_copy_only=one_copy_only,
            )
            op_row = await _load_edit_row(session, scope, connector_id, op_id, in_no_group_only)
            if isinstance(policy_scope_tenant_id, _UnsetType):
                policy_scope_tenant_id = self._policy_scope_tenant_id(scope)
            policy = await self._apply_policy_edit(
                session,
                op_row,
                scope,
                safety_level=safety_level,
                requires_approval=requires_approval,
                reason=reason,
                tighten_only=tighten_only,
                scope_tenant_id=policy_scope_tenant_id,
            )
            if card_check is not None:
                card_check(
                    await _with_both_values(
                        session, policy, OpKey.of(op_row), policy_scope_tenant_id, op_row
                    ),
                    policy_scope_tenant_id,
                    op_row.tenant_id,
                )
            changes = dict(policy.changes)
            if is_enabled is not None:
                changes["is_enabled"] = {"old": op_row.is_enabled, "new": is_enabled}
            fields_updated = [*policy.changes]
            fields_updated += apply_op_overrides(
                op_row,
                custom_description=custom_description,
                is_enabled=is_enabled,
                llm_instructions=llm_instructions,
            )
            if "custom_description" in fields_updated:
                await refresh_op_embedding(op_row)
            payload: dict[str, Any] = {
                "connector_id": connector_id,
                "op_id": op_id,
                "fields_updated": fields_updated,
                "changes": changes,
                "scope": policy.scope if policy.changes else _scope_name(scope.tenant_id),
                "approval_ended_for_tenants": [str(t) for t in policy.approval_ended_for_tenants],
                "reason": reason,
            }
            if is_enabled is not None:
                payload["is_enabled_set_to"] = is_enabled
            await write_audit_row(
                session,
                operator_sub=self._operator.sub,
                operator_tenant_id=self._operator.tenant_id,
                op_id=OP_EDIT_OP,
                event_class=AuditEventClass.CONFIG_CHANGE,
                payload=payload,
            )
            await self._check_copies_before_commit(
                connector_id, tenant_id, session, one_copy_only, prefer, policy_edit=policy_edit
            )
            await session.commit()
        return scope

    async def _apply_policy_edit(
        self,
        session: AsyncSession,
        op_row: EndpointDescriptor,
        scope: ConnectorScope,
        *,
        safety_level: str | None,
        requires_approval: bool | None,
        reason: str | None,
        tighten_only: bool,
        scope_tenant_id: UUID | _UnsetType | None = _UNSET,
        check_only: bool = False,
    ) -> PolicyEditResult:
        """Store a risk level / approval edit as an override; return what changed.

        The override goes to the row's own tenant for a tenant row. For a
        built-in row it goes to the whole install for a platform admin and to
        the operator's tenant otherwise. Neither field edited → no changes.

        The rules are in :func:`~meho_backplane.operations.op_policy.apply_policy_edit`:
        the risk level can only go up; turning approval off needs
        ``platform_admin`` and a reason, and is never allowed for a
        destructive operation; an edit that turns approval off or lowers the
        level in force needs a fresh sign-in of the operator, unless
        *check_only* (the checks of an ask); *tighten_only* (the MCP tool)
        refuses every loosening. *scope_tenant_id*, when given, replaces that choice of
        scope: the approved run of ``policy.op_edit`` stores the override in
        the scope its approval card names, not in the approver's scope.
        """
        if (refusal := reason_refusal(reason)) is not None:
            raise OpPolicyEditError("reason_looks_like_secret", refusal)
        if safety_level is None and requires_approval is None:
            return PolicyEditResult(changes={}, scope=_scope_name(scope.tenant_id))
        if isinstance(scope_tenant_id, _UnsetType):
            scope_tenant_id = self._policy_scope_tenant_id(scope)
        return await apply_policy_edit(
            session,
            row=op_row,
            scope_tenant_id=scope_tenant_id,
            operator=self._operator,
            safety_level=safety_level,
            requires_approval=requires_approval,
            reason=reason,
            tighten_only=tighten_only,
            check_only=check_only,
        )

    def _policy_scope_tenant_id(self, scope: ConnectorScope) -> UUID | None:
        """Where a risk level / approval override of a row in *scope* is stored.

        The row's own tenant for a tenant row. For a built-in row: the whole
        install (``None``) for a platform admin, the operator's tenant otherwise.
        """
        if scope.tenant_id is not None:
            return scope.tenant_id
        return None if self._operator.platform_admin else self._operator.tenant_id

    async def check_op_edit(
        self,
        connector_id: str,
        op_id: str,
        *,
        tenant_id: UUID | None,
        safety_level: str | None,
        requires_approval: bool | None,
        reason: str | None,
        row_edit: bool,
        tighten_only: bool,
        policy_scope_tenant_id: UUID | _UnsetType | None = _UNSET,
    ) -> tuple[PolicyEditResult, UUID | None, UUID | None]:
        """Run the checks of one :meth:`edit_op` and write nothing.

        For an edit that waits for an admin's click in the web console
        (``policy.op_edit``). The checks skip the fresh sign-in
        (``check_only``): the sign-in that counts is the one of the person
        who clicks, at the run. *row_edit* says
        whether the edit also sets ``custom_description`` or ``is_enabled``.
        *policy_scope_tenant_id* is where the override goes; left out, it is
        worked out from the operator, as :meth:`edit_op` does.

        Returns what would change (always the old and new risk level and
        approval), where the override would be stored (a tenant UUID, or
        ``None`` for the whole install) and the tenant of the operation row
        (``None`` for the install's row). Raises the errors of :meth:`edit_op`.
        """
        async with self._sessionmaker()() as session:
            scope = await self._resolve_writable_scope(
                connector_id,
                tenant_id,
                session,
                probe=scope_has_rows,
                builtin_needs_platform_admin=row_edit,
            )
            op_row = await load_op(session, scope, connector_id, op_id)
            if isinstance(policy_scope_tenant_id, _UnsetType):
                policy_scope_tenant_id = self._policy_scope_tenant_id(scope)
            result = await self._apply_policy_edit(
                session,
                op_row,
                scope,
                safety_level=safety_level,
                requires_approval=requires_approval,
                reason=reason,
                tighten_only=tighten_only,
                scope_tenant_id=policy_scope_tenant_id,
                check_only=True,
            )
            result = await _with_both_values(
                session, result, OpKey.of(op_row), policy_scope_tenant_id, op_row
            )
            row_tenant_id = op_row.tenant_id
            await session.rollback()
        return result, policy_scope_tenant_id, row_tenant_id

    def _override_key(
        self, connector_id: str, op_id: str, override_tenant_id: UUID | None
    ) -> OpKey:
        """The key of the override that *override_tenant_id* names; checks who may act on it."""
        scope = self._resolve_scope(
            connector_id, override_tenant_id, allow_platform_admin_cross_tenant=True
        )
        self._require_platform_admin_for_builtin(connector_id, scope)
        return OpKey(scope.product, scope.version, scope.impl_id, op_id)

    async def check_override_removal(
        self,
        connector_id: str,
        op_id: str,
        *,
        override_tenant_id: UUID | None,
        reason: str | None,
    ) -> tuple[PolicyEditResult, UUID | None]:
        """Run the checks of one :meth:`remove_op_override` and write nothing.

        Like :meth:`check_op_edit`: the checks skip the fresh sign-in.
        Returns what would change (always the old and new risk level and
        approval) and the tenant of the operation row that
        the scope sees (``None`` for the install's row). Raises the errors
        of :meth:`remove_op_override`.
        """
        key = self._override_key(connector_id, op_id, override_tenant_id)
        async with self._sessionmaker()() as session:
            row = await _scope_descriptor(session, key, override_tenant_id)
            result = await remove_override(
                session,
                key=key,
                scope_tenant_id=override_tenant_id,
                operator=self._operator,
                reason=reason,
                check_only=True,
            )
            result = await _with_both_values(session, result, key, override_tenant_id, row)
            row_tenant_id = None if row is None else row.tenant_id
            await session.rollback()
        return result, row_tenant_id

    async def remove_op_override(
        self,
        connector_id: str,
        op_id: str,
        *,
        override_tenant_id: UUID | None,
        reason: str | None,
        card_check: Callable[[PolicyEditResult, UUID | None, UUID | None], None] | None = None,
    ) -> None:
        """Remove one stored risk level / approval override (#4711).

        *override_tenant_id* names the override: a tenant UUID or ``None``
        for the install-wide one. A platform admin can remove any of them.
        A tenant admin can remove only their own tenant's; another tenant's
        is :class:`ConnectorNotFoundError` (the usual cross-tenant answer)
        and the install-wide one is
        :class:`BuiltinConnectorWriteForbiddenError`.

        When the removal ends approval in that scope, or for a tenant whose
        own copy of the operation the install-wide override reached, it
        passes the same checks as turning approval off: ``platform_admin``
        and a reason. A removal that ends approval or lowers the level in
        force needs a fresh sign-in of the operator (:class:`OpPolicyEditError`
        otherwise). A scope without an override raises
        :class:`~meho_backplane.operations.op_policy.OverrideNotFoundError`.

        Writes one ``meho_connector_edit_op`` audit row with
        ``override_removed=True``, ``override_tenant_id`` and
        ``approval_ended_for_tenants``. *card_check* works as in :meth:`edit_op`.
        """
        key = self._override_key(connector_id, op_id, override_tenant_id)
        async with self._sessionmaker()() as session:
            row = None
            if card_check is not None:
                row = await _scope_descriptor(session, key, override_tenant_id)
            result = await remove_override(
                session,
                key=key,
                scope_tenant_id=override_tenant_id,
                operator=self._operator,
                reason=reason,
            )
            if card_check is not None:
                card_check(
                    await _with_both_values(session, result, key, override_tenant_id, row),
                    override_tenant_id,
                    None if row is None else row.tenant_id,
                )
            await write_audit_row(
                session,
                operator_sub=self._operator.sub,
                operator_tenant_id=self._operator.tenant_id,
                op_id=OP_EDIT_OP,
                event_class=AuditEventClass.CONFIG_CHANGE,
                payload={
                    "connector_id": connector_id,
                    "op_id": op_id,
                    "fields_updated": [*result.changes],
                    "changes": result.changes,
                    "scope": result.scope,
                    "approval_ended_for_tenants": [
                        str(t) for t in result.approval_ended_for_tenants
                    ],
                    "reason": reason,
                    "override_removed": True,
                    "override_tenant_id": (
                        None if override_tenant_id is None else str(override_tenant_id)
                    ),
                },
            )
            await session.commit()

    # -- public write API: profile stamping -------------------------------

    async def record_profile_stamp(
        self,
        connector_id: str,
        *,
        tenant_id: UUID | None,
        connector_class: type[Connector],
    ) -> bool:
        """Stamp an :class:`ExecutionProfile` onto a connector; ``True`` when calls use it.

        Thin wrapper over :meth:`record_login_setup` for callers that need
        only a yes/no (the boot-time catalog stamp). ``True`` when the
        outcome is ``"registered"`` or ``"replaced"``.
        """
        outcome = await self.record_login_setup(
            connector_id, tenant_id=tenant_id, connector_class=connector_class
        )
        return outcome in LOGIN_SETUP_APPLIED

    async def record_login_setup(
        self,
        connector_id: str,
        *,
        tenant_id: UUID | None,
        connector_class: type[Connector],
    ) -> LoginSetupOutcome:
        """Put a login setup into the connector table of its scope and audit it.

        The review-gate interlock seam: the login setup
        (a :class:`~meho_backplane.connectors.profiled.ProfiledRestConnector`
        carrying the vetted profile) makes the connector **dispatchable**
        but deliberately does **not** touch any op's ``is_enabled`` /
        ``review_status``. Every op stays as it was ingested; dispatch
        against an unreviewed op is blocked by the ``is_enabled`` filter in
        :func:`~meho_backplane.operations._lookup.lookup_descriptor` until
        an operator clears the gate per op via :meth:`edit_op` (or
        connector-wide via :meth:`enable_connector`). A stamp can never
        enable dispatch.

        Where the class goes is decided by
        :func:`~meho_backplane.operations.ingest.login_setup.plan_login_setup`:
        the shared table for the built-in scope, the tenant's own table for
        a tenant scope, so a tenant's login setup applies only to that
        tenant's calls. The returned outcome says what happened:
        ``"registered"``, ``"replaced"`` (a different login setup was in
        place for the same scope), ``"unchanged"``, or
        ``"served_by_connector_code"`` / ``"served_by_builtin_login_setup"``
        when another class serves the key for every tenant and this login
        setup is not used.

        ``"registered"`` and ``"replaced"`` write one
        :data:`OP_PROFILE_STAMP` audit row; a replace names the old and the
        new login type. The audit row commits before the scope's calls use
        the class, so a failed audit write changes nothing. The other
        outcomes write none, so a repeated stamp does not double-audit.

        Raises :class:`TypeError` when *connector_class* is not a
        ``ProfiledRestConnector`` — only a profiled class carries an
        ``ExecutionProfile`` to stamp; a bare shim or hand-coded class is
        a programming error here, not a review action.
        """
        _require_login_setup_class(connector_class)
        scope = self._resolve_scope(connector_id, tenant_id, allow_platform_admin_cross_tenant=True)
        change = plan_login_setup(scope, connector_class)
        if change.outcome in LOGIN_SETUP_APPLIED:
            async with self._sessionmaker()() as session:
                await audit_profile_stamp(
                    session,
                    operator_sub=self._operator.sub,
                    operator_tenant_id=self._operator.tenant_id,
                    connector_id=connector_id,
                    scope=scope,
                    connector_class=connector_class,
                    previous_login_type=(
                        login_type_of(change.previous) if change.previous is not None else None
                    ),
                )
                await session.commit()
            apply_login_setup(scope, connector_class)
        self._log_login_setup(connector_id, scope, connector_class, change.outcome)
        return change.outcome

    async def record_ingested_login_setup(
        self,
        connector_id: str,
        *,
        tenant_id: UUID | None,
        profile: ExecutionProfile,
    ) -> LoginSetupOutcome:
        """Save the login type an ingest chose, audit it, then make calls use it.

        Builds the login setup class from *profile*
        (:func:`~meho_backplane.operations.ingest.connector_registration.synthesise_profiled_class`).

        Like :meth:`record_login_setup`, but the outcome comes from the
        scope's saved login type
        (:func:`~meho_backplane.operations.ingest.ingest_auth_store.save_ingest_auth_profile`),
        not from this replica's memory: another replica may have saved
        another login type since this one loaded it. No saved row gives
        ``"registered"``, the same login type ``"unchanged"``, another one
        ``"replaced"``. The saved row and the audit row (with the old and
        the new login type) commit in one transaction, and only then do
        the scope's calls use the class. A failed commit changes nothing,
        so a retry saves, audits and applies again.

        When the saved row already holds the same login type but this
        replica's table does not hold the class yet, the outcome comes from
        the table (``"registered"`` or ``"replaced"``) and the audit row is
        written too, so the class is never put in place without one. This
        covers a row that was saved while another class served the key.

        When hand-written code or a shipped login setup serves the key,
        the row is still saved and the outcome says the login setup is not
        used; no audit row is written.
        """
        scope = self._resolve_scope(connector_id, tenant_id, allow_platform_admin_cross_tenant=True)
        connector_class = synthesise_profiled_class(
            product=scope.product, version=scope.version, impl_id=scope.impl_id, profile=profile
        )
        planned = plan_login_setup(scope, connector_class)
        async with self._sessionmaker()() as session:
            previous = await save_ingest_auth_profile(
                session,
                tenant_id=scope.tenant_id,
                product=scope.product,
                version=scope.version,
                impl_id=scope.impl_id,
                profile=profile,
                operator_sub=self._operator.sub,
            )
            outcome, audit_previous = _ingested_login_setup_outcome(
                planned, previous, login_type_of(connector_class)
            )
            if outcome in LOGIN_SETUP_APPLIED:
                await audit_profile_stamp(
                    session,
                    operator_sub=self._operator.sub,
                    operator_tenant_id=self._operator.tenant_id,
                    connector_id=connector_id,
                    scope=scope,
                    connector_class=connector_class,
                    previous_login_type=audit_previous,
                )
            await session.commit()
        apply_login_setup(scope, connector_class)
        self._log_login_setup(connector_id, scope, connector_class, outcome)
        return outcome

    @staticmethod
    def _log_login_setup(
        connector_id: str,
        scope: ConnectorScope,
        connector_class: type[Connector],
        outcome: LoginSetupOutcome,
    ) -> None:
        _log.info(
            "connector_profile_stamped",
            connector_id=connector_id,
            tenant_scope=str(scope.tenant_id) if scope.tenant_id is not None else None,
            product=scope.product,
            version=scope.version,
            impl_id=scope.impl_id,
            connector_class=connector_class.__name__,
            outcome=outcome,
        )

    # -- public write API: state transitions ------------------------------

    async def enable_connector(
        self,
        connector_id: str,
        *,
        tenant_id: UUID | None,
    ) -> None:
        """Transition every group in *connector_id* to ``'enabled'``.

        Allowed source states: ``staged`` or ``disabled``. Already-
        enabled groups are no-op'd; if every group is already
        enabled, no audit row is written (idempotent). Any group
        in any other state raises :class:`InvalidStateTransitionError`
        (defensive — the DB CHECK constraint prevents other values).

        Cascade rule: every child op gets ``is_enabled=True``,
        except rows whose most-recent ``edit_op`` audit row set
        ``is_enabled=False`` (operator override). The cascade covers
        the connector's ungrouped (``group_id IS NULL``) descriptors
        too (#3681) — a full enable leaves nothing at default-deny.
        """
        await self._transition_connector(
            connector_id,
            tenant_id=tenant_id,
            target_status="enabled",
            allowed_source=("staged", "disabled"),
            op_id=OP_ENABLE_CONNECTOR,
        )

    async def enable_reads(self, connector_id: str) -> NoReturn:
        """Refuse "switch on all reads by verb", and write one refused audit row.

        MEHO no longer decides by the HTTP verb: a person confirms the
        attributes of each group (:meth:`confirm_group_attributes`) and
        switches on a group or an operation by hand. Always raises
        :class:`ReadsByVerbRetiredError`; nothing is switched on.
        """
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            await write_audit_row(
                session,
                operator_sub=self._operator.sub,
                operator_tenant_id=self._operator.tenant_id,
                op_id=OP_ENABLE_READS,
                payload={
                    "connector_id": connector_id,
                    "outcome": "refused",
                    "reason": READS_BY_VERB_REFUSAL,
                },
                status_code=410,
            )
            await session.commit()
        raise ReadsByVerbRetiredError

    async def confirm_group_attributes(
        self,
        connector_id: str,
        group_key: str,
        *,
        tenant_id: UUID | None,
        answers: Mapping[str, DeclaredAttributes] | None,
        prefer: CopyName | None = None,
        one_copy_only: bool = False,
    ) -> GroupConfirmation:
        """Store the nine attributes of every imported operation of one group.

        *answers* ``None`` confirms the suggestion of each operation. The
        role is checked on the resolved scope, not by a role floor of the
        route: an Admin of the tenant for a tenant import; a platform admin
        for an install import. A platform admin counts as an Admin of the
        tenant, whatever their role group there is (also Readers). The
        attributes, the group's "confirmed by, at" and one audit row
        commit together; a refusal
        (:class:`~meho_backplane.operations.ingest.group_attributes.AttributesNotConfirmableError`)
        writes nothing. *prefer* and *one_copy_only* name the copy
        (:meth:`_resolve_writable_scope`).
        """
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            scope = await self._resolve_writable_scope(
                connector_id, tenant_id, session, prefer=prefer, one_copy_only=one_copy_only
            )
            if scope.tenant_id is not None and self._operator.effective_tenant_role is not (
                TenantRole.TENANT_ADMIN
            ):
                raise ConfirmNeedsTenantAdminError()
            group = await load_group(session, scope, connector_id, group_key)
            now = datetime.now(UTC)
            count = await confirm_group(
                session, group, confirmed_by=self._operator.sub, now=now, answers=answers
            )
            await write_audit_row(
                session,
                operator_sub=self._operator.sub,
                operator_tenant_id=self._operator.tenant_id,
                op_id=OP_CONFIRM_GROUP_ATTRIBUTES,
                event_class=AuditEventClass.CONFIG_CHANGE,
                payload={
                    "connector_id": connector_id,
                    "group_key": group_key,
                    "scope": _scope_name(scope.tenant_id),
                    "operations_confirmed": count,
                    "as_suggested": answers is None,
                },
            )
            await self._check_copies_before_commit(
                connector_id, tenant_id, session, one_copy_only, prefer
            )
            await session.commit()
        return GroupConfirmation(
            operations_confirmed=count, confirmed_by=self._operator.sub, confirmed_at=now
        )

    async def waiting_groups(
        self, connector_id: str, tenant_id: UUID | None, *, prefer: CopyName | None = None
    ) -> tuple[ConnectorScope, list[WaitingGroup], WaitingUngrouped | None]:
        """The scope of *connector_id*, its groups that still wait, and its line in no group.

        The scope resolves as in :meth:`get_review_payload`, and the groups
        and the line of the imported operations in no group are read in the
        same session
        (:func:`~meho_backplane.operations.ingest.bulk_confirm.waiting_groups`,
        :func:`~meho_backplane.operations.ingest.ungrouped_confirm.waiting_ungrouped`).
        """
        scope, groups, line, _operations = await self.waiting_table(
            connector_id, tenant_id, prefer=prefer
        )
        return scope, groups, line

    async def waiting_table(
        self, connector_id: str, tenant_id: UUID | None, *, prefer: CopyName | None = None
    ) -> tuple[
        ConnectorScope, list[WaitingGroup], WaitingUngrouped | None, list[UngroupedOperation]
    ]:
        """What :meth:`waiting_groups` returns, and the imported operations in no group.

        The line in no group and these operations come from one read of the
        rows, so the check value of the line covers exactly these operations
        (:func:`~meho_backplane.operations.ingest.ungrouped_confirm.ungrouped_line_and_operations`).
        """
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            scope = await self._resolve_existing_scope(
                connector_id, tenant_id, session, prefer=prefer, allow_legacy_tenant_copy=True
            )
            groups = await waiting_groups(session, scope)
            line, operations = await ungrouped_line_and_operations(session, scope)
            return scope, groups, line, operations

    async def set_shown_tenant_setting(
        self,
        connector_id: str,
        *,
        enabled: bool | None,
        prefer: CopyName | None,
        group_key: str | None,
        op_id: str | None = None,
        shown: ShownSetting | None = None,
    ) -> None:
        """Store the tenant's own setting that a row of the console review drawer asks for.

        With *op_id*: the setting of that operation, *group_key* is the
        group the page showed it in (``None``: the list "Operations in no
        group"), and *shown* is the install default and the tenant setting
        the page showed; a switch of one operation without *shown* is a
        :class:`ValueError`. Without *op_id*: the setting of every operation
        of the group *group_key*. ``enabled=None`` removes the setting.

        One transaction does all of it. It finds the connector with the one
        function every reader and writer of a tenant setting uses
        (:func:`~meho_backplane.operations.tenant_operation_settings.connector_of_a_call`:
        the connector a call of the id runs). When the drawer reads the id
        as another connector, or cannot read it (:func:`parse_connector_id`),
        it refuses with
        :class:`~meho_backplane.operations.tenant_operation_settings.DrawerCannotShowConnectorError`
        and stores nothing. Then it takes the lock of an import of that connector, picks
        the copy (*prefer*, else the only copy of the id,
        :meth:`_resolve_picked_copy`), refuses while the tenant
        holds its own copy of the connector (a group or an operation of its
        own, :func:`~meho_backplane.operations.ingest.connector_copies.tenant_holds_copy`:
        the drawer shows no tenant switch then), checks that the operation
        is in the place the page showed it
        (:func:`~meho_backplane.operations.ingest.shown_rows.require_row_as_shown`)
        and that its stored state is the shown one
        (:class:`~meho_backplane.operations.tenant_operation_settings.TenantSettingChangedError`
        if not), and stores the setting with its audit row
        (:func:`~meho_backplane.operations.tenant_operation_settings.set_operation_setting`,
        :func:`~meho_backplane.operations.tenant_operation_settings.set_group_setting`).
        A refusal of one of these steps stores nothing.
        """
        if op_id is not None and shown is None:
            raise ValueError("a switch of one operation needs the values the page showed")
        tenant_id = self._operator.tenant_id
        async with self._sessionmaker()() as session:
            product, version, impl_id = await connector_of_a_call(
                session, tenant_id=tenant_id, connector_id=connector_id
            )
            try:
                drawer_reads = parse_connector_id(connector_id)
            except ValueError:
                raise DrawerCannotShowConnectorError from None
            if (product, version, impl_id) != drawer_reads:
                raise DrawerCannotShowConnectorError
            own = ConnectorScope(
                product=product, version=version, impl_id=impl_id, tenant_id=tenant_id
            )
            await self._lock_copies_for_console_write(session, own, True)
            scope = await self._resolve_picked_copy(
                connector_id, own, session, prefer, scope_has_rows, False
            )
            if await tenant_holds_copy(session, own):
                raise TenantOwnsConnectorError(connector_id)
            if op_id is not None:
                await require_row_as_shown(session, scope, op_id, group_key)
                await set_operation_setting(
                    self._operator,
                    tenant_id=tenant_id,
                    connector_id=connector_id,
                    op_id=op_id,
                    enabled=enabled,
                    session=session,
                    shown=shown,
                )
            elif group_key is not None:
                await set_group_setting(
                    self._operator,
                    tenant_id=tenant_id,
                    connector_id=connector_id,
                    group_key=group_key,
                    enabled=enabled,
                    session=session,
                )
            await self._check_copies_before_commit(
                connector_id, tenant_id, session, True, prefer, scope=own
            )
            await session.commit()

    async def ungrouped_operations(
        self, connector_id: str, tenant_id: UUID | None, *, prefer: CopyName | None = None
    ) -> tuple[ConnectorScope, list[UngroupedOperation]]:
        """The scope of *connector_id* and its imported operations in no group.

        The scope resolves as in :meth:`waiting_groups`
        (:func:`~meho_backplane.operations.ingest.ungrouped_confirm.ungrouped_operations`).
        """
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            scope = await self._resolve_existing_scope(
                connector_id, tenant_id, session, prefer=prefer, allow_legacy_tenant_copy=True
            )
            return scope, await ungrouped_operations(session, scope)

    async def connector_copies(
        self, connector_id: str, tenant_id: UUID | None
    ) -> list[ConnectorCopy]:
        """The stored copies of *connector_id*: tenant, install-wide, former product name.

        Authorised as the review read; the caller shows only the copies the
        person may read (:func:`~meho_backplane.operations.ingest.connector_copies.find_copies`).
        """
        scope = self._resolve_scope(connector_id, tenant_id)
        async with self._sessionmaker()() as session:
            return await find_copies(session, scope)

    async def confirm_groups_as_suggested(
        self,
        connector_id: str,
        checks: Mapping[str, str],
        *,
        tenant_id: UUID | None,
        ungrouped_check: str | None = None,
        prefer: CopyName | None = None,
        one_copy_only: bool = False,
    ) -> BulkConfirmed:
        """Confirm many groups of one connector as suggested, in one transaction.

        *checks* maps each ticked group key to the check value the console
        page showed
        (:attr:`~meho_backplane.operations.ingest.bulk_confirm.WaitingGroup.check`).
        *ungrouped_check* is the check value of the line of the imported
        operations in no group, when it is ticked
        (:attr:`~meho_backplane.operations.ingest.ungrouped_confirm.WaitingUngrouped.check`).
        An agent, service or runner login is refused
        (:class:`ConfirmNeedsPersonError`; its text names the operations in
        no group when only that line is ticked). The role is checked as in
        :meth:`confirm_group_attributes`. When only the line in no group is
        ticked, the connector is found by its rows, as the table finds it,
        so a connector with no group row is found too. Each group gets the
        same audit row as a single confirmation, with ``"bulk": true``. The
        line in no group gets one audit row of its own: who, for which
        connector, how many operations. A refusal of one group or of the line stores nothing.
        *prefer* and *one_copy_only* name the copy (:meth:`_resolve_writable_scope`).
        Returns the operations confirmed per group and in no group.
        """
        only_ungrouped = not checks and ungrouped_check is not None
        if not is_human_principal(self._operator):
            if only_ungrouped:
                raise UngroupedConfirmNeedsPersonError()
            raise ConfirmNeedsPersonError()
        if not checks and ungrouped_check is None:
            raise AttributesNotConfirmableError("tick at least one line to confirm.")
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            scope = await self._resolve_writable_scope(
                connector_id,
                tenant_id,
                session,
                probe=scope_has_rows if only_ungrouped else scope_has_groups,
                prefer=prefer,
                one_copy_only=one_copy_only,
            )
            if scope.tenant_id is not None and self._operator.effective_tenant_role is not (
                TenantRole.TENANT_ADMIN
            ):
                raise ConfirmNeedsTenantAdminError()
            confirmed: dict[str, int] = {}
            if checks:
                confirmed = await confirm_groups_as_suggested(
                    session,
                    scope,
                    checks=checks,
                    confirmed_by=self._operator.sub,
                    now=datetime.now(UTC),
                )
            ungrouped = 0
            if ungrouped_check is not None:
                ungrouped = await confirm_ungrouped_as_suggested(
                    session, scope, check=ungrouped_check
                )
            for group_key, count in confirmed.items():
                await self._write_bulk_audit(
                    session,
                    OP_CONFIRM_GROUP_ATTRIBUTES,
                    {"connector_id": connector_id, "group_key": group_key},
                    scope=scope,
                    count=count,
                )
            if ungrouped_check is not None:
                await self._write_bulk_audit(
                    session,
                    OP_CONFIRM_UNGROUPED_ATTRIBUTES,
                    {"connector_id": connector_id},
                    scope=scope,
                    count=ungrouped,
                )
            await self._check_copies_before_commit(
                connector_id, tenant_id, session, one_copy_only, prefer
            )
            await session.commit()
        return BulkConfirmed(groups=confirmed, ungrouped=ungrouped)

    async def _write_bulk_audit(
        self,
        session: AsyncSession,
        op_id: str,
        payload: dict[str, object],
        *,
        scope: ConnectorScope,
        count: int,
    ) -> None:
        """Write the audit row of one line the bulk step confirmed as suggested."""
        await write_audit_row(
            session,
            operator_sub=self._operator.sub,
            operator_tenant_id=self._operator.tenant_id,
            op_id=op_id,
            event_class=AuditEventClass.CONFIG_CHANGE,
            payload={
                **payload,
                "scope": _scope_name(scope.tenant_id),
                "operations_confirmed": count,
                "as_suggested": True,
                "bulk": True,
            },
        )

    async def disable_connector(
        self,
        connector_id: str,
        *,
        tenant_id: UUID | None,
    ) -> None:
        """Transition every group in *connector_id* to ``'disabled'``.

        Allowed source states: ``staged`` or ``enabled``. Re-running
        on a fully-disabled connector is a no-op.

        Cascade: every child op gets ``is_enabled=False``, including
        the connector's ungrouped (``group_id IS NULL``) descriptors
        (#3681) so a full disable locks down exactly what a full enable
        opened. Unlike the enable cascade, the disable cascade does NOT
        consult operator overrides — a connector-level disable is a
        regression rollback / bad-ingest reset and the operator's
        intent overrides their own earlier per-op overrides for
        the duration of the disabled state.
        """
        await self._transition_connector(
            connector_id,
            tenant_id=tenant_id,
            target_status="disabled",
            allowed_source=("staged", "enabled"),
            op_id=OP_DISABLE_CONNECTOR,
        )

    async def enable_group(
        self,
        connector_id: str,
        group_key: str,
        *,
        tenant_id: UUID | None,
    ) -> None:
        """Transition one group to ``'enabled'``.

        Allowed source states: ``staged`` or ``disabled``. Cascade
        matches :meth:`enable_connector` but applies only to the
        single group's children. Idempotent on a group already in
        ``enabled``. A group that exists only on an old tenant copy under
        a former product name is refused with
        :class:`LegacyTenantConnectorCopyError` (#4889), not a bare 404.
        """
        scope = self._resolve_scope(connector_id, tenant_id)
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            await self._refuse_legacy_tenant_copy(connector_id, scope, session)
            group = await load_group(session, scope, connector_id, group_key)
            if group.review_status == "enabled":
                return
            if group.review_status not in ("staged", "disabled"):
                raise InvalidStateTransitionError(
                    current_status=group.review_status,
                    requested_status="enabled",
                    group_key=group_key,
                )
            previous_status = group.review_status
            group.review_status = "enabled"
            overridden_op_ids = await operator_disabled_op_ids(
                session,
                scope,
                [group.id],
            )
            ops_changed = await cascade_is_enabled(
                session,
                scope,
                [group.id],
                target=True,
                excluded_op_ids=overridden_op_ids,
            )
            await write_audit_row(
                session,
                operator_sub=self._operator.sub,
                operator_tenant_id=self._operator.tenant_id,
                op_id=OP_ENABLE_GROUP,
                payload={
                    "connector_id": connector_id,
                    "group_key": group_key,
                    "from_status": previous_status,
                    "to_status": "enabled",
                    "ops_cascade_count": ops_changed,
                    "ops_excluded_for_operator_override": sorted(overridden_op_ids),
                },
            )
            await session.commit()

    async def delete_connector(
        self,
        connector_id: str,
        *,
        tenant_id: UUID | None,
    ) -> DeleteConnectorResult:
        """Delete *connector_id* in *tenant_id*'s scope (G0.25-T2 #1700).

        Removes the scope's ``endpoint_descriptor`` + ``operation_group``
        rows and, when no rows remain for the triple under any scope,
        pops the triple's auto-registered
        :class:`~meho_backplane.operations.ingest.connector_registration.GenericRestConnector`
        shim from the v2 registry — the zero-op stubs aborted ingests
        leave behind are the primary target, and for those (no rows
        anywhere) the delete is registry-only. Hand-coded connector
        classes are never deregistered.

        Unknown connector, cross-tenant probe, and a triple whose rows
        live only under a scope the caller did not name all raise
        :class:`ConnectorNotFoundError` — the same 404 conflation every
        other connector route uses. Exactly one
        ``meho_connector_delete`` audit row commits atomically with the
        row deletes; the registry pop runs strictly after the commit so
        a failed transaction never leaves the process-local registry
        ahead of the database. A connector that is still used by a
        sensor, runbook template, hosted agent, schedule, waiting approval
        or queued operation run is not deleted: the call raises
        :class:`ConnectorInUseError`, which lists each user (#5027). A
        connector that still had enabled
        operations is deleted anyway and the returned
        :attr:`DeleteConnectorResult.warnings` carries the advisory
        (warnings never block the write — the
        :meth:`edit_op` discipline). Re-ingesting the same triple
        afterwards re-registers the connector from scratch.

        When the tenant has rows for the id under a former product name
        (#4889), the delete targets that old copy first, even when the
        tenant also has a copy under the current product. The old copy
        can never be called, so removing it first never takes away a
        working operation; it is also the operator's only way to reach
        rows no other route can see, and the listing's clean-up hint
        relies on this order. ``review`` with ``prefer="legacy"`` shows
        the copy this delete removes. A second delete then removes the
        current tenant copy. The built-in row is untouched either way, so the
        tenant keeps using it for calls.

        Deleting the built-in rows (``tenant_id`` ``None``) needs
        ``platform_admin``, the same gate as enable, disable and edit
        (:meth:`_require_platform_admin_for_builtin`): the rows are
        shared by every tenant. A ``tenant_admin`` without it is refused
        with :class:`BuiltinConnectorWriteForbiddenError` before any row
        is read.
        """
        scope = self._resolve_scope(connector_id, tenant_id)
        self._require_platform_admin_for_builtin(connector_id, scope)
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            # #5027: the first statement, so no new sensor, runbook template,
            # hosted agent or schedule can be saved between the in-use check
            # and the row delete (see db/connector_usage_lock.py).
            await lock_connector_usage_exclusive(session)
            if tenant_id is not None:
                legacy = await self._find_legacy_tenant_copy(scope, session)
                if legacy is not None:
                    scope = legacy
            staged = await stage_connector_delete(
                session,
                scope,
                connector_id,
                viewer_tenant_id=self._operator.tenant_id,
                viewer_sees_all_tenants=self._operator.platform_admin,
            )
            await write_audit_row(
                session,
                operator_sub=self._operator.sub,
                operator_tenant_id=self._operator.tenant_id,
                op_id=OP_DELETE_CONNECTOR,
                payload=staged.audit_payload,
            )
            await session.commit()
        deregister_staged_auto_shims(staged)
        for warning in staged.result.warnings:
            _log.warning(
                "connector_delete_enabled_ops",
                connector_id=connector_id,
                enabled_op_count=warning.enabled_op_count,
                code=warning.code,
            )
        return staged.result

    # -- internal connector-wide transition --------------------------------

    async def _transition_connector(
        self,
        connector_id: str,
        *,
        tenant_id: UUID | None,
        target_status: str,
        allowed_source: tuple[str, ...],
        op_id: str,
    ) -> None:
        """Shared body of :meth:`enable_connector` + :meth:`disable_connector`.

        Loads every group; partitions into already-at-target
        (no-op), transitionable (in *allowed_source*), and
        rejected (any other state). A non-empty rejected set
        raises :class:`InvalidStateTransitionError`. Idempotent
        path: empty transitionable set → no audit row.
        """
        sessionmaker = self._sessionmaker()
        async with sessionmaker() as session:
            scope = await self._resolve_writable_scope(connector_id, tenant_id, session)
            groups = await load_groups(session, scope, connector_id)
            transitionable = []
            rejected = []
            already_at_target = []
            for group in groups:
                if group.review_status == target_status:
                    already_at_target.append(group)
                elif group.review_status in allowed_source:
                    transitionable.append(group)
                else:
                    rejected.append(group)
            if rejected:
                first = rejected[0]
                raise InvalidStateTransitionError(
                    current_status=first.review_status,
                    requested_status=target_status,
                    group_key=first.group_key,
                )
            if not transitionable:
                return
            transitioned_keys: list[str] = []
            for group in transitionable:
                group.review_status = target_status
                transitioned_keys.append(group.group_key)
            transitioned_ids = [group.id for group in transitionable]
            excluded_op_ids: list[str] = []
            # #3681: both the enable and disable cascades cover the
            # connector's ungrouped descriptors (``group_id IS NULL``), the
            # whole connector scope, with no group.
            # A full enable no longer strands ungrouped write/typed ops at
            # default-deny, and a full disable still locks down exactly what a
            # full enable opened (otherwise enabling then disabling would leave
            # ungrouped writes enabled). The enable branch also widens the
            # operator-override lookup to ungrouped ops so a per-op
            # ``is_enabled=False`` override still sticks through the cascade.
            if target_status == "enabled":
                excluded_op_ids = await operator_disabled_op_ids(
                    session,
                    scope,
                    transitioned_ids,
                    include_ungrouped=True,
                )
                ops_changed = await cascade_is_enabled(
                    session,
                    scope,
                    transitioned_ids,
                    target=True,
                    excluded_op_ids=excluded_op_ids,
                    include_ungrouped=True,
                )
            else:
                ops_changed = await cascade_is_enabled(
                    session,
                    scope,
                    transitioned_ids,
                    target=False,
                    excluded_op_ids=[],
                    include_ungrouped=True,
                )
            await write_audit_row(
                session,
                operator_sub=self._operator.sub,
                operator_tenant_id=self._operator.tenant_id,
                op_id=op_id,
                payload={
                    "connector_id": connector_id,
                    "to_status": target_status,
                    "transitioned_group_keys": sorted(transitioned_keys),
                    "already_at_target_count": len(already_at_target),
                    "ops_cascade_count": ops_changed,
                    "ops_excluded_for_operator_override": sorted(excluded_op_ids),
                },
            )
            await session.commit()


async def _with_both_values(
    session: AsyncSession,
    result: PolicyEditResult,
    key: OpKey,
    scope_tenant_id: UUID | None,
    row: EndpointDescriptor | None,
) -> PolicyEditResult:
    """*result* with the old and new risk level and approval, also the ones it leaves as they are.

    Reads the values in *scope_tenant_id* after the edit, in the same
    session, the way :func:`~meho_backplane.operations.op_policy.apply_policy_edit`
    works them out. With no row (the operation is gone) the lowest values apply.
    """
    overrides = (await load_overrides(session, tenant_id=scope_tenant_id, keys=[key])).get(key, [])
    now = effective_policy(
        "safe" if row is None else row.safety_level,
        False if row is None else row.requires_approval,
        overrides,
    )
    changes: dict[str, dict[str, Any]] = {
        "safety_level": {"old": now.safety_level, "new": now.safety_level},
        "requires_approval": {"old": now.requires_approval, "new": now.requires_approval},
    }
    changes.update(result.changes)
    return replace(result, changes=changes)
