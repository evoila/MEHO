# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Execute one centrally-authorized work item against a local handler.

The runner reuses the chassis's DB-free handler-resolution primitives
(:mod:`meho_backplane.operations._handler_resolve`) but not the DB-bound
:func:`~meho_backplane.operations.dispatcher.dispatch`: the assignment
already carries the centrally-resolved descriptor fields, so the executor
resolves the handler from the payload alone.

Two fail-closed guards make the runner a strictly bounded executor
(defence in depth — central mint is the real authorization boundary,
owned by #2500):

* **satellite-mint tier ladder** (#3188) — the item's ``safety_level`` is
  classified against the shared
  :mod:`~meho_backplane.runner.satellite_tier` ladder (the same source of
  truth the central mint and the assignment materialiser use). An
  ``EXCLUDED`` (``dangerous`` / ``destructive``) item is refused outright;
  a ``REMOTE_WRITE`` (``caution``) item has its centre-issued Ed25519
  signature verified offline (integrity + freshness + target scope, #3189)
  and is then re-screened through the per-runner allowlist gate (#3190)
  against the runner's **own** provisioning config
  (``satellite_write_allowlist``) — not the mint's, so an item allowlisted
  centrally is still refused if the edge config disagrees — failing closed at
  every step until the runner is authorised for the tier; only a ``SAFE``
  item proceeds. An item delivered as a gateway command (with a command id)
  is signature-checked at every tier, so a write relabelled ``safe`` is
  refused; an item without a command id (the recurring assignment) runs only
  at the ``SAFE`` tier. An item whose principal is in another tenant than its
  target is refused.
* **connector package set** (#5038) — an item for an op that a connector
  package provides names the package set it needs (``package_set``). The
  runner refuses it when its own package set digest differs, with a text
  that names both digests, instead of a vague ``handler_unresolved``.
* **connector-tree-only** — a ``handler_ref`` that does not resolve inside
  ``meho_backplane.connectors.*`` is refused. The lexical prefix is
  checked *before* import (an import has module-load side effects) and the
  resolved callable's ``__module__`` is re-checked after.

A handler that raises becomes a structured ``error`` result — a failed
check is a result, never a crashed tick.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.checks.auth_park import AUTH_FAILED_ERROR_CODE
from meho_backplane.connectors._shared.log_host import redirect_status_text
from meho_backplane.connectors._shared.vcf_auth import ConnectorAuthError
from meho_backplane.connectors._shared.wrapped_creds import screen_remote_write_credential
from meho_backplane.connectors.registry import all_connectors_v2
from meho_backplane.operations._errors import is_auth_failed_status
from meho_backplane.operations._handler_resolve import (
    forget_target_if_changed,
    get_or_create_connector_instance,
    import_handler,
    is_unbound_method,
)
from meho_backplane.runner.effect_audit import EffectAuditChain
from meho_backplane.runner.package_set import local_package_set, package_set_mismatch_message
from meho_backplane.runner.result_clean import clean_error_text, clean_result
from meho_backplane.runner.satellite_tier import (
    SatelliteMintTier,
    classify_satellite_tier,
    evaluate_remote_write_gate,
    parse_runner_allowlist,
)
from meho_backplane.runner.spool import ExecutedCommandStore
from meho_backplane.runner.wire import RunnerResult, RunnerWorkItem
from meho_backplane.runner.work_item_signing import (
    TARGETLESS_SCOPE,
    SignedWorkItem,
    SigningKeyUnavailableError,
    load_verify_key,
    params_digest,
    target_connection_digest,
    verify_remote_write_item,
)

__all__ = ["execute_command_once", "execute_work_item"]

_log = structlog.get_logger(__name__)

_CONNECTOR_MODULE_PREFIX = "meho_backplane.connectors."


def _result(
    item: RunnerWorkItem,
    status: str,
    *,
    payload: dict[str, Any] | list[Any] | None,
    error: str | None,
    error_code: str | None = None,
) -> RunnerResult:
    """Build the result of *item*.

    The result of a check that MEHO counts (it has a ``next_due_at``) is
    cleaned of secret values here, so neither the retry file nor the post
    holds them.
    """
    result = _raw_result(item, status, payload=payload, error=error, error_code=error_code)
    if item.next_due_at is None:
        return result
    return clean_result(result, connector_id=None, tenant=str(item.principal.tenant_id))


def _raw_result(
    item: RunnerWorkItem,
    status: str,
    *,
    payload: dict[str, Any] | list[Any] | None,
    error: str | None,
    error_code: str | None,
) -> RunnerResult:
    return RunnerResult(
        result_uid=uuid.uuid4().hex,
        check_ref=item.check_ref,
        op_id=item.op_id,
        status=status,
        result=payload,
        error=error,
        produced_at=datetime.now(UTC),
        error_code=error_code,
    )


def _screen_item(
    item: RunnerWorkItem, *, command_id: str | None = None, runner_id: str | None = None
) -> str | None:
    """Pre-import fail-closed screen: a refusal reason, or ``None`` to proceed.

    Mirrors the central mint's satellite-mint tier ladder (#3188) against the
    same shared classifier — defence in depth, the runner independently
    re-checking what the centre already gated. Every check runs before any
    import so an out-of-tree ``handler_ref`` never triggers a module-load side
    effect.
    """
    from meho_backplane.settings import get_settings

    tier = classify_satellite_tier(item.safety_level, op_id=item.op_id)
    if tier is SatelliteMintTier.EXCLUDED:
        return (
            f"safety_level {item.safety_level!r} refused; dangerous/destructive "
            "ops and safe writes are never dispatched to a runner"
        )
    tenant_refusal = _principal_tenant_refusal(item)
    if tenant_refusal is not None:
        return tenant_refusal
    # Mechanism 1 edge check (#3189): the delivery path decides, not the
    # item's own safety_level. An item delivered as a gateway command (it has a
    # command id) runs only with a valid signature at every tier, and the
    # signature binds the safety_level, so a write relabelled "safe" fails
    # here. A remote-write item never runs without a command id. Checked
    # before any allowlist re-check or import.
    if command_id is not None:
        signature_refusal = _verify_signature(item, command_id=command_id, runner_id=runner_id)
        if signature_refusal is not None:
            return signature_refusal
    elif tier is SatelliteMintTier.REMOTE_WRITE:
        return (
            f"remote-write op {item.op_id!r} refused: a signed work item runs only "
            "with its command id and this runner's id, so it cannot run twice or "
            "on another runner"
        )
    if tier is SatelliteMintTier.REMOTE_WRITE:
        # Mechanism 2 edge re-check (#3190): the per-runner allowlist. The
        # DB-free runner screens the op against its **own** provisioning-config
        # allowlist (never the mint's, and never a field on the work item) —
        # defence in depth, so an item allowlisted at the mint is still refused
        # if the runner's own config disagrees. Fed to the same shared matcher
        # the mint ran; fail-closed when the config is unprovisioned.
        target_scope = (
            str(item.target_descriptor.id)
            if item.target_descriptor is not None
            else TARGETLESS_SCOPE
        )
        decision = evaluate_remote_write_gate(
            op_id=item.op_id,
            allowlist=parse_runner_allowlist(get_settings().satellite_write_allowlist),
            target_scope=target_scope,
        )
        if not decision.permitted:
            return decision.reason
        # Mechanism 3 (#3191) edge check, composed after the gate: a
        # remote-write item must carry a per-work-item single-use wrapped
        # credential — a standing/broad secret_ref is refused, so no standing
        # runner credential ever rides the write tier.
        cred_refusal = screen_remote_write_credential(item.target_descriptor)
        if cred_refusal is not None:
            return cred_refusal
    if not item.handler_ref.startswith(_CONNECTOR_MODULE_PREFIX):
        return f"handler_ref {item.handler_ref!r} is outside {_CONNECTOR_MODULE_PREFIX}*"
    return None


def _package_set_refusal(item: RunnerWorkItem) -> str | None:
    """Refuse an item that needs another connector package set than this runner has (#5038)."""
    if item.package_set is None:
        return None
    runner_digest = local_package_set().digest
    if item.package_set == runner_digest:
        return None
    return package_set_mismatch_message(runner_digest, item.package_set)


def _principal_tenant_refusal(item: RunnerWorkItem) -> str | None:
    """Refuse an item whose principal is in another tenant than its target."""
    descriptor = item.target_descriptor
    if descriptor is None or descriptor.tenant_id == item.principal.tenant_id:
        return None
    return f"op {item.op_id!r} refused: the principal's tenant is not the target's tenant"


def _verify_signature(
    item: RunnerWorkItem, *, command_id: str | None, runner_id: str | None
) -> str | None:
    """Verify a gateway command's signature, or a fail-closed refusal reason.

    Mechanism 1's edge half (#3189): the DB-free runner independently verifies
    the centre's Ed25519 signature over the canonical work-item payload
    (:class:`~meho_backplane.runner.work_item_signing.SignedWorkItem`: op,
    params digest, risk level, handler, target id and connection fields,
    principal, command id, runner id, freshness bound), using the
    verification (public) key provisioned at enrollment. *command_id* is the
    id the item was delivered under and *runner_id* is this runner's own name,
    never fields of the item. Every gateway command is signed, ``safe`` ones
    too.

    The order is integrity/scope first, then freshness: a changed op, params,
    risk level, handler, target or principal, or an item meant for another
    runner or command, breaks the signature (caught first); a genuine but
    stale capability has a valid signature but is refused by the
    ``expires_at`` check. An unsigned item, a missing freshness bound, a
    missing command id or runner id, or an unprovisioned verification key all
    fail closed. Running the same command twice is refused by
    :func:`execute_command_once`, keyed on the signed command id.
    """
    from meho_backplane.settings import get_settings

    prefix = f"gateway command for op {item.op_id!r} refused"
    if not item.signature:
        return (
            f"{prefix}: work item is unsigned; a gateway command runs only as "
            "a centrally-signed capability"
        )
    if item.expires_at is None:
        return f"{prefix}: signed work item carries no expires_at freshness bound"
    if not command_id or not runner_id:
        return (
            f"{prefix}: a signed work item runs only with its command id and this "
            "runner's id, so it cannot run twice or on another runner"
        )
    try:
        verify_key = load_verify_key(get_settings().satellite_write_verify_key)
    except SigningKeyUnavailableError as exc:
        return f"{prefix}: {exc}"

    descriptor = item.target_descriptor
    principal = item.principal
    signed = SignedWorkItem(
        op_id=item.op_id,
        params_hash=params_digest(item.params),
        safety_level=item.safety_level,
        handler_ref=item.handler_ref,
        target_scope=str(descriptor.id) if descriptor is not None else TARGETLESS_SCOPE,
        target_connection=target_connection_digest(
            descriptor.model_dump(mode="json") if descriptor is not None else None
        ),
        principal_tenant_id=str(principal.tenant_id),
        principal_sub=principal.sub,
        principal_role=_build_operator(item).effective_tenant_role.value,
        principal_kind=principal.principal_kind.value,
        command_id=command_id,
        runner_id=runner_id,
        expires_at=item.expires_at,
    )
    if not verify_remote_write_item(verify_key, item.signature, signed):
        return (
            f"{prefix}: signature verification failed (changed op, params, risk "
            "level, handler, target connection or principal, another command or "
            "runner, or wrong key)"
        )
    if datetime.now(UTC) >= item.expires_at:
        return f"{prefix}: signed capability expired at {item.expires_at.isoformat()}"
    return None


def _remote_write_effect_keys(item: RunnerWorkItem) -> tuple[str, str]:
    """The ``(params_hash, target_scope)`` a remote-write effect record binds.

    Mirrors the centre's canonical binding (:func:`params_digest` over the
    item params, ``str(target.id)`` or :data:`TARGETLESS_SCOPE`) so the runner's
    recorded effect references the same identity the mint signed.
    """
    target_scope = (
        str(item.target_descriptor.id) if item.target_descriptor is not None else TARGETLESS_SCOPE
    )
    return params_digest(item.params), target_scope


async def _invoke_recording_effect(
    handler: Callable[..., Awaitable[Any]],
    item: RunnerWorkItem,
    *,
    effect_chain: EffectAuditChain | None,
    command_id: str | None,
) -> RunnerResult:
    """Invoke *handler*, bracketing a remote-write mutation with effect records.

    Mechanism 4 (#3193): for a ``remote-write`` item with a chain provided, the
    runner appends a tamper-evident **intent** record *before* the mutation and
    an **outcome** record *after*, referencing the signed work item (#3189) as
    the non-repudiation anchor. A ``safe`` item, or a call with no chain, invokes
    unchanged — effect audit is a write-tier concern only.
    """
    if (
        effect_chain is None
        or command_id is None
        or classify_satellite_tier(item.safety_level, op_id=item.op_id)
        is not SatelliteMintTier.REMOTE_WRITE
    ):
        return await _invoke(handler, item)

    params_hash, target_scope = _remote_write_effect_keys(item)
    effect_chain.record_intent(
        command_id=command_id,
        op_id=item.op_id,
        params_hash=params_hash,
        signature=item.signature,
        target_scope=target_scope,
    )
    result = await _invoke(handler, item)
    effect_chain.record_outcome(
        command_id=command_id,
        op_id=item.op_id,
        params_hash=params_hash,
        signature=item.signature,
        target_scope=target_scope,
        outcome=result.status,
    )
    return result


async def _invoke(handler: Callable[..., Awaitable[Any]], item: RunnerWorkItem) -> RunnerResult:
    """Invoke *handler* and wrap its outcome as a structured result."""
    operator = _build_operator(item)
    try:
        payload = await handler(operator, item.target_descriptor, dict(item.params))
    except Exception as exc:  # a failed check is a result, never a crashed tick
        # A redirect answer MEHO did not follow is named by host names only,
        # as in a central call. The result and the log hold the same text.
        redirect = redirect_status_text(exc)
        error = f"{type(exc).__name__}: {redirect or exc}"
        # Only the cleaned text goes to the log: the error of a call can hold a secret.
        _log.warning(
            "runner_item_handler_raised",
            op_id=item.op_id,
            check_ref=item.check_ref,
            error_type=type(exc).__name__,
            error=clean_error_text(error if redirect else str(exc)),
        )
        return _result(
            item,
            "error",
            payload=None,
            error=error,
            error_code=AUTH_FAILED_ERROR_CODE if _is_refused_login(exc) else None,
        )
    if isinstance(payload, dict) or (isinstance(payload, list) and item.next_due_at is not None):
        return _result(item, "ok", payload=payload, error=None)
    return _result(
        item, "error", payload=None, error=f"handler returned non-dict {type(payload).__name__}"
    )


def _is_refused_login(exc: Exception) -> bool:
    """True when *exc* is a refused login, by the rule of a central call.

    A failed login (:class:`ConnectorAuthError`), or an HTTP answer whose
    status the dispatcher counts as a refused login (``401``, and ``440``).
    """
    if isinstance(exc, ConnectorAuthError):
        return True
    return isinstance(exc, httpx.HTTPStatusError) and is_auth_failed_status(
        exc.response.status_code
    )


async def execute_command_once(
    command_id: str,
    item: RunnerWorkItem,
    store: ExecutedCommandStore,
    *,
    runner_id: str | None = None,
    effect_chain: EffectAuditChain | None = None,
) -> RunnerResult:
    """Execute a gateway command at most once, keyed on its UUID request id.

    The runner's half of the at-most-once guarantee (#2500): *command_id* is
    recorded in *store* **before** the local dispatch (record-before-execute),
    so a redelivery is never re-executed —

    * a redelivery whose result was spooled is re-submitted (the centre's
      ``consumed_at`` latch refuses a double-accept, so re-submission is safe);
    * a redelivery recorded but with no stored result (a crash mid-dispatch)
      returns a structured ``duplicate_delivery`` refusal — still no re-run.

    A first delivery records the id, executes via :func:`execute_work_item`,
    stores the result, and returns it. *runner_id* is this runner's own name;
    a ``remote-write`` item's signature binds it and *command_id*, so the
    item runs only here and only under the id this store has recorded.
    """
    if not store.record(command_id):
        prior = store.load_result(command_id)
        if prior is not None:
            _log.info(
                "runner_command_duplicate_resubmit",
                command_id=command_id,
                op_id=item.op_id,
                check_ref=item.check_ref,
            )
            return prior
        _log.warning(
            "runner_command_duplicate_no_result",
            command_id=command_id,
            op_id=item.op_id,
            check_ref=item.check_ref,
        )
        return _result(
            item,
            "refused",
            payload=None,
            error=f"duplicate_delivery: command {command_id} already recorded, "
            "no spooled result to re-submit",
        )

    result = await execute_work_item(
        item, effect_chain=effect_chain, command_id=command_id, runner_id=runner_id
    )
    store.store_result(command_id, result)
    return result


async def execute_work_item(
    item: RunnerWorkItem,
    *,
    effect_chain: EffectAuditChain | None = None,
    command_id: str | None = None,
    runner_id: str | None = None,
) -> RunnerResult:
    """Execute *item* locally and return a structured :class:`RunnerResult`.

    When *effect_chain* + *command_id* are supplied and the item is a
    ``remote-write`` capability, the mutation is bracketed by a tamper-evident
    intent/outcome pair on the runner's store-and-forward effect chain (#3193);
    a ``safe`` item or an omitted chain executes exactly as before.

    With a *command_id* the item is a gateway command: it runs only with a
    valid signature over that id and this runner's *runner_id*, at every tier.
    Without one, only a ``safe`` item runs; a ``remote-write`` item is refused.
    """
    refusal = _package_set_refusal(item) or _screen_item(
        item, command_id=command_id, runner_id=runner_id
    )
    if refusal is not None:
        _log.warning(
            "runner_item_refused",
            op_id=item.op_id,
            check_ref=item.check_ref,
            reason=refusal,
        )
        return _result(item, "refused", payload=None, error=refusal)

    try:
        handler = import_handler(item.handler_ref)
    except (ImportError, TypeError) as exc:
        _log.warning(
            "runner_item_handler_unresolved",
            op_id=item.op_id,
            check_ref=item.check_ref,
            handler_ref=item.handler_ref,
        )
        return _result(item, "error", payload=None, error=f"handler_unresolved: {exc}")

    module = getattr(handler, "__module__", "") or ""
    if not module.startswith(_CONNECTOR_MODULE_PREFIX):
        _log.warning(
            "runner_item_refused_out_of_tree",
            op_id=item.op_id,
            check_ref=item.check_ref,
            handler_ref=item.handler_ref,
            resolved_module=module,
        )
        return _result(
            item,
            "refused",
            payload=None,
            error=f"handler_ref {item.handler_ref!r} resolved outside {_CONNECTOR_MODULE_PREFIX}*",
        )

    # #3879: the central update route cannot reach this process. Drop the
    # login kept for the target when its row changed since the runner saw it.
    if item.target_descriptor is not None:
        await forget_target_if_changed(item.target_descriptor)

    return await _invoke_recording_effect(
        _maybe_bind_method(handler, item),
        item,
        effect_chain=effect_chain,
        command_id=command_id,
    )


def _maybe_bind_method(
    handler: Callable[..., Awaitable[Any]], item: RunnerWorkItem
) -> Callable[..., Awaitable[Any]]:
    """Rebind a bound-method handler against its connector instance.

    Mirrors the dispatcher's rebinding (``_maybe_bind_method``) minus the
    DB descriptor lookup: the connector class comes from the in-memory
    registry keyed on the payload's ``(product, version, impl_id)``.
    Module-level function handlers (e.g. ``net.*``) are not on any
    connector's MRO and are returned unchanged.
    """
    connector_cls = all_connectors_v2().get((item.product, item.version, item.impl_id))
    if connector_cls is None:
        return handler
    if not is_unbound_method(handler, connector_cls):
        return handler
    instance = get_or_create_connector_instance(connector_cls)
    bound: Callable[..., Awaitable[Any]] = handler.__get__(instance, connector_cls)
    return bound


def _build_operator(item: RunnerWorkItem) -> Operator:
    """Reconstruct the acting :class:`Operator` from the principal context.

    ``raw_jwt`` is empty: the op was authorized centrally, so no bearer
    token for the acting principal exists on the runner, and the field is
    ``repr``-excluded so it never leaks even when empty.
    """
    principal = item.principal
    return Operator(
        sub=principal.sub,
        raw_jwt="",
        tenant_id=principal.tenant_id,
        tenant_role=principal.tenant_role,
        principal_kind=principal.principal_kind,
        # It runs on the runner; the central gate already decided the call.
        in_code_kind="runner",
    )
