# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Synthetic preview for governed-tier non-ingested ops (#3198 / #3312).

The counterpart to :mod:`._request_preview`, which previews the literal
would-be HTTP request of an ``source_kind='ingested'`` op (#1683). A
``typed`` / ``composite`` op runs a Python handler and has no single literal
HTTP request, so by default it previews as ``status="unavailable"``. The two
governed approval tiers are the exception and MUST be previewable:

* **``destructive``** (#3198): the governed-delete gate refuses to park the
  op unless a ``preview_operation`` of the identical tuple bound a matching
  ``preview_hash`` (decision ``governed-delete-operations.md`` requirement 2).
* **``requires_approval``** (#3312): the ``dangerous``-tier typed ops
  (canonical case ``vault.kv.delete``) park for a human. The approver already
  sees a rich park-time ``proposed_effect``; previewing removes the
  pre-dispatch asymmetry so the calling agent reads the *same* effect block
  instead of ``preview_unavailable``. A **credential-class** op (e.g.
  ``vault.kv.put``) is excluded upstream by
  :func:`~meho_backplane.operations._request_preview._is_previewable` — its
  secret rides in the params, which the ``redacted_body`` slot below cannot be
  trusted to scrub — so it never reaches here.

The synthetic preview binds the *logical request tuple* (a safe view of the
params on the ``redacted_body`` slot, a keyed digest of the full params on
the ``params_digest`` slot, a ``COMPOSITE`` sentinel ``method``, the
``op_id`` as ``resolved_path``) so :func:`compute_preview_hash` stays
param-sensitive, and layers on the reused park-time ``proposed_effect``. No
handler runs. With ``K8S_APPLY_PREVIEW_DRY_RUN`` off, no connector is
dialled and nothing is sent: it is a pure, egress-free projection. With it
on, the preview of ``k8s.apply`` sends a dry run to the cluster
(``dryRun=All`` on each request that can change something; the other
requests read the cluster's API list), for a caller who may ask for the
apply, and writes one audit row of the class read for it
(:mod:`._preview_audit`). Every other op stays egress-free.

``redacted_body`` is the same safe view the generic plan shows
(:func:`safe_params_view`): a secret-named value is masked, a value whose
shape looks like a secret is masked, and every value of a free-form map (a
parameter the schema types as an object without fixed ``properties``, for
example the OVF properties of an appliance deploy) is masked while its keys
stay. The hash still changes with every value, through ``params_digest``.
A parameter with a registered card echo
(:func:`~meho_backplane.operations._preview.register_card_param_echo`)
shows its echo instead: the manifest of ``k8s.apply`` is one entry per
document with only its kind, namespace and name.

Every synthetic preview says whether it shows the plan (#4028):
``plan_shown=True`` when the whole plan is in ``proposed_effect``, otherwise
``plan_shown=False`` plus a plain ``plan_note``. A builder that must read the
target declines here, and its plan is built only at park time. The one
exception is the dry run of ``k8s.apply`` while its switch is on: it can
also give a ``proposed_effect`` that checked only part of the manifest, with
``plan_shown=False`` and a note.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Mapping, Sequence
from typing import Any, Final

import structlog

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
from meho_backplane.operations._preview import (
    _PARAM_REDACTED,
    PreviewContext,
    _redact_echoed_params,
    build_proposed_effect,
    card_param_echoes,
    describe_preview_provenance,
    preview_reads_target,
    preview_target_read_audit_fields,
)
from meho_backplane.operations._preview_audit import write_target_read_row
from meho_backplane.operations._request_preview import (
    PARAMS_DIGEST_KEY,
    compute_preview_hash,
    is_credential_builder_op,
)
from meho_backplane.operations._validate import compute_params_hash, policy_gate
from meho_backplane.operations.op_class_of import descriptor_op_class

__all__ = [
    "PLAN_NOT_SHOWN_NOTE",
    "TARGET_READ_NOT_ALLOWED_NOTE",
    "TARGET_READ_TIMEOUT_NOTE",
    "TARGET_READ_TIMEOUT_SECONDS",
    "build_composite_preview",
    "safe_params_view",
]

_log = structlog.get_logger(__name__)

#: Sentinel ``method`` for a synthetic composite/typed preview (#3198) —
#: there is no HTTP verb, but the slot is one of the hashed keys, so a
#: constant keeps the hash stable while the params on ``redacted_body`` make
#: it param-sensitive.
_COMPOSITE_PREVIEW_METHOD: Final[str] = "COMPOSITE"

#: Plain note set when the synthetic preview carries no ``proposed_effect``
#: (#4028). With ``K8S_APPLY_PREVIEW_DRY_RUN`` off the preview never contacts
#: the target, so a plan builder that must read the target first (DRS rule
#: create/delete, Keycloak deletes, ``windns.record.remove``) declines here.
#: With it on, only the preview of ``k8s.apply`` sends a dry run to the
#: cluster; this note is then used only when it sent nothing. Without this
#: note the caller saw ``status="ok"`` + a hash and could not tell that the
#: plan was missing.
PLAN_NOT_SHOWN_NOTE: Final[str] = (
    "This preview does not show what the operation will change. "
    "The preview never contacts the target, so it cannot build the plan "
    "here. MEHO builds the plan when you send the "
    "call. If the call waits for approval, the plan is shown on the "
    "approval request before anyone approves it."
)


#: How long the preview waits for the target when its builder may read it
#: (:func:`~meho_backplane.operations._preview.register_preview_target_read`).
TARGET_READ_TIMEOUT_SECONDS: Final[float] = 10.0

#: The note when the target did not answer in :data:`TARGET_READ_TIMEOUT_SECONDS`.
TARGET_READ_TIMEOUT_NOTE: Final[str] = (
    "This preview does not show what the operation will change: the target "
    "did not answer the dry run in time. The rest of the preview is complete. "
    "If the call waits for approval, the plan is shown on the approval "
    "request before anyone approves it."
)

#: The note when the caller may not ask for the call, so the preview reads nothing.
TARGET_READ_NOT_ALLOWED_NOTE: Final[str] = (
    "This preview does not show what the operation will change. The dry run "
    "on the target is only for a caller who may ask for this operation: the "
    "role Operator or higher, and a call the policy does not refuse."
)

#: The note when the dry run did not check every part of the plan.
_PLAN_NOT_COMPLETE_NOTE: Final[str] = (
    "The dry run could not check every part of this call, so this preview "
    "does not show the whole plan. See `proposed_effect.preview.not_checked` "
    "and the `reason` of each part that was not checked."
)

#: The key of a preview that lists the parts the dry run could not check.
_NOT_CHECKED_KEY: Final[str] = "not_checked"

#: The class name of the error at the start of a stored builder reason.
_CLASS_NAME_PREFIX: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:: |$)")


def _agent_preview_context(
    *,
    operator: Operator,
    connector_id: str,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
) -> PreviewContext:
    """The context of a preview for the caller, with no connector instance (egress-free)."""
    return PreviewContext(
        descriptor=descriptor,
        connector_instance=None,
        operator=operator,
        target=target,
        params=params,
        connector_id=connector_id,
        agent_preview=True,
    )


async def _target_read_connector(
    *,
    operator: Operator,
    connector_id: str,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
) -> tuple[Connector | None, str | None]:
    """The connector the preview builder may read the target with, or why there is none.

    ``(None, None)``: the op does not read the target in a preview (its
    switch is off), or there is no target or connector. ``(None, note)``:
    the caller may not ask for the call, so nothing is read. A caller may
    ask for it with the role Operator or higher, when the policy gate does
    not refuse it (``decide_only``: nothing is written).
    """
    if target is None or not preview_reads_target(descriptor.op_id):
        return None, None
    if operator.effective_tenant_role not in (TenantRole.OPERATOR, TenantRole.TENANT_ADMIN):
        return None, TARGET_READ_NOT_ALLOWED_NOTE
    verdict, _reason = await policy_gate(
        operator=operator,
        descriptor=descriptor,
        target=target,
        connector_id=connector_id,
        params=params,
        decide_only=True,
    )
    if verdict is PermissionVerdict.DENY:
        return None, TARGET_READ_NOT_ALLOWED_NOTE
    # Imported lazily: the dispatcher imports the preview modules.
    from meho_backplane.operations.dispatcher import _resolve_connector_instance

    try:
        instance, resolution_error, _ = await _resolve_connector_instance(descriptor, target)
    except Exception:
        return None, None
    return (None, None) if resolution_error is not None else (instance, None)


def _failed_read_note(effect: dict[str, Any] | None) -> str | None:
    """The note for a builder that read the target and failed, with its safe reason.

    The stored reason starts with the class name of the error
    (:func:`~meho_backplane.operations._preview.preview_failure_reason`); the
    note leaves it out, so it is a plain sentence.
    """
    if not isinstance(effect, dict) or effect.get("preview_unavailable") is not True:
        return None
    reason = _CLASS_NAME_PREFIX.sub("", str(effect.get("preview_error") or ""), count=1)
    what = f": {reason}" if reason else ""
    return (
        "This preview does not show what the operation will change. The dry "
        f"run on the target did not work{what}. If the call waits for "
        "approval, the plan is shown on the approval request before anyone "
        "approves it."
    )


async def _read_target_effect(ctx: PreviewContext) -> tuple[dict[str, Any] | None, str | None]:
    """Build the plan with the target's connector, and record the read in one audit row.

    The build has :data:`TARGET_READ_TIMEOUT_SECONDS`. The row is written
    also when the target does not answer in time or the build fails
    (:func:`~meho_backplane.operations._preview_audit.write_target_read_row`).
    Returns the effect and the note that says why there is no whole plan.
    """
    started = time.monotonic()
    effect: dict[str, Any] | None = None
    try:
        async with asyncio.timeout(TARGET_READ_TIMEOUT_SECONDS):
            effect = await build_proposed_effect(ctx)
    except TimeoutError:
        _log.warning("preview_target_read_timeout", op_id=ctx.descriptor.op_id)
        note: str | None = TARGET_READ_TIMEOUT_NOTE
        status = "timeout"
    else:
        note = _failed_read_note(effect)
        status = "ok" if note is None else "error"
    await write_target_read_row(
        operator=ctx.operator,
        descriptor=ctx.descriptor,
        target=ctx.target,
        result_status=status,
        duration_ms=(time.monotonic() - started) * 1000,
        fields=preview_target_read_audit_fields(ctx.descriptor.op_id, ctx.params),
    )
    return effect, note


async def _synthetic_proposed_effect(
    *,
    operator: Operator,
    connector_id: str,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
) -> tuple[dict[str, Any] | None, str | None]:
    """Reuse the park-time ``proposed_effect`` builder for a pre-dispatch preview (#3312).

    Runs :func:`~meho_backplane.operations._preview.build_proposed_effect` — the
    *same* park-path builder, so no effect logic is duplicated and redaction is
    identical — but with ``connector_instance=None`` to keep the preview
    **egress-free** (with ``K8S_APPLY_PREVIEW_DRY_RUN`` off this holds for
    every op; with it on, for every op but ``k8s.apply``): a pure builder
    (``vault.kv.delete``'s ``_kv_delete_preview`` reads only its params)
    populates, while a live-read blast-radius builder declines for lack of a
    connector. Returns the effect only when genuinely
    populated (bespoke ``preview`` or generic ``params_echo``, per
    :func:`describe_preview_provenance`); a decline / credential suppression /
    fail-soft ``preview_unavailable`` marker yields ``None`` so the synthetic
    preview stays clean.

    An op whose builder may read the target in a preview
    (:func:`~meho_backplane.operations._preview.register_preview_target_read`,
    for example the dry run of ``k8s.apply``) gets the target's connector
    instead, for a caller who may ask for the call
    (:func:`_target_read_connector`). The preview of ``k8s.apply`` then
    sends a dry run to the cluster, with :data:`TARGET_READ_TIMEOUT_SECONDS`,
    and writes one audit row of the class read (:func:`_read_target_effect`).
    The second value is the note that says why there is no plan, or ``None``
    for the default note.
    """
    connector, note = await _target_read_connector(
        operator=operator,
        connector_id=connector_id,
        descriptor=descriptor,
        target=target,
        params=params,
    )
    ctx = PreviewContext(
        descriptor=descriptor,
        connector_instance=connector,
        operator=operator,
        target=target,
        params=params,
        connector_id=connector_id,
        agent_preview=True,
        reads_target=connector is not None,
    )
    if connector is None:
        proposed_effect = await build_proposed_effect(ctx)
    else:
        proposed_effect, note = await _read_target_effect(ctx)
    populated, _reason = describe_preview_provenance(
        proposed_effect, op_id=descriptor.op_id, stored_op_class=descriptor_op_class(descriptor)
    )
    return (proposed_effect, None) if populated else (None, note)


def _plan_complete(proposed_effect: dict[str, Any]) -> bool:
    """False when the builder says that the dry run did not check every part."""
    preview = proposed_effect.get("preview")
    return not (isinstance(preview, dict) and preview.get(_NOT_CHECKED_KEY))


def _hide_free_form_map_values(value: Any, schema: Any) -> Any:
    """Return *value* with every value of a free-form map replaced by the marker.

    Walks *value* next to its JSON *schema*. A mapping whose schema fixes
    its keys (``properties``) is walked key by key, and a key the schema
    does not name is masked. A mapping whose schema fixes no keys is a
    free-form map: every value is masked and every key stays. A mapping
    with no schema at all counts as free-form too, so an unknown shape
    fails closed. A list is walked with its ``items`` schema. Scalars pass
    through. The input is never mutated.
    """
    if isinstance(value, Mapping):
        properties = schema.get("properties") if isinstance(schema, Mapping) else None
        if not isinstance(properties, Mapping):
            return {str(key): _PARAM_REDACTED for key in value}
        return {
            str(key): (
                _hide_free_form_map_values(item, properties[key])
                if key in properties
                else _PARAM_REDACTED
            )
            for key, item in value.items()
        }
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        items = schema.get("items") if isinstance(schema, Mapping) else None
        return [_hide_free_form_map_values(item, items) for item in value]
    return value


def safe_params_view(
    params: dict[str, Any],
    *,
    parameter_schema: Any,
    connector_id: str,
    operator: Operator,
    op_id: str,
) -> dict[str, Any]:
    """Return the view of *params* a synthetic preview may show.

    Three passes. First every value of a free-form map is replaced by the
    fixed marker (:func:`_hide_free_form_map_values`): the top-level keys
    are the operation's parameter names and always stay, and each value is
    walked with the matching ``properties`` entry of *parameter_schema*.
    Then the two passes of the generic plan
    (:func:`~meho_backplane.operations._preview._redact_echoed_params`)
    run: a secret-named value is masked, and the connector-boundary engine
    masks a value whose shape looks like a secret. So ``redacted_body``
    shows no more than the plan the approver sees.
    """
    properties = (
        parameter_schema.get("properties") if isinstance(parameter_schema, Mapping) else None
    )
    known = properties if isinstance(properties, Mapping) else {}
    hidden = {
        str(key): _hide_free_form_map_values(item, known.get(key)) for key, item in params.items()
    }
    tenant = str(operator.tenant_id) if operator.tenant_id is not None else None
    return _redact_echoed_params(hidden, connector_id=connector_id, tenant=tenant, op_id=op_id)


def _redacted_body(
    *,
    operator: Operator,
    connector_id: str,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """The ``redacted_body`` of the preview: the safe view, with each card echo in place.

    A parameter with a registered card echo (for example the manifest of
    ``k8s.apply``) shows its echo, which hides at least what the approval
    card hides.
    """
    body = safe_params_view(
        params,
        parameter_schema=descriptor.parameter_schema,
        connector_id=connector_id,
        operator=operator,
        op_id=descriptor.op_id,
    )
    ctx = _agent_preview_context(
        operator=operator,
        connector_id=connector_id,
        descriptor=descriptor,
        target=target,
        params=params,
    )
    return {**body, **card_param_echoes(ctx)}


async def build_composite_preview(
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Assemble the synthetic preview for a governed-tier non-ingested op (#3198/#3312).

    A composite / typed op has no single literal HTTP request, so the
    preview-hash binding (decision ``governed-delete-operations.md``
    requirement 2) binds the *logical request tuple*: the safe view of the
    params (:func:`safe_params_view`) rides the ``redacted_body`` slot and the
    keyed digest of the full params
    (:func:`~meho_backplane.operations._validate.compute_params_hash`) rides
    the ``params_digest`` slot, so :func:`compute_preview_hash` — unaffected by
    the ``proposed_effect`` key it does not hash — is param-sensitive (two
    previews that differ in one masked value hash differently) while ``method``
    (a ``COMPOSITE`` sentinel) and ``resolved_path`` (the ``op_id``) name the
    op. The digest is keyed with the server key, so a masked value cannot be
    guessed from it. On
    top of that projection it reuses the park-time ``proposed_effect`` (#3312,
    via :func:`_synthetic_proposed_effect`) so the calling agent reads the same
    effect block the approver sees. Only reached for the ``destructive`` /
    ``requires_approval`` tiers (the gate in
    :func:`~meho_backplane.operations._request_preview._gate_and_validate`);
    every other typed/composite op keeps the ``"unavailable"`` contract. No
    handler runs and nothing is sent.
    """
    # A credential write never has its params copied (#5074): the plan comes
    # from its own builder, and the digest below keeps the hash bound to
    # every value.
    redacted_body = (
        None
        if is_credential_builder_op(descriptor)
        else _redacted_body(
            operator=operator,
            connector_id=connector_id,
            descriptor=descriptor,
            target=target,
            params=params,
        )
    )
    _log.info(
        "preview_dispatch_composite",
        connector_id=connector_id,
        op_id=op_id,
        source_kind=descriptor.source_kind,
        safety_level=descriptor.safety_level,
        tenant_id=str(operator.tenant_id),
    )
    envelope: dict[str, Any] = {
        "status": "ok",
        "op_id": op_id,
        "connector_id": connector_id,
        "source_kind": descriptor.source_kind,
        "method": _COMPOSITE_PREVIEW_METHOD,
        "resolved_path": op_id,
        "query": None,
        "redacted_body": redacted_body,
        PARAMS_DIGEST_KEY: compute_params_hash(params),
    }
    envelope["preview_hash"] = compute_preview_hash(
        envelope, tenant_id=operator.tenant_id, target=target
    )
    proposed_effect, note = await _synthetic_proposed_effect(
        operator=operator,
        connector_id=connector_id,
        descriptor=descriptor,
        target=target,
        params=params,
    )
    if proposed_effect is not None:
        envelope["proposed_effect"] = proposed_effect
        envelope["plan_shown"] = _plan_complete(proposed_effect)
        if not envelope["plan_shown"]:
            envelope["plan_note"] = _PLAN_NOT_COMPLETE_NOTE
    else:
        envelope["plan_shown"] = False
        envelope["plan_note"] = note or PLAN_NOT_SHOWN_NOTE
    return envelope
