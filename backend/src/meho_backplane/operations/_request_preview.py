# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Read-only dispatch preview -- the literal would-be HTTP request (#1683).

G0.24 follow-up (#1683), the observability counterpart to T5 #1656
(requestBody unwrap) and T4 #1649 (structured 4xx error shape). When an
ingested-L2 **write** dispatch fails upstream, an operator could not read
back *what meho actually put on the wire*: the operation audit persists
only a **hashed** ``params_hash`` (an intentional privacy + row-size
choice -- full args may carry secrets), not the resolved method / path /
body. During the #1656 dogfood the consumer had to "bisect payload
shapes from the outside" to discover the body was being sent wrapped,
because nothing inside meho exposed the constructed request.

This module is the lowest-friction fix consistent with the dumb-substrate
posture: a **read-only preview** that resolves an op + params to the
literal request and *returns* it -- ``{method, resolved_path, query,
redacted_body}`` -- instead of sending it. It is request-time
observability, **not** a new persisted-secret surface: nothing is written
to the audit row, the ``params_hash`` design is untouched, and the body
is run through the **same** connector-boundary redaction pipeline the
response path uses (:func:`apply_connector_boundary_redaction`), so a
field the redactor masks in a real response is masked in the preview too.

Scope (honouring #1683's out-of-scope dispositions):

* **No dispatch.** The connector's HTTP transport is never called; no
  network egress, no audit row, no broadcast event, no policy-gate park.
  The one exception is an op's opt-in check before the wait for approval
  (:mod:`._park_check`): it runs here when the call would wait, and it may
  make the same vendor read it makes on the call.
* **No replay.** Inspecting a *would-be* request only; re-dispatching a
  past audited request is a separate governance concern (Goal #1651).
* **Ingested ops, plus a synthetic preview for the approval tiers.** A
  literal "would-be HTTP request" exists only for ``source_kind='ingested'``
  ops (they construct a literal method/path/body). A ``typed`` /
  ``composite`` op invokes a Python handler and has no single HTTP request
  to preview -- so by default the preview says so explicitly
  (``status="unavailable"``) rather than fabricating one. The two governed
  approval tiers are the exception: a ``safety_level='destructive'`` op
  (#3198) and a non-credential-class op that ``requires_approval`` (#3312,
  canonical case the ``dangerous``-tier typed ``vault.kv.delete``; a
  credential-class op like ``vault.kv.put`` stays ``unavailable`` because its
  secret rides in the params) instead get a **synthetic preview** -- a
  params-bound projection (the hashed binding) plus the
  reused park-time ``proposed_effect`` content -- so the agent reads the
  same effect block the approver sees, pre-dispatch. That proposed-effect
  reuse is **egress-free**: it runs the registered builder with **no
  connector instance**, so a pure builder (e.g. ``vault.kv.delete``, which
  reads only its params) populates while a live-read blast-radius builder
  declines. No handler is ever invoked and nothing is sent.

The resolution itself is shared verbatim with the execute path via
:func:`~meho_backplane.operations._branches.resolve_ingested_request`, so
the previewed request can never drift from what
:func:`~meho_backplane.operations._branches.dispatch_ingested` actually
sends (the path substitution, the ``mount_op_path`` prefix, the
requestBody unwrap all run identically).
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Final

import structlog

from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.operator import Operator
from meho_backplane.connectors import resolve_connector_or_label
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
from meho_backplane.op_classes import SECRET_REQUEST_OP_CLASSES
from meho_backplane.operations._branches import resolve_ingested_request
from meho_backplane.operations._catalog_guard import (
    CatalogRefusal,
    choose_catalog_for_target,
)
from meho_backplane.operations._errors import (
    result_denied,
    result_invalid_params,
    result_license_read_off,
    result_park_check_refused,
    result_target_required,
    result_unqualified_target_version,
)
from meho_backplane.operations._handler_resolve import (
    forget_target_if_changed,
    get_or_create_connector_instance,
)
from meho_backplane.operations._ingested_owner import ingested_class_refusal
from meho_backplane.operations._lookup import (
    lookup_descriptor,
    parse_connector_id,
)
from meho_backplane.operations._op_miss import op_miss_result
from meho_backplane.operations._park_check import park_check_refusal, park_check_registered
from meho_backplane.operations._preview import (
    _SENSITIVE_CLASSES,
    _scrub_secret_param_keys,
    has_preview_builder,
)
from meho_backplane.operations._preview_steps import (
    agent_step_refusal,
    preview_step_verdict,
)
from meho_backplane.operations._secret_values import asks_reveal, split_reveal_secret
from meho_backplane.operations._target_connector_limit import not_allowed_preview_envelope
from meho_backplane.operations._target_connector_match import mismatch_preview_envelope
from meho_backplane.operations._target_version_range import version_range_preview_envelope
from meho_backplane.operations._validate import (
    InvalidOpSchemaError,
    _is_mutating,
    compute_audit_params_hash,
    compute_params_hash,
    params_errors,
    policy_gate,
    validate_params,
)
from meho_backplane.operations.approval_resume_checks import TARGET_HASH_FIELDS
from meho_backplane.operations.credential_read import raise_descriptor_for_reveal
from meho_backplane.operations.grant_approval import nobody_approves_reason
from meho_backplane.operations.license_reads import is_license_read
from meho_backplane.operations.op_class_of import descriptor_op_class
from meho_backplane.operations.param_text_rule import are_nul_character_errors
from meho_backplane.operations.preview_needs_switch import preview_needs_switch
from meho_backplane.operations.reveal_console_only import (
    may_return_secret_values,
    reveal_refusal,
)
from meho_backplane.operations.switch_params import schema_for_checks
from meho_backplane.operations.target_param import declared_target, declared_target_param
from meho_backplane.operations.wait_when_set import raise_descriptor_for_params
from meho_backplane.policy.stamp import final_rule, keep_preview_rule, take_rule
from meho_backplane.redaction import apply_connector_boundary_redaction
from meho_backplane.settings import get_settings

if TYPE_CHECKING:
    from meho_backplane.operations.decide_call import PolicyDocuments

__all__ = [
    "PARAMS_DIGEST_KEY",
    "compute_preview_hash",
    "governance_and_gate",
    "is_credential_builder_op",
    "preview_dispatch",
]

_log = structlog.get_logger(__name__)

#: The envelope keys that define the *resolved request* — the deterministic
#: projection of ``(connector_id, op_id, target, params)`` a preview binds.
#: Volatile / advisory fields (``status``, ``source_kind``) are excluded so
#: the hash is stable across preview and the subsequent governed dispatch.
_PREVIEW_HASH_KEYS: Final[tuple[str, ...]] = (
    "connector_id",
    "op_id",
    "method",
    "resolved_path",
    "query",
    "redacted_body",
)

#: Envelope key of the keyed digest of the full params a synthetic preview
#: carries (:mod:`._composite_preview`). Its ``redacted_body`` is a safe view
#: that hides values, so the digest is what keeps the hash bound to every
#: value. Hashed only when present: an ingested preview has no digest, and
#: its hash stays what it was.
PARAMS_DIGEST_KEY: Final[str] = "params_digest"

#: The fields of a ``rate_limited`` preview that stand beside ``extras`` too.
_RATE_LIMITED_KEYS: Final[tuple[str, ...]] = ("error_code", "kind", "limit", "retry_after_seconds")


#: The target fields that name the system a preview is for: the row (id and
#: tenant) and every setting that decides where and how MEHO connects
#: (:data:`TARGET_HASH_FIELDS`: host, port, per-call ``fqdn``, sign-in,
#: TLS and ``extras``).
_PREVIEW_TARGET_FIELDS: Final[tuple[str, ...]] = ("id", "tenant_id", *TARGET_HASH_FIELDS)


def _target_identity(target: Any) -> dict[str, Any] | None:
    """Return the :data:`_PREVIEW_TARGET_FIELDS` of *target*, or ``None`` without one."""
    if target is None:
        return None
    return {field: getattr(target, field, None) for field in _PREVIEW_TARGET_FIELDS}


def compute_preview_hash(
    envelope: Mapping[str, Any],
    *,
    tenant_id: Any,
    target: Any,
    headers: Mapping[str, Any] | None = None,
    params_digest: str | None = None,
) -> str:
    """Return a stable SHA-256 hex over a preview's canonicalised resolved envelope.

    The preview-result-hash binding for the ``destructive`` tier (#3197,
    decision requirement 2). Hashes only the :data:`_PREVIEW_HASH_KEYS`
    projection of an ``status="ok"`` :func:`preview_dispatch` envelope — the
    literal would-be request (``method`` / ``resolved_path`` / ``query`` /
    ``redacted_body``) plus its ``connector_id`` / ``op_id`` identity — so two
    previews of the identical ``(connector_id, op_id, target, params)`` yield
    the identical hash, and the dispatcher can recompute it to detect a
    param-swap between preview and the governed call. A synthetic preview
    also carries :data:`PARAMS_DIGEST_KEY`; it joins the projection when
    present, so a value the safe view hides still changes the hash.
    ``params_digest`` is the same kind of digest kept out of the envelope:
    an ingested credential write masks its secret values, so the digest of
    its literal query and body joins the hash, but not the answer.

    The hash also binds the caller's tenant (*tenant_id*), the target (its
    id, tenant and connection settings, :data:`_PREVIEW_TARGET_FIELDS`), so a
    preview made on one target or in one tenant does not match a call on
    another, and the request headers the call sends. The target and the
    headers join as keyed digests: ``extras`` or a header may carry a
    secret, and a plain hash would let anyone who sees ``preview_hash`` test
    a guess. None of them goes into the answer. A call
    without a target or headers binds ``None``.

    Canonicalisation matches the params hashes in
    :mod:`meho_backplane.operations._validate`
    (``json.dumps(..., sort_keys=True, default=str, separators=(",", ":"))``)
    so the hashing discipline is uniform across the two binding hashes.
    """
    source = {key: envelope.get(key) for key in _PREVIEW_HASH_KEYS}
    if PARAMS_DIGEST_KEY in envelope:
        source[PARAMS_DIGEST_KEY] = envelope[PARAMS_DIGEST_KEY]
    elif params_digest is not None:
        source[PARAMS_DIGEST_KEY] = params_digest
    source["tenant_id"] = tenant_id
    identity = _target_identity(target)
    source["target_digest"] = compute_params_hash(identity) if identity is not None else None
    source["headers_digest"] = compute_params_hash(dict(headers)) if headers else None
    canonical = json.dumps(source, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _preview_unavailable_envelope(
    *,
    op_id: str,
    connector_id: str,
    source_kind: str,
) -> dict[str, Any]:
    """Structured ``unavailable`` envelope for a non-previewable typed/composite op.

    A ``typed`` / ``composite`` op runs a Python handler with no single
    literal HTTP request to preview. (The two governed approval tiers are
    the exception — a ``destructive`` op, #3198, and a ``requires_approval``
    op, #3312 — are routed to
    :func:`~meho_backplane.operations._composite_preview.build_composite_preview`
    instead of here.)
    """
    return {
        "status": "unavailable",
        "op_id": op_id,
        "connector_id": connector_id,
        "source_kind": source_kind,
        "error": (
            f"preview_unavailable: op {op_id!r} is source_kind="
            f"{source_kind!r}, not an HTTP-ingested op -- it "
            "runs a typed/composite handler with no single literal HTTP "
            "request to preview. The dispatch-request preview covers "
            "source_kind='ingested' ops only."
        ),
        "extras": {
            "error_code": "preview_unavailable",
            "reason": "not_ingested",
            "source_kind": source_kind,
        },
    }


def _invalid_op_schema_envelope(
    *,
    op_id: str,
    connector_id: str,
    source_kind: str,
    missing_ref: str,
) -> dict[str, Any]:
    """Structured envelope for a self-broken stored ``parameter_schema`` (#3095).

    Mirrors the dispatcher's ``result_invalid_op_schema`` shape: the
    descriptor — not the caller's params — is at fault, and the missing
    pointer rides in ``extras`` so the operator can repair the spec /
    re-ingest.
    """
    return {
        "status": "error",
        "op_id": op_id,
        "connector_id": connector_id,
        "source_kind": source_kind,
        "error": (
            f"invalid_op_schema: stored parameter_schema for {op_id!r} "
            f"contains an unresolvable $ref ({missing_ref}); the op "
            "cannot validate any params until its descriptor is repaired "
            "(re-ingest the connector's spec)."
        ),
        "extras": {
            "error_code": "invalid_op_schema",
            "missing_ref": missing_ref,
        },
    }


def is_credential_builder_op(descriptor: EndpointDescriptor) -> bool:
    """True for a credential-class op that has its own preview builder (#5074).

    Such an op previews from its builder only. The params are never copied
    into the preview, because a secret can ride in them. Only while the
    ``PREVIEW_TYPED_WRITES`` switch is on; off, nothing changes.
    """
    return (
        get_settings().preview_typed_writes
        and descriptor_op_class(descriptor) in _SENSITIVE_CLASSES
        and has_preview_builder(descriptor.op_id)
    )


def _is_previewable(descriptor: EndpointDescriptor) -> bool:
    """True when the op has a preview surface; else it previews as ``unavailable``.

    An ``source_kind='ingested'`` op has a literal would-be HTTP request. A
    non-ingested (``typed`` / ``composite``) op has none, so it gets the
    synthetic preview (:func:`._composite_preview.build_composite_preview`)
    when it can change something:

    * ``safety_level='destructive'`` (#3198) -- unconditional: the
      governed-delete gate refuses to park without a bound preview hash.
    * a credential-class op (the op class in the aggregate-only
      :data:`~meho_backplane.operations._preview._SENSITIVE_CLASSES`) with
      its own preview builder (#5074). The builder owns the secret
      discipline, and the preview never copies the params.
    * any other non-credential op that is not a read, whether or not it
      carries ``requires_approval`` (#3312, #5074). A call can wait for
      approval for some callers only, so the flag alone is not the rule. A
      ``safe`` typed op is a read and stays ``unavailable``.

    A credential-class op with no builder of its own stays ``unavailable``:
    its secret rides in the params, and the generic safe view cannot be
    trusted to hide a connector-specific secret shape.

    The last two rules hold only while the ``PREVIEW_TYPED_WRITES`` switch
    is on. Off (the default), a typed op previews as before: when it is
    destructive, or when it carries ``requires_approval``, is not a
    credential-class op and is not listed in
    :mod:`~meho_backplane.operations.preview_needs_switch`.
    """

    if descriptor.source_kind == "ingested":
        return True
    if descriptor.safety_level == "destructive":
        return True
    if not get_settings().preview_typed_writes:
        return (
            descriptor.requires_approval
            and descriptor_op_class(descriptor) not in _SENSITIVE_CLASSES
            and not preview_needs_switch(descriptor.op_id)
        )
    if descriptor_op_class(descriptor) in _SENSITIVE_CLASSES:
        return has_preview_builder(descriptor.op_id)
    return descriptor.requires_approval or _is_mutating(descriptor)


def _refused_envelope(
    result: Any, *, op_id: str, connector_id: str, source_kind: str | None = None
) -> dict[str, Any]:
    """The preview envelope of a dispatch error result that stops before the policy gate.

    Without *source_kind* (the op is not looked up yet) the key is left out.
    """
    envelope = {
        "status": "error",
        "op_id": op_id,
        "connector_id": connector_id,
        "source_kind": source_kind,
        "error": result.error,
        "extras": dict(result.extras),
    }
    if source_kind is None:
        del envelope["source_kind"]
    return envelope


async def _profile_target_envelope(
    operator: Operator, descriptor: EndpointDescriptor, connector_id: str, target: Any
) -> dict[str, Any] | None:
    """The ``denied`` envelope for a target outside the session's profile (#6099).

    Such a target gets no preview, not even the request that would be sent.
    The call is refused by the policy gate.
    """
    # Imported lazily: the ``mcp`` package imports the dispatcher.
    from meho_backplane.mcp.profiles import profile_target_denial

    denial = await profile_target_denial(operator.mcp_tool_profile, target)
    if denial is None:
        return None
    return _refused_envelope(
        result_denied(descriptor.op_id, denial, 0.0),
        op_id=descriptor.op_id,
        connector_id=connector_id,
        source_kind=descriptor.source_kind,
    )


async def _resolve_descriptor(
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    target: Any,
    profile_check: bool = True,
) -> tuple[EndpointDescriptor, str] | dict[str, Any]:
    """Run dispatch Step 2 + the catalog choice; return the descriptor or an error.

    Returns the :class:`EndpointDescriptor` and the connector id it belongs
    to. The catalog choice is the same one ``dispatch`` makes
    (:func:`~meho_backplane.operations._catalog_guard.choose_catalog_for_target`):
    when a sibling catalog serves the target (#3600), the sibling's
    descriptor and connector id come back, so the ``preview_hash`` matches
    the dispatch. When no catalog serves the target, the preview returns
    the same ``unqualified_target_version`` error ``dispatch`` returns
    (same reason, target product and target version), but writes no audit
    row (#4984). Like ``dispatch``, this comes before the params check and
    the policy gate, so the envelope carries no governance fields.

    Returns the ``unknown_connector`` / ``unknown_op`` envelope when the
    natural key resolves no descriptor; :func:`~._op_miss.op_miss_result`
    picks the code and names other connectors that have the op (#4031).
    Returns the ``target_required`` envelope when the op needs a target
    and got none (#4139); like ``dispatch``, this comes before the
    catalog choice. Returns the ``target_connector_mismatch`` envelope
    when the target's connector cannot run the op (#5948); like
    ``dispatch``, this comes right after the target check, so it is never
    hidden by the catalog choice or by the op's check before the wait for
    approval. Right before it comes the ``connector_not_allowed`` envelope
    of a hosted agent whose connector list does not hold the target's
    connector (:mod:`._target_connector_limit`). Returns the ``denied``
    envelope when the target's connector is outside the session's MCP
    profile (#6099). With *profile_check* ``False`` this last check is left
    out here: ``dispatch`` makes it in the policy gate, so the preview of a
    call that asks for ``reveal_secret`` makes it after the checks before the
    gate (:func:`_stop_of_the_call`).
    """
    product, version, impl_id = parse_connector_id(connector_id)

    # --- Step 2: descriptor lookup (mirrors dispatch) ---------------------
    descriptor = await lookup_descriptor(
        tenant_id=operator.tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
    )
    if descriptor is None:
        miss = await op_miss_result(
            tenant_id=operator.tenant_id,
            connector_id=connector_id,
            op_id=op_id,
            triple=(product, version, impl_id),
            started=time.monotonic(),
            target=target,
        )
        return {
            "status": "error",
            "op_id": op_id,
            "connector_id": connector_id,
            "error": miss.error,
            "extras": dict(miss.extras),
        }

    # Imported lazily: the dispatcher imports this module at load time.
    from meho_backplane.operations.dispatcher import descriptor_requires_target

    if descriptor.source_kind == "ingested" and is_license_read(descriptor.method, descriptor.path):
        # Same answer and order as ``dispatch``: an ingested read of
        # licence keys never runs, so its preview says so first.
        held = result_license_read_off(op_id, 0.0)
        return _refused_envelope(
            held, op_id=op_id, connector_id=connector_id, source_kind=descriptor.source_kind
        )

    if target is None and descriptor_requires_target(descriptor):
        # #4139: same answer and same order as ``dispatch`` -- before the
        # catalog choice, so a guarded catalog never answers
        # ``unqualified_target_version`` for a missing target.
        missing = result_target_required(op_id, 0.0)
        return _refused_envelope(
            missing, op_id=op_id, connector_id=connector_id, source_kind=descriptor.source_kind
        )

    return await _target_checks_and_catalog(
        operator=operator,
        descriptor=descriptor,
        connector_id=connector_id,
        target=target,
        profile_check=profile_check,
    )


async def _target_checks_and_catalog(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    connector_id: str,
    target: Any,
    profile_check: bool,
) -> tuple[EndpointDescriptor, str] | dict[str, Any]:
    """The target checks, the profile check and the catalog choice, in this order."""
    # #5948: same answer and same order as ``dispatch`` -- right after the
    # target check, before the catalog choice (and so before the version
    # check of a composite) and before the check before the wait for
    # approval. No audit row.
    refused = await _target_check_envelope(
        descriptor=descriptor, connector_id=connector_id, target=target
    )
    if refused is not None:
        return refused
    if profile_check:
        refused = await _profile_target_envelope(operator, descriptor, connector_id, target)
        if refused is not None:
            return refused

    return await _catalog_choice(
        operator=operator, descriptor=descriptor, connector_id=connector_id, target=target
    )


async def _target_check_envelope(
    *, descriptor: EndpointDescriptor, connector_id: str, target: Any
) -> dict[str, Any] | None:
    """The first refusal of the target checks, in the order ``dispatch`` runs them."""
    not_allowed = await not_allowed_preview_envelope(
        descriptor=descriptor, connector_id=connector_id, target=target
    )
    if not_allowed is not None:
        return not_allowed
    mismatch = mismatch_preview_envelope(
        descriptor=descriptor, connector_id=connector_id, target=target
    )
    if mismatch is not None:
        return mismatch
    return version_range_preview_envelope(
        descriptor=descriptor, connector_id=connector_id, target=target
    )


async def _catalog_choice(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    connector_id: str,
    target: Any,
) -> tuple[EndpointDescriptor, str] | dict[str, Any]:
    """The catalog choice of dispatch Step 3, with no audit row.

    Returns the descriptor and connector id that would run (the sibling's
    when a sibling catalog serves the target, #3600), or the
    ``unqualified_target_version`` envelope when no catalog does (#4984).
    """
    choice = await choose_catalog_for_target(
        operator=operator,
        descriptor=descriptor,
        connector_id=connector_id,
        target=target,
    )
    if isinstance(choice, CatalogRefusal):
        refused = result_unqualified_target_version(
            descriptor.op_id,
            reason=choice.reason,
            target_product=choice.target_product,
            target_version=choice.target_version,
            duration_ms=0.0,
        )
        return _refused_envelope(
            refused,
            op_id=descriptor.op_id,
            connector_id=connector_id,
            source_kind=descriptor.source_kind,
        )
    return choice.descriptor, choice.connector_id


def _gate_and_validate(
    *,
    descriptor: EndpointDescriptor,
    connector_id: str,
    op_id: str,
    params: dict[str, Any],
    previewable: bool,
) -> dict[str, Any] | None:
    """Run the previewability gate + dispatch Step 3; return an envelope on a fault.

    Returns ``None`` when the op is *previewable* (:func:`_is_previewable` —
    ``source_kind='ingested'``, or a governed-tier non-ingested op) and its
    params pass the schema. Otherwise returns the structured envelope the
    caller propagates:

    * ``preview_unavailable`` (status ``"unavailable"``) -- a ``typed`` /
      ``composite`` op outside the governed approval tiers.
    * ``invalid_params`` -- params failed the descriptor's
      ``parameter_schema`` (same validation ``dispatch`` runs).
    * ``invalid_op_schema`` -- the stored ``parameter_schema`` itself
      carries an unresolvable ``$ref`` (#3095); same structured envelope
      ``dispatch`` returns for the same broken descriptor.
    """
    # A non-ingested op previews as "unavailable" unless it is in a governed
    # approval tier (destructive #3198 / non-credential requires_approval
    # #3312), which routes to the synthetic preview.
    if not previewable:
        return _preview_unavailable_envelope(
            op_id=op_id, connector_id=connector_id, source_kind=descriptor.source_kind
        )

    return _validate_params_envelope(
        descriptor=descriptor, connector_id=connector_id, op_id=op_id, params=params
    )


def _validate_params_envelope(
    *,
    descriptor: EndpointDescriptor,
    connector_id: str,
    op_id: str,
    params: dict[str, Any],
) -> dict[str, Any] | None:
    """Dispatch Step 3: the ``invalid_params`` / ``invalid_op_schema`` envelope, or ``None``."""
    # --- Step 3: parameter_schema validation (mirrors dispatch) -----------
    try:
        validation_errors = validate_params(schema_for_checks(descriptor), params)
    except InvalidOpSchemaError as exc:
        return _invalid_op_schema_envelope(
            op_id=op_id,
            connector_id=connector_id,
            source_kind=descriptor.source_kind,
            missing_ref=exc.missing_ref,
        )
    validation_errors = params_errors(op_id, params, validation_errors)
    if validation_errors:
        return _invalid_params_envelope(
            op_id=op_id,
            connector_id=connector_id,
            source_kind=descriptor.source_kind,
            validation_errors=validation_errors,
        )
    return None


async def _not_started_envelope(
    operator: Operator, connector_id: str, op_id: str
) -> dict[str, Any] | None:
    """The refusal of a new call of a blocked login, or while MEHO stops; else ``None``."""
    # Imported lazily: the dispatcher imports this module at load time.
    from meho_backplane.operations.dispatcher import new_call_refusal

    refused = await new_call_refusal(op_id, operator)
    if refused is None:
        return None
    return _refused_envelope(refused, op_id=op_id, connector_id=connector_id)


async def _stop_of_the_call(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    connector_id: str,
    target: Any,
    params: dict[str, Any],
    reveal_secret: bool,
    refuses_reveal: bool,
) -> dict[str, Any] | None:
    """What ends the preview of a call that asks for ``reveal_secret`` before the gate.

    The preview asks the call's own function
    (:func:`~meho_backplane.operations.dispatcher.stop_before_gate`), so the
    first check that stops the call is the answer, with the ``error`` text
    and the ``extras`` of the call. The per-minute limit counts the preview
    as one request, at the same place as the call. The preview takes no slot
    of the limit on calls at the same time, and writes nothing.

    A limit answers ``rate_limited``, with the fields of a preview over the
    per-minute limit. Every other stop answers ``error``: when the reveal
    would be refused (*refuses_reveal*), with ``policy_verdict`` ``deny``
    and the text of that refusal as ``policy_reason``, else with the gate's
    answer for this call: the two rules that raise the level of a call (a
    reveal, *reveal_secret*, and a param that makes the call wait) apply
    before the gate is asked, as in the call. ``None`` when the call would
    reach the gate and the session's MCP profile, which the call checks in
    the gate, allows the target.
    """
    # Imported lazily: the dispatcher imports this module at load time.
    from meho_backplane.operations.dispatcher import stop_before_gate

    op_id = descriptor.op_id
    stop, _ = await stop_before_gate(
        operator=operator,
        descriptor=descriptor,
        op_id=op_id,
        params=params,
        params_hash=compute_audit_params_hash(params),
        started=time.monotonic(),
        reveal_refused=refuses_reveal,
        preview=True,
    )
    if stop is None:
        return await _profile_target_envelope(operator, descriptor, connector_id, target)
    envelope = _refused_envelope(
        stop.result, op_id=op_id, connector_id=connector_id, source_kind=descriptor.source_kind
    )
    if stop.kind in ("rate", "concurrency"):
        flat = {key: stop.result.extras[key] for key in _RATE_LIMITED_KEYS}
        return {**envelope, "status": "rate_limited", **flat}
    if not refuses_reveal:
        # The level and the wait of this call, as the call gets them once
        # the stop is repaired.
        raise_descriptor_for_reveal(descriptor, reveal_secret=reveal_secret)
        raise_descriptor_for_params(descriptor, params)
        governance = await _governance_fields(
            operator=operator,
            descriptor=descriptor,
            target=target,
            connector_id=connector_id,
            params=params,
        )
        return {**envelope, **governance}
    return {
        **envelope,
        **_level_fields(descriptor, await _level_in_force(operator, descriptor, target, params)),
        # Refused, so the call does not wait (#8170).
        "requires_approval": False,
        "policy_verdict": PermissionVerdict.DENY.value,
        "policy_reason": reveal_refusal(operator)[1],
    }


async def _park_check_envelope(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    connector_id: str,
    op_id: str,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any] | None:
    """The ``refused_before_approval`` envelope when the call would be refused.

    The preview gives the same answer the call gives: when the op has a
    check before the wait for approval
    (:mod:`~meho_backplane.operations._park_check`), its params pass the
    schema, and the policy gate says the call would wait for approval, the
    check runs here. A refusal returns the same ``error`` and ``extras``
    the call returns. Writes nothing, like every preview. The check is
    the op's own code: it may read the vendor (for example the form that
    says which fields are secret), the same read the call makes.
    """
    if not park_check_registered(descriptor.op_id):
        return None
    if (
        _validate_params_envelope(
            descriptor=descriptor, connector_id=connector_id, op_id=op_id, params=params
        )
        is not None
    ):
        return None  # the call fails the params check first; the preview says so below
    verdict, _reason = await policy_gate(
        operator=operator,
        descriptor=descriptor,
        target=target,
        connector_id=connector_id,
        params=params,
        decide_only=True,
    )
    if verdict is not PermissionVerdict.NEEDS_APPROVAL:
        return None
    refusal = await park_check_refusal(
        op_id=op_id,
        connector_id=connector_id,
        descriptor=descriptor,
        operator=operator,
        target=target,
        params=params,
        duration_ms=0.0,
    )
    if refusal is None:
        return None
    return _refused_envelope(
        refusal, op_id=op_id, connector_id=connector_id, source_kind=descriptor.source_kind
    )


async def _governance_fields(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    """The governance fields of :func:`governance_and_gate`, without the gate's answer."""
    fields, _ = await governance_and_gate(
        operator=operator,
        descriptor=descriptor,
        target=target,
        connector_id=connector_id,
        params=params,
    )
    return fields


async def governance_and_gate(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    connector_id: str,
    params: dict[str, Any],
    documents: PolicyDocuments | None = None,
) -> tuple[dict[str, Any], PermissionVerdict]:
    """The risk level and the policy verdict for this caller and target (#4923).

    ``safety_level`` is the level in force the gate decided with, as the
    approval card holds it, and ``registered_level`` is the level of the
    operation's own row (:func:`_level_fields`, #8077): a multi-step
    operation that a write step raises shows the raised level, also when
    the call runs at once. ``requires_approval`` is true exactly when
    ``policy_verdict`` is ``needs-approval`` (#8170): the stored setting
    alone does not say that a token call of a ``caution`` operation waits.
    ``policy_verdict`` is what the dispatcher would do with the call —
    ``auto-execute``, ``needs-approval`` or ``deny`` — from the same
    :func:`~meho_backplane.operations._validate.policy_gate` the dispatcher
    runs (Step 4), called with ``decide_only=True`` so it writes nothing: no
    audit row, no approval request, no standing-grant use. The gate gets the
    call's *params*, so the op's requester check gives the call's answer.
    ``policy_reason`` is the gate's reason string, or ``None`` when the gate gives none (a
    person's call that runs at once). A call that would run at once is
    also checked step by step (:func:`preview_step_verdict`, #5492): a
    multi-step operation reads as covered only when its write steps are
    too. A call that would run or wait reads as ``deny`` when a write step
    of an agent's call has no grant or a ``deny`` grant,
    or when an agent calls a multi-step operation that changes something
    and declares no steps (:func:`agent_step_refusal`), as the dispatcher
    refuses it.
    All are advisory: none is in :data:`_PREVIEW_HASH_KEYS`, so
    the hash does not change.

    The second value is the gate's own answer, after the up-front step
    check of an agent call but before the step check of a multi-step
    operation. The dispatcher asks the checks after the gate for this
    answer (``meho policy explain`` does too): the steps are checked only
    when the operation runs.

    The audit row of the preview request names the rule of the final
    answer (:func:`~meho_backplane.policy.stamp.keep_preview_rule`): the
    rule of the operation's own gate, or, when a step changed the answer,
    the rule that decided that step. *documents* are policy files to decide
    with in place of the stored ones (``meho policy explain --file``).
    """
    verdict, reason = await policy_gate(
        operator=operator,
        descriptor=descriptor,
        target=target,
        connector_id=connector_id,
        params=params,
        decide_only=True,
        documents=documents,
    )
    # The rule of this gate. The step checks below run gates of their own, so take it now.
    stamp = take_rule()
    step_stamp = None
    step_refusal = None
    if verdict is not PermissionVerdict.DENY:
        # The same up-front check the dispatcher runs (#6189).
        step_refusal = await agent_step_refusal(
            operator=operator, descriptor=descriptor, connector_id=connector_id, target=target
        )
        step_stamp = take_rule()
    if step_refusal is not None:
        verdict, reason = PermissionVerdict.DENY, step_refusal
    gate_verdict = verdict
    if verdict is PermissionVerdict.AUTO_EXECUTE:
        steps = await preview_step_verdict(
            operator=operator,
            op_id=descriptor.op_id,
            connector_id=connector_id,
            target=target,
            documents=documents,
        )
        step_stamp = take_rule()
        if steps is not None:
            verdict, step_reason = steps
            reason = f"{reason}; but {step_reason}" if reason else step_reason
    # One rule for the final answer: the audit row names it.
    keep_preview_rule(final_rule(stamp, verdict, step_stamp))
    level = stamp.level if stamp is not None else None
    if level is None:
        # A refusal before the policy model works out no level: show the one the call has.
        level = await _level_in_force(operator, descriptor, target, params)
    fields = _level_fields(descriptor, level)
    # The same answer as ``policy_verdict``, so the two never disagree (#8170).
    fields["requires_approval"] = verdict is PermissionVerdict.NEEDS_APPROVAL
    fields["policy_verdict"] = verdict.value
    fields["policy_reason"] = reason
    return fields, gate_verdict


async def _level_in_force(
    operator: Operator, descriptor: EndpointDescriptor, target: Any, params: dict[str, Any]
) -> str:
    """The level in force of the call, as the policy gate works it out; it decides nothing."""
    # Imported lazily: the decision code imports this module's importers.
    from meho_backplane.operations.call_level import call_level
    from meho_backplane.operations.decide_call import machine_call

    found = await call_level(
        operator.tenant_id,
        descriptor,
        target,
        params,
        machine=machine_call(operator, resolve_actor_sub()),
    )
    return found.level


def _level_fields(descriptor: EndpointDescriptor, level_in_force: str | None) -> dict[str, Any]:
    """``safety_level``, ``registered_level`` and ``requires_approval`` of a preview (#8077).

    The levels as the approval card holds them
    (:func:`~meho_backplane.operations.dispatcher.stamp_card_levels`):
    ``safety_level`` is the level in force the policy gate decided with,
    never below the row's level; ``registered_level`` is the level of the
    operation's own row. With no *level_in_force* both are the row's level.
    """
    # Imported lazily: the dispatcher imports this module at load time.
    from meho_backplane.operations.dispatcher import stamp_card_levels

    fields: dict[str, Any] = {"requires_approval": descriptor.requires_approval}
    stamp_card_levels(fields, descriptor.safety_level, level_in_force)
    return fields


def _invalid_params_envelope(
    *,
    op_id: str,
    connector_id: str,
    source_kind: str,
    validation_errors: list[dict[str, Any]],
) -> dict[str, Any]:
    """Structured envelope for params that failed the stored schema.

    For a text with a NUL character
    (:mod:`~meho_backplane.operations.param_text_rule`) the ``extras`` are
    the ones the call gives, built by the same function: the first entries
    and ``validation_errors_suppressed``, the count of the ones left out.
    """
    extras: dict[str, Any] = {
        "error_code": "invalid_params",
        "validation_errors": validation_errors,
    }
    if are_nul_character_errors(validation_errors):
        extras = dict(result_invalid_params(op_id, validation_errors, 0.0).extras)
    return {
        "status": "error",
        "op_id": op_id,
        "connector_id": connector_id,
        "source_kind": source_kind,
        "error": (
            "invalid_params: params failed the operation's parameter_schema; "
            "fix the params shape (see extras.validation_errors) before "
            "previewing."
        ),
        "extras": extras,
    }


def _redact_request_body(
    body: Any,
    *,
    connector_id: str,
    operator: Operator,
    op_id: str,
    op_class: str,
) -> Any:
    """Redact a would-be request body through the connector-boundary pipeline.

    The exact pipeline the response path uses
    (``dispatcher._apply_redaction_middleware`` →
    :func:`apply_connector_boundary_redaction`): resolve the
    per-(connector_id, tenant, op) ``RedactionPolicy`` and run the engine.
    A body field the redactor masks in a real response is masked here too --
    no new raw-secret surface. A ``None`` body (no requestBody) round-trips
    to ``None`` without touching the engine.

    For a call whose request carries a secret (its class, *op_class*, read
    from the row by :func:`descriptor_op_class`, is ``credential_write`` or
    ``credential_use``) each
    value under a secret name is first replaced by the fixed mark
    (:func:`~meho_backplane.operations._preview._scrub_secret_param_keys`),
    the same name rule and the same mark the echo of a waiting call uses.
    """
    if body is None:
        return None
    if op_class in SECRET_REQUEST_OP_CLASSES:
        body = _scrub_secret_param_keys(body)
    tenant = str(operator.tenant_id) if operator.tenant_id is not None else None
    redaction = apply_connector_boundary_redaction(
        body,
        connector_id=connector_id,
        tenant=tenant,
        op=op_id,
    )
    return redaction.redacted


async def _build_ingested_preview(
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Resolve the connector + literal request for a validated ingested op.

    Dispatch Step 5 (connector resolution) followed by the literal-request
    resolve (shared with :func:`dispatch_ingested`) and body redaction.
    Returns the ``status="ok"`` envelope, a structured ``no_connector`` /
    ``ambiguous_connector`` error envelope when the target resolves no
    connector, an ``ingested_ops_not_accepted`` error envelope when the
    target's class does not accept ingested operations, or a
    ``dispatch_error`` envelope when the request can't be resolved (an
    unsubstituted path var or a descriptor missing its method/path -- the
    two faults :func:`resolve_ingested_request` raises).
    Never sends the request; never raises for those faults.

    The saved login setups of the target's product are loaded first, as
    the call loads them, so the preview picks the class the call runs.
    """
    # Imported lazily: the dispatcher imports this module at load time.
    from meho_backplane.operations.dispatcher import _restore_saved_ingest_profiles

    await _restore_saved_ingest_profiles(target)
    cls, label, exc_message = resolve_connector_or_label(target)
    if label is not None:
        return {
            "status": "error",
            "op_id": op_id,
            "connector_id": connector_id,
            "source_kind": descriptor.source_kind,
            "error": f"{label}: {exc_message or 'connector could not be resolved for the target'}",
            "extras": {"error_code": label, "exception_message": exc_message},
        }
    # ``label is None`` ⇔ ``cls`` is set (resolver contract).
    assert cls is not None
    target_tenant = getattr(target, "tenant_id", None)
    refusal = ingested_class_refusal(
        cls,
        product=descriptor.product,
        impl_id=descriptor.impl_id,
        tenant_id=target_tenant if isinstance(target_tenant, uuid.UUID) else None,
    )
    if refusal is not None:
        code, reason = refusal
        return {
            "status": "error",
            "op_id": op_id,
            "connector_id": connector_id,
            "source_kind": descriptor.source_kind,
            "error": f"{code}: {reason}",
            "extras": {"error_code": code},
        }
    connector_instance = get_or_create_connector_instance(cls)
    if target is not None:
        await forget_target_if_changed(target)

    # The literal request, resolved through the same code path
    # ``dispatch_ingested`` sends through. ``resolve_ingested_request`` raises
    # on a path-template fault (``KeyError`` unsubstituted path var,
    # ``ValueError`` ``..`` segment (#S04), ``RuntimeError`` no method/path);
    # the execute path maps them in the dispatcher. The preview has no such
    # wrapper, so it maps those three, and only those, to the same ``error``
    # envelope every other preview fault returns (never-raises, #2066).
    try:
        request = await resolve_ingested_request(
            connector=connector_instance,
            descriptor=descriptor,
            operator=operator,
            target=target,
            params=params,
        )
    except (KeyError, ValueError, RuntimeError) as exc:
        return _unresolved_request_envelope(
            op_id=op_id, connector_id=connector_id, source_kind=descriptor.source_kind, exc=exc
        )
    return _ok_ingested_envelope(
        operator=operator,
        connector_id=connector_id,
        op_id=op_id,
        descriptor=descriptor,
        target=target,
        request=request,
    )


def _unresolved_request_envelope(
    *, op_id: str, connector_id: str, source_kind: str, exc: Exception
) -> dict[str, Any]:
    """The ``dispatch_error`` envelope for a request that could not be resolved."""
    return {
        "status": "error",
        "op_id": op_id,
        "connector_id": connector_id,
        "source_kind": source_kind,
        "error": (
            f"dispatch_error: the operation's request could not be resolved "
            f"({exc}). This usually means a required path parameter was not "
            "supplied, a path value carried a '..' traversal segment, or the "
            "descriptor is missing its method/path."
        ),
        "extras": {
            "error_code": "dispatch_error",
            "exception_message": str(exc),
        },
    }


def _ok_ingested_envelope(
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    descriptor: EndpointDescriptor,
    target: Any,
    request: Any,
) -> dict[str, Any]:
    """Assemble the ``status="ok"`` preview envelope for a resolved request.

    Redacts the body through the connector-boundary pipeline, logs the
    resolution, and stamps the preview-result-hash binding (#3197) —
    :func:`compute_preview_hash` over the resolved-request projection, so a
    caller can present it on the subsequent governed ``call_operation`` of a
    ``destructive``-tier op. Only ``status="ok"`` previews carry the hash: a
    non-resolvable request has no literal effect to bind. The risk level and
    policy verdict (#3973 / #4923) are added by :func:`preview_dispatch` on
    every envelope, not here.
    """
    op_class = descriptor_op_class(descriptor)
    redacted_body = _redact_request_body(
        request.body,
        connector_id=connector_id,
        operator=operator,
        op_id=op_id,
        op_class=op_class,
    )
    # A credential write or use shows its query inputs with the same mark as its
    # body. The keyed digest of the literal query and body keeps the hash
    # bound to each hidden value; it goes into the hash, not the answer.
    credential_write = op_class in SECRET_REQUEST_OP_CLASSES
    query = request.query
    if query and credential_write:
        query = _redact_request_body(
            query, connector_id=connector_id, operator=operator, op_id=op_id, op_class=op_class
        )
    _log.info(
        "preview_dispatch",
        connector_id=connector_id,
        op_id=op_id,
        method=request.method,
        source_kind=descriptor.source_kind,
        has_body=request.body is not None,
        tenant_id=str(operator.tenant_id),
    )
    envelope: dict[str, Any] = {
        "status": "ok",
        "op_id": op_id,
        "connector_id": connector_id,
        "source_kind": descriptor.source_kind,
        "method": request.method,
        "resolved_path": request.path,
        "query": query,
        "redacted_body": redacted_body,
    }
    digest = (
        compute_params_hash({"query": request.query, "body": request.body})
        if credential_write
        else None
    )
    envelope["preview_hash"] = compute_preview_hash(
        envelope,
        tenant_id=operator.tenant_id,
        target=target,
        headers=request.headers,
        params_digest=digest,
    )
    return envelope


async def preview_dispatch(
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    target: Any,
    params: dict[str, Any],
    console_value_page: bool = False,
) -> dict[str, Any]:
    """Resolve an op + params to the would-be request (or a synthetic preview), redacted.

    The read-only sibling of :func:`~meho_backplane.operations.dispatcher.dispatch`.
    Runs the same Steps 1-3 (parse connector id, look up descriptor, validate
    params — via :func:`_resolve_descriptor` and :func:`_gate_and_validate`)
    and Step 5 (resolve connector instance), then — instead of executing —
    resolves the literal request via
    :func:`~meho_backplane.operations._branches.resolve_ingested_request`
    and returns it with the body redacted (:func:`_redact_request_body`). A
    non-ingested op in a governed approval tier (``destructive`` #3198 /
    non-credential ``requires_approval`` #3312 — see :func:`_is_previewable`)
    instead gets the synthetic preview
    (:func:`~meho_backplane.operations._composite_preview.build_composite_preview`).
    Never sends, never audits, never parks. The policy gate (Step 4) runs in
    decide-only mode (:func:`_governance_fields`, #4923): it reports what the
    dispatcher would do with the call but writes nothing.

    Returns a JSON-shaped envelope: ``status`` ``"ok"`` (request/synthetic
    preview resolved), ``"error"`` (structured ``unknown_op`` /
    ``target_required`` / ``target_connector_mismatch`` /
    ``connector_not_allowed`` /
    ``unqualified_target_version`` / ``invalid_params`` /
    ``no_connector`` / ``ambiguous_connector`` / ``dispatch_error`` /
    ``refused_before_approval`` -- the op's check before the wait for
    approval refused the call, see :func:`_park_check_envelope`), or
    ``"unavailable"`` (a non-governed typed/composite op). ``op_id`` /
    ``connector_id`` / ``source_kind`` echo for correlation. Every envelope
    whose op resolved (every status except ``unknown_op`` /
    ``unknown_connector`` / ``target_required`` /
    ``target_connector_mismatch`` / ``connector_not_allowed`` /
    ``unqualified_target_version``) carries
    ``safety_level`` (the level in force), ``registered_level`` (#8077),
    ``requires_approval``, ``policy_verdict`` and ``policy_reason`` (#4923).
    On ``ok``: ``method``, ``resolved_path``, ``query``, ``redacted_body``,
    ``preview_hash`` (#3197 — the binding a caller presents on the governed
    ``call_operation``), and, for a synthetic preview whose builder populated,
    ``proposed_effect`` (#3312). On non-ok: ``error`` + an ``extras`` object.
    Never raises for operator-input faults — they ride the ``error`` envelope,
    mirroring the dispatcher's never-raises contract.

    A preview that asks for ``reveal_secret`` answers as the call does: it
    runs the checks of the call before the policy gate, in the call's order
    (:func:`_not_started_envelope`, then the op and the target, then
    :func:`_stop_of_the_call`). The call
    returns the hidden values only from a value page of the web console
    (:mod:`.reveal_console_only`); *console_value_page* is ``True`` only
    when the Operations page, which also sends the call, sends the preview.
    """
    # Also true for an op that forbids the flag: its schema refuses it.
    asked = asks_reveal(params)
    # ``reveal_secret`` is a dispatch control, not an op param: the
    # dispatcher strips it before the schema check and the hash, and a call
    # that asks for the hidden values of a secret read gets the floor.
    params, reveal_secret = split_reveal_secret(params, op_id)
    refuses_reveal = reveal_secret and not may_return_secret_values(
        operator, console_value_page=console_value_page
    )
    not_started = await _not_started_envelope(operator, connector_id, op_id) if asked else None
    if not_started is not None:
        return not_started
    # #8039: as ``dispatch``, an op that names its target in a param finds it
    # after the op resolved; a target the call carries is only compared.
    carried_target = target
    if declared_target_param(op_id) is not None:
        target = None
    resolved = await _resolve_descriptor(
        operator=operator,
        connector_id=connector_id,
        op_id=op_id,
        target=target,
        profile_check=not asked,
    )
    if isinstance(resolved, dict):
        return resolved  # the op or the target did not resolve (see _resolve_descriptor)
    descriptor, connector_id = resolved
    if declared_target_param(op_id) is not None:
        target, no_target = await declared_target(operator, op_id, carried_target, params)
        if no_target is not None:
            return _refused_envelope(
                no_target,
                op_id=op_id,
                connector_id=connector_id,
                source_kind=descriptor.source_kind,
            )
    if asked:
        stopped = await _stop_of_the_call(
            operator=operator,
            descriptor=descriptor,
            connector_id=connector_id,
            target=target,
            params=params,
            reveal_secret=reveal_secret,
            refuses_reveal=refuses_reveal,
        )
        if stopped is not None:
            return stopped
    raise_descriptor_for_reveal(descriptor, reveal_secret=reveal_secret)
    return await _preview_with_governance(
        operator=operator,
        connector_id=connector_id,
        op_id=op_id,
        descriptor=descriptor,
        target=target,
        params=params,
    )


async def _preview_with_governance(
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """The preview of a resolved op, with the governance fields."""
    # A param that makes the call wait does not open the preview: whether
    # the agent sees one follows the op and PREVIEW_TYPED_WRITES alone.
    previewable = _is_previewable(descriptor)
    raise_descriptor_for_params(descriptor, params)
    envelope = await _park_check_envelope(
        operator=operator,
        descriptor=descriptor,
        connector_id=connector_id,
        op_id=op_id,
        target=target,
        params=params,
    ) or await _preview_resolved_op(
        operator=operator,
        connector_id=connector_id,
        op_id=op_id,
        descriptor=descriptor,
        target=target,
        params=params,
        previewable=previewable,
    )
    governance = await _governance_fields(
        operator=operator,
        descriptor=descriptor,
        target=target,
        connector_id=connector_id,
        params=params,
    )
    # A call that would wait gets the op's check of its card, as the call does.
    if (
        envelope.get("status") == "ok"
        and governance.get("policy_verdict") == PermissionVerdict.NEEDS_APPROVAL
    ):
        effect = envelope.get("proposed_effect")
        cannot_run = await nobody_approves_reason(
            op_id, effect, params, operator.tenant_id, stored=False
        )
        if cannot_run is not None:
            refused = result_park_check_refused(op_id, cannot_run, 0.0)
            envelope = _refused_envelope(
                refused, op_id=op_id, connector_id=connector_id, source_kind=descriptor.source_kind
            )
    return {**envelope, **governance}


async def _preview_resolved_op(
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
    previewable: bool,
) -> dict[str, Any]:
    """The preview envelope for a resolved descriptor, before the governance fields."""
    fault = _gate_and_validate(
        descriptor=descriptor,
        connector_id=connector_id,
        op_id=op_id,
        params=params,
        previewable=previewable,
    )
    if fault is not None:
        return fault  # structured unavailable / invalid_params / invalid_op_schema
    if descriptor.source_kind != "ingested":
        if is_credential_builder_op(descriptor):
            # The builder of a credential write runs only for a caller the policy does not refuse.
            verdict, reason = await policy_gate(
                operator=operator,
                descriptor=descriptor,
                target=target,
                connector_id=connector_id,
                params=params,
                decide_only=True,
            )
            if verdict is PermissionVerdict.DENY:
                return _refused_envelope(
                    result_denied(op_id, reason or "denied by policy", 0.0),
                    op_id=op_id,
                    connector_id=connector_id,
                    source_kind=descriptor.source_kind,
                )
        # A destructive/requires_approval typed/composite op cleared the
        # previewability gate (#3198/#3312) — bind the logical request tuple
        # + reuse the park-time proposed_effect, no handler runs. Imported
        # lazily: the synthetic-preview module imports back from here (shared
        # ``compute_preview_hash`` / ``PARAMS_DIGEST_KEY``), so a top-level
        # import would cycle.
        from meho_backplane.operations._composite_preview import build_composite_preview

        return await build_composite_preview(
            operator=operator,
            connector_id=connector_id,
            op_id=op_id,
            descriptor=descriptor,
            target=target,
            params=params,
        )
    return await _build_ingested_preview(
        operator=operator,
        connector_id=connector_id,
        op_id=op_id,
        descriptor=descriptor,
        target=target,
        params=params,
    )
