# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: file-size — pre-existing builder-collection debt (>800
# lines on main before #1782, which adds only the connector_tls_verify_failed
# builder alongside its 403/422 siblings; #2784 likewise adds only the
# connector_probe_refused builder); a split into per-error modules is its
# own refactor task, out of scope for either error-arm.

"""Structured :class:`OperationResult` builders for the G0.6 dispatcher.

The dispatcher (T5 #396) never raises -- every operator-visible failure
mode returns one of these :class:`OperationResult` shapes. Keeping the
builders here (rather than inline in :mod:`dispatcher`) lets the
dispatcher's :func:`dispatch` body stay focused on control flow.

Each builder owns one ``error_code`` from the contract documented in
:mod:`meho_backplane.operations.dispatcher`'s module docstring:
``unknown_op`` / ``unknown_connector`` / ``invalid_params`` /
``invalid_op_schema`` / ``no_connector`` /
``ambiguous_connector`` / ``handler_unreachable`` /
``connector_package_not_installed`` / ``denied`` /
``awaiting_approval`` / ``connector_unsupported`` /
``connector_http_403`` / ``connector_http_422`` /
``connector_auth_failed`` / ``connector_tls_verify_failed`` /
``connector_vault_forbidden`` / ``connector_probe_refused`` /
``probe_pool_busy`` / ``write_capability_denied`` / ``not_found`` / ``connector_timeout`` /
``vault_credentials_read_error`` / ``connector_error`` /
``release_changed_while_waiting``.
The ``status`` field maps
to ``OperationResult.status``; the ``error_code`` lives in ``extras``
so callers can both string-match the ``error`` field
(``error.startswith("unknown_op:")``) and parse the code for structured
handling.
"""

from __future__ import annotations

import re
import shlex
import uuid
from collections.abc import Mapping
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Final, Literal
from urllib.parse import urlsplit
from uuid import UUID

import httpx
import jsonschema
from kubernetes_asyncio.client.exceptions import ApiException
from pydantic import ValidationError

from meho_backplane.auth.store_errors import (
    STORE_REFUSED_TEXT,
    hide_store_address,
    log_store_error,
    text_without_store_detail,
)
from meho_backplane.auth.tenant_admins import LOGIN_REALM_APPROVER, LOGIN_REALM_APPROVER_BASE
from meho_backplane.connectors import OperationResult, ResultHandle
from meho_backplane.connectors._shared.credential_backend import (
    DEFAULT_CREDENTIAL_BACKEND,
    parse_credential_scheme,
    split_credential_ref,
)
from meho_backplane.connectors._shared.k8s_api_error import (
    kubernetes_api_error_text,
    kubernetes_status_message,
)
from meho_backplane.connectors._shared.log_host import (
    REDIRECT_TEXT_WITHHELD,
    UNPARSEABLE_ADDRESS,
    followed_redirect_status_text,
    host_for_log,
    redirect_status_text,
    redirect_text_withheld,
)
from meho_backplane.connectors._shared.login_mark import is_login
from meho_backplane.connectors._shared.soap_fault import parse_soap_fault, soap_fault_of
from meho_backplane.connectors._shared.vault_creds import (
    DEFAULT_KV_MOUNT,
    TargetSecretForbiddenError,
)
from meho_backplane.connectors._shared.vcf_auth import (
    AUTH_REASON_MISSING_RIGHT,
    ConnectorAuthError,
)
from meho_backplane.connectors.base import (
    ConnectorOwnMessage,
    ConnectorResourceNotFoundError,
    ConnectorUpstreamError,
)
from meho_backplane.input_refusal import refusal_text
from meho_backplane.operations._left_out import left_out_op
from meho_backplane.operations.deny_reasons import (
    AGENT_NO_GRANT,
    AGENT_STEPS_NOT_DECLARED,
    INSUFFICIENT_ROLE,
    READ_SCOPE_DENIED,
    deny_reason_code,
    is_agent_no_grant,
)
from meho_backplane.operations.failed_call import (
    FailedCall,
    failed_call_capture_var,
    transport_phase,
)
from meho_backplane.operations.uncertain_outcome import (
    LOGIN_ENDED_ADVICE,
    UNCERTAIN_ADVICE,
    UNCERTAIN_OUTCOME,
    request_may_have_reached_vendor,
)
from meho_backplane.redaction.engine import redact
from meho_backplane.redaction.resolver import get_default_policy
from meho_backplane.redaction.secret_fields import scrub_secret_fields_in_text
from meho_backplane.settings import get_settings

if TYPE_CHECKING:
    from meho_backplane.connectors._shared.vault_creds import SecretRefReadError

__all__ = [
    "MESSAGE_SOURCE_KEY",
    "MESSAGE_SOURCE_MEHO",
    "READ_SCOPE_DENIED_CODE",
    "TARGET_NOT_RECORDED_CODE",
    "UPSTREAM_SAID",
    "VAULT_SAID",
    "connector_failure_text",
    "is_redirect_on_change",
    "note_failed_call",
    "redirect_change_may_have_run",
    "result_already_resumed",
    "result_ambiguous_connector",
    "result_ambiguous_target",
    "result_audit_commit_failed",
    "result_awaiting_approval",
    "result_composite_resume_read_not_sent",
    "result_composite_resume_repeats_write",
    "result_composite_resume_state_missing",
    "result_composite_resume_step_outcome_unknown",
    "result_composite_terminal_error",
    "result_connector_auth_failed",
    "result_connector_error",
    "result_connector_http_403",
    "result_connector_http_410",
    "result_connector_http_422",
    "result_connector_not_found",
    "result_connector_package_not_installed",
    "result_connector_probe_refused",
    "result_connector_redirect_on_change",
    "result_connector_tls_verify_failed",
    "result_connector_unsupported",
    "result_connector_vault_forbidden",
    "result_connector_vault_write_forbidden",
    "result_denied",
    "result_handler_unreachable",
    "result_idempotency_key_conflict",
    "result_if_left_out",
    "result_invalid_op_schema",
    "result_invalid_params",
    "result_license_read_off",
    "result_no_connector",
    "result_no_target",
    "result_object_changed_since_approval",
    "result_operation_left_out",
    "result_park_check_refused",
    "result_preview_changed_since_approval",
    "result_probe_pool_busy",
    "result_rate_limited",
    "result_receipt_too_large",
    "result_release_changed_while_waiting",
    "result_resume_params_unavailable",
    "result_target_changed_since_approval",
    "result_target_gone_since_approval",
    "result_target_host_invalid",
    "result_target_invalid_type",
    "result_target_not_recorded",
    "result_target_required",
    "result_unknown_connector",
    "result_unknown_op",
    "result_unqualified_target_version",
    "result_vault_credentials_read_error",
    "result_write_capability_denied",
    "status_code_for_result",
    "unknown_connector_message",
    "wrap_ok_result",
]

#: Cap on the exception-message length recorded in the ``connector_error``
#: extras payload. A misbehaving connector could embed a credential into
#: a stringified exception; 256 chars is enough for an operator to
#: recognise the failure shape while capping the leak surface. The cap
#: is the *second* line of defence -- :func:`_sanitize_free_text` runs
#: the Tier-1 redactor over the text first, so a credential inside the
#: first 256 chars does not ride the envelope in cleartext.
_EXC_MESSAGE_CAP: int = 256

#: Cap on ``extras["upstream_message"]`` and on the faultstring in
#: ``extras["upstream_fault"]`` (#3567). An upstream error body is the
#: vendor's own diagnosis, and a vim fault often puts the useful text past
#: the first 256 chars, so the 256-char :data:`_EXC_MESSAGE_CAP` cut it to
#: a useless fragment. 2 KB fits a full vim faultstring and still bounds a
#: pathological body. Redaction still runs before this cap.
_UPSTREAM_MESSAGE_CAP: int = 2048

#: Fail-closed placeholder when Tier-1 redaction itself is unavailable
#: on the never-raises error path. Returning the raw text instead would
#: reintroduce exactly the passthrough this sanitizer exists to close.
_TEXT_WITHHELD: str = "<diagnostic text withheld: redaction unavailable>"


#: What joins the vendor's text to the end of an ``error`` summary. The
#: dispatcher finds the vendor's part by these markers when it hides the
#: vendor's text of an operation that sends a secret (#4854,
#: :mod:`meho_backplane.operations._vendor_text`).
UPSTREAM_SAID: Final = " Upstream said: "
VAULT_SAID: Final = " Vault said: "

#: ``extras`` key and value that say: the ``exception_message`` is a sentence
#: MEHO or a connector wrote itself (the error type has the
#: :class:`~meho_backplane.connectors.base.ConnectorOwnMessage` mark).
MESSAGE_SOURCE_KEY: Final = "message_source"
MESSAGE_SOURCE_MEHO: Final = "meho"


def _sanitize_free_text(text: str, *, cap: int = _EXC_MESSAGE_CAP) -> str:
    """Tier-1-redact, then length-cap, one free-text diagnostic string.

    Every ``str(exc)`` / upstream-body line a result builder emits
    (``extras["exception_message"]``, ``extras["upstream_message"]``,
    ``extras["detail"]``, and the ``error`` summary tails built from
    them) passes through here before landing in the response/audit
    envelope. Redaction runs **before** the cap: capping first could
    truncate a secret mid-value into a fragment the patterns no longer
    match, leaving cleartext behind.

    The packaged default policy (credential-shaped patterns only -- no
    UUID/IP/FQDN rules, so hosts and IDs stay legible for diagnosis) is
    pinned via :func:`get_default_policy`, deliberately bypassing the
    resolver's override table: an operator-registered shadow-mode or
    narrowed policy must not silently disable redaction on the error
    path. Fail-closed: if redaction itself errors, the text is withheld
    entirely -- this is a never-raises path and an unredacted fallback
    would be the leak.

    *cap* defaults to :data:`_EXC_MESSAGE_CAP`; upstream body text passes
    the larger :data:`_UPSTREAM_MESSAGE_CAP` (#3567).

    The configured secret store address (full address and host) is replaced
    with a fixed mark, so no text of a store error shows where the store is.

    Before the Tier-1 pass, the value of each quoted secret-named pair is
    replaced (``"password": "..."`` in a vendor's JSON error body, #5031):
    the Tier-1 patterns need the name right before the ``:`` and do not see
    it behind a quote.
    """
    try:
        redacted = redact(
            hide_store_address(scrub_secret_fields_in_text(text)), get_default_policy()
        ).redacted
    except Exception:  # fail-closed: never leak, never raise on the error path
        return _TEXT_WITHHELD
    if not isinstance(redacted, str):  # pragma: no cover -- str in, str out
        return _TEXT_WITHHELD
    if len(redacted) > cap:
        return redacted[:cap] + "...<truncated>"
    return redacted


def connector_failure_text(exc: BaseException, *, op_id: str, cap: int = _EXC_MESSAGE_CAP) -> str:
    """Return what an answer may show of a connector's error, and log the store's part.

    The dispatcher's ``connector_error``, the target probe and target
    discovery use this, so a store error reads the same in all three.
    """
    log_store_error(exc, op_id=op_id)
    return _sanitize_free_text(text_without_store_detail(exc), cap=cap)


def result_unknown_op(
    op_id: str,
    known_op_count: int,
    duration_ms: float,
    *,
    connector_id: str | None = None,
    connectors_with_op: list[str] | None = None,
) -> OperationResult:
    """Descriptor lookup miss for *(product, version, impl_id, op_id)*.

    The dispatcher and the preview path pass *connector_id* and
    *connectors_with_op* (#4031). The message then tells the caller where
    to go next: the other connectors that have this op, or
    ``search_operations`` on the named connector when no other connector
    has it. ``extras.connectors_with_op`` carries the same ids for
    callers that parse the envelope. The typed-connector ``execute``
    shims pass neither and keep the short ``unknown_op: <op_id>`` form.
    """
    extras: dict[str, Any] = {"error_code": "unknown_op", "known_op_count": known_op_count}
    if connector_id is None:
        return OperationResult(
            status="error",
            op_id=op_id,
            error=f"unknown_op: {op_id}",
            duration_ms=duration_ms,
            extras=extras,
        )
    found = connectors_with_op or []
    extras["connectors_with_op"] = found
    error = (
        f"unknown_op: no operation {op_id!r} for connector {connector_id!r} "
        f"({known_op_count} known op(s) for the connector)."
    )
    if found:
        names = ", ".join(found)
        error += (
            f" This operation exists on connector(s) {names}. "
            "Call it with one of those connector ids."
        )
    else:
        error += f" Use search_operations on connector {connector_id!r} to find the right op_id."
    return OperationResult(
        status="error",
        op_id=op_id,
        error=error,
        duration_ms=duration_ms,
        extras=extras,
    )


def unknown_connector_message(connector_id: str, did_you_mean: list[str]) -> str:
    """Return the text of every unknown-connector error (#4136).

    Names the close ids from
    :func:`~meho_backplane.operations._lookup.close_connector_ids` when
    there are any, so the caller can fix the call at once. With none, it
    points at ``meho_connector_list``.
    """
    text = (
        f"unknown connector_id {connector_id!r}. Expected <impl_id>-<version> "
        "(e.g. 'k8s-1.x', 'vault-1.x')."
    )
    if did_you_mean:
        return f"{text} Did you mean: {', '.join(did_you_mean)}?"
    return f"{text} Call `meho_connector_list` to see the ids."


def result_unknown_connector(
    connector_id: str,
    op_id: str,
    duration_ms: float,
    *,
    did_you_mean: list[str] | None = None,
) -> OperationResult:
    """The *connector_id* matches no connector the caller can see (#4031).

    Same meaning as the ``unknown_connector`` answer of
    ``list_operation_groups`` / ``search_operations``: no operation rows
    and no registered connector class for the parsed id. Before #4031 this
    case surfaced as ``unknown_op`` with ``known_op_count: 0``, which
    hid that the connector id itself was wrong. *did_you_mean* is the
    list of close ids (#4136), also in ``extras.did_you_mean``.
    """
    found = did_you_mean or []
    return OperationResult(
        status="error",
        op_id=op_id,
        error=f"unknown_connector: {unknown_connector_message(connector_id, found)}",
        duration_ms=duration_ms,
        extras={
            "error_code": "unknown_connector",
            "connector_id": connector_id,
            "did_you_mean": found,
        },
    )


def result_connector_package_not_installed(
    op_id: str, connector_id: str, package: str, duration_ms: float
) -> OperationResult:
    """The op belongs to a connector package that is not installed (#5037).

    The row stays in the database, hidden from discovery, so it and the
    operator's settings on it come back when the package is installed
    again.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"connector_package_not_installed: operation {op_id!r} of connector "
            f"{connector_id!r} comes from the connector package {package!r}, which is "
            "not installed in this MEHO. Install the package (build the image with it) "
            "to use the operation again."
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "connector_package_not_installed",
            "connector_id": connector_id,
            "package": package,
        },
    )


def result_operation_left_out(
    op_id: str, connector_id: str, package: str | None, duration_ms: float
) -> OperationResult:
    """Registration left the op out at the start: a mark in its code is not allowed.

    MEHO wrote and deleted nothing for the op, so a row an earlier start
    stored stays, hidden, with the operator's settings on it. A later
    start without the fault uses it again.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"operation_left_out: operation {op_id!r} of connector {connector_id!r} was "
            "left out at the start: a mark in its code is not allowed. The MEHO log "
            "line 'operation_left_out' names the reason. A fix of the connector code "
            "brings the operation back at the next start."
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "operation_left_out",
            "connector_id": connector_id,
            "package": package,
        },
    )


def result_if_left_out(
    *, product: str, version: str, impl_id: str, op_id: str, duration_ms: float
) -> OperationResult | None:
    """The ``operation_left_out`` answer when registration left *op_id* out, else ``None``.

    For a path that finds no visible row to run: the connector shims call
    it the way the dispatcher's miss answer does
    (:mod:`meho_backplane.operations._op_miss`).
    """
    left_out = left_out_op(product=product, version=version, impl_id=impl_id, op_id=op_id)
    if left_out is None:
        return None
    return result_operation_left_out(
        op_id, f"{impl_id}-{version}", left_out.owner_package, duration_ms
    )


#: Most ``validation_errors`` entries one ``invalid_params`` envelope carries
#: (#3669). A params object that breaks many rules would otherwise grow the
#: response and audit envelope without bound; the rest is counted in
#: ``extras["validation_errors_suppressed"]``.
_MAX_VALIDATION_ERRORS: int = 10


def result_invalid_params(
    op_id: str,
    validation_errors: list[dict[str, Any]],
    duration_ms: float,
) -> OperationResult:
    """JSON Schema validation against ``parameter_schema`` failed.

    The ``error`` summary counts every violation. ``extras`` keeps the
    first :data:`_MAX_VALIDATION_ERRORS` entries and records how many were
    left out in ``validation_errors_suppressed`` (``0`` when none were).
    """
    total = len(validation_errors)
    suppressed = max(0, total - _MAX_VALIDATION_ERRORS)
    summary = f"invalid_params: {total} validation error(s)"
    if suppressed:
        summary += f"; showing the first {_MAX_VALIDATION_ERRORS}"
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras={
            "error_code": "invalid_params",
            "validation_errors": validation_errors[:_MAX_VALIDATION_ERRORS],
            "validation_errors_suppressed": suppressed,
        },
    )


def result_invalid_op_schema(
    op_id: str,
    missing_ref: str,
    duration_ms: float,
) -> OperationResult:
    """The stored ``parameter_schema`` is self-broken -- a ``$ref`` resolves nowhere.

    #3095. Raised-shape sibling of :func:`result_invalid_params` with the
    blame inverted: ``invalid_params`` means the *caller's* params failed
    a sound schema; ``invalid_op_schema`` means the *descriptor's* schema
    could never validate any input (a nested ``$ref`` was stored without
    its component -- pre-#3095 ingest, or a hand-registered typed op with
    a dangling ref). Before #3095 this crashed dispatch with an unhandled
    ``PointerToNowhere`` -> HTTP 500, indistinguishable from an outage.

    ``extras`` carries ``missing_ref`` (the ``$ref`` spelling the spec
    author would recognise) and ``remediation``: re-ingesting the
    connector's spec rebuilds the descriptor with the component bundle,
    which is the durable fix for rows written by older ingests.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"invalid_op_schema: stored parameter_schema for {op_id!r} contains "
            f"an unresolvable $ref ({missing_ref}); the op cannot validate any "
            f"params until its descriptor is repaired"
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "invalid_op_schema",
            "missing_ref": missing_ref,
            "remediation": (
                "re-ingest the connector's spec (ingestion bundles referenced "
                "component schemas transitively since #3095); if the ref names "
                "a component the vendor spec never defines, fix the spec"
            ),
        },
    )


def result_target_required(op_id: str, duration_ms: float) -> OperationResult:
    """Op needs a ``target`` but the caller supplied none.

    G0.20-T6 (#1506). A typed/composite op whose handler is a
    connector-bound method (self-first) can only run against a resolved
    connector instance, which the dispatcher reaches *through* the
    ``target``. Invoking it with ``target=None`` is an omitted-argument
    usage error: the dispatcher catches it at connector-resolution time
    (:func:`~meho_backplane.operations.dispatcher._resolve_connector_instance`)
    and returns this structured ``target_required`` rather than letting
    the handler proceed unbound and trip the deliberate self-guard
    :exc:`RuntimeError` in
    :func:`~meho_backplane.operations._branches.dispatch_typed` (which
    stayed a loud internal signal for genuine instance-cache faults).
    ``dispatch`` and ``preview_dispatch`` also return it up front for
    any op that needs a target (``descriptor_requires_target``, which
    covers every ``ingested`` op) when none was given (#4139).

    Invalid-params-style shape — ``status="error"``, ``error`` naming
    the missing target, ``error_code`` in ``extras`` — so
    callers that already branch on ``result.extras["error_code"]`` for
    ``invalid_params`` extend the same pattern. The message names
    ``list_targets`` so a model knows where a target name comes from
    (#4139). The op id rides in ``extras`` so an agent can name the op it
    must re-call with a target.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            "target_required: this operation needs a target; "
            "call list_targets and pass a target name"
        ),
        duration_ms=duration_ms,
        extras={"error_code": "target_required", "op_id": op_id},
    )


def result_license_read_off(op_id: str, duration_ms: float) -> OperationResult:
    """An ingested read of licence keys; MEHO keeps it off.

    The answer of such a read carries the product's licence keys unmasked,
    and the ingest would give it the ``safe`` level of its HTTP method. So
    ``call_operation`` and ``preview_operation`` refuse it before the
    catalog guard, the policy gate and any vendor call, also when an
    operator turned the row on by hand (see
    :mod:`meho_backplane.operations.license_reads`). The message names the
    way to read licences: the connector's hand-written licence read, which
    shows each key masked. Same envelope as ``target_required``. A refused
    call writes one ``policy_decision`` audit row with the op id and this
    code (#5791, :mod:`meho_backplane.operations._license_refusal`); a
    refused preview writes none.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            "license_read_off: MEHO keeps this ingested read off because its "
            "answer carries licence keys; use the connector's hand-written "
            "licence read, which shows each key masked"
        ),
        duration_ms=duration_ms,
        extras={"error_code": "license_read_off", "op_id": op_id},
    )


def result_no_target(
    op_id: str,
    query: str,
    matches: list[dict[str, Any]],
    duration_ms: float,
) -> OperationResult:
    """A supplied ``target`` name resolved to no live target in the tenant (#136).

    Target **resolution** is a domain outcome, not a transport fault: a valid
    request naming a target that doesn't exist should ride the dispatcher
    envelope (``status="error"`` + ``extras.error_code``), the same as
    ``target_required`` / ``invalid_params`` / ``unknown_op`` — so a
    ``/operations/call`` (and ``/preview``) consumer switches on a single
    ``extras.error_code`` for every target-resolution failure instead of
    parsing a 404 body. (The meta-tool layer catches
    :exc:`~meho_backplane.targets.resolver.TargetNotFoundError` and returns
    this rather than letting the HTTP-layer 404 escape.) A genuinely malformed
    ``target`` (wrong JSON type) rides the envelope too, as
    :func:`result_target_invalid_type` (#2110 closed the last 422 boundary).

    ``extras`` carries the near-miss ``matches`` (up to 5 candidate names) and
    the ``query`` verbatim from the resolver's 404 detail, so the envelope is
    information-equivalent to the old ``404 {error, query, matches}`` body.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=f"no_target: no target matches {query!r} in the tenant",
        duration_ms=duration_ms,
        extras={
            "error_code": "no_target",
            "op_id": op_id,
            "query": query,
            "matches": matches,
        },
    )


def result_target_host_invalid(op_id: str) -> OperationResult:
    """The per-call ``fqdn`` of a ``target`` is not a plain host name.

    The rule is :data:`~meho_backplane.targets.host_name.TARGET_HOST_RULE`.
    Nothing runs, and the answer does not repeat the value.
    """
    from meho_backplane.targets.host_name import TARGET_HOST_INVALID, TARGET_HOST_RULE

    reason = f"{TARGET_HOST_RULE}. The operation did not run."
    return OperationResult(
        status="error",
        op_id=op_id,
        error=f"{TARGET_HOST_INVALID}: {reason}",
        duration_ms=0.0,
        extras={"error_code": TARGET_HOST_INVALID, "reason": reason},
    )


def result_target_invalid_type(
    op_id: str,
    received_type: str,
    duration_ms: float,
) -> OperationResult:
    """A supplied ``target`` is not a string, an object, or ``null`` (#2110).

    The last target-failure mode to join the envelope. #136 moved the
    resolution failures (``target_required`` / ``no_target`` /
    ``ambiguous_target``) into the envelope but deliberately left a
    wrong-JSON-typed ``target`` (e.g. ``target: 12345``) as a request-schema
    422 from the Pydantic body model. Issue #2110's recorded decision
    (Option A, 2026-07-06) supersedes that boundary: **every** target-failure
    mode returns HTTP 200 + this envelope, so a consumer's error handling is
    one switch on ``extras.error_code`` with no 422 ``detail[]`` array left to
    special-case. The body models keep the documented ``string | object |
    null`` schema for codegen (see ``_TargetArg`` in
    :mod:`meho_backplane.operations.meta_tools`) while accepting any JSON
    value at runtime; :func:`~meho_backplane.operations.meta_tools._normalize_target_arg`
    classifies the wrong-typed value and this builder shapes the envelope.

    ``extras`` carries the JSON-type name of the offending value
    (``received_type``: ``"integer"`` / ``"boolean"`` / ``"array"`` / ...) so
    an agent can name what it sent without re-parsing the human text.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"target_invalid_type: target must be a string name, an object "
            f"with a 'name' field, or null; got {received_type}"
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "target_invalid_type",
            "op_id": op_id,
            "received_type": received_type,
        },
    )


def result_ambiguous_target(
    op_id: str,
    query: str,
    matches: list[dict[str, Any]],
    duration_ms: float,
) -> OperationResult:
    """A supplied ``target`` name matched more than one live target (#136).

    The other arm of the target-**resolution** contract alongside
    :func:`result_no_target`: an alias collision (or a repaired unique-index
    violation) makes a name ambiguous. Like every resolution outcome it rides
    the dispatcher envelope (``status="error"`` + ``extras.error_code``) rather
    than escaping as the resolver's HTTP 409 — so a ``/operations/call`` (and
    ``/preview``) consumer's single ``extras.error_code`` switch covers *every*
    resolution failure, with no 409 exception to special-case. ``extras``
    carries the colliding ``matches`` + ``query`` verbatim from the resolver's
    409 detail, information-equivalent to the old body.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=f"ambiguous_target: {query!r} matches more than one target in the tenant",
        duration_ms=duration_ms,
        extras={
            "error_code": "ambiguous_target",
            "op_id": op_id,
            "query": query,
            "matches": matches,
        },
    )


def result_no_connector(
    op_id: str,
    product: str,
    version: str | None,
    duration_ms: float,
    exception_message: str | None = None,
    hint: str | None = None,
) -> OperationResult:
    """Resolver miss -- no registered impl for *(product, version)*.

    ``product`` / ``version`` name the **failing input** the resolver
    rejected -- i.e. the *target's* registered product and the version
    the resolver read off it (which may be ``None`` when the target
    carries no fingerprint or operator-asserted version), **not** the
    ``connector_id`` the caller passed. The dispatcher's connector_id
    already resolved a valid descriptor before this builder is reached
    (else ``result_unknown_op`` fires), so echoing it here would blame
    the wrong input (evoila/meho#2701).

    ``exception_message`` (added by G0.14-T1 #1142) carries the
    :exc:`~meho_backplane.connectors.NoMatchingConnector` exception text
    so the operator-facing surface can show the diagnostic detail the
    resolver computed (``target.product`` value, the absence of a
    matching v1/v2 entry, etc.) rather than a bare summary. The field
    lands under ``extras["exception_message"]`` matching the
    ``connector_error`` shape so the structured-error consumer can read
    a uniform key across the two diagnostic codes.

    The argument is optional for backward compatibility with call sites
    that pre-date the resolver-helper unification — they pass through
    the bare ``(product, version)`` form and ``extras`` omits the field.

    ``hint`` is a fixed sentence that names the fix for a known cause. It
    is added to the error text and to ``extras["hint"]``.
    """
    extras: dict[str, Any] = {
        "error_code": "no_connector",
        "product": product,
        "version": version,
    }
    if exception_message is not None:
        extras["exception_message"] = _sanitize_free_text(exception_message)
    error = f"no_connector: no implementation for product={product!r} version={version!r}"
    if hint is not None:
        extras["hint"] = hint
        error = f"{error}; {hint}"
    return OperationResult(
        status="error",
        op_id=op_id,
        error=error,
        duration_ms=duration_ms,
        extras=extras,
    )


def result_unqualified_target_version(
    op_id: str,
    *,
    reason: str,
    target_product: str | None,
    target_version: str | None,
    duration_ms: float,
) -> OperationResult:
    """A connector-owned catalog guard rejected the target before policy."""
    return OperationResult(
        status="error",
        op_id=op_id,
        error=f"unqualified_target_version: {reason}",
        duration_ms=duration_ms,
        extras={
            "error_code": "unqualified_target_version",
            "reason": reason,
            "target_product": target_product,
            "target_version": target_version,
        },
    )


def result_ambiguous_connector(
    op_id: str,
    product: str,
    version: str,
    exception_message: str,
    duration_ms: float,
) -> OperationResult:
    """Resolver tie-break ladder couldn't pick a single connector.

    G0.14-T1 (#1142). The resolver raises
    :exc:`~meho_backplane.connectors.AmbiguousConnectorResolution` when
    two or more connectors remain after every step of the tie-break
    ladder (specificity → operator preference → priority). The exception
    message *already* carries the diagnostic shape an operator needs:
    the target's ``(product, version)``, the candidate list, and the
    remediation step ("set ``target.preferred_impl_id`` to one of
    them"). This builder preserves that message verbatim under
    ``extras["exception_message"]`` so the structured-error envelope
    on ``/operations/call`` (and any other dispatcher consumer) surfaces
    it without a paraphrase.

    Mirrors :func:`result_no_connector`'s shape — ``status="error"``,
    ``error="<code>: <human-readable>"``, full diagnostic detail in
    ``extras`` — so callers that already string-match
    ``error.startswith("no_connector:")`` can extend the same pattern
    to ``"ambiguous_connector:"`` without re-shaping their consumer.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"ambiguous_connector: resolution ambiguous for "
            f"product={product!r} version={version!r}; "
            f"set target.preferred_impl_id to one of the candidates"
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "ambiguous_connector",
            "product": product,
            "version": version,
            "exception_message": _sanitize_free_text(exception_message),
        },
    )


def result_handler_unreachable(
    op_id: str, handler_ref: str, exc: BaseException, duration_ms: float
) -> OperationResult:
    """``importlib`` couldn't resolve ``handler_ref`` to a callable."""
    return OperationResult(
        status="error",
        op_id=op_id,
        error=f"handler_unreachable: {handler_ref}",
        duration_ms=duration_ms,
        extras={
            "error_code": "handler_unreachable",
            "handler_ref": handler_ref,
            "exception_class": type(exc).__name__,
        },
    )


#: Stable error code for a service-principal read refused by its read
#: scope (#4992). The policy gate starts the deny reason with this code
#: and a colon; :func:`result_denied` then reports it as ``error_code``.
READ_SCOPE_DENIED_CODE: Final[str] = READ_SCOPE_DENIED


def result_denied(
    op_id: str, reason: str, duration_ms: float, *, reason_code: str | None = None
) -> OperationResult:
    """Policy gate denied the call.

    Returned when the effective verdict is
    :attr:`~meho_backplane.db.models.PermissionVerdict.DENY` — either
    because the op is ``dangerous`` and no explicit grant overrides it,
    or because an explicit ``deny`` row was found, or because the
    principal's role ceiling forced the verdict to ``deny`` (for an
    agent principal), or because a service principal's read scope does
    not cover the call's target (#4992).

    The ``reason`` string is agent-readable: it names the verdict
    source and any ceilings that were applied so an agent can diagnose
    the refusal without human intervention. ``error_code`` is ``denied``,
    or :data:`READ_SCOPE_DENIED_CODE` when the reason starts with that
    code (the gate's stable marker for a read-scope refusal), or
    ``agent_no_grant`` when an agent has no grant (#6189), or
    ``agent_steps_not_declared`` when an agent calls a multi-step operation
    whose steps are not declared (#6298), or
    ``insufficient_role`` when a caller with the Reader role asks for a
    change.

    ``reason_code`` says which rule refused the call
    (:mod:`~meho_backplane.operations.deny_reasons`). When the caller does
    not give one, it is worked out from *reason*. The dispatcher stores the
    extras on the audit row of the refusal, so the row keeps the code and
    the text too.
    """
    error_code = "denied"
    if reason.startswith(f"{READ_SCOPE_DENIED_CODE}:"):
        error_code = READ_SCOPE_DENIED_CODE
    elif is_agent_no_grant(reason):
        error_code = AGENT_NO_GRANT
    elif reason.startswith(f"{AGENT_STEPS_NOT_DECLARED}:"):
        error_code = AGENT_STEPS_NOT_DECLARED
    elif reason.startswith(f"{INSUFFICIENT_ROLE}:"):
        error_code = INSUFFICIENT_ROLE
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"denied: {reason}",
        duration_ms=duration_ms,
        extras={
            "error_code": error_code,
            "reason_code": reason_code or deny_reason_code(reason),
            "reason": reason,
        },
    )


def result_rate_limited(
    op_id: str,
    *,
    kind: str,
    limit: int,
    retry_after_seconds: int,
    duration_ms: float,
) -> OperationResult:
    """Dispatch rejected by a per-principal / per-tenant limit (#3500).

    Returned before the op executes when the caller is over its
    per-minute dispatch rate limit (``kind='rate'``) or its concurrent-op
    cap (``kind='concurrency'``). No vendor traffic occurs; the rejection
    is audited synchronously with ``result_status='rate_limited'``.

    The structured envelope carries ``retry_after_seconds`` so an agent
    can back off intelligently, and ``status_code_for_result`` maps the
    status to a synthetic ``429`` on the audit row. The status is a
    distinct ``rate_limited`` (not ``denied``/``error``) so consumers and
    the audit ledger can tell an abuse-control rejection from a policy
    denial or a connector error.
    """
    if kind == "rate":
        reason = f"rate limit exceeded: {limit} dispatches per minute for this principal"
    else:
        reason = f"concurrent-op cap exceeded: {limit} in-flight dispatches for this principal"
    return OperationResult(
        status="rate_limited",
        op_id=op_id,
        error=f"rate_limited: {reason}; retry after {retry_after_seconds}s",
        duration_ms=duration_ms,
        extras={
            "error_code": "rate_limited",
            "kind": kind,
            "limit": limit,
            "retry_after_seconds": retry_after_seconds,
            "reason": reason,
        },
    )


def result_receipt_too_large(
    op_id: str, receipt_bytes: int, max_bytes: int, duration_ms: float
) -> OperationResult:
    """The receipt of a completed run could not be delivered, so the call is refused.

    #3641. A completed ``call_operation`` must always deliver its receipt
    (``status``, ``op_id``, ``audit_id``, ``delivery`` and the remediation
    text) inside ``RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES``. The receipt
    grows with the ``op_id``, so an unusually long one (or one with many
    non-ASCII characters, which the text block escapes twice) can push it
    over the ceiling. ``refuse_undeliverable_receipt`` in
    :mod:`meho_backplane.operations.delivery_budget` measures the widest
    receipt for the ``op_id`` before dispatch and returns this envelope
    instead of running the operation. Nothing ran, so the caller may call
    again once the ``op_id`` or the ceiling changes.

    The ``op_id`` is not repeated in the message: it already rides the
    envelope's ``op_id`` field, and repeating a very long id would only
    make the refusal larger.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"receipt_too_large: the receipt for this op_id ({len(op_id)} characters) "
            f"would take {receipt_bytes} bytes on the wire; the delivery limit is "
            f"{max_bytes} bytes. The operation did not run. Check the op_id with "
            "search_operations. If it is correct, an operator must raise "
            "RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES. See docs/codebase/mcp.md, "
            '"Response wire ceiling".'
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "receipt_too_large",
            "receipt_bytes": receipt_bytes,
            "delivery_max_bytes": max_bytes,
            "remediation": (
                "The operation did not run, so it is safe to call again. Check the "
                "op_id with search_operations; if it is correct, an operator must "
                "raise RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES."
            ),
        },
    )


def result_audit_commit_failed(
    op_id: str,
    duration_ms: float,
    *,
    approval_request_id: str | None = None,
    not_started: bool = False,
) -> OperationResult:
    """The handler finished, but its audit record could not be saved.

    An operation does not return success unless its audit row commits
    (CLAUDE.md postulate 7 / v0.1-spec §6). This applies to every completed
    handler: safe reads, writes, and approved runs, and to a multi-step
    operation that stopped because a step waits for approval or was denied
    (#4275). When the commit fails after the handler returned, MEHO cannot
    prove what happened, so:

    * ``status`` is ``error``, but the error is not a connector error -- the
      connector call itself worked.
    * ``extras.execution_outcome`` is ``uncertain``: the vendor may already
      hold the change.
    * ``extras.retry`` is ``False``: running it again could repeat a change.
    * ``audit_id`` stays ``None``: there is no committed record to point at.

    *approval_request_id* is set when the run stopped because a step waits
    for approval. That request was saved before the row and still waits, so
    the caller keeps its id under ``extras.approval_request_id``.

    *not_started* is set for a refusal that ran nothing, such as a refused
    ``reveal_secret`` call: the refusal leaves only after its audit row is
    saved. Then ``extras.execution_outcome`` is ``not_started`` and
    ``extras.retry`` is ``True``, and the answer says the operation did not
    run. It has no refusal text.
    """
    if not_started:
        text = (
            "MEHO could not save the audit record of this call. "
            "The operation did not run. It is safe to send the call once more."
        )
        return OperationResult(
            status="error",
            op_id=op_id,
            error=f"audit_commit_failed: {text}",
            duration_ms=duration_ms,
            extras={
                "error_code": "audit_commit_failed",
                "execution_outcome": "not_started",
                "retry": True,
                "remediation": text,
            },
        )
    remediation = (
        "The operation may have changed the target. Do not run it again. "
        "Check the target's current state, and ask an operator to check "
        "the audit database."
    )
    extras: dict[str, Any] = {
        "error_code": "audit_commit_failed",
        "execution_outcome": "uncertain",
        "retry": False,
    }
    if approval_request_id is not None:
        extras["approval_request_id"] = approval_request_id
        remediation += (
            f" A step of this run waits for approval (request {approval_request_id}); "
            "that request is saved. Check the approval queue before you do anything else."
        )
    extras["remediation"] = remediation
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            "audit_commit_failed: the operation ran, but MEHO could not save its "
            "audit record. Do not run it again."
        ),
        duration_ms=duration_ms,
        extras=extras,
    )


def result_audit_row_invalid(
    op_id: str,
    field: str,
    reason: str,
    duration_ms: float,
) -> OperationResult:
    """The audit row of this call could not be stored, so the call was not sent.

    MEHO checks the values of the audit row before it sends a call to the
    target (:func:`~meho_backplane.operations.audit_row_precheck.audit_row_problem`).
    When one value can never be stored, the call is refused here: nothing
    went to the target and no approval request was made. *field* names the
    value, never its content. Compare ``audit_commit_failed``: there the call
    ran and the outcome is unknown.
    """
    remediation = f"Nothing was sent to the target. Fix the value of {field} and call again."
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"audit_row_invalid: the audit record of this call could not be saved "
            f"because {field} {reason}. The operation did not run."
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "audit_row_invalid",
            "field": field,
            "reason": reason,
            "execution_outcome": "not_started",
            "remediation": remediation,
        },
    )


def result_composite_resume_step_outcome_unknown(
    *,
    composite_op_id: str,
    step_op_id: str,
    duration_ms: float,
    waiting_op_id: str | None = None,
) -> OperationResult:
    """Stop of a composite's run after an approval at a step whose end is not known.

    Returned when the run after an approval reaches a step that the earlier
    run started but MEHO has no stored end or result for
    (:mod:`~meho_backplane.operations.composite_steps`): a step checked only
    by :func:`~meho_backplane.operations.composite.enforce_subop_policy`,
    whose own call MEHO does not see, a step that raised, or a step whose
    result could not be kept. MEHO does not know if the step's change
    happened, so it does not send it again and the run stops here.

    With *waiting_op_id*, the step *waiting_op_id* was about to wait for
    approval while the step *step_op_id* of the same run has no stored end.
    The run after that approval could only stop at *step_op_id*, so MEHO asks
    no person and stops at once.
    """
    if waiting_op_id is None:
        error = (
            f"composite_resume_step_outcome_unknown: the run of {composite_op_id!r} after "
            f"the approval reached the step {step_op_id!r}, which the earlier run started; "
            "MEHO has no stored end for it, so it did not send it again and the run stopped"
        )
    else:
        error = (
            f"composite_resume_step_outcome_unknown: the step {waiting_op_id!r} of "
            f"{composite_op_id!r} needs approval, but MEHO has no stored end for the earlier "
            f"step {step_op_id!r}; the run after an approval would stop there, so MEHO asked "
            "for no approval and the run stopped"
        )
    return OperationResult(
        status="error",
        op_id=composite_op_id,
        error=error,
        duration_ms=duration_ms,
        extras={
            "error_code": "composite_resume_step_outcome_unknown",
            "composite_op_id": composite_op_id,
            "blocked_op_id": step_op_id,
            "execution_outcome": "uncertain",
            "retry": False,
            "remediation": (
                f"Check on the target whether the step {step_op_id!r} made its change, "
                "then finish the work by hand or start a new run."
            ),
        },
    )


def result_composite_resume_read_not_sent(
    *,
    composite_op_id: str,
    step_op_id: str,
    duration_ms: float,
    waiting_op_id: str | None = None,
) -> OperationResult:
    """Stop of a composite's run at a step that reads a credential.

    A run after an approval sends a credential read of the earlier run again
    only when the read is on the short list of reads that change nothing and
    its policy lets it go ahead with no person
    (:mod:`~meho_backplane.operations.composite_steps`). Returned when the
    read is not on that list, when its policy now says something else (it
    must wait, or it is denied), or when a person approved the read in the
    earlier run. MEHO does not send the read, and the run stops here.

    With *waiting_op_id*, the step *waiting_op_id* was about to wait for
    approval after such a read *step_op_id*. The run after that approval
    would stop at the read, so MEHO asks no person and stops at once.
    """
    if waiting_op_id is None:
        error = (
            f"composite_resume_read_not_sent: the run of {composite_op_id!r} after the "
            f"approval reached the step {step_op_id!r}, which reads a credential; MEHO sends "
            "such a read again only when it changes nothing and its policy lets it go ahead "
            "with no person, so it did not send it and the run stopped"
        )
    else:
        error = (
            f"composite_resume_read_not_sent: the step {waiting_op_id!r} of "
            f"{composite_op_id!r} needs approval, but the earlier step {step_op_id!r} reads a "
            "credential that the run after an approval would not send again (a person "
            "approved it, or it may change something), so MEHO asked for no approval and "
            "the run stopped"
        )
    return OperationResult(
        status="error",
        op_id=composite_op_id,
        error=error,
        duration_ms=duration_ms,
        extras={
            "error_code": "composite_resume_read_not_sent",
            "composite_op_id": composite_op_id,
            "blocked_op_id": step_op_id,
            "retry": False,
            "remediation": (
                f"Check what the steps before {step_op_id!r} changed, then start a new run "
                f"of {composite_op_id!r} or finish the work by hand."
            ),
        },
    )


def result_composite_resume_state_missing(*, op_id: str, duration_ms: float) -> OperationResult:
    """Refusal of a sub-op marked ``after_main_effect`` that saved no resume state (#4217).

    Returned by
    :func:`~meho_backplane.operations.composite.enforce_subop_policy`. Such a
    step tells the seam that its resume continues at this step, but without
    saved state the composite can only start again from the beginning and
    repeat its earlier writes. This is a bug in the composite, so the write
    does not run and does not wait for approval.
    """
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"composite_resume_state_missing: sub-op {op_id!r} is marked "
            "after_main_effect but saved no resume state; it did not run and does "
            "not wait for approval, because an approval could repeat earlier writes"
        ),
        duration_ms=duration_ms,
        extras={"error_code": "composite_resume_state_missing", "blocked_op_id": op_id},
    )


def result_composite_resume_repeats_write(
    *,
    composite_op_id: str,
    approved_op_id: str,
    blocked_op_id: str,
    duration_ms: float,
) -> OperationResult:
    """Refusal of an earlier step during a resume that must skip it.

    Returned while a composite's run after an approval has not reached the
    approved step yet. Every step before it is a step the earlier run did:
    it comes back from the stored steps
    (:mod:`~meho_backplane.operations.composite_steps`). A governed step
    that is not among them, and is not itself ``after_main_effect``, is not
    one the approver's run may add, so it is refused before it runs,
    whatever the policy verdict. A ``dispatch_child`` step is refused the
    same way, except while the approved step is ``after_main_effect``: such
    a composite continues at that step on its own.
    """
    return OperationResult(
        status="error",
        op_id=composite_op_id,
        error=(
            f"composite_resume_repeats_write: resuming composite {composite_op_id!r} "
            f"for the approved step {approved_op_id!r} reached the earlier step "
            f"{blocked_op_id!r}, which is not a stored step of the earlier run; it did not run"
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "composite_resume_repeats_write",
            "composite_op_id": composite_op_id,
            "approved_op_id": approved_op_id,
            "blocked_op_id": blocked_op_id,
        },
    )


def result_announce_required(op_id: str, remediation: str, duration_ms: float) -> OperationResult:
    """Opt-in announce gate rejected the call before execution (#3133).

    Returned when a tenant has enabled the announce gate
    (:mod:`meho_backplane.broadcast.announce_gate`) and a caller that is
    not a person dispatched a write-class op of ``caution`` safety or higher without an
    active announce claim covering it. A person never gets it (#3762).
    This is a policy rejection, **not** a NEEDS_APPROVAL path -- there is
    no durable approval row and no four-eyes queue; the caller
    self-remediates by announcing intent and retrying.

    The ``remediation`` string is agent-readable and names
    ``meho_broadcast_announce`` so an agent can resolve the refusal
    without human intervention. ``status`` is ``"denied"`` -- the same
    envelope shape as :func:`result_denied` -- with a distinct
    ``error_code`` so a caller can tell an announce-gate rejection from a
    policy-gate denial.
    """
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"denied: {remediation}",
        duration_ms=duration_ms,
        extras={"error_code": "announce_required", "remediation": remediation},
    )


def result_preview_binding_required(op_id: str, reason: str, duration_ms: float) -> OperationResult:
    """Destructive-tier park refused: no bindable preview was presented (#3197).

    Decision requirement 2. A ``destructive`` op refuses to park unless a
    ``preview_operation`` of the identical ``(connector_id, op_id, target,
    params)`` was executed and its ``preview_hash`` is presented on the
    call. Returned when the caller presented no hash, or the op's preview
    is not resolvable (so there is no literal effect to bind). Fail-closed:
    the op is neither executed nor parked. ``status`` is ``"denied"`` with a
    distinct ``error_code`` so an agent can tell this from a policy denial
    and self-remediate by previewing first.
    """
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"denied: {reason}",
        duration_ms=duration_ms,
        extras={"error_code": "preview_binding_required", "reason": reason},
    )


def result_park_check_refused(op_id: str, reason: str, duration_ms: float) -> OperationResult:
    """The op's check before the wait for approval refused the call.

    The op needs approval, and its registered check
    (:func:`~meho_backplane.operations._preview.run_park_check`) found a
    param that must not be stored in an approval request, for example a
    secret given as a plain value. MEHO stores no approval request and
    sends nothing to the vendor; the caller fixes the call and sends it
    again. Preview returns the same text. ``status`` is ``"denied"`` with a
    distinct ``error_code``. *reason* comes from the check and can name an
    exception class, so it goes through :func:`_sanitize_free_text`.
    """
    reason = _sanitize_free_text(reason)
    stop = "" if reason.endswith(".") else "."
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=(
            f"denied: {reason}{stop} MEHO does not store this call for approval; "
            "fix the call and send it again"
        ),
        duration_ms=duration_ms,
        extras={"error_code": "refused_before_approval", "reason": reason},
    )


def result_preview_hash_mismatch(op_id: str, duration_ms: float) -> OperationResult:
    """Destructive-tier park refused: presented preview hash did not match (#3197).

    Decision requirement 2, the tamper-evidence half. The dispatcher
    recomputed the authoritative preview hash for the exact
    ``(connector_id, op_id, target, params)`` being dispatched and it did
    not equal the caller-presented ``preview_hash`` — the params were
    swapped between preview and call, or a stale / forged hash was
    supplied. Fail-closed: neither executed nor parked.
    """
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=(
            "denied: preview_hash does not match the resolved request; the "
            "previewed and dispatched (connector_id, op_id, target, params) "
            "must be identical — re-run preview_operation and present its hash"
        ),
        duration_ms=duration_ms,
        extras={"error_code": "preview_hash_mismatch"},
    )


def result_blast_radius_required(op_id: str, reason: str, duration_ms: float) -> OperationResult:
    """Destructive-tier park refused: no blast-radius statement on the payload (#3197).

    Decision requirement 3. A ``destructive`` op cannot park with only the
    identifier-only default: its ``proposed_effect`` must carry a
    blast-radius block (object identity, enumerated child objects,
    irreversibility class) so the reviewer reads what dies *in the queue*.
    Returned when that block is absent or malformed. Fail-closed: the op is
    neither executed nor parked. ``reason`` names the missing field so the
    connector author can populate the op's preview builder.

    ``reason`` can carry a preview builder's exception text (a builder raises
    on purpose to refuse a delete, #3944), so it goes through
    :func:`_sanitize_free_text` like every other ``str(exc)`` a result
    builder emits.
    """
    reason = _sanitize_free_text(reason)
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"denied: destructive op requires a blast-radius statement — {reason}",
        duration_ms=duration_ms,
        extras={"error_code": "blast_radius_required", "reason": reason},
    )


def result_awaiting_approval(
    op_id: str,
    approval_request_id: uuid.UUID,
    duration_ms: float,
    *,
    reused: bool = False,
    audit_id: uuid.UUID | None = None,
    note: str | None = None,
    already_approved: bool = False,
    reveal: bool = False,
) -> OperationResult:
    """Policy gate issued a ``needs-approval`` verdict; pending row created.

    G11.2-T4 (#817). The dispatcher calls this (for an agent principal,
    via the G11.2-T3 :attr:`~meho_backplane.db.models.PermissionVerdict.NEEDS_APPROVAL`
    verdict) after creating a durable
    :class:`~meho_backplane.db.models.ApprovalRequest` row for the call.
    The ``approval_request_id`` in ``extras`` is the UUID of the pending
    row; callers (the agent runtime, REST consumers) can poll or surface
    it so a human reviewer can approve or reject via
    ``POST /api/v1/approvals/{approval_request_id}/approve`` or ``…/reject``.

    The result's ``status`` is ``"awaiting_approval"`` -- distinct from
    ``"ok"`` (executed), ``"denied"`` (outright blocked), and ``"error"``
    (internal failure). Callers that string-match ``status`` must handle
    this value; callers that only handled ``"ok"`` / ``"error"`` /
    ``"denied"`` will treat it as an unrecognised status and surface it
    as a pending call, which is the correct semantics.

    *reused* (#3486) is ``True`` when an ``idempotency_key`` retry got an
    existing request back instead of a new one. It adds
    ``extras["approval_request_reused"] = True``; the key is absent
    otherwise, so a new park's envelope is unchanged.

    *audit_id* becomes the result's ``audit_id`` receipt. With
    ``APPROVAL_SAME_CALL_REUSE`` and ``APPROVAL_RETRY_OWN_AUDIT_ROW`` off, it
    is the committed ``approval.request`` audit row of the request (its
    ``request_audit_id``). When a call gets an existing request and the
    switch of its path is on, it is the call's own ``approval.reuse`` audit
    row. ``None`` when the caller has no row id.

    *note* (#6641) is a sentence the person must read about the wait, for
    example that a platform admin must approve a change of rights in MEHO's
    own login realm and MEHO found no other platform admin in the tenant
    (:func:`~meho_backplane.auth.tenant_admins.only_admin_note`). It
    is added to ``error`` and kept in ``extras["approval_note"]``; the key is
    absent without a note.

    *already_approved* is ``True`` when a retry with the same key got back a
    request that a person already approved. The ``error`` text then says
    that the request is already approved. A *note* leaves out the part
    :data:`~meho_backplane.auth.tenant_admins.LOGIN_REALM_APPROVER` (or its
    shorter form), which is about who must approve, and keeps the rest, in ``error`` and in
    ``extras["approval_note"]``. ``status`` and the ``extras`` keys stay the
    same.

    For an operation whose answer has a field only the caller gets, and a
    request without ``reveal_secret`` (*reveal*), the approval runs nothing:
    the one who asked runs it once. ``extras["requester_runs_once"]`` is
    ``True`` and ``extras["next_step"]`` names the REST field and the
    command line flag for it
    (:func:`~meho_backplane.operations.requester_run_text.rest_cli_step`).
    """
    extras: dict[str, Any] = {
        "error_code": "awaiting_approval",
        "approval_request_id": str(approval_request_id),
    }
    if reused:
        extras["approval_request_reused"] = True
    error = f"awaiting_approval: {op_id!r} requires approval before execution"
    if already_approved:
        error = f"awaiting_approval: the approval request {approval_request_id} is already approved"
        note = note and note.removeprefix(LOGIN_REALM_APPROVER).lstrip()
        note = note and note.removeprefix(LOGIN_REALM_APPROVER_BASE).lstrip()
    if note:
        extras["approval_note"] = note
        error = f"{error}. {note}"
    from meho_backplane.operations._secret_values import has_caller_only_fields
    from meho_backplane.operations.requester_run_text import (
        REQUESTER_RUNS_ONCE,
        rest_cli_step,
    )

    if has_caller_only_fields(op_id) and not reveal:
        extras[REQUESTER_RUNS_ONCE] = True
        extras["next_step"] = rest_cli_step(approval_request_id)
    return OperationResult(
        status="awaiting_approval",
        op_id=op_id,
        error=error,
        duration_ms=duration_ms,
        extras=extras,
        audit_id=audit_id,
    )


def result_idempotency_key_conflict(
    op_id: str,
    approval_request_id: uuid.UUID,
    duration_ms: float,
) -> OperationResult:
    """The ``idempotency_key`` is held by a live request for a different call (#3486).

    The same principal already has a ``pending`` or ``approved`` request
    with this key, but for another ``op_id`` / ``connector_id`` / target /
    params / ``preview_hash`` / ``work_ref``. Nothing is parked or run.
    ``extras["approval_request_id"]`` names the request that holds the key.
    """
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=(
            "denied: idempotency_key is already used by another approval request "
            "for a different call; send the identical call, or use a new key"
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "idempotency_key_conflict",
            "approval_request_id": str(approval_request_id),
        },
    )


def result_already_resumed(
    op_id: str,
    approval_request_id: uuid.UUID,
    duration_ms: float,
) -> OperationResult:
    """Another resumer already won the exactly-one-resumer claim (#2293).

    Task #2293 (Initiative #2286). Every dispatcher of an approved op --
    the in-process agent waiter (#1117), the shared
    :func:`~meho_backplane.operations.approval_queue.resume_dispatch_after_approval`
    operator path, any future resumer -- must first win the atomic claim
    (:func:`~meho_backplane.operations.approval_queue.claim_resume`: a
    conditional ``UPDATE ... WHERE resumed_at IS NULL``). This result is
    what a **loser** returns: the approved op is already executing /
    executed via the resumer that won the claim, so this caller must
    no-op rather than re-dispatch the write a second time.

    It is deliberately **not** an error and **not** ``denied`` -- the
    governance loop succeeded, just on the other surface. The distinct
    ``status="already_resumed"`` lets the approving surface (REST
    ``/approve`` / ``/decide`` ``dispatch_status``, the MCP ``dispatch``
    block) report "already executed" to the approver without surfacing a
    failure (AC #4). Callers that only handled ``"ok"`` treat it as an
    unrecognised terminal status, which is the correct benign semantics.
    :func:`status_code_for_result` maps it to ``200``.
    """
    return OperationResult(
        status="already_resumed",
        op_id=op_id,
        error=None,
        duration_ms=duration_ms,
        extras={
            "result_status": "already_resumed",
            "approval_request_id": str(approval_request_id),
        },
    )


def result_release_changed_while_waiting(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
    request_release: str | None,
    running_release: str,
) -> OperationResult:
    """An approved request from an older MEHO release was refused before it ran (#5030).

    A person approves one exact release of MEHO. When MEHO was updated
    after the request was made, the approval does not cover the new
    release, so the operation is not run and the vendor gets no call. The
    requester asks again under the running release. ``request_release`` is
    ``None`` for a request saved before MEHO recorded the release.
    """
    reason = (
        "MEHO was updated after this request was made, so the approval does "
        "not cover the running release. The operation did not run. Ask again."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"release_changed_while_waiting: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "release_changed_while_waiting",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
            "request_release": request_release,
            "running_release": running_release,
        },
    )


def result_resume_params_unavailable(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
) -> OperationResult:
    """An approved request did not run: MEHO does not have its params (#6064).

    The approval surface sent no params, and the request row holds none
    MEHO can run with: there are none, or MEHO already replaced the secret
    values with a marker. Nothing was sent. The request ends as a failed
    run, so the requester can run it again and send the params with it.
    """
    reason = (
        "The request was approved, but MEHO does not have the settings it needs "
        "to run it. The operation did not run. The requester can run it again "
        "and send the settings with it, or ask again."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"approval_resume_params_unavailable: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "approval_resume_params_unavailable",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
        },
    )


def result_target_changed_since_approval(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
    target_id: uuid.UUID | None,
) -> OperationResult:
    """An approved request did not run: its target's connection settings changed.

    The person approved the call against the target as it was when the
    request was made. Someone changed a connection field of that target
    (host, port, credentials path, TLS settings or extras) since then, so
    the approval does not cover the run. Nothing was sent. The requester
    asks again.
    """
    reason = (
        "The connection settings of the target changed after this request was "
        "made, so the approval does not cover the run. The operation did not run. "
        "Ask again."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"target_changed_since_approval: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "target_changed_since_approval",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
            "target_id": str(target_id) if target_id is not None else None,
        },
    )


def result_target_gone_since_approval(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
    target_id: uuid.UUID,
) -> OperationResult:
    """An approved request did not run: its target no longer resolves.

    The request pinned a target by id. That target was deleted or revoked
    after the request was made, so the approval covers nothing that still
    exists. Nothing was sent. The requester asks again.
    """
    reason = (
        f"approved target {target_id} no longer resolves (deleted or revoked "
        "after the request was made), so the approval does not cover the run. "
        "The operation did not run. Ask again."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"target_gone_since_approval: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "target_gone_since_approval",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
            "target_id": str(target_id),
        },
    )


#: The code of a refused run of a request that has no record of its target and its host.
TARGET_NOT_RECORDED_CODE: Final[str] = "target_not_recorded"


def result_target_not_recorded(op_id: str, *, approval_request_id: uuid.UUID) -> OperationResult:
    """An approved request did not run: it has no record of its target and its per-call host.

    A request records the target of its call and the per-call host when it
    is stored, and a step's request also the target of its parent. A request
    with no such record does not run. Nothing was sent. The requester sends
    a new request.
    """
    reason = (
        "This request has no record of its target and its per-call host, so the "
        "approval does not cover the run. The operation did not run. Send a new request."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"{TARGET_NOT_RECORDED_CODE}: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": TARGET_NOT_RECORDED_CODE,
            "reason": reason,
            "approval_request_id": str(approval_request_id),
        },
    )


def result_preview_changed_since_approval(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
) -> OperationResult:
    """An approved request did not run: its preview differs from the approved one.

    MEHO built the preview of the call again right before the run, and its
    hash is not the one the person approved (or the preview no longer
    builds). Nothing was sent. The requester asks again.
    """
    reason = (
        "The preview of this call is not the one that was approved. "
        "The operation did not run. Ask again."
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"preview_changed_since_approval: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "preview_changed_since_approval",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
        },
    )


def result_object_changed_since_approval(
    op_id: str,
    *,
    approval_request_id: uuid.UUID,
    reason: str,
) -> OperationResult:
    """An approved request did not run: its object is not the one on the approval card.

    Right before the run, MEHO built the approval card again against the
    live system. The object it found has another identity than the one the
    person approved, an object appeared where the card said there was none,
    or the card did not build (see
    :mod:`~meho_backplane.operations.approval_object_check`). Nothing was
    sent. The requester sends a new request.
    """
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"object_changed_since_approval: {reason}",
        duration_ms=0.0,
        extras={
            "error_code": "object_changed_since_approval",
            "reason": reason,
            "approval_request_id": str(approval_request_id),
        },
    )


def result_composite_terminal_error(
    op_id: str,
    *,
    error_code: str,
    envelope: dict[str, Any] | None,
    error_summary: str,
    duration_ms: float,
    handle: ResultHandle | None = None,
    delivery: Literal["complete", "partial", "unavailable"] | None = None,
    remediation: str | None = None,
) -> OperationResult:
    """A composite handler's terminal-error envelope mapped to a dispatch error (#3809).

    A composite whose load-bearing sub-op fails **returns** a plain-dict
    envelope carrying an ``issues[]`` entry with ``severity == "error"`` (e.g.
    ``{"status": "create_error", "library_id": None, "issues": [...]}``) rather
    than raising. Before #3809 the dispatcher recorded any returned dict on the
    success path (``result_status='ok'`` / 200), so the failed mutation read as
    success in the audit log and in a parked-then-approved run's decision
    result. This builder turns that envelope into a first-class error:
    ``status="error"`` (→ a synthetic 500 via :func:`status_code_for_result`),
    ``extras.error_code`` set to the envelope's ``status`` sentinel (the caller's
    single ``extras.error_code`` switch covers this alongside every other
    dispatch error), and the already-redacted envelope preserved verbatim in
    ``result`` so the caller keeps the ``issues`` / upstream-error detail.

    *error_summary* is the ``"<sentinel>: <message>"`` line drawn from the first
    error-severity issue; it is Tier-1-redacted + length-capped here as a second
    line of defence even though the dispatcher's connector-boundary middleware
    already redacted the envelope's string leaves.

    *envelope* is the envelope **after** the dispatcher ran it through the
    result reducer (#4223): an oversized refusal (an ``ambiguous_parent``
    naming hundreds of candidate folder ids) arrives as the reducer's bounded
    summary with the full envelope behind *handle*, the same contract a
    success payload gets. ``None`` + ``delivery="unavailable"`` when the
    reducer failed — the operation stays an error and the unbounded envelope
    is not shipped inline.

    *remediation* is the ``guidance`` the envelope names, what to do next
    (#7623). It goes into ``extras["remediation"]``, the same key a raised
    error with its own next step sets (:func:`result_connector_error`). So
    the audit row of the run keeps it, and the caller reads it also when
    the envelope is behind *handle*.
    """
    extras: dict[str, Any] = {"error_code": error_code}
    if remediation:
        extras["remediation"] = _sanitize_free_text(remediation, cap=_UPSTREAM_MESSAGE_CAP)
    return OperationResult(
        status="error",
        op_id=op_id,
        result=envelope,
        error=_sanitize_free_text(error_summary),
        duration_ms=duration_ms,
        handle=handle,
        delivery=delivery,
        extras=extras,
    )


def note_failed_call(exc: BaseException) -> None:
    """Note the call of *exc* for the sensor runner, when the runner set a capture.

    An HTTP answer gives its status, a transport failure its phase. Any
    other error notes nothing. The path of the call is never noted: it can
    hold a value that must not be shown.
    """
    capture = failed_call_capture_var.get()
    if capture is None:
        return
    call: FailedCall | None = None
    if isinstance(exc, httpx.HTTPStatusError):
        call = FailedCall(http_status=exc.response.status_code)
    elif isinstance(exc, ConnectorUpstreamError):
        call = FailedCall(http_status=exc.http_status)
    elif (phase := transport_phase(exc)) is not None:
        call = FailedCall(phase=phase)
    if call is not None:
        capture.call = call


def result_connector_error(
    op_id: str,
    exc: BaseException,
    duration_ms: float,
) -> OperationResult:
    """Connector / handler raised. Class + redacted, capped message land in extras.

    A secret store error shows a sentence MEHO wrote, and the store's text
    goes to the server log (:func:`connector_failure_text`).

    ``str(exc)`` on a connector exception can embed a URL with inline
    credentials, a header dump, or a driver DSN, so the message runs
    through :func:`_sanitize_free_text` (Tier-1 redaction, then the
    length cap) before it reaches the envelope.

    #2680: when the raised exception is an :exc:`httpx.HTTPStatusError`
    the generic arm still owns -- every non-2xx status
    :func:`_classify_http_status_error` does *not* route to a dedicated
    builder (404, 429, and the whole 5xx family) -- the extras also carry
    ``http_status`` and the extracted ``upstream_message``. ``str(exc)``
    on an ``HTTPStatusError`` is only the status line + URL, so the
    vendor's response body (an ArgoCD ``"application dry-run failed:
    <detail>"`` on a 500, say) was discarded, leaving a 5xx as opaque as
    the #1649 pre-fix 403/422. The enrichment is connector-agnostic (it
    reads ``exc.response`` exactly as the 403/422/auth builders do via
    :func:`_http_upstream_message`, which Tier-1-redacts + caps the body)
    so every connector's 5xx now surfaces its detail. The top-level
    ``error`` summary is unchanged (``connector_error: HTTPStatusError``)
    so existing string matchers keep working; the new detail is additive
    in ``extras``.

    #3876: a :exc:`~meho_backplane.connectors.base.ConnectorUpstreamError`
    (raised by a connector whose client library is not ``httpx``, for
    example the Kubernetes API server rejecting a server-side apply)
    sets the same ``http_status`` and ``upstream_message`` keys from the
    values the connector read at its boundary.

    A Kubernetes :exc:`~kubernetes_asyncio.client.exceptions.ApiException`
    gets the text of :func:`kubernetes_api_error_text` (status, reason and the
    ``Status`` message, never the response headers) and the same
    ``http_status`` and ``upstream_message`` keys.

    #3567: ``extras.upstream_fault`` is set from the response body as above,
    or from a SOAP fault the ESXi path attached to *exc* (see
    :func:`_add_attached_upstream_fault`).

    A 3xx answer gets the text of :func:`redirect_status_text`, with
    host names only. For a 3xx other than a 304, ``upstream_message`` is
    :data:`REDIRECT_TEXT_WITHHELD` in place of the vendor's text, and the
    answer has no ``upstream_fault``. An error answer after a followed
    redirect gets the text of :func:`followed_redirect_status_text`, with the
    host name only.
    """
    note_failed_call(exc)
    log_store_error(exc, op_id=op_id)
    msg = _sanitize_free_text(
        redirect_status_text(exc)
        or followed_redirect_status_text(exc)
        or (
            refusal_text(exc)
            if isinstance(exc, ValidationError | jsonschema.ValidationError)
            else kubernetes_api_error_text(exc)
            if isinstance(exc, ApiException)
            else text_without_store_detail(exc)
        )
    )
    withheld = isinstance(exc, httpx.HTTPStatusError) and redirect_text_withheld(
        exc.response.status_code
    )
    extras: dict[str, Any] = {
        "error_code": "connector_error",
        "exception_class": type(exc).__name__,
        "exception_message": msg,
    }
    summary = f"connector_error: {type(exc).__name__}"
    if isinstance(exc, ConnectorOwnMessage) and not isinstance(
        exc, (httpx.HTTPStatusError, ConnectorUpstreamError)
    ):
        # The text of these two holds the URL or the vendor's words, mark or not.
        extras[MESSAGE_SOURCE_KEY] = MESSAGE_SOURCE_MEHO
        _add_own_facts(extras, exc)
        if getattr(exc, "message_in_summary", False) is True:
            summary = f"{summary}: {msg}"
    if isinstance(exc, httpx.HTTPStatusError):
        extras["http_status"] = exc.response.status_code
        if withheld:
            extras["upstream_message"] = REDIRECT_TEXT_WITHHELD
        else:
            extras["upstream_message"] = _http_upstream_message(exc.response)
            _add_upstream_fault(extras, exc.response)
    elif isinstance(exc, ConnectorUpstreamError):
        extras["http_status"] = exc.http_status
        extras["upstream_message"] = (
            _sanitize_free_text(exc.upstream_message, cap=_UPSTREAM_MESSAGE_CAP)
            if exc.upstream_message
            else None
        )
    elif isinstance(exc, ApiException) and isinstance(exc.status, int) and exc.status > 0:
        extras["http_status"] = exc.status
        upstream = kubernetes_status_message(exc.body)
        extras["upstream_message"] = (
            _sanitize_free_text(upstream, cap=_UPSTREAM_MESSAGE_CAP) if upstream else None
        )
    if not withheld:
        _add_attached_upstream_fault(extras, exc)
    remediation = getattr(exc, "remediation", None)
    if isinstance(remediation, str) and remediation:
        # MEHO's own next step, set by the raising connector. It stays when the
        # dispatcher withholds the vendor text of an op that sends a secret.
        extras["remediation"] = _sanitize_free_text(remediation, cap=_UPSTREAM_MESSAGE_CAP)
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras=extras,
    )


def _add_own_facts(extras: dict[str, Any], exc: BaseException) -> None:
    """Copy the ``answer_facts`` of an own-message error into *extras*.

    An error type with the :class:`ConnectorOwnMessage` mark may carry plain
    facts that MEHO wrote itself (a flag, a KV path), never a value from the
    vendor and never a secret. A key that the builder set already wins.
    """
    facts = getattr(exc, "answer_facts", None)
    if not isinstance(facts, dict):
        return
    for key, value in facts.items():
        if isinstance(key, str) and isinstance(value, (str, bool)):
            extras.setdefault(key, value)


#: The redirect statuses that :func:`result_connector_redirect_on_change` words
#: by what the code means.
_REDIRECT_ON_CHANGE_STATUSES: Final[frozenset[int]] = frozenset({301, 302, 303, 307, 308})


def is_redirect_on_change(exc: httpx.HTTPStatusError) -> bool:
    """Whether *exc* is a redirect that MEHO did not follow after a change.

    A change is a request whose method is not a read and that the pooled
    client did not send as a login (:func:`is_login`). Its status must be one
    of :data:`_REDIRECT_ON_CHANGE_STATUSES`, also when the answer names no
    ``Location``: the target got the change all the same.
    """
    return (
        exc.request.method.upper() not in {"GET", "HEAD", "OPTIONS"}
        and not is_login(exc.request)
        and exc.response.status_code in _REDIRECT_ON_CHANGE_STATUSES
    )


def redirect_change_may_have_run(exc: httpx.HTTPStatusError) -> bool:
    """Whether the target may have run the change before it sent the redirect.

    Yes for a 301, 302 or 303. A 307 or 308 asks for the same request at
    another address.
    """
    return exc.response.status_code in (301, 302, 303)


def _redirect_url(location: str, exc: httpx.HTTPStatusError) -> httpx.URL | None:
    """The absolute address *location* names, or ``None`` when MEHO cannot read it."""
    try:
        return exc.request.url.join(location)
    except (httpx.InvalidURL, UnicodeError):
        return None


def _redirect_address(exc: httpx.HTTPStatusError) -> str:
    """The host name of the address a redirect names, or fixed words.

    Only the host name is kept, so no path, query, fragment, user part or
    port of the address (a one-time ticket, say) reaches an error text.
    """
    location = exc.response.headers.get("Location")
    if not location:
        return "an address it did not name"
    url = _redirect_url(location, exc)
    host = UNPARSEABLE_ADDRESS if url is None else host_for_log(url)
    return "an address MEHO could not read" if host == UNPARSEABLE_ADDRESS else host


#: Put in place of the redirect address for an operation that sends a secret.
_ADDRESS_WITHHELD: Final = "an address that MEHO does not show, because this call sends a secret"


def result_connector_redirect_on_change(
    op_id: str,
    exc: httpx.HTTPStatusError,
    duration_ms: float,
    *,
    withhold_address: bool = False,
) -> OperationResult:
    """A change got a redirect that MEHO did not follow.

    The answer while the switch ``redirect_on_change_result`` is on. The text
    follows what the HTTP status code means: 307 / 308 ask for the same call
    at another address; 303 directs MEHO to another resource; 301 / 302 are
    unclear. After a 301, 302 or 303 the operator must check whether the
    change ran. The result keeps the shape of a
    ``connector_error`` and adds no field.

    Every text is built here from the status, the method and the host names
    of the two addresses. ``str(exc)`` is not used: httpx puts the full
    ``Location`` there, and a one-time ticket in its query would reach the
    caller and the audit row. The redirect body is not used either. With
    *withhold_address* (the operation sends a secret) the redirect address is
    left out with a fixed sentence. A 307 or 308 with no ``Location`` names
    no address to approve, so it gets the plain answer of
    :func:`result_connector_error`.
    """
    status_code = exc.response.status_code
    if status_code in (307, 308) and not exc.response.headers.get("Location"):
        # No address to go to, so nothing to approve: the plain refusal.
        return result_connector_error(op_id, exc, duration_ms)
    address = _ADDRESS_WITHHELD if withhold_address else _redirect_address(exc)
    if status_code in (307, 308):
        message = (
            f"The target asked for this call to go to {address}. MEHO did not follow it: "
            "that is not the approved call. Make a new preview and approval for that address."
        )
    elif status_code == 303:
        message = (
            f"The target directed MEHO to another resource at {address}. MEHO did not "
            "follow it. Check on the target whether the change ran."
        )
    else:
        message = (
            f"The target answered with a redirect to {address}. MEHO did not follow it "
            "and could not find out if the change ran. Check the target."
        )
    sent = f"{exc.request.method} {host_for_log(exc.request.url)}"
    return OperationResult(
        status="error",
        op_id=op_id,
        error=f"connector_error: {type(exc).__name__}. {message}",
        duration_ms=duration_ms,
        extras={
            "error_code": "connector_error",
            "exception_class": type(exc).__name__,
            "exception_message": f"HTTP {status_code} redirect after {sent}",
            MESSAGE_SOURCE_KEY: MESSAGE_SOURCE_MEHO,
            "http_status": status_code,
            "upstream_message": None,
        },
    )


def result_vault_credentials_read_error(
    op_id: str,
    exc: SecretRefReadError,
    duration_ms: float,
) -> OperationResult:
    """A secret named in the op params could not be read (#3864).

    Example: an approved ``keycloak.user.create`` whose ``password_secret_ref``
    MEHO may not read. The op did not run. The extras carry only the ref cut
    to its prefix and the class of the store error, so the caller and the
    audit row learn where the read failed without the full path.
    """
    log_store_error(exc, op_id=op_id)
    return OperationResult(
        status="error",
        op_id=op_id,
        error=(
            f"vault_credentials_read_error: {exc}. The operation did not run. "
            f"Check that MEHO may read this secret, or point {exc.param} at a "
            "path it can read, then request the operation again."
        ),
        duration_ms=duration_ms,
        extras={
            "error_code": "vault_credentials_read_error",
            "param": exc.param,
            "secret_ref_prefix": exc.ref_prefix,
            "cause_class": exc.cause_class,
        },
    )


def result_connector_not_found(
    op_id: str,
    exc: ConnectorResourceNotFoundError,
    duration_ms: float,
) -> OperationResult:
    """Return a connector-confirmed missing-resource result."""
    resource_ids = list(exc.resource_ids)
    extras: dict[str, Any] = {"error_code": "not_found", "resource_ids": resource_ids}
    if len(resource_ids) == 1:
        extras["resource_id"] = resource_ids[0]
    return OperationResult(
        status="not_found",
        op_id=op_id,
        error=f"not_found: {_sanitize_free_text(str(exc))}",
        duration_ms=duration_ms,
        extras=extras,
    )


def result_connector_timeout(
    op_id: str,
    exc: httpx.TransportError,
    duration_ms: float,
    *,
    changes_target: bool = False,
) -> OperationResult:
    """Return a structured timeout or other HTTP transport-fault result.

    *changes_target* is ``True`` for an operation that may change the target.
    When the request may already have reached the vendor (a read timeout, or
    a dropped connection after MEHO wrote the request), the result then
    carries ``execution_outcome: uncertain`` and ``retry: False``, the same
    as :func:`result_audit_commit_failed`. A connect timeout, and any fault
    of a read operation, stay a plain error.

    ``httpx`` exposes a per-request timeout map through the request extension.
    A non-timeout transport failure has no truthful phase, so it is labelled
    ``transport`` and carries no configured phase timeout.
    """
    note_failed_call(exc)
    phase_by_type: tuple[tuple[type[httpx.TimeoutException], str], ...] = (
        (httpx.ConnectTimeout, "connect"),
        (httpx.ReadTimeout, "read"),
        (httpx.WriteTimeout, "write"),
        (httpx.PoolTimeout, "pool"),
    )
    phase = "transport"
    for timeout_type, candidate in phase_by_type:
        if isinstance(exc, timeout_type):
            phase = candidate
            break
    configured_timeout: float | None = None
    try:
        request = exc.request
    except RuntimeError:
        request = None
    extensions = getattr(request, "extensions", None)
    if isinstance(extensions, Mapping):
        timeout = extensions.get("timeout")
        if isinstance(timeout, Mapping):
            value = timeout.get(phase)
            if isinstance(value, (int, float)):
                configured_timeout = float(value)
    extras: dict[str, Any] = {
        "error_code": "connector_timeout",
        "phase": phase,
        "exception_class": type(exc).__name__,
        "configured_timeout": configured_timeout,
        "exception_message": _sanitize_free_text(str(exc)),
    }
    error = f"connector_timeout: {type(exc).__name__}"
    if changes_target and request_may_have_reached_vendor(exc):
        extras["execution_outcome"] = UNCERTAIN_OUTCOME
        extras["retry"] = False
        extras["remediation"] = UNCERTAIN_ADVICE
        error += f". {UNCERTAIN_ADVICE}"
    return OperationResult(
        status="error",
        op_id=op_id,
        error=error,
        duration_ms=duration_ms,
        extras=extras,
    )


@lru_cache(maxsize=1)
def _probe_refused_error_type() -> type[BaseException] | None:
    """Resolve ``ProbeNotAllowedError`` lazily, or ``None`` if unresolvable.

    The import is deferred (and cached) on purpose. ``connectors.net``'s
    package ``__init__`` queues every ``net.*`` registrar, which drags in
    dnspython / pyOpenSSL / httpx *and* ``operations.typed_register`` — so
    importing it at this module's scope would both weigh the dispatcher's
    import graph down and close an import cycle back through
    ``operations/__init__``. By the time an exception needs classifying the
    connector package is already in ``sys.modules``, so the deferred import
    is a dict hit.

    Returning ``None`` on failure keeps the dispatcher's never-raises
    contract intact: a broken connector package must not turn a
    classifiable error into a crash inside the error path itself.
    """
    try:
        from meho_backplane.connectors.net.allowlist import ProbeNotAllowedError
    except Exception:  # pragma: no cover -- the package is a runtime dependency
        return None
    return ProbeNotAllowedError


def is_probe_refused(exc: BaseException) -> bool:
    """Whether *exc* is a ``net.*`` probe-allowlist refusal (#2784).

    The single source of truth for the narrowing the dispatcher's generic
    ``except Exception`` arm applies before falling through to
    :func:`result_connector_error`, mirroring :func:`is_auth_failed_status`'s
    role for the auth-class statuses. Type-based, not message-based —
    ``ProbeNotAllowedError`` subclasses :class:`ValueError`, which no earlier
    dispatcher arm catches.
    """
    exc_type = _probe_refused_error_type()
    return exc_type is not None and isinstance(exc, exc_type)


def result_connector_probe_refused(
    op_id: str,
    exc: BaseException,
    duration_ms: float,
) -> OperationResult:
    """A ``net.*`` probe was refused by ``MEHO_NETDIAG_PROBE_ALLOWLIST``.

    #2784, the probe-policy sibling of :func:`result_connector_unsupported`
    (#1627) and :func:`result_connector_vault_forbidden` (#2091): a
    deliberate "I was blocked from doing this", not an unforeseen crash.

    Before #2784 the ``net.*`` handlers folded a refusal into their
    return-failures contract — ``{"connected": false, "reason":
    "not_in_probe_allowlist", ...}`` with ``status="ok"`` — which is
    reading-shaped output for a probe that never opened a socket. A Sensor
    asserting on ``$.connected`` therefore read ``false`` and flipped
    ``critical``, indistinguishable from a genuine outage; a redeploy that
    reverted the allowlist paged as an 11-hour fleet outage. The refusal now
    fails the dispatch instead, so the check-runner's existing non-``ok``
    mapping lands the sensor in ``unknown`` with the cause in its evidence —
    the same truthful "I can't tell" a denied Vault credential read yields.

    The operator-facing summary names the env var (the operator's own
    configuration value, not infrastructure topology), states that no probe
    ran so the result is not a reachability answer, carries the
    add-the-range-or-hostname remediation plus the chart key that renders
    it, and cites the two convention docs. It deliberately stays
    **address-free**: the allowlist's raise sites never echo a destination,
    keeping the guard from becoming an internal-topology oracle. The
    caller's own destination string rides ``extras["host"]`` instead, which
    preserves the connector's audit-visible-host foundation on the durable
    error row (#2680 threads ``extras`` into ``audit_log.payload``) now that
    a refusal writes no ``raw_payload``.
    """
    # Deferred like :func:`_probe_refused_error_type` (same cycle + weight
    # argument); single-sourced from the allowlist module so the env-var
    # name cannot drift between the guard and this message.
    from meho_backplane.connectors.net.allowlist import PROBE_ALLOWLIST_ENV

    detail = _sanitize_free_text(str(exc))
    raw_host = getattr(exc, "host", None)
    host = _sanitize_free_text(raw_host) if isinstance(raw_host, str) and raw_host else None
    summary = (
        f"connector_probe_refused: {PROBE_ALLOWLIST_ENV} refused this probe "
        f"destination, so no socket was opened and this is NOT a reachability "
        f"answer. Add the destination's CIDR range (or its hostname verbatim) "
        f"to {PROBE_ALLOWLIST_ENV} — rendered from the chart value "
        f"netdiag.probeAllowlist on a Helm deploy — and retry; an empty value "
        f"denies every probe, leaving the net.* connector inert. See "
        f"docs/codebase/connectors-net-diagnostics.md for the allowlist "
        f"semantics and docs/codebase/error-message-shape.md for the dispatch "
        f"error convention."
    )
    if detail:
        summary = f"{summary} Allowlist said: {detail}"
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras={
            "error_code": "connector_probe_refused",
            "allowlist_env": PROBE_ALLOWLIST_ENV,
            "host": host,
            "detail": detail,
            "exception_class": type(exc).__name__,
        },
    )


@lru_cache(maxsize=1)
def _probe_pool_busy_error_type() -> type[BaseException] | None:
    """Resolve ``ProbePoolBusyError`` lazily, or ``None`` if unresolvable.

    Deferred for the same reason as :func:`_probe_refused_error_type`.
    """
    try:
        from meho_backplane.connectors.net.probe_pool import ProbePoolBusyError
    except Exception:  # pragma: no cover -- the package is a runtime dependency
        return None
    return ProbePoolBusyError


def is_probe_pool_busy(exc: BaseException) -> bool:
    """Whether *exc* is a ``net.*`` probe refused because it waited longer than its timeout."""
    exc_type = _probe_pool_busy_error_type()
    return exc_type is not None and isinstance(exc, exc_type)


def result_probe_pool_busy(
    op_id: str,
    exc: BaseException,
    duration_ms: float,
) -> OperationResult:
    """A ``net.*`` probe did not run: it waited longer than its own timeout.

    Each tenant may have only a few blocking probes in the probe pool at one
    time (``connectors/net/probe_pool.py``); more probes wait for a free
    place up to their own timeout. No socket was opened, so this is not a
    reachability answer; a Sensor on it reads ``unknown``.
    """
    from meho_backplane.connectors.net.probe_pool import PROBE_POOL_BUSY, PROBE_TENANT_SHARE

    detail = _sanitize_free_text(str(getattr(exc, "reason", "") or exc))
    summary = (
        f"{PROBE_POOL_BUSY}: MEHO did not run this network probe, so this is NOT a "
        f"reachability answer. Each tenant may have {PROBE_TENANT_SHARE} slow network "
        f"probes (net.ping, net.trace, net.path_mtu, net.tls_inspect) in the probe pool "
        f"at one time; more probes wait for a free place up to their own timeout, and "
        f"this one waited longer. Retry when the other probes have ended. See "
        f"docs/codebase/connectors-net-diagnostics.md."
    )
    if detail:
        summary = f"{summary} Detail: {detail}"
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras={
            "error_code": PROBE_POOL_BUSY,
            "tenant_share": PROBE_TENANT_SHARE,
            "detail": detail,
            "exception_class": type(exc).__name__,
        },
    )


def _connector_unsupported_remediation(
    *,
    origin: str,
    cause: Literal["unsupported_feature", "unreplaced_auto_shim"],
    sibling_impl_id: str | None,
) -> str:
    """Build the per-cause remediation clause for ``connector_unsupported``.

    Three shapes (G0.23-T1 #1627 + G0.25-T2 #1753): an
    ``unreplaced_auto_shim`` whose ``(product, version)`` already has a
    hand-rolled sibling under a different ``impl_id`` (re-ingest under
    it), one without a sibling (register the per-product subclass), and
    an ``unsupported_feature`` (a config matter against the connector's
    supported modes). Extracted from :func:`result_connector_unsupported`
    so the builder stays under the size budget.
    """
    if cause == "unreplaced_auto_shim" and sibling_impl_id is not None:
        return (
            f"{origin} is the auto-registered ingest shim, which cannot "
            f"authenticate or execute against the upstream -- but a "
            f"hand-rolled connector class already ships for this "
            f"(product, version) under impl_id={sibling_impl_id!r}. The "
            f"shim was ingested under a near-miss impl_id and is shadowing "
            f"that working class. Re-ingest the spec under "
            f"impl_id={sibling_impl_id!r} (or delete this shim's ingested "
            f"ops); do NOT write a new subclass -- one already exists. See "
            f"docs/codebase/spec-ingestion.md for the auto-shim lifecycle."
        )
    if cause == "unreplaced_auto_shim":
        return (
            f"{origin} is the auto-registered ingest shim, which cannot "
            f"authenticate or execute against the upstream. Register the "
            f"hand-rolled per-product Connector subclass for this "
            f"(product, version, impl_id) and redeploy before enabling "
            f"dispatch on this connector's ops -- re-ingesting the spec "
            f"will NOT replace the shim. See "
            f"docs/codebase/spec-ingestion.md for the auto-shim "
            f"lifecycle."
        )
    return (
        f"{origin} deliberately does not implement what this "
        f"dispatch requires for the target. Re-check the target's "
        f"configuration (e.g. auth_model) against the modes the "
        f"connector supports, or route the op at a connector that "
        f"implements them. See docs/architecture/connector-auth.md "
        f"for the connector auth contract."
    )


def result_connector_unsupported(
    op_id: str,
    exc: BaseException,
    cause: Literal["unsupported_feature", "unreplaced_auto_shim"],
    connector_class: str | None,
    duration_ms: float,
    sibling_impl_id: str | None = None,
) -> OperationResult:
    """Connector / handler raised :exc:`NotImplementedError` on dispatch.

    G0.23-T1 (#1627). :exc:`NotImplementedError` from a connector is a
    *deliberate* "I don't do this" signal, not an unforeseen crash --
    the raise sites already carry actionable, operator-readable
    messages (``VmwareRestConnector.auth_headers`` naming the
    unsupported ``target.auth_model``; the ingest auto-shim's
    "must be replaced with a per-product Connector subclass"). Routing
    it through :func:`result_connector_error` flattened that diagnostic
    to an opaque ``connector_error: NotImplementedError`` with the
    message buried in ``extras["exception_message"]`` where the
    operator never looked -- exactly the opaque-error class the
    ``docs/codebase/error-message-shape.md`` convention exists to
    prevent (the RDC cycle-8 ``vmware-l2-dispatch-notimplemented``
    dead end).

    This builder promotes the exception message verbatim into the
    operator-facing ``error`` string and appends a per-*cause*
    remediation:

    * ``unsupported_feature`` -- a hand-rolled connector explicitly
      does not implement what the dispatch requires for this target
      (an unsupported ``target.auth_model``, an unwired session mode).
      Remediation: fix the target configuration against the modes the
      connector supports -- a config matter, not a code gap.
    * ``unreplaced_auto_shim`` -- the resolved connector is the
      auto-registered :class:`GenericRestConnector` ingest shim, which
      can never authenticate or execute. Remediation depends on
      whether a hand-rolled sibling already exists (G0.25-T2 #1753):

      - *sibling_impl_id is None* -- no hand-rolled class for this
        ``(product, version)`` under any ``impl_id``. Register the
        per-product subclass before enabling dispatch; re-ingesting
        the spec will NOT replace the shim.
      - *sibling_impl_id is set* -- a hand-rolled class for the same
        ``(product, version)`` already ships under a DIFFERENT
        ``impl_id``, and the shim is shadowing it (the one-token-off
        ingest footgun behind T1 #1750). The fix is to re-ingest
        under the named sibling ``impl_id`` (or delete the stray
        shim's ops), NOT to write a new subclass -- one already
        exists. Naming the sibling stops the operator chasing
        "future work" that is already shipped.

    The dispatcher classifies the cause via ``isinstance(...,
    GenericRestConnector)`` at the catch site -- precise, not
    message-fragile -- and resolves *sibling_impl_id* via
    :func:`~meho_backplane.operations.ingest.connector_registration.sibling_handrolled_impl_id`
    (the same registry scan the ingest near-miss guard uses, so the
    proactive ingest warning and this reactive dispatch error name the
    same sibling). The shape complies with the #1141 convention: a
    stable ``connector_unsupported`` code, a diagnostic-bearing human
    message (verbatim detail + remediation imperative + doc
    reference), and a structured ``extras`` payload (``cause`` /
    ``connector_class`` / ``detail`` / ``sibling_impl_id``) so an
    agent can branch without re-parsing the text. ``detail`` reuses
    the :data:`_EXC_MESSAGE_CAP` discipline from
    :func:`result_connector_error` (both production raise sites are
    comfortably under the cap, so their texts survive verbatim).
    """
    detail = _sanitize_free_text(str(exc))
    origin = (
        f"The resolved connector ({connector_class})"
        if connector_class is not None
        else "The resolved handler"
    )
    remediation = _connector_unsupported_remediation(
        origin=origin,
        cause=cause,
        sibling_impl_id=sibling_impl_id,
    )
    return OperationResult(
        status="error",
        op_id=op_id,
        error=f"connector_unsupported: {detail}. {remediation}",
        duration_ms=duration_ms,
        extras={
            "error_code": "connector_unsupported",
            "cause": cause,
            "connector_class": connector_class,
            "detail": detail,
            "sibling_impl_id": sibling_impl_id,
        },
    )


#: GitHub returns the accepted/required fine-grained permissions on an App
#: or fine-grained-PAT 403 via this header, and the granted classic-OAuth
#: scopes via ``x-oauth-scopes``. They are echoed verbatim (when present)
#: so an operator/agent can read the missing grant off the structured
#: error instead of re-issuing the call to inspect raw headers. Matched
#: case-insensitively through :class:`httpx.Headers`.
_HTTP_403_ECHOED_HEADERS: tuple[str, ...] = (
    "X-Accepted-GitHub-Permissions",
    "x-oauth-scopes",
)


def _http_upstream_message(response: httpx.Response) -> str | None:
    """Best-effort extraction of the upstream's human error message.

    GitHub (and most REST APIs that bother) returns a JSON body with a
    top-level ``message`` (``"Resource not accessible by integration"``
    on a 403, ``"Validation Failed"`` on a 422); that is the single most
    useful line for diagnosis, so it is preferred when the body parses as
    a JSON object carrying a string ``message``. Bodies that are not
    JSON, or JSON without a usable ``message``, fall back to the capped
    raw text. ``None`` only when the body is empty. Either branch runs
    through :func:`_sanitize_free_text` -- Tier-1 redaction plus the
    :data:`_UPSTREAM_MESSAGE_CAP` (2 KB, #3567) -- so credential-bearing
    upstream text never reaches the envelope in cleartext. Shared by
    the 403 / 422 / auth-failed builders (the body shape is identical
    across GitHub's 4xx responses).

    Defence in depth: a response raised from inside an ``httpx`` streaming
    context before its body was read (e.g. ``raise_for_status()`` under a
    ``client.stream(...)``) is **unread, then closed**, so ``.json()`` /
    ``.text`` raise :exc:`httpx.ResponseNotRead` / :exc:`httpx.StreamClosed`
    (subclasses of :exc:`httpx.StreamError`, a ``RuntimeError`` -- neither a
    ``ValueError``/``UnicodeDecodeError`` nor an ``httpx.HTTPError``). Those
    are caught here and treated as "no extractable body" (``None``) rather than
    allowed to escape and break the dispatcher's never-raises contract. The
    callers that reach an unread streamed response should still turn it into a
    clean error before it gets here (the guest file-transfer GET does), but the
    guard keeps this helper total for every arm that shares it.
    """
    try:
        body = response.json()
    except (ValueError, UnicodeDecodeError):
        body = None
    except httpx.StreamError:
        return None
    if isinstance(body, dict):
        message = body.get("message")
        if isinstance(message, str) and message.strip():
            return _sanitize_free_text(message, cap=_UPSTREAM_MESSAGE_CAP)
    try:
        text = (response.text or "").strip()
    except httpx.StreamError:
        return None
    if not text:
        return None
    return _sanitize_free_text(text, cap=_UPSTREAM_MESSAGE_CAP)


def _vi_json_fault(response: httpx.Response) -> tuple[str, str | None] | None:
    """``(_typeName, faultstring)`` of a VI/JSON vim fault body, else ``None``.

    vCenter's VI/JSON API returns a vim fault as a JSON object whose
    ``_typeName`` names the fault class (``NotAuthenticated``,
    ``InvalidLogin``, ...) next to a ``faultstring``. It has no top-level
    ``message`` key, so :func:`_http_upstream_message` only sees it as raw
    text.
    """
    try:
        body = response.json()
    except (ValueError, UnicodeDecodeError, httpx.StreamError):
        return None
    if not isinstance(body, dict):
        return None
    fault_type = body.get("_typeName")
    if not isinstance(fault_type, str) or not fault_type.strip():
        return None
    faultstring = body.get("faultstring")
    if not isinstance(faultstring, str) or not faultstring.strip():
        faultstring = None
    return fault_type, faultstring


def _soap_fault(text: str) -> tuple[str | None, str | None] | None:
    """``(fault_type, faultstring)`` of a SOAP ``<soapenv:Fault>`` body, else ``None``."""
    try:
        fault = parse_soap_fault(text)
    except Exception:  # never raise on the error path (e.g. a defusedxml refusal)
        return None
    if fault is None or (fault.fault_type is None and fault.faultstring is None):
        return None
    return fault.fault_type, fault.faultstring


def _http_upstream_fault(response: httpx.Response) -> dict[str, str | None] | None:
    """Structured ``{type, faultstring}`` of an upstream vim fault body (#3567).

    Two body shapes are recognised: a VI/JSON fault from vCenter
    (``{"_typeName": ..., "faultstring": ...}``) and a SOAP
    ``<soapenv:Fault>`` from the ESXi / vim25 SOAP path (parsed by
    :func:`~meho_backplane.connectors._shared.soap_fault.parse_soap_fault`).
    Any other body yields ``None``. The fault type is the most useful field
    for triage (``NotAuthenticated`` vs ``InvalidLogin`` vs
    ``InvalidArgument``), so it gets its own field instead of being buried in
    the capped ``upstream_message`` text. Both values are Tier-1-redacted,
    then capped, like every other free-text field here. Never raises.
    """
    try:
        text = (response.text or "").strip()
    except httpx.StreamError:
        return None
    if not text:
        return None
    parsed = _soap_fault(text) if text.startswith("<") else _vi_json_fault(response)
    if parsed is None:
        return None
    return _upstream_fault_fields(*parsed)


def _upstream_fault_fields(
    fault_type: str | None, faultstring: str | None
) -> dict[str, str | None]:
    """Redact, then cap, the two ``upstream_fault`` fields (type at 256, text at 2 KB)."""
    return {
        "type": _sanitize_free_text(fault_type) if fault_type is not None else None,
        "faultstring": (
            _sanitize_free_text(faultstring, cap=_UPSTREAM_MESSAGE_CAP)
            if faultstring is not None
            else None
        ),
    }


def _add_upstream_fault(extras: dict[str, Any], response: httpx.Response) -> None:
    """Set ``extras["upstream_fault"]`` when the upstream body is a vim fault.

    The key is added only when a fault was found, so envelopes from other
    upstreams keep their exact shape.
    """
    fault = _http_upstream_fault(response)
    if fault is not None:
        extras["upstream_fault"] = fault


def _add_attached_upstream_fault(extras: dict[str, Any], exc: BaseException) -> None:
    """Set ``extras["upstream_fault"]`` from a SOAP fault stored on *exc* (#3567).

    On the ESXi SOAP path the connector parses the fault itself and raises a
    plain :exc:`RuntimeError` or a ``ConnectorAuthError`` with the parsed fault
    attached (:func:`~meho_backplane.connectors._shared.soap_fault.attach_soap_fault`).
    No :exc:`httpx.HTTPStatusError` reaches the builders there, so this reads the
    attached fault instead. Same redact-then-cap steps as the HTTP case. Does
    nothing when no fault is attached, or when the key is already set.
    """
    if "upstream_fault" in extras:
        return
    fault = soap_fault_of(exc)
    if fault is None or (fault.fault_type is None and fault.faultstring is None):
        return
    extras["upstream_fault"] = _upstream_fault_fields(fault.fault_type, fault.faultstring)


def _http_validation_errors(response: httpx.Response) -> list[Any]:
    """Extract the GitHub-style ``errors[]`` validation array from a 422 body.

    GitHub's 422 ``Validation Failed`` body carries an ``errors`` array
    naming each offending field (``[{"resource", "field", "code", ...}]``);
    that array is the actionable detail an operator/agent needs to fix the
    payload (the requestBody-mangling bug T5 #1656 is exactly the class of
    failure it pinpoints). It is echoed **verbatim** when the body parses
    as a JSON object whose ``errors`` is a list -- never required, so a
    non-GitHub 422 (or a 422 whose body carried no ``errors``) yields an
    empty list rather than a fabricated shape. A non-JSON body yields an
    empty list too; its human text is still surfaced via
    :func:`_http_upstream_message`.
    """
    try:
        body = response.json()
    except (ValueError, UnicodeDecodeError):
        return []
    if isinstance(body, dict):
        errors = body.get("errors")
        if isinstance(errors, list):
            return errors
    return []


def result_connector_http_403(
    op_id: str,
    exc: httpx.HTTPStatusError,
    duration_ms: float,
) -> OperationResult:
    """Connector raised an upstream **403 Forbidden** on dispatch.

    G0.24-T4 (#1649), extending the G0.23-T1 (#1627) dispatch
    structured-cause pattern to the transport-error sibling. A write
    dispatch whose backing credential is authenticated but lacks the
    *permission* the operation needs (e.g. a GitHub App with
    ``issues: read`` but not ``issues: write`` hitting
    ``POST /repos/{owner}/{repo}/issues``) surfaces as
    :exc:`httpx.HTTPStatusError`. The shared :class:`HttpConnector`
    adapter does no error mapping, so routing it through
    :func:`result_connector_error` flattened a genuinely useful 403
    -- GitHub returns a body message *and* headers enumerating the
    accepted/required permissions -- into an opaque
    ``connector_error: HTTPStatusError`` with only the httpx status
    line, the actionable detail buried in
    ``extras["exception_message"]`` (consumer feedback).

    The cause is kept **connector-agnostic**: any upstream 403 means the
    upstream refused the call, not a transport fault. Most often the
    account lacks a permission, but some vendors (NSX, for one) also
    answer a wrong password or a locked account with 403. So the
    operator-facing ``error`` claims no successful login and gives no
    retry advice: it names both causes, points at ``upstream_message``,
    and says to check the target's account first, because more calls
    with a wrong password can lock the account (#6254).
    ``extras`` carries the machine-usable fields an agent can branch on
    without re-parsing a transport error: ``http_status`` (always
    ``403`` -- the dispatcher scopes this builder to that code; 401/429
    are deliberate follow-ups, not this surface), the upstream
    ``upstream_message`` when the body carried one, and any of the
    standard GitHub permission headers
    (:data:`_HTTP_403_ECHOED_HEADERS`) that were present -- echoed,
    never required, so a non-GitHub 403 still yields the structured
    cause with an empty ``permission_headers``.

    An error class with the
    :class:`~meho_backplane.connectors.base.ConnectorOwnMessage` mark can
    name a fixed sentence of the connector in its class attribute
    ``OWN_TEXT``: which request was refused and which right is missing (for
    example
    :class:`~meho_backplane.connectors.keycloak.managed_realm_check.ManagedRealmReadRefusedError`).
    The ``error`` text then gives that sentence instead of the general one.
    The text of the error itself is never used: an HTTP error's text can
    hold the request URL. The sentence stays in front of the vendor's text,
    so an operation that sends a secret keeps it when the vendor's text is
    hidden. The ``extras`` are the same.
    """
    response = exc.response
    upstream_message = _http_upstream_message(response)
    permission_headers = {
        header: value
        for header in _HTTP_403_ECHOED_HEADERS
        if (value := response.headers.get(header)) is not None
    }
    summary = (
        "connector_http_403: the upstream returned HTTP 403 Forbidden -- it "
        "refused this call. A 403 can mean that the target's account lacks a "
        "permission this operation needs, or that its password is wrong or "
        "the account is locked (some vendors answer a failed login with 403). "
        "Read extras.upstream_message to see which. Do not retry yet: more "
        "calls with a wrong password can lock the account, or keep it locked. "
        "First check the target's account: its password, whether it is "
        "locked, and its permissions (for a GitHub App / fine-grained PAT, "
        "the accepted permission is echoed in extras.permission_headers when "
        "the upstream sent it). See docs/codebase/error-message-shape.md for "
        "the dispatch error convention."
    )
    own_text = getattr(type(exc), "OWN_TEXT", None)
    if isinstance(exc, ConnectorOwnMessage) and isinstance(own_text, str):
        summary = f"connector_http_403: {own_text}"
    if upstream_message is not None:
        summary = f"{summary}{UPSTREAM_SAID}{upstream_message}"
    extras: dict[str, Any] = {
        "error_code": "connector_http_403",
        "http_status": 403,
        "upstream_message": upstream_message,
        "permission_headers": permission_headers,
    }
    _add_upstream_fault(extras, response)
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras=extras,
    )


def result_connector_http_422(
    op_id: str,
    exc: httpx.HTTPStatusError,
    duration_ms: float,
) -> OperationResult:
    """Connector raised an upstream **422 Unprocessable Entity** on dispatch.

    G0.24-T4 (#1649), the validation sibling of
    :func:`result_connector_http_403`. A write dispatch whose request
    *payload* the upstream rejected as invalid (a malformed body, a
    missing required field) surfaces as :exc:`httpx.HTTPStatusError` with
    a 422 status. GitHub returns a genuinely useful 422 -- a body
    ``message`` (``"Validation Failed"``) and an ``errors`` array naming
    each offending field -- but the shared :class:`HttpConnector` adapter
    does no error mapping, so routing it through
    :func:`result_connector_error` flattened all of it into an opaque
    ``connector_error: HTTPStatusError`` with only the httpx status line,
    the actionable detail buried in ``extras["exception_message"]``. That
    bare shape is exactly what slowed the diagnosis of the
    requestBody-mangling bug T5 #1656 (consumer feedback).

    The cause is kept **connector-agnostic**: any upstream 422 means the
    upstream parsed the request and rejected its *content*, not transport
    or authorization -- so the operator-facing ``error`` names the
    payload-rejected cause regardless of which connector raised.
    ``extras`` carries the machine-usable fields an agent can branch on
    without re-parsing a transport error: ``http_status`` (always
    ``422`` -- the dispatcher scopes this builder to that code), the
    upstream ``upstream_message`` when the body carried one, and the
    GitHub-style ``validation_errors`` array (the body's ``errors[]``)
    echoed verbatim when present -- never required, so a non-GitHub 422
    (or one with no ``errors``) still yields the structured cause with an
    empty ``validation_errors``.
    """
    response = exc.response
    upstream_message = _http_upstream_message(response)
    validation_errors = _http_validation_errors(response)
    summary = (
        "connector_http_422: the upstream rejected the request payload as "
        "invalid (HTTP 422 Unprocessable Entity). The credential reached the "
        "upstream and the request was understood, but its content failed the "
        "upstream's validation -- a request-shape matter, not a meho transport "
        "or permission fault. Inspect extras.validation_errors (the upstream's "
        "field-level errors[] when it sent them) to see which fields were "
        "rejected, correct the payload, and retry. See "
        "docs/codebase/error-message-shape.md for the dispatch error "
        "convention."
    )
    if upstream_message is not None:
        summary = f"{summary}{UPSTREAM_SAID}{upstream_message}"
    extras: dict[str, Any] = {
        "error_code": "connector_http_422",
        "http_status": 422,
        "upstream_message": upstream_message,
        "validation_errors": validation_errors,
    }
    _add_upstream_fault(extras, response)
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras=extras,
    )


def result_connector_http_410(
    op_id: str,
    exc: httpx.HTTPStatusError,
    duration_ms: float,
) -> OperationResult:
    """Connector got an upstream **410 Gone** on dispatch.

    A product answers 410 when its version has removed the API the call
    named. The cause is the same for every connector, so the ``error``
    says it plainly and tails the product's own message when it sent one.
    ``extras`` carries ``http_status`` (always ``410``) and
    ``upstream_message``.
    """
    response = exc.response
    upstream_message = _http_upstream_message(response)
    summary = (
        "connector_http_410: this product version no longer has this API "
        "(HTTP 410 Gone). The product understood the call and says the API "
        "was removed. Use a different operation for this product version, "
        "or check the version catalog of the connector. See "
        "docs/codebase/error-message-shape.md for the dispatch error "
        "convention."
    )
    if upstream_message is not None:
        summary = f"{summary}{UPSTREAM_SAID}{upstream_message}"
    extras: dict[str, Any] = {
        "error_code": "connector_http_410",
        "http_status": 410,
        "upstream_message": upstream_message,
    }
    _add_upstream_fault(extras, response)
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras=extras,
    )


#: The non-2xx statuses the dispatcher classifies as an auth/session
#: failure rather than the generic ``connector_error`` **for a typed
#: (hand-coded) connector**. ``401`` is the load-bearing, connector-
#: agnostic case. G0.29-T2 (#2067) wires invalidate-and-retry-once on an
#: auth-class status into the generic-ingested dispatch path itself
#: (:func:`~meho_backplane.operations.dispatcher._handle_http_status_error`):
#: a session-stateful connector advertising ``invalidate_session(target)``
#: has its cached token evicted and the op re-dispatched once, so an expired
#: vCenter (401) / vRLI (440) session re-logs-in there. Only when that
#: dispatch-path re-login *also* fails does an auth-class status reach
#: :func:`result_connector_auth_failed` -- meaning the credential is missing
#: / invalid / expired in Vault, or the target's ``auth_model`` is wrong.
#: (Earlier comments here claimed the connectors retried internally on a 401
#: via ``_get_json_with_session_retry``; that helper had no caller on the
#: ingested dispatch path, which is the gap #2067 closes.) ``440`` is
#: vRLI's own session-expiry status (the literal code the operator saw
#: flattened to ``connector_error (440)`` on the #1798 dispatch); the team
#: opted to recognise it here so the appliance status that surfaced the gap
#: maps to the same actionable class. Every other non-2xx (404, 5xx, 429,
#: ...) is deliberately excluded and falls through to ``connector_error``
#: unchanged -- 429 (rate-limit) is a separate deliberate follow-up, not an
#: auth failure.
#:
#: This global is the fallback used for typed connectors, which carry no
#: :class:`~meho_backplane.connectors.profile.ExecutionProfile`. A
#: *profiled* connector instead declares its expiry-status set once on its
#: profile (``ExecutionProfile.expiry_statuses``, default ``{401}``; vRLI
#: ``{401, 440}``) -- the single source #1973 unifies across the session
#: harness and this arm -- and the dispatcher threads that set into
#: :func:`is_auth_failed_status` via ``expiry_statuses``. Typed-connector
#: classification is therefore unchanged.
_AUTH_FAILED_STATUSES: frozenset[int] = frozenset({401, 440})


def is_auth_failed_status(
    status_code: int,
    expiry_statuses: frozenset[int] | None = None,
) -> bool:
    """Whether *status_code* is one the dispatcher treats as an auth failure.

    The single source of truth for the recognised set so the dispatcher's
    narrowing arm and this module agree on which statuses siphon into
    :func:`result_connector_auth_failed`.

    *expiry_statuses* is the profile-declared set for a profiled connector
    (``ExecutionProfile.expiry_statuses``); when supplied it is the
    authoritative set for that dispatch, so the profile's declaration feeds
    this classification arm and the session-retry harness from one source
    (#1973). When ``None`` -- every typed (hand-coded) connector, which has
    no profile -- the module global :data:`_AUTH_FAILED_STATUSES` is used,
    leaving typed-connector classification unchanged.
    """
    recognised = _AUTH_FAILED_STATUSES if expiry_statuses is None else expiry_statuses
    return status_code in recognised


#: The ``--data`` argument the restage hint names for ``meho vault kv put``.
#: It is a file, so the credential never stands on the command line. The CLI
#: reads it in ``loadJSONFlag`` (``cli/internal/cmd/vault/vault.go``); a Go
#: test there reads this constant from this file and checks that the CLI
#: accepts it. Keep the assignment on one line.
RESTAGE_KV_PUT_DATA_ARG: Final = "@<file>"
#: The JSON example of the restage hint: an empty value for each field, which
#: the reader fills in. MEHO's hide step replaces any other value of a field
#: named like ``password`` in the text a reader gets; an empty value stays.
_RESTAGE_JSON_EXAMPLE: Final = '{"username": "", "password": ""}'


#: The characters a stored value may hold to stand in a ready-to-paste
#: command of a hint: letters, digits, ``-``, ``_``, ``.`` and ``/``.
_SHELL_SAFE_RE: Final = re.compile(r"[A-Za-z0-9_./-]+")


def _shell_arg(value: str) -> str | None:
    """Return *value* quoted as one shell argument, or ``None``.

    The one helper for a stored value (a path, a mount, a target name) that
    a hint puts into a command line. ``None`` means the value holds a
    character outside the safe set, or starts with ``-``: the hint then shows
    the value on its own line and gives no ready-to-paste command. Quotes
    alone keep a POSIX shell line safe, but not every shell, and a line break
    inside quotes still splits the line.
    """
    if value.startswith("-") or _SHELL_SAFE_RE.fullmatch(value) is None:
        return None
    return shlex.quote(value)


def _restage_store(secret_ref: str) -> tuple[str, str]:
    """Split *secret_ref* into ``(store kind, store ref)`` as the credential read does.

    An explicit ``<kind>:`` prefix names the store; a ref without one belongs
    to the install's default store (``credential_backend``).
    """
    scheme = parse_credential_scheme(secret_ref)
    default_backend = scheme if scheme is not None else _restage_default_store()
    return split_credential_ref(secret_ref, default_backend=default_backend)


def _own_line(what: str, value: str) -> str:
    """Show a stored *value* that is not safe in a command on its own line."""
    return (
        f" The {what} holds characters a shell reads in its own way, so no "
        f"ready-to-paste command is shown. The {what} is on the next line:\n{value}\n"
    )


def _restage_target_word(target_name: str | None) -> str:
    """The target name as a command word, or the ``<target>`` placeholder."""
    quoted = _shell_arg(target_name) if target_name else None
    return quoted if quoted is not None else "<target>"


def _restage_target_own_line(target_name: str | None) -> tuple[str, str]:
    """``(own line, command word)`` for the target name in a hint command.

    A name outside the safe set is shown on its own line, and the command
    shows the ``<target>`` placeholder in its place.
    """
    word = _restage_target_word(target_name)
    if target_name and word == "<target>":
        return _own_line("target name", target_name), word
    return "", word


def _restage_find_ref(target_name: str | None) -> str:
    """The step that names how to read an unknown ``secret_ref``, and how to set one."""
    own_line, word = _restage_target_own_line(target_name)
    if own_line:
        lookup = "`meho targets describe <target>` with that name shows its secret_ref."
    else:
        lookup = f" `meho targets describe {word}` shows its secret_ref."
    return (
        f"{own_line}{lookup} When it shows none, set one with "
        f"`meho targets update {word} --secret-ref <ref>`."
    )


def _restage_vault_put(path: str | None) -> tuple[str, str]:
    """``(own line, command)`` of the ``meho vault kv put`` step for a Vault *path*.

    *path* ``None`` means the ref is not known: the command shows the
    ``<path>`` placeholder. A path outside the safe set is shown on its own
    line, and the command shows the ``<path>`` placeholder too.
    """
    mount = _shell_arg(DEFAULT_KV_MOUNT) or DEFAULT_KV_MOUNT
    quoted = _shell_arg(path) if path is not None else None
    own_line = _own_line("path", path) if path is not None and quoted is None else ""
    shown = quoted if quoted is not None else "<path>"
    return own_line, f"`meho vault kv put {mount} {shown} --data {RESTAGE_KV_PUT_DATA_ARG}`"


def _restage_vault_steps(put: str, *, path_note: str = "") -> str:
    """The file steps of a Vault restage, around the ``kv put`` command *put*."""
    return (
        f"write the corrected credential as a JSON object (for example "
        f"{_RESTAGE_JSON_EXAMPLE}, with each value filled in) into a file that "
        f"only you can read, store it with {put}{path_note} (the write waits for "
        f"a person's approval), delete the file, then retry."
    )


_RESTAGE_NEVER_ON_LINE: Final = "Never put the password on the command line."
_RESTAGE_GUIDE: Final = (
    "The steps are in docs-site/guides/targets-and-secrets.md (Store the credential through MEHO)."
)


#: A GSM version number. Any other version segment (``latest``, or an alias
#: such as ``stable``) follows the secret, so a new version needs no ref change.
_GSM_VERSION_NUMBER_RE: Final = re.compile(r"[0-9]+")


def _gsm_ref_pins_a_version(store_ref: str) -> bool:
    """Whether a GSM *store_ref* (``<project>/<secret>/versions/<n>``) pins a numbered version.

    Parsed as the GSM credential read does: the ``#<field>`` part is cut at
    the last ``#``, and the path is trimmed.
    """
    body, sep, _field = store_ref.rpartition("#")
    parts = (body if sep else store_ref).strip().split("/")
    return (
        len(parts) == 4
        and parts[2] == "versions"
        and _GSM_VERSION_NUMBER_RE.fullmatch(parts[3]) is not None
    )


def _restage_other_store(kind: str, store_ref: str, target_name: str | None) -> str:
    """The restage step for a ref of a store other than Vault."""
    if kind == "gsm" and _gsm_ref_pins_a_version(store_ref):
        own_line, word = _restage_target_own_line(target_name)
        with_name = " with that name" if own_line else ""
        space = "" if own_line else " "
        return (
            f"{own_line}{space}The secret_ref pins one version of the secret, so MEHO "
            f"reads only that version. Add the corrected credential as a new version "
            f"of that secret, set the target's secret_ref to the new version with "
            f"`meho targets update {word} --secret-ref <ref>`{with_name}, then retry."
        )
    return f" Store the corrected credential in the {kind!r} store at that ref, then retry."


def _restage_unknown_store(target_name: str | None, default_kind: str) -> str:
    """The restage steps when the target's ``secret_ref`` is not known."""
    _, put = _restage_vault_put(None)
    if default_kind == "vault":
        vault_ref = "a `vault:` ref, or a ref with no `<kind>:` prefix on this install"
    else:
        vault_ref = (
            f"a `vault:` ref; on this install a ref with no `<kind>:` prefix "
            f"is in the {default_kind!r} store"
        )
    return (
        f"{_restage_find_ref(target_name)} For a Vault ref ({vault_ref}), restage "
        f"it through MEHO: "
        + _restage_vault_steps(
            put, path_note=", where <path> is the ref without its `vault:` prefix"
        )
        + " For a ref of another store, store the corrected credential in that "
        "store at that ref, then retry."
    )


def _restage_default_store() -> str:
    """The install's default credential store; the settings default when they cannot load."""
    try:
        return get_settings().credential_backend
    except Exception:  # the error path never raises
        return DEFAULT_CREDENTIAL_BACKEND


def _auth_restage_remediation(target_name: str | None, secret_ref: str | None) -> str:
    """The restage-the-stale-credential remediation clause (#2329).

    Names the target and its ``secret_ref`` when known, mirroring the #2091
    ``connector_vault_forbidden`` remediation shape (state the likely cause,
    name the exact thing to fix, give the command). The credential is most
    likely stale because the target's service-account password was rotated
    upstream while the backplane-side copy lagged -- the routine event
    the filing (#2329) documents -- so the fix is to restage the credential,
    not to widen a policy.

    The ref is read as the credential read reads it: trimmed, then split by
    :func:`_restage_store`. A Vault ref gives
    ``meho vault kv put secret <path> --data @<file>``, with the path without
    its ``vault:`` prefix: the JSON object comes from a file that only the
    reader can read, so no credential value stands on the command line. A
    ref of another store gives no Vault command: the hint says to store the
    credential in that store at that ref, or, for a GSM ref that pins one
    version, to add a new version and point the ref at it. Without a ref the
    hint names how to read and set one, and the steps for each store. A
    stored value goes into a command only through :func:`_shell_arg`.
    """
    ref = (secret_ref or "").strip()
    who = f"target {target_name!r}" if target_name else "this target"
    ref_clause = f" (secret_ref {ref!r})" if ref else ""
    lead = (
        f"the credential for {who}{ref_clause} appears stale or wrong -- most "
        f"likely the upstream service-account password was rotated while the"
    )
    tail = f" {_RESTAGE_NEVER_ON_LINE} {_RESTAGE_GUIDE}"
    if not ref:
        steps = _restage_unknown_store(target_name, _restage_default_store())
        return f"{lead} stored copy lagged.{steps}{tail}"
    kind, path = _restage_store(ref)
    if kind != "vault":
        steps = _restage_other_store(kind, path, target_name)
        return (
            f"{lead} copy in the {kind!r} credential store lagged.{steps} {_RESTAGE_NEVER_ON_LINE}"
        )
    own_line, put = _restage_vault_put(path)
    space = "" if own_line else " "
    return (
        f"{lead} backplane-side Vault copy lagged.{own_line}{space}Restage it "
        f"through MEHO: {_restage_vault_steps(put)}{tail}"
    )


def _auth_scheme_remediation(target_name: str | None) -> str:
    """The check-the-auth-scheme remediation clause (#2400).

    Emitted only on the ``after_relogin`` stage: a forced re-login SUCCEEDED
    yet the fresh session was still rejected, so the credential logs in fine
    and restaging it is the wrong fix. The actionable cause is a mismatched
    auth scheme / ``auth_model`` between the connector and the appliance (the
    #2395 vROps class, where stateless Basic was presented to an appliance
    that only accepts an acquired-token session). Names no CLI command --
    the fix is a connector/target-config correction, not a Vault write.
    """
    who = f"target {target_name!r}" if target_name else "this target"
    return (
        f"the credential for {who} logs in fine (the forced re-login "
        f"succeeded) but the fresh session was still rejected, so this is not a "
        f"stale credential -- do NOT restage. Verify the target's auth_model / "
        f"authorization scheme against what the connector and the appliance "
        f"expect."
    )


def _auth_missing_right_remediation(target_name: str | None) -> str:
    """The give-the-account-the-right remediation clause.

    For a sign-in that the system answered with "the account lacks a right":
    the credential works, so restaging it is the wrong fix. Names no command:
    the right is given in the product's own user and role settings.
    """
    who = f"target {target_name!r}" if target_name else "this target"
    return (
        f"In the product's own user and role settings, give the account of "
        f"{who} the right this operation needs. The credential works, so do not "
        f"change the stored credential."
    )


#: A clause that tells the reader to try the call again ("..., then retry.").
_RETRY_CLAUSE_RE: Final = re.compile(
    r",?\s+(?:and\s+)?then\s+(?:retry|try again|call again)\b[^.]*", re.IGNORECASE
)
#: A sentence that tells the reader to try the call again ("Try again.").
_RETRY_SENTENCE_RE: Final = re.compile(
    r"(?<!not )\b(?:retry|try again|call again)\b", re.IGNORECASE
)
_SENTENCE_SPLIT_RE: Final = re.compile(r"(?<=[.!?])\s+")


def _without_retry_advice(text: str) -> str:
    """Return *text* without any advice to send the call again.

    Used for a change whose outcome is unknown: the change may already be
    made, so the only advice is to check the target and make a new request.
    A "then retry" clause is cut, and a sentence that still asks for a
    retry is left out.
    """
    text = _RETRY_CLAUSE_RE.sub("", text)
    sentences = _SENTENCE_SPLIT_RE.split(text)
    return " ".join(s for s in sentences if not _RETRY_SENTENCE_RE.search(s))


#: Shared doc-reference tail every ``connector_auth_failed`` summary ends with.
_AUTH_FAILED_DOC_TAIL = (
    "See docs/architecture/connector-auth.md for the connector auth contract "
    "and docs/codebase/error-message-shape.md for the dispatch error convention."
)


def _auth_failed_summary(
    *,
    stage: Literal["establish", "dispatch", "after_relogin", "call"],
    status_label: str,
    host: str,
    remediation: str,
    relogin: Literal["not_available", "attempted_failed", "reestablished"],
    over_http: bool,
    session_ended: bool = False,
    missing_right: bool = False,
) -> str:
    """Compose the stage-aware operator-facing ``connector_auth_failed`` summary (#2400).

    The text describes what the dispatcher **actually did**, not a
    one-size-fits-all story. Three stages:

    * ``establish`` -- the login POST itself was rejected (a
      :class:`ConnectorAuthError`). ``relogin == "attempted_failed"`` narrows
      it to a re-login POST rejected after a mid-session expiry.
    * ``dispatch`` -- an auth-class status from a connector with **no**
      ``invalidate_session`` hook: no session stage happened, so no re-login
      was attempted. The old "already re-logged-in and retried once" claim
      was false here and is dropped.
    * ``after_relogin`` -- the **only** stage that re-logged in: the forced
      re-establish SUCCEEDED and the fresh session was still rejected, so the
      "already re-logged-in and retried once" sentence lives here alone.
    * ``call`` -- a connector rejected a normal call on a live session with
      an auth/permission fault that a fresh login cannot fix (#3566), so no
      re-login was tried. With *session_ended* (the cause
      ``session_ended_<status>_not_resent``) the summary says first that the
      login session ended and that MEHO did not send the operation again.

    *status_label* is ``HTTP <status>`` when the connector got a real HTTP
    status, else ``cause <cause>``. With ``over_http=False`` (a database
    login, for example) the establish text says that the system refused
    the login, not that an HTTP login was rejected (#6154). With
    *missing_right* the establish text says that the system accepted the
    credential but the account lacks a right, not that it refused the
    credential.
    """
    if stage == "call" and session_ended:
        return (
            f"connector_auth_failed: the login session ended ({status_label}) "
            f"for {host}, and MEHO did not send the operation again. "
            f"{remediation} {_AUTH_FAILED_DOC_TAIL}"
        )
    if stage == "call":
        return (
            f"connector_auth_failed: the upstream rejected this call with an "
            f"auth/permission fault ({status_label}) for {host}. "
            f"{remediation} {_AUTH_FAILED_DOC_TAIL}"
        )
    if stage == "establish":
        if missing_right:
            lead = (
                f"connector_auth_failed: the account lacks a right it needs "
                f"({status_label}) -- the system at {host} accepted the "
                f"credential, but the account may not do this. Give the account "
                f"the missing right."
            )
        elif over_http:
            lead = (
                f"connector_auth_failed: the login itself was rejected "
                f"({status_label}) for {host} -- the credential was refused at "
                f"session establish."
            )
        else:
            lead = (
                f"connector_auth_failed: the system at {host} refused the login "
                f"({status_label}) -- the credential was refused at session "
                f"establish."
            )
        if relogin == "attempted_failed":
            lead = (
                f"{lead} This followed a forced re-login after a mid-session "
                f"auth-class status; the re-login POST was itself rejected."
            )
        return f"{lead} {remediation} {_AUTH_FAILED_DOC_TAIL}"
    if stage == "after_relogin":
        return (
            f"connector_auth_failed: the upstream returned an auth/session "
            f"failure ({status_label}) for {host}. The session was already "
            f"re-logged-in and retried once on a session-expiry status, and the "
            f"fresh session was still rejected. {remediation} "
            f"{_AUTH_FAILED_DOC_TAIL}"
        )
    return (
        f"connector_auth_failed: the upstream returned an auth/session failure "
        f"({status_label}) for {host}. The connector reached the host but "
        f"its per-request credential was rejected; this connector holds no "
        f"re-loginable session (no invalidate_session hook), so no re-login was "
        f"attempted. {remediation} If this persists after restaging, verify the "
        f"target's auth scheme / auth_model against what the appliance expects. "
        f"{_AUTH_FAILED_DOC_TAIL}"
    )


def result_connector_auth_failed(
    op_id: str,
    exc: httpx.HTTPStatusError | ConnectorAuthError,
    target: Any,
    duration_ms: float,
    *,
    relogin: Literal["not_available", "attempted_failed", "reestablished"] = "not_available",
    changes_target: bool = False,
) -> OperationResult:
    """Connector raised an upstream **auth/session failure** on dispatch.

    *changes_target* is ``True`` for an operation that may change the target.
    When the refusal came after the change was sent (any stage but
    ``establish``), the result carries ``execution_outcome: uncertain`` and
    ``retry: False`` with the advice that a person checks the target first.
    A refused login (stage ``establish``) stays a plain failure.

    T5 (#1804) of the G0.26 v0.16.0 dogfood-hardening Initiative (#1800),
    the auth-class sibling of :func:`result_connector_http_403` (#1649)
    and :func:`result_connector_tls_verify_failed` (#1782). A dispatch
    whose backing credential is missing / invalid / expired -- or whose
    target ``auth_model`` is wrong -- surfaces as an
    :exc:`httpx.HTTPStatusError` with an auth-class status
    (:data:`_AUTH_FAILED_STATUSES`: ``401``, plus vRLI's ``440``).

    ``401`` is the load-bearing case and is connector-agnostic. Routing
    it through :func:`result_connector_error` flattened that into an
    opaque ``connector_error: HTTPStatusError`` with the cause buried in
    ``extras["exception_message"]``, which is exactly the diagnosability
    gap that made the #1798 vRLI dispatch (seen as ``connector_error
    (440)``) look like a stub-auth problem.

    #2400 makes the ``cause`` and the summary **stage-aware** so the text
    describes what the dispatcher actually did, keyed on the ``relogin``
    discriminator the dispatcher threads in:

    * ``session_establish_<status>`` (``ConnectorAuthError``) -- the login
      POST itself was rejected; restaging the credential is the right fix.
    * ``dispatch_<status>`` (``relogin="not_available"``) -- an auth-class
      status on a connector with **no** ``invalidate_session`` hook. No
      session stage happened, so no re-login was attempted; the earlier
      blanket "the session was already re-logged-in and retried once" claim
      was false here (the #2067 retry is gated on the hook) and is dropped.
    * ``session_dispatch_<status>_after_relogin``
      (``relogin="reestablished"``) -- the dispatcher forced a re-login that
      SUCCEEDED and the fresh session was still rejected. The credential logs
      in fine, so this is a scheme / ``auth_model`` problem, NOT a stale
      credential -- the remediation says do NOT restage. This is the only
      stage that carries the "already re-logged-in and retried once" sentence.

    The old ambiguous ``session_dispatch_<status>`` (no qualifier) is no
    longer emitted on any path; consumers that matched on ``session_dispatch_``
    now match only the genuinely-had-a-session ``_after_relogin`` case.

    This builder names the **host** (read from ``target.host`` -- the
    operator's own configured value, so not an info-leak per
    ``docs/codebase/error-message-shape.md``, the same reasoning as the
    TLS builder and the ``/ui/auth/login`` 503 naming the operator's env
    vars), the **status**, the likely **cause** (session/credential
    expiry or a misconfigured ``auth_model``), and the **remediation**
    (verify the target's Vault credential and its ``auth_model``). The
    upstream body message (when present) tails the operator-facing
    string. ``target`` is typed :class:`typing.Any` because the
    dispatcher threads the live ORM/duck-typed target through; only
    ``.host`` is read, with a ``getattr`` guard so a target shape without
    it degrades to a bare host label rather than raising inside the
    never-raises error path.

    #2329 makes this builder serve **both** the mid-session recovery path
    (an :exc:`httpx.HTTPStatusError` reaching the dispatcher's
    ``except httpx.HTTPStatusError`` arm after the #2067 re-login retry
    exhausts) **and** the *session-establish* path (a
    :class:`~meho_backplane.connectors._shared.vcf_auth.ConnectorAuthError`
    raised family-wide when a login POST returns 401/403). Both surface the
    same ``connector_auth_failed`` code, so a consumer switches on it
    regardless of *when* auth died -- the convergence the filing asked for.
    The ``extras.cause`` sub-code distinguishes the stages (#2400):
    ``session_establish_<status>`` vs ``dispatch_<status>`` vs
    ``session_dispatch_<status>_after_relogin``.

    ``extras`` carries the machine-usable fields an agent can branch on
    without re-parsing the transport error: ``error_code``, ``cause`` (the
    stage-and-status sub-code), ``http_status`` (the actual auth-class
    status), ``target`` (the target name), ``host``, ``secret_ref`` (the
    Vault ref to restage, when known), ``remediation`` (the restage hint),
    ``raw_message`` (the connector's original establish message, preserved
    for debugging per #2329), and ``upstream_message`` (the upstream body's
    ``message`` when JSON, else capped raw text, ``None`` when empty --
    shared with the 403/422 builders via :func:`_http_upstream_message`).
    Like the other upstream-HTTP builders, it also adds ``upstream_fault``
    (``{type, faultstring}``) when the body is a vim fault, or when the
    exception carries a parsed SOAP fault from the ESXi path (#3567).
    """
    stage: Literal["establish", "dispatch", "after_relogin", "call"]
    if isinstance(exc, ConnectorAuthError):
        # Usually a login POST was rejected -- the establish stage, whichever
        # call site raised it (first establish, or a forced re-login whose
        # POST was itself rejected -- ``relogin == "attempted_failed"``). The
        # ``session_establish_<status>`` cause is unchanged (#2400). A
        # connector that classifies an auth fault on a normal call says so
        # with ``exc.stage`` (``call`` / ``after_relogin``, #3566).
        stage = exc.stage
        status_code = exc.status_code
        cause = exc.cause
        raw_message: str | None = _sanitize_free_text(str(exc))
        target_name = exc.target_name or getattr(target, "name", None)
        host = exc.host or getattr(target, "host", None) or "the target host"
        secret_ref = (
            exc.secret_ref if exc.secret_ref is not None else getattr(target, "secret_ref", None)
        )
        # The underlying transport error (chained via ``raise ... from``)
        # may carry a useful upstream body message; read it opportunistically.
        underlying = exc.__cause__
        upstream_response: httpx.Response | None = (
            underlying.response if isinstance(underlying, httpx.HTTPStatusError) else None
        )
    else:
        upstream_response = exc.response
        status_code = upstream_response.status_code
        raw_message = None
        target_name = getattr(target, "name", None)
        host = getattr(target, "host", None) or "the target host"
        secret_ref = getattr(target, "secret_ref", None)
        # #2400: the HTTPStatusError branch is stage-aware on ``relogin``.
        # ``reestablished`` -- the dispatcher forced a re-login that SUCCEEDED
        # and the fresh session was still rejected (keep the ``session_``
        # prefix + the ``_after_relogin`` qualifier). Anything else means no
        # session stage happened (no ``invalidate_session`` hook), so the
        # cause drops the misleading ``session_`` prefix entirely.
        if relogin == "reestablished":
            stage = "after_relogin"
            cause = f"session_dispatch_{status_code}_after_relogin"
        else:
            stage = "dispatch"
            cause = f"dispatch_{status_code}"
    upstream_message = (
        _http_upstream_message(upstream_response) if upstream_response is not None else None
    )
    missing_right = (
        stage == "establish"
        and isinstance(exc, ConnectorAuthError)
        and exc.reason == AUTH_REASON_MISSING_RIGHT
    )
    if isinstance(exc, ConnectorAuthError) and exc.remediation:
        # The connector named a more specific fix than the stage default
        # (#3865, #3566).
        remediation = exc.remediation
    elif stage == "after_relogin":
        remediation = _auth_scheme_remediation(target_name)
    elif missing_right:
        remediation = _auth_missing_right_remediation(target_name)
    else:
        remediation = _auth_restage_remediation(target_name, secret_ref)
    uncertain = changes_target and stage != "establish"
    if uncertain:
        remediation = _without_retry_advice(remediation)
    # #6154: a connector that does not use HTTP (a database login, for
    # example) still passes a status code; the text then names its own
    # cause instead of an HTTP status it never got.
    over_http = exc.over_http if isinstance(exc, ConnectorAuthError) else True
    summary = _auth_failed_summary(
        stage=stage,
        status_label=f"HTTP {status_code}" if over_http else f"cause {cause}",
        host=host,
        remediation=remediation,
        relogin=relogin,
        over_http=over_http,
        session_ended=cause.startswith("session_ended_"),
        missing_right=missing_right,
    )
    if uncertain:
        summary = _without_retry_advice(summary)
    if upstream_message is not None:
        summary = f"{summary}{UPSTREAM_SAID}{upstream_message}"
    extras: dict[str, Any] = {
        "error_code": "connector_auth_failed",
        "cause": cause,
        "http_status": status_code,
        "target": target_name,
        "host": host,
        "secret_ref": secret_ref,
        "remediation": remediation,
        "raw_message": raw_message,
        "upstream_message": upstream_message,
    }
    if upstream_response is not None:
        _add_upstream_fault(extras, upstream_response)
    _add_attached_upstream_fault(extras, exc)
    if uncertain:
        extras["execution_outcome"] = UNCERTAIN_OUTCOME
        extras["retry"] = False
        if LOGIN_ENDED_ADVICE not in remediation:
            remediation = f"{remediation} {LOGIN_ENDED_ADVICE}"
            extras["remediation"] = remediation
        if LOGIN_ENDED_ADVICE not in summary:
            summary = f"{summary} {LOGIN_ENDED_ADVICE}"
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras=extras,
    )


#: HTTP methods with which hvac changes a secret.
_VAULT_WRITE_METHODS = frozenset({"PUT", "POST", "PATCH", "DELETE"})


def _vault_path_of(exc: BaseException) -> str | None:
    """Return the Vault API path hvac names in *exc*, without the address.

    hvac keeps the full request URL (``https://<vault>/v1/<path>``) on
    ``exc.url``. Only ``<path>`` is returned, so an answer can name the
    refused path without the Vault address. ``None`` when there is no URL.
    """
    url = getattr(exc, "url", None)
    if not isinstance(url, str) or not url:
        return None
    path = urlsplit(url).path
    if path.startswith("/v1/"):
        path = path[len("/v1/") :]
    path = path.strip("/")
    return path or None


def result_connector_vault_forbidden(
    op_id: str,
    exc: BaseException,
    target: Any,
    duration_ms: float,
    expected_secret_ref: str | None = None,
) -> OperationResult:
    """Vault denied a read/write with **permission denied** during dispatch.

    The Vault-authorization sibling of :func:`result_connector_http_403`
    and :func:`result_connector_auth_failed`. The policy MEHO reads Vault
    with is deploy-owned and re-applied on every upgrade, so every shape
    warns against widening it. Three shapes:

    * **the target's own ref** (*exc* is
      :exc:`~meho_backplane.connectors._shared.vault_creds.TargetSecretForbiddenError`,
      raised by the shared credential loader) — names the target and its
      ``secret_ref`` (taken from *exc*). When the ref is the default path
      MEHO builds from the target name (*expected_secret_ref*), the answer
      says so and advises a path MEHO may read plus
      ``meho targets update <name> --secret-ref <path>``. Otherwise it
      names the likely out-of-subtree cause and the expected path. The
      answer holds no hvac text and no Vault address: ``extras`` has no
      ``exception_message`` and the ``error`` has no ``Vault said:`` tail.
    * **another path on a target with a ``secret_ref``** (a plain hvac
      ``Forbidden``, for example a handler that reads a second Vault
      path) — does not blame the target's ``secret_ref``. It names the
      refused path (``extras.refused_path``, the path only, never the
      Vault address) and holds no hvac text either.
    * **no target / no ref** (a typed ``vault.*`` op denied by the Vault
      ACL itself) — a generic Vault-authorization cause that names the
      requested path in ``error``. ``extras.exception_message`` is a
      sentence MEHO wrote.

    Every shape logs the store's text as ``vault_request_failed``.

    ``target`` is typed :class:`typing.Any` because the dispatcher
    threads the live ORM/duck-typed target (or ``None``) through; only
    ``.name`` / ``.secret_ref`` are read, with ``getattr`` guards so any
    target shape degrades gracefully inside the never-raises error path.
    ``extras`` always carries ``error_code`` / ``secret_ref`` /
    ``secret_ref_derived`` / ``expected_secret_ref`` / ``exception_class``
    so an agent can branch without re-parsing the text.
    """
    log_store_error(exc, op_id=op_id)
    own_ref = isinstance(exc, TargetSecretForbiddenError)
    if isinstance(exc, TargetSecretForbiddenError):
        secret_ref: Any = exc.secret_ref
        target_name = exc.target_name
        # The stable class name of the Vault answer, not the loader's wrapper.
        exception_class = type(exc.__cause__ or exc).__name__
    else:
        secret_ref = getattr(target, "secret_ref", None)
        target_name = getattr(target, "name", None) or "the target"
        exception_class = type(exc).__name__
    # Call-time import: ``tenant_paths`` pulls in the Vault ops module.
    from meho_backplane.connectors.vault.tenant_paths import secret_ref_matches

    derived = secret_ref_matches(str(secret_ref) if secret_ref else None, expected_secret_ref)
    extras: dict[str, Any] = {
        "error_code": "connector_vault_forbidden",
        "secret_ref": secret_ref,
        "secret_ref_derived": derived,
        "expected_secret_ref": expected_secret_ref,
        "exception_class": exception_class,
    }
    if own_ref and derived:
        summary = (
            f"connector_vault_forbidden: Vault denied the credential read for "
            f"{target_name} (permission denied). The secret_ref {secret_ref!r} "
            f"is the default path MEHO builds from the target name. MEHO set it "
            f"when the target was added without a secret_ref, or a person set "
            f"the same path. This install does not let MEHO read that path. To "
            f"fix, store the credential at another path MEHO may read (not "
            f"{secret_ref!r}), then run "
            f"`meho targets update {target_name} --secret-ref <path>` and "
            f"retry. Do NOT widen the backplane's Vault policy — it is "
            f"deploy-owned and re-applied on every upgrade. See "
            f"docs/codebase/connectors-vault-tenant-scope.md for the "
            f"namespace convention and "
            f"docs/codebase/error-message-shape.md for the dispatch error "
            f"convention."
        )
    elif own_ref:
        expected_clause = (
            f"stage the credential at {expected_secret_ref!r} on the 'secret' mount "
            if expected_secret_ref is not None
            else "stage the credential under 'tenants/<tenant_id>/<name>' on the 'secret' mount "
        )
        summary = (
            f"connector_vault_forbidden: Vault denied the credential read for "
            f"{target_name} (permission denied). The target's secret_ref "
            f"{secret_ref!r} is most likely outside the operator's readable "
            f"per-tenant subtree — the canonical layout stores a target's "
            f"credential at 'tenants/<tenant_id>/<name>' (#1723, enforced by "
            f"the rendered VAULT_KV_TENANT_SCOPE_PREFIX). To fix, "
            f"{expected_clause}or at another path MEHO may read, and update "
            f"the target's secret_ref "
            f"(`meho targets update {target_name} --secret-ref <path>`), then "
            f"retry. Do NOT widen the backplane's Vault policy — it is "
            f"deploy-owned and re-applied on every upgrade. See "
            f"docs/codebase/connectors-vault-tenant-scope.md for the "
            f"namespace convention and "
            f"docs/codebase/error-message-shape.md for the dispatch error "
            f"convention."
        )
    elif secret_ref:
        refused_path = _vault_path_of(exc)
        extras["refused_path"] = refused_path
        refused = repr(refused_path) if refused_path else "a Vault path"
        # hvac keeps the request method on the error: PUT, POST, PATCH and
        # DELETE change a secret, the rest read it.
        method = str(getattr(exc, "method", None) or "").upper()
        action = "write" if method in _VAULT_WRITE_METHODS else "read"
        summary = (
            f"connector_vault_forbidden: Vault refused to {action} {refused} for "
            f"this operation on {target_name} (permission denied). This is not "
            f"the target's own secret_ref: the operation {action}s a second Vault "
            f"path, and this install does not let MEHO {action} it. Check the path "
            f"the operation names (for example in its parameters) and use a "
            f"path MEHO may {action}. Do NOT widen the backplane's Vault policy — "
            f"it is deploy-owned and re-applied on every upgrade. See "
            f"docs/codebase/connectors-vault-tenant-scope.md for the "
            f"namespace convention and "
            f"docs/codebase/error-message-shape.md for the dispatch error "
            f"convention."
        )
    else:
        summary = (
            "connector_vault_forbidden: Vault denied this operation "
            "(permission denied) under the operator's identity. The "
            "requested path is outside what the operator's Vault ACL policy "
            "/ tenant scope grants — per-tenant secrets live under "
            "'tenants/<tenant_id>/...' on the 'secret' mount (#1723). Check "
            "the requested path against that convention and the deploy's "
            "Vault policy for the meho role. See "
            "docs/codebase/connectors-vault-tenant-scope.md for the "
            "namespace convention and "
            "docs/codebase/error-message-shape.md for the dispatch error "
            "convention."
        )
        # Target-less denial: name only the requested path, never the store's
        # text or address.
        requested_path = _vault_path_of(exc)
        if requested_path:
            summary = f"{summary} The requested path is {requested_path!r}."
        extras["exception_message"] = STORE_REFUSED_TEXT
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras=extras,
    )


#: Setup-doc anchor the write-identity-forbidden remediation points at.
#: Kept as a module constant so the operator-facing text and the machine
#: ``extras["doc_ref"]`` stay single-sourced.
_VAULT_WRITE_POLICY_DOC = "docs/cross-repo/connector-vault-policy.md"


def _vault_write_target_clause(target_name: str | None, vault_role: str | None) -> str:
    """Name the acting vault target and its role, or ``""`` when unknown (#3716)."""
    if not target_name:
        return ""
    if vault_role:
        return f" It was dispatched on target {target_name!r} under vault_role {vault_role!r}."
    return (
        f" It was dispatched on target {target_name!r}, which sets no vault_role "
        f"override, so the role came from the deployment's fallback chain "
        f"(for a check run: the check-runner role, or the global default when "
        f"it is unset; otherwise: the per-tenant role, then the global default)."
    )


def result_connector_vault_write_forbidden(
    op_id: str,
    exc: BaseException,
    duration_ms: float,
    *,
    write_path: str | None,
    identity_hint: str | None = None,
    target_name: str | None = None,
    vault_role: str | None = None,
) -> OperationResult:
    """A KV-v2 write was denied by Vault RBAC (post-approval write-identity gap).

    #2331 (Initiative #2364). The write-side sibling of
    :func:`result_connector_vault_forbidden` (#2091). The four-eyes flow
    can succeed end to end — park → approve → re-dispatch — and the write
    still fails at Vault's ACL because the identity the connector dispatches
    with lacks the required capability on the path the op authorizes against
    (``create``/``update`` on ``<mount>/data/<path>`` for ``put``,
    ``read``/``update`` there for ``patch`` — #4831,
    ``update`` on ``<mount>/delete/<path>`` for the ``vault.kv.delete``
    version soft-delete — #3274; ``read``/``delete`` on
    ``<mount>/metadata/<path>`` for the permanent
    ``vault.kv.metadata.delete`` — #3424). Routing that denial through the
    read-oriented :func:`result_connector_vault_forbidden` mis-describes it:
    that builder talks about a target's ``secret_ref`` being outside the
    readable per-tenant subtree, which does not apply to a typed
    ``vault.kv.*`` write (the write authorizes against the operator's own
    templated write path, not a target credential read). This builder names
    the **write** cause instead — the exact path Vault denied, the acting
    identity, the write-policy stanza to add — so the operator sees the
    actionable problem rather than a bare ``permission denied`` or a
    misleading read-path diagnosis.

    Unlike the read builder there is no ``secret_ref`` to fabricate: the
    path is the op's own authorization path (rendered by the caller via
    :func:`~meho_backplane.connectors.vault.ops.vault_kv_write_target_path`),
    and the identity hint is the dispatching / reviewing operator's ``sub``.
    The remediation names two fixes, cheapest first (#3716). The write runs
    under the operator's token logged in with the dispatch target's
    ``extras["vault_role"]`` (#3274), so the first fix is to check that role
    and run the same write on a vault target whose role can already write
    the path — no policy change. Only when no such target exists does it
    point at the write-capability stanza (§6.1) and the
    ``sys/capabilities-self`` probe (§6.2), and repeat the
    do-NOT-widen-the-shared-policy warning: the grant is per-operator
    templated, not a role-wide widen. ``target_name`` / ``vault_role`` name
    the acting target and its role in the text when the caller knows them.

    ``extras`` carries the machine-usable fields
    (``error_code`` / ``path`` / ``identity_hint`` / ``doc_ref`` /
    ``exception_class`` / ``exception_message``) so an agent can branch on
    the write-identity gap without re-parsing the text (#1141 convention).
    ``exception_message`` is a sentence MEHO wrote. The store's text goes
    to the server log as ``vault_request_failed``.
    """
    log_store_error(exc, op_id=op_id)
    path_clause = f" on {write_path!r}" if write_path else ""
    identity_clause = (
        f" The write dispatched under identity {identity_hint!r}." if identity_hint else ""
    )
    target_clause = _vault_write_target_clause(target_name, vault_role)
    # #3274: the capability + path kind is op-aware. A version soft-delete
    # (``vault.kv.delete``) authorizes with ``update`` on the ``/delete/``
    # path; ``put`` with ``create``/``update`` on the ``/data/`` path; ``patch``
    # reads before it writes, so ``read``/``update`` there (#4831). Keep the
    # message consistent with the ``write_path`` rendered by
    # ``vault_kv_write_target_path`` so the two never disagree. The permanent
    # delete (#3424) reads and deletes on the ``/metadata/`` path.
    if op_id == "vault.kv.delete":
        capability_clause = "lacks 'update' on that delete path"
    elif op_id == "vault.kv.metadata.delete":
        capability_clause = "lacks 'read' or 'delete' on that metadata path"
    elif op_id == "vault.kv.patch":
        capability_clause = "lacks 'read'/'update' on that data path"
    else:
        capability_clause = "lacks 'create'/'update' on that data path"
    summary = (
        f"vault_write_identity_forbidden: Vault denied the KV-v2 write{path_clause} "
        f"(permission denied). The approval handshake succeeded, but the identity "
        f"the connector dispatched the write with {capability_clause}.{identity_clause}"
        f"{target_clause} "
        f"This is a deploy write-identity gap, not a bug in the approve→execute flow. "
        f"Fix it in this order: (1) check the target's vault_role — the write runs "
        f"under the operator's token and the vault_role of the target it is "
        f"dispatched on, so another registered vault target may already hold this "
        f"path under a broader role; dispatch the same write there (no policy "
        f"change). (2) Otherwise add the per-operator write-capability stanza (§6.1) "
        f"so the dispatching/reviewing operator's token can write the path, and "
        f"verify it with the 'sys/capabilities-self' probe (§6.2). Do NOT widen the "
        f"backplane's shared Vault policy — the write grant is per-operator "
        f"templated. See {_VAULT_WRITE_POLICY_DOC} §6 for the write-identity contract."
    )
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras={
            "error_code": "vault_write_identity_forbidden",
            "path": write_path,
            "identity_hint": identity_hint,
            "doc_ref": f"{_VAULT_WRITE_POLICY_DOC}#6-kv-v2-write-surface",
            "exception_class": type(exc).__name__,
            "exception_message": STORE_REFUSED_TEXT,
        },
    )


def result_write_capability_denied(
    op_id: str, preflight: Mapping[str, Any], duration_ms: float
) -> OperationResult:
    """Park refused: the park-time permission check says the write will fail (#3542).

    The op needs approval, and its park-time permission preflight
    (``vault.kv.*`` writes probe ``sys/capabilities-self``) returned
    ``will_be_denied: true``. Parking it would ask a person to approve a
    write that the identity cannot perform, so MEHO refuses instead: no
    approval row is written and the caller gets this result to fix the
    write grant and call again. ``status`` is ``"denied"`` with a distinct
    ``error_code``.

    *preflight* is the secret-free preflight dict (capability names, path,
    reason). Its ``granted`` / ``required`` / ``path`` / ``reason`` fields
    ride in ``extras`` next to the ``doc_ref`` for the write policy. The
    ``reason`` may hold a probe exception class or a target lookup problem,
    so it goes through :func:`_sanitize_free_text`. A check that is not a
    Vault check sets ``remediation`` (the next step) and ``doc_ref``; without
    them the text points at the Vault write policy.
    """
    path = preflight.get("path")
    granted = list(preflight.get("granted") or [])
    required = list(preflight.get("required") or [])
    reason = preflight.get("reason")
    reason = _sanitize_free_text(str(reason)) if reason else None
    detail = f" on {path!r}" if path else ""
    if required:
        detail += f" (needs {required}, has {granted})"
    if reason:
        detail += f" (check result: {reason})"
    # A check of another vendor names its own next step and doc.
    remediation = preflight.get("remediation")
    doc_ref = preflight.get("doc_ref")
    if not isinstance(remediation, str) or not remediation:
        remediation = (
            f"Add the write grant (see {_VAULT_WRITE_POLICY_DOC} section 6), "
            "then call the operation again."
        )
    if not isinstance(doc_ref, str) or not doc_ref:
        doc_ref = f"{_VAULT_WRITE_POLICY_DOC}#6-kv-v2-write-surface"
    summary = (
        f"write_capability_denied: the identity this write runs under cannot "
        f"perform it{detail}. MEHO did not create an approval request, because "
        f"the write would fail after approval. {remediation}"
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"denied: {summary}",
        duration_ms=duration_ms,
        extras={
            "error_code": "write_capability_denied",
            "path": path,
            "granted": granted,
            "required": required,
            "reason": reason,
            "doc_ref": doc_ref,
        },
    )


#: The three remediation clauses the ``connector_tls_verify_failed``
#: message names, in preference order (most secure first). Kept as module
#: constants so the builder body stays under the size budget and the
#: operator-facing text is auditable in one place.
_TLS_REMEDIATION_SECURE: str = (
    "Preferred (global): make meho trust the endpoint's certificate chain -- "
    "point SSL_CERT_FILE at a CA bundle that includes the issuing CA, or "
    "inject the internal-CA / self-signed cert into the chart trust-bundle, "
    "so verification succeeds without weakening it."
)
#: T5 (#1784). The secure per-target supersession of ``verify_tls=false``:
#: pin the appliance's CA on the target itself. Keeps CERT_REQUIRED +
#: hostname verification on (the govc-thumbprint pattern), so -- unlike the
#: last resort below -- the channel stays authenticated against a MITM.
#: Named ahead of ``verify_tls=false`` because it is the preferred fix when
#: the global bundle can't be changed.
_TLS_REMEDIATION_CA_PIN: str = (
    "Preferred (per-target): pin this appliance's CA on the target itself -- "
    "set tls_ca_pin to its CA/cert PEM. meho then trusts that specific CA "
    "while keeping certificate-chain AND hostname verification on, so the "
    "channel stays protected against a man-in-the-middle. Use this when you "
    "can't add the CA to the global bundle above."
)
_TLS_REMEDIATION_LAST_RESORT: str = (
    "Last resort: set verify_tls=false on this target to skip TLS "
    "verification for it alone (audited, per-target, never global). This "
    "still forwards the target's resolved credential over the unverified "
    "channel, exposing it to a man-in-the-middle -- use only against a "
    "trusted-network appliance you cannot yet pin a CA for, and prefer "
    "tls_ca_pin above."
)

#: A target that already has ``tls_ca_pin`` must not be told to set one
#: (#3867). The pin no longer matches what the host presents, typically
#: because the host certificate was re-issued (for example by the VMCA of
#: the vCenter the host joined).
_TLS_REMEDIATION_STALE_PIN: str = (
    "This target already has tls_ca_pin, but the pin no longer matches the "
    "certificate the host presents now -- the pin is stale. The host "
    "certificate was probably re-issued. Check the presented certificate "
    "below, then re-pin on purpose: set tls_ca_pin to the CA that issued "
    "it. For an ESXi host or a vCenter whose certificates come from the "
    "VMCA, pin the VMCA root CA, not the host certificate, so the next "
    "re-issue does not break the target again."
)


def _stale_pin_extras(presented: Mapping[str, str] | None) -> dict[str, Any]:
    """The presented leaf, or a note that it could not be read."""
    if presented is None:
        return {"presented_certificate": None}
    return {
        "presented_certificate": {
            "issuer": _sanitize_free_text(presented["issuer"]),
            "subject": _sanitize_free_text(presented["subject"]),
            "sha256": presented["sha256"],
        }
    }


def result_connector_tls_verify_failed(
    op_id: str,
    exc: BaseException,
    target: Any,
    duration_ms: float,
    presented: Mapping[str, str] | None = None,
) -> OperationResult:
    """Connector dispatch failed TLS certificate verification.

    T3 (#1782) of the per-target-TLS Initiative (#1774). A dispatch whose
    transport opened the socket but failed cert-chain verification raises
    an :exc:`httpx.ConnectError` whose ``__cause__`` is an
    :exc:`ssl.SSLCertVerificationError` (the self-signed / internal-CA
    appliance case). Such an error has no ``.response``, so it skips the
    :exc:`httpx.HTTPStatusError` arm and used to fall through to the
    generic :func:`result_connector_error` -- flattening it to an opaque
    ``connector_error: ConnectError`` that discarded the SSL cause, so the
    operator saw ``[SSL: CERTIFICATE_VERIFY_FAILED]`` with no guidance.

    This builder names the **host** and **three** remediations in
    preference order (most secure first): the global ``SSL_CERT_FILE`` /
    chart trust-bundle path (verification stays on); the per-target
    ``tls_ca_pin`` CA-pin (T5 #1784 -- the secure supersession, keeps
    ``CERT_REQUIRED`` + hostname on against the pinned CA); and
    ``verify_tls=false`` as the audited per-target last resort (the opt-in
    T1 #1780 adds), with the MITM / credential-exposure caveat. The raw
    ``[SSL: CERTIFICATE_VERIFY_FAILED]...`` string is preserved in
    ``extras.exception_message`` (capped at :data:`_EXC_MESSAGE_CAP`) so
    the operator can confirm the failure shape without it being lost into
    the generic envelope.

    The host is read from ``target.host`` -- a hostname the operator
    configured themselves, so it is not an info-leak per
    ``docs/codebase/error-message-shape.md`` (the same reasoning as the
    gold-standard ``/ui/auth/login`` naming the operator's own env vars).
    ``target`` is typed :class:`typing.Any` because the dispatcher threads
    the live ORM/duck-typed target through; only ``.host`` is read, with a
    ``getattr`` guard so a target shape without it degrades to a bare host
    label rather than raising inside the never-raises error path.
    """
    msg = _sanitize_free_text(str(exc))
    host = getattr(target, "host", None) or "the target host"
    if getattr(target, "tls_ca_pin", None):
        return _result_stale_pin(op_id, msg, exc, host, duration_ms, presented)
    summary = (
        f"connector_tls_verify_failed: TLS certificate verification failed "
        f"for {host}. The socket opened and the host answered, but its "
        f"certificate chain is not trusted (typically a self-signed or "
        f"internal-CA appliance). {_TLS_REMEDIATION_SECURE} "
        f"{_TLS_REMEDIATION_CA_PIN} {_TLS_REMEDIATION_LAST_RESORT} See "
        f"docs/codebase/error-message-shape.md for the dispatch error "
        f"convention."
    )
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras={
            "error_code": "connector_tls_verify_failed",
            "host": host,
            "exception_class": type(exc).__name__,
            "exception_message": msg,
            "remediation_secure": _TLS_REMEDIATION_SECURE,
            "remediation_ca_pin": _TLS_REMEDIATION_CA_PIN,
            "remediation_last_resort": _TLS_REMEDIATION_LAST_RESORT,
        },
    )


def _result_stale_pin(
    op_id: str,
    msg: str,
    exc: BaseException,
    host: str,
    duration_ms: float,
    presented: Mapping[str, str] | None,
) -> OperationResult:
    """The ``connector_tls_verify_failed`` answer for a target with a pin."""
    if presented is None:
        shown = "meho could not read the certificate the host presents."
    else:
        shown = (
            f"The host presents a certificate issued by {presented['issuer']} "
            f"for {presented['subject']} (SHA-256 {presented['sha256']})."
        )
    summary = (
        f"connector_tls_verify_failed: TLS certificate verification failed "
        f"for {host}. {_TLS_REMEDIATION_STALE_PIN} {shown} See "
        f"docs/codebase/error-message-shape.md for the dispatch error "
        f"convention."
    )
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras={
            "error_code": "connector_tls_verify_failed",
            "host": host,
            "exception_class": type(exc).__name__,
            "exception_message": msg,
            "pin_stale": True,
            "remediation_stale_pin": _TLS_REMEDIATION_STALE_PIN,
            **_stale_pin_extras(presented),
        },
    )


def wrap_ok_result(
    op_id: str,
    payload: Any,
    duration_ms: float,
    handle: ResultHandle | None,
    extras: Mapping[str, Any] | None = None,
    audit_id: UUID | None = None,
    delivery: Literal["complete", "partial", "unavailable"] | None = "complete",
) -> OperationResult:
    """Build a successful :class:`OperationResult` from a reducer's output.

    :class:`OperationResult.result` is typed ``dict[str, Any] |
    list[Any] | None``; scalars are wrapped in a single-key
    ``{"value": ...}`` dict so the contract stays honest. The
    :class:`ResultHandle` (when non-None) lands on the dedicated
    :attr:`OperationResult.handle` field — T6 (#397) promoted it from
    the ``extras`` stash T5 used to surface it.

    *extras* carries envelope-extension fields the dispatcher computes on
    the success path -- currently the dispatch-time target-activity
    advisory (#2550) and the checks-alert advisory (#2718). ``None``
    leaves the frozen model's ``{}`` default intact.
    """
    if payload is None or isinstance(payload, (dict, list)):
        result_value: dict[str, Any] | list[Any] | None = payload
    else:
        result_value = {"value": payload}
    return OperationResult(
        status="ok",
        op_id=op_id,
        result=result_value,
        duration_ms=duration_ms,
        handle=handle,
        audit_id=audit_id,
        delivery=delivery,
        extras=extras if extras is not None else {},
    )


def status_code_for_result(result_status: str) -> int:
    """Map a dispatcher ``result_status`` to a synthetic HTTP-shaped status code.

    The ``audit_log.status_code`` column is NOT NULL :class:`int` --
    optimised for the HTTP middleware path. The dispatcher contract is
    not HTTP, so the dispatcher synthesises one: ``200`` for ok (and for
    ``already_resumed`` -- the exactly-one-resumer no-op #2293, a benign
    "executed elsewhere", not a failure), ``202`` for awaiting approval /
    pending (accepted but not yet executed — the agent needs-approval
    path), ``403`` for denied, ``429`` for rate_limited (over a
    per-principal dispatch limit, #3500), ``500`` for error. The synthetic values
    are not surfaced to operators; the canonical signal lives in
    ``payload["result_status"]`` on the audit row.
    """
    if result_status == "ok":
        return 200
    if result_status == "already_resumed":
        return 200
    if result_status == "awaiting_approval":
        return 202
    if result_status == "denied":
        return 403
    if result_status == "rate_limited":
        return 429
    if result_status == "pending":
        return 202
    if result_status == "not_found":
        return 404
    return 500
