# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Results for a call MEHO cannot route: unknown operation, connector or
target, bad parameters, and missing handlers.

Part of :mod:`meho_backplane.operations._errors`.
"""

from __future__ import annotations

from typing import Any

from meho_backplane.connectors import OperationResult
from meho_backplane.operations._errors.common import _sanitize_free_text
from meho_backplane.operations._left_out import left_out_op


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
