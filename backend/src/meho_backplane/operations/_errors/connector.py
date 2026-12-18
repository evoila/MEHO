# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Results for connector failures: errors, redirects, timeouts, probe
refusals, and unsupported calls.

Part of :mod:`meho_backplane.operations._errors`.
"""

from __future__ import annotations

from collections.abc import Mapping
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Final, Literal

import httpx
import jsonschema
from kubernetes_asyncio.client.exceptions import ApiException
from pydantic import ValidationError

from meho_backplane.auth.store_errors import (
    log_store_error,
    text_without_store_detail,
)
from meho_backplane.connectors import OperationResult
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
from meho_backplane.connectors.base import (
    ConnectorOwnMessage,
    ConnectorResourceNotFoundError,
    ConnectorUpstreamError,
)
from meho_backplane.input_refusal import refusal_text
from meho_backplane.operations._errors.common import (
    _UPSTREAM_MESSAGE_CAP,
    MESSAGE_SOURCE_KEY,
    MESSAGE_SOURCE_MEHO,
    _sanitize_free_text,
)
from meho_backplane.operations._errors.upstream_http import (
    _add_attached_upstream_fault,
    _add_upstream_fault,
    _http_upstream_message,
)
from meho_backplane.operations.failed_call import (
    FailedCall,
    failed_call_capture_var,
    transport_phase,
)
from meho_backplane.operations.uncertain_outcome import (
    UNCERTAIN_ADVICE,
    UNCERTAIN_OUTCOME,
    request_may_have_reached_vendor,
)

if TYPE_CHECKING:
    from meho_backplane.connectors._shared.vault_creds import SecretRefReadError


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
