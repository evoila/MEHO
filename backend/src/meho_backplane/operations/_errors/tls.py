# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Results for a failed TLS check, with the CA pin remediation.

Part of :mod:`meho_backplane.operations._errors`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from meho_backplane.connectors import OperationResult
from meho_backplane.operations._errors.common import _sanitize_free_text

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
