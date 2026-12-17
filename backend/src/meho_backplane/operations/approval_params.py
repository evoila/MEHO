# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Show every param of a call on its approval card, with no secret in it.

A preview builder that picks a few params by hand can leave out a param
that the call still sends. The approver then approves a call they did not
fully see. :func:`project_approval_params` turns this around: it keeps
every param and only changes the ones an approver must not read.

* A param under a secret name (the same check as the generic params echo,
  ``password``, ``client_secret``, ``api_key``, ...) or named in
  *secret_fields* is replaced by ``***REDACTED***``. A secret-looking text
  under any name (a JWT, a bearer token, ``password=...``) is hidden by the
  connector-boundary redaction, and a secret-named field inside a JSON,
  YAML or XML text by :func:`hide_secret_text_leaves`.
* A text that is only PEM blocks becomes a list with one entry per block.
  A certificate shows its SHA-256 fingerprint, subject, issuer, alternative
  names (SANs), serial number and validity dates. A private key shows only
  ``***REDACTED***``. Any other block shows its type and the SHA-256 of its
  bytes.
* A text that mixes PEM blocks with other text, or a block that does not
  parse, raises :class:`ValueError`. The card then says the preview could
  not be built, so nothing is shown half.

The answer also carries ``params_digest``: the SHA-256 of the projection's
canonical JSON (sorted keys, no spaces). Equal projections give equal
digests on every install, so the digest names exactly what the approver
saw. It covers no secret value; the approval request's ``params_hash``
binds those.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Collection, Mapping, Sequence
from typing import Any

from cryptography import x509

from meho_backplane.operations._preview import (
    _PARAM_REDACTED,
    PreviewContext,
    _redact_echoed_params,
)
from meho_backplane.operations._tls_presented import describe_certificate
from meho_backplane.operations._validate import _canonical_params
from meho_backplane.redaction.secret_text import hide_secret_text_leaves

_PEM_BLOCK = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.DOTALL)
_PEM_MARK = "-----BEGIN "


def project_approval_params(
    ctx: PreviewContext, *, secret_fields: Collection[str] = ()
) -> dict[str, Any]:
    """Return every param of *ctx* for the approval card, and its digest.

    *secret_fields* names more keys to hide, at any depth, whatever their
    value (a number too). The answer is ``{"params": ..., "params_digest":
    "sha256:<hex>"}``. Raises :class:`ValueError` for PEM text that cannot
    be read.
    """
    hidden = _hide_named_fields(ctx.params, frozenset(secret_fields))
    projected = _project_pem(hidden, path="params")
    tenant = str(ctx.operator.tenant_id) if ctx.operator.tenant_id is not None else None
    # The same passes as the generic params echo, the text step last.
    params = hide_secret_text_leaves(
        _redact_echoed_params(
            projected,
            connector_id=ctx.connector_id,
            tenant=tenant,
            op_id=ctx.descriptor.op_id,
        )
    )
    digest = hashlib.sha256(_canonical_params(params)).hexdigest()
    return {"params": params, "params_digest": f"sha256:{digest}"}


def _hide_named_fields(value: Any, names: frozenset[str]) -> Any:
    if isinstance(value, Mapping):
        return {
            key: _PARAM_REDACTED if key in names else _hide_named_fields(item, names)
            for key, item in value.items()
        }
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_hide_named_fields(item, names) for item in value]
    return value


def _project_pem(value: Any, *, path: str) -> Any:
    if isinstance(value, Mapping):
        return {key: _project_pem(item, path=f"{path}.{key}") for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_project_pem(item, path=f"{path}[{i}]") for i, item in enumerate(value)]
    if isinstance(value, str) and _PEM_MARK in value:
        return _project_pem_text(value, path=path)
    return value


def _project_pem_text(text: str, *, path: str) -> list[dict[str, Any]]:
    blocks = list(_PEM_BLOCK.finditer(text))
    if not blocks or _PEM_BLOCK.sub("", text).strip():
        raise ValueError(f"{path} mixes PEM blocks with other text; MEHO cannot show it")
    return [_project_pem_block(block, path=path) for block in blocks]


def _project_pem_block(block: re.Match[str], *, path: str) -> dict[str, Any]:
    pem_type = block.group(1)
    if "PRIVATE KEY" in pem_type:
        return {"pem_type": pem_type, "value": _PARAM_REDACTED}
    try:
        der = base64.b64decode("".join(block.group(2).split()), validate=True)
    except binascii.Error as exc:
        raise ValueError(f"{path} holds a {pem_type} block that is not base64") from exc
    if pem_type != "CERTIFICATE":
        return {"pem_type": pem_type, "sha256": hashlib.sha256(der).hexdigest()}
    try:
        cert = x509.load_der_x509_certificate(der)
        return {
            "pem_type": pem_type,
            **describe_certificate(der),
            "sans": _sans(cert),
            "serial_number": format(cert.serial_number, "X"),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
        }
    except ValueError as exc:
        raise ValueError(f"{path} holds a certificate MEHO cannot read") from exc


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    return [f"{type(name).__name__}:{name.value}" for name in names]
