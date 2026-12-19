# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Ed25519 signing + edge verification of ``remote-write`` work items (#3189).

Mechanism 1 (part 2) of the satellite write-path composed gate (Initiative
#2901, design ``docs/research/2901-satellite-write-path.md`` §3, decision
``docs/decisions/satellite-write-path.md``): a **real signature** over the
canonical serialisation of a ``remote-write`` work item, created **once at
authorization time** by the central mint and verified **offline at the edge**
by the DB-free runner.

This reverses #2500 ("the token is a bare DB-row PK, not a JWT") for
gateway commands: the signature is the offline integrity + freshness +
target-scope check against transit tampering (threat T2) and the
non-repudiation anchor the store-and-forward effect audit references. A
``safe`` command is signed too, because the DB-free runner cannot tell a read
from a write by itself and so must not trust the item's own ``safety_level``.
The DB consume latch is **retained unchanged** for at-most-once acceptance —
the signature does not replace central state.

Key custody (asymmetric on purpose): the **signing (private) key is custodied
centrally** and used only by the central mint
(:func:`~meho_backplane.operations.gateway_commands.mint_gateway_command`); the
**verification (public) key is provisioned to the runner at enrollment**.
Ed25519 rather than an HMAC precisely so a compromised runner — which holds
only the public key — cannot forge a work item (a symmetric secret on the
fenced host would let it mint its own capabilities, defeating T2 and the
non-repudiation property).

This module lives beside :mod:`meho_backplane.runner.wire` and
:mod:`meho_backplane.runner.satellite_tier` — the other central+edge shared
contracts — and imports only the standard library and ``cryptography`` (which
does **not** pull the DB stack), so verifying a signature on the DB-free
runner never imports the central Postgres layer.

The signed payload (:class:`SignedWorkItem`) binds everything that decides
what the runner runs, where and as whom: ``op_id`` + ``params_hash``, the
``safety_level``, the ``handler_ref`` the runner imports, the
``target_scope`` (target id) and a digest of the target's connection fields
(:func:`target_connection_digest`), the principal the handler runs as
(tenant, subject, role, kind), the ``command_id`` and the ``runner_id`` the
command was minted for, and the ``expires_at`` freshness bound. So a changed
op, params, risk level, handler, host, port, credential reference, TLS
setting or principal breaks the signature; an item sent to another runner,
or under another command id, breaks it too. The centre signs every gateway
command, a ``safe`` one too, so a write cannot pass as an unsigned read. A
validly-signed but stale item is caught by the separate freshness check at the edge (see
:func:`~meho_backplane.runner.executor._screen_item`), and the runner's
record-before-run store (keyed on the signed ``command_id``) refuses to run
the same command twice.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

__all__ = [
    "TARGETLESS_SCOPE",
    "SignedWorkItem",
    "SigningKeyUnavailableError",
    "load_signing_key",
    "load_verify_key",
    "params_digest",
    "remote_write_signing_bytes",
    "sign_remote_write_item",
    "target_connection_digest",
    "verify_remote_write_item",
]

#: The canonical ``target_scope`` token for a targetless synthetic op (an item
#: with no resolved target descriptor). A concrete op signs ``str(target.id)``.
TARGETLESS_SCOPE = ""

#: The signed-payload schema marker — a future incompatible change to the
#: signed fields is a visible bump, never a silent reinterpretation. Version 2
#: added ``handler_ref``, ``command_id``, ``runner_id`` and
#: ``target_connection``; version 3 added ``safety_level`` and the principal.
#: An older signature no longer verifies.
_PAYLOAD_VERSION = 3

#: The target descriptor fields that decide where and how the runner connects:
#: the target identity, the address, the credential reference and the TLS
#: trust settings. Descriptive fields (name, aliases, timestamps, the detected
#: version) are left out.
_CONNECTION_FIELDS = (
    "id",
    "tenant_id",
    "host",
    "port",
    "fqdn",
    "secret_ref",
    "auth_model",
    "verify_tls",
    "tls_ca_pin",
    "tls_server_name",
    "secret_field_map",
    "extras",
)


@dataclass(frozen=True)
class SignedWorkItem:
    """The fields of a ``remote-write`` work item the signature covers.

    The centre fills it at mint time and the runner fills it again from the
    item it is about to run; the signature only verifies when both agree on
    every field.
    """

    op_id: str
    params_hash: str
    safety_level: str
    handler_ref: str
    target_scope: str
    target_connection: str
    principal_tenant_id: str
    principal_sub: str
    principal_role: str
    principal_kind: str
    command_id: str
    runner_id: str
    expires_at: datetime


class SigningKeyUnavailableError(Exception):
    """The Ed25519 signing / verification key is not provisioned or malformed.

    Raised by :func:`load_signing_key` / :func:`load_verify_key` when the
    configured key is empty (not provisioned) or is not a valid base64
    32-byte Ed25519 key. Both the central mint and the edge treat this as
    **fail-closed**: a ``remote-write`` capability is neither minted nor
    executed when the key seam is unavailable.
    """


def params_digest(params: dict[str, Any]) -> str:
    """Return the stable SHA-256 hex digest over the canonicalised *params*.

    The work-item digest: the centre stamps it on the ``gateway_command``
    row and signs it (:func:`sign_remote_write_item`), and the runner
    computes it again over the params it is about to execute. Both ends use
    the same canonicalisation (``json.dumps(..., sort_keys=True, default=str,
    separators=(",", ":"))`` then SHA-256), so they agree byte-for-byte.

    It has no key on purpose: the runner holds no server secret, and the
    command row carries the params themselves anyway. The audit records use
    the keyed :func:`meho_backplane.operations._validate.compute_audit_params_hash`
    instead. This module must not import ``operations._validate``: it pulls
    the DB stack, which must never load on the DB-free runner.
    """
    canonical = json.dumps(params, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def target_connection_digest(descriptor: Mapping[str, Any] | None) -> str:
    """Return the SHA-256 hex digest over the target's connection fields.

    *descriptor* is the JSON form of a
    :class:`~meho_backplane.runner.wire.ResolvedTargetDescriptor`
    (``model_dump(mode="json")``). Both ends must pass that same normalised
    form so defaults and types agree. ``None`` (a targetless op) gives
    :data:`TARGETLESS_SCOPE`. A missing field counts as ``None``.
    """
    if descriptor is None:
        return TARGETLESS_SCOPE
    fields = {name: descriptor.get(name) for name in _CONNECTION_FIELDS}
    canonical = json.dumps(fields, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _canonical_expires_at(expires_at: datetime) -> str:
    """Normalise *expires_at* to a canonical UTC ISO-8601 string.

    Both ends must serialise the freshness bound identically for the signature
    to verify, so a naive datetime is treated as UTC and every value is
    converted to UTC before formatting.
    """
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    return expires_at.astimezone(UTC).isoformat()


def remote_write_signing_bytes(item: SignedWorkItem) -> bytes:
    """Return the canonical byte serialisation the signature is computed over.

    Deterministic (sorted keys, tight separators) so the centre's signing
    input and the runner's verification input are byte-identical.
    """
    payload: dict[str, Any] = asdict(item)
    payload["v"] = _PAYLOAD_VERSION
    payload["expires_at"] = _canonical_expires_at(item.expires_at)
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def load_signing_key(raw_b64: str) -> Ed25519PrivateKey:
    """Load the central Ed25519 **signing** key from a base64 32-byte seed.

    Raises :class:`SigningKeyUnavailableError` when unset or malformed — the
    mint fails closed rather than minting an unsigned remote-write capability.
    """
    seed = _decode_key(raw_b64, role="signing")
    try:
        return Ed25519PrivateKey.from_private_bytes(seed)
    except ValueError as exc:  # not 32 bytes
        raise SigningKeyUnavailableError(
            f"satellite-write signing key is not a valid Ed25519 private key: {exc}"
        ) from exc


def load_verify_key(raw_b64: str) -> Ed25519PublicKey:
    """Load the runner's Ed25519 **verification** key from a base64 32-byte key.

    Raises :class:`SigningKeyUnavailableError` when unset or malformed — the
    edge fails closed rather than executing an unverifiable remote-write item.
    """
    key = _decode_key(raw_b64, role="verification")
    try:
        return Ed25519PublicKey.from_public_bytes(key)
    except ValueError as exc:  # not 32 bytes
        raise SigningKeyUnavailableError(
            f"satellite-write verification key is not a valid Ed25519 public key: {exc}"
        ) from exc


def _decode_key(raw_b64: str, *, role: str) -> bytes:
    """Base64-decode a configured key, raising a fail-closed error on any fault."""
    if not raw_b64:
        raise SigningKeyUnavailableError(
            f"satellite-write {role} key is not provisioned "
            "(remote-write capabilities are refused fail-closed)"
        )
    try:
        return base64.b64decode(raw_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise SigningKeyUnavailableError(
            f"satellite-write {role} key is not valid base64: {exc}"
        ) from exc


def sign_remote_write_item(signing_key: Ed25519PrivateKey, item: SignedWorkItem) -> str:
    """Sign the canonical work-item payload, returning a base64 signature."""
    return base64.b64encode(signing_key.sign(remote_write_signing_bytes(item))).decode("ascii")


def verify_remote_write_item(
    verify_key: Ed25519PublicKey, signature_b64: str, item: SignedWorkItem
) -> bool:
    """Return ``True`` iff *signature_b64* is a valid signature over *item*.

    Fail-closed: a malformed base64 signature or any mismatch in a signed
    field returns ``False`` (never raises). The **freshness** bound is verified
    separately by the caller against ``expires_at`` — a signature over a stale
    item is cryptographically valid but must still be refused.
    """
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError):
        return False
    try:
        verify_key.verify(signature, remote_write_signing_bytes(item))
    except InvalidSignature:
        return False
    return True
