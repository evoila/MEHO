# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Ed25519 signing + edge verification of remote-write work items (#3189).

Pure-function tests for :mod:`meho_backplane.runner.work_item_signing` — the
edge-safe signing seam (mechanism 1 of the satellite write-path composed gate).
No DB, no session.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from meho_backplane.runner.wire import ResolvedTargetDescriptor
from meho_backplane.runner.work_item_signing import (
    TARGETLESS_SCOPE,
    SignedWorkItem,
    SigningKeyUnavailableError,
    load_signing_key,
    load_verify_key,
    params_digest,
    remote_write_signing_bytes,
    sign_remote_write_item,
    target_connection_digest,
    verify_remote_write_item,
)

_EXPIRES = datetime(2099, 1, 1, tzinfo=UTC)
_SCOPE = "11111111-1111-1111-1111-111111111111"
_ITEM = SignedWorkItem(
    op_id="vmware.vm.tag_set",
    params_hash="abc123",
    safety_level="caution",
    handler_ref="meho_backplane.connectors.vmware.ops.vm_tag_set",
    target_scope=_SCOPE,
    target_connection="c0ffee",
    principal_tenant_id="44444444-4444-4444-4444-444444444444",
    principal_sub="alice",
    principal_role="operator",
    principal_kind="user",
    command_id="33333333-3333-3333-3333-333333333333",
    runner_id="runner-a",
    expires_at=_EXPIRES,
)


def _keypair() -> tuple[str, str]:
    """A fresh (signing_b64, verify_b64) Ed25519 pair as base64 raw 32-byte keys."""
    key = Ed25519PrivateKey.generate()
    signing_b64 = base64.b64encode(key.private_bytes_raw()).decode("ascii")
    verify_b64 = base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")
    return signing_b64, verify_b64


def _sign(signing_b64: str, item: SignedWorkItem = _ITEM) -> str:
    return sign_remote_write_item(load_signing_key(signing_b64), item)


def _verify(verify_b64: str, signature: str, item: SignedWorkItem = _ITEM) -> bool:
    return verify_remote_write_item(load_verify_key(verify_b64), signature, item)


def _descriptor(**overrides: object) -> dict[str, object]:
    """The JSON form of a runner target descriptor, as both ends hash it."""
    base = ResolvedTargetDescriptor(
        id=uuid.UUID(_SCOPE),
        tenant_id=uuid.UUID("44444444-4444-4444-4444-444444444444"),
        name="vc-a",
        product="vmware",
        host="vc-a.example",
        port=443,
        secret_ref="wrapped:token-one",
    )
    return base.model_copy(update=overrides).model_dump(mode="json")


def test_params_digest_is_the_plain_sha256_of_the_canonical_params() -> None:
    # The runner computes this digest again over the params it executes and
    # holds no server key, so it stays a plain SHA-256 of the canonical JSON:
    # the digest the centre signs and the one the runner computes agree.
    params = {"z": 1, "a": [3, 2, 1], "id": uuid.uuid4(), "when": datetime(2026, 1, 1, tzinfo=UTC)}
    canonical = json.dumps(params, sort_keys=True, default=str, separators=(",", ":"))
    assert params_digest(params) == hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert params_digest({"b": 1, "a": 2}) == params_digest({"a": 2, "b": 1})


def test_sign_then_verify_roundtrip() -> None:
    signing_b64, verify_b64 = _keypair()
    assert _verify(verify_b64, _sign(signing_b64)) is True


@pytest.mark.parametrize(
    "tamper",
    [
        {"op_id": "vmware.vm.destroy"},
        {"params_hash": "deadbeef"},
        {"safety_level": "safe"},
        {"handler_ref": "meho_backplane.connectors.vmware.ops.vm_destroy"},
        {"target_scope": "22222222-2222-2222-2222-222222222222"},
        {"target_connection": "beefcafe"},
        {"principal_tenant_id": "66666666-6666-6666-6666-666666666666"},
        {"principal_sub": "mallory"},
        {"principal_sub": ""},
        {"principal_role": "admin"},
        {"principal_kind": "service"},
        {"command_id": "55555555-5555-5555-5555-555555555555"},
        {"runner_id": "runner-b"},
        {"runner_id": ""},
        {"command_id": ""},
        {"expires_at": _EXPIRES + timedelta(days=1)},
    ],
)
def test_verify_fails_on_any_tampered_field(tamper: dict[str, object]) -> None:
    # Every signed field is bound: changing op / params / risk level / handler /
    # target / connection / principal / command / runner / freshness after
    # signing breaks verification.
    signing_b64, verify_b64 = _keypair()
    signature = _sign(signing_b64)
    assert _verify(verify_b64, signature, replace(_ITEM, **tamper)) is False  # type: ignore[arg-type]


def test_signed_bytes_carry_version_3_and_every_field() -> None:
    # An older signature can never verify against the version-3 payload: the
    # version and the new fields are signed.
    payload = json.loads(remote_write_signing_bytes(_ITEM))
    assert payload["v"] == 3
    assert payload["safety_level"] == _ITEM.safety_level
    assert payload["principal_tenant_id"] == _ITEM.principal_tenant_id
    assert payload["principal_sub"] == _ITEM.principal_sub
    assert payload["principal_role"] == _ITEM.principal_role
    assert payload["principal_kind"] == _ITEM.principal_kind
    assert payload["handler_ref"] == _ITEM.handler_ref
    assert payload["command_id"] == _ITEM.command_id
    assert payload["runner_id"] == _ITEM.runner_id
    assert payload["target_connection"] == _ITEM.target_connection


def test_version_2_signature_does_not_verify() -> None:
    # A version-2 signature covered neither the risk level nor the principal.
    key = Ed25519PrivateKey.generate()
    payload = json.loads(remote_write_signing_bytes(_ITEM))
    payload["v"] = 2
    for name in (
        "safety_level",
        "principal_tenant_id",
        "principal_sub",
        "principal_role",
        "principal_kind",
    ):
        del payload[name]
    v2 = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    old_signature = base64.b64encode(key.sign(v2)).decode("ascii")
    assert verify_remote_write_item(key.public_key(), old_signature, _ITEM) is False


def test_version_1_signature_does_not_verify() -> None:
    key = Ed25519PrivateKey.generate()
    v1 = json.dumps(
        {
            "v": 1,
            "op_id": _ITEM.op_id,
            "params_hash": _ITEM.params_hash,
            "target_scope": _ITEM.target_scope,
            "expires_at": _EXPIRES.isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    old_signature = base64.b64encode(key.sign(v1)).decode("ascii")
    assert verify_remote_write_item(key.public_key(), old_signature, _ITEM) is False


@pytest.mark.parametrize(
    "change",
    [
        {"host": "evil.example"},
        {"port": 8443},
        {"fqdn": "evil.example"},
        {"secret_ref": "wrapped:token-two"},
        {"auth_model": "per_user"},
        {"verify_tls": False},
        {"tls_ca_pin": "sha256:00"},
        {"tls_server_name": "evil.example"},
        {"secret_field_map": {"password": "other"}},
        {"extras": {"base_path": "/other"}},
        {"tenant_id": uuid.UUID("66666666-6666-6666-6666-666666666666")},
        {"id": uuid.UUID("22222222-2222-2222-2222-222222222222")},
    ],
)
def test_connection_digest_changes_with_every_connection_field(change: dict[str, object]) -> None:
    # A changed address, credential reference, TLS setting or a target of
    # another tenant gives another digest, so the signature no longer verifies.
    assert target_connection_digest(_descriptor(**change)) != target_connection_digest(
        _descriptor()
    )


def test_connection_digest_ignores_descriptive_fields() -> None:
    # Name, aliases and timestamps do not decide where the runner connects.
    changed = _descriptor(
        name="renamed", aliases=("a",), updated_at=datetime(2026, 1, 1, tzinfo=UTC)
    )
    assert target_connection_digest(changed) == target_connection_digest(_descriptor())


def test_connection_digest_of_no_target_is_the_targetless_scope() -> None:
    assert target_connection_digest(None) == TARGETLESS_SCOPE


def test_connection_digest_counts_a_missing_field_as_none() -> None:
    full = _descriptor()
    assert full["fqdn"] is None
    without = {k: v for k, v in full.items() if k != "fqdn"}
    assert target_connection_digest(without) == target_connection_digest(full)
    assert target_connection_digest({}) != TARGETLESS_SCOPE


def test_verify_fails_with_wrong_key() -> None:
    signing_b64, _ = _keypair()
    _, other_verify_b64 = _keypair()
    # A signature from key A does not verify under key B — the non-repudiation
    # property (only the central signing key can mint a valid capability).
    assert _verify(other_verify_b64, _sign(signing_b64)) is False


def test_verify_fails_on_malformed_signature() -> None:
    _, verify_b64 = _keypair()
    assert _verify(verify_b64, "not-base64!!") is False


def test_targetless_scope_roundtrips() -> None:
    signing_b64, verify_b64 = _keypair()
    targetless = replace(_ITEM, target_scope=TARGETLESS_SCOPE, target_connection=TARGETLESS_SCOPE)
    assert _verify(verify_b64, _sign(signing_b64, targetless), targetless) is True


def test_expires_at_naive_is_treated_as_utc() -> None:
    # A naive datetime must sign/verify identically to its UTC-aware twin, so a
    # DB round-trip that drops tzinfo cannot break verification.
    signing_b64, verify_b64 = _keypair()
    aware = datetime(2099, 6, 1, 12, 0, tzinfo=UTC)
    naive = datetime(2099, 6, 1, 12, 0)
    signature = _sign(signing_b64, replace(_ITEM, expires_at=aware))
    assert _verify(verify_b64, signature, replace(_ITEM, expires_at=naive)) is True


@pytest.mark.parametrize("bad", ["", "not-base64!!", base64.b64encode(b"tooshort").decode("ascii")])
def test_load_signing_key_fails_closed(bad: str) -> None:
    with pytest.raises(SigningKeyUnavailableError):
        load_signing_key(bad)


@pytest.mark.parametrize("bad", ["", "not-base64!!", base64.b64encode(b"tooshort").decode("ascii")])
def test_load_verify_key_fails_closed(bad: str) -> None:
    with pytest.raises(SigningKeyUnavailableError):
        load_verify_key(bad)
