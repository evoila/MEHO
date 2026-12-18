# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A made-up passkey device for tests: it answers WebAuthn challenges like a browser.

It holds one P-256 key and builds the JSON a browser sends after
``navigator.credentials.create()`` and ``navigator.credentials.get()``,
with real signatures. Each knob makes one answer wrong in one way: user
verification off, another origin or rp id, a counter that does not go up,
a broken signature.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

_UP = 0x01
_UV = 0x04
_AT = 0x40


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class SoftAuthenticator:
    """One passkey on one made-up device."""

    def __init__(self, credential_id: bytes | None = None) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = credential_id or os.urandom(32)
        self.sign_count = 0

    def _cose_key(self) -> bytes:
        numbers = self.key.public_key().public_numbers()
        return cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )

    @staticmethod
    def _client_data(kind: str, challenge: str, origin: str) -> bytes:
        return json.dumps(
            {"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False}
        ).encode()

    def register(
        self,
        options_json: str,
        *,
        origin: str,
        rp_id: str | None = None,
        uv: bool = True,
        challenge: str | None = None,
    ) -> dict[str, Any]:
        """The browser's answer to the creation options."""
        options = json.loads(options_json)
        client_data = self._client_data(
            "webauthn.create", challenge or options["challenge"], origin
        )
        flags = _UP | _AT | (_UV if uv else 0)
        auth_data = (
            hashlib.sha256((rp_id or options["rp"]["id"]).encode()).digest()
            + bytes([flags])
            + self.sign_count.to_bytes(4, "big")
            + bytes(16)
            + len(self.credential_id).to_bytes(2, "big")
            + self.credential_id
            + self._cose_key()
        )
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "id": b64url(self.credential_id),
            "rawId": b64url(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url(client_data),
                "attestationObject": b64url(attestation),
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": {},
        }

    def assertion(
        self,
        options_json: str,
        *,
        origin: str,
        rp_id: str | None = None,
        uv: bool = True,
        count_step: int = 1,
        tamper: bool = False,
    ) -> dict[str, Any]:
        """The browser's answer to the request options (a touch)."""
        options = json.loads(options_json)
        client_data = self._client_data("webauthn.get", options["challenge"], origin)
        self.sign_count += count_step
        flags = _UP | (_UV if uv else 0)
        auth_data = (
            hashlib.sha256((rp_id or options["rpId"]).encode()).digest()
            + bytes([flags])
            + self.sign_count.to_bytes(4, "big")
        )
        signature = self.key.sign(
            auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256())
        )
        if tamper:
            signature = signature[:-1] + bytes([signature[-1] ^ 0x01])
        return {
            "id": b64url(self.credential_id),
            "rawId": b64url(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url(client_data),
                "authenticatorData": b64url(auth_data),
                "signature": b64url(signature),
            },
            "clientExtensionResults": {},
        }
