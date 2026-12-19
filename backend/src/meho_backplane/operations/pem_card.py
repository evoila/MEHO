# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An approval card shows a PEM certificate as a short summary, not as raw text.

A person cannot check a raw PEM block by eye: two different certificates
look the same. So the params echo of a card
(:func:`~meho_backplane.operations._preview._generic_params_echo`) shows a
text that holds only PEM certificates as:

* ``count``: how many certificates the text holds;
* ``certificates``: for at most :data:`MAX_SHOWN` of them, the subject, the
  issuer, the not-after date and the SHA-256 fingerprint, which a person can
  compare with the one the vendor shows.

A text that MEHO cannot read as certificates shows only ``text_length`` and
``readable: false``, never the text. A text with anything else in it (a
config file with a certificate inside) stays as it is, so the card hides
nothing else the call sends. The call itself still sends the full text.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

from cryptography import x509
from cryptography.hazmat.primitives import hashes

__all__ = ["MAX_SHOWN", "summarize_pem_certificates", "with_pem_certificates_summarized"]

MAX_SHOWN: Final = 8

_BEGIN: Final = "-----BEGIN CERTIFICATE-----"
_BLOCK: Final = r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]*-----END CERTIFICATE-----"
_ONLY_BLOCKS: Final = re.compile(rf"\s*(?:{_BLOCK}\s*)+")
_ONE_BLOCK: Final = re.compile(_BLOCK)


def _fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def _one(block: str) -> dict[str, str]:
    cert = x509.load_pem_x509_certificate(block.encode("ascii"))
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256": _fingerprint(cert),
    }


def summarize_pem_certificates(text: str) -> dict[str, Any] | None:
    """The card summary of *text*, or ``None`` when *text* is not only PEM certificates."""
    if _BEGIN not in text or _ONLY_BLOCKS.fullmatch(text) is None:
        return None
    blocks = _ONE_BLOCK.findall(text)
    try:
        shown = [_one(block) for block in blocks[:MAX_SHOWN]]
    except Exception:  # fail closed: an unreadable text shows only its length
        return {"readable": False, "text_length": len(text)}
    return {"count": len(blocks), "certificates": shown}


def with_pem_certificates_summarized(value: Any) -> Any:
    """Return *value* with each text that holds only PEM certificates summarized.

    Walks mappings and sequences other than text. Keys stay as they are.
    The input is never changed; a new structure is returned.
    """
    if isinstance(value, str):
        summary = summarize_pem_certificates(value)
        return value if summary is None else summary
    if isinstance(value, Mapping):
        return {key: with_pem_certificates_summarized(item) for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return [with_pem_certificates_summarized(item) for item in value]
    return value
