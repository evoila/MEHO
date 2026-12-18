# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An approval card shows a PEM certificate as a summary, not as raw text.

* A text that holds only PEM certificates shows ``count`` and, for at most
  eight of them, subject, issuer, not-after date and SHA-256 fingerprint.
* A text MEHO cannot read as certificates shows only its length.
* A text with anything else in it, and every value that is not text, stays
  as it is. A private key next to a certificate stays hidden.
* The call keeps the full text; only the card changes.
* The agent's read of a stored request with its builder switch off shows the
  same summary.
* Two tenants: each card shows the fingerprint of its own call only.
"""

from __future__ import annotations

import datetime
import uuid
from dataclasses import dataclass
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.operations import _preview
from meho_backplane.operations._preview import (
    PreviewContext,
    build_proposed_effect,
    proposed_effect_for_agent,
)
from meho_backplane.operations.pem_card import (
    MAX_SHOWN,
    summarize_pem_certificates,
    with_pem_certificates_summarized,
)

_OP = "acme.trust.set"
_TENANT_A = uuid.UUID("00000000-0000-0000-0000-00000000b111")
_TENANT_B = uuid.UUID("00000000-0000-0000-0000-00000000b112")
_MADE_UP_SECRET = "pem-card-made-up-secret-7Qx"
# Built from parts so the secret scanners do not read a test line as a key.
_KEY_WORDS = "PRIVATE" + " KEY"


@dataclass
class _FakeDescriptor:
    op_id: str


class _FakeTarget:
    def __init__(self) -> None:
        self.id = uuid.uuid4()
        self.name = "trust-target"


def _operator(tenant: uuid.UUID = _TENANT_A) -> Operator:
    return Operator(
        sub="op-pem-card",
        name="PEM Card Test",
        email=None,
        raw_jwt="op.pem.jwt",
        tenant_id=tenant,
        tenant_role=TenantRole.OPERATOR,
    )


def _cert(name: str, *, issuer: str | None = None) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer or name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _sha256(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def _base64_body(pem: str) -> str:
    return "".join(pem.splitlines()[1:-1])


def _ctx(params: dict[str, Any], *, tenant: uuid.UUID = _TENANT_A) -> PreviewContext:
    return PreviewContext(
        descriptor=_FakeDescriptor(op_id=_OP),  # type: ignore[arg-type]
        connector_instance=None,
        operator=_operator(tenant),
        target=_FakeTarget(),
        connector_id="acme-1.x",
        params=params,
    )


def test_one_certificate_shows_subject_issuer_date_and_fingerprint() -> None:
    cert = _cert("Example Root CA")
    assert summarize_pem_certificates(_pem(cert)) == {
        "count": 1,
        "certificates": [
            {
                "subject": "CN=Example Root CA",
                "issuer": "CN=Example Root CA",
                "not_after": "2027-01-01T00:00:00+00:00",
                "sha256": _sha256(cert),
            }
        ],
    }


def test_a_long_chain_shows_its_count_and_the_first_eight() -> None:
    certs = [_cert(f"Example CA {n}", issuer="Example Root CA") for n in range(MAX_SHOWN + 2)]
    summary = summarize_pem_certificates("\n".join(_pem(cert) for cert in certs))
    assert summary is not None
    assert summary["count"] == MAX_SHOWN + 2
    assert [item["sha256"] for item in summary["certificates"]] == [
        _sha256(cert) for cert in certs[:MAX_SHOWN]
    ]
    assert {item["issuer"] for item in summary["certificates"]} == {"CN=Example Root CA"}


@pytest.mark.parametrize(
    "body",
    ["bm90IGEgY2VydGlmaWNhdGU=", "", "AAAA" * 40],
    ids=["not-der", "empty-block", "zero-bytes"],
)
def test_an_unreadable_certificate_text_shows_only_its_length(body: str) -> None:
    text = f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"
    assert summarize_pem_certificates(text) == {"readable": False, "text_length": len(text)}


def test_one_unreadable_block_in_a_chain_shows_no_part_of_the_text() -> None:
    good = _pem(_cert("Example Root CA"))
    bad = "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
    assert summarize_pem_certificates(good + bad) == {
        "readable": False,
        "text_length": len(good + bad),
    }


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "plain text",
        "-----BEGIN CERTIFICATE-----\nAAAA",
        "-----END CERTIFICATE-----",
        f"-----BEGIN {_KEY_WORDS}-----\nAAAA\n-----END {_KEY_WORDS}-----",
    ],
    ids=["empty", "blank", "plain", "no-end", "only-end", "private-key"],
)
def test_a_text_that_is_not_only_certificates_is_not_summarized(text: str) -> None:
    assert summarize_pem_certificates(text) is None


def test_a_text_with_a_certificate_inside_other_text_stays_as_it_is() -> None:
    text = f"server.name = example.test\nca = {_pem(_cert('Example Root CA'))}"
    assert with_pem_certificates_summarized({"config": text}) == {"config": text}


def test_values_that_are_not_text_stay_and_nested_texts_are_summarized() -> None:
    cert = _cert("Example Root CA")
    value = {
        "count": 3,
        "enabled": True,
        "nothing": None,
        "ratio": 0.5,
        "chain": [_pem(cert), "plain"],
        "nested": {"ca": (_pem(cert),)},
    }
    shown = with_pem_certificates_summarized(value)
    assert shown["count"] == 3
    assert shown["enabled"] is True
    assert shown["nothing"] is None
    assert shown["ratio"] == 0.5
    assert shown["chain"][0]["certificates"][0]["sha256"] == _sha256(cert)
    assert shown["chain"][1] == "plain"
    assert shown["nested"]["ca"][0]["count"] == 1
    assert isinstance(value["chain"][0], str)


@pytest.mark.asyncio
async def test_the_card_shows_the_summary_and_the_call_keeps_the_full_text() -> None:
    cert = _cert("Example Root CA")
    pem = _pem(cert)
    params = {"name": "lab-trust", "root_ca_certificate": pem}
    effect = await build_proposed_effect(_ctx(params))
    assert effect is not None
    echo = effect["params_echo"]
    assert echo["name"] == "lab-trust"
    assert echo["root_ca_certificate"]["certificates"][0]["sha256"] == _sha256(cert)
    assert _base64_body(pem)[:40] not in str(effect)
    assert params["root_ca_certificate"] == pem


@pytest.mark.asyncio
async def test_a_private_key_next_to_a_certificate_stays_hidden() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    params = {
        "certificate": _pem(_cert("Example Server")),
        "private_key": key_pem,
        "password": _MADE_UP_SECRET,
    }
    effect = await build_proposed_effect(_ctx(params))
    assert effect is not None
    shown = str(effect)
    assert _base64_body(key_pem)[:40] not in shown
    assert _MADE_UP_SECRET not in shown
    assert effect["params_echo"]["certificate"]["count"] == 1


@pytest.mark.asyncio
async def test_each_tenant_card_shows_only_its_own_certificate() -> None:
    cert_a = _cert("Example Root CA")
    cert_b = _cert("Example Root CA")
    effect_a = await build_proposed_effect(_ctx({"ca": _pem(cert_a)}, tenant=_TENANT_A))
    effect_b = await build_proposed_effect(_ctx({"ca": _pem(cert_b)}, tenant=_TENANT_B))
    assert effect_a is not None and effect_b is not None
    assert effect_a["params_echo"]["ca"]["certificates"][0]["sha256"] == _sha256(cert_a)
    assert effect_b["params_echo"]["ca"]["certificates"][0]["sha256"] == _sha256(cert_b)
    assert _sha256(cert_b) not in str(effect_a)


def test_the_agent_read_with_the_builder_switch_off_shows_the_summary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cert = _cert("Example Root CA")
    monkeypatch.setitem(_preview._PREVIEW_BUILDER_SWITCHES, _OP, lambda: False)
    shown = proposed_effect_for_agent(
        _OP,
        {"op_class": "write", "preview": {"diff": "x"}},
        params={"ca": _pem(cert)},
        connector_id="acme-1.x",
        tenant=str(_TENANT_A),
    )
    assert shown is not None
    assert shown["params_echo"]["ca"]["certificates"][0]["sha256"] == _sha256(cert)
    assert "preview" not in shown
