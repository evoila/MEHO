# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for :func:`project_approval_params`: every param on the approval card.

The helper keeps every non-secret param, hides secret ones, turns PEM
certificates into a fingerprint and their readable fields, and gives a
digest of what the approver sees.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import textwrap
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import meho_connector_kit as kit
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.operations import _preview
from meho_backplane.operations._preview import PreviewContext, build_proposed_effect
from meho_backplane.operations.approval_params import project_approval_params
from meho_backplane.redaction import clear_overrides, parse_policy, register_policy

_TENANT_A = uuid.UUID("00000000-0000-0000-0000-00000000a0a0")
_TENANT_B = uuid.UUID("00000000-0000-0000-0000-00000000b0b0")
_MADE_UP_SECRET = "made-up-Secret-4711-zz"
_REDACTED = "***REDACTED***"


@dataclass
class _FakeDescriptor:
    op_id: str


@pytest.fixture(autouse=True)
def _isolate_overrides() -> Iterator[None]:
    clear_overrides()
    yield
    clear_overrides()


def _ctx(params: dict[str, Any], *, tenant: uuid.UUID = _TENANT_A) -> PreviewContext:
    operator = Operator(
        sub="op-1",
        name="Op One",
        email=None,
        raw_jwt="op.jwt",
        tenant_id=tenant,
        tenant_role=TenantRole.OPERATOR,
    )
    return PreviewContext(
        descriptor=_FakeDescriptor(op_id="widget.cert.install"),  # type: ignore[arg-type]
        connector_instance=None,
        operator=operator,
        target=None,
        connector_id="widget-1.x",
        params=params,
    )


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _cert(common_name: str, *, sans: list[x509.GeneralName] | None = None) -> x509.Certificate:
    key = _key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x1A2B)
        .not_valid_before(datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC))
        .not_valid_after(datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC))
    )
    if sans is not None:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return builder.sign(key, hashes.SHA256())


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _private_key_pem() -> str:
    return (
        _key()
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )


def test_every_non_secret_param_is_kept_as_sent() -> None:
    params = {
        "name": "web-01",
        "port": 8443,
        "enabled": False,
        "ratio": 0.5,
        "note": None,
        "tags": ["a", "b"],
        "spec": {"replicas": 3, "labels": {"tier": "front"}, "items": [{"x": 1}, []]},
        "empty": {},
    }
    assert project_approval_params(_ctx(params))["params"] == params


def test_empty_params_give_an_empty_projection_with_a_digest() -> None:
    result = project_approval_params(_ctx({}))
    assert result["params"] == {}
    assert result["params_digest"] == "sha256:" + hashlib.sha256(b"{}").hexdigest()


def test_secret_params_are_hidden_at_any_depth() -> None:
    params = {
        "user": "admin",
        "password": _MADE_UP_SECRET,
        "nested": {"client_secret": _MADE_UP_SECRET, "list": [{"api_key": _MADE_UP_SECRET}]},
        "env": [{"name": "DB_PASSWORD", "value": _MADE_UP_SECRET}, {"name": "MODE", "value": "x"}],
        "header": f"Authorization: Bearer {_MADE_UP_SECRET}",
    }
    result = project_approval_params(_ctx(params))
    projected = result["params"]
    assert _MADE_UP_SECRET not in json.dumps(result)
    assert projected["user"] == "admin"
    assert projected["password"] == _REDACTED
    assert projected["nested"]["client_secret"] == _REDACTED
    assert projected["nested"]["list"][0]["api_key"] == _REDACTED
    assert projected["env"][0]["value"] == _REDACTED
    assert projected["env"][1] == {"name": "MODE", "value": "x"}


def test_secrets_inside_json_and_yaml_text_are_hidden() -> None:
    params = {
        "body": f'{{"user": "a", "password": "{_MADE_UP_SECRET}"}}',
        "values": f"user: a\npassword: {_MADE_UP_SECRET}\n",
    }
    result = project_approval_params(_ctx(params))
    assert _MADE_UP_SECRET not in json.dumps(result)
    assert '"user": "a"' in result["params"]["body"]


def test_secret_fields_hide_any_value_type_and_leave_the_input_alone() -> None:
    params = {"pin": 4711, "inner": {"pin": [1, 2]}, "count": 3}
    result = project_approval_params(_ctx(params), secret_fields={"pin"})
    assert result["params"] == {"pin": _REDACTED, "inner": {"pin": _REDACTED}, "count": 3}
    assert params == {"pin": 4711, "inner": {"pin": [1, 2]}, "count": 3}


def test_a_certificate_shows_fingerprint_names_and_validity() -> None:
    cert = _cert(
        "www.example.test",
        sans=[
            x509.DNSName("www.example.test"),
            x509.IPAddress(ipaddress.ip_address("192.0.2.10")),
        ],
    )
    result = project_approval_params(_ctx({"certificate": _pem(cert)}))
    [entry] = result["params"]["certificate"]
    digest = cert.fingerprint(hashes.SHA256()).hex().upper()
    assert entry == {
        "pem_type": "CERTIFICATE",
        "sha256": ":".join(digest[i : i + 2] for i in range(0, len(digest), 2)),
        "subject": "CN=www.example.test",
        "issuer": "CN=www.example.test",
        "sans": ["DNSName:www.example.test", "IPAddress:192.0.2.10"],
        "serial_number": "1A2B",
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2027-01-01T00:00:00+00:00",
    }


def test_a_certificate_without_sans_shows_an_empty_list() -> None:
    result = project_approval_params(_ctx({"ca": _pem(_cert("ca.example.test"))}))
    assert result["params"]["ca"][0]["sans"] == []


def test_a_chain_with_a_private_key_hides_only_the_key() -> None:
    key_pem = _private_key_pem()
    bundle = _pem(_cert("leaf.example.test")) + _pem(_cert("ca.example.test")) + key_pem
    result = project_approval_params(_ctx({"bundle": bundle}))
    entries = result["params"]["bundle"]
    assert [e["subject"] for e in entries[:2]] == ["CN=leaf.example.test", "CN=ca.example.test"]
    assert entries[2] == {"pem_type": "PRIVATE KEY", "value": _REDACTED}
    body = key_pem.splitlines()[1]
    assert body not in json.dumps(result)


def test_another_pem_block_shows_its_type_and_digest() -> None:
    public = _key().public_key()
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    public_pem = public.public_bytes(serialization.Encoding.PEM, spki).decode()
    der = public.public_bytes(serialization.Encoding.DER, spki)
    [entry] = project_approval_params(_ctx({"key": public_pem}))["params"]["key"]
    assert entry == {"pem_type": "PUBLIC KEY", "sha256": hashlib.sha256(der).hexdigest()}


@pytest.mark.parametrize(
    "value",
    [
        "echo start\n" + "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nnot base64 !!\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nAAAA\n",
    ],
    ids=["mixed-text", "bad-base64", "not-a-certificate", "no-end-line"],
)
def test_pem_text_that_cannot_be_read_raises(value: str) -> None:
    with pytest.raises(ValueError, match=r"params\.deep\[0\]"):
        project_approval_params(_ctx({"deep": [value]}))


def test_the_digest_is_stable_and_follows_every_shown_value() -> None:
    first = project_approval_params(_ctx({"a": 1, "b": {"c": "x", "d": [1, 2]}}))
    reordered = project_approval_params(_ctx({"b": {"d": [1, 2], "c": "x"}, "a": 1}))
    changed = project_approval_params(_ctx({"a": 1, "b": {"c": "y", "d": [1, 2]}}))
    assert first["params_digest"] == reordered["params_digest"]
    assert first["params_digest"] != changed["params_digest"]
    canonical = json.dumps(first["params"], sort_keys=True, separators=(",", ":"))
    assert first["params_digest"] == "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def test_the_digest_covers_no_secret_value() -> None:
    one = project_approval_params(_ctx({"user": "u", "password": "first"}))
    two = project_approval_params(_ctx({"user": "u", "password": "second"}))
    assert one == two


def test_the_tenant_redaction_policy_applies_only_to_its_tenant() -> None:
    policy = parse_policy(
        textwrap.dedent(
            """
            id: tenant-a-uuids
            version: 1
            rules:
              - name: hide-uuids
                pattern: uuid
                action: redact
                reason: "tenant A hides ids"
            """
        ).strip()
    )
    register_policy(policy, tenant=str(_TENANT_A))
    row_id = "6f1c2e8a-3b4d-4e5f-9a0b-1c2d3e4f5a6b"
    hidden = project_approval_params(_ctx({"row": row_id}, tenant=_TENANT_A))
    shown = project_approval_params(_ctx({"row": row_id}, tenant=_TENANT_B))
    assert row_id not in json.dumps(hidden)
    assert shown["params"] == {"row": row_id}


@pytest.mark.asyncio
async def test_a_builder_with_unreadable_pem_parks_with_preview_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _builder(ctx: PreviewContext) -> dict[str, Any] | None:
        return project_approval_params(ctx)

    monkeypatch.setitem(_preview._PREVIEW_BUILDERS, "widget.cert.install", _builder)
    good = await build_proposed_effect(_ctx({"certificate": _pem(_cert("ok.example.test"))}))
    bad = await build_proposed_effect(_ctx({"certificate": "x -----BEGIN CERTIFICATE----- y"}))
    assert good is not None
    assert good["preview"]["params"]["certificate"][0]["subject"] == "CN=ok.example.test"
    assert bad is not None
    assert "preview" not in bad
    assert bad.get("preview_unavailable") is True


def test_the_connector_kit_offers_the_helper() -> None:
    assert kit.project_approval_params is project_approval_params
