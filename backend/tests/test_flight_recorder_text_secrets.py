# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A trace hides a secret inside a YAML, XML or INI text, and matches op ids in any case.

Two gaps of the flight-recorder trace scrub:

* ``scrub_content`` hid a ``"password": "..."`` pair written as JSON, but not
  ``password: ...`` in a YAML file, ``<password>...</password>`` in XML or
  ``password = ...`` in an INI file sent as one string (a ConfigMap value,
  a vendor config export). The normal answer hides those
  (``redaction/secret_text.py``); the trace now does too.
* ``SECRET_FAMILY_PATTERNS`` were matched case-sensitively, so
  ``POST:/api/Session`` recorded its body while ``POST:/api/session`` did not.

The secret is made up and built from pieces, so secret scanners do not flag
this file.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from uuid import UUID

import pytest
import respx
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.adapters import HttpConnector
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import DispatchTrace, DispatchTraceSpan, Tenant
from meho_backplane.flight_recorder import capture
from meho_backplane.flight_recorder.config import reset_flight_recorder_config_cache_for_testing
from meho_backplane.redaction.flight_recorder import classify_body_exclusion
from meho_backplane.redaction.flight_recorder._content import scrub_content
from meho_backplane.settings import get_settings

_BASE_URL = "https://vendor.example.com"

#: A made-up secret, built from pieces.
_SENTINEL = "Sntl" + "Qx7v" + "Pw93" + "Made"

_YAML_TEXT = "db:\n  host: db.example.com\n  dbPassword: " + _SENTINEL + "\n  port: 5432\n"
_XML_TEXT = "<config><user>svc</user><password>" + _SENTINEL + "</password></config>"
_INI_TEXT = "[database]\nhost = db.example.com\npassword = " + _SENTINEL + "\n"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_flight_recorder_config_cache_for_testing()
    yield
    get_settings.cache_clear()
    reset_flight_recorder_config_cache_for_testing()


# --------------------------------------------------------------------------
# scrub_content: secrets inside a text
# --------------------------------------------------------------------------


@pytest.mark.parametrize("text", [_YAML_TEXT, _XML_TEXT, _INI_TEXT], ids=["yaml", "xml", "ini"])
def test_scrub_content_hides_a_secret_in_a_text_leaf(text: str) -> None:
    payload = {"kind": "ConfigMap", "data": {"app.conf": text}}

    scrubbed, fired = scrub_content(payload)

    assert fired is True
    assert _SENTINEL not in repr(scrubbed)
    assert scrubbed["kind"] == "ConfigMap"
    # The rest of the text stays readable for debugging.
    assert "db.example.com" in scrubbed["data"]["app.conf"] or "svc" in scrubbed["data"]["app.conf"]


@pytest.mark.parametrize("text", [_YAML_TEXT, _XML_TEXT, _INI_TEXT], ids=["yaml", "xml", "ini"])
def test_scrub_content_hides_a_secret_in_a_bare_string(text: str) -> None:
    # A header value or a query value reaches the scrub as a bare string.
    scrubbed, fired = scrub_content(text)

    assert fired is True
    assert _SENTINEL not in scrubbed


def test_scrub_content_hides_a_secret_in_a_text_inside_a_list() -> None:
    scrubbed, fired = scrub_content([{"files": [_YAML_TEXT, "plain line"]}])

    assert fired is True
    assert _SENTINEL not in repr(scrubbed)
    assert scrubbed[0]["files"][1] == "plain line"


def test_scrub_content_hides_a_secret_in_broken_yaml() -> None:
    # Not valid YAML: the line step still finds the secret line.
    text = "db: [unclosed\npassword: " + _SENTINEL + "\n"

    scrubbed, fired = scrub_content({"note": text})

    assert fired is True
    assert _SENTINEL not in repr(scrubbed)


def test_scrub_content_keeps_a_text_without_a_secret() -> None:
    payload = {"data": {"app.yaml": "db:\n  host: db.example.com\n  port: 5432\n"}}

    scrubbed, fired = scrub_content(payload)

    assert fired is False
    assert scrubbed == payload


@pytest.mark.parametrize(
    "payload",
    ["", None, 0, 12.5, True, {}, [], {"empty": ""}, {"none": None}, ["", None]],
    ids=repr,
)
def test_scrub_content_edge_inputs_pass_through(payload: Any) -> None:
    scrubbed, fired = scrub_content(payload)

    assert fired is False
    assert scrubbed == payload


def test_scrub_content_hides_a_secret_in_a_text_twice_the_same() -> None:
    once, _ = scrub_content({"data": _YAML_TEXT})
    twice, fired = scrub_content(once)

    assert twice == once
    assert fired is False


# --------------------------------------------------------------------------
# SECRET_FAMILY_PATTERNS: any case
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "op_id",
    [
        "POST:/api/Session",
        "POST:/rest/com/vmware/cis/SESSION",
        "GET:/v1/Tokens/self",
        "POST:/api/Credentials",
        "POST:/SessionManager/Login",
        "PUT:/users/{id}/Password",
        "POST:/v1/OAuth/exchange",
        "Vault.Sys.Auth.Enable",
        "GET:/certs/server.PEM",
        "post:/v1/domains",
        "POST:/v1/Domains/Validations",
        "Get:/v1/sddcs/{id}/Spec",
    ],
)
def test_secret_family_patterns_match_in_any_case(op_id: str) -> None:
    result = classify_body_exclusion(op_id, delete_shaped_patterns=())

    assert result.excluded is True
    assert result.family == "secret-bearing"
    assert result.uncertain is False


@pytest.mark.parametrize("op_id", ["GET:/api/Nodes", "GET:/v1/Clusters/{id}", "Svc.Nodes.Get"])
def test_plain_op_in_upper_case_still_records_its_body(op_id: str) -> None:
    result = classify_body_exclusion(op_id, delete_shaped_patterns=())

    assert result.excluded is False


# --------------------------------------------------------------------------
# Through the vendor-call seam, for two tenants
# --------------------------------------------------------------------------


class _HttpConnector(HttpConnector):
    product = "test-http"

    async def auth_headers(self, target: Any, operator: Operator) -> dict[str, str]:
        return {}

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
        raise NotImplementedError


async def _seed_tenant() -> UUID:
    tenant_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(
            Tenant(
                id=tenant_id,
                slug=f"fr-text-{tenant_id.hex[:8]}",
                name="Trace text scrub tenant",
                flight_recorder_enabled=True,
            )
        )
        await session.commit()
    return tenant_id


async def _record_call(tenant_id: UUID, answer: dict[str, Any]) -> UUID:
    operator = Operator(
        sub=f"op-{tenant_id.hex[:8]}",
        name=None,
        email=None,
        raw_jwt="made-up-token",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
    )
    target = SimpleNamespace(
        name="test-target",
        host="vendor.example.com",
        port=443,
        id=str(uuid.uuid4()),
        tenant_id=str(tenant_id),
        auth_model="impersonation",
        verify_tls=True,
        tls_ca_pin=None,
        tls_server_name=None,
        extras={},
    )
    conn = _HttpConnector()
    audit_id = uuid.uuid4()
    handle = await capture.begin_dispatch_capture(
        audit_id=audit_id,
        operator=operator,
        target=target,
        descriptor=SimpleNamespace(op_id="svc.configs.get", tags=[], source_kind="ingested"),
        connector_id="test-http-1.x",
    )
    try:
        async with respx.mock(base_url=_BASE_URL) as mock:
            mock.get("/api/configs/1").respond(200, json=answer)
            result = await conn._get_json(target, "/api/configs/1", operator=operator)
    finally:
        await capture.end_dispatch_capture(handle)
        await conn.aclose()
    # The connector result itself is untouched; only the trace is scrubbed.
    assert result == answer
    return audit_id


async def _stored_trace(audit_id: UUID) -> tuple[DispatchTrace, list[DispatchTraceSpan]]:
    async with get_sessionmaker()() as session:
        header = (
            await session.execute(select(DispatchTrace).where(DispatchTrace.audit_id == audit_id))
        ).scalar_one()
        spans = (
            (
                await session.execute(
                    select(DispatchTraceSpan).where(DispatchTraceSpan.trace_id == header.id)
                )
            )
            .scalars()
            .all()
        )
        return header, list(spans)


@pytest.mark.asyncio
async def test_text_secrets_do_not_reach_the_stored_trace_of_either_tenant() -> None:
    answer = {
        "name": "app",
        "files": {"a.yaml": _YAML_TEXT, "b.xml": _XML_TEXT, "c.ini": _INI_TEXT},
    }
    first_tenant = await _seed_tenant()
    second_tenant = await _seed_tenant()

    first_audit = await _record_call(first_tenant, answer)
    second_audit = await _record_call(second_tenant, answer)

    for tenant_id, audit_id in ((first_tenant, first_audit), (second_tenant, second_audit)):
        header, spans = await _stored_trace(audit_id)
        assert header.tenant_id == tenant_id
        assert len(spans) == 1
        assert _SENTINEL not in repr(spans[0].attributes)
        assert spans[0].attributes["response_body"]["name"] == "app"
