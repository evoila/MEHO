# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Route tests: ``GET /api/v1/connectors/{connector_id}/setup-file``.

The setup file holds what people added to an imported connector after the
import, and the checksum of the API file. It holds nothing that belongs to
one install. The builder is :mod:`meho_backplane.operations.ingest.setup_file`;
the format is in ``docs/codebase/connector-setup-file.md``.
"""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from meho_backplane.api.v1.connectors_ingest import router as connectors_router
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    IngestedAuthProfile,
    OperationGroup,
    OperationPolicyOverride,
    SpecProvenance,
    Target,
    TenantPolicy,
)
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations.ingest.group_attributes import stored_answers
from meho_backplane.operations.ingest.imported_groups import imported_counts
from meho_backplane.operations.ingest.setup_file import (
    KIND_SECRET_FIELD,
    InstallValueInTextError,
    _check_no_install_values,
    setup_file_name,
)
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair as _make_rsa_keypair
from ._oidc_jwt_helpers import mint_token as _mint_token
from ._oidc_jwt_helpers import mock_discovery_and_jwks as _mock_discovery_and_jwks
from ._oidc_jwt_helpers import public_jwks as _public_jwks

_PRODUCT = "example"
_VERSION = "1.0"
_IMPL_ID = "example-rest"
_CONNECTOR_ID = f"{_IMPL_ID}-{_VERSION}"
_CONFIRMED_AT = datetime(2026, 11, 29, 10, 0, tzinfo=UTC)
_PERSON = "person-login-7f3a"
_IMPORTER = "importer-login-91bc"
_OVERRIDE_SETTER = "override-setter-22de"
_SPEC_URI = "https://specs.example.test/private/example-api.yaml"
_SPEC_SHA = "a" * 64
_SECRET_FIELD = "example_api_token_field"
_REASON = "the reason text of turning approval off"
_REFUSED = "setup_file_text_refused"
#: One key for the module: the JWKS cache keeps the first key of a kid.
_KEY = _make_rsa_keypair("kid-setup-file")
_FACTS: dict[str, Any] = {
    "effect": "read",
    "changes_rights": False,
    "cannot_be_undone": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
    "deletes": False,
}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` reads."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _isolated_jwks_cache() -> Iterator[None]:
    clear_jwks_cache()
    yield
    clear_jwks_cache()


@pytest.fixture
def client() -> Iterator[TestClient]:
    app = FastAPI()
    app.add_middleware(RequestContextMiddleware)
    app.include_router(connectors_router)
    yield TestClient(app)


def _get(
    client: TestClient,
    *,
    tenant_id: uuid.UUID,
    role: str = "operator",
    connector_id: str = _CONNECTOR_ID,
) -> Any:
    key = _KEY
    token = _mint_token(key, sub=f"op-{role}", tenant_id=str(tenant_id), tenant_role=role)
    with respx.mock as mock_router:
        _mock_discovery_and_jwks(mock_router, _public_jwks(key))
        return client.get(
            f"/api/v1/connectors/{connector_id}/setup-file",
            headers={"Authorization": f"Bearer {token}"},
        )


def _op(
    group_id: uuid.UUID | None,
    name: str,
    *,
    tenant_id: uuid.UUID | None,
    method: str = "GET",
    source_kind: str = "ingested",
    safety_level: str = "safe",
    requires_approval: bool = False,
    enabled: bool = False,
    facts: bool = True,
    **extra: Any,
) -> EndpointDescriptor:
    path = f"/{name}"
    return EndpointDescriptor(
        tenant_id=tenant_id,
        product=_PRODUCT,
        version=_VERSION,
        impl_id=_IMPL_ID,
        op_id=f"{method}:{path}" if source_kind == "ingested" else f"example.{name}",
        source_kind=source_kind,
        method=method if source_kind == "ingested" else None,
        path=path if source_kind == "ingested" else None,
        handler_ref=None if source_kind == "ingested" else "example.handler",
        summary=name,
        group_id=group_id,
        tags=[f"spec:{_SPEC_URI}"],
        parameter_schema={"type": "object", "properties": {"name": {"type": "string"}}},
        safety_level=safety_level,
        requires_approval=requires_approval,
        is_enabled=enabled,
        **(_FACTS if facts else {}),
        **extra,
    )


def _group(
    key: str, *, tenant_id: uuid.UUID | None, confirmed_by: str | None = None
) -> OperationGroup:
    return OperationGroup(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        product=_PRODUCT,
        version=_VERSION,
        impl_id=_IMPL_ID,
        group_key=key,
        name=key.title(),
        when_to_use=f"Use for {key}.",
        review_status="enabled",
        attributes_confirmed_by=confirmed_by,
        attributes_confirmed_at=_CONFIRMED_AT if confirmed_by else None,
    )


def _override(tenant_id: uuid.UUID | None, op_id: str, **values: Any) -> OperationPolicyOverride:
    return OperationPolicyOverride(
        tenant_id=tenant_id,
        product=_PRODUCT,
        version=_VERSION,
        impl_id=_IMPL_ID,
        op_id=op_id,
        set_by_sub=_OVERRIDE_SETTER,
        **values,
    )


async def _seed(tenant: uuid.UUID) -> None:
    """A tenant import with two groups, three kinds of override and a typed operation."""
    reads = _group("reads", tenant_id=tenant, confirmed_by=_PERSON)
    writes = _group("writes", tenant_id=tenant)
    typed_only = _group("typed_only", tenant_id=tenant)
    async with get_sessionmaker()() as session:
        session.add_all([reads, writes, typed_only])
        await session.flush()
        session.add_all(
            [
                _op(
                    reads.id,
                    "items",
                    tenant_id=tenant,
                    enabled=True,
                    custom_description="Lists the items.",
                    llm_instructions={"when_to_call": "To find an item.", "a_hint": "page"},
                    deletes_at_import=False,
                ),
                _op(reads.id, "typed-read", tenant_id=tenant, source_kind="typed", facts=False),
                _op(
                    writes.id,
                    "items/create",
                    tenant_id=tenant,
                    method="POST",
                    safety_level="caution",
                    facts=False,
                    deletes_at_import=False,
                ),
                _op(
                    writes.id,
                    "items/purge",
                    tenant_id=tenant,
                    method="DELETE",
                    safety_level="dangerous",
                    requires_approval=True,
                    facts=False,
                    deletes_at_import=True,
                ),
                _op(None, "loose", tenant_id=tenant, facts=False),
                _op(typed_only.id, "typed-only", tenant_id=tenant, source_kind="typed"),
                _override(
                    tenant,
                    "POST:/items/create",
                    safety_level="dangerous",
                    requires_approval=True,
                    category="changes",
                    labels={"team": "storage"},
                ),
                _override(tenant, "GET:/items", safety_level="safe"),
                _override(
                    None,
                    "DELETE:/items/purge",
                    requires_approval=False,
                    reason=_REASON,
                ),
                SpecProvenance(
                    tenant_id=tenant,
                    product=_PRODUCT,
                    version=_VERSION,
                    impl_id=_IMPL_ID,
                    uri=_SPEC_URI,
                    sha256=_SPEC_SHA,
                    origin="fetched",
                    operator_sub=_IMPORTER,
                ),
                IngestedAuthProfile(
                    tenant_id=tenant,
                    product=_PRODUCT,
                    version=_VERSION,
                    impl_id=_IMPL_ID,
                    auth_scheme="bearer_token",
                    secret_fields=[_SECRET_FIELD],
                    operator_sub=_IMPORTER,
                ),
                TenantPolicy(
                    tenant_id=tenant,
                    set_by_sub=_OVERRIDE_SETTER,
                    set_at=_CONFIRMED_AT,
                    document={
                        "classifications": [
                            {
                                "match": {"connector": _CONNECTOR_ID, "group": "reads"},
                                "category": "inventory",
                                "labels": {"team": "platform"},
                            },
                            {
                                "match": {"connector": _CONNECTOR_ID, "op": "GET:/items"},
                                "labels": {"area": "catalog"},
                            },
                            {"match": {"connector": "example-*"}, "category": "wide"},
                            {
                                "match": {"connector": _CONNECTOR_ID, "group": "w*"},
                                "category": "wide",
                            },
                        ]
                    },
                ),
            ]
        )
        await session.commit()


def _by_path(body: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    return {(op["method"], op["path"]): op for op in body["operations"]}


@pytest.mark.asyncio
async def test_the_file_holds_groups_operations_and_the_api_file_checksum(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/json"
    assert setup_file_name(_CONNECTOR_ID) in response.headers["content-disposition"]
    body = response.json()
    assert body["format"] == "meho-connector-setup"
    assert body["format_version"] == 1
    assert body["connector"] == {
        "connector_id": _CONNECTOR_ID,
        "product": _PRODUCT,
        "version": _VERSION,
        "auth_scheme": "bearer_token",
    }
    assert body["api_files"] == [{"sha256": _SPEC_SHA}]
    assert body["groups"] == [
        {
            "key": "reads",
            "name": "Reads",
            "when_to_use": "Use for reads.",
            "category": "inventory",
            "labels": {"team": "platform"},
            "confirmed": {"at": "2026-11-29T10:00:00+00:00", "by": "person"},
        },
        {
            "key": "writes",
            "name": "Writes",
            "when_to_use": "Use for writes.",
            "category": None,
            "labels": {},
            "confirmed": None,
        },
    ]
    ops = _by_path(body)
    assert set(ops) == {
        ("GET", "/items"),
        ("POST", "/items/create"),
        ("DELETE", "/items/purge"),
        ("GET", "/loose"),
    }
    items = ops[("GET", "/items")]
    assert items["group"] == "reads"
    assert items["is_enabled"] is True
    assert items["custom_description"] == "Lists the items."
    assert items["llm_instructions"] == {"a_hint": "page", "when_to_call": "To find an item."}
    assert items["labels"] == {"area": "catalog"}
    assert items["category"] is None
    assert items["attributes"] == {**_FACTS, "credential": None, "caller_address": False}
    assert items["deletes_at_import"] is False
    schema_text = json.dumps(
        {"type": "object", "properties": {"name": {"type": "string"}}},
        sort_keys=True,
        separators=(",", ":"),
    )
    assert items["parameter_schema_sha256"] == hashlib.sha256(schema_text.encode()).hexdigest()
    assert ops[("GET", "/loose")]["group"] is None
    assert body["left_out"] == []


@pytest.mark.asyncio
async def test_an_override_that_raises_the_level_or_turns_approval_on_is_kept(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)

    ops = _by_path(_get(client, tenant_id=tenant).json())

    create = ops[("POST", "/items/create")]
    assert create["risk_level"] == "dangerous"
    assert create["always_needs_approval"] is True
    assert create["category"] == "changes"
    assert create["labels"] == {"team": "storage"}
    # The same level as the code's is no change: nothing to carry.
    assert ops[("GET", "/items")]["risk_level"] is None
    assert ops[("GET", "/items")]["always_needs_approval"] is False


@pytest.mark.asyncio
async def test_an_override_that_turns_approval_off_is_only_a_note(client: TestClient) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)

    response = _get(client, tenant_id=tenant)

    body = response.json()
    purge = _by_path(body)[("DELETE", "/items/purge")]
    assert purge["risk_level"] is None
    assert purge["always_needs_approval"] is False
    assert purge["deletes_at_import"] is True
    assert body["notes"] == [
        {"method": "DELETE", "path": "/items/purge", "note": "approval_turned_off_at_source"}
    ]
    assert _REASON not in response.text


@pytest.mark.asyncio
async def test_typed_operations_of_a_mixed_connector_are_left_out(client: TestClient) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)

    response = _get(client, tenant_id=tenant)

    assert "typed" not in response.text
    assert [g["key"] for g in response.json()["groups"]] == ["reads", "writes"]


@pytest.mark.asyncio
async def test_nothing_that_belongs_to_one_install_is_in_the_file(client: TestClient) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)

    text = _get(client, tenant_id=tenant).text

    for value in (
        str(tenant),
        _PERSON,
        _IMPORTER,
        _OVERRIDE_SETTER,
        "op-operator",
        _SPEC_URI,
        "specs.example.test",
        _SECRET_FIELD,
        _REASON,
        "fetched",
    ):
        assert value not in text, value
    body = json.loads(text)
    for key in ("tenant_id", "operator_sub", "set_by_sub", "uri", "secret_fields", "audit"):
        assert key not in text, key
    assert "tenant_id" not in body["connector"]


@pytest.mark.asyncio
async def test_the_same_state_gives_the_same_bytes(client: TestClient) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)

    first = _get(client, tenant_id=tenant).content
    second = _get(client, tenant_id=tenant).content

    assert first == second
    assert hashlib.sha256(first).hexdigest() == hashlib.sha256(second).hexdigest()
    assert first.endswith(b"\n")
    assert json.dumps(json.loads(first), sort_keys=True, indent=2).encode() + b"\n" == first


@pytest.mark.asyncio
async def test_a_group_a_connector_package_confirmed_says_so(client: TestClient) -> None:
    tenant = uuid.uuid4()
    group = _group("pack_group", tenant_id=tenant, confirmed_by=f"pack:{_PRODUCT}/{_VERSION}")
    async with get_sessionmaker()() as session:
        session.add(group)
        await session.flush()
        session.add(_op(group.id, "pack-read", tenant_id=tenant))
        await session.commit()

    body = _get(client, tenant_id=tenant).json()

    assert body["groups"][0]["confirmed"] == {
        "at": "2026-11-29T10:00:00+00:00",
        "by": "connector_package",
    }
    assert body["connector"]["auth_scheme"] is None
    assert body["api_files"] == []


@pytest.mark.asyncio
async def test_a_connector_with_only_typed_operations_has_no_setup_file(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(_op(None, "only-typed", tenant_id=tenant, source_kind="typed"))
        await session.commit()

    response = _get(client, tenant_id=tenant)

    assert response.status_code == 404
    assert "no imported operations" in response.text


@pytest.mark.asyncio
async def test_an_unknown_connector_is_not_found(client: TestClient) -> None:
    response = _get(client, tenant_id=uuid.uuid4(), connector_id="nothing-here-1.0")

    assert response.status_code == 404


@pytest.mark.asyncio
async def test_a_reader_may_not_export(client: TestClient) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)

    response = _get(client, tenant_id=tenant, role="read_only")

    assert response.status_code == 403


@pytest.mark.asyncio
async def test_the_counts_match_the_imported_groups_read(client: TestClient) -> None:
    """The operations per group match ``meho connector groups`` (the same count query)."""
    tenant = uuid.uuid4()
    await _seed(tenant)

    body = _get(client, tenant_id=tenant).json()
    async with get_sessionmaker()() as session:
        counts = await imported_counts(session, tenant_id=tenant, connector_id=_CONNECTOR_ID)

    per_group: dict[str | None, int] = {}
    enabled: dict[str | None, int] = {}
    for op in body["operations"]:
        per_group[op["group"]] = per_group.get(op["group"], 0) + 1
        enabled[op["group"]] = enabled.get(op["group"], 0) + int(op["is_enabled"])
    assert {g.group_key: g.imported_op_count for g in counts.groups} == {
        k: v for k, v in per_group.items() if k is not None
    }
    assert {g.group_key: g.enabled_op_count for g in counts.groups} == {
        k: v for k, v in enabled.items() if k is not None
    }
    assert [c.ungrouped_imported_op_count for c in counts.connectors] == [per_group[None]]


@pytest.mark.asyncio
async def test_another_tenant_sees_neither_the_connector_nor_its_settings(
    client: TestClient,
) -> None:
    """Tenant B cannot export tenant A's import, and B's override is not in A's file."""
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    await _seed(tenant_a)
    async with get_sessionmaker()() as session:
        session.add(_override(tenant_b, "GET:/items", safety_level="destructive", category="other"))
        await session.commit()

    refused = _get(client, tenant_id=tenant_b)
    items = _by_path(_get(client, tenant_id=tenant_a).json())[("GET", "/items")]

    assert refused.status_code == 404
    assert items["risk_level"] is None
    assert items["category"] is None


@pytest.mark.asyncio
async def test_an_operator_gets_the_file_without_the_agent_instructions(
    client: TestClient,
) -> None:
    """The agent instructions need the Admin role, as in the operation detail read."""
    tenant = uuid.uuid4()
    await _seed(tenant)

    operator = _get(client, tenant_id=tenant, role="operator")
    admin = _get(client, tenant_id=tenant, role="tenant_admin")

    assert operator.status_code == 200, operator.text
    body = operator.json()
    assert body["left_out"] == ["llm_instructions: needs the Admin role"]
    assert all("llm_instructions" not in op for op in body["operations"])
    assert "To find an item." not in operator.text
    assert _by_path(body)[("GET", "/items")]["custom_description"] == "Lists the items."
    assert admin.status_code == 200, admin.text
    assert _by_path(admin.json())[("GET", "/items")]["llm_instructions"] == {
        "a_hint": "page",
        "when_to_call": "To find an item.",
    }


@pytest.mark.asyncio
async def test_a_group_of_another_tenant_gives_nothing(client: TestClient) -> None:
    """An operation whose group id names another tenant's group gets no group text."""
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    other = _group("other_tenant_group", tenant_id=tenant_b)
    other.when_to_use = "The text of the other tenant."
    async with get_sessionmaker()() as session:
        session.add(other)
        await session.flush()
        session.add(_op(other.id, "crossed", tenant_id=tenant_a))
        await session.commit()

    response = _get(client, tenant_id=tenant_a)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["groups"] == []
    assert _by_path(body)[("GET", "/crossed")]["group"] is None
    assert "other tenant" not in response.text
    assert "other_tenant_group" not in response.text


async def _set_description(tenant: uuid.UUID, op_id: str, **values: Any) -> None:
    async with get_sessionmaker()() as session:
        await session.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.tenant_id == tenant, EndpointDescriptor.op_id == op_id)
            .values(**values)
        )
        await session.commit()


def _refusal(response: Any) -> str:
    """The sentence of a refused export, from the one ``422`` shape of the API description."""
    assert response.status_code == 422, response.text
    body = response.json()
    assert body == {"detail": [{"loc": [], "msg": body["detail"][0]["msg"], "type": _REFUSED}]}
    sentence: str = body["detail"][0]["msg"]
    return sentence


def _said(where: str, field: str, kind: str) -> str:
    """The sentence a refusal says for *field* of *where* holding *kind*."""
    return (
        f"The text {field} of {where} holds {kind}, which a setup file must not carry. "
        "Correct the text and export again."
    )


async def _add_target(tenant: uuid.UUID, **values: Any) -> None:
    async with get_sessionmaker()() as session:
        session.add(Target(tenant_id=tenant, product=_PRODUCT, version=_VERSION, **values))
        await session.commit()


@pytest.mark.asyncio
async def test_an_api_file_address_in_a_description_stops_the_export(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _set_description(
        tenant, "GET:/items", custom_description=f"Lists the items. Spec: {_SPEC_URI}"
    )

    sentence = _refusal(_get(client, tenant_id=tenant))

    assert sentence == _said("operation 1 of the file", "custom_description", "an API file address")


@pytest.mark.asyncio
async def test_a_refusal_for_a_guidance_key_holds_neither_the_value_nor_the_key(
    client: TestClient,
) -> None:
    """The whole body names the operation and the top-level field, and nothing more."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _set_description(
        tenant, "GET:/items", llm_instructions={"steps": [{_SPEC_URI: "read it first"}]}
    )

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert response.status_code == 422, response.text
    assert response.json() == {
        "detail": [
            {
                "loc": [],
                "msg": (
                    "The text llm_instructions of operation 1 of the file holds an API file "
                    "address, which a setup file must not carry. Correct the text and export "
                    "again."
                ),
                "type": "setup_file_text_refused",
            }
        ]
    }
    assert _SPEC_URI not in response.text
    assert "specs.example.test" not in response.text
    assert "steps" not in response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("instructions", "kind"),
    [
        ({"when_to_call": "Only for example-target-01."}, "the name of a target"),
        ({"steps": [{"hint": "Use EXAMPLE-TARGET-01 first."}]}, "the name of a target"),
        ({"hint": "TARGET_ID"}, "the id of a target"),
        ({"hint": "TENANT_ID"}, "the tenant id"),
        ({"steps": [{"hint": "Read secret/example/creds first."}]}, "the secret path of a target"),
    ],
)
async def test_a_target_or_the_tenant_in_the_agent_instructions_stops_the_export(
    client: TestClient, instructions: dict[str, Any], kind: str
) -> None:
    """Guidance at every depth is checked, for an Admin, who gets the guidance."""
    tenant = uuid.uuid4()
    target_id = uuid.uuid4()
    await _seed(tenant)
    await _add_target(
        tenant,
        id=target_id,
        name="example-target-01",
        host="vc.example.test",
        secret_ref="secret/example/creds",
    )
    text = json.dumps(instructions).replace("TARGET_ID", str(target_id))
    await _set_description(
        tenant, "GET:/items", llm_instructions=json.loads(text.replace("TENANT_ID", str(tenant)))
    )

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert _refusal(response) == _said("operation 1 of the file", "llm_instructions", kind)
    for value in ("example-target-01", str(target_id), str(tenant), "secret/example/creds"):
        assert value not in response.text.lower(), value


@pytest.mark.asyncio
@pytest.mark.parametrize("login", [_IMPORTER, _PERSON, _OVERRIDE_SETTER, "op-operator"])
async def test_a_login_id_of_a_person_in_a_description_stops_the_export(
    client: TestClient, login: str
) -> None:
    """The importer, a confirming person, a policy setter and the reader count."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _set_description(tenant, "GET:/items", custom_description=f"Ask {login} first.")

    response = _get(client, tenant_id=tenant)

    assert _refusal(response) == _said(
        "operation 1 of the file", "custom_description", "the login id of a person"
    )
    assert login not in response.text


@pytest.mark.asyncio
async def test_a_login_id_from_the_audit_of_the_tenant_stops_the_export(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    login = "audited-person-5c1e"
    await _seed(tenant)
    async with get_sessionmaker()() as session:
        session.add(
            AuditLog(
                tenant_id=tenant,
                operator_sub=login,
                method="GET",
                path="/api/v1/example",
                status_code=200,
            )
        )
        await session.commit()
    await _set_description(tenant, "GET:/items", custom_description=f"Ask {login} first.")

    sentence = _refusal(_get(client, tenant_id=tenant))

    assert sentence == _said(
        "operation 1 of the file", "custom_description", "the login id of a person"
    )


@pytest.mark.asyncio
async def test_a_credential_in_nested_guidance_stops_the_export(client: TestClient) -> None:
    """A made-up bearer credential, built from parts so no scanner reads it as real."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    credential = "Bear" + "er " + "".join(["mK7pQ2", "xZ9vL4", "nR8sT1", "wY3bC6"])
    await _set_description(
        tenant,
        "GET:/items",
        llm_instructions={"steps": [{"hint": f"Send Authorization: {credential}"}]},
    )

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert _refusal(response) == _said(
        "operation 1 of the file", "llm_instructions", "what looks like a credential"
    )
    assert credential.split()[1] not in response.text


@pytest.mark.asyncio
async def test_a_word_that_only_contains_a_target_name_does_not_stop_the_export(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _add_target(tenant, name="items", host="items.example.test")
    await _set_description(tenant, "GET:/items", custom_description="Lists the itemsets.")

    response = _get(client, tenant_id=tenant)

    assert response.status_code == 200, response.text


@pytest.mark.asyncio
async def test_a_target_name_in_a_label_stops_the_export(client: TestClient) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _add_target(tenant, name="storage", host="s.example.test")

    sentence = _refusal(_get(client, tenant_id=tenant))

    assert sentence == _said("operation 2 of the file", "labels", "the name of a target")


@pytest.mark.asyncio
async def test_a_secret_named_field_in_nested_guidance_stops_the_export(
    client: TestClient,
) -> None:
    """A plain word under a secret-named key counts, although neither alone looks like one."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    key = "pass" + "word"
    value = "".join(["kq7", "wLm", "3zR"])
    await _set_description(
        tenant, "GET:/items", llm_instructions={"steps": [{"login": {key: value}}]}
    )

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert _refusal(response) == _said(
        "operation 1 of the file", "llm_instructions", "what looks like a credential"
    )
    assert value not in response.text


@pytest.mark.asyncio
async def test_a_path_that_holds_the_tenant_id_is_named_by_its_place_in_the_file(
    client: TestClient,
) -> None:
    """The path is checked first, and the refusal names the operation by its place."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _set_description(
        tenant,
        "GET:/loose",
        path=f"/loose/{tenant}",
        custom_description=f"Only for {tenant}.",
    )

    response = _get(client, tenant_id=tenant)

    assert _refusal(response) == _said("operation 4 of the file", "path", "the tenant id")
    assert str(tenant) not in response.text
    assert "/loose" not in response.text


@pytest.mark.asyncio
async def test_a_group_key_that_holds_the_tenant_id_is_named_by_its_place_in_the_file(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)
    async with get_sessionmaker()() as session:
        await session.execute(
            update(OperationGroup)
            .where(OperationGroup.tenant_id == tenant, OperationGroup.group_key == "writes")
            .values(group_key=f"writes.{tenant}")
        )
        await session.commit()

    response = _get(client, tenant_id=tenant)

    assert _refusal(response) == _said("group 2 of the file", "key", "the tenant id")
    assert str(tenant) not in response.text
    assert "writes" not in response.text


@pytest.mark.asyncio
async def test_a_login_id_on_a_builtin_import_stops_the_export_for_another_tenant(
    client: TestClient,
) -> None:
    """The import record of a built-in import has no tenant; its login id counts too."""
    login = "builtin-importer-4d2a"
    group = _group("reads", tenant_id=None)
    async with get_sessionmaker()() as session:
        session.add(group)
        await session.flush()
        session.add_all(
            [
                _op(group.id, "items", tenant_id=None, custom_description=f"Ask {login}."),
                SpecProvenance(
                    tenant_id=None,
                    product=_PRODUCT,
                    version=_VERSION,
                    impl_id=_IMPL_ID,
                    uri=_SPEC_URI,
                    sha256=_SPEC_SHA,
                    origin="fetched",
                    operator_sub=login,
                ),
            ]
        )
        await session.commit()

    response = _get(client, tenant_id=uuid.uuid4())

    assert _refusal(response) == _said(
        "operation 1 of the file", "custom_description", "the login id of a person"
    )
    assert login not in response.text


def _holds_none(response: Any, *values: str) -> None:
    """The whole answer holds none of *values*, in any case."""
    text = response.text.casefold()
    for value in values:
        assert value.casefold() not in text, value


@pytest.mark.asyncio
async def test_a_key_named_as_a_stored_secret_field_stops_the_export(client: TestClient) -> None:
    """The connector stores ``access_code`` as a secret field; guidance uses it as a key."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    field = "_".join(["access", "code"])
    value = "".join(["plain", "-", "word", "-", "41"])
    async with get_sessionmaker()() as session:
        await session.execute(
            update(IngestedAuthProfile)
            .where(IngestedAuthProfile.tenant_id == tenant)
            .values(secret_fields=[_SECRET_FIELD, field])
        )
        await session.commit()
    await _set_description(
        tenant, "GET:/items", llm_instructions={"steps": [{"login": {field: value}}]}
    )

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert _refusal(response) == _said(
        "operation 1 of the file",
        "llm_instructions",
        "a field named as a secret field of the connector",
    )
    _holds_none(response, field, value, "/items")


@pytest.mark.asyncio
@pytest.mark.parametrize("written", ["Access-Code", "ACCESSCODE", "access code"])
async def test_a_secret_field_named_by_an_earlier_login_setup_stops_the_export(
    client: TestClient, written: str
) -> None:
    """An audit row of a login setup names the secret fields of the setup it replaced."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    field = "_".join(["access", "code"])
    async with get_sessionmaker()() as session:
        session.add(
            AuditLog(
                tenant_id=tenant,
                operator_sub=_IMPORTER,
                method="POST",
                path="meho_connector_profile_stamp",
                status_code=200,
                payload={
                    "connector_id": _CONNECTOR_ID,
                    "tenant_scope": str(tenant),
                    "product": _PRODUCT,
                    "version": _VERSION,
                    "impl_id": _IMPL_ID,
                    "secret_fields": [_SECRET_FIELD],
                    "previous_secret_fields": [field],
                },
            )
        )
        await session.commit()
    await _set_description(tenant, "GET:/items", llm_instructions={"steps": {written: "x"}})

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert _refusal(response) == _said(
        "operation 1 of the file",
        "llm_instructions",
        "a field named as a secret field of the connector",
    )
    _holds_none(response, written, field, "/items")


@pytest.mark.asyncio
async def test_a_refusal_for_a_target_name_names_the_operation_by_its_place(
    client: TestClient,
) -> None:
    """A target named ``items``: the refusal does not print the path ``GET /items``."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _add_target(tenant, name="items", host="items.example.test")
    await _set_description(tenant, "GET:/items", custom_description="Read items")

    response = _get(client, tenant_id=tenant)

    assert _refusal(response) == _said(
        "operation 1 of the file", "custom_description", "the name of a target"
    )
    _holds_none(response, "items", "/items", "Read items")


#: The signs a unique value of the install is written next to, and none.
_NEXT_TO = ["a", "Z", "7", "-", "_", "/", ".", ":", "=", "%", " ", ""]
#: Of those, the signs that join a short value to a longer word.
_JOINING = {"a", "Z", "7"}
#: Each kind of unique value, and whether it is long (a UUID or 16 characters and more).
_KINDS = [
    ("the tenant id", "long"),
    ("the id of a target", "long"),
    ("the login id of a person", "long"),
    ("the secret path of a target", "long"),
    ("an API file address", "long"),
    ("the login id of a person", "short"),
    ("the secret path of a target", "short"),
]
_PLACES = ["text", "path", "group key"]
#: A short login id: the reader of these tests (``op-<role>``).
_SHORT_LOGIN = "op-operator"
#: A short secret path of a target.
_SHORT_SECRET_PATH = "/".join(["kv", "ab12"])


def _cases() -> list[tuple[str, str, str, str, str]]:
    """Each kind of unique value, before and after each sign, in a text, a path and a key."""
    cases = []
    for kind, size in _KINDS:
        for sign in _NEXT_TO:
            for side in ("before", "after") if sign else ("alone",):
                for place in _PLACES:
                    cases.append((kind, size, sign, side, place))
    return cases


def _case_id(case: tuple[str, str, str, str, str]) -> str:
    kind, size, sign, side, place = case
    sign_name = f"{ord(sign)}" if sign else "none"
    return f"{kind.split()[-1]}-{size}-{side}-{sign_name}-{place.split()[-1]}"


_CASES = _cases()


async def _plant(tenant: uuid.UUID, place: str, written: str) -> str:
    """Write *written* into *place*; return the place the refusal must name."""
    if place == "text":
        await _set_description(tenant, "GET:/items", custom_description=f"Notes {written} end.")
        return "operation 1 of the file"
    if place == "path":
        await _set_description(tenant, "GET:/loose", path=f"/loose/{written}")
        return "operation 4 of the file"
    async with get_sessionmaker()() as session:
        await session.execute(
            update(OperationGroup)
            .where(OperationGroup.tenant_id == tenant, OperationGroup.group_key == "writes")
            .values(group_key=written)
        )
        await session.commit()
    return f"group {sorted(['reads', written]).index(written) + 1} of the file"


@pytest.mark.asyncio
@pytest.mark.parametrize("case", _CASES, ids=[_case_id(c) for c in _CASES])
async def test_a_unique_value_next_to_any_sign_is_found_by_its_rule(
    client: TestClient, case: tuple[str, str, str, str, str]
) -> None:
    """Generated: a long value counts inside any string, a short one as a whole word.

    A short value is found next to every sign but a letter or a digit; next to
    a letter or a digit it is part of a longer word, and the export goes on.
    """
    kind, size, sign, side, place = case
    tenant = uuid.uuid4()
    target_id = uuid.uuid4()
    long_secret_path = "/".join(["secret", "example", "creds"])
    await _seed(tenant)
    await _add_target(
        tenant,
        id=target_id,
        name="example-target-01",
        host="vc.example.test",
        secret_ref=long_secret_path if size == "long" else _SHORT_SECRET_PATH,
    )
    value = {
        ("the tenant id", "long"): str(tenant),
        ("the id of a target", "long"): str(target_id),
        ("the login id of a person", "long"): _IMPORTER,
        ("the secret path of a target", "long"): long_secret_path,
        ("an API file address", "long"): _SPEC_URI,
        ("the login id of a person", "short"): _SHORT_LOGIN,
        ("the secret path of a target", "short"): _SHORT_SECRET_PATH,
    }[(kind, size)]
    assert (len(value) >= 16) is (size == "long")
    written = f"{sign}{value}" if side == "before" else f"{value}{sign}"
    where = await _plant(tenant, place, written)

    response = _get(client, tenant_id=tenant)

    if size == "short" and sign in _JOINING:
        assert response.status_code == 200, response.text
        return
    field = {"text": "custom_description", "path": "path", "group key": "key"}[place]
    assert _refusal(response) == _said(where, field, kind)
    _holds_none(response, value, written, "/loose", "writes", "Notes")


@pytest.mark.asyncio
async def test_a_short_login_id_inside_a_longer_word_does_not_stop_the_export(
    client: TestClient,
) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _set_description(
        tenant, "GET:/items", custom_description=f"Lists the sh{_SHORT_LOGIN}s of the shop."
    )

    response = _get(client, tenant_id=tenant)

    assert response.status_code == 200, response.text


@pytest.mark.asyncio
@pytest.mark.parametrize("place", _PLACES)
async def test_a_unique_value_in_upper_case_stops_the_export(
    client: TestClient, place: str
) -> None:
    tenant = uuid.uuid4()
    await _seed(tenant)
    written = f"tenant-{str(tenant).upper()}"
    where = await _plant(tenant, place, written)

    response = _get(client, tenant_id=tenant)

    field = {"text": "custom_description", "path": "path", "group key": "key"}[place]
    assert _refusal(response) == _said(where, field, "the tenant id")
    _holds_none(response, str(tenant), written)


def _leaves(value: Any, path: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """The place of every value of the file that is no map and no list."""
    if isinstance(value, dict):
        return [p for key, inner in value.items() for p in _leaves(inner, (*path, key))]
    if isinstance(value, list):
        return [p for index, inner in enumerate(value) for p in _leaves(inner, (*path, index))]
    return [path]


def _with(content: Any, path: tuple[Any, ...], planted: str) -> Any:
    changed = copy.deepcopy(content)
    node = changed
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = planted
    return changed


@pytest.mark.asyncio
async def test_a_credential_in_any_field_of_the_file_stops_the_export(client: TestClient) -> None:
    """Every value of a whole file in turn: a planted credential is refused in each of them."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    content = _get(client, tenant_id=tenant, role="tenant_admin").json()
    credential = "Bear" + "er " + "".join(["mK7pQ2", "xZ9vL4", "nR8sT1", "wY3bC6"])
    planted = f"Authorization: {credential}"
    places = _leaves(content)
    assert len(places) > 40
    _check_no_install_values(content, [], set())

    for path in places:
        with pytest.raises(InstallValueInTextError) as refused:
            _check_no_install_values(_with(content, path, planted), [], set())
        assert refused.value.kind == "what looks like a credential", path
        assert credential.split()[1] not in str(refused.value), path


def _maps(value: Any, path: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """The place of every map of the file, the whole file too."""
    found = [path] if isinstance(value, dict) else []
    if isinstance(value, dict):
        found += [p for key, inner in value.items() for p in _maps(inner, (*path, key))]
    elif isinstance(value, list):
        found += [p for index, inner in enumerate(value) for p in _maps(inner, (*path, index))]
    return found


def _keys_of(value: Any) -> set[str]:
    """Every key of the file at every depth."""
    if isinstance(value, dict):
        return set(value) | {k for inner in value.values() for k in _keys_of(inner)}
    if isinstance(value, list):
        return {k for inner in value for k in _keys_of(inner)}
    return set()


def _with_key(content: Any, path: tuple[Any, ...], key: str, value: str) -> Any:
    changed = copy.deepcopy(content)
    node = changed
    for step in path:
        node = node[step]
    node[key] = value
    return changed


#: Stored secret field names: only signs, mixed case and signs, and other scripts.
_STORED_NAMES = ["_", "-", "__", "Access-Code", "access_code", "пароль", "Schlüssel"]
#: For each stored name, keys that are the same name in another form.
_SAME_NAME = {"Access-Code": ["ACCESS_CODE", "access code"], "Schlüssel": ["SCHLÜSSEL"]}


@pytest.mark.asyncio
async def test_a_stored_secret_field_name_as_a_key_anywhere_in_the_file_is_refused(
    client: TestClient,
) -> None:
    """Generated: each stored name, planted as a key in every map of a whole file, is refused.

    The refusal names the place by its number and holds neither the name nor the value.
    """
    tenant = uuid.uuid4()
    await _seed(tenant)
    content = _get(client, tenant_id=tenant, role="tenant_admin").json()
    places = _maps(content)
    assert len(places) > 15
    value = "".join(["plain", "-", "word", "-", "77"])
    for name in _STORED_NAMES:
        for written in [name, *_SAME_NAME.get(name, [])]:
            for path in places:
                planted = _with_key(content, path, written, value)
                with pytest.raises(InstallValueInTextError) as refused:
                    _check_no_install_values(planted, [], {name})
                assert refused.value.kind == KIND_SECRET_FIELD, (name, written, path)
                said = str(refused.value)
                assert value not in said, path
                assert refused.value.field != written, path
                if len(written) > 2:
                    assert written.casefold() not in said.casefold(), (written, path)
    # A name of signs only counts by its exact spelling: ``__`` is not ``_``.
    _check_no_install_values(_with_key(content, ("operations", 0), "__", value), [], {"_"})


@pytest.mark.asyncio
async def test_each_field_name_of_the_format_as_a_stored_secret_field_is_refused(
    client: TestClient,
) -> None:
    """Generated: every key of a whole file, named as a secret field, stops the export."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    content = _get(client, tenant_id=tenant, role="tenant_admin").json()
    names = _keys_of(content)
    assert {"custom_description", "llm_instructions", "credential", "format"} <= names
    _check_no_install_values(content, [], set())
    for name in sorted(names):
        with pytest.raises(InstallValueInTextError) as refused:
            _check_no_install_values(content, [], {name})
        assert refused.value.kind == KIND_SECRET_FIELD, name
        assert refused.value.field != name, name


@pytest.mark.asyncio
async def test_a_secret_field_named_only_with_signs_stops_the_export(client: TestClient) -> None:
    """The import takes ``_`` as a secret field name; guidance uses it as a key."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    value = "".join(["plain", "-", "word", "-", "52"])
    async with get_sessionmaker()() as session:
        await session.execute(
            update(IngestedAuthProfile)
            .where(IngestedAuthProfile.tenant_id == tenant)
            .values(secret_fields=["_"])
        )
        await session.commit()
    await _set_description(tenant, "GET:/items", llm_instructions={"steps": [{"_": value}]})

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert _refusal(response) == _said(
        "operation 1 of the file", "llm_instructions", KIND_SECRET_FIELD
    )
    _holds_none(response, value, "/items")


@pytest.mark.asyncio
async def test_a_field_of_the_format_named_as_a_secret_field_stops_the_export(
    client: TestClient,
) -> None:
    """``custom_description`` is a secret field of the connector: the key is refused, also empty."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    async with get_sessionmaker()() as session:
        await session.execute(
            update(IngestedAuthProfile)
            .where(IngestedAuthProfile.tenant_id == tenant)
            .values(secret_fields=["custom_description"])
        )
        await session.commit()
    await _set_description(tenant, "GET:/items", custom_description=None)

    response = _get(client, tenant_id=tenant)

    assert _refusal(response) == (
        "In operation 1 of the file, a field name of the setup file is a secret field name of "
        "the connector. MEHO keeps the secret field names of every login setup of the "
        "connector, earlier ones too, so a new name does not remove it. This connector cannot "
        "be exported as a setup file."
    )
    _holds_none(response, "custom_description", "/items")


@pytest.mark.asyncio
async def test_a_connector_with_an_operation_of_each_credential_class_exports(
    client: TestClient,
) -> None:
    """The format's own credential values are no credential: ``"credential": "write"`` exports."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    classes = {
        "GET:/items": "credential_read",
        "POST:/items/create": "credential_write",
        "DELETE:/items/purge": "credential_mint",
        "GET:/loose": "credential_use",
    }
    for op_id, op_class in classes.items():
        await _set_description(tenant, op_id, op_class=op_class)
    async with get_sessionmaker()() as session:
        rows = (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.tenant_id == tenant,
                    EndpointDescriptor.source_kind == "ingested",
                )
            )
        ).scalars()
        expected = {(row.method, row.path): stored_answers(row)["credential"] for row in rows}
    assert {"write", "mint", "use"} <= set(expected.values())

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert response.status_code == 200, response.text
    found = {key: op["attributes"]["credential"] for key, op in _by_path(response.json()).items()}
    assert found == expected

    content = response.json()
    content["operations"][0]["attributes"]["credential"] = "".join(["plain", "-", "41"])
    with pytest.raises(InstallValueInTextError) as refused:
        _check_no_install_values(content, [], set())
    assert refused.value.kind == "what looks like a credential"


#: Letters and digits of other scripts, and a letter written with a separate accent mark.
_OTHER_SCRIPTS = ["ñ", "é", "ß", "ж", "λ", "日", "ك", "٣", "७", "n\u0303"]


@pytest.mark.asyncio
@pytest.mark.parametrize("letter", _OTHER_SCRIPTS, ids=[ascii(c) for c in _OTHER_SCRIPTS])
async def test_a_short_login_id_inside_a_word_of_another_script_does_not_stop_the_export(
    client: TestClient, letter: str
) -> None:
    """Generated: ``ana`` inside ``mañana``, and a short id next to letters of other scripts."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    async with get_sessionmaker()() as session:
        session.add(
            AuditLog(
                tenant_id=tenant,
                operator_sub="ana",
                method="GET",
                path="/api/v1/example",
                status_code=200,
            )
        )
        await session.commit()
    text = f"Ma{letter}ana and {letter}{_SHORT_LOGIN}{letter} both."
    await _set_description(tenant, "GET:/items", custom_description=text)

    response = _get(client, tenant_id=tenant)

    assert response.status_code == 200, response.text
    await _set_description(tenant, "GET:/items", custom_description="Ask ana first.")
    assert _refusal(_get(client, tenant_id=tenant)) == _said(
        "operation 1 of the file", "custom_description", "the login id of a person"
    )


async def _set_policy(tenant: uuid.UUID, classifications: list[dict[str, Any]]) -> None:
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(select(TenantPolicy).where(TenantPolicy.tenant_id == tenant))
        ).scalar_one()
        row.document = {"classifications": classifications}
        await session.commit()


@pytest.mark.asyncio
async def test_an_operation_that_moved_group_gets_the_rule_of_its_present_group(
    client: TestClient,
) -> None:
    """A rule with a group condition counts only for the operation's present group.

    ``GET:/items`` is in ``reads``. The rule that names it with ``writes`` is
    skipped, as the policy matcher skips it. Of the two rules that match, the
    one that also names the group is more specific and wins the shared key,
    even though it comes first in the document.
    """
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _set_policy(
        tenant,
        [
            {
                "match": {"connector": _CONNECTOR_ID, "group": "reads", "op": "GET:/items"},
                "labels": {"area": "from-reads", "present": "yes"},
            },
            {
                "match": {"connector": _CONNECTOR_ID, "op": "GET:/items"},
                "category": "inventory",
                "labels": {"area": "from-op-only"},
            },
            {
                "match": {"connector": _CONNECTOR_ID, "group": "writes", "op": "GET:/items"},
                "category": "changes",
                "labels": {"old": "writes"},
            },
        ],
    )

    items = _by_path(_get(client, tenant_id=tenant).json())[("GET", "/items")]

    assert items["labels"] == {"area": "from-reads", "present": "yes"}
    assert items["category"] == "inventory"


# -- one folded form (NFKC, then case folding) and the text as written ----------------------

_U_COMPOSED = "\u00fc"
_U_DECOMPOSED = "u\u0308"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stored", "written"),
    [(_U_COMPOSED, _U_DECOMPOSED), (_U_DECOMPOSED, _U_COMPOSED)],
    ids=["composed-name-decomposed-key", "decomposed-name-composed-key"],
)
async def test_a_secret_field_name_in_another_unicode_spelling_stops_the_export(
    client: TestClient, stored: str, written: str
) -> None:
    """The stored name and the key spell the same letter differently: the key is refused."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    value = "".join(["plain", "-", "word", "-", "77"])
    async with get_sessionmaker()() as session:
        await session.execute(
            update(IngestedAuthProfile)
            .where(IngestedAuthProfile.tenant_id == tenant)
            .values(secret_fields=[f"Schl{stored}ssel"])
        )
        await session.commit()
    await _set_description(
        tenant, "GET:/items", llm_instructions={"steps": [{f"Schl{written}ssel": value}]}
    )

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert _refusal(response) == _said(
        "operation 1 of the file", "llm_instructions", KIND_SECRET_FIELD
    )
    _holds_none(response, value, "/items")


async def _login_id(tenant: uuid.UUID, sub: str) -> None:
    async with get_sessionmaker()() as session:
        session.add(
            AuditLog(
                tenant_id=tenant,
                operator_sub=sub,
                method="GET",
                path="/api/v1/example",
                status_code=200,
            )
        )
        await session.commit()


@pytest.mark.asyncio
async def test_a_long_login_id_followed_by_an_accent_mark_stops_the_export(
    client: TestClient,
) -> None:
    """The folded text joins the mark to the last letter; the text as written holds the id."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    sub = "".join(["service", "-", "account", "-", "alpha"])
    await _login_id(tenant, sub)
    await _set_description(tenant, "GET:/items", custom_description=f"Ask {sub}\u0301 first.")

    response = _get(client, tenant_id=tenant)

    assert _refusal(response) == _said(
        "operation 1 of the file", "custom_description", "the login id of a person"
    )
    _holds_none(response, sub, "/items")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stored", "written"),
    [("\u00e9", "e\u0301"), ("e\u0301", "\u00e9")],
    ids=["composed-id-decomposed-text", "decomposed-id-composed-text"],
)
async def test_a_long_login_id_in_another_unicode_spelling_stops_the_export(
    client: TestClient, stored: str, written: str
) -> None:
    """The stored id and the text spell the same letter differently: the text is refused."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    stem = "".join(["service", "-", "account", "-", "jos"])
    await _login_id(tenant, stem + stored)
    await _set_description(tenant, "GET:/items", custom_description=f"Ask {stem}{written} first.")

    response = _get(client, tenant_id=tenant)

    assert _refusal(response) == _said(
        "operation 1 of the file", "custom_description", "the login id of a person"
    )
    _holds_none(response, stem, "/items")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "text",
    ["Plain text with no value of the install.", "Man\u0303ana is fine.", "Ma\u00f1ana is fine."],
    ids=["plain", "decomposed-word", "composed-word"],
)
async def test_a_text_without_a_value_of_the_install_still_exports(
    client: TestClient, text: str
) -> None:
    """Control: a plain text exports, also a word that holds a short login id with an accent."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _login_id(tenant, "ana")
    await _set_description(tenant, "GET:/items", custom_description=text)

    response = _get(client, tenant_id=tenant)

    assert response.status_code == 200, response.text


#: The wide letter K: Unicode NFKC folds it to ``K``.
_WIDE_K = "\uff2b"


async def _secret_fields(tenant: uuid.UUID, *names: str) -> None:
    async with get_sessionmaker()() as session:
        await session.execute(
            update(IngestedAuthProfile)
            .where(IngestedAuthProfile.tenant_id == tenant)
            .values(secret_fields=list(names))
        )
        await session.commit()


@pytest.mark.asyncio
@pytest.mark.parametrize("place", ["quoted text", "nested key"])
async def test_a_secret_named_field_with_a_compatibility_letter_stops_the_export(
    client: TestClient, place: str
) -> None:
    """``api_Key`` written with the wide ``K`` is ``api_key`` once folded: a credential."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    key = f"api_{_WIDE_K}ey"
    value = "".join(["plain", "-", "word", "-", "63"])
    if place == "quoted text":
        text = "Send " + json.dumps({key: value}, ensure_ascii=False) + " to the API."
        await _set_description(tenant, "GET:/items", custom_description=text)
        field = "custom_description"
    else:
        await _set_description(tenant, "GET:/items", llm_instructions={"steps": [{key: value}]})
        field = "llm_instructions"

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert _refusal(response) == _said(
        "operation 1 of the file", field, "what looks like a credential"
    )
    _holds_none(response, value, key, "/items")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("stored", "written"),
    [("kennwort", f"{_WIDE_K}ennwort"), (f"{_WIDE_K}ennwort", "Kennwort")],
    ids=["plain-name-wide-key", "wide-name-plain-key"],
)
async def test_a_secret_field_name_with_a_compatibility_letter_stops_the_export(
    client: TestClient, stored: str, written: str
) -> None:
    """The stored name and the key differ only by a wide letter: the key is refused."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _secret_fields(tenant, stored)
    value = "".join(["plain", "-", "word", "-", "64"])
    await _set_description(tenant, "GET:/items", llm_instructions={"steps": {written: value}})

    response = _get(client, tenant_id=tenant, role="tenant_admin")

    assert _refusal(response) == _said(
        "operation 1 of the file", "llm_instructions", KIND_SECRET_FIELD
    )
    _holds_none(response, value, "/items")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("login", "text"),
    [
        ("stra\u00dfe", "Ask STRASSE first."),
        ("STRASSE", "Ask stra\u00dfe first."),
        ("ana", "Ask \uff21\uff2e\uff21 first."),
        ("ana", "Ask \u00b4ANA first."),
    ],
    ids=["sharp-s-id-upper-text", "upper-id-sharp-s-text", "wide-text", "accent-sign-before"],
)
async def test_a_short_login_id_in_another_case_or_compatibility_form_stops_the_export(
    client: TestClient, login: str, text: str
) -> None:
    """Folded, ``straße`` and ``STRASSE`` are one word; an accent sign is not a letter."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _login_id(tenant, login)
    await _set_description(tenant, "GET:/items", custom_description=text)

    response = _get(client, tenant_id=tenant)

    assert _refusal(response) == _said(
        "operation 1 of the file", "custom_description", "the login id of a person"
    )
    _holds_none(response, text, "/items")


@pytest.mark.asyncio
@pytest.mark.parametrize("login", ["stra\u00dfe", "STRASSE"], ids=["sharp-s-id", "upper-id"])
async def test_a_short_login_id_inside_a_longer_word_in_any_case_still_exports(
    client: TestClient, login: str
) -> None:
    """Control: the folded id inside a longer folded word is part of that word."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _login_id(tenant, login)
    await _set_description(
        tenant, "GET:/items", custom_description="The HAUPTSTRASSE and the Hauptstra\u00dfe."
    )

    response = _get(client, tenant_id=tenant)

    assert response.status_code == 200, response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "where"),
    [("product", "the connector part of the file"), ("credential", "operation 1 of the file")],
)
async def test_a_field_name_of_the_format_inside_a_part_as_a_secret_field_cannot_be_exported(
    client: TestClient, name: str, where: str
) -> None:
    """``product`` of the connector part and the attribute ``credential`` belong to the format."""
    tenant = uuid.uuid4()
    await _seed(tenant)
    await _secret_fields(tenant, name)

    response = _get(client, tenant_id=tenant)

    assert _refusal(response) == (
        f"In {where}, a field name of the setup file is a secret field name of the connector. "
        "MEHO keeps the secret field names of every login setup of the connector, earlier "
        "ones too, so a new name does not remove it. This connector cannot be exported as a "
        "setup file."
    )
    _holds_none(response, name, "/items")
