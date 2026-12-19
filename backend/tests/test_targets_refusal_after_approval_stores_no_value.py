# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A ``targets.register`` call that waits, is approved, and is then refused.

The stored result of the approved call and every audit row hold no value
and no map key that the caller sent:

* a Keycloak realm that is not a plain name: the text names the field and
  the reason;
* a ``secret_field_map`` key that is too long: the text names the key by its
  place (``<key 2>``), not by its text;
* a Vault login mount that is not a plain mount path: the text keeps the
  fixed reason of the mount check;
* a stored schema that changes while the call waits: the schema check names
  a sent map key by its place;
* a ``targets.remove`` call with a ``target_id`` that is not a UUID: the
  text names the field and the kind of error.

Every test value is made up at run time.
"""

from __future__ import annotations

import copy
import json
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.targets.ops import (
    TARGETS_REGISTER_OP_ID,
    TARGETS_REGISTRY_CONNECTOR_ID,
    TARGETS_REMOVE_OP_ID,
    register_targets_registry_operations,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor, Tenant
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import _validate, dispatch, reset_dispatcher_caches
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import DEFAULT_TENANT_ID
from ._oidc_jwt_helpers import ISSUER as _ISSUER

_TENANT_ID = uuid.UUID(DEFAULT_TENANT_ID)


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


@pytest_asyncio.fixture(autouse=True)
async def _registered(_settings_env: None) -> AsyncIterator[None]:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_targets_registry_operations(embedding_service=embedding)
    async with get_sessionmaker()() as session, session.begin():
        session.add(Tenant(id=_TENANT_ID, slug="tenant-a", name="Tenant A"))
    yield


def _person(sub: str, *, web_session: bool = False, platform_admin: bool = False) -> Operator:
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        web_session=web_session,
        platform_admin=platform_admin,
    )


async def _wait(params: dict[str, Any], *, platform_admin: bool = False) -> uuid.UUID:
    waiting = await dispatch(
        operator=_person("person-token", platform_admin=platform_admin),
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_REGISTER_OP_ID,
        target=None,
        params=params,
    )
    assert waiting.status == "awaiting_approval", waiting
    async with get_sessionmaker()() as session:
        (request,) = (await session.execute(select(ApprovalRequest))).scalars().all()
    return request.id


async def _approve_and_run(request_id: uuid.UUID, *, platform_admin: bool = False) -> Any:
    approver = _person("approver-person", web_session=True, platform_admin=platform_admin)
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=approver)
        await session.commit()
    return await resume_dispatch_after_approval(operator=approver, request=request)


async def _stored_results() -> str:
    """The stored result of every approval request, and every column of every audit row."""
    async with get_sessionmaker()() as session:
        requests = (await session.execute(select(ApprovalRequest))).scalars().all()
        audits = (await session.execute(select(AuditLog))).scalars().all()
    results = [json.dumps(r.resume_result, default=str) for r in requests]
    rows = [repr(getattr(a, c.key)) for a in audits for c in a.__table__.columns]
    return " ".join([*results, *rows])


async def _no_target() -> None:
    async with get_sessionmaker()() as session:
        assert (await session.execute(select(TargetORM))).scalars().all() == []


def _skip_check_before_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """Take away the check before the wait, so the call meets the handler's check."""
    monkeypatch.delitem(_validate._PARAMS_CHECKS, TARGETS_REGISTER_OP_ID)


async def test_a_refused_realm_after_approval_stores_the_field_not_the_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The check before the wait refuses this realm too.
    _skip_check_before_wait(monkeypatch)
    made = f"m{secrets.token_hex(6)}"

    ran = await _approve_and_run(
        await _wait(
            {
                "name": "kc-01",
                "product": "keycloak",
                "host": "kc-01.example",
                "extras": {"managed_realm": f"bad/{made}"},
            }
        )
    )

    text = json.dumps(ran.model_dump(mode="json"), default=str)
    assert ran.status == "error", text
    assert "extras.managed_realm is not a plain realm name" in text
    assert made not in text
    stored = await _stored_results()
    assert "extras.managed_realm is not a plain realm name" in stored
    assert made not in stored
    await _no_target()


async def test_a_long_map_key_after_approval_is_stored_by_its_place(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The model check refuses this key before a call can wait. A request
    # that waits and meets the model only after the approval is made here
    # by taking that check away while the call is sent.
    check = _validate._PARAMS_CHECKS[TARGETS_REGISTER_OP_ID]
    monkeypatch.delitem(_validate._PARAMS_CHECKS, TARGETS_REGISTER_OP_ID)
    made = f"m{secrets.token_hex(6)}"
    key = f"api_password={made}" + "k" * 220
    params = {
        "name": "web-01",
        "product": "ssh",
        "host": "web-01.example",
        "secret_field_map": {"username": "user", key: "password"},
    }
    request_id = await _wait(params)
    monkeypatch.setitem(_validate._PARAMS_CHECKS, TARGETS_REGISTER_OP_ID, check)

    ran = await _approve_and_run(request_id)

    text = json.dumps(ran.model_dump(mode="json"), default=str)
    assert ran.status == "error", text
    assert "secret_field_map.<key 2>.[key]" in text
    for part in ("api_password", made, "kkkk"):
        assert part not in text
        assert part not in await _stored_results()
    await _no_target()


async def test_a_refused_vault_login_mount_keeps_its_fixed_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The check before the wait refuses this mount too.
    _skip_check_before_wait(monkeypatch)
    made = f"m{secrets.token_hex(6)}"
    params = {
        "name": "vault-01",
        "product": "vault",
        "host": "vault-01.example",
        "extras": {"vault_mount": f"jwt?{made}"},
    }

    ran = await _approve_and_run(await _wait(params, platform_admin=True), platform_admin=True)

    text = json.dumps(ran.model_dump(mode="json"), default=str)
    assert ran.status == "error", text
    assert "extras.vault_mount must be a plain Vault login mount path" in text
    assert "it holds a refused character" in text
    assert made not in text
    stored = await _stored_results()
    assert "extras.vault_mount must be a plain Vault login mount path" in stored
    assert made not in stored
    await _no_target()


async def _change_stored_schema(op_id: str, extras_schema: dict[str, Any]) -> None:
    """Give the stored row of *op_id* a new ``extras`` schema, as an upgrade can."""
    async with get_sessionmaker()() as session, session.begin():
        rows = (
            (
                await session.execute(
                    select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
                )
            )
            .scalars()
            .all()
        )
        assert rows
        for row in rows:
            schema = copy.deepcopy(row.parameter_schema)
            schema["properties"]["extras"] = extras_schema
            row.parameter_schema = schema


@pytest.mark.parametrize(
    ("extras_schema", "expected"),
    [
        (
            {"type": "object", "additionalProperties": {"type": "string"}},
            '"$.extras.<key 2>"',
        ),
        (
            {"type": "object", "properties": {"site": {}}, "additionalProperties": False},
            "undeclared property: <key 2>",
        ),
    ],
    ids=["type", "undeclared"],
)
async def test_a_schema_change_while_waiting_stores_a_sent_key_by_its_place(
    extras_schema: dict[str, Any], expected: str
) -> None:
    made = f"m{secrets.token_hex(6)}"
    params = {
        "name": "web-01",
        "product": "ssh",
        "host": "web-01.example",
        "extras": {"site": "a", f"api_password_{made}": 7},
    }
    request_id = await _wait(params)
    await _change_stored_schema(TARGETS_REGISTER_OP_ID, extras_schema)

    ran = await _approve_and_run(request_id)

    text = json.dumps(ran.model_dump(mode="json"), default=str)
    assert ran.status == "error", text
    assert ran.extras["error_code"] == "invalid_params", text
    assert expected in text
    stored = await _stored_results()
    assert expected.strip('"') in stored
    for part in ("api_password", made):
        assert part not in text
        assert part not in stored
    await _no_target()


async def test_a_bad_target_id_after_approval_is_stored_without_its_value() -> None:
    made = f"m{secrets.token_hex(6)}"
    waiting = await dispatch(
        operator=_person("person-token"),
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_REMOVE_OP_ID,
        target=None,
        params={"target_id": f"not-a-uuid-{made}"},
    )
    assert waiting.status == "awaiting_approval", waiting
    async with get_sessionmaker()() as session:
        (request,) = (await session.execute(select(ApprovalRequest))).scalars().all()

    ran = await _approve_and_run(request.id)

    text = json.dumps(ran.model_dump(mode="json"), default=str)
    assert ran.status == "error", text
    assert "target_id: the value is not a UUID (uuid_parsing)" in text
    assert made not in text
    stored = await _stored_results()
    assert "target_id: the value is not a UUID (uuid_parsing)" in stored
    assert made not in stored
