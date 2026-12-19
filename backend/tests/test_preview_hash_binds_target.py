# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The preview hash names the target and the request headers.

A ``destructive`` call parks only with the hash of a preview of the same
call. Before, the hash covered the op, the path, the query and the body,
but not the target or the headers. So a preview made on one target could
be shown on a call to another target with the same path, or with other
header values. These tests check that both now change the hash:

* another target (another id, host, port, per-call ``fqdn``, sign-in,
  TLS or ``extras`` setting) and a target in a second tenant give another
  hash, and the park is refused;
* a call without a target still names the caller's tenant;
* another header value gives another hash, and the park is refused;
* a made-up secret in a header or in ``extras`` shows up in neither the
  preview nor the hash input as plain text, so the hash cannot test a
  guess;
* the same target and the same headers still give the same hash.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._preview import _PREVIEW_BUILDERS, register_preview_builder
from meho_backplane.operations._request_preview import (
    _PREVIEW_HASH_KEYS,
    compute_preview_hash,
    preview_dispatch,
)
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_resume_checks import TARGET_HASH_FIELDS
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.redaction import clear_overrides
from meho_backplane.settings import get_settings
from tests.test_composite_preview_safe_view import _deploy_params, _register_deploy_op
from tests.test_destructive_preview_binding import (
    _approval_row_count,
    _blast_radius_builder,
    _FakeTarget,
    _register_recording_connector,
)

_TENANT_A: UUID = UUID("11111111-1111-1111-1111-111111111111")
_TENANT_B: UUID = UUID("22222222-2222-2222-2222-222222222222")
_TARGET_FIELDS = ("id", "tenant_id", *TARGET_HASH_FIELDS)
_OP_ID = "DELETE:/vms/{vm}"
_CONNECTOR_ID = "gh-rest-3"
_HEADER = "X-Confirm-Token"
_MADE_UP_SECRET = "made-up-header-secret-value"

_ENVELOPE: dict[str, Any] = {
    "status": "ok",
    "connector_id": _CONNECTOR_ID,
    "op_id": _OP_ID,
    "method": "DELETE",
    "resolved_path": "/vms/vm-42",
    "query": None,
    "redacted_body": None,
}


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    builders_snapshot = dict(_PREVIEW_BUILDERS)
    reset_dispatcher_caches()
    clear_registry()
    clear_overrides()
    yield
    reset_dispatcher_caches()
    clear_registry()
    clear_overrides()
    _PREVIEW_BUILDERS.clear()
    _PREVIEW_BUILDERS.update(builders_snapshot)


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


def _operator(tenant_id: UUID = _TENANT_A) -> Operator:
    return Operator(
        sub="op-requester",
        name="Preview Target Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )


def _target(tenant_id: UUID = _TENANT_A, **changes: Any) -> _FakeTarget:
    target = _FakeTarget()
    target.tenant_id = tenant_id  # type: ignore[attr-defined]
    for field, value in changes.items():
        setattr(target, field, value)
    return target


async def _insert_delete_op_with_header() -> None:
    """Seed one ``destructive`` ingested delete op with a path and a header param."""
    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product="gh",
        version="3",
        impl_id="gh-rest",
        op_id=_OP_ID,
        source_kind="ingested",
        method="DELETE",
        path="/vms/{vm}",
        handler_ref=None,
        summary="Destroy a VM.",
        description="Ingested destructive delete with a header param.",
        tags=[],
        parameter_schema={
            "type": "object",
            "properties": {
                "vm": {"type": "string", "x-meho-param-loc": "path"},
                _HEADER: {"type": "string", "x-meho-param-loc": "header"},
            },
        },
        response_schema=None,
        llm_instructions=None,
        safety_level="destructive",
        requires_approval=True,
        is_enabled=True,
        embedding=[0.1] * 384,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    async with get_sessionmaker()() as s:
        s.add(descriptor)
        await s.commit()


async def _preview(target: Any, params: dict[str, Any], tenant_id: UUID = _TENANT_A) -> Any:
    envelope = await preview_dispatch(
        operator=_operator(tenant_id),
        connector_id=_CONNECTOR_ID,
        op_id=_OP_ID,
        target=target,
        params=params,
    )
    assert envelope["status"] == "ok", envelope
    return envelope


async def _park(
    target: Any, params: dict[str, Any], preview_hash: str, tenant_id: UUID = _TENANT_A
) -> Any:
    return await dispatch(
        operator=_operator(tenant_id),
        connector_id=_CONNECTOR_ID,
        op_id=_OP_ID,
        target=target,
        params=params,
        preview_hash=preview_hash,
    )


# ---------------------------------------------------------------------------
# The hash itself
# ---------------------------------------------------------------------------


def _hash(
    target: Any, *, tenant_id: UUID | None = _TENANT_A, headers: dict[str, Any] | None = None
) -> str:
    return compute_preview_hash(_ENVELOPE, tenant_id=tenant_id, target=target, headers=headers)


@pytest.mark.parametrize(
    "change",
    [
        {"id": uuid.UUID("33333333-3333-3333-3333-333333333333")},
        {"tenant_id": _TENANT_B},
        {"product": "other"},
        {"host": "other.example.test"},
        {"port": 8443},
        {"fqdn": "virtual.example.test"},
        {"secret_ref": "other/secret/path"},
        {"secret_field_map": {"token": "other_field"}},
        {"auth_model": "per_user"},
        {"vpn_required": True},
        {"verify_tls": False},
        {"tls_ca_pin": "ab" * 32},
        {"tls_server_name": "other.example.test"},
        {"extras": {"path_prefix": "/other"}},
    ],
    ids=lambda change: next(iter(change)),
)
def test_a_change_to_the_target_changes_the_hash(change: dict[str, Any]) -> None:
    target = _target()
    other = _target()
    other.id = target.id
    for field, value in change.items():
        setattr(other, field, value)

    assert _hash(target) == _hash(target)
    assert _hash(target) != _hash(other)


def test_a_call_without_a_target_has_its_own_hash() -> None:
    assert _hash(None) != _hash(_target())


def test_a_call_without_a_target_names_the_callers_tenant() -> None:
    """Two tenants calling the same op without a target get different hashes."""
    assert _hash(None, tenant_id=_TENANT_A) == _hash(None, tenant_id=_TENANT_A)
    assert _hash(None, tenant_id=_TENANT_A) != _hash(None, tenant_id=_TENANT_B)
    assert _hash(None, tenant_id=_TENANT_A) != _hash(None, tenant_id=None)


def test_the_callers_tenant_changes_the_hash_of_the_same_target() -> None:
    target = _target()
    assert _hash(target, tenant_id=_TENANT_A) != _hash(target, tenant_id=_TENANT_B)


def test_a_target_with_missing_fields_still_hashes() -> None:
    """An object that lacks some target fields counts them as empty, it does not fail."""

    class _Bare:
        id = uuid.UUID("44444444-4444-4444-4444-444444444444")

    assert len(_hash(_Bare())) == 64


def test_headers_change_the_hash_and_no_headers_equals_empty_headers() -> None:
    target = _target()
    plain = _hash(target)

    assert _hash(target, headers=None) == plain
    assert _hash(target, headers={}) == plain
    first = _hash(target, headers={_HEADER: "a"})
    assert first != plain
    assert first != _hash(target, headers={_HEADER: "b"})
    assert first == _hash(target, headers={_HEADER: "a"})


def _plain_digest(value: dict[str, Any]) -> str:
    """The plain SHA-256 a guesser can compute without the server key."""
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, default=str, separators=(",", ":")).encode()
    ).hexdigest()


def _rebuilt_hash(*, target_digest: str | None, headers_digest: str | None) -> str:
    """Rebuild the preview hash from the envelope and the two given digests."""
    source = {key: _ENVELOPE.get(key) for key in _PREVIEW_HASH_KEYS}
    source.update(tenant_id=_TENANT_A, target_digest=target_digest, headers_digest=headers_digest)
    return _plain_digest(source)


def test_the_rebuilt_hash_matches_with_the_keyed_digests() -> None:
    """The rebuild below is right: with the keyed digests it gives the real hash."""
    target = _target()
    identity = {field: getattr(target, field, None) for field in _TARGET_FIELDS}
    headers = {_HEADER: _MADE_UP_SECRET}

    assert _hash(target, headers=headers) == _rebuilt_hash(
        target_digest=compute_params_hash(identity),
        headers_digest=compute_params_hash(headers),
    )


def test_the_target_digest_is_keyed_not_a_plain_hash() -> None:
    """A secret in ``extras`` cannot be checked against the preview hash by a plain hash."""
    target = _target()
    target.extras = {"api_key": _MADE_UP_SECRET}
    identity = {field: getattr(target, field, None) for field in _TARGET_FIELDS}

    assert _hash(target) != _rebuilt_hash(
        target_digest=_plain_digest(identity), headers_digest=None
    )


def test_the_header_digest_is_keyed_not_a_plain_hash() -> None:
    """A plain hash of the header could be guessed from the preview hash; the keyed one cannot."""
    target = _target()
    identity = {field: getattr(target, field, None) for field in _TARGET_FIELDS}
    headers = {_HEADER: _MADE_UP_SECRET}

    assert _hash(target, headers=headers) != _rebuilt_hash(
        target_digest=compute_params_hash(identity),
        headers_digest=_plain_digest(headers),
    )


# ---------------------------------------------------------------------------
# A destructive park refuses a preview of another target or other headers
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_preview_of_one_target_does_not_park_a_call_on_another() -> None:
    connector = _register_recording_connector()
    register_preview_builder(_OP_ID, _blast_radius_builder)
    await _insert_delete_op_with_header()
    params = {"vm": "vm-42"}
    previewed = _target()
    other = _target()  # same name, host, port and path, another row

    envelope = await _preview(previewed, params)
    result = await _park(other, params, envelope["preview_hash"])

    assert result.status == "denied"
    assert result.extras["error_code"] == "preview_hash_mismatch"
    assert connector.calls == []
    assert await _approval_row_count() == 0


@pytest.mark.asyncio
async def test_a_preview_of_the_same_target_still_parks() -> None:
    connector = _register_recording_connector()
    register_preview_builder(_OP_ID, _blast_radius_builder)
    await _insert_delete_op_with_header()
    params = {"vm": "vm-42", _HEADER: "token-1"}
    target = _target()

    envelope = await _preview(target, params)
    result = await _park(target, params, envelope["preview_hash"])

    assert result.status == "awaiting_approval", result
    assert connector.calls == []
    assert await _approval_row_count() == 1


@pytest.mark.asyncio
async def test_a_preview_from_a_second_tenant_does_not_park() -> None:
    """Tenant B shows tenant A's hash on a look-alike target with the same id: refused."""
    connector = _register_recording_connector()
    register_preview_builder(_OP_ID, _blast_radius_builder)
    await _insert_delete_op_with_header()
    params = {"vm": "vm-42"}
    tenant_a_target = _target(_TENANT_A)
    tenant_b_target = _target(_TENANT_B, id=tenant_a_target.id)

    envelope = await _preview(tenant_a_target, params, tenant_id=_TENANT_A)
    result = await _park(tenant_b_target, params, envelope["preview_hash"], tenant_id=_TENANT_B)

    assert result.status == "denied"
    assert result.extras["error_code"] == "preview_hash_mismatch"
    assert connector.calls == []
    assert await _approval_row_count() == 0


@pytest.mark.asyncio
async def test_a_preview_without_the_per_call_fqdn_does_not_park_a_call_with_it() -> None:
    connector = _register_recording_connector()
    register_preview_builder(_OP_ID, _blast_radius_builder)
    await _insert_delete_op_with_header()
    params = {"vm": "vm-42"}
    target = _target()

    envelope = await _preview(target, params)
    target.fqdn = "virtual.example.test"
    result = await _park(target, params, envelope["preview_hash"])

    assert result.status == "denied"
    assert result.extras["error_code"] == "preview_hash_mismatch"
    assert connector.calls == []


@pytest.mark.asyncio
async def test_a_preview_with_one_header_value_does_not_park_a_call_with_another() -> None:
    connector = _register_recording_connector()
    register_preview_builder(_OP_ID, _blast_radius_builder)
    await _insert_delete_op_with_header()
    target = _target()

    envelope = await _preview(target, {"vm": "vm-42", _HEADER: "token-1"})
    result = await _park(target, {"vm": "vm-42", _HEADER: "token-2"}, envelope["preview_hash"])

    assert result.status == "denied"
    assert result.extras["error_code"] == "preview_hash_mismatch"
    assert connector.calls == []
    assert await _approval_row_count() == 0


@pytest.mark.asyncio
async def test_a_secret_header_value_is_not_in_the_preview() -> None:
    _register_recording_connector()
    await _insert_delete_op_with_header()

    envelope = await _preview(_target(), {"vm": "vm-42", _HEADER: _MADE_UP_SECRET})

    assert _MADE_UP_SECRET not in json.dumps(envelope, default=str)


# ---------------------------------------------------------------------------
# A synthetic preview (typed op) binds the target too
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_synthetic_preview_hash_changes_with_the_target(
    stub_embedding_service: AsyncMock,
) -> None:
    await _register_deploy_op(stub_embedding_service)

    async def _synthetic(target: Any) -> str:
        envelope = await preview_dispatch(
            operator=_operator(),
            connector_id="demo-1.x",
            op_id="demo.appliance.deploy",
            target=target,
            params=_deploy_params(),
        )
        assert envelope["status"] == "ok", envelope
        return str(envelope["preview_hash"])

    def _demo_target() -> _FakeTarget:
        target = _target(product="demo")
        target.fingerprint.version = "1.x"
        return target

    first_target = _demo_target()
    assert await _synthetic(first_target) == await _synthetic(first_target)
    assert await _synthetic(first_target) != await _synthetic(_demo_target())
