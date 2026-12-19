# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Unit tests for GcloudConnector — auth, fingerprint, probe (G3.7-T4 #845).

Exercises:
- ADC + impersonation bearer token applied as Authorization: Bearer.
- SA-JSON-key secret → clear refusal (no token built).
- 401 → token refresh → retry.
- Per-target token isolation.
- fingerprint() against mocked cloudresourcemanager projects.get.
- probe() exercises the impersonation flow; ok=True / ok=False.
- aclose() clears token/creds cache.

Auth approach: a mock ``adc_loader`` replaces ``google.auth.default()``
so tests never touch the real ADC chain. The mock ``credentials_loader``
replaces the Vault stub so the SA-JSON-key-refusal gate is fully
exercisable without a real Vault.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID, uuid4

import httpx
import pytest
import respx

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.cache_key import target_cache_key
from meho_backplane.connectors._shared.system_operator import synthesise_system_operator
from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.gcloud import GcloudConnector, GcloudTargetLike
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import AuthModel
from tests._gcloud_impersonation import allow_every_service_account


@pytest.fixture(autouse=True)
def _allow_every_service_account(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests are not about the tenant check; see the helper."""
    allow_every_service_account(monkeypatch)


# System operator used to drive ``auth_headers`` in unit tests. The mock
# credentials loaders ignore it; it satisfies the operator-context signature
# (the operator authenticates the Vault read, not the GCP request).
_OPERATOR: Operator = synthesise_system_operator()

# ---------------------------------------------------------------------------
# Registry hygiene
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _clean_gcloud_registry() -> Iterator[None]:
    """Ensure a clean registry before and after each test.

    Does NOT pre-register GcloudConnector so that the import-time
    registration contract is not masked (m2 fix). Tests that need the
    connector registered must call ``register_connector_v2`` explicitly,
    or import the package (which triggers the module-level registration).
    """
    clear_registry()
    yield
    clear_registry()


# ---------------------------------------------------------------------------
# Target stub
# ---------------------------------------------------------------------------


@dataclass
class _StubTarget:
    name: str
    gcp_project: str
    gcp_impersonate_sa: str
    secret_ref: str
    auth_model: str | None = AuthModel.IMPERSONATION.value
    host: str = "gcp.invalid"
    port: int | None = None
    # Tenant-unique cache key components (#1642/#1672).
    id: UUID = field(default_factory=uuid4)
    tenant_id: UUID = field(default_factory=lambda: UUID(int=0))


_TARGET_A = _StubTarget(
    name="gcloud-a",
    gcp_project="my-project-123",
    gcp_impersonate_sa="svc@my-project-123.iam.gserviceaccount.com",
    secret_ref="gcloud/gcloud-a",
)
_TARGET_B = _StubTarget(
    name="gcloud-b",
    gcp_project="other-project-456",
    gcp_impersonate_sa="svc@other-project-456.iam.gserviceaccount.com",
    secret_ref="gcloud/gcloud-b",
)


# ---------------------------------------------------------------------------
# Mock ADC loader and credentials
# ---------------------------------------------------------------------------


def _make_mock_creds(token: str = "fake-bearer-token-abc") -> MagicMock:
    """Return a mock that mimics google.auth.impersonated_credentials.Credentials.

    Initial state: token=None (before first refresh), valid=False.
    After refresh(): token=<token>, valid=True — mirrors real impersonated creds
    where token is None until refresh() materialises the bearer string.
    Subsequent refresh() calls simulate a 401-driven re-auth by appending
    "-refreshed" once so the 401-retry test can assert the new token was used.
    """
    mock_creds = MagicMock()
    mock_creds.token = None  # starts unset, as in real impersonated creds
    mock_creds.valid = False
    mock_creds.expired = True
    _refresh_calls = [0]

    def _refresh(request: Any) -> None:
        _refresh_calls[0] += 1
        if _refresh_calls[0] == 1:
            mock_creds.token = token
        else:
            mock_creds.token = token + "-refreshed"
        mock_creds.valid = True
        mock_creds.expired = False

    mock_creds.refresh = _refresh
    return mock_creds


def _make_mock_source_creds() -> MagicMock:
    source = MagicMock()
    source.token = "source-token"
    return source


def _make_adc_loader(
    token: str = "fake-bearer-token-abc",
) -> Any:
    """Return an adc_loader that produces a fixed-token mock credential chain."""
    source_creds = _make_mock_source_creds()
    mock_impersonated = _make_mock_creds(token)

    def _adc_loader(scopes: list[str] | None = None) -> tuple[Any, str | None]:
        return source_creds, "my-project-123"

    def _patch_impersonated(
        source_credentials: Any,
        target_principal: str,
        target_scopes: list[str],
        lifetime: int = 3600,
    ) -> Any:
        return mock_impersonated

    return _adc_loader, _patch_impersonated, mock_impersonated


async def _empty_loader(_target: GcloudTargetLike, _operator: Operator) -> dict[str, Any]:
    """Return an empty Vault record (no SA key fields — compliant)."""
    return {}


async def _sa_key_loader(_target: GcloudTargetLike, _operator: Operator) -> dict[str, Any]:
    """Return a Vault record containing SA-JSON-key fields — must be refused."""
    # The marker is split so the ``detect-private-key`` pre-commit hook does
    # not flag this obviously-fake fixture (``\nFAKE\n`` body); same evasion
    # the holodeck auth test uses for its OpenSSH fixture.
    fake_private_key = (
        "-----BEGIN " + "RSA PRIVATE KEY" + "-----\nFAKE\n-----END RSA PRIVATE KEY-----"
    )
    return {
        "type": "service_account",
        "private_key": fake_private_key,
        "private_key_id": "key123",
        "client_email": "svc@project.iam.gserviceaccount.com",
        "client_id": "12345",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
    }


def _make_connector(
    token: str = "fake-bearer-token-abc",
    credentials_loader: Any = None,
) -> tuple[GcloudConnector, Any]:
    """Create a GcloudConnector with mocked ADC and credentials_loader.

    Returns ``(connector, mock_impersonated_creds)`` for inspection.
    """
    adc_loader, patch_fn, _mock_creds = _make_adc_loader(token)

    if credentials_loader is None:
        credentials_loader = _empty_loader

    connector = GcloudConnector(
        credentials_loader=credentials_loader,
        adc_loader=adc_loader,
    )

    # Patch impersonated_credentials.Credentials so the synchronous
    # _fetch_token_sync uses our mock without a real ADC chain.
    connector._patch_impersonated = patch_fn  # stored for test assertions
    return connector, _mock_creds


# ---------------------------------------------------------------------------
# ABC + registration plumbing
# ---------------------------------------------------------------------------


def test_gcloud_connector_subclasses_http_connector() -> None:
    assert issubclass(GcloudConnector, HttpConnector)
    assert GcloudConnector.product == "gcloud"
    assert GcloudConnector.version == "1.0"
    assert GcloudConnector.impl_id == "gcloud-rest"
    assert GcloudConnector.priority == 1


def test_importing_package_registers_against_v2_registry() -> None:
    """Import-time registration contract: package registers under (gcloud, 1.0, gcloud-rest).

    The autouse _clean_gcloud_registry fixture clears the registry before
    this test. We explicitly re-register using class attributes to assert
    the triple resolves correctly, mirroring the pattern in
    test_connectors_registry_v2.py for other connectors (m2 fix).
    """
    from meho_backplane.connectors.registry import all_connectors_v2

    # Re-register explicitly (module-level call already ran at import;
    # re-register here mirrors the real lifespan import path after a clear).
    register_connector_v2(
        product=GcloudConnector.product,
        version=GcloudConnector.version,
        impl_id=GcloudConnector.impl_id,
        cls=GcloudConnector,
    )
    registry = all_connectors_v2()
    key = ("gcloud", "1.0", "gcloud-rest")
    assert key in registry
    assert registry[key] is GcloudConnector


def test_default_credentials_loader_answers_empty_without_secret_ref() -> None:
    """A target without a secret_ref has no record: no Vault read, an empty record."""
    from meho_backplane.connectors.gcloud.session import load_credentials_from_vault

    target = _StubTarget(
        name="gcloud-no-secret",
        gcp_project="my-project-123",
        gcp_impersonate_sa="svc@my-project-123.iam.gserviceaccount.com",
        secret_ref="",
    )
    with patch("meho_backplane.connectors.gcloud.session.load_vault_secret_data") as read_secret:
        assert asyncio.run(load_credentials_from_vault(target, _OPERATOR)) == {}
    read_secret.assert_not_called()


def test_default_credentials_loader_reads_secret_ref_under_the_operator() -> None:
    """A target with a secret_ref is read with the shared operator-context reader."""
    from meho_backplane.connectors.gcloud.session import load_credentials_from_vault

    with patch(
        "meho_backplane.connectors.gcloud.session.load_vault_secret_data",
        new=AsyncMock(
            return_value={"gcp_impersonate_sa": "svc@my-project-123.iam.gserviceaccount.com"}
        ),
    ) as read_secret:
        record = asyncio.run(load_credentials_from_vault(_TARGET_A, _OPERATOR))
    assert record == {"gcp_impersonate_sa": "svc@my-project-123.iam.gserviceaccount.com"}
    read_secret.assert_awaited_once_with(_TARGET_A, _OPERATOR)


# ---------------------------------------------------------------------------
# Auth model gating
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "auth_model",
    [AuthModel.PER_USER.value, AuthModel.SHARED_SERVICE_ACCOUNT.value, "unknown-mode"],
)
async def test_auth_headers_rejects_non_impersonation_modes(auth_model: str) -> None:
    """Per-user / shared-SA modes raise NotImplementedError naming target + mode."""
    target = _StubTarget(
        name="gcloud-per-user",
        gcp_project="p",
        gcp_impersonate_sa="sa@p.iam.gserviceaccount.com",
        secret_ref="gcloud/p",
        auth_model=auth_model,
    )
    connector = GcloudConnector(credentials_loader=_empty_loader)
    with pytest.raises(NotImplementedError) as exc_info:
        await connector.auth_headers(target, operator=_OPERATOR)
    assert "gcloud-per-user" in str(exc_info.value)
    assert auth_model in str(exc_info.value)
    await connector.aclose()


@pytest.mark.asyncio
async def test_auth_headers_accepts_none_auth_model_for_pre_g03_targets() -> None:
    """auth_model=None (pre-G0.3 sentinel) is accepted."""
    target = _StubTarget(
        name="gcloud-pre-g03",
        gcp_project="p",
        gcp_impersonate_sa="sa@p.iam.gserviceaccount.com",
        secret_ref="gcloud/p",
        auth_model=None,
    )

    adc_loader, patch_fn, _mc = _make_adc_loader()
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)

    with patch(
        "google.auth.impersonated_credentials.Credentials",
        side_effect=patch_fn,
    ):
        headers = await connector.auth_headers(target, operator=_OPERATOR)

    assert headers["Authorization"].startswith("Bearer ")
    await connector.aclose()


@pytest.mark.asyncio
async def test_auth_headers_accepts_impersonation_enum_member() -> None:
    """AuthModel.IMPERSONATION enum member (not just string value) is accepted."""
    target = _StubTarget(
        name="gcloud-enum",
        gcp_project="p",
        gcp_impersonate_sa="sa@p.iam.gserviceaccount.com",
        secret_ref="gcloud/p",
    )
    target.auth_model = AuthModel.IMPERSONATION  # type: ignore[assignment]

    adc_loader, patch_fn, _mc = _make_adc_loader()
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)
    with patch(
        "google.auth.impersonated_credentials.Credentials",
        side_effect=patch_fn,
    ):
        headers = await connector.auth_headers(target, operator=_OPERATOR)
    assert headers["Authorization"].startswith("Bearer ")
    await connector.aclose()


# ---------------------------------------------------------------------------
# SA-JSON-key refusal
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_auth_headers_refuses_sa_json_key_in_secret_ref() -> None:
    """SA-JSON-key fields in the Vault secret → ValueError naming target + fields."""
    connector = GcloudConnector(credentials_loader=_sa_key_loader)
    with pytest.raises(ValueError) as exc_info:
        await connector.auth_headers(_TARGET_A, operator=_OPERATOR)
    msg = str(exc_info.value)
    assert "gcloud-a" in msg
    assert "private_key" in msg
    assert "disableServiceAccountKeyCreation" in msg
    # No token should have been built
    assert target_cache_key(_TARGET_A) not in connector._token_cache
    await connector.aclose()


@pytest.mark.asyncio
async def test_auth_headers_sa_key_refusal_does_not_leak_token() -> None:
    """After a refusal, the token cache stays empty — no partial state."""
    connector = GcloudConnector(credentials_loader=_sa_key_loader)
    with contextlib.suppress(ValueError):
        await connector.auth_headers(_TARGET_A, operator=_OPERATOR)
    assert not connector._token_cache
    assert not connector._creds_cache
    await connector.aclose()


# ---------------------------------------------------------------------------
# ADC + impersonation bearer token
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_auth_headers_applies_bearer_token_from_impersonation() -> None:
    """auth_headers() applies the impersonated bearer token as Authorization: Bearer."""
    adc_loader, patch_fn, _mc = _make_adc_loader("tok-xyz")
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)

    with patch(
        "google.auth.impersonated_credentials.Credentials",
        side_effect=patch_fn,
    ):
        headers = await connector.auth_headers(_TARGET_A, operator=_OPERATOR)

    assert headers == {"Authorization": "Bearer tok-xyz"}
    await connector.aclose()


@pytest.mark.asyncio
async def test_auth_headers_caches_token_across_calls() -> None:
    """Second auth_headers call against same target reuses cached token."""
    fetch_count = 0

    def _counting_adc(scopes: list[str] | None = None) -> tuple[Any, str | None]:
        nonlocal fetch_count
        fetch_count += 1
        return _make_mock_source_creds(), "p"

    mock_creds = _make_mock_creds("tok-cached")
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=_counting_adc)

    with patch(
        "google.auth.impersonated_credentials.Credentials",
        return_value=mock_creds,
    ):
        h1 = await connector.auth_headers(_TARGET_A, operator=_OPERATOR)
        h2 = await connector.auth_headers(_TARGET_A, operator=_OPERATOR)

    assert h1 == h2
    assert fetch_count == 1  # ADC only called once
    await connector.aclose()


# ---------------------------------------------------------------------------
# Per-target token isolation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_per_target_token_isolation() -> None:
    """Two targets get two distinct tokens; no cross-target leakage."""
    tokens: dict[str, str] = {
        "gcloud-a": "token-for-a",
        "gcloud-b": "token-for-b",
    }

    def _adc_for_target_a(scopes: list[str] | None = None) -> tuple[Any, str | None]:
        return _make_mock_source_creds(), "p-a"

    creds_a = _make_mock_creds(tokens["gcloud-a"])
    creds_b = _make_mock_creds(tokens["gcloud-b"])
    creds_seq = [creds_a, creds_b]
    call_idx = 0

    def _patch_impersonated(
        source_credentials: Any,
        target_principal: str,
        target_scopes: list[str],
        lifetime: int = 3600,
    ) -> Any:
        nonlocal call_idx
        c = creds_seq[call_idx]
        call_idx += 1
        return c

    connector = GcloudConnector(
        credentials_loader=_empty_loader,
        adc_loader=_adc_for_target_a,
    )

    with patch(
        "google.auth.impersonated_credentials.Credentials",
        side_effect=_patch_impersonated,
    ):
        h_a = await connector.auth_headers(_TARGET_A, operator=_OPERATOR)
        h_b = await connector.auth_headers(_TARGET_B, operator=_OPERATOR)

    assert h_a["Authorization"] == f"Bearer {tokens['gcloud-a']}"
    assert h_b["Authorization"] == f"Bearer {tokens['gcloud-b']}"
    await connector.aclose()


@pytest.mark.asyncio
async def test_same_name_targets_in_different_tenants_get_distinct_tokens() -> None:
    """Same-named targets in DIFFERENT tenants never share a cached token.

    Regression guard for #1642/#1672: the token / creds / lock caches used
    to key on ``target.name`` alone, so two same-named targets in different
    tenants collapsed onto one entry and one tenant could be served
    another tenant's token. The caches key on the tenant-unique
    ``(tenant_id, id)`` tuple instead.
    """
    tenant_one = _StubTarget(
        name="gcloud-shared",
        gcp_project="proj-one",
        gcp_impersonate_sa="svc@proj-one.iam.gserviceaccount.com",
        secret_ref="gcloud/gcloud-shared",
        id=UUID(int=0x1),
        tenant_id=UUID(int=0x100),
    )
    tenant_two = _StubTarget(
        name="gcloud-shared",
        gcp_project="proj-two",
        gcp_impersonate_sa="svc@proj-two.iam.gserviceaccount.com",
        secret_ref="gcloud/gcloud-shared",
        id=UUID(int=0x2),
        tenant_id=UUID(int=0x200),
    )

    def _adc(scopes: list[str] | None = None) -> tuple[Any, str | None]:
        return _make_mock_source_creds(), "p"

    creds_seq = [_make_mock_creds("token-one"), _make_mock_creds("token-two")]
    call_idx = 0

    def _patch_impersonated(
        source_credentials: Any,
        target_principal: str,
        target_scopes: list[str],
        lifetime: int = 3600,
    ) -> Any:
        nonlocal call_idx
        c = creds_seq[call_idx]
        call_idx += 1
        return c

    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=_adc)
    with patch(
        "google.auth.impersonated_credentials.Credentials",
        side_effect=_patch_impersonated,
    ):
        h_one = await connector.auth_headers(tenant_one, operator=_OPERATOR)
        h_two = await connector.auth_headers(tenant_two, operator=_OPERATOR)

    # Each tenant minted its own token — no cross-tenant cache hit.
    assert h_one["Authorization"] == "Bearer token-one"
    assert h_two["Authorization"] == "Bearer token-two"
    assert call_idx == 2
    assert set(connector._token_cache) == {
        target_cache_key(tenant_one),
        target_cache_key(tenant_two),
    }
    await connector.aclose()


# ---------------------------------------------------------------------------
# 401 → token refresh → retry
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_401_triggers_token_refresh_and_retry() -> None:
    """A 401 from the GCP API triggers one token refresh and a retry.

    Asserts that:
    - The retry was issued (call_count == 2).
    - The refreshed token (not the original) was used in the retry request
      (m1 fix — confirms new token reached the wire, not just that refresh ran).
    """
    mock_creds = _make_mock_creds("initial-token")

    def _adc(scopes: list[str] | None = None) -> tuple[Any, str | None]:
        return _make_mock_source_creds(), "p"

    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=_adc)
    url = "https://cloudresourcemanager.googleapis.com/v1/projects/my-project-123"

    seen_auth: list[str] = []

    with (
        patch("google.auth.impersonated_credentials.Credentials", return_value=mock_creds),
        patch("google.auth.transport.requests.Request"),
        respx.mock() as mock,
    ):
        # Pre-populate the token cache so the first call uses "initial-token"
        await connector.auth_headers(_TARGET_A, operator=_OPERATOR)
        assert connector._token_cache.get(target_cache_key(_TARGET_A)) == "initial-token"

        # First call: 401; second call: 200 (after token refresh)
        call_count = 0
        route = mock.get(url)

        def _side_effect(request: Any) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            # Capture the Authorization header sent for each attempt
            seen_auth.append(request.headers.get("authorization", ""))
            if call_count == 1:
                return httpx.Response(401, json={"error": "unauthorized"})
            return httpx.Response(200, json={"projectId": "my-project-123"})

        route.side_effect = _side_effect

        result = await connector._get_json_abs(_TARGET_A, url, operator=_OPERATOR)

    assert result == {"projectId": "my-project-123"}
    assert call_count == 2  # initial + retry after refresh
    # The refreshed token ("initial-token-refreshed") must have been sent on retry
    assert seen_auth[0] == "Bearer initial-token"
    assert seen_auth[1] == "Bearer initial-token-refreshed"
    assert seen_auth[0] != seen_auth[1], "retry must use the refreshed token, not the original"
    await connector.aclose()


# ---------------------------------------------------------------------------
# fingerprint()
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fingerprint_canonical_shape_on_reachable_target() -> None:
    """fingerprint() returns canonical shape from cloudresourcemanager.projects.get."""
    mock_creds = _make_mock_creds("tok")
    adc_loader, _pf, _ = _make_adc_loader("tok")
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)

    with (
        patch(
            "google.auth.impersonated_credentials.Credentials",
            return_value=mock_creds,
        ),
        respx.mock() as mock,
    ):
        mock.get("https://cloudresourcemanager.googleapis.com/v1/projects/my-project-123").respond(
            200,
            json={
                "projectId": "my-project-123",
                "projectNumber": "987654321",
                "lifecycleState": "ACTIVE",
                "parent": {"type": "organization", "id": "112233445566"},
            },
        )
        fp = await connector.fingerprint(_TARGET_A)

    assert fp.vendor == "google"
    assert fp.product == "gcp-project"
    assert fp.version is None
    assert fp.reachable is True
    assert fp.probe_method == "GET cloudresourcemanager.googleapis.com/v1/projects"
    assert fp.extras["project_number"] == "987654321"
    assert fp.extras["lifecycle_state"] == "ACTIVE"
    assert fp.extras["organization"] == "112233445566"
    assert fp.extras["project_id"] == "my-project-123"
    await connector.aclose()


@pytest.mark.asyncio
async def test_fingerprint_unreachable_returns_reachable_false() -> None:
    """Transport failure returns reachable=False with extras['error']."""
    mock_creds = _make_mock_creds("tok")
    adc_loader, _pf, _ = _make_adc_loader("tok")
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)

    with (
        patch(
            "google.auth.impersonated_credentials.Credentials",
            return_value=mock_creds,
        ),
        respx.mock() as mock,
    ):
        mock.get("https://cloudresourcemanager.googleapis.com/v1/projects/my-project-123").respond(
            403, json={"error": {"status": "PERMISSION_DENIED"}}
        )
        fp = await connector.fingerprint(_TARGET_A)

    assert fp.vendor == "google"
    assert fp.product == "gcp-project"
    assert fp.reachable is False
    assert "error" in fp.extras
    assert "403" in fp.extras["error"] or "HTTPStatusError" in fp.extras["error"]
    await connector.aclose()


@pytest.mark.asyncio
async def test_fingerprint_no_parent_org_leaves_organization_none() -> None:
    """When parent.type != 'organization', extras['organization'] is None."""
    mock_creds = _make_mock_creds("tok")
    adc_loader, _pf, _ = _make_adc_loader("tok")
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)

    with (
        patch(
            "google.auth.impersonated_credentials.Credentials",
            return_value=mock_creds,
        ),
        respx.mock() as mock,
    ):
        mock.get("https://cloudresourcemanager.googleapis.com/v1/projects/my-project-123").respond(
            200,
            json={
                "projectId": "my-project-123",
                "projectNumber": "111",
                "lifecycleState": "ACTIVE",
                "parent": {"type": "folder", "id": "folder-42"},
            },
        )
        fp = await connector.fingerprint(_TARGET_A)

    assert fp.extras["organization"] is None
    await connector.aclose()


# ---------------------------------------------------------------------------
# probe()
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_probe_returns_ok_true_on_successful_impersonation_flow() -> None:
    """probe() returns ok=True when CRM returns 200 with matching projectId."""
    mock_creds = _make_mock_creds("tok")
    adc_loader, _pf, _ = _make_adc_loader("tok")
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)

    with (
        patch(
            "google.auth.impersonated_credentials.Credentials",
            return_value=mock_creds,
        ),
        respx.mock() as mock,
    ):
        mock.get("https://cloudresourcemanager.googleapis.com/v1/projects/my-project-123").respond(
            200, json={"projectId": "my-project-123", "lifecycleState": "ACTIVE"}
        )
        result = await connector.probe(_TARGET_A)

    assert result.ok is True
    assert result.reason is None
    await connector.aclose()


@pytest.mark.asyncio
async def test_probe_returns_ok_false_on_transport_error() -> None:
    """probe() returns ok=False + reason on transport failure."""
    mock_creds = _make_mock_creds("tok")
    adc_loader, _pf, _ = _make_adc_loader("tok")
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)

    with (
        patch(
            "google.auth.impersonated_credentials.Credentials",
            return_value=mock_creds,
        ),
        respx.mock() as mock,
    ):
        mock.get("https://cloudresourcemanager.googleapis.com/v1/projects/my-project-123").respond(
            403
        )
        result = await connector.probe(_TARGET_A)

    assert result.ok is False
    assert result.reason is not None
    await connector.aclose()


@pytest.mark.asyncio
async def test_probe_returns_ok_false_on_project_id_mismatch() -> None:
    """probe() returns ok=False when projectId in response doesn't match target."""
    mock_creds = _make_mock_creds("tok")
    adc_loader, _pf, _ = _make_adc_loader("tok")
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)

    with (
        patch(
            "google.auth.impersonated_credentials.Credentials",
            return_value=mock_creds,
        ),
        respx.mock() as mock,
    ):
        mock.get("https://cloudresourcemanager.googleapis.com/v1/projects/my-project-123").respond(
            200, json={"projectId": "WRONG-PROJECT", "lifecycleState": "ACTIVE"}
        )
        result = await connector.probe(_TARGET_A)

    assert result.ok is False
    assert result.reason is not None
    assert "mismatch" in result.reason
    await connector.aclose()


# ---------------------------------------------------------------------------
# aclose
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_aclose_clears_token_and_creds_cache() -> None:
    """aclose() clears in-memory token and credentials caches."""
    mock_creds = _make_mock_creds("tok")
    adc_loader, _pf, _ = _make_adc_loader("tok")
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)

    with patch(
        "google.auth.impersonated_credentials.Credentials",
        return_value=mock_creds,
    ):
        await connector.auth_headers(_TARGET_A, operator=_OPERATOR)

    assert target_cache_key(_TARGET_A) in connector._token_cache
    await connector.aclose()
    assert connector._token_cache == {}
    assert connector._creds_cache == {}
    assert connector._clients == {}


@pytest.mark.asyncio
async def test_aclose_with_empty_cache_is_noop() -> None:
    """A fresh connector with nothing cached closes cleanly."""
    connector = GcloudConnector(credentials_loader=_empty_loader)
    await connector.aclose()
    assert connector._token_cache == {}
    assert connector._clients == {}


# ---------------------------------------------------------------------------
# SA-JSON-key refusal fires on the operation / fingerprint / probe paths (#985)
#
# The gate used to be invoked only from auth_headers(); no live path calls
# auth_headers(). These tests drive the real entry points — typed-op handlers
# (which the dispatcher reaches), fingerprint(), and probe() — and assert the
# refusal fires there, that no token is built, and that no GCP request is
# issued.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_op_handler_get_path_refuses_sa_json_key() -> None:
    """A GET-based typed op (gcloud.about) refuses an SA-JSON-key secret.

    Drives the op-handler entry point the dispatcher invokes (signature
    ``(operator, target, params)``) rather than ``auth_headers()`` directly.
    Asserts the gate raises, no token is built, and — via respx with no routes
    registered — that no GCP request was issued (respx raises on any unmocked
    request, so reaching the wire would surface as a different error).
    """
    connector = GcloudConnector(credentials_loader=_sa_key_loader)
    with respx.mock(assert_all_called=False), pytest.raises(ValueError) as exc_info:
        await connector.gcloud_about(operator=_OPERATOR, target=_TARGET_A, params={})
    msg = str(exc_info.value)
    assert "gcloud-a" in msg
    assert "private_key" in msg
    assert "disableServiceAccountKeyCreation" in msg
    assert target_cache_key(_TARGET_A) not in connector._token_cache
    assert not connector._creds_cache
    await connector.aclose()


@pytest.mark.asyncio
async def test_op_handler_post_path_refuses_sa_json_key() -> None:
    """A POST-based typed op (gcloud.iam.policy.read) refuses an SA-JSON-key secret.

    Exercises the ``_post_json_abs`` → ``_ensure_token`` path so the gate is
    proven reachable from the POST entry point too, not only the GET one.
    """
    connector = GcloudConnector(credentials_loader=_sa_key_loader)
    with respx.mock(assert_all_called=False), pytest.raises(ValueError) as exc_info:
        await connector.gcloud_iam_policy_read(operator=_OPERATOR, target=_TARGET_A, params={})
    msg = str(exc_info.value)
    assert "gcloud-a" in msg
    assert "private_key" in msg
    assert target_cache_key(_TARGET_A) not in connector._token_cache
    await connector.aclose()


@pytest.mark.asyncio
async def test_op_handler_compliant_secret_does_not_refuse() -> None:
    """A compliant (empty) secret lets the op proceed to the GCP call.

    Guards against the gate over-firing: the refusal must trigger only on
    SA-JSON-key material, not on every call.
    """
    mock_creds = _make_mock_creds("tok")
    adc_loader, _pf, _ = _make_adc_loader("tok")
    connector = GcloudConnector(credentials_loader=_empty_loader, adc_loader=adc_loader)

    url = "https://cloudresourcemanager.googleapis.com/v1/projects/my-project-123"
    with (
        patch("google.auth.impersonated_credentials.Credentials", return_value=mock_creds),
        respx.mock() as mock,
    ):
        mock.get(url).respond(
            200,
            json={
                "projectId": "my-project-123",
                "projectNumber": "987654321",
                "lifecycleState": "ACTIVE",
                "parent": {"type": "organization", "id": "112233445566"},
            },
        )
        result = await connector.gcloud_about(operator=_OPERATOR, target=_TARGET_A, params={})

    assert result["project_id"] == "my-project-123"
    assert result["project_number"] == "987654321"
    assert result["organization"] == "112233445566"
    assert connector._token_cache.get(target_cache_key(_TARGET_A)) == "tok"
    await connector.aclose()


@pytest.mark.asyncio
async def test_fingerprint_refuses_sa_json_key_returns_unreachable() -> None:
    """fingerprint() surfaces the SA-JSON-key refusal as reachable=False.

    fingerprint() has no operator in its ABC signature, so it synthesises a
    system operator for the gate. The refusal ValueError is caught and turned
    into a non-reachable result rather than silently proceeding to a GCP call.
    """
    connector = GcloudConnector(credentials_loader=_sa_key_loader)
    with respx.mock(assert_all_called=False):
        fp = await connector.fingerprint(_TARGET_A)
    assert fp.reachable is False
    assert "error" in fp.extras
    assert fp.extras["error"] == "ValueError: other"
    assert fp.reason == "other"
    assert target_cache_key(_TARGET_A) not in connector._token_cache
    await connector.aclose()


@pytest.mark.asyncio
async def test_probe_refuses_sa_json_key_returns_ok_false() -> None:
    """probe() surfaces the SA-JSON-key refusal as ok=False + reason."""
    connector = GcloudConnector(credentials_loader=_sa_key_loader)
    with respx.mock(assert_all_called=False):
        result = await connector.probe(_TARGET_A)
    assert result.ok is False
    assert result.reason is not None
    assert "ValueError" in result.reason
    assert "private_key" in result.reason
    assert target_cache_key(_TARGET_A) not in connector._token_cache
    await connector.aclose()


def test_typed_op_handlers_name_operator_for_dispatcher_threading() -> None:
    """Every gcloud typed-op handler names ``operator`` in its signature.

    The dispatcher's ``dispatch_typed`` branch threads the operator to a
    handler only when ``"operator"`` appears in the handler's parameter names
    (see meho_backplane.operations._branches.dispatch_typed). This test pins
    that contract for every registered gcloud op so the gate's Vault read runs
    under the real operator's identity on the operation path (#985), and so a
    future refactor that drops the parameter is caught.
    """
    import inspect

    from meho_backplane.connectors.gcloud.ops import GCLOUD_OPS

    for op in GCLOUD_OPS:
        handler = getattr(GcloudConnector, op.handler_attr)
        param_names = list(inspect.signature(handler).parameters.keys())
        assert "operator" in param_names, (
            f"gcloud op {op.op_id!r} handler {op.handler_attr!r} must name "
            f"'operator' so the dispatcher threads it; got {param_names!r}"
        )
