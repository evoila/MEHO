# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A gcloud target acts only as a service account its tenant may use; reads are bounded.

Every tenant's gcloud target signs in with the same pod Google identity. So
MEHO lets a target act only as a service account that
``GCLOUD_IMPERSONATION_BY_TENANT`` lists for the target's tenant. These
tests use the real setting with two tenants. They also check that a list
call stops with an error after too many pages or a repeated page token, and
that an answer over the byte cap is refused, on reads and on changes.

Every tenant ID, project and service account here is made up.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import UUID, uuid4

import httpx
import pytest
import respx

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.system_operator import synthesise_system_operator
from meho_backplane.connectors.adapters import http as http_adapter
from meho_backplane.connectors.adapters.http import ResponseTooLargeError
from meho_backplane.connectors.gcloud import GcloudConnector
from meho_backplane.connectors.gcloud.paging import MAX_PAGES, GcloudListIncompleteError
from meho_backplane.connectors.gcloud.session import (
    GcloudImpersonationNotAllowedError,
    GcloudTargetLike,
)
from meho_backplane.settings import Settings, get_settings

_TENANT_A = UUID("00000000-0000-0000-0000-00000000000a")
_TENANT_B = UUID("00000000-0000-0000-0000-00000000000b")
_PROJECT = "example-project"
_SA_A = "meho-a@example-project.iam.gserviceaccount.com"
_SA_B = "meho-b@example-project.iam.gserviceaccount.com"
_OPERATOR: Operator = synthesise_system_operator()
_CRM_URL = f"https://cloudresourcemanager.googleapis.com/v1/projects/{_PROJECT}"
_SA_LIST_URL = f"https://iam.googleapis.com/v1/projects/{_PROJECT}/serviceAccounts"
_POLICY_URL = f"{_CRM_URL}:getIamPolicy"


@dataclass
class _StubTarget:
    name: str
    tenant_id: Any
    gcp_impersonate_sa: str
    gcp_project: str = _PROJECT
    secret_ref: str | None = None
    auth_model: str | None = "impersonation"
    host: str = "gcp.invalid"
    port: int | None = None
    id: UUID = field(default_factory=uuid4)


def _settings_env(monkeypatch: pytest.MonkeyPatch, binding: str) -> None:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("GCLOUD_IMPERSONATION_BY_TENANT", binding)
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _tenant_a_may_use_sa_a(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    _settings_env(monkeypatch, f"{_TENANT_A}={_SA_A}")
    yield
    get_settings.cache_clear()


async def _empty_loader(_target: GcloudTargetLike, _operator: Operator) -> dict[str, Any]:
    return {}


class _Google:
    """Fake google-auth: records each service account a token is built for."""

    def __init__(self) -> None:
        self.principals: list[str] = []
        self.adc_calls = 0

    def adc_loader(self, scopes: list[str] | None = None) -> tuple[Any, str | None]:
        self.adc_calls += 1
        return MagicMock(), _PROJECT

    def credentials(self, **kwargs: Any) -> MagicMock:
        self.principals.append(kwargs["target_principal"])
        creds = MagicMock()
        creds.token = None
        creds.valid = False

        def _refresh(_request: Any) -> None:
            creds.token = "made-up-bearer-token"
            creds.valid = True

        creds.refresh = _refresh
        return creds


@pytest.fixture
def google() -> Iterator[_Google]:
    fake = _Google()
    with patch("google.auth.impersonated_credentials.Credentials", side_effect=fake.credentials):
        yield fake


@pytest.fixture
async def connector(google: _Google) -> Any:
    conn = GcloudConnector(credentials_loader=_empty_loader, adc_loader=google.adc_loader)
    yield conn
    await conn.aclose()


# ---------------------------------------------------------------------------
# The setting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        f"{_TENANT_A}",  # no '='
        f"{_TENANT_A}=",  # no account
        f"{_TENANT_A}=not-an-email",
        f"{_TENANT_A}=meho a@example-project.iam.gserviceaccount.com",
        f"tenant-a={_SA_A}",  # key is not a UUID
        f"={_SA_A}",
    ],
)
def test_a_bad_entry_stops_the_start(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    _settings_env(monkeypatch, value)
    with pytest.raises(ValueError, match="GCLOUD_IMPERSONATION_BY_TENANT"):
        get_settings()


def test_the_setting_lists_accounts_per_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    upper_b = _SA_B.upper()
    _settings_env(monkeypatch, f" {_TENANT_A}={_SA_A}, ,{_TENANT_A}={upper_b},{_TENANT_B}={_SA_B},")
    settings = get_settings()
    assert settings.gcloud_impersonation_sas(_TENANT_A) == {_SA_A, _SA_B}
    assert settings.gcloud_impersonation_sas(str(_TENANT_B)) == {_SA_B}
    assert settings.gcloud_impersonation_sas(uuid4()) == frozenset()


def test_the_setting_is_empty_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    _settings_env(monkeypatch, "")
    monkeypatch.delenv("GCLOUD_IMPERSONATION_BY_TENANT")
    get_settings.cache_clear()
    assert get_settings().gcloud_impersonation_by_tenant == ""
    assert get_settings().gcloud_impersonation_sas(_TENANT_A) == frozenset()
    assert Settings.model_fields["gcloud_impersonation_by_tenant"].default == ""


# ---------------------------------------------------------------------------
# The tenant check
# ---------------------------------------------------------------------------


async def test_a_tenant_acts_as_its_own_listed_account(
    connector: GcloudConnector, google: _Google
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A.upper())
    headers = await connector.auth_headers(target, _OPERATOR)
    assert headers == {"Authorization": "Bearer made-up-bearer-token"}
    assert google.principals == [_SA_A.upper()]


async def test_another_tenant_cannot_name_that_account(
    connector: GcloudConnector, google: _Google
) -> None:
    """Tenant B names tenant A's account: refused before any Google sign-in."""
    target = _StubTarget(name="gc", tenant_id=_TENANT_B, gcp_impersonate_sa=_SA_A)
    with pytest.raises(GcloudImpersonationNotAllowedError) as exc_info:
        await connector.auth_headers(target, _OPERATOR)
    assert _SA_A in str(exc_info.value)
    assert str(_TENANT_B) in str(exc_info.value)
    assert google.adc_calls == 0
    assert google.principals == []


async def test_same_name_target_of_the_second_tenant_is_refused_on_every_path(
    connector: GcloudConnector, google: _Google
) -> None:
    """Fingerprint, probe and an operation all refuse; nothing is sent to Google."""
    target = _StubTarget(name="shared-name", tenant_id=_TENANT_B, gcp_impersonate_sa=_SA_A)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.get(_CRM_URL).respond(200, json={"projectId": _PROJECT})
        fingerprint = await connector.fingerprint(target)
        probe = await connector.probe(target)
        with pytest.raises(GcloudImpersonationNotAllowedError):
            await connector.gcloud_project_describe(_OPERATOR, target, {})
    assert fingerprint.reachable is False
    assert probe.ok is False
    assert "GcloudImpersonationNotAllowedError" in (probe.reason or "")
    assert route.call_count == 0
    assert google.principals == []


async def test_the_listed_account_of_tenant_a_is_not_enough_for_another_account(
    connector: GcloudConnector, google: _Google
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_B)
    with pytest.raises(GcloudImpersonationNotAllowedError):
        await connector.auth_headers(target, _OPERATOR)
    assert google.principals == []


async def test_no_entry_refuses_every_tenant(
    monkeypatch: pytest.MonkeyPatch, connector: GcloudConnector, google: _Google
) -> None:
    _settings_env(monkeypatch, "")
    for tenant in (_TENANT_A, _TENANT_B):
        target = _StubTarget(name="gc", tenant_id=tenant, gcp_impersonate_sa=_SA_A)
        with pytest.raises(GcloudImpersonationNotAllowedError):
            await connector.auth_headers(target, _OPERATOR)
    assert google.principals == []


@pytest.mark.parametrize("tenant_id", [None, "", "not-a-uuid", 42])
async def test_a_target_without_a_good_tenant_is_refused(
    connector: GcloudConnector, google: _Google, tenant_id: Any
) -> None:
    target = _StubTarget(name="gc", tenant_id=tenant_id, gcp_impersonate_sa=_SA_A)
    with pytest.raises(GcloudImpersonationNotAllowedError):
        await connector.auth_headers(target, _OPERATOR)
    assert google.principals == []


async def test_a_cached_token_is_not_used_once_the_account_is_removed(
    monkeypatch: pytest.MonkeyPatch, connector: GcloudConnector, google: _Google
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    await connector.auth_headers(target, _OPERATOR)
    _settings_env(monkeypatch, f"{_TENANT_B}={_SA_A}")
    with pytest.raises(GcloudImpersonationNotAllowedError):
        await connector.auth_headers(target, _OPERATOR)
    assert google.principals == [_SA_A]


# ---------------------------------------------------------------------------
# Paging
# ---------------------------------------------------------------------------


def _sa_page(index: int, token: object) -> httpx.Response:
    body: dict[str, Any] = {
        "accounts": [{"email": f"sa{index}@example-project.iam.gserviceaccount.com"}]
    }
    if token is not None:
        body["nextPageToken"] = token
    return httpx.Response(200, json=body)


# Before the page limit this loop never ended; the timeout turns that into a failure.
@pytest.mark.timeout(60)
async def test_a_list_with_too_many_pages_is_an_error_not_a_part(
    connector: GcloudConnector,
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    calls = 0

    def _answer(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return _sa_page(calls, f"page-{calls}")

    with respx.mock() as mock:
        mock.get(_SA_LIST_URL).mock(side_effect=_answer)
        with pytest.raises(GcloudListIncompleteError, match=f"more than {MAX_PAGES} pages"):
            await connector.gcloud_iam_service_accounts_list(_OPERATOR, target, {})
    assert calls == MAX_PAGES


# Before the page limit this loop never ended; the timeout turns that into a failure.
@pytest.mark.timeout(60)
@pytest.mark.parametrize("bad_token", ["same", 7, ["x"]])
async def test_a_repeated_or_odd_page_token_is_an_error(
    connector: GcloudConnector, bad_token: object
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    calls = 0

    def _answer(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return _sa_page(calls, bad_token)

    with respx.mock() as mock:
        mock.get(_SA_LIST_URL).mock(side_effect=_answer)
        with pytest.raises(GcloudListIncompleteError, match="cannot be read to the end"):
            await connector.gcloud_iam_service_accounts_list(_OPERATOR, target, {})
    assert calls <= 2


async def test_a_list_reads_every_page_up_to_the_end(connector: GcloudConnector) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    seen: list[str | None] = []

    def _answer(request: httpx.Request) -> httpx.Response:
        token = request.url.params.get("pageToken")
        seen.append(token)
        index = len(seen)
        return _sa_page(index, f"p{index + 1}" if index < 3 else None)

    with respx.mock() as mock:
        mock.get(_SA_LIST_URL).mock(side_effect=_answer)
        result = await connector.gcloud_iam_service_accounts_list(_OPERATOR, target, {})
    assert seen == [None, "p2", "p3"]
    assert result["total"] == 3


# ---------------------------------------------------------------------------
# Byte cap
# ---------------------------------------------------------------------------


async def test_a_read_answer_over_the_byte_cap_is_refused(
    monkeypatch: pytest.MonkeyPatch, connector: GcloudConnector
) -> None:
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 64)
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    big = {"projectId": _PROJECT, "labels": {"x": "y" * 200}}
    with respx.mock() as mock:
        mock.get(_CRM_URL).respond(200, json=big)
        with pytest.raises(ResponseTooLargeError):
            await connector.gcloud_project_describe(_OPERATOR, target, {})
        probe = await connector.probe(target)
        fingerprint = await connector.fingerprint(target)
    assert probe.ok is False
    assert "ResponseTooLargeError" in (probe.reason or "")
    assert fingerprint.reachable is False


async def test_a_change_answer_over_the_byte_cap_is_refused(
    monkeypatch: pytest.MonkeyPatch, connector: GcloudConnector
) -> None:
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 64)
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    with respx.mock() as mock:
        mock.post(_POLICY_URL).respond(200, json={"bindings": [{"role": "r" * 200}]})
        with pytest.raises(ResponseTooLargeError):
            await connector.gcloud_iam_policy_read(_OPERATOR, target, {})
