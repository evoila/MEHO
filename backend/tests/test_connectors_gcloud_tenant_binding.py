# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A gcloud target acts only as a service account its tenant may use; reads are bounded.

Every tenant's gcloud target signs in with the same pod Google identity. So
MEHO lets a target act only as a service account that
``GCLOUD_IMPERSONATION_BY_TENANT`` lists for the target's tenant. These
tests use the real setting with two tenants. They also check that a list
call stops with an error after too many pages, a repeated page token or a
list field of the wrong type,
that an answer over the byte cap or not a JSON object is refused, on reads
and on changes, and that the Google token never shows in logs or errors.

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
from structlog.testing import capture_logs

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
from meho_backplane.connectors.gcloud.workload_identity import _send_json_abs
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
# A made-up Google token. It must never show in a log, an error or a result.
_TOKEN = "ya29.made-up-sentinel-token-999"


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
        self.refreshes: list[str] = []

    def adc_loader(self, scopes: list[str] | None = None) -> tuple[Any, str | None]:
        self.adc_calls += 1
        return MagicMock(), _PROJECT

    def credentials(self, **kwargs: Any) -> MagicMock:
        self.principals.append(kwargs["target_principal"])
        creds = MagicMock()
        creds.token = None
        creds.valid = False

        def _refresh(_request: Any) -> None:
            self.refreshes.append(kwargs["target_principal"])
            creds.token = _TOKEN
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
        f"{_TENANT_A}=@example-project.iam.gserviceaccount.com",  # no name before '@'
        f"{_TENANT_A}=meho-a@localhost",  # no dot in the domain
        f"{_TENANT_A}=meho-a@@example-project.iam.gserviceaccount.com",
        f"{_TENANT_A}=meho-a@example=project.iam.gserviceaccount.com",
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
    assert headers == {"Authorization": f"Bearer {_TOKEN}"}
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


@pytest.mark.parametrize("sa", [None, "", "   ", 42, ["x"]])
async def test_a_missing_or_odd_account_is_refused(
    connector: GcloudConnector, google: _Google, sa: Any
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=sa)
    with pytest.raises(ValueError, match="gcp_impersonate_sa"):
        await connector.auth_headers(target, _OPERATOR)
    assert google.adc_calls == 0
    assert google.principals == []


async def test_a_target_that_names_another_listed_account_gets_a_new_token(
    monkeypatch: pytest.MonkeyPatch, connector: GcloudConnector, google: _Google
) -> None:
    """A cached token is used only for the account it was built for."""
    _settings_env(monkeypatch, f"{_TENANT_A}={_SA_A},{_TENANT_A}={_SA_B}")
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    await connector.auth_headers(target, _OPERATOR)
    target.gcp_impersonate_sa = _SA_B
    await connector.auth_headers(target, _OPERATOR)
    assert google.principals == [_SA_A, _SA_B]
    # Back to the first account: a token is built for it again.
    target.gcp_impersonate_sa = _SA_A
    await connector.refresh_token(target)
    assert google.principals == [_SA_A, _SA_B, _SA_A]
    assert google.refreshes == [_SA_A, _SA_B, _SA_A]


async def test_a_refresh_after_the_account_changes_builds_a_token_for_the_new_one(
    monkeypatch: pytest.MonkeyPatch, connector: GcloudConnector, google: _Google
) -> None:
    _settings_env(monkeypatch, f"{_TENANT_A}={_SA_A},{_TENANT_A}={_SA_B}")
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    await connector.auth_headers(target, _OPERATOR)
    target.gcp_impersonate_sa = _SA_B
    await connector.refresh_token(target)
    # The old account's credentials are not refreshed; new ones are built.
    assert google.principals == [_SA_A, _SA_B]
    assert google.refreshes == [_SA_A, _SA_B]


async def test_a_refresh_is_refused_once_the_account_is_removed(
    monkeypatch: pytest.MonkeyPatch, connector: GcloudConnector, google: _Google
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    await connector.auth_headers(target, _OPERATOR)
    _settings_env(monkeypatch, f"{_TENANT_B}={_SA_A}")
    with pytest.raises(GcloudImpersonationNotAllowedError):
        await connector.refresh_token(target)
    assert google.refreshes == [_SA_A]


async def test_a_401_after_the_account_is_removed_gets_no_new_token(
    monkeypatch: pytest.MonkeyPatch, connector: GcloudConnector, google: _Google
) -> None:
    """The settings change between the first send and the refresh on a 401."""
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)

    def _answer(request: httpx.Request) -> httpx.Response:
        _settings_env(monkeypatch, "")
        return httpx.Response(401)

    with respx.mock() as mock:
        route = mock.get(_CRM_URL).mock(side_effect=_answer)
        with pytest.raises(GcloudImpersonationNotAllowedError):
            await connector.gcloud_project_describe(_OPERATOR, target, {})
    assert route.call_count == 1
    assert google.refreshes == [_SA_A]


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
@pytest.mark.parametrize("bad_token", ["same", 7, ["x"], 0, False, [], {}])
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


@pytest.mark.parametrize("status", [403, 500])
async def test_an_error_on_page_two_returns_no_part_of_the_list(
    connector: GcloudConnector, status: int
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    answers = [_sa_page(1, "p2"), httpx.Response(status, json={"error": {"code": status}})]
    with respx.mock() as mock:
        route = mock.get(_SA_LIST_URL).mock(side_effect=answers)
        with pytest.raises(httpx.HTTPStatusError):
            await connector.gcloud_iam_service_accounts_list(_OPERATOR, target, {})
    assert route.call_count == 2


# A list field of the wrong type. Each one was read as an empty list before.
_ODD_LIST_FIELDS = [False, 0, "x", {}, {"email": "a"}, ["x"], [None]]


@pytest.mark.parametrize("value", _ODD_LIST_FIELDS)
async def test_an_odd_list_field_is_an_error_not_an_empty_list(
    connector: GcloudConnector, value: object
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    with respx.mock() as mock:
        mock.get(_SA_LIST_URL).respond(200, json={"accounts": value})
        with pytest.raises(ValueError, match="odd 'accounts' field"):
            await connector.gcloud_iam_service_accounts_list(_OPERATOR, target, {})


@pytest.mark.parametrize("body", [{}, {"accounts": None}, {"accounts": []}])
async def test_a_missing_or_empty_list_field_is_an_empty_list(
    connector: GcloudConnector, body: dict[str, Any]
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    with respx.mock() as mock:
        mock.get(_SA_LIST_URL).respond(200, json=body)
        result = await connector.gcloud_iam_service_accounts_list(_OPERATOR, target, {})
    assert result == {"rows": [], "total": 0}


@pytest.mark.parametrize(
    "items",
    [False, [], "x", {"zones/z-a": "x"}, {"zones/z-a": {"instances": False}}],
)
async def test_an_odd_aggregated_list_is_an_error(
    connector: GcloudConnector, items: object
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    url = f"https://compute.googleapis.com/compute/v1/projects/{_PROJECT}/aggregated/instances"
    with respx.mock() as mock:
        mock.get(url).respond(200, json={"items": items})
        with pytest.raises(ValueError, match="odd"):
            await connector.gcloud_compute_instances_list(_OPERATOR, target, {})


async def test_an_odd_workload_identity_pool_list_is_an_error(
    connector: GcloudConnector,
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    url = (
        f"https://iam.googleapis.com/v1/projects/{_PROJECT}/locations/global/workloadIdentityPools"
    )
    with respx.mock() as mock:
        mock.get(url).respond(200, json={"workloadIdentityPools": False})
        with pytest.raises(ValueError, match="odd 'workloadIdentityPools' field"):
            await connector.gcloud_wif_pools_list(_OPERATOR, target, {})


@pytest.mark.parametrize("value", _ODD_LIST_FIELDS)
async def test_an_odd_key_list_is_an_error_not_zero_keys(
    connector: GcloudConnector, value: object
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    with respx.mock() as mock:
        mock.get(f"{_SA_LIST_URL}/{_SA_A}/keys").respond(200, json={"keys": value})
        with pytest.raises(ValueError, match="odd 'keys' field"):
            await connector.gcloud_iam_service_account_keys_list(
                _OPERATOR, target, {"service_account_email": _SA_A}
            )


@pytest.mark.parametrize("value", _ODD_LIST_FIELDS)
async def test_an_odd_policy_binding_list_is_an_error_not_no_bindings(
    connector: GcloudConnector, value: object
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    with respx.mock() as mock:
        mock.post(_POLICY_URL).respond(200, json={"etag": "BwY=", "bindings": value})
        with pytest.raises(ValueError, match="odd 'bindings' field"):
            await connector.gcloud_iam_policy_read(_OPERATOR, target, {})


@pytest.mark.parametrize("body", [{}, {"keys": None}, {"keys": []}])
async def test_a_missing_or_empty_key_list_is_zero_keys(
    connector: GcloudConnector, body: dict[str, Any]
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    with respx.mock() as mock:
        mock.get(f"{_SA_LIST_URL}/{_SA_A}/keys").respond(200, json=body)
        result = await connector.gcloud_iam_service_account_keys_list(
            _OPERATOR, target, {"service_account_email": _SA_A}
        )
    assert result == {"rows": [], "total": 0}


# ---------------------------------------------------------------------------
# Answers that are not a JSON object
# ---------------------------------------------------------------------------

# Each one is valid JSON, but not a JSON object.
_NOT_AN_OBJECT = [b"[]", b"null", b'"ok"', b"42"]


@pytest.mark.parametrize("body", _NOT_AN_OBJECT)
async def test_a_read_answer_that_is_not_an_object_is_refused(
    connector: GcloudConnector, body: bytes
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    with respx.mock() as mock:
        mock.get(_CRM_URL).respond(200, content=body)
        mock.get(_SA_LIST_URL).respond(200, content=body)
        with pytest.raises(ValueError, match="not a JSON object"):
            await connector.gcloud_project_describe(_OPERATOR, target, {})
        with pytest.raises(ValueError, match="not a JSON object"):
            await connector.gcloud_iam_service_accounts_list(_OPERATOR, target, {})
        probe = await connector.probe(target)
        fingerprint = await connector.fingerprint(target)
    assert probe.ok is False
    assert "not a JSON object" in (probe.reason or "")
    assert fingerprint.reachable is False


@pytest.mark.parametrize("body", _NOT_AN_OBJECT)
async def test_a_change_answer_that_is_not_an_object_is_refused(
    connector: GcloudConnector, body: bytes
) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    delete_url = f"https://iam.googleapis.com/v1/projects/{_PROJECT}/example"
    with respx.mock() as mock:
        mock.post(_POLICY_URL).respond(200, content=body)
        mock.delete(delete_url).respond(200, content=body)
        with pytest.raises(ValueError, match="not a JSON object"):
            await connector.gcloud_iam_policy_read(_OPERATOR, target, {})
        with pytest.raises(ValueError, match="not a JSON object"):
            await _send_json_abs(connector, target, "DELETE", delete_url, operator=_OPERATOR)


async def test_an_empty_change_answer_is_an_empty_object(connector: GcloudConnector) -> None:
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    delete_url = f"https://iam.googleapis.com/v1/projects/{_PROJECT}/example"
    with respx.mock() as mock:
        mock.delete(delete_url).respond(204)
        result = await _send_json_abs(connector, target, "DELETE", delete_url, operator=_OPERATOR)
    assert result == {}


# ---------------------------------------------------------------------------
# The Google token stays secret
# ---------------------------------------------------------------------------


async def test_the_google_token_never_shows_in_logs_errors_or_results(
    connector: GcloudConnector,
) -> None:
    """Token fetch, a 401 refresh, an HTTP error, probe and fingerprint."""
    target = _StubTarget(name="gc", tenant_id=_TENANT_A, gcp_impersonate_sa=_SA_A)
    seen: list[str] = []
    with capture_logs() as logs, respx.mock() as mock:
        route = mock.get(_CRM_URL).mock(
            side_effect=[
                httpx.Response(401),
                httpx.Response(200, json={"projectId": _PROJECT}),
                httpx.Response(500, json={"error": "boom"}),
                httpx.Response(500, json={"error": "boom"}),
                httpx.Response(500, json={"error": "boom"}),
            ]
        )
        seen.append(repr(await connector.gcloud_project_describe(_OPERATOR, target, {})))
        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            await connector.gcloud_project_describe(_OPERATOR, target, {})
        seen.append(repr(exc_info.value))
        seen.append(str(exc_info.value))
        seen.append(repr(await connector.probe(target)))
        seen.append(repr(await connector.fingerprint(target)))
    # The token was really sent, so the checks below are not empty.
    assert route.calls[0].request.headers["Authorization"] == f"Bearer {_TOKEN}"
    assert any(entry.get("event") == "gcloud_token_refreshed" for entry in logs)
    assert _TOKEN not in repr(logs)
    for text in seen:
        assert _TOKEN not in text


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
