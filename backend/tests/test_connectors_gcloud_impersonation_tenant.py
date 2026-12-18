# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A Google target impersonates only a service account listed for its tenant.

MEHO's own Google identity can often impersonate the service accounts of
every tenant. So a target's ``extras.gcp_impersonate_sa`` alone must not be
enough: the account must also be listed for the target's tenant in
``GCLOUD_IMPERSONATE_SA_BY_TENANT``. These tests use the real setting (they
request ``real_gcloud_impersonation_list``) and check that an account that
is not listed gets no token, before and after a token was cached.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import UUID, uuid4

import pytest
import respx
from pydantic import ValidationError

from meho_backplane.connectors._shared.system_operator import synthesise_system_operator
from meho_backplane.connectors.gcloud import GcloudConnector, session
from meho_backplane.connectors.gcloud.session import GcloudImpersonationRefusedError
from meho_backplane.settings import Settings

pytestmark = pytest.mark.usefixtures("real_gcloud_impersonation_list")

_TENANT_A = UUID("0000000a-0000-4000-8000-000000000001")
_TENANT_B = UUID("0000000b-0000-4000-8000-000000000002")
_SA_A = "meho@project-a.iam.gserviceaccount.com"
_SA_A2 = "reader@project-a.iam.gserviceaccount.com"
_SA_B = "meho@project-b.iam.gserviceaccount.com"
_CRM_A = "https://cloudresourcemanager.googleapis.com/v1/projects/project-a"


@dataclass
class _Target:
    name: str
    tenant_id: Any
    extras: dict[str, Any]
    id: UUID = field(default_factory=uuid4)
    host: str = "gcp.invalid"
    port: int | None = None
    secret_ref: str | None = None
    auth_model: str | None = None


def _target(tenant_id: Any, sa: str, name: str = "gcp") -> _Target:
    return _Target(
        name=name,
        tenant_id=tenant_id,
        extras={"gcp_project": "project-a", "gcp_impersonate_sa": sa},
    )


def _use_list(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    """Make the connector read *value* as ``GCLOUD_IMPERSONATE_SA_BY_TENANT``."""
    settings = _settings(value)
    monkeypatch.setattr(session, "get_settings", lambda: settings)


class _Google:
    """A fake Google login that records which accounts were impersonated."""

    def __init__(self) -> None:
        self.adc_calls = 0
        self.impersonated: list[str] = []

    def adc_loader(self, scopes: list[str] | None = None) -> tuple[Any, str | None]:
        self.adc_calls += 1
        return MagicMock(), None

    def credentials(self, *, target_principal: str, **_kwargs: Any) -> Any:
        self.impersonated.append(target_principal)
        creds = MagicMock()
        creds.valid = False

        def _refresh(_request: Any) -> None:
            creds.token = f"token-for-{target_principal}"
            creds.valid = True

        creds.refresh = _refresh
        return creds


@pytest.fixture
def google() -> Any:
    fake = _Google()
    with patch("google.auth.impersonated_credentials.Credentials", side_effect=fake.credentials):
        yield fake


def _connector(google: _Google) -> GcloudConnector:
    async def _no_record(_target: Any, _operator: Any) -> dict[str, Any]:
        return {}

    return GcloudConnector(credentials_loader=_no_record, adc_loader=google.adc_loader)


async def _headers(connector: GcloudConnector, target: _Target) -> dict[str, str]:
    return await connector.auth_headers(target, synthesise_system_operator())


async def test_listed_account_gets_a_token(
    monkeypatch: pytest.MonkeyPatch, google: _Google
) -> None:
    _use_list(monkeypatch, f"{_TENANT_A}={_SA_A}")
    headers = await _headers(_connector(google), _target(_TENANT_A, _SA_A))
    assert headers == {"Authorization": f"Bearer token-for-{_SA_A}"}
    assert google.impersonated == [_SA_A]


async def test_second_tenant_cannot_use_the_first_tenants_account(
    monkeypatch: pytest.MonkeyPatch, google: _Google
) -> None:
    """Tenant B names tenant A's account: refused, and Google is not asked at all."""
    _use_list(monkeypatch, f"{_TENANT_A}={_SA_A},{_TENANT_B}={_SA_B}")
    with pytest.raises(GcloudImpersonationRefusedError, match="GCLOUD_IMPERSONATE_SA_BY_TENANT"):
        await _headers(_connector(google), _target(_TENANT_B, _SA_A))
    assert google.adc_calls == 0
    assert google.impersonated == []


async def test_same_name_and_account_in_two_tenants_only_the_listed_one_works(
    monkeypatch: pytest.MonkeyPatch, google: _Google
) -> None:
    _use_list(monkeypatch, f"{_TENANT_A}={_SA_A}")
    connector = _connector(google)
    await _headers(connector, _target(_TENANT_A, _SA_A, name="same"))
    with pytest.raises(GcloudImpersonationRefusedError):
        await _headers(connector, _target(_TENANT_B, _SA_A, name="same"))
    assert google.impersonated == [_SA_A]


async def test_empty_list_refuses_every_account(
    monkeypatch: pytest.MonkeyPatch, google: _Google
) -> None:
    _use_list(monkeypatch, "")
    with pytest.raises(GcloudImpersonationRefusedError):
        await _headers(_connector(google), _target(_TENANT_A, _SA_A))
    assert google.adc_calls == 0


@pytest.mark.parametrize("tenant_id", [None, "", "not-a-uuid", 0])
async def test_target_without_a_valid_tenant_is_refused(
    monkeypatch: pytest.MonkeyPatch, google: _Google, tenant_id: Any
) -> None:
    _use_list(monkeypatch, f"{_TENANT_A}={_SA_A}")
    with pytest.raises(GcloudImpersonationRefusedError):
        await _headers(_connector(google), _target(tenant_id, _SA_A))
    assert google.adc_calls == 0


async def test_account_matches_without_case(
    monkeypatch: pytest.MonkeyPatch, google: _Google
) -> None:
    _use_list(monkeypatch, f"{_TENANT_A}={_SA_A.upper()}")
    await _headers(_connector(google), _target(_TENANT_A, _SA_A))
    assert google.impersonated == [_SA_A]


async def test_cached_token_stops_when_the_account_is_taken_off_the_list(
    monkeypatch: pytest.MonkeyPatch, google: _Google
) -> None:
    connector = _connector(google)
    target = _target(_TENANT_A, _SA_A)
    _use_list(monkeypatch, f"{_TENANT_A}={_SA_A}")
    await _headers(connector, target)
    _use_list(monkeypatch, f"{_TENANT_A}={_SA_A2}")
    with pytest.raises(GcloudImpersonationRefusedError):
        await _headers(connector, target)


async def test_cached_token_is_not_used_for_a_changed_account(
    monkeypatch: pytest.MonkeyPatch, google: _Google
) -> None:
    """The target changes to another listed account: a new token for that account."""
    _use_list(monkeypatch, f"{_TENANT_A}={_SA_A},{_TENANT_A}={_SA_A2}")
    connector = _connector(google)
    target = _target(_TENANT_A, _SA_A)
    await _headers(connector, target)
    target.extras["gcp_impersonate_sa"] = _SA_A2
    headers = await _headers(connector, target)
    assert headers == {"Authorization": f"Bearer token-for-{_SA_A2}"}
    assert google.impersonated == [_SA_A, _SA_A2]


async def test_fingerprint_and_probe_report_the_refusal(
    monkeypatch: pytest.MonkeyPatch, google: _Google
) -> None:
    _use_list(monkeypatch, f"{_TENANT_A}={_SA_A}")
    connector = _connector(google)
    target = _target(_TENANT_B, _SA_A)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.get(_CRM_A).respond(200, json={"projectId": "project-a"})
        fingerprint = await connector.fingerprint(target)
        probe = await connector.probe(target)
    assert fingerprint.reachable is False
    assert probe.ok is False
    assert probe.reason is not None and "GCLOUD_IMPERSONATE_SA_BY_TENANT" in probe.reason
    assert not route.called


def _settings(value: str) -> Settings:
    return Settings(
        keycloak_issuer_url="https://keycloak.test/realms/meho",  # type: ignore[arg-type]
        keycloak_audience="meho-backplane",
        database_url="sqlite+aiosqlite:///:memory:",
        gcloud_impersonate_sa_by_tenant=value,
    )


def test_setting_lists_several_accounts_per_tenant() -> None:
    settings = _settings(f" {_TENANT_A} = {_SA_A} ,{_TENANT_A}={_SA_A2},,{_TENANT_B}={_SA_B}")
    assert settings.gcloud_impersonate_sas_for(_TENANT_A) == {_SA_A, _SA_A2}
    assert settings.gcloud_impersonate_sas_for(_TENANT_B) == {_SA_B}
    assert settings.gcloud_impersonate_sas_for(uuid4()) == frozenset()


@pytest.mark.parametrize(
    "raw",
    [
        str(_TENANT_A),  # no '=' and no account
        f"{_TENANT_A}=",  # no account
        f"{_TENANT_A}=not-an-email",  # no '@'
        f"tenant-a={_SA_A}",  # key is not a UUID
        f"{_TENANT_A}={_SA_A},bad={_SA_B}",  # one bad entry
    ],
)
def test_wrong_setting_stops_the_start(raw: str) -> None:
    with pytest.raises(ValidationError, match="GCLOUD_IMPERSONATE_SA_BY_TENANT"):
        _settings(raw)
