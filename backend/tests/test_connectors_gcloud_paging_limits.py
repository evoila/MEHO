# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Google list calls end within a page limit, and Google answers stay under the byte limit.

A list that Google does not end within :data:`~meho_backplane.connectors.gcloud.paging.MAX_PAGES`
pages, or that loops on the same page token, fails: MEHO never returns a list
with pages left out. A Google answer over the shared byte limit fails before
it is read into memory, on reads and on changes alike. An answer that is not
a JSON object fails too.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import UUID, uuid4

import httpx
import pytest
import respx

from meho_backplane.connectors._shared.system_operator import synthesise_system_operator
from meho_backplane.connectors.adapters import http as http_adapter
from meho_backplane.connectors.adapters.http import ResponseTooLargeError
from meho_backplane.connectors.gcloud import GcloudConnector, paging
from meho_backplane.connectors.gcloud.paging import GcloudPagingError

_PROJECT = "project-a"
_SA_URL = f"https://iam.googleapis.com/v1/projects/{_PROJECT}/serviceAccounts"
_NET_URL = f"https://compute.googleapis.com/compute/v1/projects/{_PROJECT}/global/networks"
_CRM_URL = f"https://cloudresourcemanager.googleapis.com/v1/projects/{_PROJECT}"
_POLICY_URL = f"{_CRM_URL}:getIamPolicy"


@dataclass
class _Target:
    name: str = "gcp"
    extras: dict[str, Any] = field(
        default_factory=lambda: {
            "gcp_project": _PROJECT,
            "gcp_impersonate_sa": "meho@project-a.iam.gserviceaccount.com",
        }
    )
    id: UUID = field(default_factory=uuid4)
    tenant_id: UUID = field(default_factory=uuid4)
    host: str = "gcp.invalid"
    port: int | None = None
    secret_ref: str | None = None
    auth_model: str | None = None


def _creds(**_kwargs: Any) -> Any:
    creds = MagicMock()
    creds.valid = False

    def _refresh(_request: Any) -> None:
        creds.token = "test-token"
        creds.valid = True

    creds.refresh = _refresh
    return creds


@pytest.fixture
def connector() -> Any:
    async def _no_record(_target: Any, _operator: Any) -> dict[str, Any]:
        return {}

    with patch("google.auth.impersonated_credentials.Credentials", side_effect=_creds):
        yield GcloudConnector(
            credentials_loader=_no_record, adc_loader=lambda scopes=None: (MagicMock(), None)
        )


_OPERATOR = synthesise_system_operator()


def _account(n: int) -> dict[str, Any]:
    return {"email": f"sa{n}@project-a.iam.gserviceaccount.com", "uniqueId": str(n)}


async def test_list_reads_every_page_and_keeps_the_query(connector: GcloudConnector) -> None:
    with respx.mock() as mock:
        route = mock.get(_SA_URL).mock(
            side_effect=[
                httpx.Response(200, json={"accounts": [_account(1)], "nextPageToken": "t2"}),
                httpx.Response(200, json={"accounts": [_account(2)], "nextPageToken": "t3"}),
                httpx.Response(200, json={"accounts": [_account(3)]}),
            ]
        )
        result = await connector.gcloud_iam_service_accounts_list(_OPERATOR, _Target(), {})
    assert [row["unique_id"] for row in result["rows"]] == ["1", "2", "3"]
    assert [call.request.url.params.get("pageToken") for call in route.calls] == [None, "t2", "t3"]


async def test_list_that_never_ends_fails_at_the_page_limit(
    connector: GcloudConnector, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(paging, "MAX_PAGES", 3)
    counter = iter(range(100))

    def _answer(_request: httpx.Request) -> httpx.Response:
        n = next(counter)
        return httpx.Response(200, json={"items": [{"name": f"n{n}"}], "nextPageToken": f"t{n}"})

    with respx.mock() as mock:
        route = mock.get(_NET_URL).mock(side_effect=_answer)
        with pytest.raises(GcloudPagingError, match="after 3 pages"):
            await connector.gcloud_compute_networks_list(_OPERATOR, _Target(), {})
    assert route.call_count == 3


async def test_list_that_repeats_a_page_token_fails(connector: GcloudConnector) -> None:
    with respx.mock() as mock:
        route = mock.get(_SA_URL).mock(
            return_value=httpx.Response(
                200, json={"accounts": [_account(1)], "nextPageToken": "same"}
            )
        )
        with pytest.raises(GcloudPagingError, match="not complete"):
            await connector.gcloud_iam_service_accounts_list(_OPERATOR, _Target(), {})
    assert route.call_count == 2


@pytest.mark.parametrize("token", [123, ["t"], {"t": 1}, True])
async def test_list_with_a_page_token_that_is_not_text_fails(
    connector: GcloudConnector, token: Any
) -> None:
    with respx.mock() as mock:
        mock.get(_SA_URL).respond(200, json={"accounts": [_account(1)], "nextPageToken": token})
        with pytest.raises(GcloudPagingError):
            await connector.gcloud_iam_service_accounts_list(_OPERATOR, _Target(), {})


@pytest.mark.parametrize("token", [None, ""])
async def test_empty_page_token_ends_the_list(connector: GcloudConnector, token: Any) -> None:
    with respx.mock() as mock:
        mock.get(_SA_URL).respond(200, json={"accounts": [], "nextPageToken": token})
        result = await connector.gcloud_iam_service_accounts_list(_OPERATOR, _Target(), {})
    assert result == {"rows": [], "total": 0}


async def test_read_over_the_byte_limit_fails(
    connector: GcloudConnector, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    big = {"accounts": [_account(n) for n in range(100)]}
    with respx.mock() as mock:
        mock.get(_SA_URL).respond(200, json=big)
        with pytest.raises(ResponseTooLargeError):
            await connector.gcloud_iam_service_accounts_list(_OPERATOR, _Target(), {})


async def test_read_over_the_byte_limit_without_a_length_fails(
    connector: GcloudConnector, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No Content-Length header: the streamed count stops it."""
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)

    async def _chunks() -> Any:
        for _ in range(10):
            yield b" " * 512

    with respx.mock() as mock:
        mock.get(_SA_URL).respond(200, stream=_ChunkStream(_chunks))
        with pytest.raises(ResponseTooLargeError):
            await connector.gcloud_iam_service_accounts_list(_OPERATOR, _Target(), {})


class _ChunkStream(httpx.AsyncByteStream):
    def __init__(self, chunks: Any) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> Any:
        async for chunk in self._chunks():
            yield chunk


async def test_change_answer_over_the_byte_limit_fails(
    connector: GcloudConnector, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(http_adapter, "_MAX_RESPONSE_BYTES", 1024)
    with respx.mock() as mock:
        mock.post(_POLICY_URL).respond(200, json={"bindings": [{"role": "r" * 2048}]})
        with pytest.raises(ResponseTooLargeError):
            await connector.gcloud_iam_policy_read(_OPERATOR, _Target(), {})


@pytest.mark.parametrize("body", [[], "text", 1, None])
async def test_answer_that_is_not_a_json_object_fails(
    connector: GcloudConnector, body: Any
) -> None:
    with respx.mock() as mock:
        mock.get(_SA_URL).respond(200, content=json.dumps(body).encode())
        with pytest.raises(ValueError, match="not an object"):
            await connector.gcloud_iam_service_accounts_list(_OPERATOR, _Target(), {})


async def test_fingerprint_of_a_broken_answer_is_unreachable(connector: GcloudConnector) -> None:
    with respx.mock() as mock:
        mock.get(_CRM_URL).respond(200, content=b"<html>not json</html>")
        result = await connector.fingerprint(_Target())
    assert result.reachable is False
