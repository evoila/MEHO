# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A value in a Kubernetes API path cannot add or drop a path part.

The API server decodes the path before it routes it, so ``%2F`` in a name
acts as ``/``: ``k8s.cr.info`` (a safe read) with
``name="node-a/proxy/configz"`` would reach the node proxy, which MEHO
otherwise treats as a call a person approves each time. The check sits on
the request wrapper of the cached ``ApiClient``, so it covers every typed
call, not only ``k8s.cr.*``.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

import pytest
from kubernetes_asyncio import client

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.kubernetes import KubernetesConnector, KubernetesTargetLike
from meho_backplane.connectors.kubernetes._path_parts import (
    HiddenPathPartError,
    check_path_parts,
)
from meho_backplane.connectors.kubernetes._wire_span import instrument_api_client
from meho_backplane.settings import get_settings

_HOST = "https://k8s.example.test:6443"


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@dataclass
class _StubTarget:
    name: str = "k8s-test"
    host: str = "k8s.example.test"
    port: int | None = 6443
    secret_ref: str = "k8s/test"
    id: object = field(default_factory=uuid4)
    tenant_id: object = field(default_factory=lambda: UUID(int=0))


def _operator() -> Operator:
    return Operator(
        sub="op-k8s-test",
        name="K8s Test Operator",
        email=None,
        raw_jwt="op.k8s.jwt",
        tenant_id=UUID("00000000-0000-0000-0000-00000000b0b0"),
        tenant_role=TenantRole.OPERATOR,
    )


def _connector() -> KubernetesConnector:
    async def _loader(_target: KubernetesTargetLike, _operator: Operator) -> dict[str, Any]:
        return {}

    return KubernetesConnector(kubeconfig_loader=_loader)


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/nodes/node-a%2Fproxy%2Fconfigz",
        "/api/v1/namespaces/default/pods/web-0%2fproxy%2fadmin",
        "/api/v1/namespaces/default/pods/.",
        "/api/v1/namespaces/default/pods/..",
        "/api/v1/namespaces/%2e%2e/pods",
        "/api/v1/namespaces/%2E/pods",
    ],
)
def test_path_with_a_hidden_part_is_refused(path: str) -> None:
    with pytest.raises(HiddenPathPartError):
        check_path_parts(_HOST + path)


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/namespaces/default/pods/web-0",
        "/api/v1/nodes/node-a/proxy/stats/summary",
        "/apis/cert-manager.io/v1/namespaces/default/certificates/a.b.c",
        "/api/v1/namespaces/default/pods/web..0",
    ],
)
def test_plain_path_passes(path: str) -> None:
    check_path_parts(_HOST + path)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("plural", "name", "namespace"),
    [
        ("nodes", "node-a/proxy/configz", None),
        ("pods", "web-0/proxy/admin", "default"),
        ("pods", "..", "default"),
        ("pods", "web-0", ".."),
    ],
)
async def test_cr_info_sends_nothing_for_a_name_with_a_hidden_part(
    plural: str, name: str, namespace: str | None
) -> None:
    configuration = client.Configuration()
    configuration.host = _HOST
    api_client = client.ApiClient(configuration)
    sent = AsyncMock()
    api_client.rest_client.request = sent
    instrument_api_client(api_client)
    params: dict[str, Any] = {"group": "", "version": "v1", "plural": plural, "name": name}
    if namespace:
        params["namespace"] = namespace
    connector = _connector()
    try:
        with (
            patch.object(connector, "_get_api_client", return_value=api_client),
            pytest.raises(HiddenPathPartError),
        ):
            await connector.k8s_cr_info(_operator(), _StubTarget(), params)
    finally:
        await api_client.close()
    sent.assert_not_awaited()
