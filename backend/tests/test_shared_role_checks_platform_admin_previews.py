# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The previews of ``k8s.apply``: a Platform Admin gets the answer of an Admin.

Two role checks decide whether a preview reads the live system. They read
the role every role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`):

* the approval card of an apply reads the live objects for a login with
  the role Operator or higher;
* with ``K8S_APPLY_PREVIEW_DRY_RUN`` on, ``preview_operation`` sends the
  dry run to the cluster for such a login.

Each request goes through the real REST route with a signed token, to a
stand-in Kubernetes API server that records every request.

* A Platform Admin whose group in the tenant is Readers gets what an Admin
  of the tenant gets: the cluster is read.
* Controls: a Reader who is no Platform Admin is refused, and so is an
  agent login and a service login in the Readers group, also with the
  platform admin claim. The cluster gets no request.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from meho_backplane.connectors.kubernetes import KubernetesConnector
from meho_backplane.connectors.registry import register_connector, register_connector_v2
from meho_backplane.operations.role_floors import READER_CHANGE_CODE
from meho_backplane.settings import get_settings
from tests._hard_to_undo_helpers import seed_target
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests._shared_role_check_logins import Login
from tests.test_k8s_apply_card_through_dispatch import _CONNECTOR_ID, _register_ops, _StandInServer

_CLUSTER = "cluster-a"
_MANIFEST = (
    "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: settings, namespace: prod}\n"
    "data: {mode: fast}\n"
)
_CALL = {
    "connector_id": _CONNECTOR_ID,
    "op_id": "k8s.apply",
    "target": _CLUSTER,
    "params": {"manifest": _MANIFEST},
}


@pytest.fixture
def cluster(monkeypatch: pytest.MonkeyPatch) -> Iterator[_StandInServer]:
    """The doors, the Kubernetes connector with one target, and the stand-in server behind it."""
    server = _StandInServer()

    async def _dynamic_client(_api_client: Any) -> Any:
        return server

    with doors_env(monkeypatch):
        seed_tenant()
        register_connector("k8s", KubernetesConnector)
        register_connector_v2(product="k8s", version="1.x", impl_id="k8s", cls=KubernetesConnector)
        asyncio.run(_register_ops())
        asyncio.run(seed_target(_CLUSTER, product="k8s", version="1.34"))
        for module in ("ops_write_dangerous", "ops_write_apply_dry_run"):
            monkeypatch.setattr(
                f"meho_backplane.connectors.kubernetes.{module}.DynamicClient", _dynamic_client
            )
        monkeypatch.setattr(
            KubernetesConnector,
            "_get_api_client",
            AsyncMock(return_value=MagicMock(close=AsyncMock())),
        )
        yield server


# -- the approval card reads the live objects -----------------------------------


@pytest.mark.parametrize(("group", "platform_admin"), [("Admins", False), ("Readers", True)])
def test_the_card_of_a_platform_admin_in_the_readers_group_reads_the_live_object(
    cluster: _StandInServer, group: str, platform_admin: bool
) -> None:
    got = Login(group, platform_admin=platform_admin).ask("rest_call", _CALL)

    assert got.answer == "wait", got
    assert ("get", "ConfigMap", "settings") in cluster.requests


@pytest.mark.parametrize(
    ("column", "platform_admin"),
    [("personal_agent", False), ("agent_login", True), ("service_login", True)],
)
def test_a_login_with_the_role_of_a_reader_gets_no_card_and_no_read(
    cluster: _StandInServer, column: str, platform_admin: bool
) -> None:
    got = Login("Readers", column=column, platform_admin=platform_admin).ask("rest_call", _CALL)

    assert (got.answer, READER_CHANGE_CODE in got.reason) == ("refuse", True), got
    assert cluster.requests == []


# -- the preview sends the dry run ------------------------------------------------


@pytest.fixture
def dry_run_on(monkeypatch: pytest.MonkeyPatch, cluster: _StandInServer) -> _StandInServer:
    monkeypatch.setenv("K8S_APPLY_PREVIEW_DRY_RUN", "true")
    get_settings.cache_clear()
    return cluster


@pytest.mark.parametrize(("group", "platform_admin"), [("Admins", False), ("Readers", True)])
def test_the_preview_of_a_platform_admin_in_the_readers_group_sends_the_dry_run(
    dry_run_on: _StandInServer, group: str, platform_admin: bool
) -> None:
    got = Login(group, platform_admin=platform_admin).ask("rest_preview", _CALL)

    assert got.answer == "wait", got
    assert got.body["plan_shown"] is True, got.body
    assert ("apply", "ConfigMap", "settings") in dry_run_on.requests


@pytest.mark.parametrize(
    ("column", "platform_admin"),
    [("personal_agent", False), ("agent_login", True), ("service_login", True)],
)
def test_the_preview_of_a_login_with_the_role_of_a_reader_sends_no_dry_run(
    dry_run_on: _StandInServer, column: str, platform_admin: bool
) -> None:
    got = Login("Readers", column=column, platform_admin=platform_admin).ask("rest_preview", _CALL)

    assert got.answer != "wait", got
    assert dry_run_on.requests == []
