# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The old sandbox mode shows nowhere.

* ``/ready`` and ``GET /api/v1/health`` have no ``sandbox_mode`` field.
  ``GET /api/v1/health`` still has ``yolo_mode``.
* The feature list names no old policy switch and no sandbox mode.
* No console page shows a sandbox banner.
* The step list marks a delete step as not grantable.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from meho_backplane.api.v1.health import HealthResponse, VaultStatus, build_health_response
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.features import build_features_block
from meho_backplane.health import ProbeResult, clear_probes, register_probe
from meho_backplane.main import app
from meho_backplane.operations.governed_subops import (
    build_governed_subops_response,
    classify_subop_grantability,
    register_governed_subops,
)
from meho_backplane.settings import get_settings
from meho_backplane.ui.templating import get_jinja_env, reset_templating_for_testing
from tests._step_lists import own_step_lists

_TENANT = uuid.UUID("00000000-0000-0000-0000-000000004622")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    # Lets /ready show `features` without a token.
    monkeypatch.delenv("METRICS_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("METRICS_ALLOW_UNAUTHENTICATED", "true")
    get_settings.cache_clear()
    reset_templating_for_testing()
    yield
    get_settings.cache_clear()
    reset_templating_for_testing()


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


# ---------------------------------------------------------------------------
# /ready
# ---------------------------------------------------------------------------


def test_ready_has_no_sandbox_mode_field(client: TestClient) -> None:
    clear_probes()
    register_probe("stub", lambda: ProbeResult(name="stub", ok=True))
    try:
        body = client.get("/ready").json()
    finally:
        clear_probes()
    assert body["status"] == "ready"
    assert set(body) == {"status", "checks", "features"}
    assert "sandbox_mode" not in body["features"]["approval_queue"]
    assert "policy" not in body["features"]


def test_ready_without_the_metrics_token_has_no_sandbox_mode_field(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the metrics token set, a caller without it gets only the status and the checks."""
    monkeypatch.setenv("METRICS_AUTH_TOKEN", "made-up-token")
    get_settings.cache_clear()
    body = client.get("/ready").json()
    assert set(body) == {"status", "checks"}


def test_a_draining_ready_has_no_sandbox_mode_field(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("meho_backplane.operations.shutdown_drain.is_draining", lambda: True)
    response = client.get("/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "draining", "checks": []}


def test_features_block_names_no_old_switch() -> None:
    block = build_features_block(get_settings())
    assert "policy" not in block
    assert set(block["approval_queue"]) & {"sandbox_mode", "effective_posture"} == set()
    assert block["approval_queue"]["yolo_mode"] == "off"
    for name in ("custom_policy", "classification", "approver_routing", "engine_shadow"):
        assert name not in str(block), name


# ---------------------------------------------------------------------------
# GET /api/v1/health (the body ``meho status`` reads)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_health_response_has_test_mode_and_no_sandbox_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _vault(*_args: object, **_kwargs: object) -> VaultStatus:
        return VaultStatus(reachable=True, read_ok=True, detail=None)

    monkeypatch.setattr("meho_backplane.api.v1.health._probe_federation", _vault)
    operator = Operator(
        sub="op-status",
        raw_jwt="<jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    body = (await build_health_response(operator)).model_dump(mode="json")
    assert "sandbox_mode" not in body
    assert body["yolo_mode"] == "off"
    assert "effective_posture" not in body["approvals"]
    assert "sandbox_mode" not in HealthResponse.model_fields


# ---------------------------------------------------------------------------
# The console has no sandbox banner
# ---------------------------------------------------------------------------


def test_no_console_page_shows_a_sandbox_banner() -> None:
    env = get_jinja_env()
    html = env.get_template("base.html").render(ready=True)
    assert "data-sandbox-banner" not in html
    assert "Sandbox mode" not in html
    assert "sandbox_mode_active" not in env.globals


# ---------------------------------------------------------------------------
# The step list: a delete step is not grantable
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_subop_registry() -> Iterator[None]:
    with own_step_lists():
        yield


def test_classify_keeps_todays_answers() -> None:
    delete_leg = classify_subop_grantability("DELETE:/vcenter/vm/{vm}")
    assert delete_leg.grantable is False
    assert "delete-shaped" in (delete_leg.ungrantable_reason or "")


@pytest.mark.asyncio
async def test_step_list_response_marks_a_delete_step_not_grantable() -> None:
    register_governed_subops(
        composite_op_id="demo.composite.vm.destroy",
        connector_id="demo-rest-1.0",
        sub_op_ids=("GET:/demo/vm/{vm}", "DELETE:/demo/vm/{vm}"),
    )
    response = await build_governed_subops_response(
        tenant_id=_TENANT, op_id="demo.composite.vm.destroy"
    )
    assert response is not None
    by_op = {child.op_id: child for child in response.governed_subops}
    destroy = by_op["DELETE:/demo/vm/{vm}"]
    assert destroy.grantable is False
    assert destroy.ungrantable_reason is not None
