# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Sensor, dashboard and runbook authoring on REST is for people only.

The routes: sensor create / edit / delete / run now, dashboard create /
edit / delete, dashboard import, runbook template draft / edit / publish /
deprecate / discard, runbook run reassign, and a runner's check assignment.

* **Machine logins** -- a service, agent or runner login with the
  ``tenant_admin`` role gets 403 ``human_principal_required`` on every route
  it reaches, with a text that names the person's path. The person check
  runs before the role check and before MEHO reads the body, so an empty or
  broken body is a 403 too, not a 422. A runner login is held to the
  ``/api/v1/checks/`` routes before this gate (``runner_scope_violation``).
  Nothing is written in any case.
* **Reads** -- a service login still lists sensors, dashboards, templates
  and runs.
* **People** -- a ``tenant_admin`` person passes the gate: a reassign
  changes the assignee, a publish publishes, an unknown id is a 404. A
  person with the ``operator`` role gets ``insufficient_role``.
* **Second tenant** -- a ``tenant_admin`` person of tenant B cannot reassign,
  publish, or change, delete or run a sensor or dashboard of tenant A (404,
  nothing changes).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from meho_backplane.api.v1._person_writes import (
    MACHINE_ASSIGNMENT_WRITE_REMEDIATION,
    MACHINE_DASHBOARD_WRITE_REMEDIATION,
    MACHINE_RUNBOOK_WRITE_REMEDIATION,
    MACHINE_SENSOR_WRITE_REMEDIATION,
)
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    CheckDashboard,
    RunbookRun,
    RunbookTemplate,
    RunnerAssignmentRow,
    Sensor,
    Tenant,
)
from meho_backplane.main import app
from meho_backplane.runbooks.run_service import RunbookRunService
from meho_backplane.runbooks.runs_schemas import StartRunRequest
from meho_backplane.runbooks.schemas import DraftTemplateRequest, PublishTemplateRequest
from meho_backplane.runbooks.service import RunbookTemplateService
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks
from ._vault_fakes import install_fake_vault
from .test_mcp_tools_runbook_runs import _template_body

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_PUBLISHED = "restart-procedure"
_DRAFT = "drain-procedure"
_ASSIGNEE = "person-who-started-the-run"
_NEW_ASSIGNEE = "person-who-takes-over"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    monkeypatch.setenv("SCHEDULER_ENABLED", "false")
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    install_fake_vault(monkeypatch)
    yield TestClient(app)


@pytest.fixture
def key() -> Iterator[Any]:
    rsa = make_rsa_keypair("kid-person-only-authoring")
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(rsa))
        yield rsa


def _headers(
    key: Any,
    *,
    kind: str | None = None,
    sub: str = "admin-1",
    tenant_id: uuid.UUID = _TENANT_A,
    role: TenantRole = TenantRole.TENANT_ADMIN,
) -> dict[str, str]:
    claims: dict[str, Any] = {}
    if kind is not None:
        claims["principal_kind"] = kind
        sub = f"{kind}:deploy-bot"
    if kind == "runner":
        claims["runner_id"] = str(uuid.uuid4())
    token = mint_token(key, sub=sub, tenant_role=role.value, tenant_id=str(tenant_id), **claims)
    return {"Authorization": f"Bearer {token}"}


async def _seed() -> uuid.UUID:
    """Two tenants, a published and a draft template in A, and one run in A."""
    async with get_sessionmaker()() as session:
        for tenant_id in (_TENANT_A, _TENANT_B):
            if await session.get(Tenant, tenant_id) is None:
                slug = str(tenant_id)[:8]
                session.add(Tenant(id=tenant_id, slug=slug, name=f"Tenant {slug}"))
        await session.commit()
    templates = RunbookTemplateService()
    for slug in (_PUBLISHED, _DRAFT):
        await templates.create_draft(
            tenant_id=_TENANT_A,
            operator_sub="author",
            request=DraftTemplateRequest.model_validate({"slug": slug, "body": _template_body()}),
        )
    await templates.publish(
        tenant_id=_TENANT_A, request=PublishTemplateRequest(slug=_PUBLISHED, version=1)
    )
    started = await RunbookRunService().start_run(
        tenant_id=_TENANT_A,
        operator_sub=_ASSIGNEE,
        request=StartRunRequest(template_slug=_PUBLISHED, target="host-1", params={}),
    )
    return started.run_id


async def _seed_sensor_and_dashboard() -> tuple[uuid.UUID, uuid.UUID]:
    """One sensor and one dashboard in tenant A."""
    now = datetime.now(UTC)
    sensor_id = uuid.uuid4()
    dashboard_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(
            Sensor(
                id=sensor_id,
                tenant_id=_TENANT_A,
                name="disk-full",
                connector_id="checkprod-api-1.x",
                op_id="checkprod.count",
                target={"name": "host-1"},
                params={},
                assertion={
                    "select": {"path": "$.count"},
                    "compare": {"type": "threshold", "op": "gt", "critical": 10},
                },
                status="active",
                cadence_kind="interval",
                interval_seconds=3600,
                timezone="UTC",
                next_fire_at=now + timedelta(hours=1),
                severity="critical",
                for_seconds=0,
                identity_sub="__sensor__",
                created_by_sub="admin-1",
            )
        )
        session.add(
            CheckDashboard(
                id=dashboard_id,
                tenant_id=_TENANT_A,
                name="storage",
                created_by_sub="admin-1",
            )
        )
        await session.commit()
    return sensor_id, dashboard_id


async def _state() -> dict[str, Any]:
    """What a refused write must leave as it was."""
    async with get_sessionmaker()() as session:
        templates = (await session.execute(select(RunbookTemplate))).scalars().all()
        runs = (await session.execute(select(RunbookRun))).scalars().all()
        sensors = (await session.execute(select(Sensor))).scalars().all()
        dashboards = (await session.execute(select(CheckDashboard))).scalars().all()
        assignments = (
            await session.execute(select(func.count()).select_from(RunnerAssignmentRow))
        ).scalar_one()
    return {
        "templates": sorted((t.slug, t.version, t.status, t.title) for t in templates),
        "runs": sorted((str(r.run_id), r.assigned_to, r.state) for r in runs),
        "sensors": sorted(
            (str(x.id), x.name, x.status, x.next_fire_at.isoformat()) for x in sensors
        ),
        "dashboards": sorted((str(d.id), d.name) for d in dashboards),
        "assignments": assignments,
    }


def _routes(run_id: uuid.UUID) -> list[tuple[str, str, dict[str, Any] | None, str]]:
    """Every gated route: method, path, body, and the text a machine login gets."""
    some_id = uuid.uuid4()
    sensor = MACHINE_SENSOR_WRITE_REMEDIATION
    dashboard = MACHINE_DASHBOARD_WRITE_REMEDIATION
    runbook = MACHINE_RUNBOOK_WRITE_REMEDIATION
    assignment = MACHINE_ASSIGNMENT_WRITE_REMEDIATION
    return [
        ("POST", "/api/v1/sensors", {"name": "disk-full"}, sensor),
        ("PATCH", f"/api/v1/sensors/{some_id}", {"name": "disk-full"}, sensor),
        ("DELETE", f"/api/v1/sensors/{some_id}", None, sensor),
        ("POST", f"/api/v1/sensors/{some_id}/run", None, sensor),
        ("PUT", "/api/v1/checks/assignment/runner-a", {"items": []}, assignment),
        ("POST", "/api/v1/checks/dashboards", {"name": "storage"}, dashboard),
        ("PATCH", f"/api/v1/checks/dashboards/{some_id}", {"name": "storage"}, dashboard),
        ("DELETE", f"/api/v1/checks/dashboards/{some_id}", None, dashboard),
        ("POST", "/api/v1/checks/dashboard-files/import", {"file": {}}, dashboard),
        (
            "POST",
            "/api/v1/runbooks/templates",
            {"template_slug": "new-procedure", "body": _template_body()},
            runbook,
        ),
        (
            "PATCH",
            f"/api/v1/runbooks/templates/{_DRAFT}",
            {"body": _template_body(title="Changed")},
            runbook,
        ),
        ("POST", f"/api/v1/runbooks/templates/{_DRAFT}/publish", {"version": 1}, runbook),
        ("POST", f"/api/v1/runbooks/templates/{_PUBLISHED}/deprecate", {"version": 1}, runbook),
        ("POST", f"/api/v1/runbooks/templates/{_DRAFT}/discard", {"version": 1}, runbook),
        (
            "POST",
            f"/api/v1/runbooks/runs/{run_id}/reassign",
            {"new_assignee": "service:deploy-bot"},
            runbook,
        ),
    ]


def _send(client: TestClient, route: tuple[Any, ...], headers: dict[str, str]) -> Any:
    method, path, body, _ = route
    return client.request(method, path, json=body, headers=headers)


def _machine_answer(kind: str, route: tuple[Any, ...]) -> str:
    """The 403 ``detail`` a machine login of *kind* gets on *route*."""
    _, path, _, remediation = route
    if kind == "runner" and not path.startswith("/api/v1/checks/"):
        return "runner_scope_violation"
    return f"human_principal_required: {remediation}"


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["service", "agent", "runner"])
async def test_a_machine_login_with_tenant_admin_cannot_author(
    client: TestClient, key: Any, kind: str
) -> None:
    run_id = await _seed()
    await _seed_sensor_and_dashboard()
    before = await _state()

    for route in _routes(run_id):
        response = _send(client, route, _headers(key, kind=kind))
        assert response.status_code == 403, (kind, route[:2], response.text)
        assert response.json()["detail"] == _machine_answer(kind, route), (kind, route[:2])

    assert await _state() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [None, {}, [1, 2], "text"])
async def test_a_machine_login_is_refused_before_the_body_is_checked(
    client: TestClient, key: Any, body: Any
) -> None:
    """A missing, empty or wrong-shape body is a 403 for a machine login, not a 422."""
    run_id = await _seed()
    before = await _state()
    headers = _headers(key, kind="service")

    for method, path, _, remediation in _routes(run_id):
        response = client.request(method, path, json=body, headers=headers)
        assert response.status_code == 403, (method, path, response.text)
        assert response.json()["detail"] == f"human_principal_required: {remediation}"

    assert await _state() == before


@pytest.mark.asyncio
async def test_a_body_that_is_not_json_writes_nothing(client: TestClient, key: Any) -> None:
    """FastAPI parses the JSON text before any check, so this is a 422 for everyone."""
    run_id = await _seed()
    before = await _state()
    headers = {**_headers(key, kind="service"), "Content-Type": "application/json"}

    for method, path, body, _ in _routes(run_id):
        if body is None:
            continue
        response = client.request(method, path, content=b"{not json", headers=headers)
        assert response.status_code == 422, (method, path, response.text)
        assert response.json()["detail"][0]["type"] == "json_invalid"

    assert await _state() == before


@pytest.mark.asyncio
async def test_a_machine_login_with_a_bad_path_id_is_refused_first(
    client: TestClient, key: Any
) -> None:
    """A path id that is not a UUID is a 403 for a machine login, not a 422."""
    headers = _headers(key, kind="service")

    for method, path in (
        ("PATCH", "/api/v1/sensors/not-a-uuid"),
        ("POST", "/api/v1/sensors/not-a-uuid/run"),
        ("DELETE", "/api/v1/checks/dashboards/not-a-uuid"),
        ("POST", "/api/v1/runbooks/runs/not-a-uuid/reassign"),
    ):
        response = client.request(method, path, json={}, headers=headers)
        assert response.status_code == 403, (method, path, response.text)
        assert response.json()["detail"].startswith("human_principal_required:")


@pytest.mark.asyncio
async def test_a_person_with_the_operator_role_cannot_author(client: TestClient, key: Any) -> None:
    run_id = await _seed()
    await _seed_sensor_and_dashboard()
    before = await _state()

    for route in _routes(run_id):
        response = _send(client, route, _headers(key, role=TenantRole.OPERATOR))
        assert response.status_code == 403, (route[:2], response.text)
        assert response.json()["detail"] == "insufficient_role", route[:2]

    assert await _state() == before


def test_the_texts_name_the_path_of_a_person() -> None:
    for text in (
        MACHINE_SENSOR_WRITE_REMEDIATION,
        MACHINE_DASHBOARD_WRITE_REMEDIATION,
        MACHINE_RUNBOOK_WRITE_REMEDIATION,
    ):
        assert "operator console" in text
        assert "meho CLI" in text
        assert "mcp:admin" not in text
    assert "person" in MACHINE_ASSIGNMENT_WRITE_REMEDIATION


@pytest.mark.asyncio
async def test_a_service_login_still_reads(client: TestClient, key: Any) -> None:
    await _seed()
    headers = _headers(key, kind="service")

    for path in (
        "/api/v1/sensors",
        "/api/v1/checks/dashboards",
        "/api/v1/runbooks/templates",
        "/api/v1/runbooks/runs",
    ):
        response = client.get(path, headers=headers)
        assert response.status_code == 200, (path, response.text)


@pytest.mark.asyncio
async def test_a_person_with_tenant_admin_passes_the_gate(client: TestClient, key: Any) -> None:
    run_id = await _seed()
    headers = _headers(key)

    reassigned = client.post(
        f"/api/v1/runbooks/runs/{run_id}/reassign",
        json={"new_assignee": _NEW_ASSIGNEE},
        headers=headers,
    )
    published = client.post(
        f"/api/v1/runbooks/templates/{_DRAFT}/publish", json={"version": 1}, headers=headers
    )
    no_sensor = client.delete(f"/api/v1/sensors/{uuid.uuid4()}", headers=headers)
    no_dashboard = client.delete(f"/api/v1/checks/dashboards/{uuid.uuid4()}", headers=headers)

    assert reassigned.status_code == 200, reassigned.text
    assert published.status_code == 200, published.text
    assert no_sensor.status_code == 404, no_sensor.text
    assert no_dashboard.status_code == 404, no_dashboard.text
    state = await _state()
    assert state["runs"] == [(str(run_id), _NEW_ASSIGNEE, "in_progress")]
    assert (_DRAFT, 1, "published") in [t[:3] for t in state["templates"]]


@pytest.mark.asyncio
async def test_a_person_of_another_tenant_cannot_reassign_or_publish(
    client: TestClient, key: Any
) -> None:
    run_id = await _seed()
    before = await _state()
    headers = _headers(key, tenant_id=_TENANT_B)

    reassigned = client.post(
        f"/api/v1/runbooks/runs/{run_id}/reassign",
        json={"new_assignee": _NEW_ASSIGNEE},
        headers=headers,
    )
    published = client.post(
        f"/api/v1/runbooks/templates/{_DRAFT}/publish", json={"version": 1}, headers=headers
    )

    assert reassigned.status_code == 404, reassigned.text
    assert published.status_code == 404, published.text
    assert await _state() == before


@pytest.mark.asyncio
async def test_a_machine_login_of_another_tenant_is_refused_first(
    client: TestClient, key: Any
) -> None:
    run_id = await _seed()
    before = await _state()

    response = client.post(
        f"/api/v1/runbooks/runs/{run_id}/reassign",
        json={"new_assignee": _NEW_ASSIGNEE},
        headers=_headers(key, kind="service", tenant_id=_TENANT_B),
    )

    assert response.status_code == 403, response.text
    assert response.json()["detail"].startswith("human_principal_required:")
    assert await _state() == before


@pytest.mark.asyncio
async def test_a_person_of_another_tenant_cannot_touch_a_sensor_or_dashboard(
    client: TestClient, key: Any
) -> None:
    await _seed()
    sensor_id, dashboard_id = await _seed_sensor_and_dashboard()
    before = await _state()
    headers = _headers(key, tenant_id=_TENANT_B)

    for method, path, body in (
        ("PATCH", f"/api/v1/sensors/{sensor_id}", {"name": "renamed"}),
        ("POST", f"/api/v1/sensors/{sensor_id}/run", None),
        ("DELETE", f"/api/v1/sensors/{sensor_id}", None),
        ("PATCH", f"/api/v1/checks/dashboards/{dashboard_id}", {"name": "renamed"}),
        ("DELETE", f"/api/v1/checks/dashboards/{dashboard_id}", None),
    ):
        response = client.request(method, path, json=body, headers=headers)
        assert response.status_code == 404, (method, path, response.text)

    assert await _state() == before


@pytest.mark.asyncio
async def test_a_person_runs_and_deletes_a_sensor_of_their_tenant(
    client: TestClient, key: Any
) -> None:
    await _seed()
    sensor_id, dashboard_id = await _seed_sensor_and_dashboard()
    headers = _headers(key)

    run = client.post(f"/api/v1/sensors/{sensor_id}/run", headers=headers)
    deleted_dashboard = client.delete(f"/api/v1/checks/dashboards/{dashboard_id}", headers=headers)
    deleted_sensor = client.delete(f"/api/v1/sensors/{sensor_id}", headers=headers)

    assert run.status_code == 202, run.text
    assert deleted_dashboard.status_code == 204, deleted_dashboard.text
    assert deleted_sensor.status_code == 204, deleted_sensor.text
    state = await _state()
    assert state["sensors"] == []
    assert state["dashboards"] == []
