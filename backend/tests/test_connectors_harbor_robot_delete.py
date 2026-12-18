# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Governed-tier conformance for ``harbor.robot.delete`` (#3288 operator ruling).

``harbor.robot.delete`` permanently removes a **credential-bearing principal**:
re-creating the robot mints a BRAND-NEW secret, so every consumer still using
the old credential breaks silently (the lab signal
``bind9-harbor-dangerous-writes-bypass-approval-gate.yaml``). It shipped
caution-tier + approval-free; the #3288 operator ruling promotes it to the
governed-delete tier: ``safety_level="destructive"`` + ``requires_approval=True``
with a park-time blast-radius statement naming the robot identity + its project
association.

These tests prove the promotion holds on every surface, folded via the SINGLE
SOURCE (``safety_level="destructive"`` + the ``destructive`` tag), never a local
pattern list:

* **The park-time blast radius names the robot + its project association**, with
  an honest ``irreversibility="recreatable_new_secret"`` class.
* **The full governed flow**: preview → parked approval carrying the hash +
  blast radius → a *distinct human* approves → audited resume runs the DELETE.
* **A service principal can propose it** (#3478): the add-on's call parks, a
  human approves, and only the add-on reads the result back.
* **The tier holds**: agent ``DENY``, no ``ServicePrincipalGrant``, no
  self-approval, no satellite mint, dispatch refused without a
  matching preview hash.

The Harbor HTTP transport is mocked by ``_RecordingHarborConnector`` (overriding
the ``_http_client`` / ``auth_headers`` seams the ``robot_delete`` handler
reaches). All fixtures are synthetic — no lab names/IDs.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import httpx
import pytest
from sqlalchemy import func, select

import meho_backplane.connectors.harbor  # noqa: F401 -- registers the connector at import
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.harbor import HarborConnector
from meho_backplane.connectors.harbor.ops import register_harbor_robot_operations
from meho_backplane.connectors.harbor.ops_robot_delete_preview import (
    _harbor_robot_delete_preview,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE
from meho_backplane.operations._preview import PreviewContext
from meho_backplane.operations.approval_queue import (
    ResultAccessForbiddenError,
    SelfApprovalForbiddenError,
    approve_request,
    read_approval_result,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.operations.gateway_commands import MintRefusalCode, mint_gateway_command
from meho_backplane.operations.meta_tools import call_operation, preview_operation
from meho_backplane.operations.service_grant_schemas import ServiceGrantCreate
from meho_backplane.operations.service_grants import (
    GrantValidationError,
    ServicePrincipalGrantService,
)
from meho_backplane.settings import get_settings
from tests._people_behind_helpers import give_known_person

_CONNECTOR_ID = "harbor-rest-2.x"
_TENANT_ID = UUID("00000000-0000-0000-0000-000000003288")
_OP_ID = "harbor.robot.delete"
_PROJECT = "team-ci"
_ROBOT_ID = 7
_TARGET_NAME = "test-harbor"


# ---------------------------------------------------------------------------
# Fixtures + doubles
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_caches() -> Iterator[None]:
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()


@pytest.fixture
def _stub_embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


def _fake_client(recorder: _RecordingHarborConnector) -> httpx.AsyncClient:
    """A real client on a canned transport, so the capped answer read runs unchanged."""

    def _answer(request: httpx.Request) -> httpx.Response:
        recorder.delete_calls.append((request.method, request.url.path))
        return httpx.Response(200)

    return httpx.AsyncClient(base_url="https://harbor.test", transport=httpx.MockTransport(_answer))


class _RecordingHarborConnector(HarborConnector):
    """A HarborConnector whose HTTP transport is canned + recorded.

    Overrides the IO seams the ``robot_delete`` handler reaches — ``_get_json``
    (the robot read before the delete), ``_http_client`` (the pooled DELETE
    client) and ``auth_headers`` (credential read) — so the
    resume path runs offline. A subclass (not a duck type) so the resolver's
    bound-method rebind + the ``_CONNECTOR_INSTANCE_CACHE`` seeding behave exactly
    as in production; the base ``robot_delete`` runs unchanged against the fakes.
    """

    def __init__(self, robot_project: str = _PROJECT, robot_level: str = "project") -> None:
        super().__init__()
        self.delete_calls: list[tuple[str, str]] = []
        self.read_paths: list[str] = []
        self.robot = {
            "id": _ROBOT_ID,
            "name": f"robot${robot_project}+ci",
            "level": robot_level,
            "permissions": [{"kind": "project", "namespace": robot_project, "access": []}],
        }

    async def _http_client(self, target: Any) -> httpx.AsyncClient:  # type: ignore[override]
        return _fake_client(self)

    async def _get_json(  # type: ignore[override]
        self, target: Any, path: str, *, operator: Operator, params: Any = None
    ) -> dict[str, Any]:
        self.read_paths.append(path)
        return self.robot

    async def auth_headers(self, target: Any, operator: Operator) -> dict[str, str]:  # type: ignore[override]
        return {}


def _make_operator(
    *, sub: str = "op-1", principal_kind: PrincipalKind = PrincipalKind.USER
) -> Operator:
    return Operator(
        sub=sub,
        name="harbor delete conformance",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=principal_kind,
    )


class _FakeFingerprint:
    def __init__(self, version: str | None = "2.x") -> None:
        self.version = version


class _FakeHarborTarget:
    """Duck-typed target for direct ``dispatch(...)`` (no DB name-resolve)."""

    def __init__(self, target_id: UUID | None = None) -> None:
        self.product = "harbor"
        self.fingerprint = _FakeFingerprint()
        self.preferred_impl_id: str | None = "harbor-rest"
        self.id: UUID = target_id or uuid.uuid4()
        self.tenant_id: UUID = _TENANT_ID
        self.name = _TARGET_NAME
        self.host = "harbor.example.test"
        self.port = 443
        self.auth_model = "shared_service_account"
        self.secret_ref = "meho/testing/harbor/test-harbor"


def _seed_instance(recorder: _RecordingHarborConnector) -> None:
    _CONNECTOR_INSTANCE_CACHE[HarborConnector] = recorder  # type: ignore[assignment]


async def _register_ops(stub_embedding: AsyncMock) -> None:
    await register_harbor_robot_operations(embedding_service=stub_embedding)


async def _bootstrap(recorder: _RecordingHarborConnector, stub_embedding: AsyncMock) -> None:
    await _register_ops(stub_embedding)
    _seed_instance(recorder)


async def _seed_target() -> UUID:
    target_id = uuid.uuid4()
    async with get_sessionmaker()() as s:
        s.add(
            TargetORM(
                id=target_id,
                tenant_id=_TENANT_ID,
                name=_TARGET_NAME,
                aliases=[],
                product="harbor",
                host="harbor.example.test",
                port=443,
                fqdn=None,
                secret_ref="meho/testing/harbor/test-harbor",
                auth_model="shared_service_account",
                vpn_required=False,
                extras={},
                fingerprint={"version": "2.x"},
                preferred_impl_id="harbor-rest",
                notes="seeded by test_connectors_harbor_robot_delete",
            )
        )
        await s.commit()
    return target_id


async def _pending_count() -> int:
    async with get_sessionmaker()() as s:
        return int(
            (await s.execute(select(func.count()).select_from(ApprovalRequest))).scalar_one()
        )


def _args(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "connector_id": _CONNECTOR_ID,
        "op_id": _OP_ID,
        "target": _TARGET_NAME,
        "params": {"project": _PROJECT, "id": _ROBOT_ID},
    }
    base.update(overrides)
    return base


def _preview_ctx(recorder: _RecordingHarborConnector, *, params: dict[str, Any]) -> PreviewContext:
    return PreviewContext(
        descriptor=MagicMock(op_id=_OP_ID),
        connector_instance=recorder,
        operator=_make_operator(),
        target=_FakeHarborTarget(),
        params=params,
        connector_id=_CONNECTOR_ID,
    )


# ===========================================================================
# Preview builder — the robot + project-association blast radius
# ===========================================================================


async def test_preview_names_robot_and_project_association() -> None:
    recorder = _RecordingHarborConnector()
    preview = await _harbor_robot_delete_preview(
        _preview_ctx(recorder, params={"project": _PROJECT, "id": _ROBOT_ID})
    )
    assert preview is not None
    blast = preview["blast_radius"]
    assert blast["object"] == {
        "kind": "harbor_robot",
        "id": _ROBOT_ID,
        "project": _PROJECT,
        "level": "project",
    }
    assert blast["children"] == [{"kind": "project_association", "project": _PROJECT}]
    assert blast["irreversibility"] == "recreatable_new_secret"
    assert blast["match_count"] == 1


async def test_preview_declines_on_missing_project() -> None:
    recorder = _RecordingHarborConnector()
    assert (
        await _harbor_robot_delete_preview(_preview_ctx(recorder, params={"id": _ROBOT_ID})) is None
    )


async def test_preview_declines_on_non_int_id() -> None:
    recorder = _RecordingHarborConnector()
    assert (
        await _harbor_robot_delete_preview(
            _preview_ctx(recorder, params={"project": _PROJECT, "id": "7"})
        )
        is None
    )


async def test_preview_declines_without_connector_instance() -> None:
    ctx = PreviewContext(
        descriptor=MagicMock(op_id=_OP_ID),
        connector_instance=None,
        operator=_make_operator(),
        target=_FakeHarborTarget(),
        params={"project": _PROJECT, "id": _ROBOT_ID},
        connector_id=_CONNECTOR_ID,
    )
    assert await _harbor_robot_delete_preview(ctx) is None


# ===========================================================================
# Registration — the op is destructive + requires_approval
# ===========================================================================


async def test_op_registered_destructive_requires_approval(_stub_embedding: AsyncMock) -> None:
    await _register_ops(_stub_embedding)
    async with get_sessionmaker()() as s:
        row = (
            await s.execute(select(EndpointDescriptor).where(EndpointDescriptor.op_id == _OP_ID))
        ).scalar_one()
    assert row.safety_level == "destructive"
    assert row.requires_approval is True
    assert row.source_kind == "typed"
    assert "destructive" in (row.tags or [])


# ===========================================================================
# The full governed flow (the keystone)
# ===========================================================================


async def test_full_governed_flow_preview_park_approve_resume(_stub_embedding: AsyncMock) -> None:
    """preview → park (hash + blast radius) → distinct human → audited DELETE."""
    recorder = _RecordingHarborConnector()
    await _bootstrap(recorder, _stub_embedding)
    await _seed_target()

    requester = _make_operator(sub="op-requester")
    args = _args()

    # 1) Preview binds a param-sensitive hash even for a typed op.
    preview = await preview_operation(requester, args)
    assert preview["status"] == "ok", preview
    bound_hash = preview["preview_hash"]
    assert isinstance(bound_hash, str) and len(bound_hash) == 64

    # 2) Governed call presenting the bound hash parks; no DELETE ran.
    call = await call_operation(requester, {**args, "preview_hash": bound_hash})
    assert call["status"] == "awaiting_approval", call
    request_id = UUID(call["extras"]["approval_request_id"])
    assert recorder.delete_calls == []  # nothing deleted pre-approval

    # 3) The parked row carries the bound hash + the robot blast radius.
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        assert row.preview_hash == bound_hash
        effect = dict(row.proposed_effect)
    assert effect["safety_level"] == "destructive"
    blast = effect["blast_radius"]
    assert blast["object"]["kind"] == "harbor_robot"
    assert blast["object"]["id"] == _ROBOT_ID
    assert blast["object"]["project"] == _PROJECT
    assert blast["children"] == [{"kind": "project_association", "project": _PROJECT}]
    assert blast["irreversibility"] == "recreatable_new_secret"

    # 4) A DIFFERENT operator approves (four-eyes) — the binding re-verifies.
    # A MEHO-SA-Operator may approve another person's high-risk change (#3328).
    approver = _make_operator(sub="op-approver").model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN}
    )
    async with get_sessionmaker()() as s:
        approved = await approve_request(s, request_id, operator=approver, params=None)
        await s.commit()
    assert approved.status == "approved"

    # 5) Audited resume → the DELETE fires exactly once.
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        resume = await resume_dispatch_after_approval(operator=approver, request=row, params=None)
    assert resume.status == "ok", resume.error
    assert resume.result["deleted"] is True
    assert resume.result["id"] == _ROBOT_ID
    assert len(recorder.delete_calls) == 1
    assert recorder.delete_calls[0][0] == "DELETE"


@pytest.mark.parametrize(
    ("robot_project", "robot_level"),
    [
        pytest.param("other-team", "project", id="robot-of-another-project"),
        pytest.param(_PROJECT, "system", id="system-robot"),
    ],
)
async def test_approved_delete_refuses_a_robot_outside_the_approved_project(
    _stub_embedding: AsyncMock, robot_project: str, robot_level: str
) -> None:
    """The card says "a robot of project P": a robot elsewhere is not deleted, no DELETE is sent."""
    recorder = _RecordingHarborConnector(robot_project=robot_project, robot_level=robot_level)
    await _bootstrap(recorder, _stub_embedding)
    await _seed_target()

    requester = _make_operator(sub="op-requester")
    args = _args()
    preview = await preview_operation(requester, args)
    assert preview["status"] == "ok", preview
    call = await call_operation(requester, {**args, "preview_hash": preview["preview_hash"]})
    assert call["status"] == "awaiting_approval", call
    request_id = UUID(call["extras"]["approval_request_id"])

    approver = _make_operator(sub="op-approver").model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN}
    )
    async with get_sessionmaker()() as s:
        await approve_request(s, request_id, operator=approver, params=None)
        await s.commit()
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        resume = await resume_dispatch_after_approval(operator=approver, request=row, params=None)

    assert resume.status == "error", resume
    assert resume.error == "connector_error: RobotOutsideProjectError"
    assert recorder.read_paths == [f"/api/v2.0/robots/{_ROBOT_ID}"]
    assert recorder.delete_calls == [], "no DELETE may reach Harbor"


# ===========================================================================
# A service principal (paired add-on) can PROPOSE the destroy (#3478)
# ===========================================================================


async def test_service_principal_proposes_destroy_and_adopts_result(
    _stub_embedding: AsyncMock,
) -> None:
    """An add-on proposes the delete; a human approves; the add-on reads the result.

    The destructive tier is DENY only for agent principals. A service principal
    previews, calls with the preview hash, and the call parks. A distinct human
    approves, the DELETE runs under the approver, and the add-on that parked
    the op reads the result back through ``read_approval_result`` (the service
    behind ``GET /api/v1/approvals/{id}/result``). Nobody else can read it.
    """
    recorder = _RecordingHarborConnector()
    await _bootstrap(recorder, _stub_embedding)
    await _seed_target()

    addon = _make_operator(sub="svc-addon", principal_kind=PrincipalKind.SERVICE)
    await give_known_person(addon)
    args = _args()

    # 1) The add-on previews and gets the hash.
    preview = await preview_operation(addon, args)
    assert preview["status"] == "ok", preview
    bound_hash = preview["preview_hash"]

    # 2) The add-on calls with the hash: it parks (not denied), nothing runs.
    call = await call_operation(addon, {**args, "preview_hash": bound_hash})
    assert call["status"] == "awaiting_approval", call
    request_id = UUID(call["extras"]["approval_request_id"])
    assert recorder.delete_calls == []

    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        assert row.principal_sub == "svc-addon"
        assert row.preview_hash == bound_hash
        assert row.proposed_effect["blast_radius"]["object"]["id"] == _ROBOT_ID

    # 3) Before approval the add-on can poll, but there is no result yet.
    async with get_sessionmaker()() as s:
        pending = await read_approval_result(s, operator=addon, request_id=request_id)
        await s.commit()
    assert pending.status == "pending"
    assert pending.resume_result is None

    # 4) A distinct human approves; the DELETE runs under the approver.
    # A MEHO-SA-Operator may approve another person's high-risk change (#3328).
    approver = _make_operator(sub="op-approver").model_copy(
        update={"tenant_role": TenantRole.TENANT_ADMIN}
    )
    async with get_sessionmaker()() as s:
        await approve_request(s, request_id, operator=approver, params=None)
        await s.commit()
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        resume = await resume_dispatch_after_approval(operator=approver, request=row, params=None)
    assert resume.status == "ok", resume.error
    assert len(recorder.delete_calls) == 1

    async with get_sessionmaker()() as s:
        executed = (
            (await s.execute(select(AuditLog).where(AuditLog.path == _OP_ID))).scalars().all()
        )
    assert [a.operator_sub for a in executed] == ["op-approver"]

    # 5) The add-on that parked the op adopts the result.
    async with get_sessionmaker()() as s:
        done = await read_approval_result(s, operator=addon, request_id=request_id)
        await s.commit()
    assert done.status == "approved"
    assert done.resume_result is not None
    assert done.resume_result["status"] == "ok"
    assert done.resume_result["result"]["deleted"] is True

    # 6) The result is the parker's alone — the approver cannot read it.
    async with get_sessionmaker()() as s:
        with pytest.raises(ResultAccessForbiddenError):
            await read_approval_result(s, operator=approver, request_id=request_id)


# ===========================================================================
# Requirement 2 — dispatch refused without a matching preview hash
# ===========================================================================


async def test_dispatch_refused_without_preview_hash(_stub_embedding: AsyncMock) -> None:
    recorder = _RecordingHarborConnector()
    await _bootstrap(recorder, _stub_embedding)

    result = await dispatch(
        operator=_make_operator(),
        connector_id=_CONNECTOR_ID,
        op_id=_OP_ID,
        target=_FakeHarborTarget(),
        params={"project": _PROJECT, "id": _ROBOT_ID},
    )
    assert result.status == "denied"
    assert result.extras["error_code"] == "preview_binding_required"
    assert recorder.delete_calls == []
    assert await _pending_count() == 0


# ===========================================================================
# No agent execution path — an AGENT principal is DENY'd
# ===========================================================================


async def test_agent_principal_is_denied(_stub_embedding: AsyncMock) -> None:
    recorder = _RecordingHarborConnector()
    await _bootstrap(recorder, _stub_embedding)

    result = await dispatch(
        operator=_make_operator(sub="agent-1", principal_kind=PrincipalKind.AGENT),
        connector_id=_CONNECTOR_ID,
        op_id=_OP_ID,
        target=_FakeHarborTarget(),
        params={"project": _PROJECT, "id": _ROBOT_ID},
    )
    assert result.status == "denied", result
    assert recorder.delete_calls == []  # never executed
    assert await _pending_count() == 0  # never parked either


# ===========================================================================
# No standing-grant path — ServicePrincipalGrant refuses via the single source
# ===========================================================================


async def test_service_grant_is_refused_by_the_destructive_level(
    _stub_embedding: AsyncMock,
) -> None:
    """A standing grant for the operation is refused, and the refusal names ``destructive``.

    The level ``destructive`` on the stored operation refuses the grant.
    """
    recorder = _RecordingHarborConnector()
    await _bootstrap(recorder, _stub_embedding)

    svc = ServicePrincipalGrantService()
    payload = ServiceGrantCreate(
        principal_sub="svc-runner",
        op_id=_OP_ID,
        connector_id=_CONNECTOR_ID,
        target_id=None,
        reason="unattended decommission",
        expires_at=None,
    )
    with pytest.raises(GrantValidationError) as exc:
        await svc.create(_TENANT_ID, "creator", payload)
    assert "destructive" in str(exc.value).lower()


# ===========================================================================
# No self-approval
# ===========================================================================


async def test_no_self_approval(_stub_embedding: AsyncMock) -> None:
    recorder = _RecordingHarborConnector()
    await _bootstrap(recorder, _stub_embedding)
    await _seed_target()

    requester = _make_operator(sub="solo-operator")
    args = _args()
    preview = await preview_operation(requester, args)
    call = await call_operation(requester, {**args, "preview_hash": preview["preview_hash"]})
    request_id = UUID(call["extras"]["approval_request_id"])

    async with get_sessionmaker()() as s:
        with pytest.raises(SelfApprovalForbiddenError):
            await approve_request(s, request_id, operator=requester, params=None)


# ===========================================================================
# No satellite mint — the gateway refuses with OP_NOT_SAFE
# ===========================================================================


async def test_satellite_mint_refuses_op_not_safe(_stub_embedding: AsyncMock) -> None:
    recorder = _RecordingHarborConnector()
    await _bootstrap(recorder, _stub_embedding)

    async with get_sessionmaker()() as s:
        result = await mint_gateway_command(
            s,
            operator=_make_operator(),
            connector_id=_CONNECTOR_ID,
            op_id=_OP_ID,
            target=None,
            params={"project": _PROJECT, "id": _ROBOT_ID},
            runner_id="runner-1",
        )
        await s.commit()
    assert not result.minted
    assert result.refusal_code is MintRefusalCode.OP_NOT_SAFE
