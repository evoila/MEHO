# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Approved-dispatch result surface — capture + principal-scoped read (#3209).

Task #3209. A paired, out-of-process consumer that parks a **non-idempotent**
governed op for approval (the concrete case: VCF
``installer.sddc.bringup.start``) cannot resume it in place after a human
approves unless it can retrieve the result the backplane produced when it
re-dispatched the approved op — otherwise its only option is a second submit,
which starts a second bring-up.

This suite pins the two halves of the fix:

* **Capture** — the exactly-one-resumer winning path
  (:func:`~meho_backplane.operations.approval_queue.resume_dispatch_after_approval`)
  persists the reduced / handle-shaped result envelope onto
  ``approval_request.resume_result``.
* **Read** — :func:`~meho_backplane.operations.approval_queue.read_approval_result`
  and ``GET /api/v1/approvals/{id}/result`` surface it **only** to the
  originating principal (the request owner), write a synchronous
  ``approval.result`` audit row, and refuse every other principal (operator
  role or not) with 403.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest
import respx
from httpx import ASGITransport
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequestStatus, AuditLog
from meho_backplane.main import app
from meho_backplane.operations._errors import result_connector_error
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    ApprovalNotFoundError,
    ResultAccessForbiddenError,
    approve_request,
    create_pending_request,
    get_request,
    read_approval_result,
    resume_dispatch_after_approval,
)
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000039a9")
_OTHER_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000039b9")
_OWNER_SUB = "addon:vcf-bringup"

_BRINGUP_OP = "installer.sddc.bringup.start"
_BRINGUP_CONNECTOR = "vcf-installer-9.x"


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """Open a session against the autouse-migrated SQLite engine."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


def _make_operator(
    *,
    sub: str = _OWNER_SUB,
    role: TenantRole = TenantRole.OPERATOR,
    tenant_id: uuid.UUID = _TENANT_ID,
    principal_kind: PrincipalKind = PrincipalKind.SERVICE,
) -> Operator:
    return Operator(
        sub=sub,
        name="Test Principal",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=role,
        principal_kind=principal_kind,
    )


async def _park_approved(
    *,
    sub: str = _OWNER_SUB,
    tenant_id: uuid.UUID = _TENANT_ID,
    resume_result: dict[str, Any] | None = None,
) -> uuid.UUID:
    """Insert a parked → approved request row; return its id.

    ``resume_result`` seeds the captured envelope directly for read-side
    tests; the capture-side test leaves it ``None`` and drives the real
    resume path instead.
    """
    operator = _make_operator(sub=sub, tenant_id=tenant_id)
    params = {"sddc_spec_ref": "spec-42"}
    async with get_sessionmaker()() as s:
        request = await create_pending_request(
            s,
            operator=operator,
            connector_id=_BRINGUP_CONNECTOR,
            op_id=_BRINGUP_OP,
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
        )
        request.status = ApprovalRequestStatus.APPROVED.value
        if resume_result is not None:
            request.resume_result = resume_result
        await s.commit()
        return request.id


# ---------------------------------------------------------------------------
# Capture: the winning resume path persists the reduced envelope
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_resume_capture_persists_reduced_result_envelope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The winning resumer stores the re-dispatch's reduced envelope on the row.

    Non-idempotent bring-up case: the consumer needs the resulting task id back,
    not a re-submit. The captured envelope carries it, and ``resumed_at`` is
    stamped (the exactly-one-resumer claim was won).
    """
    request_id = await _park_approved()

    fake = OperationResult(
        status="ok",
        op_id=_BRINGUP_OP,
        result={"task_id": "sddc-bringup-42", "state": "IN_PROGRESS"},
        duration_ms=12.0,
    )

    import meho_backplane.operations.dispatcher as dispatcher_module

    async def _fake_dispatch(**_kwargs: object) -> OperationResult:
        return fake

    monkeypatch.setattr(dispatcher_module, "dispatch", _fake_dispatch)

    async with get_sessionmaker()() as s:
        row = await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)
    operator = _make_operator()
    result = await resume_dispatch_after_approval(operator=operator, request=row)
    assert result.status == "ok"

    async with get_sessionmaker()() as s:
        stored = await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)
    assert stored.resume_result is not None, "resume result must be captured on the row"
    assert stored.resume_result["status"] == "ok"
    assert stored.resume_result["result"]["task_id"] == "sddc-bringup-42"
    assert stored.resumed_at is not None


@pytest.mark.asyncio
async def test_resume_capture_skipped_when_claim_already_taken(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A resumer that loses the claim does not overwrite the captured result.

    Only the exactly-one-resumer winner reaches the capture point, so a benign
    ``already_resumed`` no-op leaves ``resume_result`` untouched (the winner
    owns it).
    """
    seeded = {"status": "ok", "op_id": _BRINGUP_OP, "result": {"task_id": "winner-task"}}
    request_id = await _park_approved(resume_result=seeded)

    # Pre-claim the row so this resumer loses (resumed_at already set).
    from meho_backplane.operations.approval_queue import claim_resume

    assert await claim_resume(request_id) is True

    import meho_backplane.operations.dispatcher as dispatcher_module

    async def _fail_dispatch(**_kwargs: object) -> OperationResult:  # pragma: no cover
        raise AssertionError("a losing resumer must not re-dispatch")

    monkeypatch.setattr(dispatcher_module, "dispatch", _fail_dispatch)

    async with get_sessionmaker()() as s:
        row = await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)
    result = await resume_dispatch_after_approval(operator=_make_operator(), request=row)
    assert result.status == "already_resumed"

    async with get_sessionmaker()() as s:
        stored = await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)
    assert stored.resume_result == seeded, "loser must not clobber the winner's result"


# ---------------------------------------------------------------------------
# Read: principal scope + audit row (service layer)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_read_approval_result_returns_row_for_owner(session: AsyncSession) -> None:
    """The originating principal reads its result back."""
    seeded = {"status": "ok", "op_id": _BRINGUP_OP, "result": {"task_id": "t-1"}}
    request_id = await _park_approved(resume_result=seeded)

    row = await read_approval_result(
        session, operator=_make_operator(sub=_OWNER_SUB), request_id=request_id
    )
    await session.commit()
    assert row.resume_result == seeded
    assert row.principal_sub == _OWNER_SUB


@pytest.mark.asyncio
async def test_read_approval_result_writes_synchronous_audit_row(
    session: AsyncSession,
) -> None:
    """A result read leaves one ``approval.result`` audit row (v0.1-spec §6)."""
    request_id = await _park_approved(
        resume_result={"status": "ok", "op_id": _BRINGUP_OP, "result": {"task_id": "t-2"}}
    )
    await read_approval_result(
        session, operator=_make_operator(sub=_OWNER_SUB), request_id=request_id
    )
    await session.commit()

    async with get_sessionmaker()() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.result")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    audit = rows[0]
    assert audit.method == "APPROVAL"
    assert audit.status_code == 200
    assert audit.operator_sub == _OWNER_SUB
    assert audit.payload["approval_request_id"] == str(request_id)
    assert audit.payload["resume_result_present"] is True


@pytest.mark.asyncio
async def test_read_approval_result_forbidden_for_non_owner(session: AsyncSession) -> None:
    """A principal that is not the request owner is refused (→ 403)."""
    request_id = await _park_approved(
        resume_result={"status": "ok", "op_id": _BRINGUP_OP, "result": {"task_id": "t-3"}}
    )
    # Same tenant, operator role, but a different sub — must still be refused.
    with pytest.raises(ResultAccessForbiddenError):
        await read_approval_result(
            session,
            operator=_make_operator(sub="operator:someone-else", role=TenantRole.OPERATOR),
            request_id=request_id,
        )


@pytest.mark.asyncio
async def test_read_approval_result_forbidden_write_leaves_no_audit_row(
    session: AsyncSession,
) -> None:
    """A refused (non-owner) read writes no ``approval.result`` audit row."""
    request_id = await _park_approved(
        resume_result={"status": "ok", "op_id": _BRINGUP_OP, "result": {"task_id": "t-4"}}
    )
    with pytest.raises(ResultAccessForbiddenError):
        await read_approval_result(
            session,
            operator=_make_operator(sub="operator:intruder"),
            request_id=request_id,
        )
    await session.rollback()

    async with get_sessionmaker()() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "approval.result")))
            .scalars()
            .all()
        )
    assert rows == []


@pytest.mark.asyncio
async def test_read_approval_result_cross_tenant_is_not_found(session: AsyncSession) -> None:
    """A request in another tenant is a 404, never reaching the owner guard."""
    request_id = await _park_approved(tenant_id=_OTHER_TENANT_ID, sub=_OWNER_SUB)
    with pytest.raises(ApprovalNotFoundError):
        await read_approval_result(
            session,
            operator=_make_operator(sub=_OWNER_SUB, tenant_id=_TENANT_ID),
            request_id=request_id,
        )


# ---------------------------------------------------------------------------
# Read: REST surface (route wiring + auth dependency)
# ---------------------------------------------------------------------------


def _token(key: Any, *, role: TenantRole, sub: str) -> str:
    return mint_token(key, sub=sub, tenant_role=role.value, tenant_id=str(_TENANT_ID))


@pytest.mark.asyncio
async def test_result_endpoint_owner_reads_result_non_operator_role() -> None:
    """The owner reads its result at 200 — even with a non-operator role.

    Proves the ``/result`` route is **principal-scoped**, not operator-gated:
    a ``read_only`` owner (a paired add-on's service principal) reads its own
    result; the payload rides through unchanged.
    """
    seeded = {"status": "ok", "op_id": _BRINGUP_OP, "result": {"task_id": "sddc-99"}}
    request_id = await _park_approved(resume_result=seeded)

    key = make_rsa_keypair("kid-owner")
    headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.READ_ONLY, sub=_OWNER_SUB)}"}
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://testserver",
        ) as ac:
            response = await ac.get(f"/api/v1/approvals/{request_id}/result", headers=headers)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["approval_request_id"] == str(request_id)
    assert body["status"] == "approved"
    assert body["result"] == seeded


@pytest.mark.asyncio
async def test_result_endpoint_surfaces_upstream_fault_to_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed resume's ``extras.upstream_fault`` reaches the owner via ``/result`` (#3567).

    The flight-recorder handle of an approval-resumed run belongs to the
    approver, so the parker cannot drill into it. The captured envelope is
    then the parker's only view of why the op failed: it must carry the
    structured vim fault type and the full faultstring.
    """
    request_id = await _park_approved()

    upstream_request = httpx.Request("POST", "https://vcenter.example.test/sdk/vim25/x")
    upstream_response = httpx.Response(
        500,
        json={
            "_typeName": "NotAuthenticated",
            "object": {"_typeName": "ManagedObjectReference", "value": "x" * 300},
            "faultstring": "The session is not authenticated.",
        },
        request=upstream_request,
    )
    failed = result_connector_error(
        _BRINGUP_OP,
        httpx.HTTPStatusError("500", request=upstream_request, response=upstream_response),
        3.0,
    )

    import meho_backplane.operations.dispatcher as dispatcher_module

    async def _fake_dispatch(**_kwargs: object) -> OperationResult:
        return failed

    monkeypatch.setattr(dispatcher_module, "dispatch", _fake_dispatch)
    async with get_sessionmaker()() as s:
        row = await get_request(s, tenant_id=_TENANT_ID, request_id=request_id)
    await resume_dispatch_after_approval(operator=_make_operator(), request=row)

    key = make_rsa_keypair("kid-owner-fault")
    headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.READ_ONLY, sub=_OWNER_SUB)}"}
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://testserver",
        ) as ac:
            response = await ac.get(f"/api/v1/approvals/{request_id}/result", headers=headers)

    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["status"] == "error"
    assert result["extras"]["upstream_fault"] == {
        "type": "NotAuthenticated",
        "faultstring": "The session is not authenticated.",
    }


@pytest.mark.asyncio
async def test_result_endpoint_non_owner_is_forbidden() -> None:
    """A non-owner principal (even operator role) gets 403 ``not_request_owner``."""
    request_id = await _park_approved(
        resume_result={"status": "ok", "op_id": _BRINGUP_OP, "result": {"task_id": "x"}}
    )
    key = make_rsa_keypair("kid-intruder")
    headers = {
        "Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR, sub='op:intruder')}"
    }
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://testserver",
        ) as ac:
            response = await ac.get(f"/api/v1/approvals/{request_id}/result", headers=headers)

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "not_request_owner"}


# ---------------------------------------------------------------------------
# An approved run that ends with the operation's own refusal (#7623)
# ---------------------------------------------------------------------------
#
# A multi-step operation waits for approval, a person approves, and its last
# step is refused: the login lacks a right. The operation answers with a
# structured refusal (an ``error`` issue, the missing right, and what to do).
# The one who asked must read the same answer a direct call gets, on REST and
# on MCP; the audit row of the run keeps the error code and the next step;
# no made-up secret reaches any of them.

_REFUSAL_OP = "vault.composite.file.read"
_REFUSAL_CONNECTOR = "vault-1.x"
_REFUSAL_TARGET = "vault-refusal-7623"
_MADE_UP_PASSWORD = "made-up-db-password-7623"
_MADE_UP_TOKEN = "madeUpBearerToken7623abcdef0123456789"
_GUIDANCE_7623 = (
    "Give the login the right 'read' on /srv/app/conf, then run the operation "
    f"again. Nothing was changed. (Authorization: Bearer {_MADE_UP_TOKEN})"
)
_APPROVER = Operator(
    sub="person:approver",
    name="Approver",
    email=None,
    raw_jwt="<test-raw-jwt>",
    tenant_id=_TENANT_ID,
    tenant_role=TenantRole.TENANT_ADMIN,
    principal_kind=PrincipalKind.USER,
)


async def _module_composite_read_refused(
    operator: Operator, target: Any, params: dict[str, Any]
) -> dict[str, Any]:
    """The last step could not read a file: the operation's own structured refusal."""
    return {
        "status": "read_refused",
        "path": "/srv/app/conf",
        "missing_right": "read on /srv/app/conf",
        "dbPassword": _MADE_UP_PASSWORD,
        "issues": [
            {
                "category": "permission",
                "severity": "error",
                "message": "the login may not read /srv/app/conf",
            }
        ],
        "guidance": _GUIDANCE_7623,
    }


@pytest.fixture
async def refusal_op() -> AsyncIterator[Any]:
    """Register the multi-step operation (``caution``: a service caller waits) and its target.

    The shipped Vault connector is registered already; the operation's
    handler takes no connector, so it is never called.
    """
    from datetime import UTC, datetime

    from meho_backplane.db.models import EndpointDescriptor
    from meho_backplane.db.models import Target as TargetORM
    from meho_backplane.operations import reset_dispatcher_caches
    from meho_backplane.retrieval.embedding import EMBEDDING_DIMENSION
    from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
    from meho_backplane.targets.resolver import resolve_target

    reset_dispatcher_caches()
    now = datetime.now(UTC)
    async with get_sessionmaker()() as s:
        s.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=None,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id=_REFUSAL_OP,
                source_kind="composite",
                method=None,
                path=None,
                handler_ref="tests.test_approval_result_surface._module_composite_read_refused",
                summary="Read a file in several steps.",
                description="Multi-step read whose last step is refused.",
                tags=[],
                parameter_schema={"type": "object"},
                response_schema=None,
                llm_instructions=None,
                safety_level="caution",
                requires_approval=False,
                is_enabled=True,
                embedding=[0.1] * EMBEDDING_DIMENSION,
                custom_description=None,
                custom_notes=None,
                created_at=now,
                updated_at=now,
                changes_rights=False,
            )
        )
        for tenant_id in (_TENANT_ID, _OTHER_TENANT_ID):
            s.add(
                TargetORM(
                    tenant_id=tenant_id,
                    name=_REFUSAL_TARGET,
                    aliases=[],
                    product="vault",
                    host="vault-refusal.test.invalid",
                    port=8200,
                    fqdn=None,
                    secret_ref="tenants/team-a/vault",
                    auth_model="shared_service_account",
                    vpn_required=False,
                    extras={},
                    fingerprint={"version": "1.18.0"},
                    notes="seeded by test_approval_result_surface",
                )
            )
        await s.commit()
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(s, _TENANT_ID, _REFUSAL_TARGET)
    yield target
    reset_dispatcher_caches()


async def _park_and_run_refusal(target: Any) -> tuple[uuid.UUID, OperationResult]:
    """A service caller's call waits; a person approves; MEHO runs it."""
    from meho_backplane.operations import dispatch

    parked = await dispatch(
        operator=_make_operator(),
        connector_id=_REFUSAL_CONNECTOR,
        op_id=_REFUSAL_OP,
        target=target,
        params={"path": "/srv/app/conf"},
    )
    assert parked.status == "awaiting_approval", parked
    request_id = uuid.UUID(parked.extras["approval_request_id"])
    async with get_sessionmaker()() as s:
        row = await approve_request(s, request_id, operator=_APPROVER)
        await s.commit()
    ran = await resume_dispatch_after_approval(operator=_APPROVER, request=row)
    return request_id, ran


def _assert_refusal(result: dict[str, Any]) -> None:
    """The structured refusal, with the next step, and no made-up secret."""
    assert result["status"] == "error"
    assert result["extras"]["error_code"] == "read_refused"
    assert result["extras"]["remediation"].startswith("Give the login the right 'read'")
    assert result["result"]["missing_right"] == "read on /srv/app/conf"
    assert result["result"]["issues"][0]["message"] == "the login may not read /srv/app/conf"
    text = str(result)
    assert _MADE_UP_PASSWORD not in text
    assert _MADE_UP_TOKEN not in text


async def _rest_result(request_id: uuid.UUID, *, sub: str, tenant_id: uuid.UUID) -> httpx.Response:
    key = make_rsa_keypair(f"kid-7623-{sub}")
    token = mint_token(
        key, sub=sub, tenant_role=TenantRole.READ_ONLY.value, tenant_id=str(tenant_id)
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="https://testserver"
        ) as ac:
            return await ac.get(
                f"/api/v1/approvals/{request_id}/result",
                headers={"Authorization": f"Bearer {token}"},
            )


@pytest.mark.asyncio
async def test_approved_refusal_reads_the_same_as_a_direct_call(
    refusal_op: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The one who asked reads the direct call's answer on REST and on MCP."""
    from meho_backplane.mcp.tools._call_operation_status import read_own_request_over_mcp
    from meho_backplane.operations import dispatch

    # The same call with no wait: what a caller that may run it at once gets.
    direct = await dispatch(
        operator=_APPROVER,
        connector_id=_REFUSAL_CONNECTOR,
        op_id=_REFUSAL_OP,
        target=refusal_op,
        params={"path": "/srv/app/conf"},
        _approved=True,
    )
    _assert_refusal(direct.model_dump(mode="json"))

    request_id, ran = await _park_and_run_refusal(refusal_op)
    _assert_refusal(ran.model_dump(mode="json"))

    response = await _rest_result(request_id, sub=_OWNER_SUB, tenant_id=_TENANT_ID)
    assert response.status_code == 200, response.text
    over_rest = response.json()["result"]
    _assert_refusal(over_rest)
    assert over_rest["extras"]["remediation"] == direct.extras["remediation"]
    assert over_rest["result"] == direct.result

    monkeypatch.setenv("MCP_OWN_REQUEST_STATUS", "true")
    get_settings.cache_clear()
    over_mcp = await read_own_request_over_mcp(
        _make_operator(),
        {
            "connector_id": _REFUSAL_CONNECTOR,
            "op_id": _REFUSAL_OP,
            "approval_request_id": str(request_id),
        },
    )
    _assert_refusal(over_mcp)
    assert over_mcp["extras"]["result_state"] == "failed"
    assert over_mcp["extras"]["remediation"] == direct.extras["remediation"]


@pytest.mark.asyncio
async def test_approved_refusal_audit_row_keeps_code_and_next_step(refusal_op: Any) -> None:
    """The run's audit row holds the status, the error code and the next step, no secret."""
    from structlog.testing import capture_logs

    with capture_logs() as logs:
        request_id, ran = await _park_and_run_refusal(refusal_op)
    async with get_sessionmaker()() as s:
        rows = (
            (
                await s.execute(
                    select(AuditLog).where(
                        AuditLog.method == "DISPATCH", AuditLog.id == ran.audit_id
                    )
                )
            )
            .scalars()
            .all()
        )
        every_row = (await s.execute(select(AuditLog))).scalars().all()
    assert len(rows) == 1
    run_row = rows[0]
    assert run_row.status_code == 500
    assert run_row.payload["result_status"] == "error"
    assert run_row.payload["approval_request_id"] == str(request_id)
    assert run_row.payload["error"]["error_code"] == "read_refused"
    assert run_row.payload["error"]["remediation"].startswith("Give the login the right 'read'")
    for row in every_row:
        stored = f"{row.payload} {row.raw_payload}"
        assert _MADE_UP_PASSWORD not in stored
        assert _MADE_UP_TOKEN not in stored

    failed = [entry for entry in logs if entry["event"] == "approval_run_failed"]
    assert len(failed) == 1
    assert failed[0]["approval_request_id"] == str(request_id)
    assert failed[0]["error_code"] == "read_refused"
    assert failed[0]["has_remediation"] is True
    assert failed[0]["log_level"] == "error"
    assert _MADE_UP_PASSWORD not in str(logs)
    assert _MADE_UP_TOKEN not in str(logs)


@pytest.mark.asyncio
async def test_approved_refusal_is_not_read_by_another_tenant_or_person(
    refusal_op: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second tenant with the same login name, and another person, read nothing."""
    from meho_backplane.mcp.tools._call_operation_status import read_own_request_over_mcp

    request_id, _ = await _park_and_run_refusal(refusal_op)

    other_tenant = await _rest_result(request_id, sub=_OWNER_SUB, tenant_id=_OTHER_TENANT_ID)
    assert other_tenant.status_code == 404, other_tenant.text
    other_person = await _rest_result(request_id, sub="addon:someone-else", tenant_id=_TENANT_ID)
    assert other_person.status_code == 403, other_person.text
    for response in (other_tenant, other_person):
        assert "read_refused" not in response.text
        assert "Give the login" not in response.text
        assert _MADE_UP_PASSWORD not in response.text

    monkeypatch.setenv("MCP_OWN_REQUEST_STATUS", "true")
    get_settings.cache_clear()
    arguments = {
        "connector_id": _REFUSAL_CONNECTOR,
        "op_id": _REFUSAL_OP,
        "approval_request_id": str(request_id),
    }
    for caller in (
        _make_operator(tenant_id=_OTHER_TENANT_ID),
        _make_operator(sub="addon:someone-else"),
    ):
        answer = await read_own_request_over_mcp(caller, arguments)
        assert answer["status"] == "denied"
        assert answer["extras"]["error_code"] == "approval_request_not_found"
        assert "read_refused" not in str(answer)
        assert "Give the login" not in str(answer)
