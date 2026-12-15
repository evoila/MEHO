# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Negative RBAC tests for ``/api/v1/approvals*``.

G11.2-T5 (#818) wires every approval route behind
``Depends(require_role(TenantRole.OPERATOR))``. The existing
service-layer suite (``test_approval_queue.py``) bypasses the gate by
calling
:func:`~meho_backplane.operations.approval_queue.approve_request` /
:func:`~meho_backplane.operations.approval_queue.reject_request`
directly. A refactor that drops ``_require_operator = Depends(...)``
from the router module would not surface there.

This file closes the gap by exercising every approval route through
the FastAPI :class:`~fastapi.testclient.TestClient` with a
``read_only`` JWT — the only role strictly below ``operator`` in the
v0.2 lattice. Each route asserts HTTP 403 ``insufficient_role``
(matching :func:`~meho_backplane.auth.rbac.require_role`'s
:class:`fastapi.HTTPException`).

Note on coverage shape
----------------------

Why ``read_only`` and not also ``operator``: ``operator`` is the
required minimum on this surface, so the role gate passes for both
``operator`` and ``tenant_admin``. The negative-only role is
``read_only``. The approvals surface, unlike grants, is one rank
lower in the lattice (operators *should* be able to make approval
decisions; only tenant_admin owns grants). One under-privileged
role is enough to assert the gate is wired.

Out of scope:

* Happy-path approve / reject coverage — separate task; the
  re-dispatch + audit + broadcast plumbing is exercised by the
  service-layer suite.
* Pydantic body validation — covered by the existing surface tests
  via 422 paths; this file's contract is HTTP 403 from the role gate
  alone.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from httpx import ASGITransport

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.main import app
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks

_TENANT_A = uuid.UUID("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`~meho_backplane.settings.Settings` requires."""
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
def client() -> Iterator[TestClient]:
    yield TestClient(app)


def _token(key: Any, *, role: TenantRole, sub: str = "op-test") -> str:
    return mint_token(
        key, sub=sub, tenant_role=role.value, tenant_id=str(_TENANT_A), fresh_sign_in=True
    )


# Every approval route+method gated by ``_require_operator``.
# Each entry is ``(method, path, body)``. The role gate fires before
# Pydantic body parsing, so minimal valid bodies suffice for the POST
# routes — the goal is to ensure 403 from the gate, not a 422 from
# body validation.
#
# Fixed UUID literals for path parameters. The role gate fires before
# any DB lookup, so the value need only parse as a UUID; deterministic
# literals keep ``pytest-xdist`` test-collection IDs stable across
# workers (``uuid.uuid4()`` here would re-evaluate per worker and trip
# xdist's collection-determinism check).
_APPROVAL_ID_SHOW = uuid.UUID("11111111-1111-1111-1111-111111111111")
_APPROVAL_ID_APPROVE = uuid.UUID("22222222-2222-2222-2222-222222222222")
_APPROVAL_ID_REJECT = uuid.UUID("33333333-3333-3333-3333-333333333333")
_APPROVAL_ID_DECIDE = uuid.UUID("44444444-4444-4444-4444-444444444444")

_APPROVAL_ENDPOINTS: tuple[tuple[str, str, dict[str, Any] | None], ...] = (
    ("GET", "/api/v1/approvals", None),
    ("GET", f"/api/v1/approvals/{_APPROVAL_ID_SHOW}", None),
    (
        "POST",
        f"/api/v1/approvals/{_APPROVAL_ID_APPROVE}/approve",
        {"params": {}},
    ),
    (
        "POST",
        f"/api/v1/approvals/{_APPROVAL_ID_REJECT}/reject",
        {"reason": ""},
    ),
    (
        "POST",
        f"/api/v1/approvals/{_APPROVAL_ID_DECIDE}/decide",
        {"decision": "approved"},
    ),
)


@pytest.mark.parametrize("method, path, body", _APPROVAL_ENDPOINTS)
def test_read_only_role_is_rejected_with_insufficient_role(
    client: TestClient,
    method: str,
    path: str,
    body: dict[str, Any] | None,
) -> None:
    """``read_only`` JWT → HTTP 403 ``insufficient_role`` on every approval route.

    The role one rank below ``operator``; the only role rejected on
    this surface in the v0.2 lattice. A refactor that lowers the gate
    to ``read_only`` (or drops the gate entirely) would have this case
    return 200 / 404 from a deeper layer, breaking the test.
    """
    key = make_rsa_keypair("kid-ro")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.READ_ONLY)}"}
        response = client.request(method, path, headers=headers, json=body)
    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "insufficient_role"}


# ---------------------------------------------------------------------------
# G11.7-T1 (#1401) — resume-target hardening must fail closed
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_resume_refuses_when_pinned_target_no_longer_resolves(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A soft-deleted / unresolvable resume target is refused, not executed.

    The approval row pins a concrete ``target_id``. If that target is
    soft-deleted (or revoked) between request and approval,
    ``resolve_target_by_id`` returns ``None``. The resume path must
    **fail closed** — return a structured ``denied`` result and never
    call ``dispatch`` — rather than dispatching with ``target=None``,
    which would let a typed handler that derives its connection from
    ``connector_id`` / ``params`` execute the approved privileged write
    outside the original target scope (G11.7-T1 #1401, B1).
    """
    from meho_backplane.api.v1 import approvals as approvals_module

    target_id = uuid.uuid4()
    operator = Operator(
        sub="op-resume-test",
        name="Resume Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    # A real approved row: the refusal takes the one-resumer claim and
    # stores the refusal on it, so a stand-in object is not enough.
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
    from meho_backplane.operations._validate import compute_params_hash
    from tests._run_after_approval_helpers import with_asker_record

    asker = Operator(
        sub="svc-parker",
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
    )
    request_id = uuid.uuid4()
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            ApprovalRequest(
                id=request_id,
                tenant_id=_TENANT_A,
                run_id=None,
                principal_sub=asker.sub,
                op_id="vault.kv.put",
                connector_id="vault-1.x",
                target_id=target_id,
                params_hash=compute_params_hash({"path": "secret/x", "value": "s3cr3t"}),
                params=None,
                # A request on a target records the hash of that target.
                target_hash="a" * 64,
                proposed_effect=with_asker_record(
                    {
                        "op_id": "vault.kv.put",
                        "connector_id": "vault-1.x",
                        "call_target": {"fqdn": None},
                    },
                    asker,
                ),
                status=ApprovalRequestStatus.APPROVED.value,
            )
        )
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, request_id)
    assert request is not None

    # The pinned target no longer resolves (soft-deleted between request
    # and approval). The resume helper (now in the service layer) imports
    # ``resolve_target_by_id`` lazily from ``targets.resolver``, so patch
    # it at its source module.
    import meho_backplane.targets.resolver as resolver_module

    async def _resolve_none(*_a: object, **_kw: object) -> None:
        return None

    monkeypatch.setattr(resolver_module, "resolve_target_by_id", _resolve_none)

    # Spy on dispatch — it must NOT be reached on the fail-closed path.
    dispatch_calls: list[dict[str, Any]] = []

    async def _dispatch_spy(**kwargs: Any) -> Any:
        dispatch_calls.append(kwargs)
        raise AssertionError("dispatch must not run when the pinned target is unresolvable")

    import meho_backplane.operations.dispatcher as dispatcher_module

    monkeypatch.setattr(dispatcher_module, "dispatch", _dispatch_spy)

    result = await approvals_module._resume_dispatch_after_approval(
        operator=operator,
        request=request,
        params={"path": "secret/x", "value": "s3cr3t"},
    )

    assert dispatch_calls == [], "dispatch was called despite an unresolvable target"
    assert result.status == "denied", result
    assert result.op_id == "vault.kv.put"
    assert result.extras["error_code"] == "target_gone_since_approval"
    assert str(target_id) in (result.error or "")


@pytest.mark.asyncio
async def test_resume_dispatches_when_no_target_was_pinned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A tenant-wide op (``target_id IS NULL``) still re-dispatches normally.

    The fail-closed branch must fire only when a concrete ``target_id``
    was pinned at request time. An approval whose request had no target
    (tenant-wide op) must reach ``dispatch`` with ``target=None`` as
    before — the hardening must not regress that path.

    The request is a **real committed row** (not a stand-in) so the
    exactly-one-resumer claim (#2293, a conditional UPDATE by id) can be
    won before the dispatch — a bare in-memory namespace would match zero
    rows and short-circuit as ``already_resumed``.
    """
    from meho_backplane.api.v1 import approvals as approvals_module
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations._validate import compute_params_hash
    from meho_backplane.operations.approval_queue import create_pending_request

    operator = Operator(
        sub="op-resume-test",
        name="Resume Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    params = {"k": "v"}
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=operator,
            connector_id="some-1.x",
            op_id="some.tenant_wide.op",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
        )
        await session.commit()

    # The resume path runs only after the decision committed ``approved``.
    # ``claim_resume`` (F12 / #274) now latches only an approved row, so flip
    # the committed row to approved before resuming — the same ordering the
    # real ``/approve`` → resume flow produces.
    from datetime import UTC, datetime

    from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus

    async with get_sessionmaker()() as session:
        row = await session.get(ApprovalRequest, request.id)
        assert row is not None
        row.status = ApprovalRequestStatus.APPROVED.value
        row.decided_at = datetime.now(UTC)
        await session.commit()

    seen: dict[str, Any] = {}

    async def _dispatch_spy(**kwargs: Any) -> Any:
        seen.update(kwargs)
        return SimpleNamespace(status="ok", op_id=kwargs["op_id"], result={}, error=None)

    import meho_backplane.operations.dispatcher as dispatcher_module

    monkeypatch.setattr(dispatcher_module, "dispatch", _dispatch_spy)

    result = await approvals_module._resume_dispatch_after_approval(
        operator=operator,
        request=request,
        params=params,
    )

    assert result.status == "ok"
    assert seen["target"] is None
    assert seen["_approved"] is True


# ---------------------------------------------------------------------------
# The self_approval_forbidden REST detail says who may approve and where.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path_suffix, body",
    [
        ("approve", {"params": {}}),
        ("decide", {"decision": "approved"}),
    ],
)
def test_self_approval_forbidden_detail_names_who_may_approve(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    path_suffix: str,
    body: dict[str, Any],
) -> None:
    """403 ``self_approval_forbidden`` detail says who may approve and where to ask.

    Both the ``/approve`` and the operator-decision ``/decide`` route map
    :class:`SelfApprovalForbiddenError` to 403. The wire ``detail`` keeps
    the machine-readable ``self_approval_forbidden`` token prefix, names
    the roles that may approve and the Approvals page, and names no
    setting and no other way to approve the change.
    """
    from meho_backplane.api.v1 import approvals as approvals_module
    from meho_backplane.operations.approval_queue import (
        SelfApprovalForbiddenError,
        approve_rule_refusal,
    )
    from meho_backplane.policy.approvals_part import Stricter

    request_id = uuid.UUID("55555555-5555-5555-5555-555555555555")

    async def _raise_self_approval(*_a: object, **_kw: object) -> None:
        raise SelfApprovalForbiddenError(
            request_id,
            principal_sub="op-test",
            reason_text=approve_rule_refusal(
                "destructive", "own", Stricter(), "approve:operator_up_to_dangerous"
            ),
            behind=False,
        )

    # Both routes call the module-level ``approve_request``; patch it to
    # raise before any DB row is touched.
    monkeypatch.setattr(approvals_module, "approve_request", _raise_self_approval)

    key = make_rsa_keypair("kid-op")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        response = client.post(
            f"/api/v1/approvals/{request_id}/{path_suffix}",
            headers=headers,
            json=body,
        )

    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail.startswith("self_approval_forbidden"), detail
    assert "Only an Admin or a Platform Admin may approve it." in detail, detail
    assert "Approvals page" in detail, detail
    for word in ("APPROVAL_ALLOW_SELF_APPROVAL", "agent-requester", "break-glass", "re-park"):
        assert word.lower() not in detail.lower(), detail


# ---------------------------------------------------------------------------
# #3079 — async governed dispatch: approve with `async: true` returns 202 +
# the durable run handle instead of blocking for the resumed op.
# ---------------------------------------------------------------------------


class _FakeRunService:
    """Records approval-resume submits, returns a fixed handle (no task launch)."""

    def __init__(self, run_id: uuid.UUID) -> None:
        self.run_id = run_id
        self.resumed: list[uuid.UUID] = []

    async def submit_approval_resume(
        self, operator: Any, request: Any, *, params: Any
    ) -> uuid.UUID:
        self.resumed.append(request.id)
        return self.run_id


@pytest.mark.asyncio
async def test_approve_async_returns_202_and_run_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`POST /approve` with `async: true` records the decision, returns 202 + handle.

    Driven over an httpx ``ASGITransport`` so the seed + request share one
    event loop. The background substrate is faked (the value under test is
    the route wiring: decision committed synchronously, resume handed off,
    202 + `{run_id, status: pending, async: true}` returned) — mirrors the
    async `/call` route test for the same contract.
    """
    from meho_backplane.api.v1 import approvals as approvals_module
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations._validate import compute_params_hash
    from meho_backplane.operations.approval_queue import create_pending_request

    params = {"disk_gb": 40}
    requester = Operator(
        sub="op-requester",
        name="Requester",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=requester,
            connector_id="vmware-rest-9.0",
            op_id="vm.create",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            proposed_effect={"safety_level": "caution", "registered_level": "caution"},
        )
        await session.commit()
        request_id = request.id

    fixed = uuid.uuid4()
    fake = _FakeRunService(fixed)
    monkeypatch.setattr(approvals_module, "get_operation_run_service", lambda: fake)

    key = make_rsa_keypair("kid-approve-async")
    # A different principal approves (self-approval is forbidden by default).
    headers = {
        "Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR, sub='op-approver')}"
    }

    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://testserver",
        ) as ac:
            response = await ac.post(
                f"/api/v1/approvals/{request_id}/approve",
                json={"params": params, "async": True},
                headers=headers,
            )

    assert response.status_code == 202, response.text
    assert response.json() == {"run_id": str(fixed), "status": "pending", "async": True}
    # The decision was handed to the background substrate for this request.
    assert fake.resumed == [request_id]


async def _park_for_decide() -> uuid.UUID:
    """Park one request from another person; return its id."""
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations._validate import compute_params_hash
    from meho_backplane.operations.approval_queue import create_pending_request

    params = {"disk_gb": 40}
    requester = Operator(
        sub="op-requester",
        name="Requester",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=requester,
            connector_id="vmware-rest-9.0",
            op_id="vm.create",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            proposed_effect={"safety_level": "caution", "registered_level": "caution"},
        )
        await session.commit()
        return request.id


async def _post_decide(request_id: uuid.UUID, body: dict[str, Any]) -> httpx.Response:
    key = make_rsa_keypair("kid-decide-async")
    headers = {
        "Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR, sub='op-approver')}"
    }
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://testserver",
        ) as ac:
            return await ac.post(
                f"/api/v1/approvals/{request_id}/decide", json=body, headers=headers
            )


@pytest.mark.asyncio
async def test_decide_async_approve_returns_202_and_run_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`POST /decide` with `async: true` saves the approval and answers 202 at once (#5110)."""
    from meho_backplane.api.v1 import approvals as approvals_module

    request_id = await _park_for_decide()
    fixed = uuid.uuid4()
    fake = _FakeRunService(fixed)
    monkeypatch.setattr(approvals_module, "get_operation_run_service", lambda: fake)

    response = await _post_decide(request_id, {"decision": "approved", "async": True})

    assert response.status_code == 202, response.text
    body = response.json()
    assert body["run_id"] == str(fixed)
    assert body["status"] == "pending"
    assert body["async"] is True
    assert body["approval_request_id"] == str(request_id)
    assert body["decision"] == "approved"
    assert body["decided_by"] == "op-approver"
    assert body["self_approved"] is False
    assert body["approval_rule"]
    assert "dispatch_status" not in body
    # The run was handed to the background, once, for this request.
    assert fake.resumed == [request_id]


@pytest.mark.asyncio
async def test_decide_async_reject_answers_as_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rejection ignores `async`: 200, nothing runs."""
    from meho_backplane.api.v1 import approvals as approvals_module

    request_id = await _park_for_decide()
    fake = _FakeRunService(uuid.uuid4())
    monkeypatch.setattr(approvals_module, "get_operation_run_service", lambda: fake)

    response = await _post_decide(request_id, {"decision": "rejected", "async": True})

    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "rejected"
    assert response.json()["dispatch_status"] is None
    assert fake.resumed == []


@pytest.mark.asyncio
async def test_decide_without_async_runs_inline_as_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without `async`, `/decide` runs the operation before it answers (200)."""
    from meho_backplane.api.v1 import approvals as approvals_module

    request_id = await _park_for_decide()
    fake = _FakeRunService(uuid.uuid4())
    monkeypatch.setattr(approvals_module, "get_operation_run_service", lambda: fake)
    inline = SimpleNamespace(
        status="ok", op_id="vm.create", result={"vm": "vm-1"}, error=None, extras={}
    )

    async def _resume(**_: object) -> SimpleNamespace:
        return inline

    monkeypatch.setattr(approvals_module, "_resume_dispatch_after_approval", _resume)

    response = await _post_decide(request_id, {"decision": "approved"})

    assert response.status_code == 200, response.text
    assert response.json()["dispatch_status"] == "ok"
    assert fake.resumed == []


# ---------------------------------------------------------------------------
# #3243 — approve-only capability: approvals-plane access decoupled from
# dispatch. A ``read_only`` + ``approver=true`` principal is admitted to the
# approvals plane, denied ``call_operation``, and — crucially — cannot read
# the result of a request it did not park (#3209's principal-scoped read is
# untouched).
# ---------------------------------------------------------------------------


def _approve_only_token(key: Any, *, sub: str = "approve-only") -> str:
    """Mint a dedicated approver: ``read_only`` role + the ``approver`` flag."""
    return mint_token(
        key,
        sub=sub,
        tenant_role=TenantRole.READ_ONLY.value,
        tenant_id=str(_TENANT_A),
        approver=True,
        fresh_sign_in=True,
    )


@pytest.mark.asyncio
async def test_the_approver_claim_does_not_open_the_approvals_list() -> None:
    """A ``read_only`` token with the ``approver`` claim is refused.

    MEHO does not read the ``approver`` claim, so the login reads like a
    Reader: 403 ``insufficient_role``.
    """
    key = make_rsa_keypair("kid-appr-list")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://testserver",
        ) as ac:
            response = await ac.get(
                "/api/v1/approvals",
                headers={"Authorization": f"Bearer {_approve_only_token(key)}"},
            )
    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "insufficient_role"}


def test_approve_only_principal_denied_call_operation_dispatch(client: TestClient) -> None:
    """The decoupling contract, end-to-end: the approver cannot dispatch.

    ``POST /api/v1/operations/call`` needs the ``operator`` role, so a
    ``read_only`` + ``approver`` token is refused 403 ``insufficient_role``
    — the orthogonal capability never leaks into the dispatch gate (#3243). A
    valid body is sent so the role gate, not body validation, owns the 403.
    The operation is not registered here, so the answer is the plain one.
    """
    key = make_rsa_keypair("kid-appr-dispatch")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        response = client.post(
            "/api/v1/operations/call",
            json={"connector_id": "vault-1.x", "op_id": "vault.kv.put"},
            headers={"Authorization": f"Bearer {_approve_only_token(key)}"},
        )
    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "insufficient_role"}


@pytest.mark.asyncio
async def test_approve_only_principal_cannot_read_result_it_did_not_park() -> None:
    """An approver is not the request owner, so it cannot read the result.

    #3209's ``GET /{id}/result`` is principal-scoped on ``principal_sub``
    (the party that parked the op), independent of role/approver. An
    approve-only principal deciding a request it did not park must NOT gain
    result-read rights through #3243 — it gets 403 ``not_request_owner``.
    """
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations._validate import compute_params_hash
    from meho_backplane.operations.approval_queue import create_pending_request

    owner = Operator(
        sub="agent-requester",
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_A,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
    )
    params = {"k": "v"}
    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=owner,
            connector_id="some-1.x",
            op_id="some.op",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
        )
        await session.commit()
        request_id = request.id

    key = make_rsa_keypair("kid-appr-result")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://testserver",
        ) as ac:
            response = await ac.get(
                f"/api/v1/approvals/{request_id}/result",
                headers={"Authorization": f"Bearer {_approve_only_token(key)}"},
            )
    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "not_request_owner"}


# ---------------------------------------------------------------------------
# #3353 — reviewer context on the single-request view (meho approvals show)
# ---------------------------------------------------------------------------


def test_show_returns_reviewer_context(client: TestClient) -> None:
    """GET /{id} carries the resolved reviewer context (#3353).

    Parity with the console modal: the CLI ``meho approvals show`` reads
    ``reviewer_context`` off this view, resolved by the shared
    :func:`~meho_backplane.operations.approval_context.resolve_reviewer_context`
    the modal renders too. The resolved target name + product/version and
    the concrete subject of the path-variable op replace the bare GUID /
    unresolved ``{vm}``; no raw param value is exposed.
    """
    import asyncio

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import (
        ApprovalRequest,
        ApprovalRequestStatus,
        Target,
    )

    target_id = uuid.uuid4()
    request_id = uuid.uuid4()
    session_id = uuid.uuid4()
    op_id = "POST:/vcenter/vm/{vm}/power?action=start"

    async def _seed() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                Target(
                    id=target_id,
                    tenant_id=_TENANT_A,
                    name="lab-vcenter",
                    product="vmware",
                    version="9.0",
                    host="vcenter.lab.example",
                )
            )
            session.add(
                ApprovalRequest(
                    id=request_id,
                    tenant_id=_TENANT_A,
                    run_id=None,
                    principal_sub="svc-blueprint",
                    op_id=op_id,
                    connector_id="vmware-rest-9.0",
                    target_id=target_id,
                    params_hash="0" * 64,
                    params={"vm": "vm-1042", "name": "web-01", "password": "hunter2"},
                    proposed_effect={"op_id": op_id, "connector_id": "vmware-rest-9.0"},
                    status=ApprovalRequestStatus.PENDING.value,
                    work_ref="gh:evoila/meho#42",
                    agent_session_id=session_id,
                )
            )

    asyncio.run(_seed())

    key = make_rsa_keypair("kid-op")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        response = client.get(f"/api/v1/approvals/{request_id}", headers=headers)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["work_ref"] == "gh:evoila/meho#42"
    assert body["agent_session_id"] == str(session_id)
    rc = body["reviewer_context"]
    assert rc is not None
    assert rc["target_name"] == "lab-vcenter"
    assert rc["target_product"] == "vmware"
    assert rc["target_version"] == "9.0"
    assert rc["subject"] == "web-01 (vm-1042)"
    # Secret hygiene: the secret param never rides the view anywhere.
    assert "hunter2" not in response.text


# ---------------------------------------------------------------------------
# the approval DECISION verbs are human-only on every
# transport. An agent principal is minted ``tenant_admin`` with the REST
# audience, so it clears ``require_approvals_access``; the human-only guard
# must still refuse it (approve / reject / decide), while a human operator
# passes and the read routes stay open to a service principal (the
# meho-automation approval bridge lists the queue with a service token).
# ---------------------------------------------------------------------------

# RUNNER is refused earlier on the wire (401 missing_runner_id, and the
# runner path-cage in middleware) so it never reaches this guard over REST;
# the RUNNER kind is covered at the service layer in test_approval_queue.py.
_MACHINE_KINDS: tuple[str, ...] = ("agent", "service")

_DECISION_ENDPOINTS: tuple[tuple[str, str, dict[str, Any]], ...] = (
    ("POST", f"/api/v1/approvals/{_APPROVAL_ID_APPROVE}/approve", {"params": {}}),
    ("POST", f"/api/v1/approvals/{_APPROVAL_ID_REJECT}/reject", {"reason": ""}),
    ("POST", f"/api/v1/approvals/{_APPROVAL_ID_DECIDE}/decide", {"decision": "approved"}),
)


def _machine_admin_token(key: Any, *, kind: str, sub: str = "machine-admin") -> str:
    """Mint a machine principal at ``tenant_admin`` — how agents are minted (#289)."""
    return mint_token(
        key,
        sub=sub,
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_A),
        principal_kind=kind,
    )


@pytest.mark.parametrize("kind", _MACHINE_KINDS)
@pytest.mark.parametrize("method, path, body", _DECISION_ENDPOINTS)
def test_machine_principal_denied_on_decision_routes(
    client: TestClient,
    method: str,
    path: str,
    body: dict[str, Any],
    kind: str,
) -> None:
    """A machine ``tenant_admin`` token → 403 ``human_principal_required``.

    The realistic exploit token: an agent/service/runner minted
    ``tenant_admin`` (so it clears ``require_approvals_access``). The
    transport-independent human-principal guard refuses it on every
    decision verb, with a remediation naming the human path.
    """
    key = make_rsa_keypair(f"kid-machine-{kind}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_machine_admin_token(key, kind=kind)}"}
        response = client.request(method, path, headers=headers, json=body)
    assert response.status_code == 403, response.text
    assert response.json()["detail"].startswith("human_principal_required"), response.text


@pytest.mark.parametrize("method, path, body", _DECISION_ENDPOINTS)
def test_human_admin_passes_kind_gate_on_decision_routes(
    client: TestClient,
    method: str,
    path: str,
    body: dict[str, Any],
) -> None:
    """A human ``tenant_admin`` clears the kind gate — reaches the 404 path.

    Proves the guard admits humans: a machine token 403s at the gate, a
    human token gets past it to the deeper not-found handler (the request
    id does not exist), so the response is 404, not the gate's 403.
    """
    key = make_rsa_keypair("kid-human-admin")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.TENANT_ADMIN)}"}
        response = client.request(method, path, headers=headers, json=body)
    assert response.status_code == 404, response.text
    assert response.json() == {"detail": "approval_request_not_found"}


@pytest.mark.parametrize("method, path, body", _DECISION_ENDPOINTS)
def test_the_approver_claim_does_not_open_the_decision_routes(
    client: TestClient,
    method: str,
    path: str,
    body: dict[str, Any],
) -> None:
    """A person with ``read_only`` and the ``approver`` claim is refused (403).

    MEHO does not read the ``approver`` claim, so the login reads like a
    Reader and never reaches the request lookup.
    """
    key = make_rsa_keypair("kid-human-approver")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_approve_only_token(key)}"}
        response = client.request(method, path, headers=headers, json=body)
    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "insufficient_role"}


@pytest.mark.asyncio
async def test_service_principal_can_still_list_approvals() -> None:
    """The read plane stays open to a service token (meho-automation bridge, #289).

    ``list`` is gated by ``require_approvals_access`` alone (no human-kind
    gate), so a service principal at ``tenant_admin`` still reads the queue —
    the approval-bridge use case the ticket calls out. 200 + the empty
    tenant queue.
    """
    key = make_rsa_keypair("kid-service-list")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app),
            base_url="https://testserver",
        ) as ac:
            response = await ac.get(
                "/api/v1/approvals",
                headers={"Authorization": f"Bearer {_machine_admin_token(key, kind='service')}"},
            )
    assert response.status_code == 200, response.text
    assert response.json() == []


# ---------------------------------------------------------------------------
# #3692 — delegated-decision reason trailers: a reason that names who
# instructed the approver must also carry the instruction and refs; the
# block is stored on the decision audit row and shown on GET /{id}.
# ---------------------------------------------------------------------------

_DELEGATED_OK = (
    "Ran the cleanup in the change window.\n"
    "\n"
    "Instructed-by: lead@example.com\n"
    'Instruction: "please reject this one, wrong cluster"\n'
    "Refs: #12, CHG-9"
)
_DELEGATED_NO_REFS = 'Ran the cleanup.\n\nInstructed-by: lead@example.com\nInstruction: "go ahead"'


def _seed_pending_request() -> uuid.UUID:
    """Insert one pending request parked by another principal; return its id."""
    import asyncio

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
    from meho_backplane.operations._validate import compute_params_hash

    request_id = uuid.uuid4()

    async def _seed() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                ApprovalRequest(
                    id=request_id,
                    tenant_id=_TENANT_A,
                    run_id=None,
                    principal_sub="svc-parker",
                    op_id="vault.kv.put",
                    connector_id="vault-1.x",
                    target_id=None,
                    params_hash=compute_params_hash({}),
                    params={},
                    proposed_effect={
                        "op_id": "vault.kv.put",
                        "connector_id": "vault-1.x",
                        "safety_level": "caution",
                        "registered_level": "caution",
                    },
                    status=ApprovalRequestStatus.PENDING.value,
                )
            )

    asyncio.run(_seed())
    return request_id


def _request_status(request_id: uuid.UUID) -> str:
    import asyncio

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import ApprovalRequest

    async def _load() -> str:
        async with get_sessionmaker()() as session:
            row = await session.get(ApprovalRequest, request_id)
            assert row is not None
            return row.status

    return asyncio.run(_load())


@pytest.mark.parametrize(
    ("path_suffix", "extra_body"),
    [
        ("approve", {"params": {}}),
        ("reject", {}),
        ("decide", {"decision": "approved"}),
    ],
)
def test_delegated_reason_missing_refs_returns_422(
    client: TestClient, path_suffix: str, extra_body: dict[str, Any]
) -> None:
    """An ``Instructed-by:`` reason without ``Refs:`` is refused with 422.

    Every REST decision route funnels into the service chokepoint, so the
    refusal is the same on ``/approve``, ``/reject`` and ``/decide``, and
    the row stays pending (nothing was recorded half-way).
    """
    request_id = _seed_pending_request()
    key = make_rsa_keypair("kid-op")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        response = client.post(
            f"/api/v1/approvals/{request_id}/{path_suffix}",
            headers=headers,
            json={**extra_body, "reason": _DELEGATED_NO_REFS},
        )

    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert detail.startswith("delegated_reason_invalid"), detail
    assert "Refs" in detail, detail
    assert _request_status(request_id) == "pending"


@pytest.mark.parametrize(
    ("path_suffix", "extra_body"),
    [
        ("approve", {"params": {}}),
        ("reject", {}),
        ("decide", {"decision": "approved"}),
    ],
)
def test_over_length_reason_returns_422(
    client: TestClient, path_suffix: str, extra_body: dict[str, Any]
) -> None:
    """A reason over the shared 2000-character bound is a 422 on every body."""
    from meho_backplane.operations.approval_queue import MAX_REASON_LENGTH

    key = make_rsa_keypair("kid-op")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        response = client.post(
            f"/api/v1/approvals/{uuid.uuid4()}/{path_suffix}",
            headers=headers,
            json={**extra_body, "reason": "x" * (MAX_REASON_LENGTH + 1)},
        )

    assert response.status_code == 422, response.text
    assert "reason" in response.text


def test_delegated_reject_is_shown_on_get(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A valid delegated reject lands, and GET /{id} shows the delegation."""
    monkeypatch.setenv("YOLO_MODE", "true")
    monkeypatch.setenv("YOLO_MODE_ROBOT_SUB", "robot-sub")
    get_settings.cache_clear()
    request_id = _seed_pending_request()
    key = make_rsa_keypair("kid-op")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        decided = client.post(
            f"/api/v1/approvals/{request_id}/reject",
            headers=headers,
            json={"reason": _DELEGATED_OK},
        )
        shown = client.get(f"/api/v1/approvals/{request_id}", headers=headers)
        listed = client.get("/api/v1/approvals?status=rejected", headers=headers)

    assert decided.status_code == 200, decided.text
    assert shown.status_code == 200, shown.text
    assert shown.json()["delegation"] == {
        "instructed_by": "lead@example.com",
        "instruction": "please reject this one, wrong cluster",
        "refs": ["#12", "CHG-9"],
    }
    # The list view stays lean: the block is single-request only.
    assert all(item["delegation"] is None for item in listed.json())


@pytest.mark.parametrize(
    ("path_suffix", "extra_body"),
    [
        ("approve", {"params": {}}),
        ("reject", {}),
        ("decide", {"decision": "approved"}),
        ("decide", {"decision": "rejected"}),
    ],
)
def test_delegated_decision_on_production_returns_403(
    client: TestClient, path_suffix: str, extra_body: dict[str, Any]
) -> None:
    """#3693: setting off, a valid delegated decision is a 403 on every route.

    The ``/reject`` case pins its own error arm: without it the typed error
    escapes the ladder and the route answers 500. A request header that
    claims a lab environment changes nothing; only the boot setting does.
    """
    request_id = _seed_pending_request()
    key = make_rsa_keypair("kid-op")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {
            "Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}",
            "X-Meho-Environment": "lab",
        }
        response = client.post(
            f"/api/v1/approvals/{request_id}/{path_suffix}",
            headers=headers,
            json={**extra_body, "reason": _DELEGATED_OK},
        )

    assert response.status_code == 403, response.text
    detail = response.json()["detail"]
    assert detail.startswith("delegated_decision_forbidden:"), detail
    assert "YOLO_MODE" in detail, detail
    assert _request_status(request_id) == "pending"


def test_ordinary_decision_has_no_delegation_on_get(client: TestClient) -> None:
    """A plain reason leaves ``delegation`` null on the read view."""
    request_id = _seed_pending_request()
    key = make_rsa_keypair("kid-op")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        decided = client.post(
            f"/api/v1/approvals/{request_id}/reject",
            headers=headers,
            json={"reason": "wrong cluster"},
        )
        shown = client.get(f"/api/v1/approvals/{request_id}", headers=headers)

    assert decided.status_code == 200, decided.text
    assert shown.json()["delegation"] is None


# ---------------------------------------------------------------------------
# #5129 — `status=all` lists every state; no `status` still means pending
# only; `limit` / `offset` page through the newest-first list.
# ---------------------------------------------------------------------------


def _seed_requests_in_every_state(tenant_id: uuid.UUID) -> dict[str, uuid.UUID]:
    """Insert one request per state in *tenant_id*, oldest first; return ids by state."""
    import asyncio
    from datetime import UTC, datetime, timedelta

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
    from meho_backplane.operations._validate import compute_params_hash

    states = [s.value for s in ApprovalRequestStatus]
    ids = {state: uuid.uuid4() for state in states}
    base = datetime.now(UTC)

    async def _seed() -> None:
        async with get_sessionmaker()() as session, session.begin():
            for i, state in enumerate(states):
                session.add(
                    ApprovalRequest(
                        id=ids[state],
                        tenant_id=tenant_id,
                        run_id=None,
                        principal_sub="svc-parker",
                        op_id="vault.kv.put",
                        connector_id="vault-1.x",
                        target_id=None,
                        params_hash=compute_params_hash({}),
                        params={},
                        proposed_effect={"op_id": "vault.kv.put", "connector_id": "vault-1.x"},
                        status=state,
                        created_at=base + timedelta(seconds=i),
                    )
                )

    asyncio.run(_seed())
    return ids


def _list_ids(client: TestClient, tenant_id: uuid.UUID, query: str) -> list[str]:
    key = make_rsa_keypair("kid-op-list")
    token = mint_token(
        key, sub="op-test", tenant_role=TenantRole.OPERATOR.value, tenant_id=str(tenant_id)
    )
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        response = client.get(
            f"/api/v1/approvals{query}", headers={"Authorization": f"Bearer {token}"}
        )
    assert response.status_code == 200, response.text
    return [item["id"] for item in response.json()]


def test_list_without_status_returns_pending_only(client: TestClient) -> None:
    """No ``status`` keeps the documented default: waiting requests only."""
    tenant_id = uuid.uuid4()
    ids = _seed_requests_in_every_state(tenant_id)

    assert _list_ids(client, tenant_id, "") == [str(ids["pending"])]


def test_list_status_all_returns_every_state_newest_first(client: TestClient) -> None:
    """``status=all`` drops the state filter, like ``meho_approvals_list``."""
    tenant_id = uuid.uuid4()
    ids = _seed_requests_in_every_state(tenant_id)

    newest_first = [str(i) for i in reversed(list(ids.values()))]
    assert _list_ids(client, tenant_id, "?status=all") == newest_first


def test_list_limit_and_offset_page_the_result(client: TestClient) -> None:
    """``limit`` / ``offset`` pick a window of the newest-first list."""
    tenant_id = uuid.uuid4()
    ids = _seed_requests_in_every_state(tenant_id)

    newest_first = [str(i) for i in reversed(list(ids.values()))]
    assert _list_ids(client, tenant_id, "?status=all&limit=2&offset=1") == newest_first[1:3]


def test_list_order_oldest_returns_oldest_first(client: TestClient) -> None:
    """``order=oldest`` lists ``created_at ASC`` (#3596); paging follows it."""
    tenant_id = uuid.uuid4()
    ids = _seed_requests_in_every_state(tenant_id)

    oldest_first = [str(i) for i in ids.values()]
    assert _list_ids(client, tenant_id, "?status=all&order=oldest") == oldest_first
    clear_jwks_cache()  # ``_list_ids`` mints a fresh key per call.
    page = _list_ids(client, tenant_id, "?status=all&order=oldest&limit=2&offset=1")
    assert page == oldest_first[1:3]


def test_list_without_order_is_newest_first_like_order_newest(client: TestClient) -> None:
    """Omitting ``order`` keeps the newest-first default (back-compat, #3596)."""
    tenant_id = uuid.uuid4()
    ids = _seed_requests_in_every_state(tenant_id)

    newest_first = [str(i) for i in reversed(list(ids.values()))]
    assert _list_ids(client, tenant_id, "?status=all") == newest_first
    clear_jwks_cache()  # ``_list_ids`` mints a fresh key per call.
    assert _list_ids(client, tenant_id, "?status=all&order=newest") == newest_first


@pytest.mark.parametrize(
    "query", ["?status=bogus", "?limit=0", "?limit=501", "?offset=-1", "?order=random"]
)
def test_list_rejects_bad_query_values(client: TestClient, query: str) -> None:
    """Unknown states and out-of-range paging values are a 422."""
    key = make_rsa_keypair("kid-op-list-bad")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        response = client.get(f"/api/v1/approvals{query}", headers=headers)
    assert response.status_code == 422, response.text


def test_a_card_stored_with_a_profile_refusal_shows_no_profile_name(client: TestClient) -> None:
    """A ``targets.probe`` card in the older format: its refusal text named the profile.

    The card names the MCP profile of the session that asked in
    ``requester_reason``. Every reader gets one fixed text instead, which
    names no profile, also over REST.
    """
    import asyncio

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import ApprovalRequest, ApprovalRequestStatus
    from meho_backplane.operations._validate import compute_params_hash

    request_id = uuid.uuid4()
    refusal = (
        "policy_denied: targets.probe on probe-box: the connector of the target is not "
        "in your 'fence-secret-team' profile"
    )

    async def _seed() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                ApprovalRequest(
                    id=request_id,
                    tenant_id=_TENANT_A,
                    run_id=None,
                    principal_sub="svc-parker",
                    op_id="targets.probe",
                    connector_id="targets-registry",
                    target_id=None,
                    params_hash=compute_params_hash({"name": "probe-box"}),
                    params={"name": "probe-box"},
                    proposed_effect={
                        "op_id": "targets.probe",
                        "connector_id": "targets-registry",
                        "safety_level": "caution",
                        "registered_level": "caution",
                        "permission_preflight": {
                            "requester": {
                                "sub": "svc-parker",
                                "principal_kind": "service",
                                "client_id": None,
                                "tenant_role": "operator",
                                "act": None,
                            },
                            "requester_denied": True,
                            "requester_reason": refusal,
                        },
                    },
                    status=ApprovalRequestStatus.PENDING.value,
                )
            )

    asyncio.run(_seed())
    key = make_rsa_keypair("kid-op")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        headers = {"Authorization": f"Bearer {_token(key, role=TenantRole.OPERATOR)}"}
        shown = client.get(f"/api/v1/approvals/{request_id}", headers=headers)

    assert shown.status_code == 200, shown.text
    preflight = shown.json()["proposed_effect"]["permission_preflight"]
    assert preflight["requester_denied"] is True
    assert preflight["requester_reason"] == (
        "the MCP profile of the session that asked does not allow it"
    )
    assert "fence-secret-team" not in shown.text
