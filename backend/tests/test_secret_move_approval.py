# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Approval-gating refinement for ``secret.move`` — G0.22-T3 (#1579).

#1577 established the *mechanism* (the synthetic ``secret-broker-1.x``
op, ``requires_approval=True`` + ``safety_level="dangerous"``, the
``SecretEndpoint`` adapter protocol) and proved the basic change-class
gate: an unapproved move parks at ``awaiting_approval`` and the handler
never runs. This module proves the *refinement* this task adds:

* **Ref-only ``proposed_effect``** — the parked
  :class:`~meho_backplane.db.models.ApprovalRequest` carries a
  human-readable summary naming the source / sink as parsed
  ``{kind, ref}`` references, with **no secret substring** anywhere on
  the row (``proposed_effect`` *or* ``params``). The preview builder
  (:func:`~meho_backplane.connectors.secret.move_preview.build_secret_move_preview`)
  is what populates it.
* **No execution on the park path** — the source ``read_secret`` and the
  sink ``write_secret`` are never called for an unapproved move (spied
  call counts stay 0).
* **No secret in the stored audit rows** — the rows the park writes
  carry no value substring.
* **Time-boxed scope** — an AGENT principal holding an
  ``op_pattern="secret.*"`` / ``verdict="auto-execute"`` grant whose
  ``expires_at`` is in the past waits for a person (the move never
  executes); a *live* ``auto-execute`` grant is capped at
  ``needs-approval`` (the ceiling for a ``dangerous`` op caps an agent at
  park — it can never auto-execute a credential move). A parked row
  swept to ``EXPIRED`` by ``expire_stale_requests`` is no longer decidable
  (``/decide`` → HTTP 409) and the stores stay un-touched.
* **Exactly-once on approval** — a four-eyes ``/decide`` re-dispatches
  the parked move, ``write_secret`` fires exactly once, and a second
  ``/decide`` on the same id returns HTTP 409 without a second write.

The grant / expiry / re-dispatch machinery is reused verbatim from the
existing approval-queue substrate — this task adds no parallel mechanism.

Test isolation mirrors ``test_connectors_secret_broker.py``: the
operator-scoped Vault client is built through the single ``_build_client``
seam that ``install_fake_client`` monkeypatches to a controllable
``_FakeKVv2`` (no real HTTP), and the autouse ``_default_database_url``
conftest fixture migrates the SQLite DB to head. The two HTTP-level
``/decide`` tests drive the real FastAPI app via ``TestClient`` with a
minted operator JWT (mirroring ``test_api_v1_approvals.py``).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock

import hvac
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.connectors.secret.endpoints import (
    SecretEndpoint,
    SecretMaterial,
)
from meho_backplane.connectors.secret.move_preview import build_secret_move_preview
from meho_backplane.connectors.secret.ops import register_secret_broker_operations
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    ApprovalRequest,
    ApprovalRequestStatus,
    AuditLog,
    PermissionVerdict,
)
from meho_backplane.main import app
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._preview import PreviewContext
from meho_backplane.operations._validate import compute_params_hash
from meho_backplane.operations.approval_queue import (
    create_pending_request,
    expire_stale_requests,
)
from meho_backplane.settings import get_settings
from tests._people_behind_helpers import give_agent_a_known_person

from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._oidc_jwt_helpers import make_rsa_keypair, mint_token, mock_discovery_and_jwks, public_jwks
from ._vault_fakes import install_fake_client

_SECRET_VALUE = "hunter2-correct-horse"
_SECRET_SHA256 = hashlib.sha256(_SECRET_VALUE.encode()).hexdigest()

_TENANT_ID = uuid.UUID(int=0)
_FROM_REF = "vault:secret/db/prod#password"
_TO_REF = "vault:secret/db/replica#password"

_MOVE_PARAMS: dict[str, Any] = {
    "from": _FROM_REF,
    "to": _TO_REF,
    "reason": "promote replica credential",
}


# ---------------------------------------------------------------------------
# Settings env + dispatcher isolation (mirrors test_connectors_secret_broker)
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin env vars Settings / the operator-scoped Vault client need."""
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
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    """Deterministic embedding stub so registration doesn't pull ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def _registered_secret_broker_op(
    stub_embedding_service: AsyncMock,
) -> AsyncIterator[None]:
    """Upsert the ``secret.move`` descriptor row for dispatch-driving tests."""
    await register_secret_broker_operations(embedding_service=stub_embedding_service)
    yield


def _make_operator(
    sub: str = "test-operator",
    *,
    principal_kind: PrincipalKind = PrincipalKind.USER,
    jwt: str = "fake.jwt.value",
) -> Operator:
    """A request-scoped operator carrying the JWT the vault adapter forwards."""
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt=jwt,
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=principal_kind,
    )


async def _dispatch_move(
    operator: Operator,
    params: dict[str, Any] | None = None,
) -> OperationResult:
    """Dispatch ``secret.move`` through the real gate (no resume flag).

    No ``_approved`` flag: ``requires_approval=True`` routes the call to
    the approval queue (park) unless a standing ``auto-execute`` grant
    pre-authorizes it.
    """
    return await dispatch(
        operator=operator,
        connector_id="secret-broker-1.x",
        op_id="secret.move",
        target=None,
        params=_MOVE_PARAMS if params is None else params,
    )


async def _fetch_pending_rows() -> list[ApprovalRequest]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        result = await session.execute(select(ApprovalRequest).order_by(ApprovalRequest.created_at))
        return list(result.scalars().all())


# ---------------------------------------------------------------------------
# Ref-only proposed_effect — the preview builder, in isolation
# ---------------------------------------------------------------------------


def _make_preview_ctx(params: dict[str, Any]) -> PreviewContext:
    """A minimal :class:`PreviewContext` — the builder reads only params."""
    return PreviewContext(
        descriptor=object(),  # type: ignore[arg-type]  # builder ignores it
        connector_instance=None,
        operator=_make_operator(),
        target=None,
        params=params,
    )


async def test_preview_builder_emits_ref_only_summary(monkeypatch: pytest.MonkeyPatch) -> None:
    """The builder names source + sink as ``{kind, ref}`` and echoes reason.

    The params it reads carry references only. The sink also says whether
    its secret exists; here Vault refuses the read, so it says "not known".
    """
    install_fake_client(monkeypatch, read_exc=hvac.exceptions.Forbidden("permission denied"))
    preview = await build_secret_move_preview(_make_preview_ctx(_MOVE_PARAMS))
    assert preview == {
        "action": "secret.move",
        "source": {"kind": "vault", "ref": "secret/db/prod#password"},
        "sink": {
            "kind": "vault",
            "ref": "secret/db/replica#password",
            "secret_exists": "not known",
        },
        "merge": False,
        "reason": "promote replica credential",
    }


async def test_preview_builder_declines_on_malformed_ref() -> None:
    """A malformed ref declines (→ identifier-only default), never raises."""
    bad_kind = await build_secret_move_preview(
        _make_preview_ctx({"from": "no-colon", "to": _TO_REF})
    )
    missing_to = await build_secret_move_preview(_make_preview_ctx({"from": _FROM_REF}))
    assert bad_kind is None
    assert missing_to is None


# ---------------------------------------------------------------------------
# (Criterion 2) No-grant move parks PENDING with a ref-only, value-free row
# ---------------------------------------------------------------------------


async def test_move_with_no_grant_parks_pending(
    monkeypatch: pytest.MonkeyPatch,
    _registered_secret_broker_op: None,
) -> None:
    """A USER move with no standing grant parks exactly one PENDING row.

    The row's ``proposed_effect`` names both refs (so the reviewer reads
    the move structurally) and carries no secret substring — neither in
    ``proposed_effect`` nor in the stored ``params``.
    """
    install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE})

    result = await _dispatch_move(_make_operator())

    assert result.status == "awaiting_approval", result.error

    rows = await _fetch_pending_rows()
    assert len(rows) == 1
    row = rows[0]
    assert row.status == ApprovalRequestStatus.PENDING.value

    effect = row.proposed_effect
    # build_proposed_effect wraps the builder dict as {op_class, preview}. The
    # class is the one the run row gets: a typed op at ``caution`` is a write.
    assert effect["op_class"] == "write"
    preview = effect["preview"]
    assert preview["source"] == {"kind": "vault", "ref": "secret/db/prod#password"}
    assert preview["sink"] == {
        "kind": "vault",
        "ref": "secret/db/replica#password",
        "secret_exists": "yes",
    }
    # Both refs are present in the serialised proposed_effect.
    effect_json = json.dumps(effect)
    assert "secret/db/prod#password" in effect_json
    assert "secret/db/replica#password" in effect_json

    # The crux: no secret substring anywhere on the durable row.
    assert _SECRET_VALUE not in effect_json
    assert _SECRET_VALUE not in json.dumps(row.params)


# ---------------------------------------------------------------------------
# (Criterion 3) The park path never reads the source / writes the sink
# ---------------------------------------------------------------------------


async def test_move_refuses_execution_without_approval(
    monkeypatch: pytest.MonkeyPatch,
    _registered_secret_broker_op: None,
) -> None:
    """Neither ``read_secret`` nor ``write_secret`` runs on the park path.

    The park looks up only whether the sink secret exists, for the card.
    """
    fake = install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE})

    result = await _dispatch_move(_make_operator())

    assert result.status == "awaiting_approval", result.error
    # The connector-resolution / read / write never happen for a park.
    # The source is never read. The only read is the sink lookup for the
    # approval card (does the sink secret exist?).
    assert [c["path"] for c in fake.secrets.kv.v2.read_calls] == ["secret/db/replica"]
    assert fake.secrets.kv.v2.put_calls == []


# ---------------------------------------------------------------------------
# (Criterion 4) The stored audit rows carry no secret substring
# ---------------------------------------------------------------------------


async def test_no_secret_in_audit_rows(
    monkeypatch: pytest.MonkeyPatch,
    _registered_secret_broker_op: None,
) -> None:
    """The audit rows the park writes are value-free.

    ``secret.move`` classifies ``"other"``, so the value-free-params
    invariant is load-bearing. The park writes the dispatch row and the
    ``approval.request`` row; this asserts no secret substring appears
    in any stored row. A park publishes no Broadcast event (#3758).
    """
    install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE})

    result = await _dispatch_move(_make_operator())
    assert result.status == "awaiting_approval", result.error

    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    assert rows, "expected the park to write audit rows"
    for row in rows:
        assert _SECRET_VALUE not in json.dumps(row.payload, default=str)


# ---------------------------------------------------------------------------
# (Criterion 5) Time-boxed scope — an expired grant does not authorize
# ---------------------------------------------------------------------------


async def _insert_grant(
    *,
    principal_sub: str,
    expires_at: datetime | None,
    verdict: str = PermissionVerdict.AUTO_EXECUTE.value,
    op_pattern: str = "secret.*",
) -> None:
    """Insert an ``AgentPermission`` grant row for *principal_sub*."""
    async with get_sessionmaker()() as session:
        session.add(
            AgentPermission(
                tenant_id=_TENANT_ID,
                principal_sub=principal_sub,
                op_pattern=op_pattern,
                target_scope="*",
                verdict=verdict,
                created_by_sub="operator:granter",
                expires_at=expires_at,
            )
        )
        await session.commit()


async def test_expired_grant_not_honored(
    monkeypatch: pytest.MonkeyPatch,
    _registered_secret_broker_op: None,
) -> None:
    """An AGENT with an *expired* ``auto-execute`` grant does not move.

    The resolver excludes a grant whose ``expires_at`` is in the past, so
    the agent has no matching grant and its call is refused
    (``agent_no_grant``). The point of the
    criterion — an expired grant grants nothing, and ``read_secret`` /
    ``write_secret`` never run — holds.
    """
    fake = install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE})
    agent_sub = "agent:expired-grant"
    await _insert_grant(
        principal_sub=agent_sub,
        expires_at=datetime.now(UTC) - timedelta(hours=1),
    )

    result = await _dispatch_move(_make_operator(agent_sub, principal_kind=PrincipalKind.AGENT))

    # Refused, not executed: the expired grant authorizes nothing.
    assert result.status == "denied", result.error
    assert result.extras["error_code"] == "agent_no_grant"
    # Nothing is read and nothing is written.
    assert fake.secrets.kv.v2.read_calls == []
    assert fake.secrets.kv.v2.put_calls == []


async def test_active_grant_parks_not_auto_executes(
    monkeypatch: pytest.MonkeyPatch,
    _registered_secret_broker_op: None,
) -> None:
    """A *live* ``auto-execute`` grant parks the move — it never auto-executes.

    The counterpart to the expired case, and the load-bearing safety
    property: ``secret.move`` is ``safety_level="dangerous"``, whose agent
    ceiling is ``needs-approval`` (``_SAFETY_CEILING["dangerous"]``), so a
    grant of ``verdict="auto-execute"`` is capped to ``needs-approval`` —
    an agent can NEVER auto-execute a credential move, even with a
    standing grant. The move parks. The stores stay un-touched on the park.
    """
    fake = install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE})
    agent_sub = "agent:active-grant"
    await _insert_grant(
        principal_sub=agent_sub,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )

    result = await _dispatch_move(_make_operator(agent_sub, principal_kind=PrincipalKind.AGENT))

    # Parked (the grant is capped at needs-approval), never executed.
    assert result.status == "awaiting_approval", result.error
    # The source is never read. The only read is the sink lookup for the
    # approval card (does the sink secret exist?).
    assert [c["path"] for c in fake.secrets.kv.v2.read_calls] == ["secret/db/replica"]
    assert fake.secrets.kv.v2.put_calls == []


async def test_expired_request_not_decidable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A parked row swept to EXPIRED is not decidable: ``/decide`` → 409.

    Parks a ``secret.move`` row with a past ``expires_at``, runs
    ``expire_stale_requests`` (flips it to ``EXPIRED``), then drives the
    real ``/decide`` route over HTTP. The already-decided guard maps the
    terminal status to 409 ``approval_request_already_expired`` and the
    stores stay un-touched (no re-dispatch fires for a non-PENDING row).
    """
    fake = install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE})
    operator = _make_operator()
    params = _MOVE_PARAMS

    async with get_sessionmaker()() as session:
        request = await create_pending_request(
            session,
            operator=operator,
            connector_id="secret-broker-1.x",
            op_id="secret.move",
            target=None,
            params=params,
            params_hash=compute_params_hash(params),
            expires_at=datetime.now(UTC) - timedelta(hours=1),
        )
        await session.commit()
        request_id = request.id

    async with get_sessionmaker()() as session:
        expired = await expire_stale_requests(session, operator=operator)
        await session.commit()
    assert [r.id for r in expired] == [request_id]

    key = make_rsa_keypair("kid-expired")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        token = mint_token(
            key,
            fresh_sign_in=True,
            sub="operator:decider",
            tenant_role=TenantRole.OPERATOR.value,
            tenant_id=str(_TENANT_ID),
        )
        with TestClient(app) as client:
            response = client.post(
                f"/api/v1/approvals/{request_id}/decide",
                headers={"Authorization": f"Bearer {token}"},
                json={"decision": "approved"},
            )

    assert response.status_code == 409, response.text
    assert response.json() == {"detail": "approval_request_already_expired"}
    # No re-dispatch fired for the expired row.
    assert fake.secrets.kv.v2.read_calls == []
    assert fake.secrets.kv.v2.put_calls == []


# ---------------------------------------------------------------------------
# (Criterion 6) Approving re-dispatches the move exactly once
# ---------------------------------------------------------------------------


async def test_decide_redispatch_executes_move_once(
    monkeypatch: pytest.MonkeyPatch,
    _registered_secret_broker_op: None,
) -> None:
    """A four-eyes ``/decide`` executes the move once; a second decide → 409.

    The requester parks the move; a *different* operator approves via
    ``/decide`` (the self-approval guard rejects the original requester).
    The approval re-dispatches the stored params with ``_approved=True``,
    so ``write_secret`` fires exactly once. A second ``/decide`` on the
    same id hits the already-decided guard (409) and writes nothing more.
    """
    fake = install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE})

    # Requester parks the move (USER principal, no grant).
    requester = _make_operator(sub="operator:requester")
    parked = await _dispatch_move(requester)
    assert parked.status == "awaiting_approval", parked.error
    request_id = uuid.UUID(parked.extras["approval_request_id"])
    assert fake.secrets.kv.v2.put_calls == []

    key = make_rsa_keypair("kid-decider")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        # An admin may approve another person's dangerous change (#3328).
        token = mint_token(
            key,
            fresh_sign_in=True,
            sub="operator:decider",  # different from the requester
            tenant_role=TenantRole.TENANT_ADMIN.value,
            tenant_id=str(_TENANT_ID),
        )
        with TestClient(app) as client:
            first = client.post(
                f"/api/v1/approvals/{request_id}/decide",
                headers={"Authorization": f"Bearer {token}"},
                json={"decision": "approved"},
            )
            second = client.post(
                f"/api/v1/approvals/{request_id}/decide",
                headers={"Authorization": f"Bearer {token}"},
                json={"decision": "approved"},
            )

    assert first.status_code == 200, first.text
    assert first.json()["dispatch_status"] == "ok"
    # The decide response names the effective authenticated reviewer (#3290),
    # so a CLI / console can show who decided without a second lookup.
    assert first.json()["decided_by"] == "operator:decider"
    # The move executed exactly once on approval.
    assert len(fake.secrets.kv.v2.put_calls) == 1
    assert fake.secrets.kv.v2.put_calls[0]["secret"] == {"password": _SECRET_VALUE}

    # The second decide is refused; no second write.
    assert second.status_code == 409, second.text
    assert second.json() == {"detail": "approval_request_already_approved"}
    assert len(fake.secrets.kv.v2.put_calls) == 1


# ---------------------------------------------------------------------------
# SecretEndpoint spies stay un-called — protocol-shaped, not Vault-coupled
# ---------------------------------------------------------------------------


class _SpyEndpoint:
    """A :class:`SecretEndpoint` recording read/write calls (protocol check)."""

    def __init__(self) -> None:
        self.read_calls = 0
        self.write_calls = 0

    async def read_secret(self, operator: Operator) -> SecretMaterial:
        self.read_calls += 1
        return SecretMaterial(_SECRET_VALUE)

    async def write_secret(self, operator: Operator, material: SecretMaterial) -> None:
        self.write_calls += 1


def test_spy_endpoint_satisfies_secret_endpoint_protocol() -> None:
    """The spy is a structural ``SecretEndpoint`` — the protocol the broker uses."""
    assert isinstance(_SpyEndpoint(), SecretEndpoint)


# ---------------------------------------------------------------------------
# Exactly-one-resumer claim — run-bound /decide fallback + dedup (#2293)
# ---------------------------------------------------------------------------


async def _park_run_bound_move(*, requester_sub: str) -> uuid.UUID:
    """Commit a run-bound (``run_id`` set) parked ``secret.move`` request.

    Mirrors what an agent-run park writes (run_id populated), so the
    ``/decide`` route exercises the #2293 relaxed guard rather than the
    direct-operator branch.
    """
    from meho_backplane.operations.approval_queue import create_pending_request

    requester = _make_operator(sub=requester_sub, principal_kind=PrincipalKind.AGENT)
    await give_agent_a_known_person(_TENANT_ID, requester_sub)
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        request = await create_pending_request(
            session,
            operator=requester,
            connector_id="secret-broker-1.x",
            op_id="secret.move",
            target=None,
            params=_MOVE_PARAMS,
            params_hash=compute_params_hash(_MOVE_PARAMS),
            run_id=uuid.uuid4(),
            # As the dispatcher stamps the card: the row's own level and the level
            # in force (MEHO's own credential write is ``destructive``).
            proposed_effect={"registered_level": "dangerous", "safety_level": "destructive"},
        )
        await session.commit()
    return request.id


def _decide_approved(request_id: uuid.UUID, *, decider_sub: str) -> dict[str, Any]:
    """Approve *request_id* over HTTP ``/decide`` as a distinct tenant admin.

    ``secret.move`` is ``dangerous``: only an SA-Operator or an admin approves it.
    """
    key = make_rsa_keypair("kid-decider-2293")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        token = mint_token(
            key,
            fresh_sign_in=True,
            sub=decider_sub,
            tenant_role=TenantRole.TENANT_ADMIN.value,
            tenant_id=str(_TENANT_ID),
        )
        with TestClient(app) as client:
            response = client.post(
                f"/api/v1/approvals/{request_id}/decide",
                headers={"Authorization": f"Bearer {token}"},
                json={"decision": "approved"},
            )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.asyncio
async def test_decide_redispatches_run_bound_move_when_claim_free(
    monkeypatch: pytest.MonkeyPatch,
    _registered_secret_broker_op: None,
) -> None:
    """/decide re-dispatches a run-bound approval when the claim is free (#2293).

    AC3 (waiter-gone fallback): before #2293, ``/decide`` skipped
    re-dispatch whenever ``run_id`` was set, so an approval whose in-process
    waiter had died committed the decision but executed nothing. With the
    exactly-one-resumer claim free, ``/decide`` now wins it and executes the
    move exactly once — ``write_secret`` fires once, closing the silent-skip
    seam.
    """
    fake = install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE})
    request_id = await _park_run_bound_move(requester_sub="agent:requester")

    body = _decide_approved(request_id, decider_sub="operator:decider")

    assert body["dispatch_status"] == "ok", body
    assert len(fake.secrets.kv.v2.put_calls) == 1
    assert fake.secrets.kv.v2.put_calls[0]["secret"] == {"password": _SECRET_VALUE}


@pytest.mark.asyncio
async def test_decide_run_bound_no_ops_when_waiter_already_claimed(
    monkeypatch: pytest.MonkeyPatch,
    _registered_secret_broker_op: None,
) -> None:
    """/decide no-ops (no second write) when the waiter already won the claim.

    AC2 (waiter-alive dedup): the in-process agent waiter has already won
    the exactly-one-resumer claim and executed the approved move. ``/decide``
    for the same run-bound request then loses the claim and returns
    ``dispatch_status="already_resumed"`` — ``write_secret`` must not fire a
    second time.
    """
    fake = install_fake_client(monkeypatch, secret={"password": _SECRET_VALUE})
    request_id = await _park_run_bound_move(requester_sub="agent:requester")

    # The in-process waiter won the claim first (and executed the op). Stamp
    # ``resumed_at`` directly rather than via ``claim_resume``: the claim now
    # (F12 / #274) requires the ``approved`` state that ``/decide`` is about
    # to apply, so the "already claimed" precondition is modelled straight on
    # the latch column, exactly the state a prior winner would have left.
    async with get_sessionmaker()() as s:
        row = await s.get(ApprovalRequest, request_id)
        assert row is not None
        row.resumed_at = datetime.now(UTC)
        await s.commit()

    body = _decide_approved(request_id, decider_sub="operator:decider")

    assert body["dispatch_status"] == "already_resumed", body
    # No second execution of the approved credential move.
    assert fake.secrets.kv.v2.put_calls == []


# NOTE (#3155): the MCP-approve twins of the two ``/decide`` run-bound
# tests above were removed with the MCP approve tool — approving a parked
# operation is human-only now (console/CLI), with no ``meho_approvals_approve``
# handler. The exactly-one-resumer claim behaviour they asserted stays
# covered by the ``/decide`` REST tests
# (``test_decide_redispatches_run_bound_move_when_claim_free`` and
# ``test_decide_run_bound_no_ops_when_waiter_already_claimed``) on the
# surface that still exists.
