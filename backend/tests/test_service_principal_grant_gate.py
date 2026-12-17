# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Gate-matrix tests for the service-principal safety_level + standing grants (#3151 / #3152).

The non-agent policy gate is exercised through
:func:`~meho_backplane.operations.composite.enforce_subop_policy` (which
builds a composite descriptor and calls ``policy_gate`` with the
``connector_id`` the grant lookup needs). The matrix:

* **service principal x safety_level** — a mutating ``caution`` / a
  ``dangerous`` / a ``requires_approval`` op **parks** without a grant
  (#3152 tightening); a ``safe`` read still auto-executes.
* **service principal x standing grant** — a live matching grant clears
  the gate (auto-execute) and writes a ``approval.decision`` /
  ``auto-approved`` audit row carrying the ``grant_id`` (#3151).
* **expiry / revocation respected at dispatch** — an expired or revoked
  grant does not clear the gate.
* **operator-interactive USER is unchanged** — a human ``USER`` operator
  never consults safety_level or a standing grant.

Plus unit coverage of the two classification helpers.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    PermissionVerdict,
    ServicePrincipalGrant,
)
from meho_backplane.operations._validate import (
    _is_mutating,
    policy_gate,
)
from meho_backplane.operations.composite import enforce_subop_policy
from meho_backplane.operations.service_grant_schemas import ServiceGrantCreate
from meho_backplane.operations.service_grants import (
    GrantValidationError,
    ServicePrincipalGrantService,
)
from meho_backplane.settings import get_settings
from tests._composite_wait_audit_helpers import store_step_rows

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000032a4")
_CONNECTOR = "vmware-rest-9.0"
_PRINCIPAL = "svc:deploy-bot"
_OP = "vmware.composite.vm.create"
_PARAMS = {"name": "vm-under-test", "guest_OS": "OTHER"}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


def _operator(*, principal_kind: PrincipalKind, sub: str = _PRINCIPAL) -> Operator:
    return Operator(
        sub=sub,
        name="svc",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=principal_kind,
    )


async def _seed_grant(
    *,
    op_id: str = _OP,
    connector_id: str = _CONNECTOR,
    target_id: uuid.UUID | None = None,
    principal_sub: str = _PRINCIPAL,
    expires_at: datetime | None = None,
    revoked_at: datetime | None = None,
) -> uuid.UUID:
    grant_id = uuid.uuid4()
    async with get_sessionmaker()() as s:
        s.add(
            ServicePrincipalGrant(
                id=grant_id,
                tenant_id=_TENANT_ID,
                principal_sub=principal_sub,
                op_id=op_id,
                connector_id=connector_id,
                target_id=target_id,
                reason="unattended build",
                created_by_sub="op-admin",
                expires_at=expires_at,
                revoked_at=revoked_at,
            )
        )
        await s.commit()
    return grant_id


async def _grant_use_rows(grant_id: uuid.UUID | None = None) -> list[AuditLog]:
    async with get_sessionmaker()() as s:
        result = await s.execute(
            select(AuditLog).where(
                AuditLog.method == "APPROVAL",
                AuditLog.path == "approval.decision",
            )
        )
        rows = [
            r
            for r in result.scalars().all()
            if r.payload.get("decision") == "auto-approved"
            and (grant_id is None or r.payload.get("grant_id") == str(grant_id))
        ]
    return rows


# ---------------------------------------------------------------------------
# safety_level tightening (#3152) — service principal parks without a grant
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "safety_level, requires_approval",
    [
        ("caution", False),  # mutating caution — new #3152 tightening
        ("dangerous", False),  # dangerous — parks always
        ("safe", True),  # requires_approval — unchanged
    ],
)
async def test_service_principal_parks_without_grant(
    safety_level: str, requires_approval: bool
) -> None:
    """A gated op parks (awaiting_approval) for a service principal absent a grant."""
    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level=safety_level,
        requires_approval=requires_approval,
        target=None,
        params=_PARAMS,
    )
    assert result is not None
    assert result.status == "awaiting_approval"
    assert not await _grant_use_rows()


@pytest.mark.asyncio
async def test_service_principal_safe_read_auto_executes() -> None:
    """A ``safe`` read still auto-executes for a service principal (unchanged)."""
    # The step's stored row, as an install has one: without it the step gate
    # counts the step at least ``dangerous`` (#7998).
    await store_step_rows(_CONNECTOR, ("GET:/vcenter/vm",), level="safe")
    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_CONNECTOR,
        op_id="GET:/vcenter/vm",
        safety_level="safe",
        requires_approval=False,
        target=None,
        params={"filter.names": ["vm-under-test"]},
    )
    assert result is None


@pytest.mark.asyncio
async def test_client_credentials_shape_principal_parks_caution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A client-credentials token classified via the S11 shape test parks a caution op.

    Ties the auth-layer classification (:func:`_extract_principal_kind`) to
    the dispatch consequence: with the #3178 username-prefix marker disabled
    (empty prefix), a client-credentials token — ``azp`` present, no
    interactive-session claim — classifies ``service`` on the
    marker-independent shape test, so a mutating ``caution`` op it dispatches
    parks for a human decision instead of auto-executing (the S11 fail-open
    this Task closes). Before the fix the same token defaulted to ``user``
    and this op auto-executed (``enforce_subop_policy`` returning ``None``).
    """
    from meho_backplane.auth.jwt import _extract_principal_kind

    monkeypatch.setenv("JWT_SERVICE_ACCOUNT_USERNAME_PREFIX", "")
    get_settings.cache_clear()
    settings = get_settings()
    claims = {
        "azp": "deploy-bot",
        "client_id": "deploy-bot",
        # Prefix disabled: the #3178 username marker cannot fire on this
        # username, so only the shape test can classify it as a service token.
        "preferred_username": "service-account-deploy-bot",
    }
    kind = _extract_principal_kind(claims, settings)
    assert kind is PrincipalKind.SERVICE

    result = await enforce_subop_policy(
        operator=_operator(principal_kind=kind),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=False,
        target=None,
        params=_PARAMS,
    )
    assert result is not None
    assert result.status == "awaiting_approval"
    assert not await _grant_use_rows()


# ---------------------------------------------------------------------------
# standing grant clears the gate + records grant-use audit (#3151)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "safety_level, requires_approval",
    [("caution", False), ("dangerous", False), ("safe", True)],
)
async def test_live_grant_auto_approves_and_audits(
    safety_level: str, requires_approval: bool
) -> None:
    """A live matching grant clears the gate and writes a grant-use audit row."""
    grant_id = await _seed_grant()
    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level=safety_level,
        requires_approval=requires_approval,
        target=None,
        params=_PARAMS,
    )
    # Gate cleared → seam returns None (proceed to execute).
    assert result is None

    rows = await _grant_use_rows(grant_id)
    assert len(rows) == 1
    row = rows[0]
    assert row.payload["reviewed_by"] == f"grant:{grant_id}"
    assert row.payload["op_id"] == _OP
    assert row.payload["connector_id"] == _CONNECTOR
    assert row.payload["principal_sub"] == _PRINCIPAL
    assert f"standing grant {grant_id}" in row.payload["reason"]
    assert row.status_code == 200


# ---------------------------------------------------------------------------
# expiry / revocation respected at dispatch time
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_expired_grant_does_not_clear_gate() -> None:
    """An expired grant does not auto-approve — the op parks."""
    await _seed_grant(expires_at=datetime.now(UTC) - timedelta(minutes=1))
    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=False,
        target=None,
        params=_PARAMS,
    )
    assert result is not None
    assert result.status == "awaiting_approval"
    assert not await _grant_use_rows()


@pytest.mark.asyncio
async def test_revoked_grant_does_not_clear_gate() -> None:
    """A revoked grant does not auto-approve — the op parks."""
    await _seed_grant(revoked_at=datetime.now(UTC) - timedelta(minutes=1))
    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=False,
        target=None,
        params=_PARAMS,
    )
    assert result is not None
    assert result.status == "awaiting_approval"
    assert not await _grant_use_rows()


@pytest.mark.asyncio
async def test_grant_target_scope_is_exact() -> None:
    """A grant scoped to one target does not cover a targetless dispatch."""
    scoped_target = uuid.uuid4()
    await _seed_grant(target_id=scoped_target)

    # Targetless dispatch: the targeted grant must NOT match → parks.
    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=False,
        target=None,
        params=_PARAMS,
    )
    assert result is not None
    assert result.status == "awaiting_approval"

    # Dispatch to the scoped target: the grant matches → auto-executes.
    matched = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=False,
        target=SimpleNamespace(id=scoped_target, name="dc-target"),
        params=_PARAMS,
    )
    assert matched is None


# ---------------------------------------------------------------------------
# operator-interactive USER is unchanged (their own approver)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_user_principal_caution_mutation_auto_executes_in_web_interface() -> None:
    """A person in the web interface runs a ``caution`` op at once (#3980)."""
    # The step's stored row, as an install has one (#7998).
    await store_step_rows(_CONNECTOR, (_OP,), level="caution")
    operator = _operator(principal_kind=PrincipalKind.USER, sub="human-op").model_copy(
        update={"web_session": True}
    )
    result = await enforce_subop_policy(
        operator=operator,
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=False,
        target=None,
        params=_PARAMS,
    )
    # No standing grant is consulted for a person.
    assert result is None


@pytest.mark.asyncio
async def test_user_principal_caution_mutation_with_token_waits() -> None:
    """A person's ``caution`` call made with a token waits for approval (#3980)."""
    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.USER, sub="human-op"),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=False,
        target=None,
        params=_PARAMS,
    )
    assert result is not None
    assert result.status == "awaiting_approval"


@pytest.mark.asyncio
async def test_user_principal_requires_approval_parks_and_ignores_grant() -> None:
    """A USER hitting requires_approval parks even with a grant on their own sub.

    A standing grant is enforced only for service principals; a human
    operator keeps the queue-on-approval contract (they are their own
    approver via a colleague, never via a grant).
    """
    await _seed_grant(principal_sub="human-op")
    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.USER, sub="human-op"),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="safe",
        requires_approval=True,
        target=None,
        params=_PARAMS,
    )
    assert result is not None
    assert result.status == "awaiting_approval"
    # The grant was NOT consulted → no auto-approved audit row.
    assert not await _grant_use_rows()


# ---------------------------------------------------------------------------
# misclassification WARN (#3178) — grant-holding non-service principal parks
# ---------------------------------------------------------------------------
#
# A client-credentials token that missed the service-account marker
# classifies ``user``; its standing grants are then silently inert and its
# ops park (then self-approve). When such a principal parks while holding a
# live grant, the gate emits a WARN so an operator can spot the residual
# misclassification. Scoped to the park path — never on auto-execute.

_WARN_EVENT = "policy_gate_grant_holder_classified_non_service"


# ---------------------------------------------------------------------------
# classification helper unit tests (method-based branch)
# ---------------------------------------------------------------------------


def _descriptor(*, method: str | None, safety_level: str) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        op_id="op",
        source_kind="ingested" if method else "composite",
        method=method,
        safety_level=safety_level,
    )


@pytest.mark.parametrize(
    "method, safety_level, expected",
    [
        ("GET", "safe", False),
        ("HEAD", "safe", False),
        ("POST", "caution", True),
        ("PUT", "caution", True),
        ("DELETE", "dangerous", True),
        (None, "safe", False),  # typed/composite: safety_level stands in
        (None, "caution", True),
        (None, "dangerous", True),
    ],
)
def test_is_mutating(method: str | None, safety_level: str, expected: bool) -> None:
    assert _is_mutating(_descriptor(method=method, safety_level=safety_level)) is expected


@pytest.mark.asyncio
async def test_service_principal_destructive_refused_and_grant_never_satisfies() -> None:
    """A ``destructive`` op fails closed for a service principal **even with a
    live matching grant** — the tier is non-grantable (#3183), so no grant-use
    audit row is written.

    Since #294 (security review S06) the composite seam refuses to *park* a
    ``destructive`` sub-op that carries no ``preview_hash`` + blast-radius
    binding — the same fail-closed rule the dispatcher enforces (#3197,
    ``_destructive_binding_refusal``). The seam presents no ``preview_hash``,
    so the op is **denied** (``preview_binding_required``) rather than parked
    with an identifier-only row the tier guards would misread. This supersedes
    the pre-#294 contract where a destructive service-principal sub-op parked
    (``awaiting_approval``); the non-grantable property is unchanged and is now
    enforced by the refusal itself.
    """
    grant_id = await _seed_grant()
    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="destructive",
        requires_approval=False,
        target=None,
        params=_PARAMS,
    )
    assert result is not None
    # Fail-closed: no bindable preview was presented, so the destructive sub-op
    # is refused rather than parked with a weak identifier-only row (#294).
    assert result.status == "denied"
    assert result.extras["error_code"] == "preview_binding_required"
    # The live grant did NOT clear the gate — no auto-approval was recorded.
    assert not await _grant_use_rows(grant_id)


# ---------------------------------------------------------------------------
# #3349 — null-target loud hint + target selectors at dispatch
# ---------------------------------------------------------------------------


async def _seed_selector_grant(
    *,
    target_product: str | None = "vmware",
    target_name_pattern: str | None = None,
) -> uuid.UUID:
    grant_id = uuid.uuid4()
    async with get_sessionmaker()() as s:
        s.add(
            ServicePrincipalGrant(
                id=grant_id,
                tenant_id=_TENANT_ID,
                principal_sub=_PRINCIPAL,
                op_id=_OP,
                connector_id=_CONNECTOR,
                target_id=None,
                target_product=target_product,
                target_name_pattern=target_name_pattern,
                reason="authorise runtime-created appliances",
                created_by_sub="op-admin",
            )
        )
        await s.commit()
    return grant_id


def _caution_descriptor() -> EndpointDescriptor:
    # A mutating caution composite (no HTTP method → safety_level stands in).
    return EndpointDescriptor(
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        op_id=_OP,
        source_kind="composite",
        safety_level="caution",
        requires_approval=False,
        parameter_schema={},
    )


@pytest.mark.asyncio
async def test_null_target_grant_parks_target_scoped_dispatch_with_hint() -> None:
    """A null-target grant does not cover a target-scoped dispatch; the park reason says so."""
    await _seed_grant(target_id=None)  # operator believed null == "any target"

    verdict, reason = await policy_gate(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        descriptor=_caution_descriptor(),
        target=SimpleNamespace(id=uuid.uuid4(), product="vmware", name="esx-host19"),
        connector_id=_CONNECTOR,
    )
    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None
    assert "standing grant with no target" in reason
    assert not await _grant_use_rows()


@pytest.mark.asyncio
async def test_selector_grant_auto_executes_for_runtime_created_target() -> None:
    """A selector grant clears the gate for a target that did not exist at create time."""
    grant_id = await _seed_selector_grant(target_product="vmware", target_name_pattern="esx-host*")

    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=False,
        target=SimpleNamespace(id=uuid.uuid4(), product="vmware", name="esx-host19"),
        params=_PARAMS,
    )
    assert result is None  # auto-executed

    rows = await _grant_use_rows(grant_id)
    assert len(rows) == 1
    assert rows[0].payload.get("matched_by") == "selector"
    assert rows[0].payload["target_selector"] == {
        "target_product": "vmware",
        "target_name_pattern": "esx-host*",
    }


@pytest.mark.asyncio
async def test_selector_grant_parks_on_fingerprint_mismatch() -> None:
    """A selector grant does not clear the gate for a non-matching target fingerprint."""
    await _seed_selector_grant(target_product="vmware", target_name_pattern="esx-host*")

    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_CONNECTOR,
        op_id=_OP,
        safety_level="caution",
        requires_approval=False,
        target=SimpleNamespace(id=uuid.uuid4(), product="vmware", name="mgmt-dc01"),
        params=_PARAMS,
    )
    assert result is not None
    assert result.status == "awaiting_approval"
    assert not await _grant_use_rows()


# ---------------------------------------------------------------------------
# a credential read is never covered by a standing grant
# ---------------------------------------------------------------------------

_SECRET_OP = "vault.kv.read"
_SECRET_CONNECTOR = "vault-1.x"


@pytest.mark.asyncio
async def test_grant_create_refuses_a_credential_read_op() -> None:
    with pytest.raises(GrantValidationError) as exc:
        await ServicePrincipalGrantService().create(
            _TENANT_ID,
            "op-admin",
            ServiceGrantCreate(
                principal_sub=_PRINCIPAL,
                op_id=_SECRET_OP,
                connector_id=_SECRET_CONNECTOR,
                reason="unattended build",
            ),
            creator_role=TenantRole.TENANT_ADMIN,
        )
    assert str(exc.value) == (
        f"A standing grant, an agent grant or a run approval never covers {_SECRET_OP!r}: "
        "it reads, writes or makes a credential, so a person approves each call. "
        "Leave it out."
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("safety_level, requires_approval", [("caution", False), ("safe", True)])
async def test_stored_grant_never_clears_a_credential_read_wait(
    safety_level: str, requires_approval: bool
) -> None:
    """A grant row that exists anyway (older than the rule) still waits for a person."""
    grant_id = await _seed_grant(op_id=_SECRET_OP, connector_id=_SECRET_CONNECTOR)
    result = await enforce_subop_policy(
        operator=_operator(principal_kind=PrincipalKind.SERVICE),
        connector_id=_SECRET_CONNECTOR,
        op_id=_SECRET_OP,
        safety_level=safety_level,
        requires_approval=requires_approval,
        target=None,
        params={},
    )
    assert result is not None
    assert result.status == "awaiting_approval"
    assert not await _grant_use_rows(grant_id)
