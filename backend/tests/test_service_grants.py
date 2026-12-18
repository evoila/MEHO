# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Service-layer tests for the service-principal standing-grant CRUD (#3151).

Exercises :class:`~meho_backplane.operations.service_grants.ServicePrincipalGrantService`
directly (no HTTP): create with the full create-time review (wildcard
refusal, delete-shaped refusal by pattern and by descriptor, past /
naive expiry, duplicate-active refusal), soft-delete revoke, and list
filtering (active-only vs full history).
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, EndpointDescriptor, ServicePrincipalGrant, Target
from meho_backplane.operations.service_grant_schemas import ServiceGrantCreate
from meho_backplane.operations.service_grants import (
    GrantValidationError,
    ServicePrincipalGrantService,
    consult_and_record_grant,
    credential_grant_reason,
    find_live_grant,
    null_target_only_park_hint,
)
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-0000000031a4")
_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-0000000031b5")
_PRINCIPAL = "svc:deploy-bot"
_CONNECTOR = "vmware-rest-9.0"
_CREATOR = "op-admin"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _whole_tenant_view() -> Iterator[None]:
    """Grant create reads each named target; these tests call the service with no entrance."""
    with bound_target_view(WHOLE_TENANT):
        yield


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


def _payload(
    *,
    op_id: str = "vmware.composite.vm.create",
    connector_id: str = _CONNECTOR,
    target_id: uuid.UUID | None = None,
    reason: str = "unattended substrate build",
    expires_at: datetime | None = None,
    principal_sub: str = _PRINCIPAL,
) -> ServiceGrantCreate:
    return ServiceGrantCreate(
        principal_sub=principal_sub,
        op_id=op_id,
        connector_id=connector_id,
        target_ids=[target_id] if target_id else [],
        reason=reason,
        expires_at=expires_at,
    )


@pytest.mark.asyncio
async def test_create_returns_row_with_scopes() -> None:
    """A well-formed grant is created and echoes its exact scopes."""
    svc = ServicePrincipalGrantService()
    (entry,) = await svc.create(_TENANT_ID, _CREATOR, _payload())
    assert entry.principal_sub == _PRINCIPAL
    assert entry.op_id == "vmware.composite.vm.create"
    assert entry.connector_id == _CONNECTOR
    assert entry.target_id is None
    assert entry.reason == "unattended substrate build"
    assert entry.created_by_sub == _CREATOR
    assert entry.revoked_at is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field, payload_kwargs",
    [
        ("op_id", {"op_id": "*"}),
        ("op_id", {"op_id": "vmware.composite.vm.*"}),
        ("connector_id", {"connector_id": "vmware-*"}),
        ("principal_sub", {"principal_sub": "svc:*"}),
    ],
)
async def test_create_refuses_wildcards(field: str, payload_kwargs: dict[str, str]) -> None:
    """Any glob in op_id / connector_id / principal_sub is refused (#3151)."""
    svc = ServicePrincipalGrantService()
    with pytest.raises(GrantValidationError) as exc:
        await svc.create(_TENANT_ID, _CREATOR, _payload(**payload_kwargs))
    assert field in str(exc.value)
    assert "wildcard" in str(exc.value).lower()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "op_id",
    [
        # vCenter ?action= governance keys carry a literal query string as
        # part of their exact op id (vm.power / vm.deploy / host-software).
        "POST:/vcenter/vm/{vm}/power?action=start",
        "POST:/vcenter/vm/{vm}/guest/power?action=shutdown",
        "POST:/vcenter/ovf/library-item/{ovfLibraryItemId}?action=deploy",
        # multi-param, including a hyphenated param name (vmw-task).
        "POST:/esx/settings/hosts/{host}/software?action=apply&vmw-task=true",
    ],
)
async def test_create_accepts_literal_query_string_op_id(op_id: str) -> None:
    """A literal ``?action=`` query string on an op_id is exact, not a glob."""
    svc = ServicePrincipalGrantService()
    (entry,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id=op_id))
    assert entry.op_id == op_id


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "op_id",
    [
        "POST:/vcenter/vm/*",  # glob in the path
        "POST:/vcenter/vm/{vm}/power?action=*",  # glob in the value
        "POST:/vcenter/vm/?",  # bare ? (no key=value)
        "POST:/x?",  # ? with nothing after it
        "POST:/x?a",  # key with no '='
        "POST:/x?a=b?c=d",  # a second '?' (not '&')
        "*.delete",  # typed-op glob
    ],
)
async def test_create_refuses_malformed_query_or_glob_op_id(op_id: str) -> None:
    """A malformed ``?`` use or any ``*`` in op_id is still refused."""
    svc = ServicePrincipalGrantService()
    with pytest.raises(GrantValidationError) as exc:
        await svc.create(_TENANT_ID, _CREATOR, _payload(op_id=op_id))
    assert "op_id" in str(exc.value)
    assert "wildcard" in str(exc.value).lower()


@pytest.mark.asyncio
async def test_query_string_grant_round_trips_to_find_live_grant(
    session: AsyncSession,
) -> None:
    """A query-param op id is created and matched by an exact-string dispatch.

    Regression for the defect where ``?action=`` op ids were refused as
    wildcards: without a creatable grant, the power/deploy composite sub-ops
    always parked for service principals. Grant matching is exact string
    equality, so the same string used to create must match at dispatch.
    """
    op_id = "POST:/vcenter/vm/{vm}/power?action=start"
    svc = ServicePrincipalGrantService()
    (created,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id=op_id))

    matched = await find_live_grant(
        session,
        tenant_id=_TENANT_ID,
        principal_sub=_PRINCIPAL,
        op_id=op_id,
        connector_id=_CONNECTOR,
        target_id=None,
    )
    assert matched is not None
    assert matched.id == created.id
    assert matched.op_id == op_id


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "op_id",
    [
        "DELETE:/vcenter/vm/{vm}",
        "vault.sys.policy.delete",
        "argocd.app.destroy",
        "keycloak.user.remove",
        "vault.token.purge",
    ],
)
async def test_create_refuses_delete_shaped_by_pattern(op_id: str) -> None:
    """Delete-shaped ops are never grantable — refused by configured pattern."""
    svc = ServicePrincipalGrantService()
    with pytest.raises(GrantValidationError) as exc:
        await svc.create(_TENANT_ID, _CREATOR, _payload(op_id=op_id))
    assert "delete-shaped" in str(exc.value)


_VIM_DELETE_OP_IDS = (
    "POST:/VirtualMachine/{moId}/Destroy_Task",
    "POST:/VirtualApp/{moId}/Destroy_Task",
    "POST:/HostNetworkSystem/{moId}/RemovePortGroup",
    "POST:/FileManager/{moId}/DeleteDatastoreFile_Task",
    "POST:/VirtualMachine/{moId}/UnregisterVM",
)


async def _grant_rows_for(op_id: str) -> int:
    async with get_sessionmaker()() as s:
        count = await s.execute(
            select(func.count())
            .select_from(ServicePrincipalGrant)
            .where(ServicePrincipalGrant.op_id == op_id)
        )
        return int(count.scalar_one())


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", _VIM_DELETE_OP_IDS)
async def test_create_refuses_vendor_delete_action_name(op_id: str) -> None:
    """A VI-JSON delete is a POST, so only its action name says it is a delete (#4632)."""
    svc = ServicePrincipalGrantService()
    with pytest.raises(GrantValidationError) as exc:
        await svc.create(_TENANT_ID, _CREATOR, _payload(op_id=op_id))
    action_name = op_id.rsplit("/", 1)[-1]
    assert f"is a delete (vendor action name {action_name!r})" in str(exc.value)
    assert await _grant_rows_for(op_id) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "op_id",
    ["POST:/VirtualMachine/{moId}/Destroyer_Task", "POST:/VirtualMachine/{moId}/Reset_Task"],
)
async def test_create_allows_names_that_only_look_like_a_delete(op_id: str) -> None:
    """The same lookalike pair the parser test uses stays grantable."""
    svc = ServicePrincipalGrantService()
    (row,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id=op_id))
    assert row.op_id == op_id


@pytest.mark.asyncio
async def test_create_refuses_vendor_delete_action_name_that_no_pattern_lists() -> None:
    """The action-name sign works without a list of delete names."""
    svc = ServicePrincipalGrantService()
    with pytest.raises(GrantValidationError) as exc:
        await svc.create(
            _TENANT_ID, _CREATOR, _payload(op_id="POST:/VirtualMachine/{moId}/Destroy_Task")
        )
    assert "vendor action name 'Destroy_Task'" in str(exc.value)


def _service_operator() -> Operator:
    return Operator(
        sub=_PRINCIPAL,
        raw_jwt="svc-jwt",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
    )


async def _seed_grant_row(op_id: str) -> None:
    """Write a grant row straight into the database, bypassing create's review."""
    async with get_sessionmaker()() as s:
        s.add(
            ServicePrincipalGrant(
                tenant_id=_TENANT_ID,
                principal_sub=_PRINCIPAL,
                op_id=op_id,
                connector_id=_CONNECTOR,
                reason="written before the rule existed",
                created_by_sub=_CREATOR,
            )
        )
        await s.commit()


async def _grant_use_audit_rows() -> int:
    async with get_sessionmaker()() as s:
        count = await s.execute(
            select(func.count()).select_from(AuditLog).where(AuditLog.path == "approval.decision")
        )
        return int(count.scalar_one())


@pytest.mark.asyncio
async def test_existing_grant_row_still_clears_an_ordinary_write() -> None:
    """Control: the same seeded-row path auto-approves a non-delete inner step."""
    op_id = "POST:/PropertyCollector/{moId}/RetrievePropertiesEx"
    await _seed_grant_row(op_id)
    descriptor = EndpointDescriptor(
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        op_id=op_id,
        source_kind="composite",
        safety_level="caution",
        requires_approval=False,
        parameter_schema={},
    )

    grant_id = await consult_and_record_grant(
        operator=_service_operator(),
        descriptor=descriptor,
        target=None,
        connector_id=_CONNECTOR,
    )

    assert grant_id is not None
    assert await _grant_use_audit_rows() == 1


def test_a_stored_secret_read_class_cannot_be_granted() -> None:
    """A class a connector's safety floor stored on the row counts like the op id."""
    assert credential_grant_reason("GET:/clients") is None
    assert credential_grant_reason("GET:/clients", "credential_read") is not None
    assert credential_grant_reason("GET:/clients", "write") is None


@pytest.mark.asyncio
async def test_decide_only_consult_reports_the_grant_but_records_no_use() -> None:
    """``record=False`` answers "would a grant clear this?" and writes nothing (#4923).

    The preview asks the policy gate what the dispatcher would do; a grant
    that would clear the call is reported, but its use is not recorded, so
    a preview never shows up as an auto-approval on the audit ledger.
    """
    op_id = "POST:/PropertyCollector/{moId}/RetrievePropertiesEx"
    await _seed_grant_row(op_id)
    descriptor = EndpointDescriptor(
        product="vmware",
        version="9.0",
        impl_id="vmware-rest",
        op_id=op_id,
        source_kind="composite",
        safety_level="caution",
        requires_approval=False,
        parameter_schema={},
    )

    grant_id = await consult_and_record_grant(
        operator=_service_operator(),
        descriptor=descriptor,
        target=None,
        connector_id=_CONNECTOR,
        record=False,
    )

    assert grant_id is not None
    assert await _grant_use_audit_rows() == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("tenant_id", [_TENANT_ID, _OTHER_TENANT])
async def test_create_does_not_read_a_destructive_tag(tenant_id: uuid.UUID) -> None:
    """A free-form ``destructive`` tag is for grouping and display: it refuses no grant.

    Each tenant has its own tagged row of the op; the grant of each is made.
    """
    async with get_sessionmaker()() as s:
        s.add(
            EndpointDescriptor(
                tenant_id=tenant_id,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id="vault.sys.seal",
                source_kind="typed",
                method="POST",
                safety_level="dangerous",
                tags=["write", "destructive", "Destructive", ""],
                is_enabled=True,
            )
        )
        await s.commit()

    svc = ServicePrincipalGrantService()
    payload = _payload(op_id="vault.sys.seal", connector_id="vault-1.x")
    (entry,) = await svc.create(tenant_id, _CREATOR, payload)
    assert entry.op_id == "vault.sys.seal"


@pytest.mark.asyncio
@pytest.mark.parametrize("tenant_id", [_TENANT_ID, _OTHER_TENANT])
async def test_create_refuses_a_token_revoke_in_every_tenant(tenant_id: uuid.UUID) -> None:
    """``vault.token.revoke_accessor`` declares that a person approves each call.

    The declaration, not a tag, keeps the op out of every standing grant.
    """
    svc = ServicePrincipalGrantService()
    payload = _payload(op_id="vault.token.revoke_accessor", connector_id="vault-1.x")
    with pytest.raises(GrantValidationError, match="a person approves each call"):
        await svc.create(tenant_id, _CREATOR, payload)


@pytest.mark.asyncio
async def test_create_refuses_destructive_tier_descriptor() -> None:
    """An op whose descriptor is in the ``destructive`` safety tier (#3183) is
    refused at grant creation, even without a delete-shaped name — the
    tier itself is the authoritative signal.
    """
    async with get_sessionmaker()() as s:
        s.add(
            EndpointDescriptor(
                tenant_id=_TENANT_ID,
                product="vault",
                version="1.x",
                impl_id="vault",
                op_id="vault.sys.rekey",
                source_kind="typed",
                method="POST",
                safety_level="destructive",
                tags=["write"],
                is_enabled=True,
            )
        )
        await s.commit()

    svc = ServicePrincipalGrantService()
    payload = _payload(op_id="vault.sys.rekey", connector_id="vault-1.x")
    with pytest.raises(GrantValidationError) as exc:
        await svc.create(_TENANT_ID, _CREATOR, payload)
    assert "destructive" in str(exc.value)


@pytest.mark.asyncio
async def test_create_refuses_past_and_naive_expiry() -> None:
    """A past or timezone-naive ``expires_at`` is refused."""
    svc = ServicePrincipalGrantService()
    with pytest.raises(GrantValidationError):
        await svc.create(
            _TENANT_ID, _CREATOR, _payload(expires_at=datetime.now(UTC) - timedelta(hours=1))
        )
    # A future but timezone-naive expiry is refused (must be tz-aware).
    naive_future = datetime(2999, 1, 1)
    with pytest.raises(GrantValidationError):
        await svc.create(_TENANT_ID, _CREATOR, _payload(expires_at=naive_future))


@pytest.mark.asyncio
async def test_create_refuses_duplicate_active_grant() -> None:
    """A second active grant for the same fully-scoped key is refused."""
    svc = ServicePrincipalGrantService()
    await svc.create(_TENANT_ID, _CREATOR, _payload(op_id="vmware.composite.vm.power"))
    with pytest.raises(GrantValidationError) as exc:
        await svc.create(_TENANT_ID, _CREATOR, _payload(op_id="vmware.composite.vm.power"))
    assert "already exists" in str(exc.value)


@pytest.mark.asyncio
async def test_revoke_is_soft_delete_and_allows_regrant() -> None:
    """Revoke stamps ``revoked_at`` (retains the row) and frees the key for re-grant."""
    svc = ServicePrincipalGrantService()
    op = "vmware.composite.vm.deploy"
    (entry,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id=op))

    assert await svc.revoke(_TENANT_ID, entry.id, "op-revoker") is True
    revoked = await svc.get(_TENANT_ID, entry.id)
    assert revoked is not None
    assert revoked.revoked_at is not None
    assert revoked.revoked_by_sub == "op-revoker"
    # No reason given → no reason stored (a reason is optional on revoke).
    assert revoked.revoked_reason is None

    # Re-revoking an already-revoked grant is a no-op → False (404 at the boundary).
    assert await svc.revoke(_TENANT_ID, entry.id, "op-revoker") is False

    # The scope is free again: a fresh grant for the same key is accepted.
    (again,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id=op))
    assert again.id != entry.id


@pytest.mark.asyncio
async def test_revoke_stores_optional_reason() -> None:
    """A reason passed to revoke is stored as ``revoked_reason`` on the row (#3489)."""
    svc = ServicePrincipalGrantService()
    (entry,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id="vmware.composite.vm.update"))

    assert await svc.revoke(_TENANT_ID, entry.id, "op-revoker", reason="bot retired") is True
    revoked = await svc.get(_TENANT_ID, entry.id)
    assert revoked is not None
    assert revoked.revoked_reason == "bot retired"


@pytest.mark.asyncio
async def test_revoke_absent_and_cross_tenant_returns_false() -> None:
    """Revoke of an absent / cross-tenant id returns False (no cross-tenant leak)."""
    svc = ServicePrincipalGrantService()
    (entry,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id="vmware.composite.vm.clone"))
    assert await svc.revoke(_TENANT_ID, uuid.uuid4(), "x") is False
    assert await svc.revoke(_OTHER_TENANT, entry.id, "x") is False


@pytest.mark.asyncio
async def test_get_cross_tenant_returns_none() -> None:
    svc = ServicePrincipalGrantService()
    (entry,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id="vmware.composite.host.list"))
    assert await svc.get(_OTHER_TENANT, entry.id) is None


@pytest.mark.asyncio
async def test_list_excludes_revoked_by_default() -> None:
    """``list_`` hides revoked grants unless ``include_revoked=True``."""
    svc = ServicePrincipalGrantService()
    (live,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id="vmware.composite.snap.create"))
    (gone,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id="vmware.composite.snap.list"))
    await svc.revoke(_TENANT_ID, gone.id, "op-revoker")

    active = await svc.list_(_TENANT_ID, principal_sub=_PRINCIPAL)
    active_ids = {g.id for g in active}
    assert live.id in active_ids
    assert gone.id not in active_ids

    full = await svc.list_(_TENANT_ID, principal_sub=_PRINCIPAL, include_revoked=True)
    full_ids = {g.id for g in full}
    assert {live.id, gone.id} <= full_ids


@pytest.mark.asyncio
async def test_list_can_hide_expired_grants() -> None:
    """The explicit expiry filter keeps old REST list behavior by default."""
    svc = ServicePrincipalGrantService()
    (live,) = await svc.create(_TENANT_ID, _CREATOR, _payload(op_id="vmware.composite.vm.live"))
    (expired,) = await svc.create(
        _TENANT_ID,
        _CREATOR,
        _payload(
            op_id="vmware.composite.vm.expired",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        ),
    )
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as db_session, db_session.begin():
        await db_session.execute(
            update(ServicePrincipalGrant)
            .where(ServicePrincipalGrant.id == expired.id)
            .values(expires_at=datetime.now(UTC) - timedelta(hours=1))
        )

    historic = await svc.list_(_TENANT_ID, principal_sub=_PRINCIPAL)
    active = await svc.list_(
        _TENANT_ID,
        principal_sub=_PRINCIPAL,
        include_expired=False,
    )
    assert {live.id, expired.id} <= {entry.id for entry in historic}
    assert live.id in {entry.id for entry in active}
    assert expired.id not in {entry.id for entry in active}


# ---------------------------------------------------------------------------
# A grant that ended but was never revoked does not block a new one (#5424)
# ---------------------------------------------------------------------------

_SHAPES = ("targetless", "targeted")
_SHAPE_TARGET = uuid.UUID("00000000-0000-0000-0000-000000005424")


def _shape_payload(shape: str, op_id: str, expires_at: datetime | None) -> ServiceGrantCreate:
    """One grant of each shape: no target, or one target id."""
    return ServiceGrantCreate(
        principal_sub=_PRINCIPAL,
        op_id=op_id,
        connector_id=_CONNECTOR,
        target_ids=[_SHAPE_TARGET] if shape == "targeted" else [],
        reason="one-day test run",
        expires_at=expires_at,
    )


async def _end_grant(grant_id: uuid.UUID) -> None:
    """Move a grant's expiry into the past, as if its time ran out."""
    async with get_sessionmaker()() as db_session, db_session.begin():
        await db_session.execute(
            update(ServicePrincipalGrant)
            .where(ServicePrincipalGrant.id == grant_id)
            .values(expires_at=datetime.now(UTC) - timedelta(days=1))
        )


async def _replaced_at(grant_id: uuid.UUID) -> datetime | None:
    async with get_sessionmaker()() as db_session:
        row = await db_session.get(ServicePrincipalGrant, grant_id)
        assert row is not None
        return row.replaced_at


@pytest.mark.asyncio
@pytest.mark.parametrize("shape", _SHAPES)
async def test_ended_grant_does_not_block_a_new_grant_with_the_same_key(shape: str) -> None:
    """An ended, never revoked grant frees its key; the old row stays in the history."""
    await _seed_target("shape-target", target_id=_SHAPE_TARGET)
    svc = ServicePrincipalGrantService()
    op_id = f"vmware.composite.vm.{shape}_ended"
    (ended,) = await svc.create(
        _TENANT_ID, _CREATOR, _shape_payload(shape, op_id, datetime.now(UTC) + timedelta(days=1))
    )
    await _end_grant(ended.id)

    (again,) = await svc.create(
        _TENANT_ID, _CREATOR, _shape_payload(shape, op_id, datetime.now(UTC) + timedelta(days=1))
    )
    assert again.id != ended.id
    assert again.revoked_at is None
    assert await _replaced_at(ended.id) is not None
    assert await _replaced_at(again.id) is None

    old = await svc.get(_TENANT_ID, ended.id)
    assert old is not None
    assert old.revoked_at is None
    assert old.expires_at is not None
    listed = await svc.list_(_TENANT_ID, principal_sub=_PRINCIPAL, include_expired=True)
    assert {ended.id, again.id} <= {entry.id for entry in listed}
    live = await svc.list_(_TENANT_ID, principal_sub=_PRINCIPAL, include_expired=False)
    assert ended.id not in {entry.id for entry in live}

    # The new grant has not ended, so it still blocks a third one.
    with pytest.raises(GrantValidationError, match="already exists"):
        await svc.create(_TENANT_ID, _CREATOR, _shape_payload(shape, op_id, None))


@pytest.mark.asyncio
@pytest.mark.parametrize("shape", _SHAPES)
async def test_grant_that_has_not_ended_still_blocks_a_second_one(shape: str) -> None:
    """A live grant with an expiry in the future still refuses a duplicate."""
    await _seed_target("shape-target", target_id=_SHAPE_TARGET)
    svc = ServicePrincipalGrantService()
    op_id = f"vmware.composite.vm.{shape}_live"
    (live,) = await svc.create(
        _TENANT_ID, _CREATOR, _shape_payload(shape, op_id, datetime.now(UTC) + timedelta(hours=1))
    )
    with pytest.raises(GrantValidationError, match="already exists; revoke it first"):
        await svc.create(_TENANT_ID, _CREATOR, _shape_payload(shape, op_id, None))
    assert await _replaced_at(live.id) is None
    assert await _grant_rows_for(op_id) == 1


@pytest.mark.asyncio
async def test_ended_grant_of_another_key_is_not_marked() -> None:
    """Only the ended grant with the exact same key is marked; others keep their state."""
    await _seed_target("shape-target", target_id=_SHAPE_TARGET)
    svc = ServicePrincipalGrantService()
    op_id = "vmware.composite.vm.key_check"
    (other_principal,) = await svc.create(
        _TENANT_ID,
        _CREATOR,
        _payload(
            op_id=op_id,
            principal_sub="svc:other-bot",
            expires_at=datetime.now(UTC) + timedelta(days=1),
        ),
    )
    (other_shape,) = await svc.create(
        _TENANT_ID,
        _CREATOR,
        _shape_payload("targeted", op_id, datetime.now(UTC) + timedelta(days=1)),
    )
    await _end_grant(other_principal.id)
    await _end_grant(other_shape.id)

    await svc.create(_TENANT_ID, _CREATOR, _payload(op_id=op_id))
    assert await _replaced_at(other_principal.id) is None
    assert await _replaced_at(other_shape.id) is None


# ---------------------------------------------------------------------------
# Explicit target lists (#3111)
# ---------------------------------------------------------------------------


async def _seed_target(
    name: str,
    *,
    deleted: bool = False,
    tenant_id: uuid.UUID = _TENANT_ID,
    target_id: uuid.UUID | None = None,
) -> uuid.UUID:
    target_id = target_id or uuid.uuid4()
    async with get_sessionmaker()() as s, s.begin():
        s.add(
            Target(
                id=target_id,
                tenant_id=tenant_id,
                name=name,
                aliases=[],
                product="vmware",
                host=f"{name}.test",
                port=443,
                deleted_at=datetime.now(UTC) if deleted else None,
            )
        )
    return target_id


def _list_payload(
    *target_ids: uuid.UUID, op_id: str = "vmware.composite.vm.create"
) -> ServiceGrantCreate:
    return ServiceGrantCreate(
        principal_sub=_PRINCIPAL,
        op_id=op_id,
        connector_id=_CONNECTOR,
        target_ids=list(target_ids),
        reason="build on two named hosts",
    )


async def _match(
    session: AsyncSession, target_id: uuid.UUID | None
) -> ServicePrincipalGrant | None:
    return await find_live_grant(
        session,
        tenant_id=_TENANT_ID,
        principal_sub=_PRINCIPAL,
        op_id="vmware.composite.vm.create",
        connector_id=_CONNECTOR,
        target_id=target_id,
    )


@pytest.mark.asyncio
async def test_a_grant_with_two_targets_covers_each_and_a_third_waits(
    session: AsyncSession,
) -> None:
    """One grant per named target: a call on each is covered, a call on a third is not."""
    first = await _seed_target("esx-01")
    second = await _seed_target("esx-02")
    third = await _seed_target("esx-03")
    svc = ServicePrincipalGrantService()

    created = await svc.create(_TENANT_ID, _CREATOR, _list_payload(first, second))

    assert [entry.target_id for entry in created] == [first, second]
    assert len({entry.id for entry in created}) == 2
    for target_id, entry in ((first, created[0]), (second, created[1])):
        matched = await _match(session, target_id)
        assert matched is not None
        assert matched.id == entry.id
        assert matched.target_id == target_id
    assert await _match(session, third) is None
    assert await _match(session, None) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("where", ["other_tenant", "deleted", "unknown"])
async def test_a_target_not_in_the_tenant_refuses_the_whole_list(where: str) -> None:
    """A target of another tenant, a deleted target or an unknown id: no grant is made."""
    own = await _seed_target("esx-01")
    if where == "other_tenant":
        bad = await _seed_target("esx-01", tenant_id=_OTHER_TENANT)
    elif where == "deleted":
        bad = await _seed_target("esx-gone", deleted=True)
    else:
        bad = uuid.uuid4()
    svc = ServicePrincipalGrantService()

    with pytest.raises(GrantValidationError, match=f"target {bad} was not found in this tenant"):
        await svc.create(_TENANT_ID, _CREATOR, _list_payload(own, bad))

    assert await svc.list_(_TENANT_ID, include_revoked=True) == []
    assert await svc.list_(_OTHER_TENANT, include_revoked=True) == []


@pytest.mark.asyncio
async def test_one_target_with_a_live_grant_refuses_the_whole_list() -> None:
    """A duplicate on one target rolls back the rows of the other targets."""
    first = await _seed_target("esx-01")
    second = await _seed_target("esx-02")
    svc = ServicePrincipalGrantService()
    (existing,) = await svc.create(_TENANT_ID, _CREATOR, _list_payload(first))

    with pytest.raises(GrantValidationError, match=f"target {first} already exists"):
        await svc.create(_TENANT_ID, _CREATOR, _list_payload(second, first))

    assert [entry.id for entry in await svc.list_(_TENANT_ID)] == [existing.id]


@pytest.mark.asyncio
async def test_a_grant_for_another_tenant_covers_no_call_in_this_tenant(
    session: AsyncSession,
) -> None:
    """The same target id and key in a second tenant does not cover a call here."""
    other_target = await _seed_target("esx-01", tenant_id=_OTHER_TENANT)
    svc = ServicePrincipalGrantService()
    await svc.create(_OTHER_TENANT, _CREATOR, _list_payload(other_target))

    assert await _match(session, other_target) is None


@pytest.mark.parametrize(
    "fields",
    [
        {"target_product": "vmware"},
        {"target_name_pattern": "esx-*"},
        {"target_id": str(uuid.uuid4())},
        {"target_ids": ["*"]},
        {"target_ids": ["esx-*"]},
        {"target_ids": [""]},
        {"target_ids": "esx-01"},
        {"target_ids": None},
        {"target_ids": [str(uuid.UUID(int=n)) for n in range(51)]},
    ],
)
def test_the_body_refuses_a_target_pattern_or_a_bad_list(fields: dict[str, object]) -> None:
    """No wildcard, no pattern, no product, no old single field, no list longer than 50."""
    with pytest.raises(ValidationError):
        ServiceGrantCreate.model_validate(
            {
                "principal_sub": _PRINCIPAL,
                "op_id": "vmware.composite.vm.create",
                "connector_id": _CONNECTOR,
                "reason": "x",
                **fields,
            }
        )


def test_the_body_refuses_a_target_named_twice() -> None:
    target = str(uuid.uuid4())
    with pytest.raises(ValidationError, match="more than once"):
        ServiceGrantCreate.model_validate(
            {
                "principal_sub": _PRINCIPAL,
                "op_id": "vmware.composite.vm.create",
                "connector_id": _CONNECTOR,
                "reason": "x",
                "target_ids": [target, target.upper()],
            }
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "selector",
    [
        {"target_product": "vmware"},
        {"target_name_pattern": "esx-*"},
        {"target_product": "vmware", "target_name_pattern": "*"},
    ],
)
async def test_a_selector_row_of_an_older_release_covers_nothing(
    session: AsyncSession, selector: dict[str, str]
) -> None:
    """A live row with a product or a name pattern matches no call, with or without a target."""
    target = await _seed_target("esx-01")
    async with get_sessionmaker()() as s, s.begin():
        s.add(
            ServicePrincipalGrant(
                tenant_id=_TENANT_ID,
                principal_sub=_PRINCIPAL,
                op_id="vmware.composite.vm.create",
                connector_id=_CONNECTOR,
                target_id=None,
                reason="old selector grant",
                created_by_sub=_CREATOR,
                **selector,
            )
        )

    assert await _match(session, target) is None
    assert await _match(session, None) is None

    # The grant list marks it: it covers nothing, and the fix names target ids.
    svc = ServicePrincipalGrantService()
    (listed,) = await svc.list_(_TENANT_ID)
    assert listed.orphaned is True
    assert listed.orphan_remediation is not None
    assert "covers nothing" in listed.orphan_remediation
    assert "names each target by its id" in listed.orphan_remediation
    shown = await svc.get(_TENANT_ID, listed.id)
    assert shown is not None
    assert shown.orphaned is True


@pytest.mark.asyncio
async def test_null_target_only_park_hint_fires_for_target_scoped_dispatch(
    session: AsyncSession,
) -> None:
    """A target-scoped dispatch with only a null-target grant surfaces the #3349 hint."""
    svc = ServicePrincipalGrantService()
    await svc.create(_TENANT_ID, _CREATOR, _payload(op_id="vmware.composite.vm.create"))

    hint = await null_target_only_park_hint(
        session,
        tenant_id=_TENANT_ID,
        principal_sub=_PRINCIPAL,
        op_id="vmware.composite.vm.create",
        connector_id=_CONNECTOR,
        target_id=uuid.uuid4(),
    )
    assert hint is not None
    assert "standing grant with no target" in hint
    assert "Make a grant that names this target" in hint
    assert "pattern" not in hint

    # A targetless dispatch has no mismatch to name.
    assert (
        await null_target_only_park_hint(
            session,
            tenant_id=_TENANT_ID,
            principal_sub=_PRINCIPAL,
            op_id="vmware.composite.vm.create",
            connector_id=_CONNECTOR,
            target_id=None,
        )
    ) is None


# ---------------------------------------------------------------------------
# Orphaned grants (#3430)
# ---------------------------------------------------------------------------


async def _soft_delete_target(target_id: uuid.UUID) -> None:
    async with get_sessionmaker()() as s, s.begin():
        await s.execute(
            update(Target).where(Target.id == target_id).values(deleted_at=datetime.now(UTC))
        )


@pytest.mark.asyncio
async def test_grant_on_re_registered_target_is_orphaned_with_remediation() -> None:
    """Delete + register again under a new id: the old grant reads as orphaned.

    The live-target grant and a targetless grant are not flagged. The
    orphaned grant is not revoked (read-time classification only).
    """
    svc = ServicePrincipalGrantService()
    old_id = await _seed_target("sddc-mgr")
    other_id = await _seed_target("sddc-mgr-2")
    orphan, kept = await svc.create(_TENANT_ID, _CREATOR, _list_payload(old_id, other_id))
    assert orphan.orphaned is False

    # Tear down and rebuild: the old row is soft-deleted, the new row gets a new id.
    await _soft_delete_target(old_id)
    new_id = await _seed_target("sddc-mgr")
    (live,) = await svc.create(_TENANT_ID, _CREATOR, _payload(target_id=new_id))
    (targetless,) = await svc.create(
        _TENANT_ID, _CREATOR, _payload(op_id="vmware.composite.vm.power")
    )

    listed = {g.id: g for g in await svc.list_(_TENANT_ID)}
    assert listed[orphan.id].orphaned is True
    remediation = listed[orphan.id].orphan_remediation
    assert remediation is not None
    assert str(old_id) in remediation
    assert "names the target's new id" in remediation
    assert "revoke" in remediation
    assert "pattern" not in remediation
    for ok in (kept, live, targetless):
        assert listed[ok.id].orphaned is False
        assert listed[ok.id].orphan_remediation is None

    shown = await svc.get(_TENANT_ID, orphan.id)
    assert shown is not None
    assert shown.orphaned is True
    # Never auto-revoked: cleanup stays an operator decision.
    assert shown.revoked_at is None


@pytest.mark.asyncio
async def test_revoked_grant_on_deleted_target_is_not_flagged() -> None:
    """A revoked grant is already cleaned up, so it is not called orphaned."""
    svc = ServicePrincipalGrantService()
    target_id = await _seed_target("gone")
    (entry,) = await svc.create(_TENANT_ID, _CREATOR, _payload(target_id=target_id))
    await _soft_delete_target(target_id)
    shown = await svc.get(_TENANT_ID, entry.id)
    assert shown is not None
    assert shown.orphaned is True
    assert await svc.revoke(_TENANT_ID, entry.id, _CREATOR)

    history = {g.id: g for g in await svc.list_(_TENANT_ID, include_revoked=True)}
    assert history[entry.id].orphaned is False
    assert history[entry.id].orphan_remediation is None
