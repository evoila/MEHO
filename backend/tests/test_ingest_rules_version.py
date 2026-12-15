# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An import under a more exact version label keeps the catalog's safety rules (#8129).

The catalog keeps a product's safety overlay and allow list under one
version (here ``1.0``). An import under ``1.0.2`` must get the same rules,
keep its own label in the connector name, and store ``rules_version``
``1.0`` on each row. A label that belongs to no catalog version is refused,
and stores nothing. These tests check that:

* the label matching picks the right catalog version, or refuses;
* the overlay and the allow list hold for an import under ``1.0.2``;
* a refused import stores nothing, in its own tenant and in another one;
* one new import raises rows that an older import stored too weak;
* the review of stored rows uses the stored version, and flags a row whose
  label belongs to no catalog version.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select, update

from meho_backplane.api.v1.connector_tenant_settings import (
    TenantSettingBody,
    set_tenant_operation_setting_endpoint,
)
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.operations.ingest import (
    IngestionPipelineService,
    SpecSource,
    parse_openapi,
    register_ingested_operations,
)
from meho_backplane.operations.ingest import catalog as catalog_module
from meho_backplane.operations.ingest import safety_floors as safety_floors_module
from meho_backplane.operations.ingest._internals import (
    ConnectorScope,
    apply_op_overrides,
    cascade_is_enabled,
)
from meho_backplane.operations.ingest._llm_grouping_internals import build_connector_id
from meho_backplane.operations.ingest.catalog import parse_catalog
from meho_backplane.operations.ingest.delete_review import build_delete_review
from meho_backplane.operations.ingest.exceptions import UncoveredVersionLabel
from meho_backplane.operations.ingest.rules_version import (
    UnknownRulesVersionError,
    rules_version_for,
)
from meho_backplane.operations.ingest.schemas import EndpointDescriptorProto
from meho_backplane.operations.ingest.service import ReviewService
from meho_backplane.operations.tenant_operation_settings import (
    OperationDisallowedByAllowlistError,
    load_tenant_settings,
    set_group_setting,
    set_operation_setting,
)
from meho_backplane.settings import get_settings

_PRODUCT = "rulesfixture"
_IMPL_ID = "rulesfixture-rest"
_LABEL = "1.0.2"

_CATALOG = f"""
entries:
  - product: {_PRODUCT}
    version: "1.0"
    impl_id: {_IMPL_ID}
    requires_connector_class: RulesFixtureConnector
    safety_overlay:
      - method: POST
        path: /vms/{{id}}/power-on
        safety_level: dangerous
        requires_approval: true
      - method: DELETE
        path: /vms/{{id}}
        safety_level: destructive
        requires_approval: true
    op_allowlist:
      - method: POST
        path: /vms/{{id}}/power-on
      - method: DELETE
        path: /vms/{{id}}
      - method: GET
        path: /vms
  - product: {_PRODUCT}
    version: "1"
    impl_id: {_IMPL_ID}
    requires_connector_class: RulesFixtureConnector
  - product: {_PRODUCT}
    version: "3.x"
    impl_id: {_IMPL_ID}
    requires_connector_class: RulesFixtureConnector
  - product: {_PRODUCT}
    version: "3"
    impl_id: {_IMPL_ID}
    requires_connector_class: RulesFixtureConnector
  - product: {_PRODUCT}
    version: "4.x"
    impl_id: {_IMPL_ID}
    requires_connector_class: RulesFixtureConnector
"""

_SPEC = """
openapi: 3.1.0
info: {title: rules fixture, version: '1.0.2'}
paths:
  /vms:
    get:
      operationId: listVms
      responses: {'200': {description: ok}}
  /vms/{id}/power-on:
    post:
      operationId: powerOn
      responses: {'200': {description: ok}}
  /vms/{id}:
    delete:
      operationId: deleteVm
      responses: {'200': {description: ok}}
  /admin/wipe:
    post:
      operationId: wipeAll
      responses: {'200': {description: ok}}
"""

_POWER_ON = "POST:/vms/{id}/power-on"
_DELETE = "DELETE:/vms/{id}"
_WIPE = "POST:/admin/wipe"


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _clear_connector_registry() -> Iterator[None]:
    clear_registry()
    yield
    clear_registry()


@pytest.fixture(autouse=True)
def _catalog(monkeypatch: pytest.MonkeyPatch) -> None:
    catalog = parse_catalog(_CATALOG)
    monkeypatch.setattr(catalog_module, "load_catalog", lambda: catalog)


@pytest.fixture
def embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


async def _import(
    service: AsyncMock, *, version: str = _LABEL, tenant_id: uuid.UUID | None = None
) -> None:
    await register_ingested_operations(
        product=_PRODUCT,
        version=version,
        impl_id=_IMPL_ID,
        spec_source="rules-fixture.yaml",
        operations=parse_openapi("file:///rules-fixture.yaml", content=_SPEC),
        tenant_id=tenant_id,
        embedding_service=service,
    )


async def _rows(tenant_id: uuid.UUID | None = None) -> dict[str, EndpointDescriptor]:
    async with get_sessionmaker()() as session:
        stmt = select(EndpointDescriptor).where(EndpointDescriptor.product == _PRODUCT)
        stmt = stmt.where(
            EndpointDescriptor.tenant_id.is_(None)
            if tenant_id is None
            else EndpointDescriptor.tenant_id == tenant_id
        )
        return {row.op_id: row for row in (await session.execute(stmt)).scalars()}


# -- label matching ------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("1.0", "1.0"),
        ("1.0.2", "1.0"),
        ("1.0.0.7", "1.0"),
        ("1.5", "1"),
        ("1.01", "1"),
        ("3.11", "3"),
        ("4.11", "4.x"),
    ],
)
def test_a_label_gets_the_most_exact_catalog_version(label: str, expected: str) -> None:
    assert rules_version_for(product=_PRODUCT, version=label, impl_id=_IMPL_ID) == expected


@pytest.mark.parametrize(
    "label", ["10.0", "2.0", "2.01", "1.0U3", "latest", "", "1.0.", "1.\u0660"]
)
def test_a_label_of_no_catalog_version_is_refused(label: str) -> None:
    with pytest.raises(UnknownRulesVersionError) as caught:
        rules_version_for(product=_PRODUCT, version=label, impl_id=_IMPL_ID)
    # REST answers 422 and MCP answers -32602 for this kind of error.
    assert isinstance(caught.value, UncoveredVersionLabel)
    assert "1, 1.0, 3, 3.x, 4.x" in str(caught.value)


def test_a_product_with_no_catalog_row_keeps_its_label() -> None:
    assert rules_version_for(product="nocatalog", version="7.3.1", impl_id="nocatalog") is None


@pytest.mark.asyncio
async def test_the_pipeline_refuses_an_unknown_label_before_any_download() -> None:
    """The refusal comes first, also for a dry run; example.test is never fetched."""
    operator = Operator(
        sub="platform-admin",
        raw_jwt="test-jwt",
        tenant_id=uuid.uuid4(),
        tenant_role=TenantRole.TENANT_ADMIN,
        platform_admin=True,
    )
    with pytest.raises(UnknownRulesVersionError):
        await IngestionPipelineService(operator=operator).ingest(
            product=_PRODUCT,
            version="2.0",
            impl_id=_IMPL_ID,
            specs=[SpecSource(uri="https://example.test/spec.yaml")],
            tenant_id=None,
            dry_run=True,
        )
    assert await _rows() == {}


# -- import --------------------------------------------------------------------


@pytest.mark.asyncio
async def test_an_import_under_a_patch_label_keeps_the_overlay_and_allow_list(
    embedding_service: AsyncMock,
) -> None:
    await _import(embedding_service)

    rows = await _rows()
    # The allow list of catalog version 1.0 drops the operation it does not name.
    assert _WIPE not in rows
    assert sorted(rows) == sorted(["GET:/vms", _POWER_ON, _DELETE])
    power_on = rows[_POWER_ON]
    assert (power_on.safety_level, power_on.requires_approval) == ("dangerous", True)
    assert rows[_DELETE].safety_level == "destructive"
    # The typed label stays in the connector name; the rules version is stored.
    assert {row.version for row in rows.values()} == {_LABEL}
    assert {row.rules_version for row in rows.values()} == {"1.0"}


@pytest.mark.asyncio
async def test_an_import_of_an_unknown_label_stores_nothing(embedding_service: AsyncMock) -> None:
    with pytest.raises(UnknownRulesVersionError):
        await _import(embedding_service, version="2.0")
    assert await _rows() == {}


@pytest.mark.asyncio
async def test_a_refused_import_in_a_second_tenant_leaves_both_tenants_alone(
    embedding_service: AsyncMock,
) -> None:
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _import(embedding_service, tenant_id=tenant_a)
    before = {
        op_id: (r.safety_level, r.rules_version) for op_id, r in (await _rows(tenant_a)).items()
    }

    with pytest.raises(UnknownRulesVersionError):
        await _import(embedding_service, version="2.0", tenant_id=tenant_b)

    assert await _rows(tenant_b) == {}
    after = {
        op_id: (r.safety_level, r.rules_version) for op_id, r in (await _rows(tenant_a)).items()
    }
    assert after == before
    assert await _rows() == {}

    await _import(embedding_service, version="1.0.5", tenant_id=tenant_b)
    rows_b = await _rows(tenant_b)
    assert {row.rules_version for row in rows_b.values()} == {"1.0"}
    assert rows_b[_POWER_ON].requires_approval is True
    assert len(await _rows(tenant_a)) == len(before)


@pytest.mark.asyncio
async def test_one_new_import_raises_rows_an_older_import_stored_too_weak(
    embedding_service: AsyncMock,
) -> None:
    """Before #8129 an import under 1.0.2 skipped the overlay and stored no version."""
    await _import(embedding_service)
    async with get_sessionmaker()() as session:
        await session.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.product == _PRODUCT, EndpointDescriptor.op_id == _POWER_ON)
            .values(safety_level="caution", requires_approval=False, rules_version=None)
        )
        await session.commit()

    await _import(embedding_service)

    power_on = (await _rows())[_POWER_ON]
    assert (power_on.safety_level, power_on.requires_approval) == ("dangerous", True)
    assert power_on.rules_version == "1.0"


@pytest.mark.asyncio
async def test_one_new_import_removes_previously_admitted_forbidden_ops_per_tenant(
    embedding_service: AsyncMock,
) -> None:
    """Re-importing removes old forbidden rows per tenant so re-enable cannot expose them."""
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _import(embedding_service, tenant_id=tenant_a)
    await _import(embedding_service, tenant_id=tenant_b)

    # Seed an enabled forbidden operation in both tenants, simulating an older
    # patch-label import that skipped the catalog allowlist before #8129.
    async with get_sessionmaker()() as session:
        for tid in (tenant_a, tenant_b):
            session.add(
                EndpointDescriptor(
                    tenant_id=tid,
                    product=_PRODUCT,
                    version=_LABEL,
                    impl_id=_IMPL_ID,
                    op_id=_WIPE,
                    source_kind="ingested",
                    method="POST",
                    path="/admin/wipe",
                    tags=["spec:rules-fixture.yaml"],
                    parameter_schema={},
                    safety_level="caution",
                    requires_approval=False,
                    is_enabled=True,
                    rules_version=None,
                )
            )
        await session.commit()

    await _import(embedding_service, tenant_id=tenant_a)

    # Even after a subsequent connector enable cascade, the forbidden op stays gone
    # in tenant A while tenant B's rows remain untouched.
    scope_a = ConnectorScope(product=_PRODUCT, version=_LABEL, impl_id=_IMPL_ID, tenant_id=tenant_a)
    async with get_sessionmaker()() as session:
        await cascade_is_enabled(
            session, scope_a, [], target=True, excluded_op_ids=[], include_ungrouped=True
        )
        await session.commit()

    rows_a = await _rows(tenant_a)
    rows_b = await _rows(tenant_b)
    assert _WIPE not in rows_a
    assert rows_a[_POWER_ON].is_enabled is True
    assert rows_b[_WIPE].is_enabled is True


@pytest.mark.asyncio
async def test_enable_paths_refuse_preexisting_staged_forbidden_and_unknown_label_ops(
    embedding_service: AsyncMock,
) -> None:
    """Before any re-import, enable cascade and edit_op refuse forbidden or unknown-label ops."""
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _import(embedding_service, tenant_id=tenant_a)
    await _import(embedding_service, tenant_id=tenant_b)

    # Seed a staged (is_enabled=False) forbidden op in both tenants.
    async with get_sessionmaker()() as session:
        for tid in (tenant_a, tenant_b):
            session.add(
                EndpointDescriptor(
                    tenant_id=tid,
                    product=_PRODUCT,
                    version=_LABEL,
                    impl_id=_IMPL_ID,
                    op_id=_WIPE,
                    source_kind="ingested",
                    method="POST",
                    path="/admin/wipe",
                    tags=["spec:rules-fixture.yaml"],
                    parameter_schema={},
                    safety_level="caution",
                    requires_approval=False,
                    is_enabled=False,
                    rules_version=None,
                )
            )
        await session.commit()

    scope_a = ConnectorScope(product=_PRODUCT, version=_LABEL, impl_id=_IMPL_ID, tenant_id=tenant_a)
    async with get_sessionmaker()() as session:
        await cascade_is_enabled(
            session, scope_a, [], target=True, excluded_op_ids=[], include_ungrouped=True
        )
        await session.commit()

    rows_a = await _rows(tenant_a)
    rows_b = await _rows(tenant_b)
    assert rows_a[_POWER_ON].is_enabled is True
    assert rows_a[_WIPE].is_enabled is False
    # Tenant B is completely untouched by tenant A's enable cascade.
    assert rows_b[_POWER_ON].is_enabled is False
    assert rows_b[_WIPE].is_enabled is False

    # Direct per-op edit_op(is_enabled=True) also refuses the forbidden op and an unknown label.
    with pytest.raises(ValueError, match="allowlist"):
        apply_op_overrides(
            rows_a[_WIPE], custom_description=None, is_enabled=True, llm_instructions=None
        )
    unknown_row = EndpointDescriptor(
        tenant_id=tenant_a,
        product=_PRODUCT,
        version="2.0",
        impl_id=_IMPL_ID,
        op_id=_POWER_ON,
        source_kind="ingested",
        method="POST",
        path="/vms/{id}/power-on",
        tags=[],
        parameter_schema={},
        safety_level="caution",
        requires_approval=False,
        is_enabled=False,
        rules_version=None,
    )
    with pytest.raises(UnknownRulesVersionError, match="belongs to none of them"):
        apply_op_overrides(
            unknown_row, custom_description=None, is_enabled=True, llm_instructions=None
        )


@pytest.mark.asyncio
async def test_the_connector_floor_runs_under_the_rules_version(
    embedding_service: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[str] = []

    def floor(version: str, proto: EndpointDescriptorProto) -> EndpointDescriptorProto:
        seen.append(version)
        return proto

    monkeypatch.setitem(safety_floors_module._FLOORS, (_PRODUCT, _IMPL_ID), floor)

    await _import(embedding_service)

    assert seen
    assert set(seen) == {"1.0"}


# -- review of stored rows -----------------------------------------------------


def _stored_delete(*, version: str, rules_version: str | None) -> EndpointDescriptor:
    return EndpointDescriptor(
        product=_PRODUCT,
        version=version,
        impl_id=_IMPL_ID,
        op_id=_DELETE,
        source_kind="ingested",
        method="DELETE",
        path="/vms/{id}",
        tags=[],
        parameter_schema={},
        safety_level="dangerous",
        requires_approval=True,
        is_enabled=True,
        rules_version=rules_version,
    )


@pytest.mark.parametrize("rules_version", ["1.0", None])
def test_the_review_reads_rules_under_the_rules_version(rules_version: str | None) -> None:
    """A stored version is used; an older row without one gets it from its label."""
    scope = ConnectorScope(product=_PRODUCT, version=_LABEL, impl_id=_IMPL_ID, tenant_id=None)
    row = _stored_delete(version=_LABEL, rules_version=rules_version)

    [review] = build_delete_review([row], scope)

    assert review.expected_safety_level == "destructive"
    assert review.needs_correction is True


def test_the_review_flags_a_row_whose_label_belongs_to_no_catalog_version() -> None:
    scope = ConnectorScope(product=_PRODUCT, version="2.0", impl_id=_IMPL_ID, tenant_id=None)
    row = _stored_delete(version="2.0", rules_version=None)
    row.safety_level = "destructive"

    [review] = build_delete_review([row], scope)

    assert review.needs_correction is True
    assert "belongs to none of them" in review.reason


def test_the_review_flags_a_non_delete_post_row_with_unknown_label() -> None:
    """An unknown label is never hidden by the delete-shape filter."""
    scope = ConnectorScope(product=_PRODUCT, version="2.0", impl_id=_IMPL_ID, tenant_id=None)
    row = EndpointDescriptor(
        product=_PRODUCT,
        version="2.0",
        impl_id=_IMPL_ID,
        op_id=_POWER_ON,
        source_kind="ingested",
        method="POST",
        path="/vms/{id}/power-on",
        tags=[],
        parameter_schema={},
        safety_level="caution",
        requires_approval=False,
        is_enabled=True,
        rules_version=None,
    )

    [review] = build_delete_review([row], scope)

    assert review.op_id == _POWER_ON
    assert review.needs_correction is True
    assert "belongs to none of them" in review.reason


@pytest.mark.asyncio
async def test_catalog_version_removal_fails_closed_on_enable_and_review(
    embedding_service: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Removing a stored rules_version from the catalog fails closed on enable and review."""
    tenant_a = uuid.uuid4()
    await _import(embedding_service, tenant_id=tenant_a)
    assert (await _rows(tenant_a))[_POWER_ON].rules_version == "1.0"

    # Simulate an upgrade whose catalog now only has version "1.1" (removing "1.0" and "1").
    upgraded_catalog = parse_catalog(
        f"""
entries:
  - product: {_PRODUCT}
    version: "1.1"
    impl_id: {_IMPL_ID}
    requires_connector_class: RulesFixtureConnector
"""
    )
    monkeypatch.setattr(catalog_module, "load_catalog", lambda: upgraded_catalog)

    # Attach a staged group so we prove ReviewService.enable_connector raises and rolls back
    # instead of committing the group as enabled with zero operations.
    group_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(
            OperationGroup(
                id=group_id,
                tenant_id=tenant_a,
                product=_PRODUCT,
                version=_LABEL,
                impl_id=_IMPL_ID,
                group_key="vm-ops",
                name="VM ops",
                when_to_use="VM lifecycle",
                review_status="staged",
            )
        )
        await session.execute(
            update(EndpointDescriptor)
            .where(
                EndpointDescriptor.tenant_id == tenant_a,
                EndpointDescriptor.product == _PRODUCT,
            )
            .values(group_id=group_id)
        )
        await session.commit()

    operator = Operator(
        sub="tenant-admin",
        raw_jwt="test-jwt",
        tenant_id=tenant_a,
        tenant_role=TenantRole.TENANT_ADMIN,
    )
    connector_id = build_connector_id(_PRODUCT, _LABEL, _IMPL_ID)

    with pytest.raises(UnknownRulesVersionError):
        await ReviewService(operator=operator).enable_connector(connector_id, tenant_id=tenant_a)

    # Transaction rolled back: group stays staged and ops stay disabled.
    async with get_sessionmaker()() as session:
        group = await session.get(OperationGroup, group_id)
        assert group is not None
        assert group.review_status == "staged"

    rows_after = await _rows(tenant_a)
    assert rows_after[_POWER_ON].is_enabled is False
    with pytest.raises(UnknownRulesVersionError, match="belongs to none of them"):
        apply_op_overrides(
            rows_after[_POWER_ON],
            custom_description=None,
            is_enabled=True,
            llm_instructions=None,
        )

    payload = await ReviewService(operator=operator).get_review_payload(
        connector_id, tenant_id=tenant_a
    )
    flagged = {item.op_id: item for item in payload.delete_ops_below_destructive}
    assert _POWER_ON in flagged
    assert flagged[_POWER_ON].needs_correction is True
    assert "belongs to none of them" in flagged[_POWER_ON].reason


@pytest.mark.asyncio
async def test_review_service_flags_unknown_label_reads_and_destructive_rows() -> None:
    """ReviewService.get_review_payload flags unknown-label GET and destructive DELETE rows."""
    tenant_a = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add_all(
            [
                EndpointDescriptor(
                    tenant_id=tenant_a,
                    product=_PRODUCT,
                    version="2.0",
                    impl_id=_IMPL_ID,
                    op_id="GET:/vms",
                    source_kind="ingested",
                    method="GET",
                    path="/vms",
                    tags=[],
                    parameter_schema={},
                    safety_level="safe",
                    requires_approval=False,
                    is_enabled=False,
                    rules_version=None,
                ),
                EndpointDescriptor(
                    tenant_id=tenant_a,
                    product=_PRODUCT,
                    version="2.0",
                    impl_id=_IMPL_ID,
                    op_id=_DELETE,
                    source_kind="ingested",
                    method="DELETE",
                    path="/vms/{id}",
                    tags=[],
                    parameter_schema={},
                    safety_level="destructive",
                    requires_approval=True,
                    is_enabled=False,
                    rules_version=None,
                ),
            ]
        )
        await session.commit()

    operator = Operator(
        sub="tenant-admin",
        raw_jwt="test-jwt",
        tenant_id=tenant_a,
        tenant_role=TenantRole.TENANT_ADMIN,
    )
    payload = await ReviewService(operator=operator).get_review_payload(
        build_connector_id(_PRODUCT, "2.0", _IMPL_ID), tenant_id=tenant_a
    )
    flagged = {item.op_id: item for item in payload.delete_ops_below_destructive}
    assert sorted(flagged) == sorted(["GET:/vms", _DELETE])
    for item in flagged.values():
        assert item.needs_correction is True
        assert "belongs to none of them" in item.reason


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "catalog_yaml",
    [
        """
entries:
  - product: otherproduct
    version: "1.0"
    impl_id: otherproduct-rest
    requires_connector_class: OtherConnector
""",
        f"""
entries:
  - product: {_PRODUCT}
    version: "1"
    impl_id: {_IMPL_ID}
    requires_connector_class: RulesFixtureConnector
""",
    ],
    ids=["all-entries-removed", "broader-family-only"],
)
async def test_stored_rules_version_missing_from_catalog_never_falls_back(
    embedding_service: AsyncMock, monkeypatch: pytest.MonkeyPatch, catalog_yaml: str
) -> None:
    """Removing all entries or leaving only a broader family still fails closed for stored rules."""
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _import(embedding_service, tenant_id=tenant_a)
    await _import(embedding_service, tenant_id=tenant_b)
    before_a = {
        op_id: (r.safety_level, r.requires_approval, r.rules_version)
        for op_id, r in (await _rows(tenant_a)).items()
    }
    before_b = {
        op_id: (r.safety_level, r.requires_approval, r.rules_version)
        for op_id, r in (await _rows(tenant_b)).items()
    }
    monkeypatch.setattr(catalog_module, "load_catalog", lambda: parse_catalog(catalog_yaml))

    # Re-importing must fail closed rather than replacing stored rules_version "1.0"
    # with None or a broader catalog version, leaving both tenants untouched.
    with pytest.raises(UnknownRulesVersionError):
        await _import(embedding_service, tenant_id=tenant_a)
    assert {
        op_id: (r.safety_level, r.requires_approval, r.rules_version)
        for op_id, r in (await _rows(tenant_a)).items()
    } == before_a
    assert {
        op_id: (r.safety_level, r.requires_approval, r.rules_version)
        for op_id, r in (await _rows(tenant_b)).items()
    } == before_b

    scope_a = ConnectorScope(product=_PRODUCT, version=_LABEL, impl_id=_IMPL_ID, tenant_id=tenant_a)
    async with get_sessionmaker()() as session:
        with pytest.raises(UnknownRulesVersionError):
            await cascade_is_enabled(
                session, scope_a, [], target=True, excluded_op_ids=[], include_ungrouped=True
            )

    rows_after = await _rows(tenant_a)
    assert rows_after[_POWER_ON].is_enabled is False
    with pytest.raises(UnknownRulesVersionError, match="belongs to none of them"):
        apply_op_overrides(
            rows_after[_POWER_ON],
            custom_description=None,
            is_enabled=True,
            llm_instructions=None,
        )


@pytest.mark.asyncio
async def test_tenant_settings_cannot_enable_disallowed_builtin_ops_per_tenant(
    embedding_service: AsyncMock,
) -> None:
    """Tenant per-op and group settings refuse/skip forbidden built-in ops across two tenants."""
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _import(embedding_service, tenant_id=None)

    group_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(
            OperationGroup(
                id=group_id,
                tenant_id=None,
                product=_PRODUCT,
                version=_LABEL,
                impl_id=_IMPL_ID,
                group_key="vm-ops",
                name="VM ops",
                when_to_use="VM lifecycle",
                review_status="staged",
            )
        )
        session.add(
            EndpointDescriptor(
                tenant_id=None,
                group_id=group_id,
                product=_PRODUCT,
                version=_LABEL,
                impl_id=_IMPL_ID,
                op_id=_WIPE,
                source_kind="ingested",
                method="POST",
                path="/admin/wipe",
                tags=["spec:rules-fixture.yaml"],
                parameter_schema={},
                safety_level="caution",
                requires_approval=False,
                is_enabled=False,
                rules_version=None,
            )
        )
        await session.execute(
            update(EndpointDescriptor)
            .where(
                EndpointDescriptor.tenant_id.is_(None),
                EndpointDescriptor.product == _PRODUCT,
                EndpointDescriptor.op_id == _POWER_ON,
            )
            .values(group_id=group_id)
        )
        await session.commit()

    connector_id = build_connector_id(_PRODUCT, _LABEL, _IMPL_ID)
    op_a = Operator(
        sub="admin-a", raw_jwt="jwt-a", tenant_id=tenant_a, tenant_role=TenantRole.TENANT_ADMIN
    )

    with pytest.raises(OperationDisallowedByAllowlistError, match="allowlist"):
        await set_operation_setting(
            op_a,
            tenant_id=tenant_a,
            connector_id=connector_id,
            op_id=_WIPE,
            enabled=True,
        )

    # REST endpoint maps OperationDisallowedByAllowlistError to HTTP 422 (never HTTP 500)
    # and writes no tenant setting.
    from fastapi import HTTPException

    with pytest.raises(HTTPException) as http_exc:
        await set_tenant_operation_setting_endpoint(
            connector_id=connector_id,
            op_id=_WIPE,
            body=TenantSettingBody(enabled=True),
            operator=op_a,
            tenant_id=tenant_a,
        )
    assert http_exc.value.status_code == 422
    assert isinstance(http_exc.value.detail, dict)
    assert http_exc.value.detail["detail"] == "operation_disallowed_by_allowlist"

    # Console switch refusal list also catches OperationDisallowedByAllowlistError cleanly
    # (rendering the refusal text instead of HTTP 500).
    from meho_backplane.ui.routes.connectors import review_switches

    assert OperationDisallowedByAllowlistError in review_switches._SETTING_REFUSALS
    err = OperationDisallowedByAllowlistError("forbidden by allowlist")
    assert review_switches._message(err) == "forbidden by allowlist"

    items = await set_group_setting(
        op_a,
        tenant_id=tenant_a,
        connector_id=connector_id,
        group_key="vm-ops",
        enabled=True,
    )
    by_op = {item.op_id: item for item in items}
    assert by_op[_POWER_ON].tenant_enabled is True
    assert by_op[_WIPE].tenant_enabled is None

    async with get_sessionmaker()() as session:
        settings_a = await load_tenant_settings(
            session, tenant_id=tenant_a, product=_PRODUCT, version=_LABEL, impl_id=_IMPL_ID
        )
        settings_b = await load_tenant_settings(
            session, tenant_id=tenant_b, product=_PRODUCT, version=_LABEL, impl_id=_IMPL_ID
        )
    assert settings_a == {_POWER_ON: True}
    assert settings_b == {}


@pytest.mark.asyncio
async def test_tenant_settings_reset_cannot_reexpose_enabled_disallowed_builtin_op(
    embedding_service: AsyncMock,
) -> None:
    """Resetting (enabled=None) cannot revert a forbidden op to an enabled install default."""
    tenant_a, tenant_b = uuid.uuid4(), uuid.uuid4()
    await _import(embedding_service, tenant_id=None)

    group_id = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(
            OperationGroup(
                id=group_id,
                tenant_id=None,
                product=_PRODUCT,
                version=_LABEL,
                impl_id=_IMPL_ID,
                group_key="vm-reset-ops",
                name="VM reset ops",
                when_to_use="VM lifecycle",
                review_status="enabled",
            )
        )
        session.add(
            EndpointDescriptor(
                tenant_id=None,
                group_id=group_id,
                product=_PRODUCT,
                version=_LABEL,
                impl_id=_IMPL_ID,
                op_id=_WIPE,
                source_kind="ingested",
                method="POST",
                path="/admin/wipe",
                tags=["spec:rules-fixture.yaml"],
                parameter_schema={},
                safety_level="caution",
                requires_approval=False,
                is_enabled=True,
                rules_version=None,
            )
        )
        await session.execute(
            update(EndpointDescriptor)
            .where(
                EndpointDescriptor.tenant_id.is_(None),
                EndpointDescriptor.product == _PRODUCT,
                EndpointDescriptor.op_id == _POWER_ON,
            )
            .values(group_id=group_id, is_enabled=True)
        )
        await session.commit()

    connector_id = build_connector_id(_PRODUCT, _LABEL, _IMPL_ID)
    op_a = Operator(
        sub="admin-a", raw_jwt="jwt-a", tenant_id=tenant_a, tenant_role=TenantRole.TENANT_ADMIN
    )
    op_b = Operator(
        sub="admin-b", raw_jwt="jwt-b", tenant_id=tenant_b, tenant_role=TenantRole.TENANT_ADMIN
    )
    # Both tenants explicitly disable both ops.
    await set_group_setting(
        op_a, tenant_id=tenant_a, connector_id=connector_id, group_key="vm-reset-ops", enabled=False
    )
    await set_group_setting(
        op_b, tenant_id=tenant_b, connector_id=connector_id, group_key="vm-reset-ops", enabled=False
    )

    # Per-op reset of forbidden op is refused with HTTP 422 semantics and keeps enabled=False.
    with pytest.raises(OperationDisallowedByAllowlistError):
        await set_operation_setting(
            op_a, tenant_id=tenant_a, connector_id=connector_id, op_id=_WIPE, enabled=None
        )

    # Group reset clears _POWER_ON back to install default, keeps _WIPE disabled in A,
    # and leaves tenant B completely untouched.
    items = await set_group_setting(
        op_a, tenant_id=tenant_a, connector_id=connector_id, group_key="vm-reset-ops", enabled=None
    )
    by_op = {item.op_id: item for item in items}
    assert by_op[_POWER_ON].tenant_enabled is None
    assert by_op[_WIPE].tenant_enabled is False

    async with get_sessionmaker()() as session:
        settings_a = await load_tenant_settings(
            session, tenant_id=tenant_a, product=_PRODUCT, version=_LABEL, impl_id=_IMPL_ID
        )
        settings_b = await load_tenant_settings(
            session, tenant_id=tenant_b, product=_PRODUCT, version=_LABEL, impl_id=_IMPL_ID
        )
    assert settings_a == {_WIPE: False}
    assert settings_b == {_POWER_ON: False, _WIPE: False}
