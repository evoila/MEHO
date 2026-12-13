# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""MEHO finds a connector's rules in code by its name and the known label.

* A label matches a known label when it starts with the same numbers; x
  stands for any number. The compare goes part by part, between the dots.
* The rules (floor, corrections, catalog overlay, allow list) run with the
  matching known label: an import under ``9.0.2`` gets the ``9.0`` rules.
* An import under a label that matches no known label of a name that has
  known labels is refused before anything is read or stored: the service,
  REST (422) and MCP (``-32602``).
* A stored row of such an import (an install that stored it earlier) is
  refused at each call and preview: no approval request, nothing sent, one
  ``denied`` audit row for a call. The row stays stored.
* A name with no known labels is not checked.

The vCenter case is shown with a stand-in connector (``vlab``) that has the
same shape as the VMware pack: classes for ``8.0`` and ``9.0`` with the
range ``>=8.5,<10.0``, and a floor that acts for ``8.0`` and ``9.0`` only.
The automation add-on case uses the add-on's own catalog row (``0.1.0``).
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import httpx
import pytest
import respx
from fastapi import HTTPException
from sqlalchemy import func, select

from meho_backplane.api.v1.connectors_ingest import ingest_endpoint
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.registry import (
    _eager_import_connectors,
    all_connectors_v2,
    register_connector_v2,
)
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.mcp.server import McpInvalidParamsError
from meho_backplane.mcp.tools.connector_ingest import _ingest_handler
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.ingest import (
    IngestionPipelineService,
    SpecSource,
    parse_openapi,
    register_ingested_operations,
)
from meho_backplane.operations.ingest.api_schemas import IngestRequest
from meho_backplane.operations.ingest.catalog import load_catalog
from meho_backplane.operations.ingest.connector_registration import is_ingest_stand_in
from meho_backplane.operations.ingest.jobs import get_job_registry
from meho_backplane.operations.ingest.safety_floors import register_ingest_safety_floor
from meho_backplane.operations.ingest.schemas import EndpointDescriptorProto
from meho_backplane.operations.ingest.version_labels import (
    UNKNOWN_VERSION_LABEL,
    UnknownVersionLabelError,
    label_matches,
    rules_label,
    unknown_label_message,
)
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.settings import get_settings
from tests._confirmed_facts import confirmed_facts

_TENANT: UUID = UUID("00000000-0000-0000-0000-0000000031a7")
_PRODUCT = "vlab"
_IMPL_ID = "vlab-rest"
_HW_PATH = "/vcenter/vm/{vm}/hardware/cpu"
_HW_OP = f"PATCH:{_HW_PATH}"
_HOST = "vlab.example.test"

_SPEC = f"""
openapi: 3.0.3
info: {{title: vlab fixture, version: '9.0'}}
paths:
  {_HW_PATH}:
    patch:
      operationId: updateCpu
      summary: Change the CPU count of a VM
      parameters:
        - {{name: vm, in: path, required: true, schema: {{type: string}}}}
      responses:
        "204": {{description: Changed.}}
"""


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()
    get_settings.cache_clear()


class _VlabBase(HttpConnector):
    """A stand-in class: the tests never probe a target."""

    async def fingerprint(self, target: Any, operator: Operator | None = None) -> FingerprintResult:
        raise AssertionError("the tests never fingerprint a target")

    async def probe(self, target: Any) -> ProbeResult:
        raise AssertionError("the tests never probe a target")


class _Vlab90(_VlabBase):
    product = _PRODUCT
    version = "9.0"
    impl_id = _IMPL_ID
    supported_version_range = ">=8.5,<10.0"
    accepts_ingested_operations = True


class _Vlab80(_VlabBase):
    product = _PRODUCT
    version = "8.0"
    impl_id = _IMPL_ID
    supported_version_range = ">=8.0,<8.5"
    accepts_ingested_operations = True


def _vlab_floor(version: str, proto: EndpointDescriptorProto) -> EndpointDescriptorProto:
    """The VMware shape: the hardware writes wait for approval on 8.0 and 9.0 only."""
    if version not in {"8.0", "9.0"} or not proto.path.startswith("/vcenter/vm/{vm}/hardware"):
        return proto
    return proto.model_copy(update={"safety_level": "dangerous", "requires_approval": True})


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


@pytest.fixture
def vlab() -> None:
    """Register the stand-in classes and floor of the ``vlab`` connector."""
    register_connector_v2(product=_PRODUCT, version="9.0", impl_id=_IMPL_ID, cls=_Vlab90)
    register_connector_v2(product=_PRODUCT, version="8.0", impl_id=_IMPL_ID, cls=_Vlab80)
    register_ingest_safety_floor(product=_PRODUCT, impl_id=_IMPL_ID, floor=_vlab_floor)


def _admin() -> Operator:
    return Operator(
        sub="tenant-admin-person",
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
    )


def _console_operator() -> Operator:
    return Operator(
        sub="console-operator",
        name=None,
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        web_session=True,
        token_checked=True,
    )


# ---------------------------------------------------------------------------
# The match
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("label", "known", "matches"),
    [
        ("9.0", "9.0", True),
        ("9.0.2", "9.0", True),
        ("9.0.0.0", "9.0", True),
        ("9.01", "9.0", False),
        ("9.1", "9.0", False),
        ("9", "9.0", False),
        ("8.0U3", "8.0", False),
        ("9.0.2-beta", "9.0", False),
        ("2", "2.x", True),
        ("2.11", "2.x", True),
        ("2.11.3", "2.x", True),
        ("3.0", "2.x", False),
        ("19.14", "19.x", True),
        ("2.x", "2.x", True),
        ("3x", "3x", True),
        ("3.0", "3x", False),
        ("3", "3x", False),
    ],
)
def test_a_label_matches_a_known_label_when_it_starts_with_the_same_numbers(
    label: str, known: str, matches: bool
) -> None:
    """The compare goes part by part: 9.01 is not in the 9.0 line, 9.0.2 is."""
    assert label_matches(label, known) is matches


def test_the_rules_run_with_the_known_label_with_the_most_numbers(vlab: None) -> None:
    register_connector_v2(product=_PRODUCT, version="9.x", impl_id=_IMPL_ID, cls=_Vlab90)

    assert rules_label(product=_PRODUCT, version="9.0.2", impl_id=_IMPL_ID) == "9.0"
    assert rules_label(product=_PRODUCT, version="9.4", impl_id=_IMPL_ID) == "9.x"
    assert rules_label(product=_PRODUCT, version="9.0", impl_id=_IMPL_ID) == "9.0"
    # A label that matches nothing keeps its own spelling (it is refused elsewhere).
    assert rules_label(product=_PRODUCT, version="10.1", impl_id=_IMPL_ID) == "10.1"


def test_a_name_with_no_known_labels_is_not_checked() -> None:
    assert unknown_label_message(product="newapi", version="0.7", impl_id="newapi-rest") is None
    assert rules_label(product="newapi", version="0.7", impl_id="newapi-rest") == "0.7"


def test_every_label_a_connector_registers_matches_itself() -> None:
    """No hand-written class and no catalog row of the build is refused under its own label."""
    _eager_import_connectors()
    own = {
        (product, version, impl_id)
        for (product, version, impl_id), cls in all_connectors_v2().items()
        if version and not is_ingest_stand_in(cls)
    }
    own.update((e.product, e.version, e.impl_id) for e in load_catalog().entries)
    assert own
    refused = [
        triple
        for triple in sorted(own)
        if unknown_label_message(product=triple[0], version=triple[1], impl_id=triple[2])
    ]
    assert refused == []


# ---------------------------------------------------------------------------
# The rules run with the known label
# ---------------------------------------------------------------------------


async def _register_vlab(version: str, service: AsyncMock) -> EndpointDescriptor:
    await register_ingested_operations(
        product=_PRODUCT,
        version=version,
        impl_id=_IMPL_ID,
        spec_source="vlab-fixture.yaml",
        operations=parse_openapi("file:///vlab-fixture.yaml", content=_SPEC),
        embedding_service=service,
    )
    async with get_sessionmaker()() as session:
        return (
            await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.product == _PRODUCT,
                    EndpointDescriptor.version == version,
                    EndpointDescriptor.op_id == _HW_OP,
                )
            )
        ).scalar_one()


@pytest.mark.asyncio
@pytest.mark.parametrize("version", ["9.0", "9.0.2", "9.0.0.0"])
async def test_an_import_in_the_9_0_line_gets_the_9_0_floor(
    vlab: None, stub_embedding_service: AsyncMock, version: str
) -> None:
    row = await _register_vlab(version, stub_embedding_service)

    assert (row.safety_level, row.requires_approval) == ("dangerous", True)


# ---------------------------------------------------------------------------
# The import is refused
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("product", "version", "impl_id", "known"),
    [
        (_PRODUCT, "9.1", _IMPL_ID, "8.0, 9.0"),
        ("mehoauto", "0.2.0", "mehoauto-rest", "0.1.0"),
    ],
    ids=["vcenter-shape-9.1", "automation-add-on-0.2.0"],
)
async def test_the_service_refuses_an_unknown_label_before_it_reads_the_file(
    vlab: None, product: str, version: str, impl_id: str, known: str
) -> None:
    service = IngestionPipelineService(operator=_admin())
    # The URI cannot be read: a fetch would raise another error.
    spec = SpecSource(uri="file:///nonexistent/api.yaml")

    for dry_run in (False, True):
        with pytest.raises(UnknownVersionLabelError) as info:
            await service.ingest(
                product=product,
                version=version,
                impl_id=impl_id,
                specs=[spec],
                tenant_id=_TENANT,
                dry_run=dry_run,
            )
        message = str(info.value)
        assert message.startswith(f"{UNKNOWN_VERSION_LABEL}:")
        assert f"under the version labels {known}," in message
        assert "Import the API file under one of the known labels" in message
    assert await _rows(product, version) == 0


def _request(*, product: str, version: str, impl_id: str) -> IngestRequest:
    return IngestRequest(
        product=product,
        version=version,
        impl_id=impl_id,
        specs=[SpecSource(uri="https://vendor.example/openapi.yaml")],
        tenant_id=_TENANT,
    )


async def _job_count() -> int:
    """Number of jobs in the process-local registry (the "nothing started" probe)."""
    registry = get_job_registry()
    async with registry._lock:
        return len(registry._jobs)


@pytest.mark.asyncio
@pytest.mark.parametrize("async_", [True, False])
async def test_rest_answers_422_before_it_makes_a_job(vlab: None, async_: bool) -> None:
    """The command line and the console's import form use this route."""
    body = _request(product=_PRODUCT, version="9.1", impl_id=_IMPL_ID).model_copy(
        update={"async_": async_}
    )
    jobs_before = await _job_count()

    with pytest.raises(HTTPException) as info:
        await ingest_endpoint(body=body, operator=_admin())

    assert info.value.status_code == 422
    detail = info.value.detail
    assert isinstance(detail, dict)
    assert detail["kind"] == UNKNOWN_VERSION_LABEL
    assert detail["known_labels"] == ["8.0", "9.0"]
    assert (detail["product"], detail["version"], detail["impl_id"]) == (
        _PRODUCT,
        "9.1",
        _IMPL_ID,
    )
    assert await _job_count() == jobs_before
    assert await _rows(_PRODUCT, "9.1") == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("async_", [True, False])
async def test_mcp_answers_invalid_params_before_it_makes_a_job(vlab: None, async_: bool) -> None:
    jobs_before = await _job_count()

    with pytest.raises(McpInvalidParamsError) as info:
        await _ingest_handler(
            _admin(),
            {
                "product": _PRODUCT,
                "version": "9.1",
                "impl_id": _IMPL_ID,
                "specs": [{"uri": "https://vendor.example/openapi.yaml"}],
                "tenant_id": str(_TENANT),
                "async": async_,
            },
        )

    assert info.value.data is not None
    assert info.value.data["kind"] == UNKNOWN_VERSION_LABEL
    assert info.value.data["known_labels"] == ["8.0", "9.0"]
    assert await _job_count() == jobs_before


# ---------------------------------------------------------------------------
# A stored row of an unknown label (an install that stored it earlier)
# ---------------------------------------------------------------------------


async def _seed_target(product: str, version: str) -> TargetORM:
    async with get_sessionmaker()() as session:
        target = TargetORM(
            tenant_id=_TENANT,
            name=f"{product}-target",
            aliases=[],
            product=product,
            host=_HOST,
            port=443,
            fqdn=None,
            secret_ref=f"{product}/login",
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"vendor": "test", "product": product, "version": version},
            preferred_impl_id=None,
            notes="seeded by test_ingest_version_labels",
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        session.expunge(target)
        return target


async def _seed_stored_row(product: str, version: str, impl_id: str) -> None:
    """A row stored earlier under *version*, as the import stored it: no approval."""
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                id=uuid.uuid4(),
                tenant_id=_TENANT,
                product=product,
                version=version,
                impl_id=impl_id,
                op_id=_HW_OP,
                source_kind="ingested",
                method="PATCH",
                path=_HW_PATH,
                handler_ref=None,
                summary="Change the CPU count of a VM",
                description="Imported change.",
                tags=[],
                parameter_schema={
                    "type": "object",
                    "properties": {"vm": {"type": "string", "x-meho-param-loc": "path"}},
                    "required": ["vm"],
                },
                response_schema=None,
                llm_instructions=None,
                safety_level="caution",
                requires_approval=False,
                is_enabled=True,
                embedding=[0.1] * 384,
                custom_description=None,
                custom_notes=None,
                created_at=datetime.now(UTC),
                updated_at=datetime.now(UTC),
                **confirmed_facts("PATCH"),
            )
        )
        await session.commit()


async def _rows(product: str, version: str) -> int:
    async with get_sessionmaker()() as session:
        return int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(EndpointDescriptor)
                    .where(
                        EndpointDescriptor.product == product,
                        EndpointDescriptor.version == version,
                    )
                )
            ).scalar_one()
        )


async def _approval_requests() -> int:
    async with get_sessionmaker()() as session:
        return int(
            (await session.execute(select(func.count()).select_from(ApprovalRequest))).scalar_one()
        )


async def _refusal_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog).where(AuditLog.path == _HW_OP))).scalars()
        return [
            row
            for row in rows.all()
            if (row.payload or {}).get("error", {}).get("error_code") == UNKNOWN_VERSION_LABEL
        ]


_STORED = [
    (_PRODUCT, "9.1", _IMPL_ID),
    ("mehoauto", "0.2.0", "mehoauto-rest"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("product", "version", "impl_id"), _STORED, ids=["vcenter-shape-9.1", "automation-0.2.0"]
)
async def test_a_call_of_a_stored_row_is_refused_and_sends_nothing(
    vlab: None, product: str, version: str, impl_id: str
) -> None:
    await _seed_target(product, version)
    await _seed_stored_row(product, version, impl_id)

    with respx.mock(assert_all_called=False) as router:
        sent = router.route(host=_HOST).mock(return_value=httpx.Response(200, json={}))
        result = await call_operation(
            _console_operator(),
            {
                "connector_id": f"{impl_id}-{version}",
                "op_id": _HW_OP,
                "target": f"{product}-target",
                "params": {"vm": "vm-1"},
            },
        )

    assert result["status"] == "error", result
    assert result["extras"]["error_code"] == UNKNOWN_VERSION_LABEL
    assert "Import the API file under one of the known labels" in result["error"]
    assert sent.calls.call_count == 0
    assert await _approval_requests() == 0
    (row,) = await _refusal_rows()
    assert row.payload["result_status"] == "denied"
    # Nothing is deleted: the row stays stored.
    assert await _rows(product, version) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("product", "version", "impl_id"), _STORED, ids=["vcenter-shape-9.1", "automation-0.2.0"]
)
async def test_a_preview_of_a_stored_row_gives_the_same_refusal(
    vlab: None, product: str, version: str, impl_id: str
) -> None:
    target = await _seed_target(product, version)
    await _seed_stored_row(product, version, impl_id)

    with respx.mock(assert_all_called=False) as router:
        sent = router.route(host=_HOST).mock(return_value=httpx.Response(200, json={}))
        envelope = await preview_dispatch(
            operator=_console_operator(),
            connector_id=f"{impl_id}-{version}",
            op_id=_HW_OP,
            target=target,
            params={"vm": "vm-1"},
        )

    assert envelope["status"] == "error", envelope
    assert envelope["extras"]["error_code"] == UNKNOWN_VERSION_LABEL
    assert sent.calls.call_count == 0
    assert await _refusal_rows() == []
    assert await _rows(product, version) == 1


@pytest.mark.asyncio
async def test_a_stored_row_under_a_known_label_is_not_refused(vlab: None) -> None:
    """The control: the same row under 9.0 is not refused for its label."""
    target = await _seed_target(_PRODUCT, "9.0")
    await _seed_stored_row(_PRODUCT, "9.0", _IMPL_ID)

    envelope = await preview_dispatch(
        operator=_console_operator(),
        connector_id=f"{_IMPL_ID}-9.0",
        op_id=_HW_OP,
        target=target,
        params={"vm": "vm-1"},
    )

    assert envelope.get("extras", {}).get("error_code") != UNKNOWN_VERSION_LABEL, envelope
