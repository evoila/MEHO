# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A person can import an API file again when its address changed.

Each imported operation keeps the address of its file. A second import of
the same operation from another address was refused as a clash. Now:

* the same file (the same SHA-256 as stored for the earlier source) updates
  the earlier source's operations and stores the new address;
* a person can name the earlier source a file replaces (``replaces``), also
  when MEHO holds no checksum for it or the file changed;
* an agent or service login cannot name it;
* two different sources that define the same operation still clash;
* a replacement keeps a risk level and an approval a person raised;
* a file of one import that clashes with an earlier file of the same
  import is refused, and two files with one address and different
  decisions are refused before any write;
* ``a.yaml`` and ``spec:a.yaml`` are one source for the checksum;
* the refusal on a background job keeps the retry instruction and the
  earlier address whole;
* a replacement never lowers the stored risk level or approval of a row;
* an operation the import refuses (a typed one) does not count as written
  by a file, so two files that both hold it import their other operations;
* a clash between two files of one import names both files;
* a repeat of a replacement keeps the stricter level on the row;
* the refusal of a clash with an earlier import holds no command to paste:
  it says in words to add ``--replaces`` to the original command, or to
  send inline content once more with ``replaces``, and shows the earlier
  address on one line, with a line break as a visible escape;
* a catalog import that clashes is told the manual-mode way;
* the MCP import tool refuses a ``replaces`` key;
* the console form sends the field through its route.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

import meho_backplane.api.v1.connectors_ingest as rest_mod
import meho_backplane.ui.routes.connectors.ingest_modal as modal_mod
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.registry import clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, SpecProvenance
from meho_backplane.main import app as backplane_app
from meho_backplane.mcp.auth import verify_mcp_jwt_and_bind
from meho_backplane.operations.ingest import reset_job_registry_for_tests
from meho_backplane.operations.ingest.api_schemas import (
    IngestionResultModel,
    IngestRequest,
    IngestResponse,
    SpecSource,
)
from meho_backplane.operations.ingest.exceptions import InvalidSpecError, OpIdCollision
from meho_backplane.operations.ingest.llm_groups import GroupingResult
from meho_backplane.operations.ingest.pipeline import IngestionPipelineService
from meho_backplane.operations.ingest.source_replacement import (
    REPLACE_NEEDS_PERSON,
    ConflictingReplacesError,
)
from meho_backplane.operations.op_policy import OpKey, apply_policy_edit, effective_policy_map
from meho_backplane.settings import get_settings
from meho_backplane.ui.auth.middleware import require_ui_session
from meho_backplane.ui.routes.connectors.ingest_router import build_ingest_router
from meho_backplane.ui.routes.connectors.operator import resolve_operator_or_403
from tests.mcp_test_fixtures import build_operator

_CONNECTOR = {"product": "widgets", "version": "1.0", "impl_id": "widgets-rest"}
_FIRST = "file:///home/alice/specs/widgets.yaml"
_SECOND = "file:///tmp/import-42/widgets.yaml"
_OTHER = "file:///home/alice/specs/gadgets.yaml"

_SPEC = """
openapi: 3.0.3
info:
  title: Widgets
  version: "1.0"
paths:
  /widgets:
    get:
      operationId: listWidgets
      summary: List widgets
      responses:
        "200":
          description: The widgets.
    post:
      operationId: addWidget
      summary: Add a widget
      responses:
        "201":
          description: The new widget.
"""

#: The same operations, one summary changed: another SHA-256.
_CHANGED_SPEC = _SPEC.replace("List widgets", "List all widgets")

#: Only the GET operation: the POST stays with the earlier source.
_ONLY_GET_SPEC = _SPEC.split("    post:")[0]

#: Another file that also defines GET /widgets.
_OTHER_SPEC = _SPEC.replace("title: Widgets", "title: Gadgets")

#: The start of the refusal of a changed file from a new address.
_WAY_OUT = (
    "A person can import this file in place of the earlier source, with "
    "--replaces and this earlier address (a control character shows as an escape):\n"
)


@pytest.fixture(autouse=True)
def _settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_registry()
    reset_job_registry_for_tests()
    yield
    reset_job_registry_for_tests()
    clear_registry()
    get_settings.cache_clear()


@pytest.fixture
def embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


def _person(kind: PrincipalKind = PrincipalKind.USER) -> Operator:
    return Operator(
        sub=f"op-{uuid.uuid4()}",
        raw_jwt="header.payload.signature",
        tenant_id=uuid.uuid4(),
        tenant_role=TenantRole.TENANT_ADMIN,
        platform_admin=True,
        principal_kind=kind,
    )


def _service(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock, operator: Operator
) -> IngestionPipelineService:
    service = IngestionPipelineService(
        operator, sessionmaker=get_sessionmaker(), embedding_service=embedding
    )

    async def _no_grouping(**_kwargs: Any) -> GroupingResult:
        return GroupingResult(
            connector_id="widgets-rest-1.0",
            groups_created=0,
            operations_assigned=0,
            operations_unassigned=0,
            llm_call_count=0,
            llm_duration_ms=0.0,
        )

    monkeypatch.setattr(service, "_run_grouping_phase", _no_grouping)
    return service


async def _import(
    monkeypatch: pytest.MonkeyPatch,
    embedding: AsyncMock,
    uri: str,
    content: str,
    *,
    replaces: str | None = None,
    tenant_id: uuid.UUID | None = None,
) -> None:
    service = _service(monkeypatch, embedding, _person())
    await service.ingest(
        **_CONNECTOR,
        specs=[SpecSource(uri=uri, content=content, replaces=replaces)],
        tenant_id=tenant_id,
    )


async def _sources() -> dict[str, str]:
    """Each imported operation's stored address (its last ``spec:`` tag)."""
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(EndpointDescriptor))).scalars().all()
    return {row.op_id: row.tags[-1].removeprefix("spec:") for row in rows}


async def _provenance_uris() -> list[str]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(SpecProvenance))).scalars().all()
    return sorted(row.uri for row in rows)


async def test_the_same_file_from_another_path_updates_the_connector(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)

    await _import(monkeypatch, embedding, _SECOND, _SPEC)

    assert await _sources() == {"GET:/widgets": _SECOND, "POST:/widgets": _SECOND}
    assert await _provenance_uris() == [_SECOND]


async def test_a_changed_file_from_a_new_address_is_refused_and_names_the_earlier_source(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)

    with pytest.raises(OpIdCollision) as refused:
        await _import(monkeypatch, embedding, _SECOND, _CHANGED_SPEC)

    assert refused.value.existing_spec_source == _FIRST
    assert f"\n{_FIRST}\n" in refused.value.remediation
    assert "add --replaces and the address to your original import" in refused.value.remediation
    assert await _sources() == {"GET:/widgets": _FIRST, "POST:/widgets": _FIRST}


async def test_a_changed_file_is_imported_when_the_person_names_the_earlier_source(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)

    await _import(monkeypatch, embedding, _SECOND, _CHANGED_SPEC, replaces=_FIRST)

    assert await _sources() == {"GET:/widgets": _SECOND, "POST:/widgets": _SECOND}
    assert await _provenance_uris() == [_SECOND]
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == "GET:/widgets")
            )
        ).scalar_one()
    assert row.summary == "List all widgets"


async def test_a_connector_with_no_stored_checksum_is_imported_again_with_the_option(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)
    async with get_sessionmaker()() as session:
        await session.execute(delete(SpecProvenance))
        await session.commit()

    with pytest.raises(OpIdCollision):
        await _import(monkeypatch, embedding, _SECOND, _SPEC)
    await _import(monkeypatch, embedding, _SECOND, _SPEC, replaces=_FIRST)

    assert await _sources() == {"GET:/widgets": _SECOND, "POST:/widgets": _SECOND}


async def test_a_second_different_source_with_the_same_operation_is_still_refused(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)

    with pytest.raises(OpIdCollision):
        await _import(monkeypatch, embedding, _OTHER, _OTHER_SPEC)
    with pytest.raises(OpIdCollision):
        await _import(monkeypatch, embedding, _OTHER, _OTHER_SPEC, replaces=_SECOND)

    assert await _sources() == {"GET:/widgets": _FIRST, "POST:/widgets": _FIRST}


async def _row(session: AsyncSession, op_id: str) -> EndpointDescriptor:
    return (
        await session.execute(select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id))
    ).scalar_one()


async def _person_raises_list_widgets() -> None:
    """A person raises ``GET:/widgets`` to dangerous with approval and edits its text."""
    async with get_sessionmaker()() as session:
        row = await _row(session, "GET:/widgets")
        await apply_policy_edit(
            session,
            row=row,
            scope_tenant_id=None,
            operator=_person(),
            safety_level="dangerous",
            requires_approval=True,
            reason="The team treats this call as risky.",
            tighten_only=True,
        )
        row.custom_description = "Our own text."
        row.is_enabled = True
        await session.commit()


@pytest.mark.parametrize(
    ("uri", "content", "replaces"),
    [(_FIRST, _SPEC, None), (_SECOND, _SPEC, None), (_SECOND, _CHANGED_SPEC, _FIRST)],
    ids=["same-address", "same-file-new-address", "named-source"],
)
async def test_a_replacement_keeps_what_a_person_set_like_a_second_import(
    monkeypatch: pytest.MonkeyPatch,
    embedding: AsyncMock,
    uri: str,
    content: str,
    replaces: str | None,
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)
    await _person_raises_list_widgets()

    await _import(monkeypatch, embedding, uri, content, replaces=replaces)

    async with get_sessionmaker()() as session:
        row = await _row(session, "GET:/widgets")
        policy = (await effective_policy_map(session, tenant_id=None, rows=[row]))[OpKey.of(row)]
    assert row.tags[-1] == f"spec:{uri}"
    # The person's "approval on" is kept as a raise to ``destructive``.
    assert policy.safety_level == "destructive"
    assert policy.requires_approval is True
    assert row.custom_description == "Our own text."
    assert row.is_enabled is True


async def test_the_earlier_checksum_stays_while_an_operation_still_uses_its_address(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)

    await _import(monkeypatch, embedding, _SECOND, _ONLY_GET_SPEC, replaces=_FIRST)

    assert await _sources() == {"GET:/widgets": _SECOND, "POST:/widgets": _FIRST}
    assert await _provenance_uris() == sorted([_FIRST, _SECOND])


async def test_a_replacement_in_one_tenant_leaves_the_install_rows_as_they_are(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    tenant = uuid.uuid4()
    await _import(monkeypatch, embedding, _FIRST, _SPEC)
    await _import(monkeypatch, embedding, _FIRST, _SPEC, tenant_id=tenant)

    await _import(monkeypatch, embedding, _SECOND, _SPEC, tenant_id=tenant)

    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(EndpointDescriptor))).scalars().all()
        stored = (await session.execute(select(SpecProvenance))).scalars().all()
    by_scope = {(row.tenant_id, row.op_id): row.tags[-1] for row in rows}
    assert by_scope[(None, "GET:/widgets")] == f"spec:{_FIRST}"
    assert by_scope[(tenant, "GET:/widgets")] == f"spec:{_SECOND}"
    assert sorted((row.tenant_id is None, row.uri) for row in stored) == [
        (False, _SECOND),
        (True, _FIRST),
    ]


@pytest.mark.parametrize("kind", [PrincipalKind.AGENT, PrincipalKind.SERVICE])
async def test_an_agent_cannot_name_the_source_a_file_replaces(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock, kind: PrincipalKind
) -> None:
    service = _service(monkeypatch, embedding, _person(kind))

    with pytest.raises(PermissionError, match="Only a person"):
        await service.ingest(
            **_CONNECTOR,
            specs=[SpecSource(uri=_SECOND, content=_SPEC, replaces=_FIRST)],
            tenant_id=None,
        )


@pytest.mark.parametrize("run_async", [False, True])
async def test_the_rest_route_refuses_an_agent_that_names_a_replaced_source(
    run_async: bool,
) -> None:
    body = IngestRequest.model_validate(
        {
            **_CONNECTOR,
            "specs": [{"uri": _SECOND, "content": _SPEC, "replaces": _FIRST}],
            "async": run_async,
        }
    )

    with pytest.raises(HTTPException) as refused:
        await rest_mod.ingest_endpoint(body, operator=_person(PrincipalKind.AGENT))

    assert refused.value.status_code == 403
    assert refused.value.detail == REPLACE_NEEDS_PERSON


async def test_an_agent_reimports_the_same_file_from_another_path(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)
    service = _service(monkeypatch, embedding, _person(PrincipalKind.AGENT))

    await service.ingest(**_CONNECTOR, specs=[SpecSource(uri=_SECOND, content=_SPEC)])

    assert await _sources() == {"GET:/widgets": _SECOND, "POST:/widgets": _SECOND}


def _console_request(mode: str, uris: list[str], replaces: str) -> IngestRequest:
    return modal_mod._build_ingest_request(
        mode=mode,
        catalog_entry="vmware/9.0" if mode == "catalog" else "",
        product="" if mode == "catalog" else "widgets",
        version="" if mode == "catalog" else "1.0",
        impl_id="" if mode == "catalog" else "widgets-rest",
        spec_uris=uris,
        dry_run=False,
        scope="global",
        operator_tenant_id=uuid.uuid4(),
        replaces=replaces,
    )


def test_the_console_sends_the_replaced_source_with_one_spec_url() -> None:
    body = _console_request("explicit", ["https://specs.example.test/w.yaml"], f" {_FIRST} ")

    assert body.specs[0].replaces == _FIRST
    assert json.loads(body.model_dump_json())["specs"][0]["replaces"] == _FIRST


def test_the_console_leaves_replaces_unset_when_the_field_is_empty() -> None:
    body = _console_request("explicit", ["https://specs.example.test/w.yaml"], "  ")

    assert body.specs[0].replaces is None


@pytest.mark.parametrize(
    ("mode", "uris"),
    [
        ("explicit", ["https://specs.example.test/a.yaml", "https://specs.example.test/b.yaml"]),
        ("catalog", []),
    ],
)
def test_the_console_refuses_replaces_without_exactly_one_spec_url(
    mode: str, uris: list[str]
) -> None:
    with pytest.raises(ValueError, match="earlier source"):
        _console_request(mode, uris, _FIRST)


@pytest.mark.parametrize("replaces", [None, _FIRST])
async def test_one_import_refuses_old_bytes_after_the_updated_file(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock, replaces: str | None
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)
    service = _service(monkeypatch, embedding, _person())

    with pytest.raises(OpIdCollision) as refused:
        await service.ingest(
            **_CONNECTOR,
            specs=[
                SpecSource(uri=_FIRST, content=_CHANGED_SPEC),
                SpecSource(uri=_SECOND, content=_SPEC, replaces=replaces),
            ],
            tenant_id=None,
        )

    assert refused.value.existing_spec_source == _FIRST
    assert refused.value.incoming_spec_source == _SECOND
    assert refused.value.same_import is True
    assert await _sources() == {"GET:/widgets": _FIRST, "POST:/widgets": _FIRST}
    async with get_sessionmaker()() as session:
        assert (await _row(session, "GET:/widgets")).summary == "List widgets"


_NEW = "file:///tmp/import-43/widgets.yaml"
_GET_CHANGED_SPEC = _ONLY_GET_SPEC.replace("List widgets", "List all widgets")
_POST_CHANGED_SPEC = (
    _SPEC.split("  /widgets:")[0]
    + "  /widgets:\n"
    + ("    post:" + _SPEC.split("    post:")[1]).replace("Add a widget", "Add one widget")
)


def _two_files_under_one_address() -> list[dict[str, str]]:
    """The review's case: one file without ``replaces``, one with it, both under one address."""
    return [
        {"uri": _NEW, "content": _GET_CHANGED_SPEC},
        {"uri": _NEW, "content": _POST_CHANGED_SPEC, "replaces": _FIRST},
    ]


async def test_the_rest_route_refuses_two_files_with_one_address_and_two_decisions(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)
    body = IngestRequest.model_validate(
        {**_CONNECTOR, "specs": _two_files_under_one_address(), "async": False}
    )

    with pytest.raises(HTTPException) as refused:
        await rest_mod.ingest_endpoint(body, operator=_person())

    assert refused.value.status_code == 422
    assert _NEW in str(refused.value.detail)
    assert await _sources() == {"GET:/widgets": _FIRST, "POST:/widgets": _FIRST}


async def test_the_service_refuses_two_files_with_one_address_and_two_decisions(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _SPEC)
    service = _service(monkeypatch, embedding, _person())

    with pytest.raises(ConflictingReplacesError):
        await service.ingest(
            **_CONNECTOR,
            specs=[SpecSource.model_validate(spec) for spec in _two_files_under_one_address()],
            tenant_id=None,
        )

    assert await _sources() == {"GET:/widgets": _FIRST, "POST:/widgets": _FIRST}
    assert await _provenance_uris() == [_FIRST]


async def test_old_bytes_do_not_count_after_an_update_under_the_other_spelling(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, "a.yaml", _SPEC)
    await _import(monkeypatch, embedding, "spec:a.yaml", _CHANGED_SPEC)

    with pytest.raises(OpIdCollision):
        await _import(monkeypatch, embedding, "b.yaml", _SPEC)

    assert await _sources() == {"GET:/widgets": "spec:a.yaml", "POST:/widgets": "spec:a.yaml"}
    assert await _provenance_uris() == ["spec:a.yaml"]


async def test_checksum_rows_stored_under_both_spellings_count_as_one_source(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, "a.yaml", _SPEC)
    await _import(monkeypatch, embedding, "spec:a.yaml", _CHANGED_SPEC)
    # A checksum row of the old spelling, as an import stored it before the
    # rows of one source were kept together: older than the update.
    async with get_sessionmaker()() as session:
        newer = (await session.execute(select(SpecProvenance))).scalar_one()
        session.add(
            SpecProvenance(
                tenant_id=None,
                **_CONNECTOR,
                uri="a.yaml",
                sha256=hashlib.sha256(_SPEC.encode()).hexdigest(),
                origin=newer.origin,
                operator_sub=newer.operator_sub,
                ingested_at=newer.ingested_at - timedelta(hours=1),
            )
        )
        await session.commit()

    with pytest.raises(OpIdCollision):
        await _import(monkeypatch, embedding, "b.yaml", _SPEC)

    assert await _sources() == {"GET:/widgets": "spec:a.yaml", "POST:/widgets": "spec:a.yaml"}


_LONG_FIRST = "file:///home/alice/" + "earlier-folder/" * 40 + "widgets.yaml"
_LONG_SECOND = "file:///tmp/" + "new-folder/" * 55 + "widgets.yaml"


async def test_a_background_job_keeps_the_retry_instruction_with_long_addresses(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _LONG_FIRST, _SPEC)
    person = _person()
    body = IngestRequest.model_validate(
        {**_CONNECTOR, "specs": [{"uri": _LONG_SECOND, "content": _CHANGED_SPEC}], "async": True}
    )

    started = await rest_mod.ingest_endpoint(body, operator=person)
    job_id = uuid.UUID(json.loads(bytes(started.body))["job_id"])
    await rest_mod._background_tasks[job_id]
    status = await rest_mod.get_ingest_job_endpoint(job_id, operator=person)

    assert len(_LONG_FIRST) > 600 and len(_LONG_SECOND) > 600
    assert status.status == "failed"
    assert status.error_class == "OpIdCollision"
    assert status.error is not None
    assert status.error.startswith(f"{_WAY_OUT}{_LONG_FIRST}\n")
    assert await _sources() == {"GET:/widgets": _LONG_FIRST, "POST:/widgets": _LONG_FIRST}


def _post_named(operation_id: str) -> str:
    """A file with one ``POST /widgets`` whose operationId is *operation_id*."""
    return (
        _SPEC.split("    get:")[0]
        + "    post:"
        + _SPEC.split("    post:")[1].replace("addWidget", operation_id)
    )


async def _post_row() -> EndpointDescriptor:
    async with get_sessionmaker()() as session:
        return await _row(session, "POST:/widgets")


async def test_a_named_replacement_keeps_the_stricter_level_on_the_row(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    await _import(monkeypatch, embedding, _FIRST, _post_named("DeleteWidgets"))
    stored = await _post_row()
    assert (stored.safety_level, stored.requires_approval) == ("dangerous", True)

    for _repeat in range(2):
        await _import(
            monkeypatch, embedding, _SECOND, _post_named("UpdateWidgets"), replaces=_FIRST
        )

        row = await _post_row()
        assert row.tags[-1] == f"spec:{_SECOND}"
        assert (row.safety_level, row.requires_approval) == ("dangerous", True)


async def test_the_same_file_from_a_new_address_keeps_the_stricter_level_on_the_row(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    update = _post_named("UpdateWidgets")
    await _import(monkeypatch, embedding, _FIRST, update)
    async with get_sessionmaker()() as session:
        row = await _row(session, "POST:/widgets")
        assert (row.safety_level, row.requires_approval) == ("caution", False)
        row.safety_level = "dangerous"
        row.requires_approval = True
        await session.commit()

    await _import(monkeypatch, embedding, _SECOND, update)

    row = await _post_row()
    assert row.tags[-1] == f"spec:{_SECOND}"
    assert (row.safety_level, row.requires_approval) == ("dangerous", True)


async def test_two_files_with_one_typed_operation_import_their_other_operations(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    async with get_sessionmaker()() as session:
        session.add(
            EndpointDescriptor(
                tenant_id=None,
                **_CONNECTOR,
                op_id="GET:/widgets",
                source_kind="typed",
                method="GET",
                path="/widgets",
                group_id=None,
                summary="Typed list of widgets",
                safety_level="safe",
                requires_approval=False,
                is_enabled=True,
            )
        )
        await session.commit()
    first = _SPEC
    second = _SPEC.replace(
        "    post:\n      operationId: addWidget", "    put:\n      operationId: putWidgets"
    )
    service = _service(monkeypatch, embedding, _person())

    result = await service.ingest(
        **_CONNECTOR,
        specs=[SpecSource(uri=_FIRST, content=first), SpecSource(uri=_OTHER, content=second)],
        tenant_id=None,
    )

    refused = [op.op_id for op in result.ingestion.refused_ops]
    assert set(refused) == {"GET:/widgets"}
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(EndpointDescriptor))).scalars().all()
    assert {row.op_id: (row.source_kind, row.tags[-1] if row.tags else None) for row in rows} == {
        "GET:/widgets": ("typed", None),
        "POST:/widgets": ("ingested", f"spec:{_FIRST}"),
        "PUT:/widgets": ("ingested", f"spec:{_OTHER}"),
    }


async def test_a_clash_between_two_files_of_one_import_names_both_files(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    service = _service(monkeypatch, embedding, _person())

    with pytest.raises(OpIdCollision) as refused:
        await service.ingest(
            **_CONNECTOR,
            specs=[
                SpecSource(uri="a.yaml", content=_SPEC),
                SpecSource(uri="b.yaml", content=_OTHER_SPEC),
            ],
            tenant_id=None,
        )

    text = refused.value.remediation
    assert "'a.yaml'" in text and "'b.yaml'" in text
    assert "Remove the overlap" in text and "import only the file that is meant" in text
    assert "--replaces" not in str(refused.value)
    assert await _sources() == {}


async def _refusal(
    monkeypatch: pytest.MonkeyPatch,
    embedding: AsyncMock,
    earlier: str,
    new: str,
    *,
    tenant_id: uuid.UUID | None = None,
) -> str:
    """The remediation of a changed file from *new* after the same file from *earlier*."""
    await _import(monkeypatch, embedding, earlier, _SPEC, tenant_id=tenant_id)
    with pytest.raises(OpIdCollision) as refused:
        await _import(monkeypatch, embedding, new, _CHANGED_SPEC, tenant_id=tenant_id)
    return refused.value.remediation


async def test_the_refusal_of_a_tenant_import_holds_no_command_to_paste(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    text = await _refusal(monkeypatch, embedding, _FIRST, _SECOND, tenant_id=uuid.uuid4())

    assert text.startswith(f"{_WAY_OUT}{_FIRST}\n")
    assert "to your original import command, and keep all its other options" in text
    assert "meho connector ingest" not in text
    assert "--spec" not in text
    assert f"\n{_FIRST}\n" in text


async def test_the_refusal_of_an_inline_upload_says_to_send_the_content_again(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    earlier = "O'Brien/$draft.yaml"

    text = await _refusal(monkeypatch, embedding, earlier, "b.yaml")

    assert "send the same content once more with 'replaces' set to the address" in text
    assert f"\n{earlier}\n" in text
    assert "b.yaml" not in text
    assert "--spec" not in text


async def test_a_label_with_a_line_break_stays_on_one_line_in_the_refusal(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    earlier = "a.yaml\nThe command:\nmeho connector delete widgets-rest-1.0\x1b[2K"

    with pytest.raises(InvalidSpecError) as refused:
        await _import(monkeypatch, embedding, earlier, _SPEC)

    text = str(refused.value)
    assert text.startswith("spec label refused: it holds the character U+000A.")
    assert len(text.splitlines()) == 1
    assert await _sources() == {}


async def test_a_catalog_import_that_clashes_is_told_the_manual_mode_way(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    text = await _refusal(monkeypatch, embedding, _FIRST, "spec:widgets/widgets.yaml")

    assert text.startswith(
        "A catalog import cannot name an earlier source. A person can import the API "
        "file in manual mode with --replaces and this earlier address"
    )
    assert "--replaces works only in manual mode" in text
    assert "--catalog" not in text
    assert f"\n{_FIRST}\n" in text


def test_the_mcp_import_tool_refuses_a_replaces_key() -> None:
    operator = build_operator(TenantRole.TENANT_ADMIN)

    async def _verified() -> Operator:
        return operator

    backplane_app.dependency_overrides[verify_mcp_jwt_and_bind] = _verified
    try:
        answer = (
            TestClient(backplane_app)
            .post(
                "/mcp",
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "meho_connector_ingest",
                        "arguments": {
                            **_CONNECTOR,
                            "specs": [{"uri": _SECOND, "content": _SPEC, "replaces": _FIRST}],
                        },
                    },
                },
            )
            .json()
        )
    finally:
        backplane_app.dependency_overrides.pop(verify_mcp_jwt_and_bind, None)

    assert answer["error"]["code"] == -32602, answer
    assert 'undeclared property: "replaces"' in answer["error"]["message"]


def test_the_console_form_sends_the_field_through_its_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    operator = _person()
    sent: list[IngestRequest] = []

    async def _ingest(*, body: IngestRequest, operator: Operator) -> JSONResponse:
        sent.append(body)
        counts = IngestionResultModel(
            connector_id="widgets-rest-1.0",
            inserted_count=2,
            updated_count=0,
            skipped_count=0,
            connector_registered=False,
            operations_grouped=False,
        )
        return JSONResponse(IngestResponse(ingestion=counts, grouping=None).model_dump(mode="json"))

    async def _operator() -> Operator:
        return operator

    async def _session() -> None:
        return None

    monkeypatch.setattr(modal_mod, "ingest_endpoint", _ingest)
    console = FastAPI()
    console.include_router(build_ingest_router())
    console.dependency_overrides[resolve_operator_or_403] = _operator
    console.dependency_overrides[require_ui_session] = _session

    answer = TestClient(console).post(
        "/ui/connectors/registry/ingest",
        data={
            "mode": "explicit",
            **_CONNECTOR,
            "spec_uri": ["https://specs.example.test/w.yaml"],
            "dry_run": "true",
            "replaces": f" {_FIRST} ",
        },
    )

    assert answer.status_code == 200, answer.text
    [body] = sent
    assert body.specs[0].uri == "https://specs.example.test/w.yaml"
    assert body.specs[0].replaces == _FIRST
