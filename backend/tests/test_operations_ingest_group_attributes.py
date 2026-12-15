# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The attributes of imported operations: suggested, confirmed per group, declared by a pack.

* :func:`suggest_attributes` reads the HTTP verb, the import's own delete
  decision and the marks of the floors. For a row imported before the
  decision was stored, a delete name in the path gives "deletes"; any other
  such row has no answer for "deletes", and a confirmation "as suggested"
  of its group is refused.
* A whole import of a small API file leaves the attributes empty and the
  group not confirmed; a person confirms the group as suggested, and the
  rows then hold the nine attributes (the rule table reads them like those
  of a typed row).
* A catalog row's ``attributes_overlay`` declares the attributes at import;
  a group whose imported operations are all named counts as confirmed by
  the pack. A bad overlay entry refuses the catalog.
* A new import keeps the attributes of an unchanged operation; a changed
  operation gets empty attributes and its group loses the mark.
"""

from __future__ import annotations

import dataclasses
import json
import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.registry import all_connectors_v2, clear_registry
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditEventClass, AuditLog, EndpointDescriptor, OperationGroup
from meho_backplane.operations.attribute_rules import OperationFacts, facts_of, lowest_level
from meho_backplane.operations.caller_address import CALLER_ADDRESS_MARKER
from meho_backplane.operations.ingest import catalog as catalog_module
from meho_backplane.operations.ingest import safety_floors
from meho_backplane.operations.ingest.api_schemas import SpecSource
from meho_backplane.operations.ingest.attribute_suggestion import (
    FloorMarks,
    import_delete_decision,
    suggest_attributes,
    suggestion_for,
)
from meho_backplane.operations.ingest.catalog import CatalogError, parse_catalog
from meho_backplane.operations.ingest.declared_attributes import (
    AttributesOverlayEntry,
    DeclaredAttributes,
)
from meho_backplane.operations.ingest.exceptions import OpIdCollision
from meho_backplane.operations.ingest.group_attributes import (
    OP_IMPORT_CHANGED_CONFIRMED_ANSWERS,
    AnswerChange,
    AttributesNotConfirmableError,
    ImportNeedsOperatorError,
    apply_overlay,
    clear_marks_of_changed_answers,
)
from meho_backplane.operations.ingest.openapi import parse_openapi
from meho_backplane.operations.ingest.pipeline import IngestionPipelineService
from meho_backplane.operations.ingest.register_ingested import register_ingested_operations
from meho_backplane.operations.ingest.schemas import EndpointDescriptorProto
from meho_backplane.operations.ingest.service import ReviewService
from meho_backplane.operations.op_policy import OpKey, effective_policy_map
from meho_backplane.policy.fixed_rules import fixed_rule_for
from meho_backplane.policy.level import level_in_force
from meho_backplane.settings import get_settings

_PRODUCT = "itemfixture"
_VERSION = "1.0"
_IMPL_ID = "itemfixture-rest"
_CONNECTOR_ID = f"{_IMPL_ID}-{_VERSION}"
_TENANT = uuid.UUID("00000000-0000-0000-0000-000000007327")
_LIST = "GET:/items"
_ADD = "POST:/items"
_DROP = "DELETE:/items/{id}"


def _spec(drop_param: str = "id") -> str:
    return f"""
openapi: 3.0.3
info: {{title: Items, version: "1.0"}}
paths:
  /items:
    get:
      operationId: listItems
      summary: List items
      responses: {{"200": {{description: The items.}}}}
    post:
      operationId: addItem
      summary: Add an item
      responses: {{"201": {{description: The new item.}}}}
  /items/{{id}}:
    delete:
      operationId: dropItem
      summary: Delete an item
      parameters:
        - {{name: {drop_param}, in: path, required: true, schema: {{type: string}}}}
      responses: {{"204": {{description: Deleted.}}}}
"""


_PROPOSE = json.dumps(
    [
        {
            "group_key": "items",
            "name": "Items",
            "when_to_use": (
                "Use when the operator lists, adds or deletes items of the fixture "
                "service. Covers every call on the item resource."
            ),
        }
    ]
)
_ASSIGN = json.dumps({_LIST: "items", _ADD: "items", _DROP: "items"})

_CATALOG_HEAD = f"""
entries:
  - product: {_PRODUCT}
    version: "{_VERSION}"
    impl_id: {_IMPL_ID}
    requires_connector_class: ItemFixtureConnector
"""


def _overlay_entry(method: str, path: str, **values: Any) -> str:
    facts = {
        "effect": "change",
        "credential": "null",
        "changes_rights": "false",
        "caller_address": "false",
        "cannot_be_undone": "false",
        "runs_caller_code": "false",
        "turns_off_safeguard": "false",
        "interrupts_service": "false",
        "deletes": "false",
    }
    facts.update(values)
    lines = [f"      - method: {method}", f"        path: {path}"]
    lines += [f"        {name}: {value}" for name, value in facts.items()]
    return "\n".join(lines) + "\n"


_FULL_OVERLAY = (
    "    attributes_overlay:\n"
    + _overlay_entry("GET", "/items", effect="read")
    + _overlay_entry("POST", "/items", runs_caller_code="true")
    + _overlay_entry("DELETE", "/items/{id}", deletes="true", cannot_be_undone="false")
)


class _StubLlm:
    """Return canned answers in order."""

    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)

    async def generate_json(
        self, *, system_prompt: str, user_prompt: str, max_output_tokens: int
    ) -> str:
        return self._responses.pop(0)


@pytest.fixture(autouse=True)
def _settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_registry()
    yield
    clear_registry()
    get_settings.cache_clear()


@pytest.fixture
def embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


def _serve_catalog(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    catalog = parse_catalog(text)
    monkeypatch.setattr(catalog_module, "load_catalog", lambda: catalog)


def _operator() -> Operator:
    return Operator(
        sub="person-7327",
        name="Confirming Admin",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
    )


async def _import(embedding: AsyncMock, spec: str, llm: list[str] | None = None) -> None:
    stub = _StubLlm(llm if llm is not None else [_PROPOSE, _ASSIGN])
    service = IngestionPipelineService(
        _operator(),
        sessionmaker=get_sessionmaker(),
        embedding_service=embedding,
        llm_client_factory=lambda: stub,
    )
    await service.ingest(
        product=_PRODUCT,
        version=_VERSION,
        impl_id=_IMPL_ID,
        specs=[SpecSource(uri="items.yaml", content=spec)],
        tenant_id=_TENANT,
    )


async def _rows() -> dict[str, EndpointDescriptor]:
    async with get_sessionmaker()() as session:
        result = await session.execute(
            select(EndpointDescriptor).where(EndpointDescriptor.product == _PRODUCT)
        )
        return {row.op_id: row for row in result.scalars()}


async def _group() -> OperationGroup:
    async with get_sessionmaker()() as session:
        result = await session.execute(
            select(OperationGroup).where(OperationGroup.product == _PRODUCT)
        )
        return result.scalar_one()


async def _confirm() -> None:
    await ReviewService(_operator()).confirm_group_attributes(
        _CONNECTOR_ID, "items", tenant_id=_TENANT, answers=None
    )


async def _changed_answers_audit() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        found = await session.execute(
            select(AuditLog).where(AuditLog.path == OP_IMPORT_CHANGED_CONFIRMED_ANSWERS)
        )
        return list(found.scalars())


# ---------------------------------------------------------------------------
# The suggestion
# ---------------------------------------------------------------------------

_NO_FLOORS = FloorMarks(credential=None, caller_address=False)


def _suggest(
    verb: str, floors: FloorMarks = _NO_FLOORS, *, deletes: bool | None = False
) -> OperationFacts:
    return suggest_attributes(verb, floors, deletes=deletes)


@pytest.mark.parametrize("verb", ["GET", "get", "HEAD"])
def test_suggestion_of_a_read_verb_is_read_with_every_flag_off(verb: str) -> None:
    assert _suggest(verb) == OperationFacts(
        effect="read",
        credential="none",
        changes_rights=False,
        caller_address=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        deletes=False,
    )


@pytest.mark.parametrize("verb", ["POST", "PUT", "PATCH"])
def test_suggestion_of_a_write_verb_is_change(verb: str) -> None:
    facts = _suggest(verb)
    assert facts.effect == "change"
    assert facts.deletes is False
    assert facts.cannot_be_undone is False
    assert lowest_level(facts).level == "caution"


def test_suggestion_of_delete_deletes_and_cannot_be_undone() -> None:
    facts = _suggest("DELETE")
    assert facts.effect == "change"
    assert facts.deletes is True
    assert facts.cannot_be_undone is True
    assert lowest_level(facts).level == "destructive"


def test_suggestion_takes_the_credential_class_and_address_mark_of_the_floors() -> None:
    facts = _suggest("GET", FloorMarks(credential="read", caller_address=True))
    assert facts.effect == "read"
    assert facts.credential == "read"
    assert facts.caller_address is True
    assert lowest_level(facts).level == "dangerous"


@pytest.mark.parametrize("verb", ["POST", "GET", "PUT"])
def test_suggestion_of_an_import_delete_deletes_whatever_the_verb(verb: str) -> None:
    facts = _suggest(verb, deletes=True)
    assert facts.effect == "change"
    assert facts.deletes is True
    assert facts.cannot_be_undone is True


@pytest.mark.parametrize("deletes", [False, None])
def test_suggestion_of_delete_deletes_also_when_the_import_said_no(deletes: bool | None) -> None:
    facts = _suggest("DELETE", deletes=deletes)
    assert facts.deletes is True
    assert facts.cannot_be_undone is True


@pytest.mark.parametrize(("verb", "effect"), [("POST", "change"), ("GET", "read")])
def test_suggestion_without_a_decision_has_no_delete_answer(verb: str, effect: str) -> None:
    facts = _suggest(verb, deletes=None)
    assert facts.effect == effect
    assert facts.deletes is None
    assert facts.cannot_be_undone is None


def _stored(path: str, deletes_at_import: bool | None) -> EndpointDescriptor:
    return EndpointDescriptor(method="POST", path=path, deletes_at_import=deletes_at_import)


def test_decision_of_the_import_wins_over_the_path() -> None:
    assert import_delete_decision(_stored("/items/{id}/Destroy", False)) is False
    assert import_delete_decision(_stored("/items/{id}/action", True)) is True


@pytest.mark.parametrize(
    "path", ["/items/{id}/Destroy", "/items/{id}/Remove_Task", "/links/{id}?action=delete"]
)
def test_decision_of_an_earlier_row_reads_a_delete_name_in_the_path(path: str) -> None:
    assert import_delete_decision(_stored(path, None)) is True


def test_decision_of_an_earlier_row_without_a_delete_name_is_not_known() -> None:
    assert import_delete_decision(_stored("/items/{id}/action", None)) is None


def test_parsed_operation_claims_no_decision_unless_the_import_sets_it() -> None:
    proto = EndpointDescriptorProto(op_id="POST:/items", method="POST", path="/items")
    assert proto.deletes_at_import is None
    parsed = parse_openapi("items.yaml", spec_source="items.yaml", content=_ACTION_SPEC)
    assert {op.op_id: op.deletes_at_import for op in parsed} == {
        _LIST: False,
        _ADD: False,
        _DROP: True,
        _ACTION: True,
        _DESTROY: True,
    }


# ---------------------------------------------------------------------------
# Whole path: import, confirm as suggested, read the rows back
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_import_then_confirm_as_suggested_stores_the_attributes(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())

    rows = await _rows()
    assert set(rows) == {_LIST, _ADD, _DROP}
    assert all(row.effect is None for row in rows.values())
    assert all(lowest_level(facts_of(row)).level == "destructive" for row in rows.values())
    assert (await _group()).attributes_confirmed_by is None

    await _confirm()

    rows = await _rows()
    assert lowest_level(facts_of(rows[_LIST])).level == "safe"
    assert lowest_level(facts_of(rows[_ADD])).level == "caution"
    assert lowest_level(facts_of(rows[_DROP])).level == "destructive"
    assert rows[_DROP].deletes is True
    group = await _group()
    assert group.attributes_confirmed_by == "person-7327"
    assert group.attributes_confirmed_at is not None


_DESTROY = "POST:/items/{id}/Destroy"
_SEARCH = "POST:/items/search"


@pytest.mark.asyncio
async def test_confirm_as_suggested_does_not_lower_any_level(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    spec = (
        _spec()
        + """
  /items/{id}/Destroy:
    post:
      summary: Destroy an item
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses: {"204": {description: Destroyed.}}
  /items/search:
    post:
      summary: Search the items
      responses: {"200": {description: The items found.}}
"""
    )
    assign = json.dumps(dict.fromkeys((_LIST, _ADD, _DROP, _DESTROY, _SEARCH), "items"))
    await _import(embedding, spec, llm=[_PROPOSE, assign])
    stored = {op_id: row.safety_level for op_id, row in (await _rows()).items()}
    assert stored[_DESTROY] == "dangerous"

    await _confirm()

    rows = await _rows()
    order = ["safe", "caution", "dangerous", "destructive"]
    for op_id, row in rows.items():
        assert row.safety_level == stored[op_id]
        level = level_in_force(row, high_risk=False).level
        assert order.index(level) >= order.index(stored[op_id]), (op_id, level, stored[op_id])
    assert rows[_DESTROY].deletes is True
    assert (
        level_in_force(rows[_DESTROY], high_risk=False).level
        == level_in_force(rows[_DROP], high_risk=False).level
    )
    assert level_in_force(rows[_SEARCH], high_risk=False).level == stored[_SEARCH]


_ACTION = "POST:/items/{id}/action"
_ACTION_SPEC = (
    _spec()
    + """
  /items/{id}/action:
    post:
      operationId: DeleteItem
      summary: Run an action on an item
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses: {"204": {description: Done.}}
  /items/{id}/Destroy:
    post:
      summary: Destroy an item
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses: {"204": {description: Destroyed.}}
"""
)
_ACTION_ASSIGN = json.dumps(dict.fromkeys((_LIST, _ADD, _DROP, _ACTION, _DESTROY), "items"))


async def _forget_import_decisions() -> None:
    """Make every row look like one imported before the decision was stored."""
    async with get_sessionmaker()() as session, session.begin():
        result = await session.execute(
            select(EndpointDescriptor).where(EndpointDescriptor.product == _PRODUCT)
        )
        for row in result.scalars():
            row.deletes_at_import = None


@pytest.mark.asyncio
async def test_an_operation_id_delete_is_suggested_and_stored_as_a_delete(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _ACTION_SPEC, llm=[_PROPOSE, _ACTION_ASSIGN])
    rows = await _rows()
    assert {op_id: row.deletes_at_import for op_id, row in rows.items()} == {
        _LIST: False,
        _ADD: False,
        _DROP: True,
        _ACTION: True,
        _DESTROY: True,
    }
    assert suggestion_for(rows[_ACTION]).deletes is True
    assert suggestion_for(rows[_ADD]).deletes is False

    await _confirm()

    rows = await _rows()
    assert rows[_ACTION].deletes is True
    assert rows[_ACTION].cannot_be_undone is True
    assert rows[_ACTION].effect == "change"
    assert rows[_ADD].deletes is False
    assert (
        level_in_force(rows[_ACTION], high_risk=False).level
        == level_in_force(rows[_DROP], high_risk=False).level
    )


def _answers(
    rows: dict[str, EndpointDescriptor], deletes: set[str]
) -> dict[str, DeclaredAttributes]:
    """A person's explicit answers: the verb's suggestion, "deletes" for *deletes*."""
    return {
        op_id: DeclaredAttributes(
            **{
                **dataclasses.asdict(_suggest(row.method or "", deletes=op_id in deletes)),
                "credential": None,
            }
        )
        for op_id, row in rows.items()
    }


@pytest.mark.asyncio
async def test_confirm_as_suggested_of_an_earlier_unknown_row_is_refused(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _ACTION_SPEC, llm=[_PROPOSE, _ACTION_ASSIGN])
    await _forget_import_decisions()
    rows = await _rows()
    assert suggestion_for(rows[_DESTROY]).deletes is True
    assert suggestion_for(rows[_DROP]).deletes is True
    # The delete name is only in the operationId, which is not stored.
    assert suggestion_for(rows[_ACTION]).deletes is None
    assert suggestion_for(rows[_ACTION]).cannot_be_undone is None

    with pytest.raises(AttributesNotConfirmableError) as refused:
        await _confirm()

    message = str(refused.value)
    assert _ACTION in message
    assert "Import the API file again" in message
    assert "explicit answers" in message
    assert all(row.effect is None for row in (await _rows()).values())
    assert (await _group()).attributes_confirmed_by is None

    await _import(embedding, _ACTION_SPEC, llm=[])
    assert suggestion_for((await _rows())[_ACTION]).deletes is True
    await _confirm()

    rows = await _rows()
    assert rows[_ACTION].deletes is True
    assert rows[_ACTION].cannot_be_undone is True
    assert (await _group()).attributes_confirmed_by == "person-7327"


@pytest.mark.asyncio
async def test_earlier_caution_row_has_no_delete_answer_and_blocks_confirm_as_suggested(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    """A stored level below ``dangerous`` does not prove that no delete name raised it."""
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _forget_import_decisions()
    rows = await _rows()
    assert rows[_ADD].safety_level == "caution"
    assert rows[_ADD].requires_approval is False
    facts = suggestion_for(rows[_ADD])
    assert facts.effect == "change"
    assert facts.deletes is None

    with pytest.raises(AttributesNotConfirmableError) as refused:
        await _confirm()

    assert _ADD in str(refused.value)
    assert (await _group()).attributes_confirmed_by is None


@pytest.mark.asyncio
async def test_explicit_answers_for_a_group_with_an_earlier_unknown_row_are_stored(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _ACTION_SPEC, llm=[_PROPOSE, _ACTION_ASSIGN])
    await _forget_import_decisions()

    await ReviewService(_operator()).confirm_group_attributes(
        _CONNECTOR_ID,
        "items",
        tenant_id=_TENANT,
        answers=_answers(await _rows(), {_DROP, _DESTROY, _ACTION}),
    )

    rows = await _rows()
    assert rows[_ACTION].deletes is True
    assert rows[_ADD].deletes is False
    assert (await _group()).attributes_confirmed_by == "person-7327"


@pytest.mark.asyncio
async def test_a_new_import_that_only_writes_the_decision_keeps_a_persons_answer(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _ACTION_SPEC, llm=[_PROPOSE, _ACTION_ASSIGN])
    await _forget_import_decisions()
    await ReviewService(_operator()).confirm_group_attributes(
        _CONNECTOR_ID,
        "items",
        tenant_id=_TENANT,
        answers=_answers(await _rows(), {_DROP, _DESTROY}),
    )

    await _import(embedding, _ACTION_SPEC, llm=[])

    rows = await _rows()
    assert rows[_ACTION].deletes_at_import is True
    assert rows[_ACTION].deletes is False
    assert (await _group()).attributes_confirmed_by == "person-7327"
    assert await _changed_answers_audit() == []


@pytest.mark.asyncio
async def test_confirm_does_not_change_the_level_or_approval_in_force(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    before = {
        op_id: (row.safety_level, row.requires_approval, row.is_enabled, row.op_class)
        for op_id, row in (await _rows()).items()
    }

    await _confirm()

    after = {
        op_id: (row.safety_level, row.requires_approval, row.is_enabled, row.op_class)
        for op_id, row in (await _rows()).items()
    }
    assert after == before


@pytest.mark.asyncio
async def test_confirmed_rights_change_does_not_change_the_approval_decision(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())

    async def decision() -> tuple[str, bool, object]:
        async with get_sessionmaker()() as session:
            row = (
                await session.execute(
                    select(EndpointDescriptor).where(
                        EndpointDescriptor.product == _PRODUCT,
                        EndpointDescriptor.op_id == _LIST,
                    )
                )
            ).scalar_one()
            policy = (await effective_policy_map(session, tenant_id=_TENANT, rows=[row]))[
                OpKey.of(row)
            ]
            return policy.safety_level, policy.requires_approval, fixed_rule_for(row, _operator())

    before = await decision()
    answers = {
        op_id: DeclaredAttributes(
            **{
                **dataclasses.asdict(_suggest(op_id.split(":", 1)[0])),
                "credential": None,
            }
        )
        for op_id in await _rows()
    }
    answers[_LIST] = answers[_LIST].model_copy(update={"changes_rights": True})
    await ReviewService(_operator()).confirm_group_attributes(
        _CONNECTOR_ID, "items", tenant_id=_TENANT, answers=answers
    )

    assert (await _rows())[_LIST].changes_rights is True
    assert await decision() == before
    assert before[1] is False
    assert before[2] is None


# ---------------------------------------------------------------------------
# A new import
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_new_import_of_the_same_file_keeps_attributes_and_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()

    await _import(embedding, _spec(), llm=[])

    rows = await _rows()
    assert rows[_LIST].effect == "read"
    assert rows[_DROP].deletes is True
    assert (await _group()).attributes_confirmed_by == "person-7327"


@pytest.mark.asyncio
async def test_new_import_with_a_changed_operation_clears_it_and_the_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()

    changed = "DELETE:/items/{itemId}"
    await _import(
        embedding,
        _spec(drop_param="itemId").replace("{id}", "{itemId}"),
        llm=[json.dumps({changed: "items"})],
    )

    rows = await _rows()
    assert changed in rows
    assert rows[changed].effect is None
    assert rows[_LIST].effect == "read"
    assert rows[_ADD].effect == "change"
    group = await _group()
    assert group.attributes_confirmed_by is None
    assert group.attributes_confirmed_at is None


@pytest.mark.asyncio
async def test_new_import_with_a_changed_parameter_clears_that_row(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()
    changed_spec = _spec().replace(
        "      summary: Add an item\n",
        "      summary: Add an item\n"
        "      parameters:\n"
        "        - {name: dryRun, in: query, required: false, schema: {type: boolean}}\n",
    )

    await _import(embedding, changed_spec, llm=[])

    rows = await _rows()
    assert rows[_ADD].effect is None
    assert rows[_LIST].effect == "read"
    assert rows[_DROP].deletes is True
    assert (await _group()).attributes_confirmed_by is None


@pytest.mark.asyncio
async def test_new_operation_the_pack_declares_clears_a_persons_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()
    assert (await _group()).attributes_confirmed_by == "person-7327"

    added = "PUT:/items/{id}"
    overlay = "    attributes_overlay:\n" + _overlay_entry("PUT", "/items/{id}")
    _serve_catalog(monkeypatch, _CATALOG_HEAD + overlay)
    spec_with_put = _spec().replace(
        "  /items/{id}:\n",
        "  /items/{id}:\n"
        "    put:\n"
        "      operationId: putItem\n"
        "      summary: Replace an item\n"
        "      parameters:\n"
        "        - {name: id, in: path, required: true, schema: {type: string}}\n"
        '      responses: {"200": {description: Replaced.}}\n',
    )
    await _import(embedding, spec_with_put, llm=[json.dumps({added: "items"})])

    rows = await _rows()
    assert rows[added].effect == "change"
    assert rows[_LIST].effect == "read"
    group = await _group()
    assert group.attributes_confirmed_by is None
    assert group.attributes_confirmed_at is None
    [audit] = await _changed_answers_audit()
    assert audit.event_class == AuditEventClass.CONFIG_CHANGE
    assert audit.operator_sub == "person-7327"
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert audit.payload["mark_cleared"] is True
    changes = audit.payload["changes"]
    assert {change["op_id"] for change in changes} == {added}
    assert all(change["value_before"] is None for change in changes)
    assert {
        "op_id": added,
        "fact": "effect",
        "value_before": None,
        "value_after": "change",
    } in changes


@pytest.mark.asyncio
async def test_changed_operation_the_pack_declares_clears_a_persons_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()

    overlay = "    attributes_overlay:\n" + _overlay_entry("POST", "/items")
    _serve_catalog(monkeypatch, _CATALOG_HEAD + overlay)
    changed_spec = _spec().replace(
        "      summary: Add an item\n",
        "      summary: Add an item\n"
        "      parameters:\n"
        "        - {name: dryRun, in: query, required: false, schema: {type: boolean}}\n",
    )
    await _import(embedding, changed_spec, llm=[])

    rows = await _rows()
    assert rows[_ADD].effect == "change"
    assert rows[_LIST].effect == "read"
    assert (await _group()).attributes_confirmed_by is None


@pytest.mark.asyncio
async def test_overlay_with_a_less_strict_answer_clears_a_persons_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()
    assert (await _rows())[_DROP].cannot_be_undone is True

    overlay = "    attributes_overlay:\n" + _overlay_entry(
        "DELETE", "/items/{id}", deletes="true", cannot_be_undone="false"
    )
    _serve_catalog(monkeypatch, _CATALOG_HEAD + overlay)
    await _import(embedding, _spec(), llm=[])

    rows = await _rows()
    assert rows[_DROP].cannot_be_undone is False
    assert rows[_LIST].effect == "read"
    group = await _group()
    assert group.attributes_confirmed_by is None
    assert group.attributes_confirmed_at is None
    async with get_sessionmaker()() as session:
        audit = (
            (
                await session.execute(
                    select(AuditLog).where(AuditLog.path == OP_IMPORT_CHANGED_CONFIRMED_ANSWERS)
                )
            )
            .scalars()
            .one()
        )
    assert audit.operator_sub == "person-7327"
    assert audit.event_class == AuditEventClass.CONFIG_CHANGE
    assert audit.payload["connector_id"] == _CONNECTOR_ID
    assert audit.payload["group_key"] == "items"
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert audit.payload["mark_cleared"] is True
    assert audit.payload["changes"] == [
        {
            "op_id": _DROP,
            "fact": "cannot_be_undone",
            "value_before": True,
            "value_after": False,
        }
    ]


@pytest.mark.asyncio
async def test_overlay_with_the_same_answer_keeps_a_persons_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()

    overlay = "    attributes_overlay:\n" + _overlay_entry(
        "DELETE", "/items/{id}", deletes="true", cannot_be_undone="true"
    )
    _serve_catalog(monkeypatch, _CATALOG_HEAD + overlay)
    await _import(embedding, _spec(), llm=[])

    assert (await _rows())[_DROP].cannot_be_undone is True
    assert (await _group()).attributes_confirmed_by == "person-7327"
    async with get_sessionmaker()() as session:
        found = await session.execute(
            select(AuditLog).where(AuditLog.path == OP_IMPORT_CHANGED_CONFIRMED_ANSWERS)
        )
        assert found.scalars().first() is None


@pytest.mark.asyncio
async def test_changed_answer_and_changed_operation_in_one_import_write_one_audit_row(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()

    overlay = "    attributes_overlay:\n" + _overlay_entry("GET", "/items", effect="change")
    _serve_catalog(monkeypatch, _CATALOG_HEAD + overlay)
    await _import(embedding, _spec("item_id"), llm=[])

    assert (await _rows())[_LIST].effect == "change"
    group = await _group()
    assert group.attributes_confirmed_by is None
    assert group.attributes_confirmed_at is None
    [audit] = await _changed_answers_audit()
    assert audit.event_class == AuditEventClass.CONFIG_CHANGE
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert audit.payload["mark_cleared"] is True
    assert {
        "op_id": _LIST,
        "fact": "effect",
        "value_before": "read",
        "value_after": "change",
    } in audit.payload["changes"]


@pytest.mark.asyncio
async def test_changed_operation_alone_writes_one_audit_row_for_the_cleared_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()

    await _import(embedding, _spec("item_id"), llm=[])

    assert (await _group()).attributes_confirmed_by is None
    [audit] = await _changed_answers_audit()
    assert audit.event_class == AuditEventClass.CONFIG_CHANGE
    assert audit.operator_sub == "person-7327"
    assert audit.payload["group_key"] == "items"
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert audit.payload["mark_cleared"] is True
    changes = audit.payload["changes"]
    assert {change["op_id"] for change in changes} == {_DROP}
    assert all(change["value_after"] is None for change in changes)
    assert {
        "op_id": _DROP,
        "fact": "deletes",
        "value_before": True,
        "value_after": None,
    } in changes


@pytest.mark.asyncio
async def test_overlay_naming_every_row_gives_the_pack_mark_and_one_audit_row(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()

    overlay = (
        "    attributes_overlay:\n"
        + _overlay_entry("GET", "/items", effect="read")
        + _overlay_entry("POST", "/items")
        + _overlay_entry("DELETE", "/items/{id}", deletes="true", cannot_be_undone="true")
    )
    _serve_catalog(monkeypatch, _CATALOG_HEAD + overlay)
    await _import(embedding, _spec(), llm=[])

    assert (await _group()).attributes_confirmed_by == f"pack:{_PRODUCT}/{_VERSION}"
    [audit] = await _changed_answers_audit()
    assert audit.event_class == AuditEventClass.CONFIG_CHANGE
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert audit.payload["mark_cleared"] is True
    assert audit.payload["changes"] == []


@pytest.mark.asyncio
async def test_operation_that_joins_a_group_under_a_full_overlay_gives_the_pack_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(
        embedding, _spec(), llm=[_PROPOSE, json.dumps({_LIST: "items", _ADD: "items"}), "{}"]
    )
    assert (await _rows())[_DROP].group_id is None
    await _confirm()

    overlay = (
        "    attributes_overlay:\n"
        + _overlay_entry("GET", "/items", effect="read")
        + _overlay_entry("POST", "/items")
        + _overlay_entry("DELETE", "/items/{id}", deletes="true", cannot_be_undone="false")
    )
    _serve_catalog(monkeypatch, _CATALOG_HEAD + overlay)
    await _import(embedding, _spec(), llm=[json.dumps({_DROP: "items"})])

    rows = await _rows()
    assert rows[_DROP].group_id is not None
    assert rows[_DROP].cannot_be_undone is False
    assert (await _group()).attributes_confirmed_by == f"pack:{_PRODUCT}/{_VERSION}"
    [audit] = await _changed_answers_audit()
    assert audit.event_class == AuditEventClass.CONFIG_CHANGE
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert audit.payload["mark_cleared"] is True
    assert {change["op_id"] for change in audit.payload["changes"]} == {_DROP}
    assert {
        "op_id": _DROP,
        "fact": "cannot_be_undone",
        "value_before": None,
        "value_after": False,
    } in audit.payload["changes"]


@pytest.mark.asyncio
async def test_operation_that_joins_a_group_ends_a_persons_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(
        embedding, _spec(), llm=[_PROPOSE, json.dumps({_LIST: "items", _ADD: "items"}), "{}"]
    )
    assert (await _rows())[_DROP].group_id is None
    await _confirm()

    overlay = "    attributes_overlay:\n" + _overlay_entry(
        "DELETE", "/items/{id}", deletes="true", cannot_be_undone="false"
    )
    _serve_catalog(monkeypatch, _CATALOG_HEAD + overlay)
    await _import(embedding, _spec(), llm=[json.dumps({_DROP: "items"})])

    assert (await _rows())[_DROP].group_id is not None
    group = await _group()
    assert group.attributes_confirmed_by is None
    assert group.attributes_confirmed_at is None
    [audit] = await _changed_answers_audit()
    assert audit.event_class == AuditEventClass.CONFIG_CHANGE
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert audit.payload["mark_cleared"] is True
    assert {change["op_id"] for change in audit.payload["changes"]} == {_DROP}


@pytest.mark.asyncio
async def test_mark_set_while_the_import_runs_gets_its_audit_row(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    from meho_backplane.operations.ingest import register_ingested as _reg

    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    assert (await _group()).attributes_confirmed_by is None

    real_person_marks = _reg.person_marks

    async def marks_then_confirm(session: Any, **kwargs: Any) -> Any:
        found = await real_person_marks(session, **kwargs)
        await _confirm()
        return found

    monkeypatch.setattr(_reg, "person_marks", marks_then_confirm)
    await register_ingested_operations(
        product=_PRODUCT,
        version=_VERSION,
        impl_id=_IMPL_ID,
        spec_source="items.yaml",
        operations=parse_openapi("items.yaml", spec_source="items.yaml", content=_spec("item_id")),
        tenant_id=_TENANT,
        embedding_service=embedding,
        operator=_operator(),
    )

    group = await _group()
    assert group.attributes_confirmed_by is None
    assert group.attributes_confirmed_at is None
    [audit] = await _changed_answers_audit()
    assert audit.event_class == AuditEventClass.CONFIG_CHANGE
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert audit.payload["mark_cleared"] is True


@pytest.mark.asyncio
async def test_clearing_step_reads_the_marks_again(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()
    group = await _group()

    async with get_sessionmaker()() as session:
        await clear_marks_of_changed_answers(
            session,
            [
                AnswerChange(
                    group_id=group.id,
                    op_id=_LIST,
                    fact="effect",
                    value_before="read",
                    value_after="change",
                )
            ],
            marks_before={},
            pack_confirmer_id=f"pack:{_PRODUCT}/{_VERSION}",
            connector_id=_CONNECTOR_ID,
            operator_sub="person-7327",
            operator_tenant_id=_TENANT,
        )
        await session.commit()

    assert (await _group()).attributes_confirmed_by is None
    [audit] = await _changed_answers_audit()
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert audit.payload["changes"] == [
        {"op_id": _LIST, "fact": "effect", "value_before": "read", "value_after": "change"}
    ]


@pytest.mark.asyncio
async def test_register_without_an_operator_refuses_to_clear_a_persons_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()
    confirmed = await _group()

    overlay = "    attributes_overlay:\n" + _overlay_entry(
        "DELETE", "/items/{id}", deletes="true", cannot_be_undone="false"
    )
    _serve_catalog(monkeypatch, _CATALOG_HEAD + overlay)
    with pytest.raises(ImportNeedsOperatorError, match="items"):
        await register_ingested_operations(
            product=_PRODUCT,
            version=_VERSION,
            impl_id=_IMPL_ID,
            spec_source="items.yaml",
            operations=parse_openapi("items.yaml", spec_source="items.yaml", content=_spec()),
            tenant_id=_TENANT,
            embedding_service=embedding,
        )

    assert (await _rows())[_DROP].cannot_be_undone is True
    group = await _group()
    assert group.attributes_confirmed_by == "person-7327"
    assert group.attributes_confirmed_at == confirmed.attributes_confirmed_at
    assert await _changed_answers_audit() == []


_GET = "GET:/items/{id}"
_SPEC_WITH_GET = (
    _spec()
    + """    get:
      operationId: getItem
      summary: Show an item
      parameters:
        - {name: id, in: path, required: true, schema: {type: string}}
      responses: {"200": {description: The item.}}
"""
)


@pytest.mark.asyncio
async def test_confirmation_between_register_and_grouping_is_cleared_by_the_grouping(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    # The joining operation has declared answers, so only its joining clears the mark.
    _serve_catalog(
        monkeypatch,
        _CATALOG_HEAD
        + "    attributes_overlay:\n"
        + _overlay_entry("GET", "/items/{id}", effect="read"),
    )

    class _ConfirmFirst(_StubLlm):
        async def generate_json(
            self, *, system_prompt: str, user_prompt: str, max_output_tokens: int
        ) -> str:
            assert (await _rows())[_GET].group_id is None
            await _confirm()
            return await super().generate_json(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                max_output_tokens=max_output_tokens,
            )

    stub = _ConfirmFirst([json.dumps({_GET: "items"})])
    await IngestionPipelineService(
        _operator(),
        sessionmaker=get_sessionmaker(),
        embedding_service=embedding,
        llm_client_factory=lambda: stub,
    ).ingest(
        product=_PRODUCT,
        version=_VERSION,
        impl_id=_IMPL_ID,
        specs=[SpecSource(uri="items.yaml", content=_SPEC_WITH_GET)],
        tenant_id=_TENANT,
    )

    rows = await _rows()
    group = await _group()
    assert rows[_GET].group_id == group.id
    assert group.attributes_confirmed_by is None
    assert group.attributes_confirmed_at is None
    [audit] = await _changed_answers_audit()
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert {change["op_id"] for change in audit.payload["changes"]} == {_GET}


_TAGS_SPEC = """
openapi: 3.0.3
info: {title: Tags, version: "1.0"}
paths:
  /tags:
    get:
      operationId: listTags
      summary: List tags
      responses: {"200": {description: The tags.}}
"""


@pytest.mark.asyncio
async def test_refused_second_file_leaves_the_first_file_unwritten(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()
    confirmed = await _group()
    rows_before = await _rows()

    bad = "    attributes_overlay:\n" + _overlay_entry(
        "GET", "/tags", effect="read", credential="read"
    )
    _serve_catalog(monkeypatch, _CATALOG_HEAD + bad)
    service = IngestionPipelineService(
        _operator(),
        sessionmaker=get_sessionmaker(),
        embedding_service=embedding,
        llm_client_factory=lambda: _StubLlm([]),
    )
    with pytest.raises(AttributesNotConfirmableError) as refused:
        await service.ingest(
            product=_PRODUCT,
            version=_VERSION,
            impl_id=_IMPL_ID,
            specs=[
                SpecSource(uri="items.yaml", content=_spec("item_id")),
                SpecSource(uri="tags.yaml", content=_TAGS_SPEC),
            ],
            tenant_id=_TENANT,
        )

    assert refused.value.op_id == "GET:/tags"
    group = await _group()
    assert group.attributes_confirmed_by == "person-7327"
    assert group.attributes_confirmed_at == confirmed.attributes_confirmed_at
    rows = await _rows()
    assert set(rows) == set(rows_before)
    assert rows[_DROP].parameter_schema == rows_before[_DROP].parameter_schema
    assert rows[_DROP].cannot_be_undone is True
    assert await _changed_answers_audit() == []


def _serve_floor(monkeypatch: pytest.MonkeyPatch, path: str, **changes: Any) -> None:
    """Make the connector's code set *changes* on the operations of *path* at import."""

    def floor(version: str, proto: EndpointDescriptorProto) -> EndpointDescriptorProto:
        return proto.model_copy(update=changes) if proto.path == path else proto

    monkeypatch.setitem(safety_floors._FLOORS, (_PRODUCT, _IMPL_ID), floor)


@pytest.mark.asyncio
@pytest.mark.parametrize("declared", [True, False])
async def test_second_file_that_another_file_owns_names_the_owner_and_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock, declared: bool
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    _serve_floor(monkeypatch, "/tags", op_class="credential_write")
    await _import(embedding, _TAGS_SPEC, llm=[_PROPOSE, json.dumps({"GET:/tags": "items"})])
    await _import(
        embedding, _spec(), llm=[json.dumps({_LIST: "items", _ADD: "items", _DROP: "items"})]
    )
    await _confirm()
    rows_before = await _rows()

    # The second file brings GET /tags too, with or without an answer that fits it alone.
    monkeypatch.delitem(safety_floors._FLOORS, (_PRODUCT, _IMPL_ID))
    if declared:
        _serve_catalog(
            monkeypatch,
            _CATALOG_HEAD
            + "    attributes_overlay:\n"
            + _overlay_entry("GET", "/tags", effect="read"),
        )
    with pytest.raises(OpIdCollision):
        await IngestionPipelineService(
            _operator(),
            sessionmaker=get_sessionmaker(),
            embedding_service=embedding,
            llm_client_factory=lambda: _StubLlm([]),
        ).ingest(
            product=_PRODUCT,
            version=_VERSION,
            impl_id=_IMPL_ID,
            specs=[
                SpecSource(uri="items.yaml", content=_spec("item_id")),
                SpecSource(uri="more-tags.yaml", content=_TAGS_SPEC),
            ],
            tenant_id=_TENANT,
        )

    assert (await _group()).attributes_confirmed_by == "person-7327"
    rows = await _rows()
    assert rows[_DROP].parameter_schema == rows_before[_DROP].parameter_schema
    assert rows["GET:/tags"].op_class == "credential_write"
    assert await _changed_answers_audit() == []


async def _import_again_and_read_changes(embedding: AsyncMock) -> list[dict[str, Any]]:
    """Import the same file again; return the changes of the one audit row of the cleared mark."""
    await _import(embedding, _spec(), llm=[])
    group = await _group()
    assert group.attributes_confirmed_by is None
    assert group.attributes_confirmed_at is None
    [audit] = await _changed_answers_audit()
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    changes: list[dict[str, Any]] = audit.payload["changes"]
    return changes


@pytest.mark.asyncio
async def test_new_credential_class_with_the_pack_declaring_it_clears_a_persons_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()
    _serve_floor(monkeypatch, "/items", op_class="credential_write")
    # The pack declares the new class for this operation and the confirmed answers for the rest.
    _serve_catalog(
        monkeypatch,
        _CATALOG_HEAD
        + "    attributes_overlay:\n"
        + _overlay_entry("GET", "/items", effect="read", credential="write"),
    )

    changes = await _import_again_and_read_changes(embedding)

    assert {(c["op_id"], c["fact"]) for c in changes} == {
        (_LIST, "credential"),
        (_ADD, "credential"),
    }
    assert {c["value_after"] for c in changes} == {"write"}


@pytest.mark.asyncio
async def test_new_credential_class_from_the_code_alone_clears_a_persons_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()
    _serve_floor(monkeypatch, "/items/{id}", op_class="credential_write")

    changes = await _import_again_and_read_changes(embedding)

    assert changes == [
        {"op_id": _DROP, "fact": "credential", "value_before": None, "value_after": "write"}
    ]


@pytest.mark.asyncio
async def test_new_caller_address_mark_from_the_code_clears_a_persons_mark(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    await _import(embedding, _spec())
    await _confirm()
    stored = (await _rows())[_DROP].parameter_schema
    _serve_floor(
        monkeypatch, "/items/{id}", parameter_schema={**stored, CALLER_ADDRESS_MARKER: True}
    )

    changes = await _import_again_and_read_changes(embedding)

    assert {
        "op_id": _DROP,
        "fact": "caller_address",
        "value_before": False,
        "value_after": True,
    } in changes


@pytest.mark.asyncio
async def test_refused_first_import_leaves_the_connector_unregistered(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    bad = "    attributes_overlay:\n" + _overlay_entry(
        "GET", "/tags", effect="read", credential="read"
    )
    _serve_catalog(monkeypatch, _CATALOG_HEAD + bad)
    with pytest.raises(AttributesNotConfirmableError):
        await IngestionPipelineService(
            _operator(),
            sessionmaker=get_sessionmaker(),
            embedding_service=embedding,
            llm_client_factory=lambda: _StubLlm([]),
        ).ingest(
            product=_PRODUCT,
            version=_VERSION,
            impl_id=_IMPL_ID,
            specs=[
                SpecSource(uri="items.yaml", content=_spec()),
                SpecSource(uri="tags.yaml", content=_TAGS_SPEC),
            ],
            tenant_id=_TENANT,
        )

    assert (_PRODUCT, _VERSION, _IMPL_ID) not in all_connectors_v2()
    assert await _rows() == {}


@pytest.mark.asyncio
async def test_changes_of_two_files_go_into_one_audit_row_of_the_group(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD)
    specs = [
        SpecSource(uri="items.yaml", content=_spec()),
        SpecSource(uri="tags.yaml", content=_TAGS_SPEC),
    ]

    async def ingest(llm: list[str]) -> None:
        await IngestionPipelineService(
            _operator(),
            sessionmaker=get_sessionmaker(),
            embedding_service=embedding,
            llm_client_factory=lambda: _StubLlm(llm),
        ).ingest(
            product=_PRODUCT, version=_VERSION, impl_id=_IMPL_ID, specs=specs, tenant_id=_TENANT
        )

    await ingest(
        [
            _PROPOSE,
            json.dumps({_LIST: "items", _ADD: "items", _DROP: "items", "GET:/tags": "items"}),
        ]
    )
    await _confirm()

    def floor(version: str, proto: EndpointDescriptorProto) -> EndpointDescriptorProto:
        if proto.path in ("/items/{id}", "/tags"):
            return proto.model_copy(update={"op_class": "credential_write"})
        return proto

    monkeypatch.setitem(safety_floors._FLOORS, (_PRODUCT, _IMPL_ID), floor)
    await ingest([])

    assert (await _group()).attributes_confirmed_by is None
    [audit] = await _changed_answers_audit()
    assert audit.payload["cleared_confirmed_by"] == "person-7327"
    assert {(c["op_id"], c["fact"]) for c in audit.payload["changes"]} == {
        (_DROP, "credential"),
        ("GET:/tags", "credential"),
    }


# ---------------------------------------------------------------------------
# The pack's overlay
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_overlay_naming_every_row_declares_them_and_confirms_the_group(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    _serve_catalog(monkeypatch, _CATALOG_HEAD + _FULL_OVERLAY)

    await _import(embedding, _spec())

    rows = await _rows()
    assert rows[_LIST].effect == "read"
    assert rows[_ADD].runs_caller_code is True
    assert rows[_DROP].deletes is True
    assert rows[_DROP].cannot_be_undone is False
    assert lowest_level(facts_of(rows[_DROP])).level == "dangerous"
    group = await _group()
    assert group.attributes_confirmed_by == f"pack:{_PRODUCT}/{_VERSION}"
    assert group.attributes_confirmed_at is not None


@pytest.mark.asyncio
async def test_overlay_naming_some_rows_leaves_the_group_not_confirmed(
    monkeypatch: pytest.MonkeyPatch, embedding: AsyncMock
) -> None:
    overlay = "    attributes_overlay:\n" + _overlay_entry("GET", "/items", effect="read")
    _serve_catalog(monkeypatch, _CATALOG_HEAD + overlay)

    await _import(embedding, _spec())

    rows = await _rows()
    assert rows[_LIST].effect == "read"
    assert rows[_ADD].effect is None
    assert (await _group()).attributes_confirmed_by is None


def test_overlay_entry_with_a_missing_attribute_refuses_the_catalog() -> None:
    entry = _overlay_entry("GET", "/items", effect="read").replace("        deletes: false\n", "")
    with pytest.raises(CatalogError, match="deletes"):
        parse_catalog(_CATALOG_HEAD + "    attributes_overlay:\n" + entry)


def test_overlay_entries_must_be_unique() -> None:
    entry = _overlay_entry("GET", "/items", effect="read")
    with pytest.raises(CatalogError, match="attributes_overlay"):
        parse_catalog(_CATALOG_HEAD + "    attributes_overlay:\n" + entry + entry)


def test_overlay_with_another_credential_class_than_the_floors_is_refused() -> None:
    entry = AttributesOverlayEntry(
        method="GET",
        path="/items",
        effect="read",
        credential="read",
        changes_rights=False,
        caller_address=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        deletes=False,
    )
    row = EndpointDescriptor(
        op_id=_LIST, method="GET", path="/items", parameter_schema={"type": "object"}
    )
    with pytest.raises(AttributesNotConfirmableError, match="credential"):
        apply_overlay(row, {entry.key: entry})
    assert row.effect is None
