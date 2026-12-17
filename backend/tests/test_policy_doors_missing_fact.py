# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An operation that leaves out a fact, cell by cell, through every way in.

The expected answers come from the plan's data file
(``tests/policy_plan/plan_tables.yaml``, ``missing_attribute``), not from the
code. Its sentence is the project owner's (8 and 9 December 2026) and holds
for release 0.50:

* A connector package operation with a missing fact keeps its registered
  level. When it carries the approval mark, or takes an address from the
  caller, it counts as at least ``dangerous``: a call waits for a person. A
  standing grant or a run approval can cover a call with the approval mark,
  as for any ``dangerous`` call. No standing grant and no run approval
  covers a call that takes an address from the caller: a person approves
  each such call. Without the mark and the address, MEHO decides the call
  at the registered level: a change at ``caution`` runs at once for a person
  in the web console and waits for an agent or a service login, and a read
  at ``safe`` runs for every caller.
* An imported operation with a missing fact that is stored below
  ``destructive`` is ``destructive`` when it has a preview. With no preview
  it is ``dangerous``, and every call waits.

The rows of the plan give the answer with no standing grant and no run
approval. Two more cells show the cover. A service login with a matching
standing grant runs the package operation with the approval mark at once.
The same login with a matching standing grant still waits for a person when
the package operation takes an address from the caller.

Each row of the plan runs for four logins (a person in the web console, the
person's own token, an agent login and a service login), each with the
Operator role, through every door of that login: REST call and preview, MCP
``call_operation`` and ``preview_operation``, the explain route, and the
console's call and preview.

What a cell compares:

* the answer (runs or waits), with no reason code of a refusal;
* the rule id: on the audit row of a call and of a preview request, and in
  the reason text of a preview and of explain that wait;
* the level in force, where an answer carries it: the reason text of a
  preview and of explain that wait says ``level in force: <level>``. A call,
  and an answer that runs, carry no level in force: there the cell compares
  the answer and the rule id;
* the preview fields ``safety_level`` and ``registered_level``: the first is
  the level in force, the second the level of the operation's own row
  (#8077). For a package operation that is its registered level; for an
  imported operation it is the stored ``caution``.

The approve cells show the level in force by who may approve. An Operator
approves the waiting call of the package operation with the approval mark.
The imported operation with a preview is ``destructive``: an Operator's
approve is refused, and an Admin's is accepted.

The package operations are made up. Their handler is outside MEHO's own
package, so registration keeps their level, as for a connector package.
They leave out the six newer facts. The imported operations are stored rows
of a made-up HTTP connector, with no confirmed fact.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
import yaml
from sqlalchemy import select

from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, ServicePrincipalGrant
from meho_backplane.operations import register_typed_operation
from meho_backplane.operations._preview import PreviewContext, register_preview_builder
from meho_backplane.operations.attribute_rules import leaves_out_a_fact
from meho_backplane.operations.caller_address import CALLER_ADDRESS_MARKER, has_caller_address
from tests._grant_rows import seed_grant_row
from tests._hard_to_undo_helpers import TENANT, add_connector, seed_target
from tests._policy_doors_helpers import (
    CALLER_KIND,
    DOORS,
    Answer,
    Doors,
    audit_rows,
    check_call_row,
    check_preview_row,
    doors_env,
    seed_tenant,
)
from tests.test_policy_switch_cells import _CONNECTOR, _PRODUCT

_PLAN = yaml.safe_load((Path(__file__).parent / "policy_plan" / "plan_tables.yaml").read_text())
_ROWS: dict[str, dict[str, Any]] = {row["id"]: row for row in _PLAN["missing_attribute"]["rows"]}

_BOX = "cell-box-01"
_API = {"product": "cellapi", "version": "1.x", "impl_id": "cellapi-rest"}
_API_CONNECTOR = "cellapi-rest-1.x"
_API_TARGET = "cell-api-01"

#: The plan's column of each login.
_COLUMN = {
    "person": "person",
    "personal_agent": "personal_agent",
    "agent_login": "service_agent",
    "service_login": "service_agent",
}
#: The three older facts. The made-up package operations declare them and
#: leave out the six newer ones.
_OLDER_FACTS: dict[str, Any] = {
    "credential": "none",
    "changes_rights": False,
    "caller_address": False,
}
#: The call of the stand-in operation of each row of the plan.
_CALLS: dict[str, dict[str, Any]] = {
    "package_caution_marked": {"connector_id": _CONNECTOR, "op_id": "cellbox.pack.marked"},
    "package_caution": {"connector_id": _CONNECTOR, "op_id": "cellbox.pack.plain"},
    "package_safe": {"connector_id": _CONNECTOR, "op_id": "cellbox.pack.read"},
    "import_with_preview": {"connector_id": _API_CONNECTOR, "op_id": "POST:/boxes/tune"},
    "import_no_preview": {"connector_id": _API_CONNECTOR, "op_id": "POST:/boxes/trim"},
}
#: A package operation that takes an address from the caller. The plan has
#: no row for it: its cell is about what a standing grant covers.
_ADDRESS_OP = "cellbox.pack.reach"
_ADDRESS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"host": {"type": "string", CALLER_ADDRESS_MARKER: True}},
}
#: What the made-up HTTP connector sent, so a cell can prove that a call ran.
SENT: list[str] = []
#: The calls that reached the handler of the package operations.
HANDLED: list[dict[str, Any]] = []


class _ApiConnector(HttpConnector):
    """A made-up HTTP connector that runs imported operations and sends nothing."""

    product = _API["product"]
    version = _API["version"]
    impl_id = _API["impl_id"]
    accepts_ingested_operations = True

    async def _post_json(self, target: Any, path: str, **kwargs: Any) -> dict[str, Any]:
        del target, kwargs
        SENT.append(path)
        return {"sent": True}

    async def fingerprint(self, target: Any, operator: Any = None) -> Any:
        raise NotImplementedError

    async def probe(self, target: Any) -> Any:
        raise NotImplementedError


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target
    HANDLED.append(params)
    return {"done": True}


async def _register_package(
    op_id: str, row: dict[str, Any], *, address_schema: dict[str, Any] | None = None
) -> None:
    """A package operation at the row's registered level that leaves out the six newer facts.

    With *address_schema*, the operation takes an address from the caller.
    """
    older_facts = {**_OLDER_FACTS, "caller_address": address_schema is not None}
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_typed_operation(
        **_PRODUCT,
        op_id=op_id,
        handler=_handler,
        summary="Work on a box.",
        description="Works on one box of a made-up product.",
        parameter_schema=address_schema or {"type": "object"},
        when_to_use=None,
        safety_level=row["registered"],
        requires_approval=row["approval_mark"],
        embedding_service=embedding,
        **older_facts,
    )


async def _store_imported(op_id: str) -> None:
    """An imported operation stored at ``caution``, with no confirmed fact."""
    method, path = op_id.split(":", 1)
    row = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        **_API,
        op_id=op_id,
        source_kind="ingested",
        method=method,
        path=path,
        handler_ref=None,
        summary="Work on a box.",
        description="An imported operation of a made-up product.",
        tags=[],
        parameter_schema={"type": "object", "properties": {}},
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
    )
    async with get_sessionmaker()() as session, session.begin():
        session.add(row)


async def _what_else_is_affected(ctx: PreviewContext) -> dict[str, Any]:
    """The block a ``destructive`` call needs before it may wait for approval."""
    del ctx
    return {
        "blast_radius": {
            "object": {"kind": "box", "id": "box-1"},
            "children": [],
            "irreversibility": "permanent",
        }
    }


@pytest.fixture
def stand_ins(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The stand-in operation of each row of the plan, and a target for each connector."""
    with doors_env(monkeypatch):
        add_connector(_PRODUCT["product"], _PRODUCT["version"], _PRODUCT["impl_id"])
        register_connector_v2(**_API, cls=_ApiConnector)
        seed_tenant()
        SENT.clear()
        HANDLED.clear()

        async def _seed() -> None:
            for row_id, row in _ROWS.items():
                op_id = _CALLS[row_id]["op_id"]
                if row["kind"] == "package":
                    await _register_package(op_id, row)
                else:
                    await _store_imported(op_id)
            await seed_target(_BOX, product=_PRODUCT["product"], version=_PRODUCT["version"])
            await seed_target(_API_TARGET, product=_API["product"], version=_API["version"])

        asyncio.run(_seed())
        with_preview = [
            _CALLS[row_id]["op_id"]
            for row_id, row in _ROWS.items()
            if row["kind"] == "import" and row["preview"]
        ]
        for op_id in with_preview:
            register_preview_builder(op_id, _what_else_is_affected, blast_radius=True)
        yield
        # Take the mark off again; the shared test setup puts the builders back.
        for op_id in with_preview:
            register_preview_builder(op_id, _what_else_is_affected)
        SENT.clear()
        HANDLED.clear()


def _body(row_id: str) -> dict[str, Any]:
    target = _BOX if _ROWS[row_id]["kind"] == "package" else _API_TARGET
    return {**_CALLS[row_id], "target": target, "params": {}}


def _cells() -> list[Any]:
    return [
        pytest.param(row_id, column, door, id=f"{row_id}-{column}-Operator-{door}")
        for row_id in _ROWS
        for column, doors in DOORS.items()
        for door in doors
    ]


def test_the_cells_are_the_rows_of_the_plan_for_every_login_and_door() -> None:
    """A control: five rows of the plan, each with a stand-in operation, 18 doors each."""
    assert list(_ROWS) == list(_CALLS)
    assert len(_ROWS) == 5
    assert sum(len(doors) for doors in DOORS.values()) == 18
    assert len(_cells()) == 90


def test_the_stand_in_operations_are_what_the_rows_say(stand_ins: None) -> None:
    """A control: the stored rows have the kind, the level and the mark of the plan's rows.

    A package operation leaves out a fact. An imported operation has no
    confirmed fact and is stored below ``destructive``.
    """
    del stand_ins

    async def _stored() -> dict[str, EndpointDescriptor]:
        async with get_sessionmaker()() as session:
            rows = (await session.scalars(select(EndpointDescriptor))).all()
            session.expunge_all()
        return {row.op_id: row for row in rows}

    stored = asyncio.run(_stored())
    for row_id, row in _ROWS.items():
        found = stored[_CALLS[row_id]["op_id"]]
        if row["kind"] == "package":
            assert found.source_kind != "ingested", row_id
            assert leaves_out_a_fact(found), row_id
            assert found.effect is None and found.deletes is None, row_id
            assert found.safety_level == row["registered"], row_id
            assert found.requires_approval is row["approval_mark"], row_id
        else:
            assert found.source_kind == "ingested", row_id
            assert found.effect is None and found.deletes is None, row_id
            assert found.safety_level == "caution", row_id
            assert found.requires_approval is False, row_id


def _check_reason(reason: Any, row: dict[str, Any], rule: str) -> None:
    """The reason text of an answer that waits names the level in force and the rule."""
    assert isinstance(reason, str), reason
    assert f"(level in force: {row['level']}; " in reason, reason
    assert reason.endswith(f"; rule {rule})"), reason


def _check_preview(got: Answer, row: dict[str, Any], answer: str, rule: str) -> None:
    """A preview over REST or MCP: the answer, the registered level, and the level in force."""
    assert (got.answer, got.reason, got.http_status) == (answer, "", 200), got
    # safety_level is the level in force; registered_level is the own row's level (#8077).
    assert got.body["safety_level"] == row["level"], got.body
    registered = row["registered"] if row["kind"] == "package" else "caution"
    assert got.body["registered_level"] == registered, got.body
    if answer == "wait":
        _check_reason(got.body["policy_reason"], row, rule)
    else:
        # A preview that runs gives no reason, so no field carries the level in force.
        assert got.body["policy_reason"] is None, got.body


def _check_explained(got: Answer, row: dict[str, Any], answer: str, rule: str) -> None:
    assert (got.answer, got.reason, got.http_status) == (answer, "", 200), got
    today = got.body["today"]
    assert today["verdict"] == answer, got.body
    if answer == "wait":
        _check_reason(today["reason"], row, rule)
    else:
        # Explain gives a reason only for a call that does not run at once.
        assert today["reason"] is None, got.body


@pytest.mark.parametrize(("row_id", "column", "door"), _cells())
def test_each_row_through_each_door(stand_ins: None, row_id: str, column: str, door: str) -> None:
    del stand_ins
    row = _ROWS[row_id]
    planned = row[_COLUMN[column]]
    answer, rule = planned["answer"], planned["rule"]
    op_id = _CALLS[row_id]["op_id"]
    doors = Doors(column, "Operator")
    got = doors.ask(door, _body(row_id))
    kind = CALLER_KIND[column]
    if door == "console_preview":
        # The console preview page shows the request, not the answer: its audit row names the rule.
        assert (got.answer, got.http_status) == ("shown", 200), got
        # The page of an imported operation shows its request: the path, not the operation id.
        shown = op_id if row["kind"] == "package" else op_id.split(":", 1)[1]
        assert shown in got.body, "the page is the preview of this operation"
        check_preview_row(got, sub=doors.sub, kind=kind, rule=rule)
    elif door.endswith("_preview"):
        _check_preview(got, row, answer, rule)
        check_preview_row(got, sub=doors.sub, kind=kind, rule=rule)
    elif door == "rest_explain":
        _check_explained(got, row, answer, rule)
    else:
        assert (got.answer, got.reason, got.http_status) == (answer, "", 200), got
        check_call_row(got, op_id=op_id, sub=doors.sub, kind=kind, rule=rule)


# -- a standing grant covers the package call with the approval mark -----------


@pytest.mark.parametrize("door", ["rest_call", "mcp_call"])
def test_a_standing_grant_runs_the_package_call_with_the_approval_mark(
    stand_ins: None, door: str
) -> None:
    """It counts as ``dangerous``, so a matching standing grant covers it, as for any such call.

    The service login of the grant runs the call at once. An agent login
    with no grant still waits.
    """
    del stand_ins
    op_id = _CALLS["package_caution_marked"]["op_id"]
    service = Doors("service_login", "Operator")
    grant = asyncio.run(
        seed_grant_row(
            model=ServicePrincipalGrant,
            tenant_id=TENANT,
            principal_sub=service.sub,
            op_id=op_id,
            connector_id=_CONNECTOR,
            target_product=_PRODUCT["product"],
        )
    )
    got = service.ask(door, _body("package_caution_marked"))
    assert (got.answer, got.reason, got.http_status) == ("run", "", 200), got
    # A covered call writes two audit rows: the grant's decision, then the run.
    decision, run = audit_rows(op_id)
    assert (decision.path, decision.payload["grant_id"]) == ("approval.decision", str(grant))
    assert (str(run.id), run.method, run.path, run.status_code) == (
        got.audit_id,
        "DISPATCH",
        op_id,
        200,
    )
    found = (run.operator_sub, run.caller_kind, run.policy_rule)
    assert found == (service.sub, CALLER_KIND["service_login"], "model:standing_grant_runs")

    other = Doors("agent_login", "Operator").ask(door, _body("package_caution_marked"))
    assert other.answer == "wait", other


# -- no standing grant covers a call that takes an address from the caller -----


@pytest.mark.parametrize("door", ["rest_call", "mcp_call"])
def test_a_standing_grant_does_not_run_the_package_call_with_an_address_from_the_caller(
    stand_ins: None, door: str
) -> None:
    """The call waits for a person, also for the service login of a matching standing grant.

    The grant row has the shape of the grant that runs the package call with
    the approval mark. Here it covers nothing: the call writes one audit row,
    its approval request, and the handler does not run.
    """
    del stand_ins
    row = {"registered": "caution", "approval_mark": False}
    asyncio.run(_register_package(_ADDRESS_OP, row, address_schema=_ADDRESS_SCHEMA))

    async def _stored() -> EndpointDescriptor:
        async with get_sessionmaker()() as session:
            found = (
                await session.scalars(
                    select(EndpointDescriptor).where(EndpointDescriptor.op_id == _ADDRESS_OP)
                )
            ).one()
            session.expunge_all()
        return found

    stored = asyncio.run(_stored())
    assert stored.source_kind != "ingested"
    assert leaves_out_a_fact(stored)
    assert has_caller_address(stored.parameter_schema)
    assert stored.safety_level == "caution"

    service = Doors("service_login", "Operator")
    asyncio.run(
        seed_grant_row(
            model=ServicePrincipalGrant,
            tenant_id=TENANT,
            principal_sub=service.sub,
            op_id=_ADDRESS_OP,
            connector_id=_CONNECTOR,
            target_product=_PRODUCT["product"],
        )
    )
    body = {
        "connector_id": _CONNECTOR,
        "op_id": _ADDRESS_OP,
        "target": _BOX,
        "params": {"host": "example.test"},
    }
    got = service.ask(door, body)
    assert (got.answer, got.reason, got.http_status) == ("wait", "", 200), got
    check_call_row(
        got,
        op_id=_ADDRESS_OP,
        sub=service.sub,
        kind=CALLER_KIND["service_login"],
        rule="model:waits_for_person",
    )
    assert HANDLED == []


# -- who may approve the waiting call ------------------------------------------


@pytest.mark.parametrize(
    ("column", "door"), [("person", "console_call"), ("personal_agent", "rest_call")]
)
def test_an_operator_approves_the_package_call_with_the_approval_mark(
    stand_ins: None, column: str, door: str
) -> None:
    del stand_ins
    got = Doors(column, "Operator").ask(door, _body("package_caution_marked"))
    assert got.answer == "wait", got
    code, answer = Doors("person", "Operator").approve(got.approval_request_id)
    assert (code, answer["decision"], answer["dispatch_status"]) == (200, "approved", "ok"), answer
    assert answer["dispatch_result"] == {"done": True}, answer


@pytest.mark.parametrize(
    ("column", "door"), [("person", "console_call"), ("personal_agent", "rest_call")]
)
def test_only_an_admin_approves_the_imported_call_with_a_preview(
    stand_ins: None, column: str, door: str
) -> None:
    """It is ``destructive``: an Operator's approve is refused, and nothing is sent before."""
    del stand_ins
    got = Doors(column, "Operator").ask(door, _body("import_with_preview"))
    assert got.answer == "wait", got
    code, answer = Doors("person", "Operator").approve(got.approval_request_id)
    assert code == 403, answer
    assert answer["detail"].startswith("approval_group_required:"), answer
    assert SENT == []
    code, answer = Doors("person", "Admin").approve(got.approval_request_id)
    assert (code, answer["decision"], answer["dispatch_status"]) == (200, "approved", "ok"), answer
    assert SENT == ["/boxes/tune"]
