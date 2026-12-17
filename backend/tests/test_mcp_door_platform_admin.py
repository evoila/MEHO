# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A Platform Admin gets the answers of an Admin of the tenant at the MCP door.

Every role check of the MCP door reads the role every role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`): a
Platform Admin counts as an Admin in every tenant, whatever their role
group there is.

Each request goes through the real MCP door, ``POST /mcp``, with a signed
token: ``tools/list``, ``tools/call``, and the resource requests.

* A Platform Admin whose group in the tenant is Readers or Operators lists
  the tools and resources an Admin lists with the same scopes, calls a tool
  that needs the Admin role, and gets the Admin's answer from each tool
  that asks "is the caller an Admin of the tenant".
* Controls: a Reader and an Operator who are no Platform Admin keep their
  answers. An agent login and a service login keep their own role, also
  with the platform admin claim. A session without the ``mcp:admin`` scope
  lists and calls no operator tool, also for a Platform Admin.

The call of an operation with a role floor through ``call_operation`` is in
:mod:`tests.test_platform_admin_asks_role_floor`.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Iterator
from typing import Any
from unittest.mock import patch

import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.kb.service import KbService
from meho_backplane.mcp import registry as mcp_registry
from meho_backplane.mcp.registry import (
    MCP_ADMIN_SCOPE,
    ResourceTemplateDefinition,
    ToolSurface,
    get_tool,
    register_mcp_resource,
    tool_surface,
)
from meho_backplane.operations.ingest.jobs import get_job_registry, reset_job_registry_for_tests
from meho_backplane.operations.role_floors import READER_CHANGE_CODE, READER_CHANGE_SENTENCE
from meho_backplane.runbooks.run_service import RunbookRunService
from meho_backplane.runbooks.runs_schemas import StartRunRequest
from tests._hard_to_undo_helpers import TENANT
from tests._kb_embedding_stub import fake_embedding_service
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests.test_mcp_tools_runbook_runs import _seed_published_template
from tests.test_platform_admin_asks_role_floor import _Login

_PLATFORM_ADMIN_GROUPS = ("Readers", "Operators")
_ELEVATED = (MCP_ADMIN_SCOPE,)
#: A tool that needs the Admin role; it is on the operator surface.
_ADMIN_TOOL = "meho_runbook_reassign"
_TEMPLATE = "restart-procedure"
_OTHER_PERSON = "person-who-started-the-run"


class _McpLogin(_Login):
    """One login at the MCP door: its role group, its scopes, and for some the platform admin."""

    def __init__(
        self,
        group: str,
        *,
        platform_admin: bool = False,
        scopes: tuple[str, ...] = _ELEVATED,
        column: str = "personal_agent",
    ) -> None:
        super().__init__(column, group, platform_admin=platform_admin)
        self.scopes = scopes

    def _claims(self, *, mcp: bool) -> dict[str, Any]:
        claims = super()._claims(mcp=mcp)
        if self.scopes:
            claims["scopes"] = list(self.scopes)
        return claims

    def rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """The JSON-RPC answer of one request on ``POST /mcp``."""
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            body["params"] = params
        with self.signed_in():
            response = self._post("/mcp", body, mcp=True)
        assert response.status_code == 200, response.text
        answer = response.json()
        assert isinstance(answer, dict), answer
        return answer

    def tool_names(self) -> set[str]:
        return {tool["name"] for tool in self.rpc("tools/list")["result"]["tools"]}

    def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self.rpc("tools/call", {"name": tool, "arguments": arguments})

    def read(self, uri: str) -> dict[str, Any]:
        return self.rpc("resources/read", {"uri": uri})


def _result(answer: dict[str, Any]) -> Any:
    """The result of a tool call that worked."""
    assert "error" not in answer, answer
    assert answer["result"]["isError"] is False, answer
    return json.loads(answer["result"]["content"][0]["text"])


def _refusal(answer: dict[str, Any]) -> str:
    """The error text of a request that the door or the tool refused."""
    assert "result" not in answer, answer
    return str(answer["error"]["message"])


def _resource(answer: dict[str, Any]) -> Any:
    assert "error" not in answer, answer
    return json.loads(answer["result"]["contents"][0]["text"])


def _do(work: Awaitable[Any]) -> Any:
    async def _run() -> Any:
        return await work

    return asyncio.run(_run())


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The sign-in and MCP settings of the door, the tenant, and a stand-in for the embedding."""
    with (
        doors_env(monkeypatch),
        patch(
            "meho_backplane.retrieval.indexer.get_embedding_service",
            return_value=fake_embedding_service(),
        ),
    ):
        seed_tenant()
        reset_job_registry_for_tests()
        yield
        reset_job_registry_for_tests()


def _start_run(assignee: str = _OTHER_PERSON) -> str:
    """A published runbook template and one run of it by *assignee*; gives the run id."""

    async def _seed() -> str:
        await _seed_published_template(tenant_id=TENANT, operator_sub="author", slug=_TEMPLATE)
        service = RunbookRunService()
        started = await service.start_run(
            tenant_id=TENANT,
            operator_sub=assignee,
            request=StartRunRequest(template_slug=_TEMPLATE, target="host-1", params={}),
        )
        return str(started.run_id)

    return str(_do(_seed()))


# -- tools/list --------------------------------------------------------------


@pytest.mark.parametrize("scopes", [(), _ELEVATED], ids=["no_scope", "mcp_admin_scope"])
@pytest.mark.parametrize("group", _PLATFORM_ADMIN_GROUPS)
def test_a_platform_admin_lists_the_tools_of_an_admin(group: str, scopes: tuple[str, ...]) -> None:
    admins = _McpLogin("Admins", scopes=scopes).tool_names()

    got = _McpLogin(group, platform_admin=True, scopes=scopes).tool_names()

    assert "call_operation" in admins
    assert (_ADMIN_TOOL in admins) is bool(scopes)
    assert got == admins


def test_a_person_who_is_no_platform_admin_lists_the_tools_of_their_group() -> None:
    reader = _McpLogin("Readers").tool_names()
    operator = _McpLogin("Operators").tool_names()

    assert {"meho_status", "call_operation", "preview_operation"} <= reader
    assert _ADMIN_TOOL not in reader
    assert "call_operation" in operator
    assert _ADMIN_TOOL not in operator


def test_a_session_without_the_admin_scope_lists_no_operator_tool() -> None:
    names = _McpLogin("Readers", platform_admin=True, scopes=()).tool_names()

    surfaces = {}
    for name in names:
        found = get_tool(name)
        assert found is not None, name
        surfaces[name] = tool_surface(found[0])
    assert names
    assert set(surfaces.values()) == {ToolSurface.WORKING}, surfaces


@pytest.mark.parametrize("column", ["agent_login", "service_login"])
def test_a_machine_login_with_the_platform_admin_claim_lists_the_tools_of_its_group(
    column: str,
) -> None:
    plain = _McpLogin("Readers", column=column).tool_names()

    got = _McpLogin("Readers", column=column, platform_admin=True).tool_names()

    assert got == plain
    assert _ADMIN_TOOL not in got


# -- tools/call: the role of the tool ------------------------------------------


@pytest.mark.parametrize("group", _PLATFORM_ADMIN_GROUPS)
def test_a_platform_admin_calls_a_tool_that_needs_the_admin_role(group: str) -> None:
    run_id = _start_run()

    got = _result(
        _McpLogin(group, platform_admin=True).call(
            _ADMIN_TOOL, {"run_id": run_id, "new_assignee": "person-who-takes-over"}
        )
    )

    assert (got["run_id"], got["assigned_to"]) == (run_id, "person-who-takes-over")


@pytest.mark.parametrize("group", _PLATFORM_ADMIN_GROUPS)
def test_a_person_below_the_admin_role_is_refused_for_a_tool_that_needs_it(group: str) -> None:
    run_id = _start_run()

    refusal = _refusal(
        _McpLogin(group).call(_ADMIN_TOOL, {"run_id": run_id, "new_assignee": "someone"})
    )

    assert refusal == f"forbidden: {_ADMIN_TOOL!r} requires a higher role"
    assert _runs_of(_McpLogin("Admins")) == {run_id: _OTHER_PERSON}


@pytest.mark.parametrize("column", ["agent_login", "service_login"])
def test_a_machine_login_with_the_platform_admin_claim_is_refused_as_its_group(
    column: str,
) -> None:
    run_id = _start_run()
    login = _McpLogin("Operators", column=column, platform_admin=True)

    refusal = _refusal(login.call(_ADMIN_TOOL, {"run_id": run_id, "new_assignee": "someone"}))

    assert refusal == f"forbidden: {_ADMIN_TOOL!r} requires a higher role"
    assert _runs_of(_McpLogin("Admins")) == {run_id: _OTHER_PERSON}


def test_a_platform_admin_without_the_admin_scope_calls_no_operator_tool() -> None:
    run_id = _start_run()
    login = _McpLogin("Operators", platform_admin=True, scopes=())

    refusal = _refusal(login.call(_ADMIN_TOOL, {"run_id": run_id, "new_assignee": "someone"}))

    assert "requires an elevated (mcp:admin) MCP session" in refusal
    assert _runs_of(_McpLogin("Admins")) == {run_id: _OTHER_PERSON}


def test_a_reader_who_is_no_platform_admin_is_refused_for_a_write_tool() -> None:
    login = _McpLogin("Readers")

    refusal = _refusal(login.call("add_to_knowledge", {"slug": "a-note", "body": "text"}))

    assert refusal == f"{READER_CHANGE_CODE}: {READER_CHANGE_SENTENCE}"
    assert _do(KbService().get_entry(tenant_id=TENANT, slug="a-note")) is None


# -- tools/call: the tools that ask "is the caller an Admin of the tenant" ------


def _runs_of(login: _McpLogin) -> dict[str, str]:
    """The runs that ``meho_runbook_list_runs`` gives *login*: run id and assignee."""
    runs = _result(login.call("meho_runbook_list_runs", {}))["runs"]
    return {run["run_id"]: run["assigned_to"] for run in runs}


@pytest.mark.parametrize("group", _PLATFORM_ADMIN_GROUPS)
def test_a_platform_admin_sees_and_ends_the_runs_of_other_people(group: str) -> None:
    run_id = _start_run()
    login = _McpLogin(group, platform_admin=True)

    listed = _runs_of(login)
    ended = _result(login.call("meho_runbook_abort", {"run_id": run_id, "reason": "taken over"}))

    assert listed == {run_id: _OTHER_PERSON}
    assert ended["state"] == "abandoned"


def test_an_operator_who_is_no_platform_admin_sees_and_ends_only_their_own_runs() -> None:
    run_id = _start_run()
    login = _McpLogin("Operators")

    listed = _runs_of(login)
    refused = login.call("meho_runbook_abort", {"run_id": run_id, "reason": "not mine"})

    assert listed == {}
    assert "error" in refused, refused
    assert _runs_of(_McpLogin("Admins")) == {run_id: _OTHER_PERSON}
    states = _result(_McpLogin("Admins").call("meho_runbook_list_runs", {}))["runs"]
    assert [run["state"] for run in states] != ["abandoned"]


@pytest.mark.parametrize("group", _PLATFORM_ADMIN_GROUPS)
def test_a_platform_admin_reads_a_runbook_template_as_an_admin(group: str) -> None:
    _start_run()
    arguments = {"template_slug": _TEMPLATE}
    admins = _result(_McpLogin("Admins").call("meho_runbook_show_template", arguments))

    got = _result(
        _McpLogin(group, platform_admin=True).call("meho_runbook_show_template", arguments)
    )

    assert got == admins
    assert [step["id"] for step in got["steps"]] == ["step-1", "step-2"]


def test_an_operator_who_is_no_platform_admin_reads_no_template_before_their_run_ends() -> None:
    _start_run()

    answer = _McpLogin("Operators").call("meho_runbook_show_template", {"template_slug": _TEMPLATE})

    assert "error" in answer, answer
    assert "steps" not in json.dumps(answer)


_CURATED = {"slug": "curated-note", "body": "text", "metadata": {"source_kind": "evoila-distilled"}}


@pytest.mark.parametrize("group", _PLATFORM_ADMIN_GROUPS)
def test_a_platform_admin_sets_a_curation_key_on_a_knowledge_entry(group: str) -> None:
    answer = _McpLogin(group, platform_admin=True).call("add_to_knowledge", _CURATED)

    assert "error" not in answer, answer
    stored = _do(KbService().get_entry(tenant_id=TENANT, slug="curated-note"))
    assert stored is not None
    assert stored.metadata["source_kind"] == "evoila-distilled"


def test_an_operator_who_is_no_platform_admin_sets_no_curation_key() -> None:
    answer = _McpLogin("Operators").call("add_to_knowledge", _CURATED)

    assert answer["error"]["data"] == {"reason": "reserved_metadata", "keys": ["source_kind"]}
    assert _do(KbService().get_entry(tenant_id=TENANT, slug="curated-note")) is None


_OTHERS_NOTE = "note-of-another-person"


def _update_of_an_entry_of_another_person() -> dict[str, Any]:
    """An entry of another person; gives the arguments of an update of it."""
    entry, _created = _do(
        KbService().create_entry(
            tenant_id=TENANT, slug=_OTHERS_NOTE, body="first text", actor_sub=_OTHER_PERSON
        )
    )
    return {
        "slug": _OTHERS_NOTE,
        "body": "second text",
        "metadata": {"source_kind": "evoila-distilled"},
        "expected_revision": str(entry.revision_id),
    }


def _others_note() -> tuple[str, dict[str, Any]]:
    stored = _do(KbService().get_entry(tenant_id=TENANT, slug=_OTHERS_NOTE))
    assert stored is not None
    return stored.body, stored.metadata


@pytest.mark.parametrize(
    ("group", "platform_admin"), [("Admins", False), ("Readers", True), ("Operators", True)]
)
def test_a_platform_admin_updates_a_knowledge_entry_of_another_person_as_an_admin(
    group: str, platform_admin: bool
) -> None:
    arguments = _update_of_an_entry_of_another_person()

    got = _result(
        _McpLogin(group, platform_admin=platform_admin).call("add_to_knowledge", arguments)
    )

    assert (got["slug"], got["body"]) == (_OTHERS_NOTE, "second text")
    body, metadata = _others_note()
    assert (body, metadata["source_kind"]) == ("second text", "evoila-distilled")


@pytest.mark.parametrize("column", ["agent_login", "service_login"])
def test_a_machine_login_with_the_platform_admin_claim_changes_no_entry_of_another_person(
    column: str,
) -> None:
    arguments = _update_of_an_entry_of_another_person()
    operator = _McpLogin("Operators", column=column, platform_admin=True)
    reader = _McpLogin("Readers", column=column, platform_admin=True)

    without_the_key = {name: value for name, value in arguments.items() if name != "metadata"}

    same_call = operator.call("add_to_knowledge", arguments)
    not_owned = operator.call("add_to_knowledge", without_the_key)
    reader_refusal = _refusal(reader.call("add_to_knowledge", arguments))

    assert same_call["error"]["data"] == {"reason": "reserved_metadata", "keys": ["source_kind"]}
    assert not_owned["error"]["data"] == {"reason": "entry_not_owned", "slug": _OTHERS_NOTE}
    assert reader_refusal == f"{READER_CHANGE_CODE}: {READER_CHANGE_SENTENCE}"
    body, metadata = _others_note()
    assert (body, "source_kind" in metadata) == ("first text", False)


_CONFIRMED = {"slug": "confirmed-note", "body": "text", "metadata": {"status": "confirmed"}}


def test_a_platform_admin_in_the_readers_group_sets_status_confirmed_as_an_admin() -> None:
    answer = _McpLogin("Readers", platform_admin=True).call("add_to_knowledge", _CONFIRMED)

    assert "error" not in answer, answer
    stored = _do(KbService().get_entry(tenant_id=TENANT, slug="confirmed-note"))
    assert stored is not None
    assert stored.metadata["status"] == "confirmed"


@pytest.mark.parametrize("column", ["agent_login", "service_login"])
def test_a_machine_login_with_the_platform_admin_claim_sets_no_status_confirmed(
    column: str,
) -> None:
    login = _McpLogin("Operators", column=column, platform_admin=True)

    answer = login.call("add_to_knowledge", _CONFIRMED)

    assert answer["error"]["data"] == {"reason": "confirm_needs_reviewer", "slug": "confirmed-note"}
    assert _do(KbService().get_entry(tenant_id=TENANT, slug="confirmed-note")) is None


def _built_in_ingest_job() -> str:
    """An ingest job of the built-in scope; only an Admin of a tenant reads its status."""
    job = _do(
        get_job_registry().create(
            operator_sub="someone",
            tenant_id=None,
            catalog_entry=None,
            product="made-up",
            version="1.0",
            impl_id="made-up-rest",
            spec_uris=["docs:made-up/spec.yaml"],
        )
    )
    return str(job.job_id)


@pytest.mark.parametrize("group", _PLATFORM_ADMIN_GROUPS)
def test_a_platform_admin_reads_the_status_of_a_built_in_ingest_job(group: str) -> None:
    job_id = _built_in_ingest_job()
    arguments = {"job_id": job_id}
    admins = _result(_McpLogin("Admins").call("meho_connector_ingest_status", arguments))

    got = _result(
        _McpLogin(group, platform_admin=True).call("meho_connector_ingest_status", arguments)
    )

    assert got == admins
    assert (got["job_id"], got["status"]) == (job_id, "running")


def test_an_operator_who_is_no_platform_admin_finds_no_built_in_ingest_job() -> None:
    job_id = _built_in_ingest_job()

    refusal = _refusal(
        _McpLogin("Operators").call("meho_connector_ingest_status", {"job_id": job_id})
    )

    assert refusal == "ingest_job_not_found"


# -- resources -----------------------------------------------------------------

_TENANT_INFO = f"meho://tenant/{TENANT}/info"
_KB_ENTRY = "meho://kb/a-stored-note"


def _templates(login: _McpLogin) -> set[str]:
    listed = login.rpc("resources/templates/list")["result"]["resourceTemplates"]
    return {template["uriTemplate"] for template in listed}


def _listed(login: _McpLogin) -> set[str]:
    return {entry["uri"] for entry in login.rpc("resources/list")["result"]["resources"]}


@pytest.fixture
def listed_resource() -> Iterator[str]:
    """A made-up resource that needs the Operator role and publishes one address."""
    template, uri = "meho://made-up/{name}", "meho://made-up/one"

    async def _handler(_operator: Operator, bound: dict[str, str]) -> dict[str, Any]:
        return {"name": bound["name"]}

    register_mcp_resource(
        definition=ResourceTemplateDefinition(
            uriTemplate=template,
            name="Made-up resource",
            description="A made-up resource for the role check of the resource lists.",
            mimeType="application/json",
            required_role=TenantRole.OPERATOR,
        ),
        handler=_handler,
        list_uris=lambda _operator: [uri],
    )
    yield uri
    mcp_registry._RESOURCES.pop(template, None)
    mcp_registry._LISTED_URI_PROVIDERS.pop(template, None)


def test_a_platform_admin_in_the_readers_group_lists_the_resources_of_an_admin(
    listed_resource: str,
) -> None:
    admin, reader = _McpLogin("Admins"), _McpLogin("Readers")
    platform_admin = _McpLogin("Readers", platform_admin=True)

    assert "meho://kb/{slug}" in _templates(admin)
    assert _templates(platform_admin) == _templates(admin)
    assert "meho://kb/{slug}" not in _templates(reader)
    assert listed_resource in _listed(admin)
    assert _listed(platform_admin) == _listed(admin)
    assert listed_resource not in _listed(reader)
    assert _resource(platform_admin.read(listed_resource)) == {"name": "one"}


def test_a_platform_admin_in_the_readers_group_reads_a_resource_with_the_operator_role() -> None:
    _do(
        KbService().create_entry(
            tenant_id=TENANT, slug="a-stored-note", body="the stored text", actor_sub="someone"
        )
    )

    got = _McpLogin("Readers", platform_admin=True).read(_KB_ENTRY)
    refusal = _refusal(_McpLogin("Readers").read(_KB_ENTRY))

    assert "error" not in got, got
    assert "the stored text" in json.dumps(got["result"])
    assert refusal == f"forbidden: resource {_KB_ENTRY!r} requires a higher role"


@pytest.mark.parametrize(
    ("group", "platform_admin", "column", "role"),
    [
        ("Readers", True, "personal_agent", "tenant_admin"),
        ("Operators", True, "personal_agent", "tenant_admin"),
        ("Readers", False, "personal_agent", "read_only"),
        ("Operators", False, "personal_agent", "operator"),
        ("Readers", True, "agent_login", "read_only"),
        ("Readers", True, "service_login", "read_only"),
    ],
)
def test_the_tenant_info_names_the_role_that_meho_uses_for_its_decisions(
    group: str, platform_admin: bool, column: str, role: str
) -> None:
    login = _McpLogin(group, platform_admin=platform_admin, column=column)

    info = _resource(login.read(_TENANT_INFO))

    assert (info["id"], info["operator_role"]) == (str(TENANT), role)
