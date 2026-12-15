# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Unit tests for ``gh.composite.sub_issue_add`` and ``sub_issue_move``.

Both composites read the child issue by number, check it is an issue of the
target's repository, then post ``POST /repos/{owner}/{repo}/issues/
{issue_number}/sub_issues`` with the child's database id. These tests drive
the handlers with a recording session stub -- no live GitHub.

Coverage:

* Add, child with no parent -- the child and its parent are read, then the
  write posts the child's database id and returns ``status="linked"``.
* Add, child with a parent -- refused before any write; the text names the
  move operation.
* Add with ``replace_parent`` -- refused as ``invalid_params`` by the
  schema check, like any unknown field; the add's description names the move.
* Move -- posts ``replace_parent=true``, also when the old parent is in
  another repository, and returns ``status="moved"``.
* Refusals before any write: another repository than the target's, a
  target with no repository, a child that answers from another repository
  (a moved issue), a child that is a pull request, a child with no id.
* Add, child linked by another caller between the read and the write --
  GitHub's 422 becomes the refusal that names the move operation.
* A failed read or write (``httpx.HTTPStatusError``) propagates for the
  dispatcher's outer branch to classify, and a failed read writes nothing.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any, ClassVar
from unittest.mock import AsyncMock
from uuid import UUID

import httpx
import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.auth.permissions import resolve_verdict
from meho_backplane.connectors.adapters.http import SsrfBlockedError
from meho_backplane.connectors.github.composites import (
    _register,
    register_github_composite_operations,
)
from meho_backplane.connectors.github.composites._scope import TicketWriteScopeError
from meho_backplane.connectors.github.composites._sub_issues import (
    COMPOSITES,
    MOVE_OP_ID,
    SubIssueHasParentError,
    add_params_problem,
    sub_issue_add_composite,
    sub_issue_move_composite,
)
from meho_backplane.connectors.github.composites.schemas_sub_issues import (
    SUB_ISSUE_ADD_PARAMETER_SCHEMA,
)
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AgentPermission, EndpointDescriptor, PermissionVerdict, Tenant
from meho_backplane.op_classes import declared_op_class, is_safe_write
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._validate import params_errors, validate_params
from meho_backplane.operations.attribute_rules import facts_of, lowest_level
from meho_backplane.runner.satellite_tier import SatelliteMintTier, classify_satellite_tier
from meho_backplane.settings import get_settings
from tests.test_connectors_github_composites_issues_register import (
    _FakeTarget,
    _StubGitHubConnector,
)
from tests.test_connectors_github_composites_register import (
    _EXPECTED_GROUP_KEY_BY_OP,
    _EXPECTED_HANDLER_REF_BY_OP,
    _EXPECTED_OP_IDS,
    _EXPECTED_SAFETY_BY_OP,
)

_TARGET = SimpleNamespace(name="gh-acme", host="api.github.com/repos/acme/widgets", extras={})
_CHILD_PATH = "/repos/acme/widgets/issues/200"
_PARENT_PATH = "/repos/acme/widgets/issues/200/parent"
_LINK_PATH = "/repos/acme/widgets/issues/100/sub_issues"
_ADD_OP_ID = "gh.composite.sub_issue_add"


def _make_operator() -> Operator:
    """Synthetic operator for composite-handler unit tests."""
    return Operator(
        sub="op-gh-sub-issue",
        name="GH Sub-Issue Composite Test",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=UUID("00000000-0000-0000-0000-00000000c0c0"),
        tenant_role=TenantRole.OPERATOR,
    )


def _http_error(status_code: int) -> httpx.HTTPStatusError:
    """Build an ``httpx.HTTPStatusError`` the way ``raise_for_status`` would."""
    request = httpx.Request("POST", "https://api.github.com/x")
    response = httpx.Response(status_code, request=request)
    return httpx.HTTPStatusError(f"http_{status_code}", request=request, response=response)


def _child(**extra: Any) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "id": 987654,
        "number": 200,
        "repository_url": "https://api.github.com/repos/acme/widgets",
    }
    raw.update(extra)
    return raw


class _RecordingConnector:
    """Session stub matching the subset of ``GitHubRestConnector`` the handler uses."""

    def __init__(self, child: Any, response: Any, parent: Any = None) -> None:
        self._child = child
        self._parent = _http_error(404) if parent is None else parent
        self._response = response
        self.get_calls: list[str] = []
        self.post_calls: list[dict[str, Any]] = []

    async def mount_op_path(self, target: Any, path: str, operator: Operator) -> str:
        return path

    async def _get_json(
        self, target: Any, path: str, *, operator: Operator, params: Any = None
    ) -> Any:
        self.get_calls.append(path)
        answer = self._parent if path.endswith("/parent") else self._child
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def _post_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        verb: str = "POST",
        json: dict[str, Any] | None = None,
        **_: Any,
    ) -> Any:
        self.post_calls.append({"path": path, "verb": verb, "json": json})
        if isinstance(self._response, Exception):
            raise self._response
        return self._response


def _params(**extra: Any) -> dict[str, Any]:
    return {
        "owner": "acme",
        "repo": "widgets",
        "issue_number": 100,
        "sub_issue_number": 200,
        **extra,
    }


async def _link(connector: _RecordingConnector, target: Any = _TARGET, **extra: Any) -> Any:
    return await sub_issue_add_composite(
        operator=_make_operator(),
        target=target,
        params=_params(**extra),
        connector=connector,  # type: ignore[arg-type]
    )


async def _move(connector: Any, **extra: Any) -> Any:
    return await sub_issue_move_composite(
        operator=_make_operator(), target=_TARGET, params=_params(**extra), connector=connector
    )


def _old_parent(repository: str) -> dict[str, Any]:
    return {
        "id": 111,
        "number": 50,
        "repository_url": f"https://api.github.com/repos/{repository}",
    }


@pytest.mark.asyncio
async def test_sub_issue_add_reads_the_child_and_posts_its_database_id() -> None:
    parent_payload = {"number": 100, "sub_issues_summary": {"total": 1}}
    connector = _RecordingConnector(_child(), parent_payload)
    result = await _link(connector)
    assert connector.get_calls == [_CHILD_PATH, _PARENT_PATH]
    call = connector.post_calls[0]
    assert call["path"] == _LINK_PATH
    assert call["verb"] == "POST"
    assert call["json"] == {"sub_issue_id": 987654}
    assert result == {
        "parent": parent_payload,
        "parent_number": 100,
        "sub_issue_number": 200,
        "sub_issue_id": 987654,
        "status": "linked",
    }


@pytest.mark.asyncio
async def test_sub_issue_add_owner_and_repo_match_without_case() -> None:
    connector = _RecordingConnector(_child(), {"number": 100})
    await sub_issue_add_composite(
        operator=_make_operator(),
        target=_TARGET,
        params={**_params(), "owner": "Acme", "repo": "Widgets"},
        connector=connector,  # type: ignore[arg-type]
    )
    assert len(connector.post_calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("repository", ["acme/widgets", "acme/elsewhere"])
async def test_sub_issue_add_refuses_a_child_that_has_a_parent(repository: str) -> None:
    connector = _RecordingConnector(_child(), {"number": 100}, parent=_old_parent(repository))
    with pytest.raises(SubIssueHasParentError) as caught:
        await _link(connector)
    assert connector.post_calls == []
    text = str(caught.value)
    assert f"{repository}#50" in text
    assert "Nothing was changed" in text
    assert "gh.composite.sub_issue_move" in text


@pytest.mark.asyncio
async def test_sub_issue_add_parent_read_error_propagates_and_writes_nothing() -> None:
    connector = _RecordingConnector(_child(), {"number": 100}, parent=_http_error(500))
    with pytest.raises(httpx.HTTPStatusError):
        await _link(connector)
    assert connector.post_calls == []


def test_sub_issue_add_schema_has_no_replace_parent_and_names_the_move() -> None:
    """No property, requirement, example or text names the field; one exact pattern lets it in."""
    schema = SUB_ISSUE_ADD_PARAMETER_SCHEMA
    assert schema["patternProperties"] == {"^replace_parent(?![\\s\\S])": {}}
    rest = {key: value for key, value in schema.items() if key != "patternProperties"}
    assert "replace_parent" not in json.dumps(rest)
    (add,) = [spec for spec in COMPOSITES if spec.op_id == _ADD_OP_ID]
    assert "To move a child to another parent, use gh.composite.sub_issue_move." in " ".join(
        add.description.split()
    )


@pytest.mark.parametrize("value", [True, False, None, "yes"])
def test_sub_issue_add_refuses_replace_parent_as_invalid_params(value: object) -> None:
    """The add's own check refuses any value before anything is sent, and names the move."""
    params = _params(replace_parent=value)
    problems = params_errors(
        _ADD_OP_ID, params, validate_params(SUB_ISSUE_ADD_PARAMETER_SCHEMA, params)
    )
    assert problems == [
        {
            "path": "replace_parent",
            "validator": "params_check",
            "expected": (
                "no replace_parent: gh.composite.sub_issue_add only links a child that has "
                "no parent"
            ),
            "remediation": (
                "To move a child to another parent, call gh.composite.sub_issue_move with "
                "the same parameters, without replace_parent. Nothing was sent."
            ),
        }
    ]


def test_sub_issue_add_params_check_still_checks_names() -> None:
    params = _params(owner="..")
    problems = params_errors(
        _ADD_OP_ID, params, validate_params(SUB_ISSUE_ADD_PARAMETER_SCHEMA, params)
    )
    assert [problem["path"] for problem in problems] == ["owner"]


def test_sub_issue_add_params_check_passes_a_plain_call() -> None:
    params = _params()
    assert (
        params_errors(_ADD_OP_ID, params, validate_params(SUB_ISSUE_ADD_PARAMETER_SCHEMA, params))
        == []
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("repository", ["acme/widgets", "acme/elsewhere"])
async def test_sub_issue_move_posts_replace_parent(repository: str) -> None:
    """The move does what ``replace_parent=true`` did, also from another repository."""
    parent_payload = {"number": 100, "sub_issues_summary": {"total": 1}}
    connector = _RecordingConnector(_child(), parent_payload, parent=_old_parent(repository))
    result = await _move(connector)
    assert connector.get_calls == [_CHILD_PATH]
    assert connector.post_calls == [
        {
            "path": _LINK_PATH,
            "verb": "POST",
            "json": {"sub_issue_id": 987654, "replace_parent": True},
        }
    ]
    assert result == {
        "parent": parent_payload,
        "parent_number": 100,
        "sub_issue_number": 200,
        "sub_issue_id": 987654,
        "status": "moved",
    }


@pytest.mark.asyncio
async def test_sub_issue_move_refuses_another_repository() -> None:
    connector = _RecordingConnector(_child(), {"number": 100})
    with pytest.raises(TicketWriteScopeError, match="not the repository of target"):
        await _move(connector, repo="other")
    assert connector.get_calls == []
    assert connector.post_calls == []


@pytest.mark.asyncio
async def test_sub_issue_move_refuses_a_pull_request_as_child() -> None:
    connector = _RecordingConnector(_child(pull_request={"url": "x"}), {"number": 100})
    with pytest.raises(TicketWriteScopeError, match="pull request"):
        await _move(connector)
    assert connector.post_calls == []


@pytest.mark.asyncio
async def test_sub_issue_add_refuses_another_repository() -> None:
    connector = _RecordingConnector(_child(), {"number": 100})
    with pytest.raises(TicketWriteScopeError, match="not the repository of target"):
        await sub_issue_add_composite(
            operator=_make_operator(),
            target=_TARGET,
            params={**_params(), "repo": "other"},
            connector=connector,  # type: ignore[arg-type]
        )
    assert connector.get_calls == []
    assert connector.post_calls == []


@pytest.mark.asyncio
async def test_sub_issue_add_refuses_a_target_without_a_repository() -> None:
    connector = _RecordingConnector(_child(), {"number": 100})
    bare = SimpleNamespace(name="gh-org", host="api.github.com", extras={})
    with pytest.raises(TicketWriteScopeError, match="names no repository"):
        await _link(connector, target=bare)
    assert connector.post_calls == []


@pytest.mark.asyncio
async def test_sub_issue_add_refuses_a_child_from_another_repository() -> None:
    """A moved issue answers from its new repository; MEHO must not link it."""
    moved = _child(repository_url="https://api.github.com/repos/acme/elsewhere")
    connector = _RecordingConnector(moved, {"number": 100})
    with pytest.raises(TicketWriteScopeError, match="not an issue of acme/widgets"):
        await _link(connector)
    assert connector.post_calls == []


@pytest.mark.asyncio
async def test_sub_issue_add_refuses_a_child_without_a_repository_url() -> None:
    connector = _RecordingConnector(_child(repository_url=None), {"number": 100})
    with pytest.raises(TicketWriteScopeError, match="unknown repository"):
        await _link(connector)
    assert connector.post_calls == []


@pytest.mark.asyncio
async def test_sub_issue_add_refuses_a_pull_request_as_child() -> None:
    connector = _RecordingConnector(_child(pull_request={"url": "x"}), {"number": 100})
    with pytest.raises(TicketWriteScopeError, match="pull request"):
        await _link(connector)
    assert connector.post_calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_id", [None, "987654", True])
async def test_sub_issue_add_refuses_a_child_without_a_database_id(bad_id: object) -> None:
    connector = _RecordingConnector(_child(id=bad_id), {"number": 100})
    with pytest.raises(TicketWriteScopeError, match="no database id"):
        await _link(connector)
    assert connector.post_calls == []


@pytest.mark.asyncio
async def test_sub_issue_add_failed_child_read_writes_nothing() -> None:
    connector = _RecordingConnector(_http_error(404), {"number": 100})
    with pytest.raises(httpx.HTTPStatusError):
        await _link(connector)
    assert connector.post_calls == []


@pytest.mark.asyncio
async def test_sub_issue_add_propagates_http_error() -> None:
    """A 422 from GitHub propagates for the dispatcher to map, when the child has no parent."""
    connector = _RecordingConnector(_child(), _http_error(422))
    with pytest.raises(httpx.HTTPStatusError):
        await _link(connector)
    assert connector.get_calls == [_CHILD_PATH, _PARENT_PATH, _PARENT_PATH]


class _ParentReads(_RecordingConnector):
    """The write answers 422; each parent read takes the next answer of *parents*."""

    def __init__(self, *parents: Any) -> None:
        super().__init__(_child(), _http_error(422))
        self.parents: list[Any] = list(parents)

    async def _get_json(
        self, target: Any, path: str, *, operator: Operator, params: Any = None
    ) -> Any:
        if path.endswith("/parent"):
            self._parent = self.parents.pop(0)
        return await super()._get_json(target, path, operator=operator, params=params)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "second_read",
    [
        _http_error(503),
        json.JSONDecodeError("Expecting value", "<html>", 0),
        httpx.ReadTimeout("timed out"),
        {"message": "temporarily unavailable"},
        {"repository_url": "https://api.github.com/repos/acme/old", "id": 111},
        [{"number": 50}],
    ],
    ids=["503", "broken_body", "time_out", "no_parent", "no_number", "list"],
)
async def test_sub_issue_add_keeps_githubs_422_when_the_second_read_fails(
    second_read: object,
) -> None:
    """422 from the write, then a second read that names no parent: the caller gets 422."""
    connector = _ParentReads(_http_error(404), second_read)
    with pytest.raises(httpx.HTTPStatusError) as caught:
        await _link(connector)
    assert caught.value.response.status_code == 422
    assert connector.parents == []
    assert len(connector.post_calls) == 1


@pytest.mark.asyncio
async def test_sub_issue_add_names_a_parent_linked_in_the_meantime() -> None:
    connector = _ParentReads(_http_error(404), _old_parent("acme/widgets"))
    with pytest.raises(SubIssueHasParentError) as caught:
        await _link(connector)
    text = str(caught.value)
    assert "got a parent in the meantime" in text
    assert "acme/widgets#50" in text
    assert "gh.composite.sub_issue_move" in text
    assert isinstance(caught.value.__cause__, httpx.HTTPStatusError)


@pytest.mark.parametrize("name", ["replace_parents", "xreplace_parent", "Replace_Parent"])
def test_sub_issue_add_refuses_a_near_name_as_an_unknown_field(name: str) -> None:
    """The pattern is exact: any other name is refused by the shared schema check."""
    params = {**_params(), name: True}
    problems = params_errors(
        _ADD_OP_ID, params, validate_params(SUB_ISSUE_ADD_PARAMETER_SCHEMA, params)
    )
    assert [p["validator"] for p in problems] == ["additionalProperties"]
    assert name in problems[0]["expected"]


@pytest.mark.asyncio
async def test_sub_issue_add_handler_never_reads_replace_parent() -> None:
    connector = _RecordingConnector(_child(), {"number": 100})
    result = await _link(connector, replace_parent=True)
    assert connector.post_calls[0]["json"] == {"sub_issue_id": 987654}
    assert result["status"] == "linked"


# ---------------------------------------------------------------------------
# Registration, through the real registrar and dispatcher
# ---------------------------------------------------------------------------


@pytest.fixture
async def registered(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[None]:
    """Register the gh-rest composites with a stub embedding service."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_dispatcher_caches()
    clear_registry()
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_github_composite_operations(embedding_service=service)
    yield
    reset_dispatcher_caches()
    clear_registry()
    get_settings.cache_clear()


async def _rows() -> dict[str, EndpointDescriptor]:
    async with get_sessionmaker()() as session:
        found = await session.execute(
            select(EndpointDescriptor).where(EndpointDescriptor.op_id.like("gh.composite.%"))
        )
        return {row.op_id: row for row in found.scalars()}


class _CountingStub(_StubGitHubConnector):
    """The issues stub, also counting reads."""

    get_calls: ClassVar[list[str]] = []

    async def _get_json(
        self, target: Any, path: str, *, operator: Operator, params: Any = None
    ) -> Any:
        self.get_calls.append(path)
        return await super()._get_json(target, path, operator=operator, params=params)


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [True, False, None, "yes"])
async def test_dispatch_refuses_replace_parent_before_any_call_to_github(
    value: object, registered: None
) -> None:
    register_connector_v2(product="gh", version="3", impl_id="gh-rest", cls=_CountingStub)
    _CountingStub.get_calls.clear()
    _CountingStub.post_calls.clear()
    result = await dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id=_ADD_OP_ID,
        target=_FakeTarget(),
        params=_params(replace_parent=value),
    )
    assert result.status == "error"
    assert str(result.error).startswith("invalid_params")
    assert "gh.composite.sub_issue_move" in str(result.extras)
    assert _CountingStub.get_calls == []
    assert _CountingStub.post_calls == []


@pytest.mark.asyncio
async def test_registered_ops_are_mains_plus_the_move(registered: None) -> None:
    """Every old row keeps its handler, group and level; the move is the one new row.

    The approval table snapshot pins the attributes of every row. Only
    sub_issue_add changes there, by the Task's rule 4: no delete, can be undone.
    """
    rows = await _rows()
    assert set(rows) == {*_EXPECTED_OP_IDS, MOVE_OP_ID}
    for op_id in _EXPECTED_OP_IDS:
        assert rows[op_id].handler_ref == _EXPECTED_HANDLER_REF_BY_OP[op_id]
    for op_id, group in _EXPECTED_GROUP_KEY_BY_OP.items():
        assert rows[op_id].group_id is not None, (op_id, group)
    for op_id, level in _EXPECTED_SAFETY_BY_OP.items():
        assert rows[op_id].safety_level == level
    add = rows[_ADD_OP_ID]
    assert (add.deletes, add.cannot_be_undone) == (False, False)
    move = rows[MOVE_OP_ID]
    assert move.handler_ref.endswith("._sub_issues.sub_issue_move_composite")
    assert "sub_issue" in move.tags


def test_the_package_finds_the_sub_issue_rows_once() -> None:
    """A row found in its module and a row in the hand list never give two rows."""
    ids = [row.op_id for row in _register._COMPOSITES]
    assert [row.op_id for row in _register._feature_rows()] == [_ADD_OP_ID, MOVE_OP_ID]
    assert ids.count(_ADD_OP_ID) == ids.count(MOVE_OP_ID) == 1
    with pytest.raises(ValueError, match="two rows"):
        _register._check_no_double_rows((*_register._COMPOSITES, COMPOSITES[0]))


def test_the_move_is_declared_a_safe_write() -> None:
    """Its class is a safe write: no health check runs it, no satellite takes it as a read."""
    assert declared_op_class(MOVE_OP_ID) == "write"
    assert is_safe_write(MOVE_OP_ID)
    assert classify_satellite_tier("safe", op_id=MOVE_OP_ID) is SatelliteMintTier.EXCLUDED


@pytest.mark.asyncio
@pytest.mark.parametrize("grant", [None, "auto-execute"])
async def test_sub_issue_move_is_never_weaker_than_add_with_replace_parent_was(
    grant: str | None, registered: None
) -> None:
    """The move is never weaker than ``sub_issue_add`` with ``replace_parent=true`` was.

    That call was ``safe`` with no approval. The move is ``dangerous`` with
    approval: an agent never runs it at once, with or without a grant.
    """
    row = (await _rows())[MOVE_OP_ID]
    assert (row.safety_level, row.requires_approval) == ("dangerous", True)
    agent = Operator(
        sub="agent-sub-issue-move",
        name="agent",
        email=None,
        raw_jwt="<test-jwt>",
        tenant_id=uuid.UUID("00000000-0000-0000-0000-00000000c1c1"),
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id="agent:sub-issue-move",
    )
    async with get_sessionmaker()() as session:
        if grant is not None:
            session.add(Tenant(id=agent.tenant_id, slug="sub-issue-move", name="Sub-issue move"))
            session.add(
                AgentPermission(
                    tenant_id=agent.tenant_id,
                    principal_sub="agent:sub-issue-move",
                    op_pattern="*",
                    verdict=grant,
                    created_by_sub="admin",
                )
            )
            await session.commit()
        got, _ = await resolve_verdict(
            session=session,
            operator=agent,
            op_id=row.op_id,
            safety_level=row.safety_level,
            target_id=None,
        )
    assert got is not PermissionVerdict.AUTO_EXECUTE


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("op_id", "level", "rule"),
    [
        (_ADD_OP_ID, "caution", "change"),
        (MOVE_OP_ID, "destructive", "cannot_be_undone"),
    ],
)
async def test_rule_table_gives_caution_for_the_add_and_destructive_for_the_move(
    op_id: str, level: str, rule: str, registered: None
) -> None:
    """Adding a link can be undone; a move can leave an old parent MEHO cannot reach."""
    assert lowest_level(facts_of((await _rows())[op_id])) == (level, rule)


@pytest.mark.asyncio
async def test_sub_issue_add_passes_meho_own_block_from_the_second_read() -> None:
    """MEHO's own refusal of the address stays visible; it is not a GitHub answer."""
    connector = _ParentReads(_http_error(404), SsrfBlockedError("blocked"))
    with pytest.raises(SsrfBlockedError):
        await _link(connector)


_SPACED_KEYS = ["replace_parent\n", " replace_parent", "replace_parent ", "\treplace_parent"]


@pytest.mark.parametrize("key", _SPACED_KEYS)
def test_sub_issue_add_check_names_the_move_for_a_spaced_key(key: str) -> None:
    problem = add_params_problem({**_params(), key: True})
    assert problem is not None
    assert problem["path"] == "replace_parent"
    assert "gh.composite.sub_issue_move" in problem["remediation"]


def test_sub_issue_add_check_refuses_any_other_unknown_key() -> None:
    problem = add_params_problem({**_params(), "other": 1})
    assert problem is not None
    assert (problem["path"], problem["expected"]) == ("$", "no unknown field")


@pytest.mark.asyncio
@pytest.mark.parametrize("key", _SPACED_KEYS)
async def test_dispatch_refuses_a_spaced_key_before_any_call_to_github(
    key: str, registered: None
) -> None:
    register_connector_v2(product="gh", version="3", impl_id="gh-rest", cls=_CountingStub)
    _CountingStub.get_calls.clear()
    _CountingStub.post_calls.clear()
    result = await dispatch(
        operator=_make_operator(),
        connector_id="gh-rest-3",
        op_id=_ADD_OP_ID,
        target=_FakeTarget(),
        params={**_params(), key: True},
    )
    assert str(result.error).startswith("invalid_params")
    assert _CountingStub.get_calls == []
    assert _CountingStub.post_calls == []


@pytest.mark.asyncio
async def test_sub_issue_add_first_read_that_names_no_parent_lets_github_decide() -> None:
    """A first read with no parent name and number refuses nothing; the write goes to GitHub."""
    connector = _ParentReads({"message": "temporarily unavailable"})
    connector._response = {"number": 100}
    result = await _link(connector)
    assert result["status"] == "linked"
    assert len(connector.post_calls) == 1
