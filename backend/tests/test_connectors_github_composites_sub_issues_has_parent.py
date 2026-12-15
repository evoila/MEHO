# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The refusal of ``gh.composite.sub_issue_add`` for a child that has a parent.

* A child that is already under the parent the call names gets a refusal
  that says so and names no other operation: there is nothing to move.
* A child under another parent gets a refusal that names the move.
* Through the dispatcher, the caller gets the refusal text, and nothing is
  written.
"""

from __future__ import annotations

from typing import Any, ClassVar

import pytest

from meho_backplane.connectors.github.composites._sub_issues import (
    MOVE_OP_ID,
    SubIssueHasParentError,
)
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.operations import dispatch
from tests.test_connectors_github_composites_issues_register import (
    _FakeTarget,
    _StubGitHubConnector,
)
from tests.test_connectors_github_composites_sub_issues import (
    _ADD_OP_ID,
    _CHILD_PATH,
    _PARENT_PATH,
    _child,
    _http_error,
    _link,
    _make_operator,
    _params,
    _ParentReads,
    _RecordingConnector,
    registered,
)

__all__ = ["registered"]


def _parent(repository: str, number: int) -> dict[str, Any]:
    return {
        "id": 111,
        "number": number,
        "repository_url": f"https://api.github.com/repos/{repository}",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("repository", ["acme/widgets", "Acme/Widgets"])
async def test_add_for_a_child_already_under_that_parent_names_no_move(repository: str) -> None:
    connector = _RecordingConnector(_child(), {"number": 100}, parent=_parent(repository, 100))
    with pytest.raises(SubIssueHasParentError) as caught:
        await _link(connector)
    text = str(caught.value)
    assert f"is already a sub-issue of {repository}#100" in text
    assert "Nothing was changed" in text
    assert MOVE_OP_ID not in text
    assert "move" not in text.lower()
    assert connector.post_calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize(("repository", "number"), [("acme/widgets", 50), ("acme/elsewhere", 100)])
async def test_add_for_a_child_under_another_parent_names_the_move(
    repository: str, number: int
) -> None:
    connector = _RecordingConnector(_child(), {"number": 100}, parent=_parent(repository, number))
    with pytest.raises(SubIssueHasParentError) as caught:
        await _link(connector)
    text = str(caught.value)
    assert f"already has the parent {repository}#{number}" in text
    assert MOVE_OP_ID in text
    assert connector.post_calls == []


@pytest.mark.asyncio
async def test_add_linked_to_that_parent_in_the_meantime_names_no_move() -> None:
    """GitHub's 422, then a second read that finds the parent the call names."""
    connector = _ParentReads(_http_error(404), _parent("acme/widgets", 100))
    with pytest.raises(SubIssueHasParentError) as caught:
        await _link(connector)
    text = str(caught.value)
    assert "is already a sub-issue of acme/widgets#100" in text
    assert MOVE_OP_ID not in text
    assert len(connector.post_calls) == 1


class _HasParentStub(_StubGitHubConnector):
    """A child (#200) whose parent is #100; every read and write is recorded."""

    gets: ClassVar[dict[str, Any]] = {
        _CHILD_PATH: _child(),
        _PARENT_PATH: _parent("acme/widgets", 100),
    }
    get_calls: ClassVar[list[str]] = []

    async def _get_json(self, target: Any, path: str, *, operator: Any, params: Any = None) -> Any:
        self.get_calls.append(path)
        return await super()._get_json(target, path, operator=operator, params=params)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("issue_number", "expected", "names_move"),
    [
        (100, "#200 in acme/widgets is already a sub-issue of acme/widgets#100.", False),
        (300, "#200 in acme/widgets already has the parent acme/widgets#100.", True),
    ],
    ids=["same_parent", "other_parent"],
)
async def test_dispatch_gives_the_caller_the_has_parent_refusal(
    issue_number: int, expected: str, names_move: bool, registered: None
) -> None:
    register_connector_v2(product="gh", version="3", impl_id="gh-rest", cls=_HasParentStub)
    _HasParentStub.get_calls.clear()
    _HasParentStub.post_calls.clear()
    result = await dispatch(
        # ``gh.composite.sub_issue_add`` is ``caution``: a person in the web console runs it.
        operator=_make_operator().model_copy(update={"web_session": True}),
        connector_id="gh-rest-3",
        op_id=_ADD_OP_ID,
        target=_FakeTarget(),
        params={**_params(), "issue_number": issue_number},
    )
    assert result.status == "error"
    shown = f"{result.error} {result.extras}"
    assert expected in shown
    assert "Nothing was changed" in shown
    assert (MOVE_OP_ID in shown) is names_move
    assert _HasParentStub.get_calls == [_CHILD_PATH, _PARENT_PATH]
    assert _HasParentStub.post_calls == []
