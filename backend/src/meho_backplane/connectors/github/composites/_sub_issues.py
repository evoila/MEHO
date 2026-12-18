# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Sub-issue linkage ``gh.composite.*`` handlers (2 composites, #2081).

Filing a task under a parent on a board-driven team needs a parent /
sub-issue link. GitHub exposes this over REST --
``POST /repos/{owner}/{repo}/issues/{issue_number}/sub_issues`` -- but
that op is not part of the gh-rest connector's live surface (the
connector's ``execute`` is a stub; there is no ingested catalog), so
before this Task a sub-issue link dropped back to the ``gh`` CLI. These
composites make the link callable through the connector's own dispatch
path.

Two operations, each with one set of attributes (an attribute never
depends on a parameter):

* :func:`sub_issue_add_composite` (``gh.composite.sub_issue_add``) only
  adds a link. It refuses a child that already has a parent and names the
  move operation, unless that parent is the one the call names. The link
  can be removed again, so it can be undone.
* :func:`sub_issue_move_composite` (``gh.composite.sub_issue_move``) moves
  a child that has a parent under a new parent (GitHub's
  ``replace_parent=true``). The old parent can be in another repository,
  and MEHO links only inside one repository, so it cannot always link the
  child back: the move cannot be undone.

Both issue the write directly on the resolved connector's session
(:meth:`~meho_backplane.connectors.adapters.http.HttpConnector._post_json`
mounted through ``mount_op_path``), the #2255 direct-session substrate,
so they work on a fresh deploy with zero gh catalog ingest.

The child is named by its number
--------------------------------

GitHub's endpoint takes the sub-issue's **database id** (the ``id`` field on
the issue payload), not its number. MEHO takes the child's **number**
instead and reads ``GET /repos/{owner}/{repo}/issues/{sub_issue_number}``
first. That read proves the child is an issue in the target's repository,
and it gives the database id for the link. A database id alone cannot be
checked: GitHub has no call that finds an issue by it.

Governance posture
------------------

Ticket writes: ``safety_level="safe"`` / ``requires_approval=False`` (see
:mod:`._register` and
``docs/decisions/2026-11-02-github-ticket-writes-are-safe.md``). The parent
and the child must both be in the repository the target names
(:func:`._scope.require_target_repo`); anything else is refused before any
call to GitHub. The dispatcher gates each composite via ``policy_gate``
before it runs the handler, and each handler makes one write, so no
``enforce_subop_policy`` seam is needed.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Final

import httpx

from meho_backplane.connectors.adapters.http import ResponseTooLargeError, SsrfBlockedError
from meho_backplane.connectors.github.composites._git import GitRepo
from meho_backplane.connectors.github.composites._issues import current_parent
from meho_backplane.connectors.github.composites._names import owner_repo_params_problem
from meho_backplane.connectors.github.composites._scope import (
    TicketWriteScopeError,
    require_target_repo,
)
from meho_backplane.connectors.github.composites._spec import CompositeSpec
from meho_backplane.connectors.github.composites.schemas_sub_issues import (
    SUB_ISSUE_ADD_PARAMETER_SCHEMA,
    SUB_ISSUE_ADD_RESPONSE_SCHEMA,
    SUB_ISSUE_MOVE_LLM_INSTRUCTIONS,
    SUB_ISSUE_MOVE_PARAMETER_SCHEMA,
    SUB_ISSUE_MOVE_RESPONSE_SCHEMA,
)
from meho_backplane.op_classes import declare_op_classes, declare_safe_writes
from meho_backplane.operations._validate import params_problem
from meho_backplane.operations.effect_sentence import register_effect_sentence
from meho_backplane.operations.governed_subops import declare_no_governed_subops

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.github.connector import GitHubRestConnector

__all__ = [
    "COMPOSITES",
    "MOVE_OP_ID",
    "SubIssueHasParentError",
    "add_params_problem",
    "sub_issue_add_composite",
    "sub_issue_move_composite",
]

#: The operation that moves a child that already has a parent.
MOVE_OP_ID: Final = "gh.composite.sub_issue_move"

_ISSUE_PATH: Final = "/repos/{owner}/{repo}/issues/{number}"
_SUB_ISSUES_PATH: Final = "/repos/{owner}/{repo}/issues/{number}/sub_issues"


def add_params_problem(params: dict[str, Any]) -> dict[str, Any] | None:
    """The params check of ``sub_issue_add``: every undeclared key is refused, then the name check.

    A move is its own operation, so ``sub_issue_add`` never takes a child away
    from its parent. The schema lets ``replace_parent`` through only so that
    this check can name the move.
    """
    unknown = [key for key in params if key not in SUB_ISSUE_ADD_PARAMETER_SCHEMA["properties"]]
    if any(key.strip() == "replace_parent" for key in unknown):
        return params_problem(
            "replace_parent",
            "no replace_parent: gh.composite.sub_issue_add only links a child that has no parent",
            f"To move a child to another parent, call {MOVE_OP_ID} with the same "
            "parameters, without replace_parent. Nothing was sent.",
        )
    if unknown:
        return params_problem(
            "$", "no unknown field", "Remove the unknown field. Nothing was sent."
        )
    return owner_repo_params_problem(params)


class SubIssueHasParentError(ValueError):
    """``sub_issue_add`` was asked to link a child that already has a parent."""


async def sub_issue_add_composite(
    *,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    connector: GitHubRestConnector,
) -> dict[str, Any]:
    """Link a child that has no parent under a parent via ``POST .../sub_issues``.

    Op-id: ``gh.composite.sub_issue_add``. The parent (``issue_number``) and
    the child (``sub_issue_number``) are both issues of ``owner/repo``, which
    must be the target's repository. A child that already has a parent is
    refused before the write; :data:`MOVE_OP_ID` moves it.

    Returns
    -------
    dict[str, Any]
        ``{"parent": <parent issue payload>, "parent_number": <int>,
        "sub_issue_number": <int>, "sub_issue_id": <int>, "status": "linked"}``.

    Raises
    ------
    TicketWriteScopeError
        ``owner/repo`` is not the target's repository, the target names
        none, or the child is a pull request or has no database id.
    SubIssueHasParentError
        The child already has a parent, also when it got one between the
        read and the write. Nothing was written.
    httpx.HTTPStatusError
        A non-2xx status from GitHub -- 404 (unknown parent or child), 422.
        Propagates for the dispatcher to map.
    """
    repo, issue_number, sub_issue_number, sub_issue_id = await _read_child(
        operator, target, params, connector
    )
    parent = _parent_of(await current_parent(repo, str(sub_issue_number)))
    if parent is not None:
        raise _has_parent(repo, issue_number, sub_issue_number, parent, "already has")
    try:
        return await _link(repo, issue_number, sub_issue_number, sub_issue_id, move=False)
    except httpx.HTTPStatusError as exc:
        # Another caller can link the child between the read and the write.
        # GitHub then refuses the write with 422; any other 422 stays as it is.
        parent = None
        if exc.response.status_code == httpx.codes.UNPROCESSABLE_ENTITY:
            # The second read can only add the parent's name: any failed or
            # unreadable answer gives GitHub's own 422. MEHO's own refusals pass.
            try:
                parent = _parent_of(await current_parent(repo, str(sub_issue_number)))
            except (SsrfBlockedError, ResponseTooLargeError):
                raise
            except Exception:
                parent = None
        if parent is None:
            raise
        raise _has_parent(
            repo, issue_number, sub_issue_number, parent, "got a parent in the meantime:"
        ) from exc


def _parent_of(found: dict[str, Any] | None) -> dict[str, Any] | None:
    """*found* when it names a parent: a repository name and an issue number above 0."""
    repository, number = (found or {}).get("repository"), (found or {}).get("number")
    named = isinstance(repository, str) and repository and type(number) is int and number > 0
    return found if named else None


def _has_parent(
    repo: GitRepo, issue_number: int, sub_issue_number: int, parent: dict[str, Any], has: str
) -> SubIssueHasParentError:
    where = f"{parent['repository']}#{parent['number']}"
    child = f"#{sub_issue_number} in {repo.owner}/{repo.repo}"
    same_repo = parent["repository"].lower() == f"{repo.owner}/{repo.repo}".lower()
    if same_repo and parent["number"] == issue_number:
        return SubIssueHasParentError(
            f"{child} is already a sub-issue of {where}. Nothing was changed."
        )
    return SubIssueHasParentError(
        f"{child} {has} the parent {where}. Nothing was changed. To move it under "
        f"#{issue_number}, call {MOVE_OP_ID} with the same parameters."
    )


async def sub_issue_move_composite(
    *,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    connector: GitHubRestConnector,
) -> dict[str, Any]:
    """Move a child under a new parent via ``POST .../sub_issues`` with ``replace_parent``.

    Op-id: ``gh.composite.sub_issue_move``. The new parent and the child are
    issues of the target's repository, checked as in
    :func:`sub_issue_add_composite`. The old parent can be in another
    repository; GitHub takes the child away from it.

    Returns
    -------
    dict[str, Any]
        The shape of :func:`sub_issue_add_composite`, with ``"status": "moved"``.

    Raises
    ------
    TicketWriteScopeError
        As for :func:`sub_issue_add_composite`.
    httpx.HTTPStatusError
        A non-2xx status from GitHub. Propagates for the dispatcher to map.
    """
    repo, issue_number, sub_issue_number, sub_issue_id = await _read_child(
        operator, target, params, connector
    )
    return await _link(repo, issue_number, sub_issue_number, sub_issue_id, move=True)


async def _read_child(
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    connector: GitHubRestConnector,
) -> tuple[GitRepo, int, int, int]:
    """Check the scope, read the child, and return its database id."""
    require_target_repo(target, params.get("owner"), params.get("repo"))
    repo = GitRepo(connector, target, operator, params["owner"], params["repo"])
    issue_number = int(params["issue_number"])
    sub_issue_number = int(params["sub_issue_number"])

    child = await repo.get(_ISSUE_PATH, number=str(sub_issue_number))
    # A moved issue answers with a redirect to its new repository, so check
    # where the answer comes from, not only what was asked.
    child_repo = str(child.get("repository_url") or "").rsplit("/repos/", 1)[-1]
    if child_repo.lower() != f"{repo.owner}/{repo.repo}".lower():
        raise TicketWriteScopeError(
            f"#{sub_issue_number} is not an issue of {repo.owner}/{repo.repo} "
            f"(GitHub answered for {child_repo or 'an unknown repository'!r})"
        )
    if child.get("pull_request") is not None:
        raise TicketWriteScopeError(
            f"#{sub_issue_number} in {repo.owner}/{repo.repo} is a pull request, not an issue"
        )
    sub_issue_id = child.get("id")
    if not isinstance(sub_issue_id, int) or isinstance(sub_issue_id, bool):
        raise TicketWriteScopeError(
            f"GitHub returned no database id for #{sub_issue_number} in {repo.owner}/{repo.repo}"
        )
    return repo, issue_number, sub_issue_number, sub_issue_id


async def _link(
    repo: GitRepo, issue_number: int, sub_issue_number: int, sub_issue_id: int, *, move: bool
) -> dict[str, Any]:
    body: dict[str, Any] = {"sub_issue_id": sub_issue_id}
    if move:
        body["replace_parent"] = True
    parent = await repo.send("POST", _SUB_ISSUES_PATH, json=body, number=str(issue_number))
    return {
        "parent": parent,
        "parent_number": issue_number,
        "sub_issue_number": sub_issue_number,
        "sub_issue_id": sub_issue_id,
        "status": "moved" if move else "linked",
    }


#: The rows of the two sub-issue composites; the registrar finds them by itself.
COMPOSITES: tuple[CompositeSpec, ...] = (
    CompositeSpec(
        op_id="gh.composite.sub_issue_add",
        handler=sub_issue_add_composite,
        summary="Link a sub-issue to a parent issue (POST .../sub_issues).",
        description=(
            "Links an issue under its parent as a GitHub sub-issue "
            "(POST /repos/{owner}/{repo}/issues/{issue_number}/sub_issues). "
            "Parent and child are named by number and must both be in the "
            "target's own repository. A child that has a parent is refused. To "
            "move a child to another parent, use gh.composite.sub_issue_move. A "
            "ticket write."
        ),
        parameter_schema=SUB_ISSUE_ADD_PARAMETER_SCHEMA,
        response_schema=SUB_ISSUE_ADD_RESPONSE_SCHEMA,
        group_key="issues",
        tags=["composite", "write", "issues", "sub_issue"],
        safety_level="caution",
        requires_approval=True,
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        params_check=add_params_problem,
    ),
    CompositeSpec(
        op_id="gh.composite.sub_issue_move",
        handler=sub_issue_move_composite,
        summary="Move an issue that has a parent under another parent issue.",
        description=(
            "Moves a sub-issue under a new parent (POST .../sub_issues with "
            "replace_parent=true). The new parent and the child must be in the "
            "target's own repository; the old parent can be in another one. The "
            "child leaves its old parent, and MEHO cannot always link it back."
        ),
        parameter_schema=SUB_ISSUE_MOVE_PARAMETER_SCHEMA,
        response_schema=SUB_ISSUE_MOVE_RESPONSE_SCHEMA,
        group_key="issues",
        tags=["composite", "write", "issues", "sub_issue"],
        safety_level="dangerous",
        requires_approval=True,
        effect="change",
        # The move removes the link to the old parent. That parent can be in
        # another repository, and MEHO links only inside one repository, so it
        # cannot always link the child back.
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        llm_instructions=SUB_ISSUE_MOVE_LLM_INSTRUCTIONS,
    ),
)

declare_no_governed_subops(spec.op_id for spec in COMPOSITES)
declare_op_classes(write=(MOVE_OP_ID,))
declare_safe_writes((MOVE_OP_ID,))


def _move_sentence(params: Mapping[str, Any]) -> str:
    owner, repo = params.get("owner"), params.get("repo")
    child, parent = params.get("sub_issue_number"), params.get("issue_number")
    return (
        f"MEHO checks that {owner}/{repo} is the repository of the target. When a check "
        f"fails, MEHO refuses the call and sends nothing. Otherwise it reads #{child} on "
        f"GitHub. When #{child} is a pull request or an issue of another repository, or "
        "GitHub gives no database id for it, MEHO "
        "refuses the call and sends nothing more. Otherwise it sends POST "
        f"/repos/{owner}/{repo}/issues/{parent}/sub_issues to GitHub "
        f"with sub_issue_id set to the database id that GitHub gave for #{child}, and "
        "replace_parent=true. MEHO cannot undo this change."
    )


register_effect_sentence(MOVE_OP_ID, _move_sentence)
