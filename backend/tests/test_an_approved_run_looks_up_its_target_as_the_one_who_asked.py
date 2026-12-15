# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An approved run finds its target only inside the view of the one who asked.

Adversary tests of the run of an approved request. The world of
``tests/test_target_view_answers.py``: a ``fence`` target that prefers the
connector ``fence-rest``, and a profile that keeps only that connector. A
login of one kind asks for a call that waits; another person approves it.
Then ONE thing changes, and the request runs on one path: the console run
(the operator resume), the asker's own wait, or the re-run after a failed
first run.

* The target left the view of the one who asked (its connector moved to
  ``fence-soap``): nothing is sent, and the answer is the one of a target
  that is gone.
* The record of who asked cannot be read, has the wrong shape, or names a
  profile the install no longer has: nothing is sent. The lookup never
  runs with the whole tenant.
* The control: a target still in the view runs once.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from contextlib import nullcontext
from typing import Any

import pytest
from sqlalchemy.orm.attributes import flag_modified

from meho_backplane.agent.approval_wait import _resume_approved_or_already_resumed
from meho_backplane.auth.operator import Operator, PrincipalKind
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations._preview import AGENT_REQUESTER_RECORD_KEY, REQUESTER_RECORD_KEY
from meho_backplane.operations._target_connector_limit import connector_id_of, connector_limit
from meho_backplane.operations.approval_queue import approve_request, resume_dispatch_after_approval
from meho_backplane.operations.approval_rerun import rerun_failed_request
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.settings import get_settings
from tests._people_behind_helpers import give_known_person
from tests.test_target_view_adversary2 import (
    _FAIL_NEXT,
    _OP,
    _SENT,
    _approver,
    _register,
    _request,
)
from tests.test_target_view_answers import (
    _INSIDE,
    _OUTSIDE,
    _PROFILE,
    _env,
    _FenceRest,
    _login,
    _seed,
)

# The fixture this module takes from the module of the same world (autouse).
__all__ = ["_env"]

#: The kinds of login that ask, each with the view its session has.
_ASKERS = [
    "person-with-profile",
    "person-in-the-console",
    "agent-with-a-list",
    "service-with-profile",
    "agent-session-with-profile",
]
_PATHS = ["console-run", "own-wait", "re-run"]
#: The connector list a hosted agent's run keeps.
_AGENT_LIST = frozenset({connector_id_of(_FenceRest), TARGETS_REGISTRY_CONNECTOR_ID})


def _asker(kind: str) -> Operator:
    if kind == "person-with-profile":
        return _login(profile=_PROFILE)
    if kind == "person-in-the-console":
        return _login().model_copy(update={"sub": "p-console", "web_session": True})
    if kind == "agent-session-with-profile":
        return _login(kind=PrincipalKind.AGENT, profile=_PROFILE).model_copy(
            update={"sub": "agent-session-asker"}
        )
    if kind == "agent-with-a-list":
        return _login(kind=PrincipalKind.AGENT).model_copy(update={"sub": "agent-asker"})
    return _login(kind=PrincipalKind.SERVICE, profile=_PROFILE).model_copy(
        update={"sub": "service-asker"}
    )


def _call(name: str) -> dict[str, Any]:
    return {"connector_id": f"{_INSIDE}-1.0", "op_id": _OP, "target": name, "params": {}}


def _limit(kind: str) -> Any:
    return connector_limit(_AGENT_LIST) if kind == "agent-with-a-list" else nullcontext()


async def _approved(kind: str, name: str, *, fail_first: bool) -> tuple[Any, uuid.UUID]:
    """*kind* asks; another person approves; the first run fails for the re-run path."""
    row = await _seed(name, _INSIDE)
    asker = _asker(kind)
    if asker.principal_kind is not PrincipalKind.USER:
        await give_known_person(asker)
    with _limit(kind):
        answer = await call_operation(asker, _call(name))
    assert answer["status"] == "awaiting_approval", answer
    request_id = uuid.UUID(str(answer["extras"]["approval_request_id"]))
    async with get_sessionmaker()() as s:
        await approve_request(s, request_id, operator=_approver())
        await s.commit()
    if fail_first:
        _FAIL_NEXT.append(True)
        await resume_dispatch_after_approval(
            operator=_approver(), request=await _request(request_id)
        )
        assert _SENT == []
    return row, request_id


async def _run(path: str, kind: str, name: str, request_id: uuid.UUID) -> Any:
    if path == "console-run":
        return await resume_dispatch_after_approval(
            operator=_approver(), request=await _request(request_id)
        )
    asker = _asker(kind)
    if path == "own-wait":
        with _limit(kind):
            return await _resume_approved_or_already_resumed(
                operator=asker,
                call_arguments=_call(name),
                awaiting_envelope={"op_id": _OP, "extras": {}},
                approval_request_id=request_id,
            )
    try:
        with _limit(kind):
            return await rerun_failed_request(operator=asker, request_id=request_id, params={})
    except Exception as error:  # the refusal of the re-run is its answer
        return {"refused": type(error).__name__, "text": str(error)}


async def _leave_the_view(row: Any) -> None:
    async with get_sessionmaker()() as s, s.begin():
        stored = await s.get(TargetORM, row.id)
        assert stored is not None
        stored.preferred_impl_id = _OUTSIDE


def _text(answer: Any) -> str:
    shown = answer.model_dump(mode="json") if hasattr(answer, "model_dump") else answer
    return json.dumps(shown, default=str)


@pytest.mark.parametrize("path", _PATHS)
@pytest.mark.parametrize(
    "kind",
    [
        "person-with-profile",
        "agent-with-a-list",
        "service-with-profile",
        "agent-session-with-profile",
    ],
)
async def test_a_target_that_left_the_askers_view_is_not_sent_to(path: str, kind: str) -> None:
    await _register()
    row, request_id = await _approved(kind, f"left-{kind}-{path}", fail_first=path == "re-run")
    await _leave_the_view(row)

    answer = await _run(path, kind, row.name, request_id)

    assert _SENT == [], (_SENT, answer)
    text = _text(answer)
    assert "target_gone" in text or "TargetGone" in text or "gone" in text.lower(), text


@pytest.mark.parametrize("path", _PATHS)
async def test_a_person_in_the_console_sees_the_whole_tenant_so_the_run_goes_on(path: str) -> None:
    """The control of the kinds: the console has no profile, so the moved target is still seen."""
    await _register()
    kind = "person-in-the-console"
    row, request_id = await _approved(kind, f"console-{path}", fail_first=path == "re-run")
    await _leave_the_view(row)

    await _run(path, kind, row.name, request_id)

    assert [row.name] == _SENT, _SENT


@pytest.mark.parametrize("path", _PATHS)
@pytest.mark.parametrize("kind", _ASKERS)
async def test_a_target_still_in_the_view_runs_once(path: str, kind: str) -> None:
    """The control: no over-blocking."""
    await _register()
    row, request_id = await _approved(kind, f"kept-{kind}-{path}", fail_first=path == "re-run")

    await _run(path, kind, row.name, request_id)

    assert [row.name] == _SENT, _SENT


# --- The record of who asked ---


async def _set_record(request_id: uuid.UUID, value: Any) -> None:
    """Put *value* in place of every stored record of who asked."""
    async with get_sessionmaker()() as s, s.begin():
        request = await s.get(ApprovalRequest, request_id)
        assert request is not None
        effect = dict(request.proposed_effect or {})
        for key in (AGENT_REQUESTER_RECORD_KEY, REQUESTER_RECORD_KEY):
            if key in effect:
                if value == "absent":
                    effect.pop(key)
                else:
                    effect[key] = value
        preflight = effect.get("permission_preflight")
        if isinstance(preflight, dict) and "requester" in preflight:
            preflight = dict(preflight)
            if value == "absent":
                preflight.pop("requester")
            else:
                preflight["requester"] = value
            effect["permission_preflight"] = preflight
        request.proposed_effect = effect
        flag_modified(request, "proposed_effect")


@pytest.mark.parametrize("path", _PATHS)
@pytest.mark.parametrize(
    "record", ["absent", ["not", "a", "record"]], ids=["absent", "wrong-shape"]
)
async def test_a_run_with_no_readable_record_of_who_asked_sends_nothing(
    path: str, record: Any
) -> None:
    await _register()
    kind = "person-with-profile"
    row, request_id = await _approved(
        kind, f"record-{path}-{record!s:.6}", fail_first=path == "re-run"
    )
    await _set_record(request_id, record)

    await _run(path, kind, row.name, request_id)

    assert _SENT == [], _SENT


@pytest.fixture
def profile_gone(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The install drops the profile of the one who asked, after the approval."""
    yield
    get_settings.cache_clear()


@pytest.mark.parametrize("path", _PATHS)
async def test_a_profile_the_install_no_longer_has_sees_no_target(
    path: str, monkeypatch: pytest.MonkeyPatch, profile_gone: None
) -> None:
    await _register()
    kind = "person-with-profile"
    row, request_id = await _approved(kind, f"no-profile-{path}", fail_first=path == "re-run")
    monkeypatch.setenv(
        "MCP_CONNECTOR_PROFILES",
        json.dumps(
            {"another-profile": {"tools": "operate", "connectors": [_INSIDE], "read_only": False}}
        ),
    )
    get_settings.cache_clear()

    await _run(path, kind, row.name, request_id)

    assert _SENT == [], _SENT
