# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A probe stores its result only for a target that is still in view and did not change.

Adversary tests of the one end of every probe (``finish_probe``). The world
of ``tests/test_targets_probe_caller_view.py``: a session with a profile
that keeps the target registry and the ``fence-rest`` connector. While the
connector detects the target, ONE fact of the target changes, as another
login would change it. The probe is asked by the target's name, alias or
id, at two entrances: the ``targets.probe`` operation and the REST route.

* A target that is gone, or left the view, gets the answer of a fresh
  lookup of the same typed value, field by field, also when it changed too.
  Nothing is stored, and no audit row names the target.
* A target in view whose facts changed gets the 409 text, which names
  nothing new. Nothing is stored.
* A target in view that did not change is stored.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.connectors.targets.probe import TARGETS_PROBE_OP_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.operations import dispatch
from meho_backplane.operations._target_connector_limit import connector_id_of, connector_limit
from tests._agent_grants import give_read_everything
from tests._oidc_jwt_helpers import (
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests._targets_helpers import _build_app, _insert_target
from tests.test_targets_probe_caller_view import (
    _INSIDE,
    _OUTSIDE,
    _PROBED,
    _TENANT_ID,
    _WHILE_PROBING,
    _asker,
    _env,
    _FenceRest,
    _FenceSoap,
    _login,
    _registered_op,
    _set,
    _stored_result,
)

# The fixtures this module takes from the module of the same world (autouse ones).
__all__ = ["_env", "_registered_op"]

_KEY = make_rsa_keypair("kid-probe-end-adversary")
_ALIAS = "probe-alias"


async def _target(name: str) -> Any:
    """A fence target in view, with an alias."""
    return await _insert_target(
        tenant_id=_TENANT_ID,
        name=name,
        product="fence",
        host=f"{name}.example.test",
        aliases=[f"{name}-{_ALIAS}"],
        preferred_impl_id=_INSIDE,
    )


def _typed(row: Any, by: str) -> str:
    """The value a caller types for *row*: its name, its alias or its id."""
    return {"name": row.name, "alias": f"{row.name}-{_ALIAS}", "id": str(row.id)}[by]


#: The words of the answer to a probe whose target changed while it ran.
PROBE_SETTINGS_CHANGED = "Probe the target again"

#: The facts that change during the probe while the target stays in view (one field each).
_IN_VIEW_CHANGES: dict[str, tuple[str, Any]] = {
    "host": ("host", "moved.example.test"),
    "port": ("port", 61999),
    "tls-setting": ("verify_tls", False),
    "version": ("version", "9.9"),
}
#: The changes that take the target out of the view or away (one field each).
_AWAY_CHANGES: dict[str, tuple[str, Any]] = {
    "soft-delete": ("deleted_at", "now"),
    "leaves-the-profile": ("preferred_impl_id", _OUTSIDE),
}


def _while_probing(target_id: uuid.UUID, *changes: tuple[str, Any]) -> None:
    async def _change() -> None:
        for field, value in changes:
            await _set(target_id, field, datetime.now(UTC) if value == "now" else value)

    run: Callable[[], Awaitable[None]] = _change
    _WHILE_PROBING.append(run)


# --- The two entrances ---


async def _op(
    value: str, *, caller: Operator | None = None, limit: frozenset[str] | None = None
) -> Any:
    async def run() -> Any:
        return await dispatch(
            operator=caller or _asker(),
            connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
            op_id=TARGETS_PROBE_OP_ID,
            target=None,
            params={"name": value},
            _approved=True,
        )

    if limit is None:
        return await run()
    with connector_limit(limit):
        return await run()


def _op_answer(result: Any, value: str) -> dict[str, Any]:
    shown = result.model_dump(mode="json")
    for key in ("audit_id", "duration_ms"):
        shown.pop(key, None)
    return json.loads(json.dumps(shown, sort_keys=True).replace(value, "<value>"))


def _rest(value: str) -> Any:
    token = mint_token(
        _KEY,
        sub="person-prober",
        tenant_role=TenantRole.TENANT_ADMIN.value,
        tenant_id=str(_TENANT_ID),
    )
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(_KEY))
        return TestClient(_build_app()).post(
            f"/api/v1/targets/{value}/probe", headers={"Authorization": f"Bearer {token}"}
        )


def _rest_answer(response: Any, value: str) -> tuple[int, Any]:
    return response.status_code, json.loads(response.text.replace(value, "<value>"))


async def _audit_text() -> str:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    return json.dumps(
        [{c.name: getattr(row, c.name) for c in AuditLog.__table__.columns} for row in rows],
        default=str,
    )


# --- The operation ---


@pytest.mark.parametrize("by", ["name", "alias", "id"])
@pytest.mark.parametrize("change", sorted(_IN_VIEW_CHANGES))
async def test_the_operation_answers_409_for_a_target_that_changed_in_view(
    change: str, by: str
) -> None:
    row = await _target(f"op-{change}-{by}")
    _while_probing(row.id, _IN_VIEW_CHANGES[change])

    result = await _op(_typed(row, by))

    assert result.status == "error", result
    text = str(result.extras.get("exception_message") or result.error)
    assert PROBE_SETTINGS_CHANGED in text, text
    assert "moved.example.test" not in json.dumps(result.model_dump(mode="json"))
    assert await _stored_result(row.id) is None


async def test_a_move_to_another_connector_still_in_view_answers_409() -> None:
    """preferred_impl_id moves to a connector the hosted agent's list also keeps: in view, 409."""
    row = await _target("agent-impl-in-view")
    agent = _login("agent:prober", PrincipalKind.AGENT)
    await give_read_everything(_TENANT_ID, agent.sub)
    limit = frozenset(
        {TARGETS_REGISTRY_CONNECTOR_ID, connector_id_of(_FenceRest), connector_id_of(_FenceSoap)}
    )
    _while_probing(row.id, ("preferred_impl_id", _OUTSIDE))

    result = await _op(row.name, caller=agent, limit=limit)

    assert PROBE_SETTINGS_CHANGED in str(result.extras.get("exception_message") or result.error)
    assert await _stored_result(row.id) is None


@pytest.mark.parametrize("by", ["name", "alias", "id"])
@pytest.mark.parametrize("change", sorted(_AWAY_CHANGES))
@pytest.mark.parametrize("also_changed", [False, True], ids=["only-away", "away-and-host-changed"])
async def test_the_operation_answers_a_target_that_went_away_like_a_fresh_lookup(
    change: str, by: str, also_changed: bool
) -> None:
    row = await _target(f"op-away-{change}-{by}-{int(also_changed)}")
    value = _typed(row, by)
    changes = [_AWAY_CHANGES[change]]
    if also_changed:
        changes.append(("host", "moved-away.example.test"))
    _while_probing(row.id, *changes)

    gone = await _op(value)
    _WHILE_PROBING.clear()
    fresh = await _op(value)

    assert gone.status == "error", gone
    assert _op_answer(gone, value) == _op_answer(fresh, value)
    assert PROBE_SETTINGS_CHANGED not in json.dumps(gone.model_dump(mode="json"))
    assert await _stored_result(row.id) is None
    audit = await _audit_text()
    assert str(row.id) not in audit.replace(value, "<value>"), "an audit row names the target"


@pytest.mark.parametrize("by", ["name", "alias", "id"])
async def test_a_hosted_agent_whose_target_leaves_its_list_gets_a_fresh_lookup(by: str) -> None:
    row = await _target(f"agent-leaves-{by}")
    value = _typed(row, by)
    agent = _login("agent:prober", PrincipalKind.AGENT)
    limit = frozenset({TARGETS_REGISTRY_CONNECTOR_ID, connector_id_of(_FenceRest)})
    _while_probing(row.id, ("preferred_impl_id", _OUTSIDE))

    gone = await _op(value, caller=agent, limit=limit)
    _WHILE_PROBING.clear()
    fresh = await _op(value, caller=agent, limit=limit)

    assert _op_answer(gone, value) == _op_answer(fresh, value)
    assert await _stored_result(row.id) is None


@pytest.mark.parametrize("by", ["name", "alias", "id"])
async def test_the_operation_stores_an_unchanged_target_in_view(by: str) -> None:
    """The control: no over-blocking."""
    row = await _target(f"op-kept-{by}")

    result = await _op(_typed(row, by))

    assert result.status == "ok", result
    assert (await _stored_result(row.id) or {}).get("version") == "2.4.1"
    assert [row.name] == _PROBED


async def test_a_change_of_a_field_outside_the_facts_still_stores() -> None:
    """The control: a note changes during the probe; the connection did not, so it is stored."""
    row = await _target("op-note-only")
    _while_probing(row.id, ("notes", "changed while probing"))

    result = await _op(row.name)

    assert result.status == "ok", result
    assert await _stored_result(row.id) is not None


# --- The REST route ---


@pytest.mark.parametrize("by", ["name", "alias", "id"])
@pytest.mark.parametrize("change", sorted(_IN_VIEW_CHANGES))
async def test_rest_answers_409_for_a_target_that_changed(change: str, by: str) -> None:
    row = await _target(f"rest-{change}-{by}")
    _while_probing(row.id, _IN_VIEW_CHANGES[change])

    response = _rest(_typed(row, by))

    assert response.status_code == 409, response.text
    assert PROBE_SETTINGS_CHANGED in response.json()["detail"]
    assert await _stored_result(row.id) is None


@pytest.mark.parametrize("by", ["name", "alias", "id"])
@pytest.mark.parametrize("also_changed", [False, True], ids=["only-deleted", "deleted-and-host"])
async def test_rest_answers_a_target_deleted_during_the_probe_like_a_fresh_lookup(
    by: str, also_changed: bool
) -> None:
    row = await _target(f"rest-gone-{by}-{int(also_changed)}")
    value = _typed(row, by)
    changes: list[tuple[str, Any]] = [("deleted_at", "now")]
    if also_changed:
        changes.append(("host", "moved-away.example.test"))
    _while_probing(row.id, *changes)

    gone = _rest(value)
    _WHILE_PROBING.clear()
    fresh = _rest(value)

    assert gone.status_code == 404, gone.text
    assert _rest_answer(gone, value) == _rest_answer(fresh, value), (gone.text, fresh.text)
    assert await _stored_result(row.id) is None


@pytest.mark.parametrize("by", ["name", "alias", "id"])
async def test_rest_stores_an_unchanged_target(by: str) -> None:
    """The control: no over-blocking."""
    row = await _target(f"rest-kept-{by}")

    response = _rest(_typed(row, by))

    assert response.status_code == 200, response.text
    assert await _stored_result(row.id) is not None
