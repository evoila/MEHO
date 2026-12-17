# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A probe that fails answers a target that went away like a fresh lookup of what was typed.

Adversary tests of the failure ways of a probe, at the ``targets.probe``
operation (a session with a profile, and a hosted agent with a connector
list) and at the REST route. The world of
``tests/test_a_probe_saves_only_an_unchanged_visible_target.py``. While the
connector detects the target, ONE thing happens to the target, and then the
detection fails in ONE way:

* the failure: a time-out, an error of the target, or a credential MEHO
  cannot read;
* what happened: the target was removed, it left the view, or (typed by an
  alias) it was removed and two other targets in view took that alias.

The answer is the one of a fresh lookup of the typed name, alias or id,
field by field, also for the ambiguous alias. Nothing is stored, and no
audit row names the target that went away.

The other facts of the compare: a newer probe that stored another detected
version, and a credential rotated under the same secret path, each give the
409; a change of the notes only is stored.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest

from meho_backplane.auth.operator import PrincipalKind
from meho_backplane.connectors._shared.vault_creds import TargetSecretNotFoundError
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.operations._target_connector_limit import connector_id_of
from tests._people_behind_helpers import give_known_person
from tests._targets_helpers import _insert_target
from tests.test_a_probe_saves_only_an_unchanged_visible_target import (
    _ALIAS,
    PROBE_SETTINGS_CHANGED,
    _audit_text,
    _op,
    _op_answer,
    _rest,
    _rest_answer,
    _target,
    _typed,
)
from tests.test_targets_probe_caller_view import (
    _INSIDE,
    _OUTSIDE,
    _TENANT_ID,
    _WHILE_PROBING,
    _env,
    _FenceRest,
    _login,
    _registered_op,
    _set,
    _stored_result,
)

# The fixtures this module takes from the module of the same world (autouse ones).
__all__ = ["_env", "_registered_op"]

_AGENT_LIST = frozenset({TARGETS_REGISTRY_CONNECTOR_ID, connector_id_of(_FenceRest)})


def _failure(kind: str, name: str) -> Exception:
    if kind == "time-out":
        return TimeoutError("the system did not answer in time")
    if kind == "target-error":
        return ConnectionRefusedError("the system refused the connection")
    return TargetSecretNotFoundError(target_name=name, secret_ref=f"targets/{name}")


def _during_the_probe(row: Any, happens: str, failure: Exception) -> None:
    """While the connector detects *row*: *happens*, then the detection fails with *failure*."""

    async def _change_then_fail() -> None:
        if happens in ("removed", "ambiguous"):
            await _set(row.id, "deleted_at", datetime.now(UTC))
        if happens == "left-the-view":
            await _set(row.id, "preferred_impl_id", _OUTSIDE)
        if happens == "ambiguous":
            for twin in ("twin-one", "twin-two"):
                await _insert_target(
                    tenant_id=_TENANT_ID,
                    name=f"{row.name}-{twin}",
                    product="fence",
                    host=f"{twin}.example.test",
                    aliases=[f"{row.name}-{_ALIAS}"],
                    preferred_impl_id=_INSIDE,
                )
        raise failure

    _WHILE_PROBING.append(_change_then_fail)


async def _ask(entrance: str, value: str) -> Any:
    if entrance == "op-profile":
        return _op_answer(await _op(value), value)
    if entrance == "op-hosted-agent":
        agent = _login("agent:prober", PrincipalKind.AGENT)
        # An agent needs a grant for the probe: the dispatcher checks it on the target.
        await give_known_person(agent)
        return _op_answer(await _op(value, caller=agent, limit=_AGENT_LIST), value)
    return _rest_answer(_rest(value), value)


_FAILURES = ["time-out", "target-error", "credential-error"]
_CASES = [
    (entrance, by, happens)
    for entrance in ("op-profile", "op-hosted-agent", "rest")
    for by in ("name", "alias", "id")
    for happens in ("removed", "left-the-view")
    if not (entrance == "rest" and happens == "left-the-view")
] + [(entrance, "alias", "ambiguous") for entrance in ("op-profile", "op-hosted-agent", "rest")]


@pytest.mark.parametrize("failure", _FAILURES)
@pytest.mark.parametrize(("entrance", "by", "happens"), _CASES)
async def test_a_failed_probe_of_a_target_that_went_away_answers_like_a_fresh_lookup(
    entrance: str, by: str, happens: str, failure: str
) -> None:
    row = await _target(f"fail-{entrance}-{by}-{happens}-{failure}")
    value = _typed(row, by)
    _during_the_probe(row, happens, _failure(failure, row.name))

    gone = await _ask(entrance, value)
    _WHILE_PROBING.clear()
    fresh = await _ask(entrance, value)

    assert gone == fresh, (gone, fresh)
    assert await _stored_result(row.id) is None
    shown = json.dumps(gone)
    assert str(row.id) not in shown.replace(value, "<value>")
    assert row.host not in shown
    audit = await _audit_text()
    assert str(row.id) not in audit.replace(value, "<value>"), "an audit row names the target"


@pytest.mark.parametrize("failure", _FAILURES)
@pytest.mark.parametrize("entrance", ["op-profile", "rest"])
async def test_a_failed_probe_of_a_target_still_in_view_keeps_its_failure_answer(
    entrance: str, failure: str
) -> None:
    """The control: nothing happened to the target, so the failure is answered as before."""
    row = await _target(f"fail-kept-{entrance}-{failure}")

    async def _fail() -> None:
        raise _failure(failure, row.name)

    _WHILE_PROBING.append(_fail)
    answer = await _ask(entrance, row.name)

    assert "no_target" not in json.dumps(answer), answer
    assert await _stored_result(row.id) is None


# --- The other facts of the compare ---


@pytest.mark.parametrize("entrance", ["op-profile", "rest"])
async def test_an_older_probe_does_not_overwrite_a_newer_detected_version(entrance: str) -> None:
    """A newer probe stores version 3.0 while this one runs: this one gets 409; 3.0 stays."""
    row = await _target(f"older-{entrance}")
    newer = {"vendor": "example-vendor", "product": "fence", "version": "3.0.0"}

    async def _newer_probe_stores() -> None:
        await _set(row.id, "fingerprint", newer)

    _WHILE_PROBING.append(_newer_probe_stores)
    answer = await _ask(entrance, row.name)

    assert PROBE_SETTINGS_CHANGED in json.dumps(answer), answer
    assert (await _stored_result(row.id) or {}).get("version") == "3.0.0"


@pytest.mark.parametrize("entrance", ["op-profile", "rest"])
async def test_a_credential_rotated_under_the_same_path_stops_the_store(entrance: str) -> None:
    row = await _target(f"rotated-{entrance}")

    async def _rotate() -> None:
        await _set(row.id, "connection_changed_at", datetime.now(UTC))

    _WHILE_PROBING.append(_rotate)
    answer = await _ask(entrance, row.name)

    assert PROBE_SETTINGS_CHANGED in json.dumps(answer), answer
    assert await _stored_result(row.id) is None


@pytest.mark.parametrize("entrance", ["op-profile", "rest"])
async def test_a_change_of_the_notes_only_is_stored(entrance: str) -> None:
    """The control: the notes are not a fact of the connection."""
    row = await _target(f"notes-{entrance}-{uuid.uuid4().hex[:6]}")

    async def _notes() -> None:
        await _set(row.id, "notes", "changed while probing")

    _WHILE_PROBING.append(_notes)
    await _ask(entrance, row.name)

    assert (await _stored_result(row.id) or {}).get("version") == "2.4.1"
