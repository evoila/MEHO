# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A console probe that fails on a target removed during it stores nothing and shows no stored fact.

Adversary tests of the failure ways of the two console probes, the
re-probe and the connection check, in the world of
``tests/test_a_console_probe_saves_only_an_unchanged_target.py``. A signed-in
console page sees the whole tenant, so the target can only be removed.
While the connector detects it, the target is removed, and then the
detection fails in ONE way: a time-out, an error of the target, or a
credential MEHO cannot read. Nothing is stored, and the page names neither
the target's id nor its host.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest

from meho_backplane.connectors._shared.vault_creds import TargetSecretNotFoundError
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.ui.routes.connectors.probe import TargetProbeFailedError
from tests.test_a_console_probe_saves_only_an_unchanged_target import (
    _WHILE,
    _bff_env,
    _connectors,
    _post,
    _stored,
    _target,
    _wait_for_the_answer,
)

# The fixtures this module takes from the module of the same world (autouse ones).
__all__ = ["_bff_env", "_connectors", "_wait_for_the_answer"]


def _failure(kind: str, name: str) -> Exception:
    if kind == "time-out":
        return TimeoutError("the system did not answer in time")
    if kind == "target-error":
        return ConnectionRefusedError("the system refused the connection")
    return TargetSecretNotFoundError(target_name=name, secret_ref=f"targets/{name}")


def _removed_then_fails(target_id: uuid.UUID, failure: Exception) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(TargetORM, target_id)
            assert row is not None
            row.deleted_at = datetime.now(UTC)
        raise failure

    _WHILE.append(_do)


@pytest.mark.parametrize(
    ("entrance", "failure"),
    [
        ("re-probe", "time-out"),
        ("re-probe", "target-error"),
        ("connection-check", "time-out"),
        ("connection-check", "target-error"),
        ("connection-check", "credential-error"),
    ],
)
def test_a_failed_console_probe_of_a_removed_target_stores_nothing_and_names_no_fact(
    entrance: str, failure: str
) -> None:
    row: Any = _target(f"console-fail-{entrance}-{failure}")
    _removed_then_fails(row.id, _failure(failure, row.name))

    # The re-probe lets an error of the target out to the web error page (as on main): its text.
    try:
        text = _post(row.name, entrance).text
    except TargetProbeFailedError as raised:
        text = str(raised)

    assert _stored(row.id) is None, text
    assert str(row.id) not in text
    assert row.host not in text
    assert f"targets/{row.name}" not in text
    assert asyncio.run(_still_removed(row.id))


async def _still_removed(target_id: uuid.UUID) -> bool:
    async with get_sessionmaker()() as session:
        row = await session.get(TargetORM, target_id)
    return row is not None and row.deleted_at is not None


def test_a_console_re_probe_whose_credential_read_fails_shows_the_alert_and_stores_nothing() -> (
    None
):
    row: Any = _target("console-reprobe-credential")
    _removed_then_fails(row.id, _failure("credential-error", row.name))

    response = _post(row.name, "re-probe")

    assert 'role="alert"' in response.text
    assert _stored(row.id) is None
