# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The plain "always ask" mark keeps the level of an operation.

The plain mark is ``requires_approval`` from the code with no reason behind
it (:func:`~meho_backplane.operations.op_policy.has_plain_mark`). It never
counts as a level:

* an imported ``safe`` or ``caution`` operation with the plain mark keeps
  its level and waits for approval;
* a step of a multi-step operation and the dry run of a policy edit
  (``policy_in_force``) use the same rule; a step with ``hard_to_undo``
  keeps its level and its mark too.

The calls that go the whole way (REST, MCP, the web console) are in
``test_custom_policy_no_plain_mark_calls.py``.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations.op_policy import (
    apply_effective_policy,
    apply_step_policy,
    has_plain_mark,
    policy_in_force,
)
from meho_backplane.operations.typed_register import clear_typed_op_snapshot
from meho_backplane.settings import get_settings

_TENANT = uuid.UUID("00000000-0000-0000-0000-000000007062")


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_typed_op_snapshot()
    yield
    clear_typed_op_snapshot()
    get_settings.cache_clear()


def _imported(level: str, op_id: str) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="plainmark",
        version="1.0",
        impl_id="plainmark-rest",
        op_id=op_id,
        method="POST",
        path=f"/api/{op_id}",
        source_kind="ingested",
        safety_level=level,
        requires_approval=True,
        parameter_schema={"type": "object"},
        tags=[],
        tenant_id=_TENANT,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("level", ["safe", "caution"])
async def test_an_imported_plain_marked_op_keeps_its_level(level: str) -> None:
    async with get_sessionmaker()() as session, session.begin():
        session.add(_imported(level, f"POST:/api/widgets/{level}"))

    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.product == "plainmark")
            )
        ).scalar_one()
        assert has_plain_mark(row)
        row = await apply_effective_policy(session, tenant_id=_TENANT, row=row)
    assert (row.safety_level, row.requires_approval) == (level, True)


# ---------------------------------------------------------------------------
# A step of a multi-step operation, and the dry run of a policy edit
# ---------------------------------------------------------------------------


def _step(op_id: str, **fields: Any) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="plainmark",
        version="1.0",
        impl_id="plainmark-api",
        op_id=op_id,
        source_kind="typed",
        safety_level="caution",
        requires_approval=True,
        parameter_schema={"type": "object"},
        tags=[],
        **fields,
    )


@pytest.mark.asyncio
async def test_a_step_and_the_dry_run_use_the_same_rule() -> None:
    expected = ("caution", True)

    step = await apply_step_policy(tenant_id=_TENANT, step=_step("plainmark.widget.tune"))
    assert (step.safety_level, step.requires_approval) == expected
    assert (step.code_safety_level, step.code_requires_approval) == ("caution", True)
    policy = policy_in_force(_step("plainmark.widget.tune"), [])
    assert (policy.safety_level, policy.requires_approval) == expected

    # A step with hard_to_undo keeps its level and its mark too.
    kept = await apply_step_policy(
        tenant_id=_TENANT, step=_step("plainmark.widget.wipe", hard_to_undo="deletes")
    )
    assert (kept.safety_level, kept.requires_approval) == ("caution", True)
