# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``own_approval`` of ``POST /api/v1/policy/explain`` says what the approve does.

For each caller and each risk level: explain through the real route, then
the real call, then the real approve of that request by the same login,
once with a click in the web console and once with a token. The approve must do
what the part said: accepted, or refused with the same reason. For these
operations the part is never ``null``.

Drives the production ``meho_backplane.main:app``. DB is the autouse
per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
import structlog
from fastapi.testclient import TestClient

from meho_backplane.auth.delegation import ACTOR_SUB_KEY
from meho_backplane.auth.operator import PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import TenantPolicy
from meho_backplane.main import app
from meho_backplane.operations._preview import (
    _PREVIEW_BUILDERS,
    PreviewContext,
    register_preview_builder,
)
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.approval_queue import ApprovePolicy, NonHumanApprovalError
from meho_backplane.operations.approval_rights import approve_right
from meho_backplane.operations.caller_address import CALLER_ADDRESS_MARKER
from meho_backplane.operations.grant_approval import register_rights_change_op
from meho_backplane.operations.role_floors import READER_CHANGE_SENTENCE
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.policy.explain import CallQuestion, explain_call
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import make_rsa_keypair, mock_discovery_and_jwks, public_jwks
from ._own_approval_cases import (
    ADMIN_TOKEN,
    AGENT,
    ALL_CALLERS,
    CONNECTOR,
    NOT_A_PERSON,
    OPERATOR_TOKEN,
    OPERATOR_WEB,
    OPS,
    SAFE_MARKED,
    SERVICE,
    TENANT,
    Caller,
    Row,
    agrees,
    approve,
    embedding_service,
    isolate_registries,
    op,
    park,
    register,
    register_levels,
    row_of,
    stored,
    table,
)
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)
from ._vault_fakes import install_fake_vault


@pytest.fixture(autouse=True)
def _fresh_settings() -> Iterator[None]:
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    install_fake_vault(monkeypatch)
    yield TestClient(app)


@pytest.fixture
def embedding() -> AsyncMock:
    return embedding_service()


async def _blast_radius(ctx: PreviewContext) -> dict[str, Any]:
    """A destructive call waits only with this block on its preview."""
    return {
        "blast_radius": {
            "object": {"kind": "vm", "id": "vm-1"},
            "children": [],
            "irreversibility": "permanent",
        }
    }


@pytest.fixture(autouse=True)
def _builders() -> Iterator[None]:
    saved = dict(_PREVIEW_BUILDERS)
    register_preview_builder(op("destructive"), _blast_radius)
    yield
    _PREVIEW_BUILDERS.clear()
    _PREVIEW_BUILDERS.update(saved)


async def _rows(
    client: TestClient, key: Any, callers: tuple[Caller, ...], ops: tuple[str, ...]
) -> list[Row]:
    return [await row_of(client, key, caller, op_id) for caller in callers for op_id in ops]


@pytest.mark.asyncio
async def test_own_approval_says_what_the_approve_does(
    client: TestClient,
    embedding: AsyncMock,
) -> None:
    await register_levels(embedding)
    key = make_rsa_keypair("kid-ownappr")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        rows = await _rows(client, key, ALL_CALLERS, tuple(op(name) for name in OPS))
    print(f"\n{table(rows)}")
    assert [line for row in rows for line in agrees(row)] == []
    by = {(row.caller.name, row.op_id): row.own for row in rows}
    # A call that runs at once has no part.
    assert by[(OPERATOR_WEB.name, op("caution"))] is None
    # The approve rule: an Operator approves their own caution and dangerous call,
    # on both ways.
    for name in ("caution", "dangerous", SAFE_MARKED):
        own = by[(OPERATOR_TOKEN.name, op(name))]
        assert own is not None and own["web"] and own["token"], name
    # An Operator never approves destructive, also their own.
    own = by[(OPERATOR_TOKEN.name, op("destructive"))]
    assert own is not None and not own["web"] and not own["token"]
    # An Admin approves their own change at every level.
    admin = by[(ADMIN_TOKEN.name, op("destructive"))]
    assert admin is not None and admin["web"] and admin["token"]


@pytest.mark.asyncio
@pytest.mark.parametrize("caller", [AGENT, SERVICE], ids=["agent", "service"])
async def test_a_machine_login_reads_the_refusal_of_the_approve(
    client: TestClient,
    embedding: AsyncMock,
    caller: Caller,
) -> None:
    """The approve refuses a machine login; the part says the text of the approve sign."""
    await register_levels(embedding)
    key = make_rsa_keypair("kid-ownappr-machine")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        rows = await _rows(client, key, (caller,), tuple(op(name) for name in OPS))
    assert [row.op_id for row in rows if row.answer == "run"] == [op("safe")]
    for row in rows:
        if row.answer == "run":
            assert row.own is None
            continue
        assert row.answer == "wait" and row.own is not None and row.request_id is not None
        request = await stored(row.request_id)
        for way, web in (("web", True), ("token", False)):
            done = row.done[way]
            assert type(done.error) is NonHumanApprovalError, (row.where, way, done)
            assert str(done.error) == (
                f"principal {caller.sub!r} of kind {caller.kind.value!r} may not decide an "
                "approval request — approval is a human decision (v0.1-spec §7; "
                "rule floor:agent_never_approves)"
            )
            sign = approve_right(caller.operator(web=web), request, policy=ApprovePolicy())
            assert sign.may_approve is False
            assert row.own[way] is False, (row.where, way)
            assert row.own[f"{way}_reason"] == sign.message == NOT_A_PERSON, (row.where, way)


@pytest.mark.asyncio
async def test_a_change_of_rights_for_every_call_says_what_the_approve_does(
    client: TestClient,
    embedding: AsyncMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only an admin approves it, and only with a click in the web console."""
    isolate_registries(monkeypatch)
    ops = ("demo.rights.caution", "demo.rights.dangerous")
    for op_id in ops:
        register_rights_change_op(op_id)
        await register(embedding, op_id, op_id.rsplit(".", 1)[1])
    key = make_rsa_keypair("kid-ownappr-rights")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        rows = await _rows(client, key, ALL_CALLERS, ops)
    print(f"\n{table(rows)}")
    assert len(rows) == 16
    assert [line for row in rows for line in agrees(row)] == []
    by = {(row.caller.name, row.op_id): row.own for row in rows}
    admin, operator = by[(ADMIN_TOKEN.name, ops[1])], by[(OPERATOR_TOKEN.name, ops[1])]
    assert admin is not None and admin["web"] and not admin["token"]
    assert operator is not None and not operator["web"] and not operator["token"]


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["caution", "dangerous", SAFE_MARKED])
@pytest.mark.parametrize("person", [OPERATOR_TOKEN, ADMIN_TOKEN], ids=["operator", "admin"])
async def test_a_hosted_run_reads_what_the_approve_does(
    embedding: AsyncMock,
    name: str,
    person: Caller,
) -> None:
    """A person's login in a hosted agent run: the part says what the approve does."""
    await register_levels(embedding)
    with structlog.contextvars.bound_contextvars(**{ACTOR_SUB_KEY: "agent:hosted"}):
        answer = await explain_call(
            CallQuestion(asker=person.operator(), me=True, connector_id="demo-1.x", op_id=op(name))
        )
        assert answer.answer == "wait", answer
        request_id = await park(person, op(name))
    own = answer.own_approval
    assert own is not None
    for way, web in (("web", True), ("token", False)):
        done = await approve(person, request_id, web=web)
        assert getattr(own, way) is done.accepted, (way, own)
        assert getattr(own, f"{way}_reason") == done.reason or done.accepted, (way, own)
    # The approve rule: an Operator and an Admin approve their own caution and
    # dangerous call (the plain-marked safe change counts as dangerous).
    assert own.web is own.token is True, own


@pytest.mark.asyncio
@pytest.mark.parametrize("person", [OPERATOR_TOKEN, ADMIN_TOKEN], ids=["operator", "admin"])
async def test_the_preview_of_a_waiting_call_names_no_approver(
    embedding: AsyncMock,
    person: Caller,
) -> None:
    """The preview reason of a waiting call is plain and true for every caller.

    The admin and the Operator may approve the own call. The reason
    promises no second person and holds no internal code, so it is true
    for both.
    """
    await register_levels(embedding)
    preview = await preview_dispatch(
        operator=person.operator(),
        connector_id=CONNECTOR,
        op_id=op(SAFE_MARKED),
        target=None,
        params={},
    )
    assert preview["policy_verdict"] == "needs-approval", preview
    reason = preview["policy_reason"]
    assert "rule model:" in reason
    assert "second person" not in reason
    assert re.search(r"#\d|G\d+(\.\d+)*-T\d|requires_approval", reason) is None
    request_id = await park(person, op(SAFE_MARKED))
    for web in (True, False):
        done = await approve(person, request_id, web=web)
        assert done.accepted is True, (web, done.reason)


@pytest.mark.asyncio
@pytest.mark.parametrize("approver", [False, True])
async def test_a_reader_asks_for_a_change_and_reads_the_refusal(
    client: TestClient, embedding: AsyncMock, approver: bool
) -> None:
    """Explain gives a Reader the call's answer: a change is refused, also for an approver."""
    await register_levels(embedding)
    reader = Caller(
        "Reader", "reader-a", PrincipalKind.USER, TenantRole.READ_ONLY, approver=approver
    )
    key = make_rsa_keypair(f"kid-ownappr-reader-{approver}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        resp = reader.post(client, key, op("caution"))
    assert resp.status_code == 200, resp.text
    assert resp.json()["answer"] == "deny", resp.text
    assert READER_CHANGE_SENTENCE in resp.json()["today"]["reason"], resp.text


async def _no_op(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    return {}


async def _store_stricter_dangerous() -> None:
    """The tenant's policy file asks for an Admin at ``dangerous``."""
    parsed = parse_policy_file(b"policy: v1\napprovals:\n  levels:\n    dangerous: Admin\n")
    model = parsed.model
    assert model is not None, parsed.mistakes
    async with get_sessionmaker()() as session, session.begin():
        session.add(TenantPolicy(tenant_id=TENANT, document=document_of(model), set_by_sub="a"))


@pytest.mark.asyncio
async def test_the_part_asks_the_approve_rule_at_the_level_in_force(
    client: TestClient, embedding: AsyncMock
) -> None:
    """A ``caution`` operation that leaves out a fact and takes an address waits at ``dangerous``.

    With a stored entry that asks for an Admin at ``dangerous``, the approve
    refuses an Operator. The part says the same, with the same reason: it
    asks at the level in force of the call, not at the row's own level.
    """
    marked = op("caution-with-address")
    await register_typed_operation(
        product="demo",
        version="1.x",
        impl_id="demo",
        op_id=marked,
        handler=_no_op,
        summary="Fixture operation.",
        description="Fixture operation that sends a request to an address the caller gives.",
        parameter_schema={
            "type": "object",
            "properties": {"url": {"type": "string", CALLER_ADDRESS_MARKER: True}},
        },
        group_key="compute",
        when_to_use="Fixture group.",
        safety_level="caution",
        embedding_service=embedding,
    )
    await _store_stricter_dangerous()
    key = make_rsa_keypair("kid-ownappr-level-in-force")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        operator, admin = await _rows(client, key, (OPERATOR_TOKEN, ADMIN_TOKEN), (marked,))

    assert operator.request_id is not None
    card = (await stored(operator.request_id)).proposed_effect
    assert (card["safety_level"], card["registered_level"]) == ("dangerous", "caution")
    assert agrees(operator) == []
    assert agrees(admin) == []
    assert operator.own is not None
    assert (operator.own["web"], operator.own["token"]) == (False, False)
    assert "approve:stricter_level" in operator.own["web_reason"]
    assert "dangerous" in operator.own["web_reason"]
    assert admin.own is not None
    assert (admin.own["web"], admin.own["token"]) == (True, True)


@pytest.mark.asyncio
async def test_the_check_finds_a_part_that_differs_from_the_approve(
    client: TestClient, embedding: AsyncMock
) -> None:
    """When the part gives another answer than the approve, the comparison above fails.

    Both answers are real. The part comes from a call made with no stored
    policy: an Operator may approve their own ``dangerous`` call. The approve
    comes from the same call after the tenant stored an entry that asks for
    an Admin at ``dangerous``: the approve rule refuses the Operator.
    """
    await register_levels(embedding)
    key = make_rsa_keypair("kid-ownappr-differs")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        (before,) = await _rows(client, key, (OPERATOR_TOKEN,), (op("dangerous"),))
        await _store_stricter_dangerous()
        (after,) = await _rows(client, key, (OPERATOR_TOKEN,), (op("dangerous"),))
    assert agrees(before) == []
    assert agrees(after) == []
    assert before.own is not None and before.own["web"]
    assert not after.done["web"].accepted
    mixed = replace(after, own=before.own)
    assert any("Operator, token / demo.vm.dangerous: web" in line for line in agrees(mixed))
