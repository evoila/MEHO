# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approval card of a run lists the steps that may ask for their own approval.

A service login starts a made-up multi-step operation like a VM deploy. The
whole run waits once. Its card lists every step as "may ask", except a step
that its own stored declaration proves a plain read. The card also carries
the sentence about the later write steps. Through the real approve and resume, after the delete
step's own approval, a later write step that a standing grant covers runs
at once, and an uncovered one asks for a new approval. The delete step's own
card gets no note. The REST and MCP approval reads carry the note, and a
card stored without it has none.

The operations are made up. Their handlers are in this test file, outside
MEHO's own code, as for a connector package. All names and values are made
up.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import delete, update

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, ServicePrincipalGrant
from meho_backplane.main import app
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE
from meho_backplane.op_classes import (
    declare_credential_capable,
    declare_root_shell,
    declare_wait_when_set,
)
from meho_backplane.operations import dispatch
from meho_backplane.operations._preview import proposed_effect_for_agent
from meho_backplane.operations.card_ask_again import (
    ASK_AGAIN_KEY,
    ASK_AGAIN_NOTE,
    ASK_AGAIN_NOTE_KEY,
    with_ask_again,
)
from meho_backplane.operations.composite import composite_resume_state, enforce_subop_policy
from meho_backplane.operations.typed_register import (
    register_composite_operation,
    register_typed_operation,
)
from meho_backplane.operations.write_steps import WRITE_STEP_LEVEL
from meho_backplane.settings import get_settings
from tests import test_card_level_is_the_step_gate_level as g
from tests._grant_rows import seed_grant_row, soon
from tests._oidc_jwt_helpers import (
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests._people_behind_helpers import give_service_a_known_person
from tests.test_card_level_is_the_step_gate_level import (
    _env,
    _packs,
    _reset_state,
    stub_embedding_service,
)

#: The fixtures of the shared module, used here by name.
__all__ = ["_env", "_packs", "_reset_state", "stub_embedding_service"]

_DEPLOY = "cardpack.composite.vm_deploy"
_DELETE = "cardpack.vm.delete"
_WRITE = "cardpack.vm.configure"
_TAG = "cardpack.vm.tag"
_GRANTED = "cardpack.vm.label"
_RESIZE = "cardpack.vm.resize"
_READ = "cardpack.vm.show"
_SECRET_READ = "cardpack.vm.show_password"
_SHELL = "cardpack.vm.run_as_root"
_ZAP = "cardpack.things.zap"
_ASKS = "cardpack.things.grow"
_IMPORTED = "cardpack.vm.wipe_disk"
_NO_ROW = "cardpack.vm.rebuild"
_NESTED = "cardpack.composite.vm_patch"
_KV_READ = "cardpack.kv.read"
_USERS = "POST:/v1/users"
#: The steps the run sends, in order, the level the handler gives each, and the steps that ran.
_STEPS: list[str] = []
_LEVELS: dict[str, str] = {}
_RAN: list[str] = []


@pytest.fixture(autouse=True)
def _clear() -> None:
    _STEPS.clear()
    _LEVELS.clear()
    _RAN.clear()


async def _deploy(
    operator: Operator, target: Any, params: dict[str, Any], dispatch_child: Any
) -> Any:
    """Each step of :data:`_STEPS` through the step gate, in order.

    A run after a step's approval goes on at that step; a step after the
    first one comes after the main effect.
    """
    del params, dispatch_child
    state = composite_resume_state(_DEPLOY)
    start = int(state["at"]) if state else 0
    for at, step in enumerate(_STEPS[start:], start):
        gated = await enforce_subop_policy(
            operator=operator,
            connector_id=g._CONNECTOR,
            op_id=step,
            safety_level=_LEVELS.get(step, WRITE_STEP_LEVEL),
            requires_approval=False,
            target=target,
            params={"name": "vm-1"},
            resume_state={"at": at},
            after_main_effect=at > 0,
        )
        if gated is not None:
            return gated
        _RAN.append(step)
    return {"done": True}


async def _register(stub: AsyncMock, monkeypatch: pytest.MonkeyPatch, *steps: str) -> None:
    """The run at ``caution`` that declares *steps*, each with a stored row at ``caution``."""
    g._declare(monkeypatch, _DEPLOY, *steps)
    _STEPS.extend(steps)
    await register_composite_operation(
        product="cardpack",
        version="1.x",
        impl_id="cardpack",
        op_id=_DEPLOY,
        handler=_deploy,
        summary="Made-up deploy.",
        description="Runs its steps.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="caution",
        requires_approval=False,
        embedding_service=stub,
        **g._FACTS,
    )
    for step in steps:
        if step in (_READ, _SECRET_READ):
            await _store_read(stub, step)
        elif step not in (_IMPORTED, _NO_ROW, _NESTED, _USERS):
            await g._store_step(stub, step, "dangerous" if step == _RESIZE else "caution")


async def _store_read(stub: AsyncMock, op_id: str) -> None:
    """A stored row for a step registered as a declared read."""
    await register_typed_operation(
        product="cardpack",
        version="1.x",
        impl_id="cardpack",
        op_id=op_id,
        handler=g._write,
        summary="Made-up read.",
        description="Reads something.",
        parameter_schema={"type": "object"},
        safety_level="safe",
        requires_approval=False,
        when_to_use=None,
        embedding_service=stub,
        **{**g._FACTS, "effect": "read"},
    )


async def _stored_row(op_id: str, **values: Any) -> None:
    """Change the stored row of the step *op_id*."""
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(
            update(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id).values(**values)
        )


async def _start(target: Any = None) -> uuid.UUID:
    """A service login starts the run on *target*; the whole run waits once."""
    await give_service_a_known_person(g._TENANT, g._SERVICE)
    first = await dispatch(
        operator=g._service(), connector_id=g._CONNECTOR, op_id=_DEPLOY, target=target, params={}
    )
    assert first.status == "awaiting_approval", first.error
    return uuid.UUID(first.extras["approval_request_id"])


async def test_the_card_lists_every_write_step_as_may_ask(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    await _register(stub_embedding_service, monkeypatch, _DELETE, _WRITE)

    card = (await g._request(await _start())).proposed_effect

    assert card["card_steps"] == [[g._CONNECTOR, _DELETE], [g._CONNECTOR, _WRITE]]
    assert card[ASK_AGAIN_KEY] == [[g._CONNECTOR, _DELETE], [g._CONNECTOR, _WRITE]]
    assert card[ASK_AGAIN_NOTE_KEY] == ASK_AGAIN_NOTE


async def test_a_stored_destructive_step_that_can_run_lower_may_ask(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    await _register(stub_embedding_service, monkeypatch, _RESIZE)
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(
            update(EndpointDescriptor)
            .where(EndpointDescriptor.op_id == _RESIZE)
            .values(safety_level="destructive", requires_approval=True)
        )

    card = (await g._request(await _start())).proposed_effect

    assert card[ASK_AGAIN_KEY] == [[g._CONNECTOR, _RESIZE]]


async def test_after_the_step_s_own_approval_the_later_write_step_asks_again(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """The sentence of the card holds for a covered and an uncovered later write step."""
    _LEVELS[_GRANTED] = "caution"
    await _register(stub_embedding_service, monkeypatch, _DELETE, _GRANTED, _WRITE)
    await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=g._TENANT,
        principal_sub=g._SERVICE,
        op_id=_GRANTED,
        connector_id=g._CONNECTOR,
        expires_at=soon(),
    )
    run_id = await _start()
    await g._approve(run_id, TenantRole.TENANT_ADMIN)

    waits = await g._resume(run_id)

    assert waits.status == "awaiting_approval", waits.error
    _, own = await g._requests()
    assert own.op_id == _DELETE
    assert ASK_AGAIN_KEY not in own.proposed_effect
    assert ASK_AGAIN_NOTE_KEY not in own.proposed_effect
    await g._approve(own.id, TenantRole.TENANT_ADMIN)

    again = await g._resume(own.id)

    assert again.status == "awaiting_approval", again.error
    assert _RAN == [_DELETE, _GRANTED]
    assert [r.op_id for r in await g._requests()] == [_DEPLOY, _DELETE, _WRITE]


async def test_a_step_whose_values_can_make_it_wait_may_ask_again(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    declare_wait_when_set(_TAG, ["force"])
    await _register(stub_embedding_service, monkeypatch, _TAG, _WRITE)

    card = (await g._request(await _start())).proposed_effect

    assert card[ASK_AGAIN_KEY] == [[g._CONNECTOR, _TAG], [g._CONNECTOR, _WRITE]]
    assert card[ASK_AGAIN_NOTE_KEY] == ASK_AGAIN_NOTE


async def test_a_run_of_declared_reads_with_no_wait_sign_has_no_note(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    _LEVELS[_READ] = "safe"
    await _register(stub_embedding_service, monkeypatch, _READ)

    card = (await g._request(await _start())).proposed_effect

    assert card["card_steps"] == [[g._CONNECTOR, _READ]]
    assert ASK_AGAIN_KEY not in card
    assert ASK_AGAIN_NOTE_KEY not in card


async def test_the_rest_and_mcp_reads_carry_the_note_and_an_old_card_has_none(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    from meho_backplane.api.v1.approvals import _proposed_effect_for

    await _register(stub_embedding_service, monkeypatch, _DELETE, _WRITE)
    request = await g._request(await _start())
    person = g._person("reader-of-cards", TenantRole.TENANT_ADMIN)

    for shown in (
        _proposed_effect_for(person, request),
        _proposed_effect_for(g._service(), request),
        proposed_effect_for_agent(
            request.op_id,
            request.proposed_effect,
            params=None,
            connector_id=g._CONNECTOR,
            tenant=str(request.tenant_id),
        ),
    ):
        assert shown[ASK_AGAIN_KEY] == request.proposed_effect[ASK_AGAIN_KEY]
        assert shown[ASK_AGAIN_NOTE_KEY] == ASK_AGAIN_NOTE

    request.proposed_effect = {
        key: value
        for key, value in request.proposed_effect.items()
        if key not in (ASK_AGAIN_KEY, ASK_AGAIN_NOTE_KEY)
    }
    for shown in (
        _proposed_effect_for(person, request),
        proposed_effect_for_agent(
            request.op_id,
            request.proposed_effect,
            params=None,
            connector_id=g._CONNECTOR,
            tenant=str(request.tenant_id),
        ),
    ):
        assert ASK_AGAIN_KEY not in shown
        assert ASK_AGAIN_NOTE_KEY not in shown


async def _store_row(op_id: str, op_class: str | None, product: str) -> None:
    """A stored imported row of *op_id* on the connector of *product*, with a stored class."""
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            EndpointDescriptor(
                tenant_id=None,
                product=product,
                version="1.x",
                impl_id=product,
                op_id=op_id,
                source_kind="ingested",
                summary="Made-up step.",
                description="Reads something.",
                parameter_schema={"type": "object"},
                safety_level="caution",
                requires_approval=False,
                op_class=op_class,
                **g._FACTS,
            )
        )


async def test_the_three_review_cases_are_listed_as_may_ask(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """A covered root command, a delete only by its stored marks, and a plain approval flag."""
    declare_root_shell([_SHELL])
    await _register(stub_embedding_service, monkeypatch, _SHELL, _ZAP, _ASKS)
    await seed_grant_row(
        model=ServicePrincipalGrant,
        tenant_id=g._TENANT,
        principal_sub=g._SERVICE,
        op_id=_SHELL,
        connector_id=g._CONNECTOR,
        expires_at=soon(),
    )
    await _stored_row(_ZAP, method="DELETE", tags=["destructive"])
    await _stored_row(_ASKS, safety_level="dangerous", requires_approval=True)

    card = (await g._request(await _start())).proposed_effect

    assert card[ASK_AGAIN_KEY] == [
        [g._CONNECTOR, _SHELL],
        [g._CONNECTOR, _ZAP],
        [g._CONNECTOR, _ASKS],
    ]


async def test_a_declared_read_that_can_wait_by_its_declaration_is_listed(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """A read marked as one that can read a credential is listed; a plain read is not."""
    declare_credential_capable([_SECRET_READ])
    await _register(stub_embedding_service, monkeypatch, _SECRET_READ, _READ, _DELETE)

    card = (await g._request(await _start())).proposed_effect

    assert card[ASK_AGAIN_KEY] == [[g._CONNECTOR, _SECRET_READ], [g._CONNECTOR, _DELETE]]


async def test_an_imported_step_that_always_waits_is_listed_and_asks_in_the_run(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """An imported operation that the table rates destructive, stored lower, with no preview."""
    await _register(stub_embedding_service, monkeypatch, _IMPORTED)
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            EndpointDescriptor(
                tenant_id=None,
                product="cardpack",
                version="1.x",
                impl_id="cardpack",
                op_id=_IMPORTED,
                source_kind="ingested",
                summary="Made-up imported step.",
                description="Wipes a disk.",
                parameter_schema={"type": "object"},
                safety_level="caution",
                requires_approval=False,
                **{**g._FACTS, "cannot_be_undone": True},
            )
        )
    run_id = await _start()

    card = (await g._request(run_id)).proposed_effect
    assert card[ASK_AGAIN_KEY] == [[g._CONNECTOR, _IMPORTED]]
    await g._approve(run_id, TenantRole.TENANT_ADMIN)

    waits = await g._resume(run_id)

    assert waits.status == "awaiting_approval", waits.error
    assert [r.op_id for r in await g._requests()] == [_DEPLOY, _IMPORTED]
    assert _RAN == []


async def test_a_step_with_no_stored_row_and_a_step_that_is_a_run_are_listed(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """A nested multi-step operation is listed, and so are its own steps."""
    g._declare(monkeypatch, _NESTED, _WRITE)
    await _register(stub_embedding_service, monkeypatch, _NO_ROW, _NESTED)
    await g._store_step(stub_embedding_service, _WRITE, "caution")

    card = (await g._request(await _start())).proposed_effect

    assert card[ASK_AGAIN_KEY] == [
        [g._CONNECTOR, _NO_ROW],
        [g._CONNECTOR, _NESTED],
        [g._CONNECTOR, _WRITE],
    ]


async def test_a_note_the_caller_brings_is_dropped() -> None:
    brought = {
        "op_id": "cardpack.vm.show",
        ASK_AGAIN_KEY: [["cardpack-1.x", "cardpack.vm.delete"]],
        ASK_AGAIN_NOTE_KEY: "made up",
    }

    async with get_sessionmaker()() as session:
        for note in (True, False):
            effect = await with_ask_again(
                session, g._TENANT, brought, "cardpack.vm.show", "cardpack-1.x", note=note
            )
            assert effect == {"op_id": "cardpack.vm.show"}


async def test_a_read_with_the_vault_read_declaration_is_listed(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """A run whose only step reads a secret, declared as the Vault secret read is."""
    await _register(stub_embedding_service, monkeypatch, _KV_READ)
    await register_typed_operation(
        product="cardpack",
        version="1.x",
        impl_id="cardpack",
        op_id=_KV_READ,
        handler=g._write,
        summary="Made-up secret read.",
        description="Reads a secret.",
        parameter_schema={"type": "object"},
        safety_level="dangerous",
        requires_approval=True,
        when_to_use=None,
        embedding_service=stub_embedding_service,
        **{**g._FACTS, "effect": "read", "credential": "read"},
    )

    card = (await g._request(await _start())).proposed_effect

    assert card[ASK_AGAIN_KEY] == [[g._CONNECTOR, _KV_READ]]
    assert card[ASK_AGAIN_NOTE_KEY] == ASK_AGAIN_NOTE


async def test_one_step_on_two_connectors_gives_two_entries(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """Only the first connector stores the step as a credential write; both entries are listed."""
    await _register(stub_embedding_service, monkeypatch, _USERS)
    g._declare(monkeypatch, _DEPLOY, _USERS, connector=g._OTHER_CONNECTOR)
    await _store_row(_USERS, "credential_write", "cardpack")
    await _store_row(_USERS, None, "sidepack")

    card = (await g._request(await _start())).proposed_effect

    assert card[ASK_AGAIN_KEY] == [[g._CONNECTOR, _USERS], [g._OTHER_CONNECTOR, _USERS]]


@pytest.mark.parametrize(
    "stored",
    [None, {"credential": "read"}, {"requires_approval": True}],
    ids=["no-stored-row", "credential-not-none", "approval-flag"],
)
async def test_a_declared_read_that_its_stored_row_does_not_prove_plain_is_listed(
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
    stored: dict[str, Any] | None,
) -> None:
    await _register(stub_embedding_service, monkeypatch, _READ)
    if stored is None:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                delete(EndpointDescriptor).where(EndpointDescriptor.op_id == _READ)
            )
    else:
        await _stored_row(_READ, **stored)

    card = (await g._request(await _start())).proposed_effect

    assert card[ASK_AGAIN_KEY] == [[g._CONNECTOR, _READ]]


def test_the_rest_route_and_the_mcp_tool_give_both_keys(
    monkeypatch: pytest.MonkeyPatch, stub_embedding_service: AsyncMock
) -> None:
    """A person's signed login reads the card through the real REST route and MCP tool."""
    monkeypatch.setenv("BACKPLANE_URL", "https://meho.test")
    get_settings.cache_clear()
    clear_jwks_cache()
    asyncio.run(_register(stub_embedding_service, monkeypatch, _DELETE, _WRITE))
    request_id = asyncio.run(_start())
    stored = asyncio.run(g._request(request_id)).proposed_effect
    key = make_rsa_keypair("kid-card")
    login = {"sub": "reader-of-cards", "tenant_id": str(g._TENANT), "tenant_role": "tenant_admin"}
    rest_login = mint_token(key, **login)
    mcp_login = mint_token(key, audience="https://meho.test/mcp", scopes=[MCP_ADMIN_SCOPE], **login)
    call = {"name": "meho_approvals_get", "arguments": {"approval_request_id": str(request_id)}}
    client = TestClient(app)
    with respx.mock as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        rest = client.get(
            f"/api/v1/approvals/{request_id}", headers={"Authorization": f"Bearer {rest_login}"}
        )
        mcp = client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call},
            headers={"Authorization": f"Bearer {mcp_login}"},
        ).json()
    clear_jwks_cache()

    assert rest.status_code == 200, rest.text
    result = mcp["result"]
    got = result.get("structuredContent") or json.loads(result["content"][0]["text"])
    for card in (rest.json()["proposed_effect"], got["proposed_effect"]):
        assert card[ASK_AGAIN_KEY] == stored[ASK_AGAIN_KEY]
        assert card[ASK_AGAIN_NOTE_KEY] == ASK_AGAIN_NOTE
