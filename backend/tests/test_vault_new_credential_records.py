# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Where the new credential of a Vault mint op ends up.

* ``vault.token.create`` refuses every call before Vault is asked, and the
  refusal names ``vault.token.create_and_store``. No approval request is made.
* ``vault.auth.approle.generate_secret_id`` writes the new SecretID to the
  Vault KV place in ``store.vault_kv`` and answers with the place, a
  fingerprint and the length. The SecretID is in none of these: the answer
  (also the answer of the approve call), the audit row (``payload`` and
  ``raw_payload``), the approval request and its stored result
  (``resume_result``), and the run record of an async approve
  (``operation_run.result``). An agent gets the same answer as a person.
  Without ``store.vault_kv`` the call is refused before Vault is asked.
  When the Vault write fails, MEHO destroys the new SecretID.
* The approval card of ``vault.auth.approle.generate_secret_id`` shows the
  role, the AppRole mount, the CIDR lists and ``metadata`` the call sets
  (secret-looking keys hidden) and the KV place, the same place the
  approved call writes to.

Vault is faked in-process (``tests/_vault_fakes.py``).
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import hvac.exceptions
import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.schemas import OperationResult
from meho_backplane.connectors.vault import (
    register_vault_identity_token_operations,
    register_vault_typed_operations,
)
from meho_backplane.connectors.vault.ops_auth_approle_secret_id import (
    _generate_secret_id_preview,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, OperationRun
from meho_backplane.operations import dispatch
from meho_backplane.operations._preview import PreviewContext
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.operation_run_service import OperationRunService
from meho_backplane.settings import get_settings

from ._agent_grants import give_read_everything
from ._vault_fakes import _FakeClient, install_fake_client

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-00000000c7ed")
_TOKEN_OP = "vault.token.create"
_SECRET_ID_OP = "vault.auth.approle.generate_secret_id"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
async def _registered() -> AsyncIterator[None]:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_vault_typed_operations(embedding_service=embedding)
    await register_vault_identity_token_operations(embedding_service=embedding)
    yield


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> _FakeClient:
    return install_fake_client(monkeypatch)


def _operator(sub: str, tenant_id: uuid.UUID = _TENANT_ID) -> Operator:
    # The person who approves is a MEHO-SA-Operator: only that group or an
    # admin may approve another person's high-risk change (#3328).
    return Operator(
        sub=sub,
        name=None,
        email=None,
        raw_jwt="fake.jwt.value",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        self_approver=sub == "approver",
    )


_KV_PATH = f"tenants/{_TENANT_ID}/ci/approle"
_SECRET_ID_PARAMS: dict[str, Any] = {
    "role_name": "ci",
    "store": {"vault_kv": {"path": _KV_PATH, "field": "sid"}},
}


async def _audit_blob() -> str:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    return json.dumps([[row.payload, row.raw_payload] for row in rows], default=str)


async def _approval_blob() -> str:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(ApprovalRequest))).scalars().all()
    return json.dumps(
        [{c.key: getattr(r, c.key) for c in ApprovalRequest.__mapper__.column_attrs} for r in rows],
        default=str,
    )


async def _approval_count() -> int:
    async with get_sessionmaker()() as session:
        return len((await session.execute(select(ApprovalRequest))).scalars().all())


async def _park_and_approve(op_id: str, params: dict[str, Any]) -> ApprovalRequest:
    parked = await dispatch(
        operator=_operator("requester"),
        connector_id="vault-1.x",
        op_id=op_id,
        target=None,
        params=params,
    )
    assert parked.status == "awaiting_approval", parked
    request_id = uuid.UUID(parked.extras["approval_request_id"])
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=_operator("approver"))
        await session.commit()
    return request


def _assert_stored_answer(result: dict[str, Any], secret: str) -> None:
    assert result["status"] == "stored"
    assert result["stored_to"]["path"] == _KV_PATH
    assert result["stored_to"]["field"] == "sid"
    assert result["length"] == len(secret)
    assert len(result["value_fingerprint"]) == 64
    assert "secret_id" not in result


@pytest.mark.parametrize("approved", [False, True])
async def test_token_create_is_refused_before_vault_is_asked(
    fake: _FakeClient, _registered: None, approved: bool
) -> None:
    result = await dispatch(
        operator=_operator("requester"),
        connector_id="vault-1.x",
        op_id=_TOKEN_OP,
        target=None,
        params={"policies": ["default"], "ttl": "1h"},
        _approved=approved,
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "invalid_params"
    assert "vault.token.create_and_store" in json.dumps(result.extras["validation_errors"])
    assert fake.auth.token.create_calls == []
    assert await _approval_count() == 0


async def test_a_secret_id_call_without_a_place_is_refused_before_vault_is_asked(
    fake: _FakeClient, _registered: None
) -> None:
    result = await dispatch(
        operator=_operator("requester"),
        connector_id="vault-1.x",
        op_id=_SECRET_ID_OP,
        target=None,
        params={"role_name": "ci"},
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "invalid_params"
    (problem,) = result.extras["validation_errors"]
    assert problem["path"] == "store.vault_kv.path"
    assert "store.vault_kv.path" in problem["remediation"]
    assert fake.auth.approle.generate_secret_id_calls == []
    assert await _approval_count() == 0


async def test_a_secret_id_call_with_a_bad_mount_is_refused_before_it_waits(
    fake: _FakeClient, _registered: None
) -> None:
    """The path check of the role and the mount still runs next to the place check."""
    result = await dispatch(
        operator=_operator("requester"),
        connector_id="vault-1.x",
        op_id=_SECRET_ID_OP,
        target=None,
        params={**_SECRET_ID_PARAMS, "mount": "team/ /approle"},
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "invalid_params"
    (problem,) = result.extras["validation_errors"]
    assert problem["path"] == "mount"
    assert fake.auth.approle.generate_secret_id_calls == []
    assert await _approval_count() == 0


async def test_an_approved_secret_id_is_stored_in_vault_and_kept_nowhere_else(
    fake: _FakeClient, _registered: None
) -> None:
    """The approve answer, the request, the run record and the audit rows hold no SecretID."""
    fake.auth.approle.secret_id = "fake-secret-id-new"
    request = await _park_and_approve(_SECRET_ID_OP, _SECRET_ID_PARAMS)

    answer: OperationResult = await resume_dispatch_after_approval(
        operator=_operator("approver"), request=request, params=None
    )

    assert answer.status == "ok", answer
    _assert_stored_answer(answer.result, "fake-secret-id-new")
    assert fake.secrets.kv.v2.patch_calls[0]["secret"] == {"sid": "fake-secret-id-new"}
    assert "fake-secret-id-new" not in json.dumps(answer.model_dump(mode="json"))
    assert "fake-secret-id-new" not in await _approval_blob()
    assert "fake-secret-id-new" not in await _audit_blob()


async def test_an_async_approved_secret_id_keeps_no_secret_id_in_the_run(
    fake: _FakeClient, _registered: None
) -> None:
    fake.auth.approle.secret_id = "fake-secret-id-run"
    request = await _park_and_approve(_SECRET_ID_OP, _SECRET_ID_PARAMS)
    service = OperationRunService()

    run_id = await service.submit_approval_resume(_operator("approver"), request, params=None)
    await service._store[run_id].task

    async with get_sessionmaker()() as session:
        run = await session.get(OperationRun, run_id)
        assert run is not None
        run_result = run.result
    assert isinstance(run_result, dict)
    assert run_result["status"] == "ok", run_result
    _assert_stored_answer(run_result["result"], "fake-secret-id-run")
    assert "fake-secret-id-run" not in json.dumps(run_result)
    assert "fake-secret-id-run" not in await _approval_blob()
    assert "fake-secret-id-run" not in await _audit_blob()


async def test_an_agent_gets_the_same_secret_id_answer_as_a_person(
    fake: _FakeClient, _registered: None
) -> None:
    fake.auth.approle.secret_id = "fake-secret-id-agent"
    agent = Operator(
        sub="agent-caller",
        name=None,
        email=None,
        raw_jwt="fake.jwt.value",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id="agent-client",
    )
    await give_read_everything(_TENANT_ID, agent.sub)
    answers = []
    for caller in (agent, _operator("requester")):
        result = await dispatch(
            operator=caller,
            connector_id="vault-1.x",
            op_id=_SECRET_ID_OP,
            target=None,
            params=_SECRET_ID_PARAMS,
            _approved=True,
        )
        assert result.status == "ok", result.error
        answers.append(result.result)

    agent_answer, person_answer = answers
    _assert_stored_answer(agent_answer, "fake-secret-id-agent")
    assert {k: v for k, v in agent_answer.items() if k != "stored_to"} == {
        k: v for k, v in person_answer.items() if k != "stored_to"
    }
    assert "fake-secret-id-agent" not in json.dumps(answers)


@pytest.mark.parametrize("destroy_fails", [False, True])
async def test_a_failed_vault_write_destroys_the_new_secret_id(
    fake: _FakeClient, _registered: None, destroy_fails: bool
) -> None:
    fake.auth.approle.secret_id = "fake-secret-id-lost"
    fake.secrets.kv.v2.patch_exc = hvac.exceptions.Forbidden("denied")
    if destroy_fails:
        fake.auth.approle.destroy_exc = hvac.exceptions.Forbidden("denied")

    result = await dispatch(
        operator=_operator("requester"),
        connector_id="vault-1.x",
        op_id=_SECRET_ID_OP,
        target=None,
        params=_SECRET_ID_PARAMS,
        _approved=True,
    )

    assert result.status == "error"
    assert fake.auth.approle.destroy_calls == [
        {
            "role_name": "ci",
            "secret_id_accessor": "fake-secret-id-accessor",
            "mount_point": "approle",
        }
    ]
    text = json.dumps(result.model_dump(mode="json"))
    assert ("could NOT destroy" in text) is destroy_fails
    assert "fake-secret-id-lost" not in text
    assert "fake-secret-id-lost" not in await _audit_blob()


async def _parked_card(
    params: dict[str, Any], tenant_id: uuid.UUID = _TENANT_ID
) -> ApprovalRequest:
    parked = await dispatch(
        operator=_operator("requester", tenant_id),
        connector_id="vault-1.x",
        op_id=_SECRET_ID_OP,
        target=None,
        params=params,
    )
    assert parked.status == "awaiting_approval", parked
    async with get_sessionmaker()() as session:
        request = await session.get(
            ApprovalRequest, uuid.UUID(parked.extras["approval_request_id"])
        )
    assert request is not None
    return request


async def test_the_approval_card_shows_the_role_the_cidrs_and_the_kv_place(
    fake: _FakeClient, _registered: None
) -> None:
    params = {
        **_SECRET_ID_PARAMS,
        "mount": "approle-ci",
        "cidr_list": ["10.0.0.0/24"],
        "token_bound_cidrs": ["10.0.0.5/32", "10.0.0.6/32"],
        "metadata": {"team": "build"},
    }

    request = await _parked_card(params)

    assert dict(request.proposed_effect)["preview"] == {
        "resource": "approle_secret_id",
        "mount": "approle-ci",
        "role_name": "ci",
        "cidr_list": ["10.0.0.0/24"],
        "token_bound_cidrs": ["10.0.0.5/32", "10.0.0.6/32"],
        "metadata": {"team": "build"},
        "stored_to": {"kind": "vault_kv", "mount": "secret", "path": _KV_PATH, "field": "sid"},
    }
    # Waiting for approval makes no SecretID.
    assert fake.auth.approle.generate_secret_id_calls == []


async def test_the_approved_call_writes_to_the_place_on_the_card(
    fake: _FakeClient, _registered: None
) -> None:
    fake.auth.approle.secret_id = "fake-secret-id-card"
    request = await _park_and_approve(_SECRET_ID_OP, _SECRET_ID_PARAMS)
    card = dict(request.proposed_effect)["preview"]

    answer = await resume_dispatch_after_approval(
        operator=_operator("approver"), request=request, params=None
    )

    assert answer.status == "ok", answer
    stored_to = {k: v for k, v in answer.result["stored_to"].items() if k != "version"}
    assert stored_to == card["stored_to"]
    assert "fake-secret-id-card" not in json.dumps(card)


async def test_the_card_shows_the_defaults_and_no_cidrs_the_call_does_not_set(
    fake: _FakeClient, _registered: None
) -> None:
    request = await _parked_card({"role_name": "ci", "store": {"vault_kv": {"path": _KV_PATH}}})

    assert dict(request.proposed_effect)["preview"] == {
        "resource": "approle_secret_id",
        "mount": "approle",
        "role_name": "ci",
        "stored_to": {
            "kind": "vault_kv",
            "mount": "secret",
            "path": _KV_PATH,
            "field": "secret_id",
        },
    }


async def test_each_tenant_sees_only_its_own_kv_place_on_its_card(
    fake: _FakeClient, _registered: None
) -> None:
    other_tenant = uuid.UUID("00000000-0000-0000-0000-00000000c7ee")
    other_path = f"tenants/{other_tenant}/ci/approle"

    first = await _parked_card(_SECRET_ID_PARAMS)
    second = await _parked_card(
        {"role_name": "ci", "store": {"vault_kv": {"path": other_path}}}, other_tenant
    )

    assert first.tenant_id == _TENANT_ID
    assert second.tenant_id == other_tenant
    assert dict(first.proposed_effect)["preview"]["stored_to"]["path"] == _KV_PATH
    assert dict(second.proposed_effect)["preview"]["stored_to"]["path"] == other_path
    assert _KV_PATH not in json.dumps(dict(second.proposed_effect))


async def test_the_card_hides_a_secret_looking_metadata_value(
    fake: _FakeClient, _registered: None
) -> None:
    made_up = "made-up-metadata-secret-7f3a"
    params = {**_SECRET_ID_PARAMS, "metadata": {"team": "build", "api_token": made_up}}

    request = await _parked_card(params)

    card = dict(request.proposed_effect)["preview"]
    assert card["metadata"]["team"] == "build"
    assert card["metadata"]["api_token"] != made_up
    assert made_up not in json.dumps(dict(request.proposed_effect))


async def test_the_card_hides_a_bearer_token_under_a_plain_metadata_key(
    fake: _FakeClient, _registered: None
) -> None:
    made_up = "madeupbearertoken7f3a9c2e5d1b"
    params = {**_SECRET_ID_PARAMS, "metadata": {"team": "build", "note": f"Bearer {made_up}"}}

    request = await _parked_card(params)

    card = dict(request.proposed_effect)["preview"]
    assert card["metadata"]["team"] == "build"
    assert made_up not in json.dumps(dict(request.proposed_effect))


async def test_the_card_names_the_mount_the_call_uses_when_it_has_slashes(
    fake: _FakeClient, _registered: None
) -> None:
    fake.auth.approle.secret_id = "fake-secret-id-slashes"
    request = await _park_and_approve(_SECRET_ID_OP, {**_SECRET_ID_PARAMS, "mount": "/approle-ci/"})
    card = dict(request.proposed_effect)["preview"]

    answer = await resume_dispatch_after_approval(
        operator=_operator("approver"), request=request, params=None
    )

    assert answer.status == "ok", answer
    assert card["mount"] == "approle-ci"
    assert answer.result["mount"] == card["mount"]
    assert fake.auth.approle.generate_secret_id_calls[-1]["mount_point"] == card["mount"]


@pytest.mark.parametrize(
    "params",
    [
        pytest.param({}, id="empty"),
        pytest.param({"role_name": "ci", "cidr_list": "10.0.0.0/24"}, id="cidr-not-a-list"),
        pytest.param({"role_name": "ci", "store": None}, id="store-null"),
        pytest.param({"role_name": "ci", "store": {"vault_kv": {"path": ""}}}, id="empty-path"),
        pytest.param({"role_name": "ci", "mount": "   ", "metadata": "team"}, id="blank-mount"),
        pytest.param({"role_name": "ci", "mount": None, "metadata": None}, id="mount-null"),
    ],
)
async def test_the_card_skips_what_the_call_does_not_set_well(params: dict[str, Any]) -> None:
    """The params check refuses these calls before they wait; the card still does not crash."""
    ctx = PreviewContext(
        descriptor=None,  # type: ignore[arg-type]
        connector_instance=None,
        operator=_operator("requester"),
        target=None,
        params=params,
    )

    card = await _generate_secret_id_preview(ctx)

    assert card is not None
    assert "stored_to" not in card
    assert "cidr_list" not in card
    assert "metadata" not in card
    assert card["mount"] == "approle"


async def test_the_card_takes_the_default_kv_mount_and_field_for_blank_values() -> None:
    ctx = PreviewContext(
        descriptor=None,  # type: ignore[arg-type]
        connector_instance=None,
        operator=_operator("requester"),
        target=None,
        params={
            "role_name": "ci",
            "store": {"vault_kv": {"mount": "  ", "path": _KV_PATH, "field": " "}},
        },
    )

    card = await _generate_secret_id_preview(ctx)

    assert card is not None
    assert card["stored_to"] == {
        "kind": "vault_kv",
        "mount": "secret",
        "path": _KV_PATH,
        "field": "secret_id",
    }
