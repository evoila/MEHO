# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``limits`` part and the reserved keys through ``/api/v1/policy`` and ``policy.apply``.

* A stored ``limits`` part is in the export, the preview of that export is
  "No change.", and an approved import without it removes it.
* The run after the approval stores a file with ``limits``.
* The five refused keys, in any form, are refused with one sentence;
  ``risk_levels`` gets the sentence of
  :mod:`meho_backplane.policy.risk_levels` instead.
* A file that holds the key ``limits`` is refused whatever its value, where
  ``limits`` is not allowed; nothing waits.

Drives the production ``meho_backplane.main:app``. DB is the autouse
per-test SQLite + ``alembic upgrade head``.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.policy.apply import (
    POLICY_APPLY_OP_ID,
    register_policy_apply_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, TenantPolicy
from meho_backplane.main import app
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.operations.typed_register import register_typed_operation
from meho_backplane.policy.agent_rules import AGENTS_IN_INSTALL_FILE
from meho_backplane.policy.document import file_sha256
from meho_backplane.policy.limits import personal_agent_limit
from meho_backplane.policy.risk_levels import RISK_LEVELS_NOT_IN_THIS_VERSION
from meho_backplane.policy.service import apply_policy, build_plan
from meho_backplane.policy.validate import check_document
from meho_backplane.settings import get_settings

from ._oidc_jwt_helpers import (
    DEFAULT_TENANT_ID,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._targets_helpers import (
    _empty_connector_registry,  # noqa: F401
    _isolated_jwks_cache,  # noqa: F401
    _settings_env,  # noqa: F401
)
from ._vault_fakes import install_fake_vault

_TENANT = uuid.UUID(DEFAULT_TENANT_ID)

_FILE_P = "policy: v1\nclassifications:\n  - {match: {connector: limapi-1.x}, category: network}\n"
_FILE_L = _FILE_P + "limits: {personal_agent_up_to: dangerous}\n"
_FILE_P2 = _FILE_P + "  - {match: {op: limapi.*}, category: network}\n"

_TENANT_SENTENCE = (
    "`limits` belongs to the install's policy file. Only a platform admin sets the "
    "outer limit; a tenant's file stays inside it."
)


#: The answer to ``risk_levels: {example-name: example-value-7}``.
_RISK_LEVELS_NOT_A_LIST = (
    f"Line 2: `risk_levels` is not the list of risk-level edits. {RISK_LEVELS_NOT_IN_THIS_VERSION}"
)


def _not_read(key: str) -> str:
    return f"This version of MEHO does not read `{key}` in a policy file; remove it."


@pytest.fixture
def no_fresh_sign_in(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("APPROVAL_SIGN_IN_LEVEL", "observe")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    install_fake_vault(monkeypatch)
    yield TestClient(app)


@pytest.fixture
def embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.25] * 384
    service.encode.return_value = [[0.25] * 384]
    service.dimension = 384
    return service


async def _handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {}


async def _setup(embedding: AsyncMock) -> None:
    await register_policy_apply_operation(embedding_service=embedding)
    await register_typed_operation(
        product="limapi",
        version="1.x",
        impl_id="limapi",
        op_id="limapi.vm.list",
        handler=_handler,
        summary="Fixture operation.",
        description="Fixture operation.",
        parameter_schema={"type": "object", "properties": {}},
        group_key="compute",
        when_to_use="Fixture group.",
        embedding_service=embedding,
    )


def _token(key: Any, *, platform_admin: bool = False) -> str:
    return mint_token(
        key,
        sub="admin-a",
        tenant_id=str(_TENANT),
        tenant_role=TenantRole.TENANT_ADMIN.value,
        platform_admin=platform_admin,
    )


def _post(client: TestClient, path: str, token: str, content: str, **params: str) -> Any:
    return client.post(
        f"/api/v1/policy/{path}",
        params=params,
        content=content.encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/yaml"},
    )


def _admin(sub: str, *, web: bool) -> Operator:
    return Operator(
        sub=sub,
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
        platform_admin=True,
        raw_jwt="header.payload.signature",
        web_session=web,
        acr="1",
        auth_time=int(time.time()),
    )


async def _stored_install() -> dict[str, Any] | None:
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(select(TenantPolicy).where(TenantPolicy.tenant_id.is_(None)))
        ).scalar_one_or_none()
    return None if row is None else row.document


async def _requests() -> list[ApprovalRequest]:
    async with get_sessionmaker()() as session:
        return list((await session.execute(select(ApprovalRequest))).scalars())


async def _approve(request_id: uuid.UUID) -> Any:
    approver = _admin("admin-b", web=True)
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=approver)
        await session.commit()
    return await resume_dispatch_after_approval(operator=approver, request=request)


async def _store(content: str) -> None:
    async with get_sessionmaker()() as session, session.begin():
        plan = await build_plan(
            session, scope="install", tenant_id=None, content=content.encode(), custom_policy=True
        )
        await apply_policy(
            session,
            scope="install",
            tenant_id=None,
            content=content.encode(),
            expected_sha256=file_sha256(content.encode()),
            based_on=plan.based_on,
            imported_by="fixture",
            approved_by="fixture",
            custom_policy=True,
        )


# ---------------------------------------------------------------------------
# A stored ``limits`` part
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_fresh_sign_in")
async def test_a_stored_limit_is_exported_and_an_import_without_it_removes_it(
    client: TestClient, embedding: AsyncMock
) -> None:
    await _setup(embedding)
    await _store(_FILE_L)
    key = make_rsa_keypair("kid-lim-stored")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        token = _token(key, platform_admin=True)
        exported = client.get(
            "/api/v1/policy/export",
            params={"scope": "install"},
            headers={"Authorization": f"Bearer {token}"},
        )
        again = _post(client, "import", token, exported.text, scope="install", preview="true")
        same = _post(client, "import", token, _FILE_P, scope="install", preview="true")
        changed = _post(client, "import", token, _FILE_P2, scope="install")
    assert exported.status_code == 200
    assert "limits:\n  personal_agent_up_to: dangerous\n" in exported.text
    assert "limapi-1.x" in exported.text
    assert again.json()["no_change"] is True, again.text
    assert same.json()["no_change"] is False, same.text
    assert same.json()["diff"]["limits"]["removed"] == [
        {"key": "personal_agent_up_to", "value": "dangerous"}
    ]
    assert changed.status_code == 202, changed.text

    result = await _approve(uuid.UUID(changed.json()["approval_request_id"]))
    assert result.status == "ok", result
    assert result.result["summary"]["limits_removed"] == 1
    stored = await _stored_install()
    assert stored is not None
    assert "limits" not in stored
    assert {"match": {"op": "limapi.*"}, "category": "network"} in stored["classifications"]
    assert personal_agent_limit(stored, custom_policy=True) == "safe"


# ---------------------------------------------------------------------------
# The approved run stores a file with ``limits``
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_fresh_sign_in")
async def test_the_approved_run_stores_limits(embedding: AsyncMock) -> None:
    await _setup(embedding)
    async with get_sessionmaker()() as session:
        plan = await build_plan(session, scope="install", tenant_id=None, content=_FILE_P.encode())
    result = await dispatch(
        operator=_admin("admin-a", web=False),
        connector_id="policy-registry-1.x",
        op_id=POLICY_APPLY_OP_ID,
        target=None,
        params={
            "scope": "install",
            "file": _FILE_L,
            "file_sha256": file_sha256(_FILE_L.encode()),
            "based_on": plan.based_on,
        },
    )
    assert result.status == "awaiting_approval", result
    (request,) = await _requests()

    run = await _approve(request.id)
    assert run.status == "ok", run
    stored = await _stored_install()
    assert stored is not None
    assert stored["limits"] == {"personal_agent_up_to": "dangerous"}


# ---------------------------------------------------------------------------
# The five refused keys
# ---------------------------------------------------------------------------

_FIVE = ["approvers", "role_bindings", "risk_levels", "custom_roles", "baseline"]
_FORMS = ["{example-name: example-value-7}", "[example-value-7]", "example-value-7", "null"]


@pytest.mark.parametrize("scope", ["tenant", "install"])
def test_each_refused_key_in_each_form_is_one_sentence(client: TestClient, scope: str) -> None:
    key = make_rsa_keypair(f"kid-lim-six-{scope}")
    answers = 0
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        token = _token(key, platform_admin=scope == "install")
        for name in _FIVE:
            for form in _FORMS:
                content = f"policy: v1\n{name}: {form}\n"
                for path, extra in (("validate", {}), ("import", {"preview": "true"})):
                    resp = _post(client, path, token, content, scope=scope, **extra)
                    assert resp.status_code == 200, resp.text
                    assert resp.json()["ok"] is False
                    (mistake,) = resp.json()["mistakes"]
                    if name == "risk_levels":
                        # The import reads this part to compare it (policy/risk_levels.py).
                        assert mistake != _not_read(name)
                        assert "`risk_levels" in mistake
                    else:
                        assert mistake == _not_read(name)
                    assert "example-value-7" not in resp.text
                    answers += 1
    assert answers == 5 * 4 * 2


# ---------------------------------------------------------------------------
# A tenant's key ``limits`` is refused whatever its value
# ---------------------------------------------------------------------------

_EMPTY_FORMS = ["limits: {}", "limits: null", "limits:", "limits: {personal_agent_up_to: null}"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_fresh_sign_in")
@pytest.mark.parametrize(("scope", "sentence"), [("tenant", _TENANT_SENTENCE)])
async def test_an_empty_limits_part_of_a_tenant_is_refused_and_nothing_waits(
    client: TestClient, embedding: AsyncMock, scope: str, sentence: str
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair(f"kid-lim-empty-{scope}")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        token = _token(key, platform_admin=scope == "install")
        for form in _EMPTY_FORMS:
            content = f"policy: v1\nclassifications: []\n{form}\n"
            for path, extra in (("validate", {}), ("import", {"preview": "true"})):
                resp = _post(client, path, token, content, scope=scope, **extra)
                assert resp.status_code == 200, resp.text
                assert resp.json()["ok"] is False
                assert resp.json()["mistakes"] == [sentence], form
            resp = _post(client, "import", token, content, scope=scope)
            assert resp.status_code == 422, resp.text
            assert resp.json()["ok"] is False
            assert resp.json()["mistakes"] == [sentence], form
    assert await _requests() == []
    assert await _stored_install() is None


@pytest.mark.asyncio
@pytest.mark.usefixtures("no_fresh_sign_in")
@pytest.mark.parametrize("scope", ["tenant", "install"])
@pytest.mark.parametrize(
    ("form", "sentence"),
    [
        ("limits: []", "`limits` must be a mapping of named keys."),
        ("limits: true", "`limits` must be a mapping of named keys."),
        ("limits: {personal_agent_up_to: 7}", "`limits.personal_agent_up_to` must be text."),
    ],
)
async def test_a_limits_part_of_the_wrong_type_is_refused(
    client: TestClient, embedding: AsyncMock, scope: str, form: str, sentence: str
) -> None:
    await _setup(embedding)
    key = make_rsa_keypair(f"kid-lim-type-{scope}")
    content = f"policy: v1\n{form}\n"
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        token = _token(key, platform_admin=scope == "install")
        for path, extra in (("validate", {}), ("import", {"preview": "true"})):
            resp = _post(client, path, token, content, scope=scope, **extra)
            assert resp.json()["ok"] is False
            assert resp.json()["mistakes"] == [sentence]
        resp = _post(client, "import", token, content, scope=scope)
    assert resp.status_code == 422, resp.text
    assert resp.json()["mistakes"] == [sentence]
    assert await _requests() == []


# ---------------------------------------------------------------------------
# The five refused keys are one sentence each; ``limits`` is accepted
# ---------------------------------------------------------------------------

_SEVEN_FILES = {
    "limits": "limits: {personal_agent_up_to: caution}",
    "agents": "agents: [example-value-7]",
    **{name: f"{name}: {{example-name: example-value-7}}" for name in _FIVE},
}


def test_the_five_keys_are_refused_and_limits_is_accepted(client: TestClient) -> None:
    key = make_rsa_keypair("kid-lim-seven")
    with respx.mock as r:
        mock_discovery_and_jwks(r, public_jwks(key))
        install = _token(key, platform_admin=True)
        for name, line in _SEVEN_FILES.items():
            content = f"policy: v1\n{line}\n"
            for path, extra in (("validate", {}), ("import", {"preview": "true"})):
                resp = _post(client, path, install, content, scope="install", **extra)
                if name == "limits":
                    assert resp.json()["ok"] is True, resp.text
                    assert resp.json()["mistakes"] == []
                elif name == "agents":
                    assert resp.json()["mistakes"] == [AGENTS_IN_INSTALL_FILE]
                elif name == "risk_levels":
                    assert resp.json()["mistakes"] == [_RISK_LEVELS_NOT_A_LIST]
                else:
                    assert resp.json()["mistakes"] == [_not_read(name)]
        tenant = _post(client, "validate", _token(key), f"policy: v1\n{_SEVEN_FILES['limits']}\n")
    assert tenant.json()["mistakes"] == [_TENANT_SENTENCE]


@pytest.mark.asyncio
async def test_the_install_file_holds_limits() -> None:
    async with get_sessionmaker()() as session:
        for name in _FIVE:
            plan = await build_plan(
                session,
                scope="install",
                tenant_id=None,
                content=f"policy: v1\n{_SEVEN_FILES[name]}\n".encode(),
                custom_policy=True,
            )
            # The import reads `risk_levels` (policy/risk_levels.py).
            expected = _RISK_LEVELS_NOT_A_LIST if name == "risk_levels" else _not_read(name)
            assert plan.mistakes == [expected]
        content = f"policy: v1\n{_SEVEN_FILES['limits']}\n".encode()
        plan = await build_plan(
            session, scope="install", tenant_id=None, content=content, custom_policy=True
        )
    assert plan.mistakes == []
    document = plan.document
    assert document is not None
    assert check_document(document, scope="install", install_document=document, ops=[]) == []
