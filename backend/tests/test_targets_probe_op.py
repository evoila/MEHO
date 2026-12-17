# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the ``targets.probe`` typed op on ``targets-registry-1.x``.

* **Registration** -- ``safe``, no approval, in the ``registry`` group.
* **Success** -- an agent calls the op; the target row then holds the
  detected product and version, and the result shows them.
* **Same code as REST** -- the op and ``POST /api/v1/targets/{name}/probe``
  store the same fingerprint.
* **Unreachable system** -- a connector that reports ``reachable=False`` is
  stored as such; a connector that raises gives an error and keeps the
  last stored fingerprint.
* **Unknown target, other tenant** -- both give an error and store nothing.
* **Role** -- a ``read_only`` login is refused, as on the REST route.
* **Policy on the named target** -- a deny grant for the target stops the
  probe before the system is contacted; another target is still probed.
* **A call that waits for approval** -- an agent with a ``needs-approval``
  grant parks the call; the approved run by a second person probes and
  stores. A deny for the target refuses the call before it waits, and a
  deny made while the request waits stops the approved run.
* **No extras** -- the connector's ``extras`` never reach the result.
* **Audit** -- every call writes a row with op id ``targets.probe``.
* **Why a probe failed** -- with ``TARGETS_PROBE_REASON`` off, the answer,
  the response schema and the text for the agent are those of v0.49.0;
  with it on, the answer holds ``reason``. The stored result holds it in
  both cases.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
import respx
import structlog.testing
from fastapi.testclient import TestClient
from sqlalchemy import select

from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.connectors.targets.ops import TARGETS_REGISTRY_CONNECTOR_ID
from meho_backplane.connectors.targets.probe import (
    TARGETS_PROBE_OP_ID,
    register_targets_probe_operation,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AgentPermission,
    ApprovalRequest,
    AuditLog,
    EndpointDescriptor,
    PermissionVerdict,
)
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.settings import get_settings

from ._agent_grants import give_read_everything
from ._log_marker import SYSTEM_TEXT, marker_check, system_text_error
from ._oidc_jwt_helpers import AUDIENCE as _AUDIENCE
from ._oidc_jwt_helpers import (
    DEFAULT_TENANT_ID,
    make_rsa_keypair,
    mock_discovery_and_jwks,
    public_jwks,
)
from ._oidc_jwt_helpers import ISSUER as _ISSUER
from ._targets_helpers import _build_app, _insert_target, _operator_token

_TENANT_ID = uuid.UUID(DEFAULT_TENANT_ID)
_PRODUCT = "probeop"
_MADE_UP_SECRET = "made-up-secret-value-1234"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", _ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", _AUDIENCE)
    monkeypatch.setenv("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("KEYCLOAK_JWT_LEEWAY_SECONDS", "30")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.delenv("TARGETS_PROBE_REASON", raising=False)
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()
    yield
    get_settings.cache_clear()
    clear_jwks_cache()
    reset_dispatcher_caches()


@pytest_asyncio.fixture(autouse=True)
async def _registered_op(_settings_env: None) -> AsyncIterator[None]:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_targets_probe_operation(embedding_service=service)
    yield


def _fingerprint(*, reachable: bool = True) -> FingerprintResult:
    return FingerprintResult(
        vendor="example-vendor",
        product=_PRODUCT,
        version="2.4.1" if reachable else None,
        build="b77" if reachable else None,
        reachable=reachable,
        probed_at=datetime(2026, 11, 2, 12, 0, tzinfo=UTC),
        probe_method="version-endpoint",
        extras={"session_token": _MADE_UP_SECRET},
    )


def _use_connector(answer: FingerprintResult | Exception) -> list[str]:
    """Register a fake connector for ``_PRODUCT`` whose fingerprint gives *answer*.

    Returns the list of target names the fake connector was asked about.
    """
    asked: list[str] = []

    class _FakeConnector(Connector):
        product = _PRODUCT

        async def probe(self, target: Any) -> ProbeResult:
            raise NotImplementedError

        async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
            asked.append(str(target.name))
            if isinstance(answer, Exception):
                raise answer
            return answer

        async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
            raise NotImplementedError

    register_connector_v2(
        product=_PRODUCT, version="2.0", impl_id=f"{_PRODUCT}-rest", cls=_FakeConnector
    )
    return asked


def _operator(
    sub: str = "agent-1",
    *,
    kind: PrincipalKind = PrincipalKind.AGENT,
    tenant_id: uuid.UUID = _TENANT_ID,
    role: TenantRole = TenantRole.OPERATOR,
    web_session: bool = False,
) -> Operator:
    return Operator(
        web_session=web_session,
        sub=sub,
        name=None,
        email=None,
        raw_jwt="fixture-jwt-not-real",
        tenant_id=tenant_id,
        tenant_role=role,
        principal_kind=kind,
    )


async def _seed(
    name: str, *, tenant_id: uuid.UUID = _TENANT_ID, fingerprint: dict[str, Any] | None = None
) -> TargetORM:
    return await _insert_target(
        tenant_id=tenant_id,
        name=name,
        product=_PRODUCT,
        host="203.0.113.7",
        fingerprint=fingerprint,
    )


async def _stored_fingerprint(target_id: uuid.UUID) -> dict[str, Any] | None:
    async with get_sessionmaker()() as session:
        row = await session.get(TargetORM, target_id)
    assert row is not None
    return row.fingerprint


def _person() -> Operator:
    """A person in the web console: a ``caution`` probe runs at once (release 0.50)."""
    return _operator("person-1", kind=PrincipalKind.USER, web_session=True)


async def _probe(name: str, operator: Operator | None = None) -> dict[str, Any]:
    return await call_operation(
        operator or _person(),
        {
            "connector_id": TARGETS_REGISTRY_CONNECTOR_ID,
            "op_id": TARGETS_PROBE_OP_ID,
            "params": {"name": name},
        },
    )


async def _audit_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        rows = (await session.execute(select(AuditLog))).scalars().all()
    return [row for row in rows if (row.payload or {}).get("op_id") == TARGETS_PROBE_OP_ID]


def _error_text(result: dict[str, Any]) -> str:
    return str(result.get("extras", {}).get("exception_message"))


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


async def test_registered_as_a_caution_op() -> None:
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == TARGETS_PROBE_OP_ID)
            )
        ).scalar_one()
    assert row.source_kind == "typed"
    assert (row.product, row.version, row.impl_id) == ("targets", "1.x", "targets-registry")
    assert row.safety_level == "caution"
    assert row.requires_approval is True
    assert "extras" not in row.response_schema["properties"]


# ---------------------------------------------------------------------------
# Success
# ---------------------------------------------------------------------------


async def test_an_agent_probes_a_target_and_the_version_is_stored() -> None:
    _use_connector(_fingerprint())
    row = await _seed("new-system")

    result = await _probe("new-system")

    assert result["status"] == "ok", result
    assert result["result"] == {
        "target_id": str(row.id),
        "name": "new-system",
        "vendor": "example-vendor",
        "product": _PRODUCT,
        "version": "2.4.1",
        "build": "b77",
        "edition": None,
        "reachable": True,
        "probed_at": "2026-11-02T12:00:00Z",
        "probe_method": "version-endpoint",
    }
    stored = await _stored_fingerprint(row.id)
    assert stored is not None
    assert (stored["product"], stored["version"]) == (_PRODUCT, "2.4.1")
    assert await _audit_rows()


#: SHA-256 of the sorted JSON of what v0.49.0 registers for ``targets.probe``.
_V0_49_RESPONSE_SCHEMA = "5635174552da83fb555f8f6fe158bee51b901a2b05025b55c8829301d85feaba"
_V0_49_LLM_INSTRUCTIONS = "17bef3678818cb684b5351c653e7f1cfc38e899a6cb97fcf2d123618e00e27b3"
_V0_49_DESCRIPTION = "b727528ceb9d0dbdbcbcdc6ccfa8c4d6b8ee7d251c00cfd899ee48d16fb73c91"


def _sha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


async def _descriptor() -> EndpointDescriptor:
    async with get_sessionmaker()() as session:
        return (
            await session.execute(
                select(EndpointDescriptor).where(EndpointDescriptor.op_id == TARGETS_PROBE_OP_ID)
            )
        ).scalar_one()


async def test_with_the_switch_off_the_agent_reads_what_v0_49_gave() -> None:
    row = await _descriptor()
    assert _sha(row.response_schema) == _V0_49_RESPONSE_SCHEMA
    assert _sha(row.llm_instructions) == _V0_49_LLM_INSTRUCTIONS
    assert _sha(row.description) == _V0_49_DESCRIPTION


@pytest.mark.parametrize("switch", [False, True])
async def test_a_failed_probe_stores_its_reason_and_returns_it_only_with_the_switch(
    monkeypatch: pytest.MonkeyPatch, switch: bool
) -> None:
    monkeypatch.setenv("TARGETS_PROBE_REASON", "true" if switch else "false")
    get_settings.cache_clear()
    await _registered_op_again()
    down = _fingerprint(reachable=False).model_copy(
        update={"version": None, "build": None, "reason": "name_unresolved", "refusal": "fixed"}
    )
    _use_connector(down)
    row = await _seed("no-address")

    result = await _probe("no-address")

    assert result["status"] == "ok", result
    assert result["result"]["reachable"] is False
    stored = await _stored_fingerprint(row.id)
    assert stored is not None
    assert stored["reason"] == "name_unresolved"
    descriptor = await _descriptor()
    if switch:
        assert result["result"]["reason"] == "name_unresolved"
        assert "reason" in descriptor.response_schema["required"]
        assert "access_denied" in descriptor.llm_instructions["next_step"]
    else:
        assert "reason" not in result["result"]
        assert _sha(descriptor.response_schema) == _V0_49_RESPONSE_SCHEMA
        assert _sha(descriptor.llm_instructions) == _V0_49_LLM_INSTRUCTIONS


async def _registered_op_again() -> None:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    await register_targets_probe_operation(embedding_service=service)


async def test_the_target_is_found_by_id_too() -> None:
    _use_connector(_fingerprint())
    row = await _seed("by-id")
    result = await _probe(str(row.id))
    assert result["status"] == "ok", result
    assert result["result"]["name"] == "by-id"


async def test_connector_extras_never_reach_the_result() -> None:
    _use_connector(_fingerprint())
    await _seed("with-extras")
    result = await _probe("with-extras")
    assert result["status"] == "ok", result
    assert _MADE_UP_SECRET not in str(result)


def _rest_probe(name: str) -> int:
    key = make_rsa_keypair("kid-probe")
    client = TestClient(_build_app())
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            f"/api/v1/targets/{name}/probe",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )
    return response.status_code


async def test_op_and_rest_store_the_same_fingerprint() -> None:
    _use_connector(_fingerprint())
    rest_row = await _seed("rest-side")
    op_row = await _seed("op-side")

    assert _rest_probe("rest-side") == 200
    result = await _probe("op-side")

    assert result["status"] == "ok", result
    assert await _stored_fingerprint(rest_row.id) == await _stored_fingerprint(op_row.id)


# ---------------------------------------------------------------------------
# Unreachable system
# ---------------------------------------------------------------------------


async def test_an_unreachable_system_is_stored_as_unreachable() -> None:
    _use_connector(_fingerprint(reachable=False))
    row = await _seed("offline")

    result = await _probe("offline")

    assert result["status"] == "ok", result
    assert result["result"]["reachable"] is False
    assert result["result"]["version"] is None
    stored = await _stored_fingerprint(row.id)
    assert stored is not None
    assert stored["reachable"] is False


@pytest.mark.parametrize("switch", [False, True])
async def test_an_error_of_the_target_is_answered_as_released_and_stored_only_with_the_switch(
    monkeypatch: pytest.MonkeyPatch, switch: bool
) -> None:
    """Switch off: v0.49.0's error, and the stored result stays. On: stored and returned."""
    monkeypatch.setenv("TARGETS_PROBE_REASON", "true" if switch else "false")
    last = _fingerprint().model_dump(mode="json")
    _use_connector(ConnectionError("connection refused"))
    row = await _seed("refuses", fingerprint=last)

    result = await _probe("refuses")

    stored = await _stored_fingerprint(row.id)
    if switch:
        assert stored is not None
        assert (stored["reachable"], stored["reason"]) == (False, "connect_failed")
        assert stored["extras"] == {"error": "ConnectionError: connect_failed"}
    else:
        assert stored == last
    if switch:
        assert result["status"] == "ok", result
        assert (result["result"]["reachable"], result["result"]["reason"]) == (
            False,
            "connect_failed",
        )
        assert "connection refused" not in str(result)
    else:
        # The answer of v0.49.0 for a connector that raises.
        assert result["status"] == "error", result
        assert "fingerprint_failed" in _error_text(result)
        assert "connection refused" in _error_text(result)
    assert await _audit_rows()


@pytest.mark.parametrize("switch", [False, True])
async def test_an_error_of_the_target_logs_no_system_text(
    monkeypatch: pytest.MonkeyPatch, switch: bool
) -> None:
    """``targets.probe``: the system's text of an error is in no log record, in both states."""
    monkeypatch.setenv("TARGETS_PROBE_REASON", "true" if switch else "false")
    _use_connector(system_text_error())
    await _seed("text-system")

    with marker_check(SYSTEM_TEXT) as hits:
        result = await _probe("text-system")

    assert result["status"] == ("ok" if switch else "error"), result
    # With the switch off the answer is v0.49.0's error; this test is about the log.
    assert not hits, [hit[:40] for hit in hits]


def _registry_kinds() -> dict[str, type[Connector]]:
    """One connector class per kind of the core registry."""
    from meho_backplane.connectors import registry

    registry._eager_import_connectors()
    kinds: dict[str, type[Connector]] = {}
    for (product, _version, _impl), cls in sorted(registry.all_connectors_v2().items()):
        if product and cls not in kinds.values():
            kinds.setdefault(product, cls)
    return kinds


@pytest.mark.parametrize("product", sorted(_registry_kinds()))
async def test_with_the_switch_off_every_kind_that_raises_gets_the_released_answer(
    monkeypatch: pytest.MonkeyPatch, product: str
) -> None:
    """Every kind of the registry: a fingerprint that raises gives v0.49.0's answer."""
    cls = _registry_kinds()[product]

    async def _raises(self: Any, target: Any, operator: Any = None) -> FingerprintResult:
        raise ConnectionError("made-up connection failure")

    monkeypatch.setattr(cls, "fingerprint", _raises)
    name = f"raises-{product}"
    row = await _insert_target(tenant_id=_TENANT_ID, name=name, product=product, host="203.0.113.7")

    result = await _probe(name)

    assert result["status"] == "error", result
    assert "fingerprint_failed" in _error_text(result)
    assert "made-up connection failure" in _error_text(result)
    # Nothing stored, as on v0.49.0 (the row held no result before).
    assert await _stored_fingerprint(row.id) is None


@pytest.mark.parametrize("error_class", ["missing", "refused", "vault", "credentials"])
async def test_an_error_of_meho_s_own_secret_path_keeps_the_answer_and_the_stored_result(
    error_class: str,
) -> None:
    """MEHO's own secret path is not a fact about the target: as on v0.49.0."""
    from meho_backplane.auth.vault import VaultClientError
    from meho_backplane.connectors._shared.credential_backend import CredentialsReadError

    errors: dict[str, Exception] = {
        "missing": _secret_error("missing", name="own-path", ref="tenants/x/own-path"),
        "refused": _secret_error("refused", name="own-path", ref="tenants/x/own-path"),
        "vault": VaultClientError("the store refused the login"),
        "credentials": CredentialsReadError("the store failed"),
    }
    last = _fingerprint().model_dump(mode="json")
    _use_connector(errors[error_class])
    row = await _seed("own-path", fingerprint=last)

    result = await _probe("own-path")

    assert result["status"] == "error", result
    if error_class in ("vault", "credentials"):
        assert "fingerprint_failed" in _error_text(result)
    else:
        assert result["extras"]["error_code"] in (
            "target_secret_not_found",
            "connector_vault_forbidden",
        )
    assert await _stored_fingerprint(row.id) == last


# ---------------------------------------------------------------------------
# A target secret MEHO cannot read
# ---------------------------------------------------------------------------


def _secret_error(kind: str, *, name: str, ref: str) -> Exception:
    """The error the shared credential loader raises for *kind* on the target's own ref."""
    import hvac.exceptions

    from meho_backplane.connectors._shared.vault_creds import (
        TargetSecretForbiddenError,
        TargetSecretNotFoundError,
    )

    url = f"https://vault.test/v1/secret/data/{ref}"
    if kind == "missing":
        err: Exception = TargetSecretNotFoundError(target_name=name, secret_ref=ref)
        err.__cause__ = hvac.exceptions.InvalidPath(None, method="GET", url=url)
    else:
        err = TargetSecretForbiddenError(target_name=name, secret_ref=ref)
        err.__cause__ = hvac.exceptions.Forbidden("permission denied", method="GET", url=url)
    return err


_SECRET_ERROR_CODES = {"missing": "target_secret_not_found", "refused": "connector_vault_forbidden"}


@pytest.mark.parametrize("kind", ["missing", "refused"])
async def test_op_answers_an_unreadable_secret_with_its_error_code(kind: str) -> None:
    ref = f"tenants/{_TENANT_ID}/no-secret"
    last = _fingerprint().model_dump(mode="json")
    _use_connector(_secret_error(kind, name="no-secret", ref=ref))
    row = await _seed("no-secret", fingerprint=last)

    result = await _probe("no-secret")

    assert result["status"] == "error", result
    extras = result["extras"]
    assert extras["error_code"] == _SECRET_ERROR_CODES[kind]
    assert extras["secret_ref"] == ref
    assert extras["secret_ref_derived"] is True
    assert "default path MEHO builds from the target name" in result["error"]
    assert "--secret-ref <path>" in result["error"]
    assert "vault.test" not in str(result)
    assert "Vault said:" not in str(result)
    assert "exception_message" not in extras
    assert await _stored_fingerprint(row.id) == last


@pytest.mark.parametrize("kind", ["missing", "refused"])
async def test_rest_answers_an_unreadable_secret_with_a_422(kind: str) -> None:
    ref = "tenants/shared/other"
    _use_connector(_secret_error(kind, name="rest-no-secret", ref=ref))
    row = await _seed("rest-no-secret")

    key = make_rsa_keypair("kid-probe")
    client = TestClient(_build_app())
    with respx.mock as mock_router, structlog.testing.capture_logs() as logs:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        response = client.post(
            "/api/v1/targets/rest-no-secret/probe",
            headers={"Authorization": f"Bearer {_operator_token(key)}"},
        )

    assert response.status_code == 422, response.text
    events = [e for e in logs if e["event"] == "target_probe_secret_unreadable"]
    assert len(events) == 1, logs
    assert events[0]["target_name"] == "rest-no-secret"
    assert events[0]["error_code"] == _SECRET_ERROR_CODES[kind]
    assert events[0]["secret_ref"] == ref
    assert "vault.test" not in str(events[0])
    detail = response.json()["detail"]
    assert detail["error"] == _SECRET_ERROR_CODES[kind]
    assert detail["target"] == "rest-no-secret"
    assert detail["secret_ref"] == ref
    assert detail["secret_ref_derived"] is False
    assert ref in detail["message"]
    assert "vault.test" not in response.text
    assert "Vault said:" not in response.text
    assert "fingerprint_failed" not in response.text
    assert await _stored_fingerprint(row.id) is None


async def test_a_product_without_a_connector_is_an_error() -> None:
    row = await _insert_target(
        tenant_id=_TENANT_ID, name="no-connector", product="noconnectorproduct", host="203.0.113.8"
    )
    result = await _probe("no-connector")
    assert result["status"] == "error", result
    assert await _stored_fingerprint(row.id) is None


# ---------------------------------------------------------------------------
# Unknown target and other tenant
# ---------------------------------------------------------------------------


async def test_an_unknown_target_is_an_error() -> None:
    _use_connector(_fingerprint())
    result = await _probe("no-such-target")
    assert result["status"] == "error", result
    assert result["extras"]["error_code"] == "no_target"


@pytest.mark.parametrize("by", ["name", "id"])
async def test_a_target_of_another_tenant_is_refused(by: str) -> None:
    _use_connector(_fingerprint())
    row = await _seed("elsewhere", tenant_id=uuid.uuid4())

    result = await _probe("elsewhere" if by == "name" else str(row.id))

    assert result["status"] == "error", result
    assert result["extras"]["error_code"] == "no_target"
    assert result["extras"]["matches"] == []
    assert await _stored_fingerprint(row.id) is None


# ---------------------------------------------------------------------------
# Role
# ---------------------------------------------------------------------------


async def test_a_read_only_login_is_refused() -> None:
    """A Reader may not ask for a probe: MEHO refuses it before any approval."""
    _use_connector(_fingerprint())
    row = await _seed("read-only-asks")
    read_only = _operator(role=TenantRole.READ_ONLY)

    asked = await _probe("read-only-asks", read_only)
    assert asked["status"] != "ok", asked

    run = await dispatch(
        operator=read_only,
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_PROBE_OP_ID,
        target=None,
        params={"name": "read-only-asks"},
        _approved=True,
    )
    # A probe is a change (``caution``), so a Reader may not even ask for it.
    assert run.status == "denied", run
    assert "Reader" in str(run.error)
    assert await _stored_fingerprint(row.id) is None


@pytest.mark.parametrize("role", [TenantRole.OPERATOR, TenantRole.TENANT_ADMIN])
async def test_operator_and_tenant_admin_may_probe(role: TenantRole) -> None:
    _use_connector(_fingerprint())
    await _seed(f"role-{role.value}")
    result = await _probe(
        f"role-{role.value}",
        _operator("person-1", kind=PrincipalKind.USER, role=role, web_session=True),
    )
    assert result["status"] == "ok", result


# ---------------------------------------------------------------------------
# Policy on the named target
# ---------------------------------------------------------------------------


async def _grant(agent_sub: str, verdict: PermissionVerdict, target_scope: str) -> None:
    async with get_sessionmaker()() as session:
        session.add(
            AgentPermission(
                tenant_id=_TENANT_ID,
                principal_sub=agent_sub,
                op_pattern=TARGETS_PROBE_OP_ID,
                target_scope=target_scope,
                verdict=verdict,
                created_by_sub="op-admin",
            )
        )
        await session.commit()


async def _approved_probe(name: str, agent: Operator) -> dict[str, Any]:
    """The run of an approved probe of *agent*: an agent's ``caution`` call waits first."""
    run = await dispatch(
        operator=agent,
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_PROBE_OP_ID,
        target=None,
        params={"name": name},
        _approved=True,
    )
    return {"status": run.status, "extras": dict(run.extras)}


async def _deny_on_target(agent_sub: str, target_id: uuid.UUID) -> None:
    await _grant(agent_sub, PermissionVerdict.DENY, str(target_id))


@pytest.mark.parametrize("by", ["name", "id"])
async def test_a_deny_grant_for_the_target_stops_the_probe(by: str) -> None:
    """The dispatcher checks an agent's deny grant on the found target, also in an approved run."""
    asked = _use_connector(_fingerprint())
    denied = await _seed("denied-system")
    other = await _seed("other-system")
    agent = _operator("agent-denied")
    # An agent needs a grant for the probe itself. The deny row of one target still wins there.
    await give_read_everything(_TENANT_ID, agent.sub)
    await _deny_on_target(agent.sub, denied.id)

    result = await _approved_probe("denied-system" if by == "name" else str(denied.id), agent)

    assert result["status"] == "denied", result
    # The answer names the rule that refused, not a general code.
    assert result["extras"]["reason_code"] == "agent_grant_denied", result
    assert await _stored_fingerprint(denied.id) is None
    assert asked == []

    allowed = await _approved_probe("other-system", agent)
    assert allowed["status"] == "ok", allowed
    assert asked == ["other-system"]
    assert await _stored_fingerprint(other.id) is not None


# ---------------------------------------------------------------------------
# A call that waits for approval
# ---------------------------------------------------------------------------


def _reviewer() -> Operator:
    return _operator("op-reviewer", kind=PrincipalKind.USER)


async def _park(agent: Operator, name: str) -> ApprovalRequest:
    """Dispatch as *agent*, whose grant makes the call wait for approval."""
    parked = await dispatch(
        operator=agent,
        connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
        op_id=TARGETS_PROBE_OP_ID,
        target=None,
        params={"name": name},
    )
    assert parked.status == "awaiting_approval", parked
    async with get_sessionmaker()() as session:
        return await session.get_one(
            ApprovalRequest, uuid.UUID(parked.extras["approval_request_id"])
        )


async def _approve_and_run(request_id: uuid.UUID) -> OperationResult:
    """Approve as a second person and run the request, as the REST approve routes do."""
    async with get_sessionmaker()() as session:
        request = await approve_request(session, request_id, operator=_reviewer())
        await session.commit()
    result: OperationResult = await resume_dispatch_after_approval(
        operator=_reviewer(), request=request, params=None
    )
    return result


async def test_an_approved_probe_runs_and_stores_the_version() -> None:
    asked = _use_connector(_fingerprint())
    row = await _seed("waits-for-approval")
    agent = _operator("agent-asks")
    await _grant(agent.sub, PermissionVerdict.NEEDS_APPROVAL, "*")

    request = await _park(agent, "waits-for-approval")

    assert asked == []
    assert await _stored_fingerprint(row.id) is None
    # The request records the target the name names.
    assert request.target_id == row.id

    result = await _approve_and_run(request.id)

    assert result.status == "ok", result
    assert result.result["version"] == "2.4.1"
    assert asked == ["waits-for-approval"]
    stored = await _stored_fingerprint(row.id)
    assert stored is not None
    assert stored["version"] == "2.4.1"


@pytest.mark.parametrize("deny_when", ["before the park", "while the request waits"])
async def test_a_target_deny_still_stops_the_approved_probe(deny_when: str) -> None:
    """The requester's policy on the target counts: before the wait, and in the approved run."""
    asked = _use_connector(_fingerprint())
    row = await _seed("denied-later")
    agent = _operator("agent-denied-later")
    await _grant(agent.sub, PermissionVerdict.NEEDS_APPROVAL, "*")
    if deny_when == "before the park":
        await _deny_on_target(agent.sub, row.id)
        refused = await dispatch(
            operator=agent,
            connector_id=TARGETS_REGISTRY_CONNECTOR_ID,
            op_id=TARGETS_PROBE_OP_ID,
            target=None,
            params={"name": "denied-later"},
        )
        assert refused.status == "denied", refused
        async with get_sessionmaker()() as session:
            assert (await session.execute(select(ApprovalRequest))).first() is None
    else:
        request = await _park(agent, "denied-later")
        await _deny_on_target(agent.sub, row.id)

        result = await _approve_and_run(request.id)

        assert result.status == "denied", result
        assert "did not run" in str(result.error)
    assert asked == []
    assert await _stored_fingerprint(row.id) is None


@pytest.mark.parametrize("surface", ["rest", "op"])
async def test_a_failed_store_read_in_a_probe_shows_no_store_text(
    surface: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hvac.exceptions

    store_words = "marker-store-words"
    password = "made-up-" + "pass-4411"
    token = "hvs." + "MADEUP" * 5
    failure = hvac.exceptions.InternalServerError(
        f"{store_words} password={password} token {token}",
        method="GET",
        url="https://vault.test/v1/secret/data/tenants/t/app",
        json={"request_id": "req-1"},
    )
    # The probe reads the store for the secret field map before the connector runs.
    monkeypatch.setattr(
        "meho_backplane.targets.secret_field_map.missing_secret_field_map_sources",
        AsyncMock(side_effect=failure),
    )
    asked = _use_connector(_fingerprint())
    row = await _seed("store-down")

    with structlog.testing.capture_logs() as logs:
        if surface == "op":
            result = await _probe("store-down")
            answer = str(result)
            assert "fingerprint_failed" in answer
        else:
            key = make_rsa_keypair("kid-probe")
            with respx.mock as mock_router:
                mock_discovery_and_jwks(mock_router, public_jwks(key))
                response = TestClient(_build_app()).post(
                    "/api/v1/targets/store-down/probe",
                    headers={"Authorization": f"Bearer {_operator_token(key)}"},
                )
            assert response.status_code == 500, response.text
            detail = response.json()["detail"]
            assert detail["error"] == "fingerprint_failed"
            assert detail["exception_class"] == "InternalServerError"
            assert detail["exception_message"] == "The secret store returned an error."
            answer = response.text

    for hidden in (store_words, "vault.test", password, token):
        assert hidden not in answer
    events = [e for e in logs if e["event"] == "vault_request_failed"]
    assert len(events) == 1, logs
    # During a probe the line holds no text of the store.
    assert events[0]["store_text"] is None
    assert events[0]["store_request_id"] == "req-1"
    for hidden in (store_words, "vault.test", password, token):
        assert hidden not in str(logs)
    failed = [e for e in logs if e["event"] == "probe_fingerprint_failed"]
    assert [e.get("exc_info") for e in failed] == [None]
    assert asked == []
    assert await _stored_fingerprint(row.id) is None


@pytest.mark.parametrize("switch", [False, True])
async def test_the_agents_sentence_about_an_error_is_true(
    monkeypatch: pytest.MonkeyPatch, switch: bool
) -> None:
    """The text for the agent says an error stores nothing: true in both switch states."""
    monkeypatch.setenv("TARGETS_PROBE_REASON", "true" if switch else "false")
    get_settings.cache_clear()
    await _registered_op_again()
    next_step = (await _descriptor()).llm_instructions["next_step"]
    assert "An error means nothing was stored." in next_step
    last = _fingerprint().model_dump(mode="json")
    _use_connector(ConnectionError("connection refused"))
    row = await _seed("sentence", fingerprint=last)

    result = await _probe("sentence")

    stored = await _stored_fingerprint(row.id)
    if result["status"] == "error":
        assert stored == last  # An error: nothing was stored.
    else:
        assert switch  # Only with the switch on is the error an answer, and stored.
        assert stored is not None and stored["reachable"] is False
