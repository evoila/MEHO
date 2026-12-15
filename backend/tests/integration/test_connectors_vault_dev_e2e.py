# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""G3.3-T7 — Vault dev-mode CI integration harness + kv/sys/auth e2e.

Boots a real ``hashicorp/vault:1.18`` server and a real OpenBao 2.x
server in dev mode via testcontainers (the whole suite runs once for each),
seeds the surfaces every op in Initiative #366 touches
(KV-v2 ``secret/``, ``userpass``, ``approle``, and a ``ci-readonly`` ACL
policy for the G3.15-T2 #1410 policy reads), then dispatches every
registered ``vault.kv.*`` / ``vault.sys.*`` / ``vault.auth.*`` op
through the **real G0.6 dispatcher** against the live Vault and a real
Postgres audit store. The unit suites (``test_connectors_vault*.py``)
mock hvac via a fake client; this is the integration layer that proves
the connector code actually round-trips against a running Vault and
that the dispatcher's synchronous audit write and op-class
classification hold end to end.

What this harness proves (issue #551 DoD)
=========================================

* ``hashicorp/vault:1.18`` dev-mode container (and ``openbao/openbao:2.7.1``,
  overridable via ``MEHO_TEST_OPENBAO_IMAGE``), image overridable via
  ``MEHO_TEST_VAULT_IMAGE`` so the CI runner pulls through the
  in-cluster Harbor proxy (same env-knob shape as
  ``MEHO_TEST_PGVECTOR_IMAGE`` / ``MEHO_TEST_VALKEY_IMAGE``;
  ``ci.yml`` sets it). Docker-socket-absent sandbox skips cleanly —
  the gate matches ``tests/integration/conftest.py``.
* Fixture seeds: KV-v2 mount (dev mode mounts ``secret/`` as v2 by
  default) with sample secrets plus one path holding **> 50 keys**
  (the JSONFlux fixture G3.3-T4's threshold test also consumes), a
  ``userpass`` user, and an ``approle`` role.
* Every registered Vault op dispatches through
  :func:`~meho_backplane.operations.dispatch`; each asserts the live
  response shape, that a synchronous ``audit_log`` row committed
  (CLAUDE.md postulate 7), and that the audit row's
  ``op_class`` is correct — ``credential_write`` for ``vault.kv.put``
  and ``vault.kv.patch`` (their KV-v2 secret rides in the request
  params, per G11.7-T1 #1401 / G3.15-T1 #1409), ``write`` for ``vault.kv.delete``
  and ``vault.kv.metadata.delete``,
  ``credential_read`` for ``vault.kv.read`` /
  ``vault.kv.list``, ``read`` for the KV-v2 / sys metadata reads and
  the ``.list`` auth ops, ``read`` for the ``safe`` config reads
  (``vault.auth.userpass.read`` / ``vault.auth.approle.read`` /
  ``vault.sys.policy.read`` / ``vault.token.role.read`` /
  ``vault.auth.jwt.role.read`` / ``vault.auth.jwt.config.read``), and ``write``
  for the sys bootstrap writes (``vault.sys.auth.enable`` / ``.tune``,
  ``vault.sys.mounts.enable`` / ``.tune``). ``.read`` / ``.enable`` /
  ``.tune`` are not verb suffixes ``classify_op`` knows; a typed op's
  class follows its risk level (``resolve_operation_op_class``): ``safe``
  is ``read``, ``caution`` or higher is ``write``. ``vault.kv.read``
  stays ``credential_read`` because the credential classes always win.
  The test assertions below encode this split.
* The dev-root token is generated into the container via
  ``VAULT_DEV_ROOT_TOKEN_ID`` and only ever held in the fixture's
  return value — it is never written to a workflow log, a committed
  file, or an assertion message (secrets-in-fixtures discipline).
* Hermetic: no external network (testcontainers-local Vault, RFC-safe
  image tag), deterministic (pinned image, fixed seed data).

The Vault client seam
=====================

The connector handlers reach Vault through
:func:`meho_backplane.auth.vault.vault_client_for_operator` (an OIDC
``jwt_login`` context manager) and ``vault.sys.health`` /
``vault.sys.seal_status`` additionally through
:func:`meho_backplane.auth.vault._build_client`. Dev mode has no OIDC
auth method wired, so this harness monkeypatches
``vault_client_for_operator`` to yield a root-token
:class:`hvac.Client` bound to the container, and pins ``VAULT_ADDR``
so the ``_build_client`` path resolves to the same container. This is
the documented single-seam test approach the unit suites already use
(``monkeypatch.setattr(vault_module, ...)``); the full connector code
path (handler → hvac call → structural unwrap → dispatcher reduce →
audit) runs unchanged. Only the credential acquisition is
swapped, exactly as a production OIDC login would have produced an
authenticated client.
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import hvac
import pytest
from sqlalchemy import select
from structlog.testing import capture_logs

import meho_backplane.auth.vault as _auth_vault
from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.vault import (
    OpenBaoConnector,
    VaultConnector,
    register_vault_auth_jwt_operations,
    register_vault_identity_token_operations,
    register_vault_sys_typed_operations,
    register_vault_typed_operations,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations.approval_object_check import live_card
from meho_backplane.operations.approval_queue import approve_request
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.reducer import PassThroughReducer
from meho_backplane.tenancy.ensure import ensure_tenant
from tests._container_ready import start_test_container
from tests.test_operations_dispatcher import _make_operator

# ---------------------------------------------------------------------------
# Docker-availability gate — identical heuristic to
# tests/integration/conftest.py so every testcontainers suite skips on
# the same signal.
# ---------------------------------------------------------------------------


def _docker_socket_present() -> bool:
    return Path("/var/run/docker.sock").exists() or os.environ.get("DOCKER_HOST") is not None


DOCKER_AVAILABLE: bool = _docker_socket_present()
SKIP_REASON: str = (
    "Docker socket unavailable in this sandbox; runs in CI where containers are provisioned."
)

#: Dev-mode root token. Generated *into* the container via
#: ``VAULT_DEV_ROOT_TOKEN_ID``; this is a throwaway value scoped to a
#: per-test-run in-memory Vault that never persists and is never
#: reachable off the runner. Kept as a module constant (not derived
#: from a real secret) so the seed code reads cleanly; it is never
#: logged or echoed into an assertion message.
_DEV_ROOT_TOKEN: str = "meho-dev-root-551"

#: KV-v2 mount dev mode provides out of the box (``-dev`` mounts
#: ``secret/`` as v2). The connector's ``_DEFAULT_KV_MOUNT`` is
#: ``"secret"`` so the ops resolve here without an explicit ``mount``.
_KV_MOUNT: str = "secret"

#: Path seeded with > 50 keys for the JSONFlux set-shape fixture.
#: G3.3-T4 (#566) owns the threshold/handle assertion; this harness
#: only guarantees the fixture exists and the inline pass-through
#: default returns every key (v0.2 ships PassThroughReducer).
_BULK_PATH_PREFIX: str = "bulk"
_BULK_KEY_COUNT: int = 60


@dataclass
class _VaultTarget:
    """Minimal duck-typed target the dispatcher / resolver / audit read.

    The vault handlers read the operator JWT from the request-scoped
    :class:`~meho_backplane.auth.operator.Operator` the dispatcher
    threads (G0.8-T3 #629), **not** from the target — so this stub
    carries no ``raw_jwt``. ``id`` / ``name`` / ``product`` / ``host``
    / ``port`` / ``auth_model`` cover what the resolver and audit row
    read.
    """

    product: str = "vault"
    name: str = "vault-dev"
    host: str = "127.0.0.1"
    port: int = 8200
    auth_model: str = "shared_service_account"
    #: The version the live server reports; the resolver reads it.
    version: str = "1.18.0"

    def __post_init__(self) -> None:
        import uuid

        self.id = uuid.uuid4()
        self.preferred_impl_id: str | None = None

        self.fingerprint = SimpleNamespace(version=self.version, product="vault")


# ---------------------------------------------------------------------------
# Vault dev-mode container — module-scoped (one boot, seeded once)
# ---------------------------------------------------------------------------


#: The two servers the suite runs against: (id, image variable, default
#: image, product the fingerprint must report). OpenBao is 2.x; its image
#: has no "latest" tag in use here so a new release never breaks a PR.
_SERVERS: list[tuple[str, str, str, str]] = [
    ("vault-1.18", "MEHO_TEST_VAULT_IMAGE", "hashicorp/vault:1.18", "vault"),
    ("openbao-2.x", "MEHO_TEST_OPENBAO_IMAGE", "openbao/openbao:2.7.1", "openbao"),
]

#: Address of a running server -> the product its fingerprint must report.
_EXPECTED_PRODUCT: dict[str, str] = {}


@pytest.fixture(scope="module", params=_SERVERS, ids=[s[0] for s in _SERVERS])
def vault_dev_addr(request: pytest.FixtureRequest) -> Iterator[str]:
    """Boot a dev-mode server (Vault 1.18 or OpenBao 2.x), seed it, yield its address.

    Module scope amortises the container boot across every op test.
    The image's default entrypoint runs ``vault server -dev``;
    ``VAULT_DEV_ROOT_TOKEN_ID`` pins the generated root token and
    ``VAULT_DEV_LISTEN_ADDRESS`` binds ``0.0.0.0:8200`` so the
    host-mapped port is reachable. ``IPC_LOCK`` is granted because
    Vault mlocks memory (it logs a warning and continues without it,
    but granting it matches the documented run contract).
    """
    if not DOCKER_AVAILABLE:
        pytest.skip(SKIP_REASON)

    # Local import: testcontainers transitively imports the docker SDK
    # which probes the socket on import. Keeping it inside the fixture
    # lets the module collect on a no-Docker sandbox and skip cleanly.
    from testcontainers.core.container import DockerContainer

    from tests._strategies import wait_for_log_message

    _server_id, image_var, default_image, expected_product = request.param
    image = os.environ.get(image_var, default_image)

    def make() -> DockerContainer:
        container = DockerContainer(image).with_exposed_ports(8200)
        if expected_product == "openbao":
            # Same flags as Vault; given on the command line so the test does
            # not depend on which environment variable names the image reads.
            container = container.with_command(
                f"server -dev -dev-root-token-id={_DEV_ROOT_TOKEN} -dev-listen-address=0.0.0.0:8200"
            )
        else:
            container = container.with_env("VAULT_DEV_ROOT_TOKEN_ID", _DEV_ROOT_TOKEN).with_env(
                "VAULT_DEV_LISTEN_ADDRESS", "0.0.0.0:8200"
            )
        container = container.with_kwargs(cap_add=["IPC_LOCK"])
        return container

    # Vault logs this line once the dev server is unsealed and serving;
    # testcontainers polls the log stream until it appears or the timeout trips.
    container = start_test_container(
        make,
        image=image,
        what=expected_product,
        probe=lambda c: wait_for_log_message(c, "server started!", timeout=60),
    )
    try:
        host = container.get_container_host_ip()
        port = container.get_exposed_port(8200)
        addr = f"http://{host}:{port}"
        _seed_vault(addr)
        _EXPECTED_PRODUCT[addr] = expected_product
        yield addr
    finally:
        _EXPECTED_PRODUCT.pop(addr, None)
        container.stop()


#: Mount of the JWT/OIDC login method the seed enables.
_JWT_MOUNT: str = "jwt-e2e"


def _throwaway_public_key_pem() -> str:
    """A fresh RSA public key in PEM form, only for the dev Vault's jwt config."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


def _root_client(addr: str) -> hvac.Client:
    """Construct a root-token hvac client bound to the dev container."""
    return hvac.Client(url=addr, token=_DEV_ROOT_TOKEN)


def _seed_vault(addr: str) -> None:
    """Seed every surface the Initiative's ops exercise.

    * KV-v2 ``secret/`` (mounted by dev mode) — one ordinary secret,
      one secret that gets a second version (so ``vault.kv.versions``
      sees ``current_version >= 2``), and a ``bulk/`` path holding
      ``_BULK_KEY_COUNT`` (> 50) child keys for the JSONFlux fixture.
    * ``userpass`` auth method enabled + one user seeded.
    * ``approle`` auth method enabled + one role seeded.
    """
    client = _root_client(addr)

    # --- KV-v2 sample secrets ---------------------------------------
    client.secrets.kv.v2.create_or_update_secret(
        path="app/config",
        secret={"db_url": "postgres://example", "feature_flag": "on"},
        mount_point=_KV_MOUNT,
    )
    # Two writes → current_version == 2 so the versions op has > 1.
    client.secrets.kv.v2.create_or_update_secret(
        path="app/rotating",
        secret={"token": "v1"},
        mount_point=_KV_MOUNT,
    )
    client.secrets.kv.v2.create_or_update_secret(
        path="app/rotating",
        secret={"token": "v2"},
        mount_point=_KV_MOUNT,
    )
    # > 50 sibling keys under one folder for the JSONFlux set-shape
    # fixture. KV-v2 list returns the child key names beneath the
    # folder; each is a distinct secret.
    for i in range(_BULK_KEY_COUNT):
        client.secrets.kv.v2.create_or_update_secret(
            path=f"{_BULK_PATH_PREFIX}/key-{i:03d}",
            secret={"i": str(i)},
            mount_point=_KV_MOUNT,
        )

    # --- userpass --------------------------------------------------
    client.sys.enable_auth_method(method_type="userpass", path="userpass")
    client.auth.userpass.create_or_update_user(
        username="ci-operator",
        # Throwaway dev-mode credential on an in-memory Vault that
        # never persists and is never reachable off the runner.
        password="ci-operator-pw",
        policies=["default"],
        mount_point="userpass",
    )

    # --- approle ---------------------------------------------------
    client.sys.enable_auth_method(method_type="approle", path="approle")
    client.auth.approle.create_or_update_approle(
        role_name="ci-role",
        token_policies=["default"],
        token_ttl="1h",
        mount_point="approle",
    )

    # --- ACL policy (G3.15-T2 #1410) -------------------------------
    # A named policy so vault.sys.policy.read / .list have a non-builtin
    # target to assert on. Reads only — the dangerous write/delete ops
    # are approval-gated, so a dispatch parks before reaching Vault and
    # is covered by the unit suite.
    client.sys.create_or_update_policy(
        name="ci-readonly",
        policy='path "secret/data/app/*" {\n  capabilities = ["read", "list"]\n}\n',
    )

    # --- JWT/OIDC login method (#3694) -----------------------------
    # A ``jwt`` mount checked against one public key made for this run,
    # so the config holds no identity-provider address to reach.
    client.sys.enable_auth_method(method_type="jwt", path=_JWT_MOUNT)
    client.write_data(
        f"auth/{_JWT_MOUNT}/config",
        data={
            "jwt_validation_pubkeys": [_throwaway_public_key_pem()],
            "bound_issuer": "https://issuer.example.test",
            "default_role": "e2e-login",
        },
    )


# ---------------------------------------------------------------------------
# Per-test wiring: seam swap, descriptor registration
# ---------------------------------------------------------------------------


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    """Deterministic embedding stub so registration doesn't load ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def vault_e2e(
    vault_dev_addr: str,
    pg_engine: None,
    monkeypatch: pytest.MonkeyPatch,
    stub_embedding_service: AsyncMock,
) -> AsyncIterator[tuple[_VaultTarget, str]]:
    """Wire the connector at the live dev Vault + real PG audit store.

    * ``pg_engine`` (from ``tests/integration/conftest.py``) points the
      module-level engine cache at a migrated Postgres testcontainer so
      ``register_typed_operation`` writes the descriptor rows and the
      dispatcher's synchronous audit write both land in real Postgres.
    * The v2 connector registry is cleared and the connector
      re-registered against a known-empty table — importing
      :mod:`meho_backplane.connectors.vault` already self-registers it
      at module-import time, so ``register_connector_v2`` would raise
      ``RuntimeError: connector already registered`` without the
      clear. Same ``clear_registry()`` discipline the dispatcher unit
      suite's ``_reset_module_state`` fixture uses. Every Vault op
      group's typed registrar then runs against the PG store.
    * ``vault_client_for_operator`` is replaced with a context manager
      yielding a **root-token** client bound to the dev container, and
      ``VAULT_ADDR`` is pinned so the ``_build_client`` path
      (``vault.sys.health`` / ``vault.sys.seal_status``) resolves to
      the same container.
    """
    reset_dispatcher_caches()
    set_default_reducer(PassThroughReducer())

    # Importing the vault package self-registered the connector at
    # module-import time; clear first so the explicit re-register lands
    # against a known-empty table rather than raising the
    # already-registered RuntimeError.
    clear_registry()
    register_connector_v2(
        product="vault",
        version="1.x",
        impl_id="vault",
        cls=VaultConnector,
    )
    register_connector_v2(
        product="vault",
        version="2.x",
        impl_id="vault-openbao",
        cls=OpenBaoConnector,
    )
    await register_vault_typed_operations(embedding_service=stub_embedding_service)
    await register_vault_sys_typed_operations(embedding_service=stub_embedding_service)
    await register_vault_identity_token_operations(embedding_service=stub_embedding_service)
    await register_vault_auth_jwt_operations(embedding_service=stub_embedding_service)

    @asynccontextmanager
    async def _root_client_cm(
        _operator: Any,
        *,
        role: str | None = None,
        mount_path: str | None = None,
    ) -> AsyncIterator[hvac.Client]:
        # Mirrors the production context manager's contract: yield an
        # authenticated client, no revoke needed for a root token on a
        # throwaway in-memory dev Vault.
        yield _root_client(vault_dev_addr)

    monkeypatch.setattr(_auth_vault, "vault_client_for_operator", _root_client_cm)
    # _build_client reads VAULT_ADDR via Settings; pin it at the
    # container so the sys.health / sys.seal_status path (which does
    # not go through vault_client_for_operator) hits the dev Vault.
    monkeypatch.setenv("VAULT_ADDR", vault_dev_addr)
    # The default-on tenant-scope guard (#1725) would deny the seeded
    # legacy paths exercised here (``app/config``, ``app/written`` … on
    # the default ``secret`` mount) under the test operator's real
    # tenant. This suite proves the connector → hvac → dispatch → audit
    # path, not tenant scoping (covered by
    # ``test_connectors_vault_tenant_scope.py``); disable the guard
    # explicitly so the legacy KV layout under test stays reachable.
    monkeypatch.setenv("VAULT_KV_TENANT_SCOPE_PREFIX", "")
    from meho_backplane.settings import get_settings

    get_settings.cache_clear()

    target = _VaultTarget()
    # What a probe of this server stores: the real version number and product.
    target.fingerprint.version = _root_client(vault_dev_addr).sys.read_health_status(method="GET")[
        "version"
    ]
    target.fingerprint.product = _EXPECTED_PRODUCT[vault_dev_addr]
    try:
        yield target, vault_dev_addr
    finally:
        get_settings.cache_clear()
        reset_dispatcher_caches()
        clear_registry()


# ---------------------------------------------------------------------------
# Audit assertion helper
# ---------------------------------------------------------------------------


async def _assert_audited(
    op_id: str,
    *,
    operator_sub: str,
    expected_op_class: str,
) -> AuditLog:
    """Assert exactly one ``audit_log`` row for *op_id* and return it.

    Reads the real Postgres audit row the dispatcher wrote
    synchronously (CLAUDE.md postulate 7: the op does not return
    success unless the row committed) and checks its ``op_class``.
    """
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (
            (
                await fresh.execute(
                    select(AuditLog).where(
                        AuditLog.path == op_id,
                        AuditLog.operator_sub == operator_sub,
                    )
                )
            )
            .scalars()
            .all()
        )
    assert len(rows) == 1, (
        f"expected exactly one audit row for {op_id} / operator {operator_sub}, got {len(rows)}"
    )
    row = rows[0]
    assert row.method == "DISPATCH"
    assert row.status_code == 200
    assert row.operator_sub == operator_sub
    assert row.payload["op_id"] == op_id
    assert row.payload["source_kind"] == "typed"
    assert row.payload["result_status"] == "ok"
    assert "params_hash" in row.payload
    assert row.payload["op_class"] == expected_op_class, (
        f"{op_id}: expected op_class={expected_op_class!r}, got {row.payload['op_class']!r}"
    )
    return row


# ---------------------------------------------------------------------------
# KV-v2 group — read / list / put / versions / delete / metadata.delete
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_kv_read_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.kv.read`` waits for a second person; the approved run returns the key names.

    ``vault.kv.read`` is ``dangerous`` (a read that can hold a secret value), so
    an Operator's call waits for a person's approval with the rule
    ``model:waits_for_person``. A second person, an Admin, approves the stored request,
    and the approved run reads the real Vault: the values stay hidden, and the
    run is audited as ``credential_read``.
    """
    target, _ = vault_e2e
    operator = _make_operator(sub="op-kv-read")
    params = {"path": "app/config"}
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        await ensure_tenant(operator.tenant_id, session)
        await session.commit()
    waiting = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.read",
        target=target,
        params=params,
    )
    assert waiting.status == "awaiting_approval", waiting.error
    request_id = uuid.UUID(waiting.extras["approval_request_id"])
    async with sessionmaker() as session:
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        assert request.policy_rule is not None, request_id
        rule = f"{request.policy_rule['source']}:{request.policy_rule['rule_id']}"
        assert rule == "model:waits_for_person", request.policy_rule
        # The second person is an Admin of the same tenant, as in the acceptance test.
        approver = _make_operator(sub="op-kv-read-approver").model_copy(
            update={"tenant_role": TenantRole.TENANT_ADMIN}
        )
        await approve_request(session, request_id, operator=approver, params=params)
        await session.commit()

    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.read",
        target=target,
        params=params,
        _approved=True,
    )
    assert result.status == "ok", result.error
    # The values are hidden by default; the key names and the version stay.
    assert result.result == {
        "data": {"db_url": "[REDACTED:secret_value]", "feature_flag": "[REDACTED:secret_value]"},
        "version": 1,
    }
    await _assert_audited(
        "vault.kv.read",
        operator_sub="op-kv-read",
        expected_op_class="credential_read",
    )


@pytest.mark.asyncio
async def test_kv_list_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.kv.list`` over the > 50-key fixture returns every key inline.

    v0.2 ships :class:`PassThroughReducer`, so the full set comes back
    on ``result`` with ``handle is None`` — G3.3-T4 (#566) owns the
    force-mode handle assertion. ``op_class`` is ``credential_read``
    (key names can leak structure — decision #3).
    """
    target, _ = vault_e2e
    operator = _make_operator(sub="op-kv-list")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.list",
        target=target,
        params={"path": _BULK_PATH_PREFIX},
    )
    assert result.status == "ok", result.error
    assert result.handle is None  # v0.2 pass-through default
    assert isinstance(result.result, dict)
    keys = result.result["keys"]
    assert len(keys) == _BULK_KEY_COUNT > 50
    assert "key-000" in keys
    assert "key-059" in keys
    await _assert_audited(
        "vault.kv.list",
        operator_sub="op-kv-list",
        expected_op_class="credential_read",
    )


@pytest.mark.asyncio
async def test_kv_put_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.kv.put`` writes a new version; audited; op_class=credential_write.

    G11.7-T1 (#1401) reclassified ``vault.kv.put`` from plain ``write`` to
    ``credential_write``: the KV-v2 secret rides in the *request params*.

    The written secret value is seeded as a distinctive sentinel and the
    test checks it is **absent** from the stored audit row. The
    :class:`~meho_backplane.connectors.schemas.OperationResult` and the
    Vault read-back still carry the secret.
    """
    target, addr = vault_e2e
    # Distinctive value so any appearance in the audit row
    # is an unambiguous leak (a short/common value like "v" could collide
    # with field names or framework strings and make absence unprovable).
    sentinel = "kvput-secret-sentinel-1401"
    operator = _make_operator(sub="op-kv-put")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.put",
        target=target,
        params={"path": "app/written", "data": {"k": sentinel}},
        # ``vault.kv.put`` is now approval-gated (requires_approval=True, G3.15-T1
        # #1409); the approvals-API resume flag drives the authorized-execution
        # path so the write actually lands and the read-back + redaction
        # assertions below still run (the same flag a human approval sets).
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {"version": 1}
    # Read back through a fresh root client to prove the write landed — the
    # secret is intact in Vault and in the caller's OperationResult.
    readback = _root_client(addr).secrets.kv.v2.read_secret_version(
        path="app/written",
        mount_point=_KV_MOUNT,
        raise_on_deleted_version=False,
    )
    assert readback["data"]["data"] == {"k": sentinel}
    row = await _assert_audited(
        "vault.kv.put",
        operator_sub="op-kv-put",
        expected_op_class="credential_write",
    )
    # The secret must not reach the stored audit row.
    assert sentinel not in json.dumps(row.payload, default=str), (
        "secret leaked into the audit row for vault.kv.put"
    )


@pytest.mark.asyncio
async def test_kv_patch_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.kv.patch`` merges a field; audited; op_class=credential_write.

    Proves the partial-write semantics end-to-end: an existing secret is
    seeded with two keys, ``vault.kv.patch`` merges a third (and rotates
    one), and the read-back shows the untouched key preserved alongside
    the merged fields — the distinguishing behaviour vs. ``vault.kv.put``
    (wholesale replace). The merged sentinel value must be absent from
    the stored audit row (same as ``vault.kv.put``).
    """
    target, addr = vault_e2e
    sentinel = "kvpatch-secret-sentinel-1409"
    _root_client(addr).secrets.kv.v2.create_or_update_secret(
        path="app/to-patch",
        secret={"keep": "original", "rotate": "old"},
        mount_point=_KV_MOUNT,
    )
    operator = _make_operator(sub="op-kv-patch")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.patch",
        target=target,
        params={"path": "app/to-patch", "data": {"rotate": sentinel, "added": "new"}},
        # ``vault.kv.patch`` is approval-gated (requires_approval=True, G3.15-T1
        # #1409); resume via the approvals-API flag so the partial-merge write
        # executes and the read-back + redaction assertions still run.
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {"version": 2}
    # Read back: the untouched key survives, the rotated/added keys land —
    # the partial-merge contract that separates patch from put.
    readback = _root_client(addr).secrets.kv.v2.read_secret_version(
        path="app/to-patch",
        mount_point=_KV_MOUNT,
        raise_on_deleted_version=False,
    )
    assert readback["data"]["data"] == {
        "keep": "original",
        "rotate": sentinel,
        "added": "new",
    }
    row = await _assert_audited(
        "vault.kv.patch",
        operator_sub="op-kv-patch",
        expected_op_class="credential_write",
    )
    # The secret must not reach the stored audit row.
    assert sentinel not in json.dumps(row.payload, default=str), (
        "secret leaked into the audit row for vault.kv.patch"
    )


@pytest.mark.asyncio
async def test_kv_versions_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.kv.versions`` returns metadata only; audited; op_class=read."""
    target, _ = vault_e2e
    operator = _make_operator(sub="op-kv-versions")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.versions",
        target=target,
        params={"path": "app/rotating"},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    # app/rotating was written twice in the seed.
    assert result.result["current_version"] == 2
    assert set(result.result["versions"].keys()) == {"1", "2"}
    await _assert_audited(
        "vault.kv.versions",
        operator_sub="op-kv-versions",
        expected_op_class="read",
    )


@pytest.mark.asyncio
async def test_kv_read_hidden_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.kv.read_hidden`` on a good, a deleted and a destroyed version.

    The good entry gives its key names and no value. The deleted and the
    destroyed version give no key names and no error.
    """
    target, addr = vault_e2e
    kv = _root_client(addr).secrets.kv.v2
    value = "".join(["Pa55-", "word-", "hidden-e2e"])
    for name in ("good", "deleted", "destroyed"):
        kv.create_or_update_secret(
            path=f"app/hidden-{name}",
            secret={"password": value, "username": "svc"},
            mount_point=_KV_MOUNT,
        )
    kv.delete_latest_version_of_secret(path="app/hidden-deleted", mount_point=_KV_MOUNT)
    kv.destroy_secret_versions(path="app/hidden-destroyed", versions=[1], mount_point=_KV_MOUNT)

    operator = _make_operator(sub="op-kv-read-hidden")
    answers: dict[str, Any] = {}
    for name in ("good", "deleted", "destroyed"):
        result = await dispatch(
            operator=operator,
            connector_id="vault-1.x",
            op_id="vault.kv.read_hidden",
            target=target,
            params={"path": f"app/hidden-{name}"},
        )
        assert result.status == "ok", result.error
        assert value not in result.model_dump_json()
        answers[name] = result.result

    assert answers["good"]["keys"] == ["password", "username"]
    assert answers["good"]["deletion_time"] is None
    assert answers["good"]["destroyed"] is False
    assert answers["deleted"]["keys"] == []
    assert answers["deleted"]["deletion_time"].endswith("Z")
    assert answers["destroyed"]["keys"] == []
    assert answers["destroyed"]["destroyed"] is True
    for answer in answers.values():
        assert answer["version"] == 1
        assert answer["created_time"].endswith("Z")


@pytest.mark.asyncio
async def test_kv_delete_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.kv.delete`` soft-deletes a version; audited; op_class=write."""
    target, addr = vault_e2e
    # Seed a dedicated secret so the delete doesn't perturb other tests.
    _root_client(addr).secrets.kv.v2.create_or_update_secret(
        path="app/to-delete",
        secret={"x": "1"},
        mount_point=_KV_MOUNT,
    )
    operator = _make_operator(sub="op-kv-delete")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.delete",
        target=target,
        params={"path": "app/to-delete", "versions": [1]},
        # ``vault.kv.delete`` is approval-gated (requires_approval=True, G3.15-T1
        # #1409); resume via the approvals-API flag so the soft-delete executes
        # and the audit/op_class assertions still run.
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {"deleted_versions": [1]}
    await _assert_audited(
        "vault.kv.delete",
        operator_sub="op-kv-delete",
        expected_op_class="write",
    )


@pytest.mark.asyncio
async def test_kv_metadata_delete_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.kv.metadata.delete`` removes every version for good; safe to run twice.

    The handler decides ``deleted`` / ``unchanged`` from how Vault answers a
    metadata read of a missing path (404, which hvac raises as
    ``InvalidPath``). The unit suite proves this with a fake client; this
    case proves it against a real Vault. A second run on the same path must
    report ``unchanged``. Each run is audited with op_class=write.
    """
    target, addr = vault_e2e
    path = "app/to-purge"
    root = _root_client(addr)
    # Seed a dedicated secret with two versions so the delete doesn't
    # perturb other tests and has more than one version to remove.
    for value in ("v1", "v2"):
        root.secrets.kv.v2.create_or_update_secret(
            path=path,
            secret={"x": value},
            mount_point=_KV_MOUNT,
        )
    seeded = root.secrets.kv.v2.read_secret_metadata(path=path, mount_point=_KV_MOUNT)
    assert seeded["data"]["current_version"] == 2

    operator = _make_operator(sub="op-kv-metadata-delete")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.kv.metadata.delete",
        target=target,
        params={"path": path},
        # ``vault.kv.metadata.delete`` is approval-gated (requires_approval=True,
        # #3424); resume via the approvals-API flag so the delete executes.
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {
        "status": "deleted",
        "object": {"kind": "kv_secret", "mount": _KV_MOUNT, "path": path},
        "guidance": None,
    }
    # A direct read with the root client finds no metadata and no version.
    # ``raise_on_deleted_version=False`` returns a soft-deleted version
    # instead of raising, so the raise proves the versions are gone for good.
    with pytest.raises(hvac.exceptions.InvalidPath):
        root.secrets.kv.v2.read_secret_metadata(path=path, mount_point=_KV_MOUNT)
    for version in (1, 2):
        with pytest.raises(hvac.exceptions.InvalidPath):
            root.secrets.kv.v2.read_secret_version(
                path=path,
                version=version,
                mount_point=_KV_MOUNT,
                raise_on_deleted_version=False,
            )
    await _assert_audited(
        "vault.kv.metadata.delete",
        operator_sub="op-kv-metadata-delete",
        expected_op_class="write",
    )

    # Second run on the now-missing path: nothing to delete. A separate
    # operator keeps the one-audit-row-per-operator check exact.
    again_operator = _make_operator(sub="op-kv-metadata-delete-again")
    again = await dispatch(
        operator=again_operator,
        connector_id="vault-1.x",
        op_id="vault.kv.metadata.delete",
        target=target,
        params={"path": path},
        _approved=True,
    )
    assert again.status == "ok", again.error
    assert again.result is not None
    assert again.result["status"] == "unchanged"
    assert again.result["object"] == {"kind": "kv_secret", "mount": _KV_MOUNT, "path": path}
    assert "Nothing was deleted" in again.result["guidance"]
    await _assert_audited(
        "vault.kv.metadata.delete",
        operator_sub="op-kv-metadata-delete-again",
        expected_op_class="write",
    )


# ---------------------------------------------------------------------------
# sys group — health / seal_status / mounts.list / auth.list
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fingerprint_and_range_against_dev_server(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """The fingerprint names the product, and the version range picks the class.

    Vault 1.18 gives ``hashicorp`` / ``vault`` and ``VaultConnector``;
    OpenBao 2.x gives ``openbao`` / ``openbao`` and ``OpenBaoConnector``.
    """
    from meho_backplane.connectors.resolver import resolve_connector

    target, addr = vault_e2e
    expected = _EXPECTED_PRODUCT[addr]
    fingerprint = await VaultConnector().fingerprint(None)
    assert fingerprint.product == expected
    assert fingerprint.vendor == ("openbao" if expected == "openbao" else "hashicorp")
    assert fingerprint.version == target.fingerprint.version
    assert resolve_connector(target) is (
        OpenBaoConnector if expected == "openbao" else VaultConnector
    )


@pytest.mark.asyncio
async def test_sys_health_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.sys.health`` over the unsealed dev Vault; op_class=read."""
    target, _ = vault_e2e
    operator = _make_operator(sub="op-sys-health")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.sys.health",
        target=target,
        params={},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["ok"] is True
    assert result.result["sealed"] is False
    assert result.result["initialized"] is True
    assert result.result["version"] is not None
    await _assert_audited(
        "vault.sys.health",
        operator_sub="op-sys-health",
        expected_op_class="read",
    )


@pytest.mark.asyncio
async def test_sys_seal_status_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.sys.seal_status`` — dev Vault is unsealed; op_class=read."""
    target, _ = vault_e2e
    operator = _make_operator(sub="op-sys-seal")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.sys.seal_status",
        target=target,
        params={},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["sealed"] is False
    assert result.result["initialized"] is True
    await _assert_audited(
        "vault.sys.seal_status",
        operator_sub="op-sys-seal",
        expected_op_class="read",
    )


@pytest.mark.asyncio
async def test_sys_mounts_list_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.sys.mounts.list`` includes the dev KV-v2 ``secret/`` mount."""
    target, _ = vault_e2e
    operator = _make_operator(sub="op-sys-mounts")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.sys.mounts.list",
        target=target,
        params={},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    mounts = result.result["mounts"]
    # Dev mode mounts KV-v2 at ``secret/``; the map is keyed by
    # trailing-slash mount path.
    assert "secret/" in mounts
    await _assert_audited(
        "vault.sys.mounts.list",
        operator_sub="op-sys-mounts",
        expected_op_class="read",
    )


@pytest.mark.asyncio
async def test_sys_auth_list_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.sys.auth.list`` includes the seeded userpass + approle."""
    target, _ = vault_e2e
    operator = _make_operator(sub="op-sys-auth")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.sys.auth.list",
        target=target,
        params={},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    auth_methods = result.result["auth_methods"]
    assert "userpass/" in auth_methods
    assert "approle/" in auth_methods
    await _assert_audited(
        "vault.sys.auth.list",
        operator_sub="op-sys-auth",
        expected_op_class="read",
    )


@pytest.mark.asyncio
async def test_sys_policy_read_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.sys.policy.read`` returns the seeded ci-readonly body; op_class=read."""
    target, _ = vault_e2e
    operator = _make_operator(sub="op-policy-read")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.sys.policy.read",
        target=target,
        params={"name": "ci-readonly"},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert result.result["name"] == "ci-readonly"
    assert "secret/data/app/*" in (result.result["rules"] or "")
    await _assert_audited(
        "vault.sys.policy.read",
        operator_sub="op-policy-read",
        # A ``safe`` typed op: its class follows its risk level.
        expected_op_class="read",
    )


@pytest.mark.asyncio
async def test_sys_policy_list_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.sys.policy.list`` includes the seeded policy + builtins; op_class=read."""
    target, _ = vault_e2e
    operator = _make_operator(sub="op-policy-list")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.sys.policy.list",
        target=target,
        params={},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    policies = result.result["policies"]
    assert "ci-readonly" in policies
    assert "default" in policies
    await _assert_audited(
        "vault.sys.policy.list",
        operator_sub="op-policy-list",
        expected_op_class="read",
    )


# ---------------------------------------------------------------------------
# sys bootstrap writes — auth/mount enable + tune (G3.15-T5 #1413). These
# are approval-gated, so each dispatch passes ``_approved=True`` (the
# approvals-API resume flag) to drive the authorized-execution path.
# ``.enable`` / ``.tune`` are not write/read suffixes, but all four are
# ``caution`` or higher, so their class is ``write`` (no secret material
# in the params).
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sys_auth_enable_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.sys.auth.enable`` mounts a new auth method; op_class=write."""
    target, addr = vault_e2e
    operator = _make_operator(sub="op-auth-enable")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.sys.auth.enable",
        target=target,
        params={"method_type": "userpass", "path": "userpass-new", "description": "ci"},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {
        "path": "userpass-new",
        "method_type": "userpass",
        "created": True,
    }
    # Read back through a root client: the method is mounted at the path.
    methods = _root_client(addr).sys.list_auth_methods()
    assert "userpass-new/" in methods["data"]
    await _assert_audited(
        "vault.sys.auth.enable",
        operator_sub="op-auth-enable",
        expected_op_class="write",
    )


@pytest.mark.asyncio
async def test_sys_auth_enable_idempotent_on_existing_path(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """Re-enabling the seeded ``userpass`` method → created=False (no error)."""
    target, _ = vault_e2e
    result = await dispatch(
        operator=_make_operator(sub="op-auth-enable-dup"),
        connector_id="vault-1.x",
        op_id="vault.sys.auth.enable",
        target=target,
        # ``userpass`` is enabled by ``_seed_vault``; a duplicate enable
        # is Vault's "path is already in use" 400 → idempotent success.
        params={"method_type": "userpass", "path": "userpass"},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {
        "path": "userpass",
        "method_type": "userpass",
        "created": False,
    }


@pytest.mark.asyncio
async def test_sys_mounts_enable_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.sys.mounts.enable`` mounts a new secret engine; op_class=write."""
    target, addr = vault_e2e
    operator = _make_operator(sub="op-mount-enable")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.sys.mounts.enable",
        target=target,
        params={"backend_type": "kv", "path": "kv-prod"},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {"path": "kv-prod", "backend_type": "kv", "created": True}
    mounts = _root_client(addr).sys.list_mounted_secrets_engines()
    assert "kv-prod/" in mounts["data"]
    await _assert_audited(
        "vault.sys.mounts.enable",
        operator_sub="op-mount-enable",
        expected_op_class="write",
    )


@pytest.mark.asyncio
async def test_sys_auth_tune_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.sys.auth.tune`` reconfigures the seeded userpass mount; op_class=write."""
    target, addr = vault_e2e
    operator = _make_operator(sub="op-auth-tune")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.sys.auth.tune",
        target=target,
        params={"path": "userpass", "default_lease_ttl": "1234s", "description": "tuned-up"},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {"path": "userpass", "tuned": True}
    # Read back the tuned config — the lease TTL landed.
    cfg = _root_client(addr).sys.read_auth_method_tuning(path="userpass")
    assert cfg["data"]["default_lease_ttl"] == 1234
    await _assert_audited(
        "vault.sys.auth.tune",
        operator_sub="op-auth-tune",
        expected_op_class="write",
    )


@pytest.mark.asyncio
async def test_sys_mounts_tune_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.sys.mounts.tune`` reconfigures the dev ``secret/`` mount; op_class=write."""
    target, addr = vault_e2e
    operator = _make_operator(sub="op-mount-tune")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.sys.mounts.tune",
        target=target,
        params={"path": _KV_MOUNT, "max_lease_ttl": "4321s"},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {"path": _KV_MOUNT, "tuned": True}
    cfg = _root_client(addr).sys.read_mount_configuration(path=_KV_MOUNT)
    assert cfg["data"]["max_lease_ttl"] == 4321
    await _assert_audited(
        "vault.sys.mounts.tune",
        operator_sub="op-mount-tune",
        expected_op_class="write",
    )


# ---------------------------------------------------------------------------
# auth group — userpass + approle read-only
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_auth_userpass_list_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.auth.userpass.list`` returns the seeded user; op_class=read."""
    target, _ = vault_e2e
    operator = _make_operator(sub="op-up-list")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.auth.userpass.list",
        target=target,
        params={},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert "ci-operator" in result.result["keys"]
    await _assert_audited(
        "vault.auth.userpass.list",
        operator_sub="op-up-list",
        expected_op_class="read",
    )


@pytest.mark.asyncio
async def test_auth_userpass_read_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.auth.userpass.read`` returns the user's policies.

    ``op_class`` is ``read``: ``.read`` is not a read suffix
    ``classify_op`` knows, but the op is ``safe``, so its class follows
    its risk level. It returns policy/TTL metadata, no secret values.
    """
    target, _ = vault_e2e
    operator = _make_operator(sub="op-up-read")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.auth.userpass.read",
        target=target,
        params={"username": "ci-operator"},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert "default" in result.result["token_policies"]
    await _assert_audited(
        "vault.auth.userpass.read",
        operator_sub="op-up-read",
        expected_op_class="read",
    )


@pytest.mark.asyncio
async def test_auth_approle_list_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.auth.approle.list`` returns the seeded role; op_class=read."""
    target, _ = vault_e2e
    operator = _make_operator(sub="op-ar-list")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.auth.approle.list",
        target=target,
        params={},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert "ci-role" in result.result["keys"]
    await _assert_audited(
        "vault.auth.approle.list",
        operator_sub="op-ar-list",
        expected_op_class="read",
    )


@pytest.mark.asyncio
async def test_auth_approle_read_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.auth.approle.read`` returns the role config.

    ``op_class`` is ``read`` for the same reason as
    ``vault.auth.userpass.read``: the op is ``safe``, so its class
    follows its risk level. It carries no secret id.
    """
    target, _ = vault_e2e
    operator = _make_operator(sub="op-ar-read")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.auth.approle.read",
        target=target,
        params={"role_name": "ci-role"},
    )
    assert result.status == "ok", result.error
    assert isinstance(result.result, dict)
    assert "default" in result.result["token_policies"]
    await _assert_audited(
        "vault.auth.approle.read",
        operator_sub="op-ar-read",
        expected_op_class="read",
    )


# ---------------------------------------------------------------------------
# auth write group (G3.15-T3 #1411) — userpass + approle credential lifecycle
#
# Every write op registers ``requires_approval=True``; an ordinary dispatch
# would park it in the approval queue (G11.7-T1 #1401). These tests pass
# ``_approved=True`` (the approvals-API resume flag) to drive the
# authorized execution path — the same handler/audit path that
# runs once a human approves — against the live Vault. The secret
# checks prove the password (request-side) and the minted
# SecretID (response-side) never reach the stored audit row.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_auth_userpass_write_redacts_password_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.auth.userpass.write`` creates a user; password absent from the audit row.

    The password rides in the request params, so the op classifies
    ``credential_write`` (G11.7-T1 #1401). A distinctive sentinel password
    is seeded and the test checks it is absent from the stored audit row;
    the write still lands in Vault (the user logs in).
    """
    target, addr = vault_e2e
    sentinel = "userpass-write-pw-sentinel-1411"
    operator = _make_operator(sub="op-up-write")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.auth.userpass.write",
        target=target,
        params={"username": "minted-user", "password": sentinel, "token_policies": ["default"]},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result["written"] is True
    assert sentinel not in str(result.result)
    # The write landed — the user can authenticate with the sentinel.
    login = _root_client(addr).auth.userpass.login(
        username="minted-user", password=sentinel, mount_point="userpass"
    )
    assert login["auth"]["client_token"]
    row = await _assert_audited(
        "vault.auth.userpass.write",
        operator_sub="op-up-write",
        expected_op_class="credential_write",
    )
    # The secret must not reach the stored audit row.
    assert sentinel not in json.dumps(row.payload, default=str), (
        "secret leaked into the audit row for vault.auth.userpass.write"
    )


@pytest.mark.asyncio
async def test_auth_userpass_update_password_redacts_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.auth.userpass.update_password`` rotates a password; absent from the audit row."""
    target, addr = vault_e2e
    # Seed a user to rotate so this test is independent of the create test.
    _root_client(addr).auth.userpass.create_or_update_user(
        username="rotate-user", password="initial-pw", policies=["default"], mount_point="userpass"
    )
    sentinel = "userpass-rotate-pw-sentinel-1411"
    operator = _make_operator(sub="op-up-rotate")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.auth.userpass.update_password",
        target=target,
        params={"username": "rotate-user", "password": sentinel},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {
        "username": "rotate-user",
        "mount": "userpass",
        "password_updated": True,
    }
    login = _root_client(addr).auth.userpass.login(
        username="rotate-user", password=sentinel, mount_point="userpass"
    )
    assert login["auth"]["client_token"]
    row = await _assert_audited(
        "vault.auth.userpass.update_password",
        operator_sub="op-up-rotate",
        expected_op_class="credential_write",
    )
    # The secret must not reach the stored audit row.
    assert sentinel not in json.dumps(row.payload, default=str), (
        "secret leaked into the audit row for vault.auth.userpass.update_password"
    )


@pytest.mark.asyncio
async def test_auth_userpass_delete_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.auth.userpass.delete`` removes a user; op_class=write (no secret)."""
    target, addr = vault_e2e
    _root_client(addr).auth.userpass.create_or_update_user(
        username="doomed-user", password="pw", policies=["default"], mount_point="userpass"
    )
    operator = _make_operator(sub="op-up-delete")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.auth.userpass.delete",
        target=target,
        params={"username": "doomed-user"},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {"username": "doomed-user", "mount": "userpass", "deleted": True}
    # The user is gone — list no longer contains it.
    listing = _root_client(addr).auth.userpass.list_user(mount_point="userpass")
    assert "doomed-user" not in listing["data"]["keys"]
    await _assert_audited(
        "vault.auth.userpass.delete",
        operator_sub="op-up-delete",
        expected_op_class="write",
    )


@pytest.mark.asyncio
async def test_auth_approle_write_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.auth.approle.write`` creates a role; op_class=write."""
    target, addr = vault_e2e
    operator = _make_operator(sub="op-ar-write")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.auth.approle.write",
        target=target,
        params={"role_name": "minted-role", "token_policies": ["default"], "token_ttl": 600},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {"role_name": "minted-role", "mount": "approle", "written": True}
    role = _root_client(addr).auth.approle.read_role(role_name="minted-role", mount_point="approle")
    assert "default" in role["data"]["token_policies"]
    await _assert_audited(
        "vault.auth.approle.write",
        operator_sub="op-ar-write",
        expected_op_class="write",
    )


@pytest.mark.asyncio
async def test_auth_approle_delete_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.auth.approle.delete`` removes a role; op_class=write."""
    target, addr = vault_e2e
    _root_client(addr).auth.approle.create_or_update_approle(
        role_name="doomed-role", token_policies=["default"], mount_point="approle"
    )
    operator = _make_operator(sub="op-ar-delete")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.auth.approle.delete",
        target=target,
        params={"role_name": "doomed-role"},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result == {"role_name": "doomed-role", "mount": "approle", "deleted": True}
    listing = _root_client(addr).auth.approle.list_roles(mount_point="approle")
    assert "doomed-role" not in listing["data"]["keys"]
    await _assert_audited(
        "vault.auth.approle.delete",
        operator_sub="op-ar-delete",
        expected_op_class="write",
    )


@pytest.mark.asyncio
async def test_auth_approle_generate_secret_id_stores_it_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """``vault.auth.approle.generate_secret_id`` stores the SecretID in KV; no answer holds it.

    The SecretID is written to the KV place in ``store.vault_kv``. The test
    reads it from there, then checks that it is in neither the answer nor
    the stored audit row (``payload`` and ``raw_payload``). Non-idempotent:
    a second call makes a distinct SecretID.
    """
    target, addr = vault_e2e
    _root_client(addr).auth.approle.create_or_update_approle(
        role_name="sid-role", token_policies=["default"], mount_point="approle"
    )
    store = {"vault_kv": {"path": "ci/sid-role", "field": "secret_id"}}
    operator = _make_operator(sub="op-ar-sid")
    result = await dispatch(
        operator=operator,
        connector_id="vault-1.x",
        op_id="vault.auth.approle.generate_secret_id",
        target=target,
        params={"role_name": "sid-role", "store": store},
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result["status"] == "stored"
    assert result.result["role_name"] == "sid-role"
    stored = _root_client(addr).secrets.kv.v2.read_secret_version(
        path="ci/sid-role", mount_point="secret", raise_on_deleted_version=True
    )
    minted_secret_id = stored["data"]["data"]["secret_id"]
    assert minted_secret_id
    assert result.result["length"] == len(minted_secret_id)
    assert minted_secret_id not in json.dumps(result.model_dump(mode="json"), default=str)
    row = await _assert_audited(
        "vault.auth.approle.generate_secret_id",
        operator_sub="op-ar-sid",
        expected_op_class="credential_mint",
    )
    # The secret is in neither copy of the stored audit row.
    assert row.raw_payload is not None
    assert minted_secret_id not in json.dumps([row.payload, row.raw_payload], default=str), (
        "secret found in the audit row for vault.auth.approle.generate_secret_id"
    )
    # Non-idempotent: a second mint yields a distinct SecretID.
    second = await dispatch(
        operator=_make_operator(sub="op-ar-sid-2"),
        connector_id="vault-1.x",
        op_id="vault.auth.approle.generate_secret_id",
        target=target,
        params={"role_name": "sid-role", "store": store},
        _approved=True,
    )
    assert second.status == "ok", second.error
    assert second.result["value_fingerprint"] != result.result["value_fingerprint"]


# ---------------------------------------------------------------------------
# Identity + token op groups (G3.15-T4 #1412)
#
# The writes (identity entity/alias/group + token create/revoke_accessor)
# register requires_approval=True, so these tests pass ``_approved=True``
# (the approvals-API resume flag) to drive the authorized execution path.
# token.create refuses every call and makes no token.
# The identity/token core backends are always mounted on a dev Vault.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_identity_entity_write_and_read_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """entity.write creates an entity (op_class=write) and entity.read reads it back."""
    target, _addr = vault_e2e
    write = await dispatch(
        operator=_make_operator(sub="op-ent-write"),
        connector_id="vault-1.x",
        op_id="vault.identity.entity.write",
        target=target,
        params={"name": "e2e-entity", "policies": ["default"], "metadata": {"team": "ops"}},
        _approved=True,
    )
    assert write.status == "ok", write.error
    assert write.result["written"] is True
    entity_id = write.result["entity_id"]
    assert entity_id, "a create must return the minted entity_id"
    await _assert_audited(
        "vault.identity.entity.write",
        operator_sub="op-ent-write",
        expected_op_class="write",
    )

    # Read it back — safe op, no approval needed.
    read = await dispatch(
        operator=_make_operator(sub="op-ent-read"),
        connector_id="vault-1.x",
        op_id="vault.identity.entity.read",
        target=target,
        params={"entity_id": entity_id},
    )
    assert read.status == "ok", read.error
    assert read.result["name"] == "e2e-entity"
    assert "default" in read.result["policies"]


@pytest.mark.asyncio
async def test_identity_group_write_delete_list_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """group.write creates a group, list/read see it, group.delete removes it."""
    target, addr = vault_e2e
    write = await dispatch(
        operator=_make_operator(sub="op-grp-write"),
        connector_id="vault-1.x",
        op_id="vault.identity.group.write",
        target=target,
        params={"name": "e2e-group", "policies": ["default"]},
        _approved=True,
    )
    assert write.status == "ok", write.error
    assert write.result["group_id"], "a create must return the minted group_id"
    await _assert_audited(
        "vault.identity.group.write",
        operator_sub="op-grp-write",
        expected_op_class="write",
    )

    listing = await dispatch(
        operator=_make_operator(sub="op-grp-list"),
        connector_id="vault-1.x",
        op_id="vault.identity.list",
        target=target,
        params={"kind": "groups"},
    )
    assert listing.status == "ok", listing.error
    assert write.result["group_id"] in listing.result["keys"]
    await _assert_audited(
        "vault.identity.list",
        operator_sub="op-grp-list",
        expected_op_class="read",
    )

    read = await dispatch(
        operator=_make_operator(sub="op-grp-read"),
        connector_id="vault-1.x",
        op_id="vault.identity.group.read",
        target=target,
        params={"name": "e2e-group"},
    )
    assert read.status == "ok", read.error
    assert read.result["name"] == "e2e-group"

    delete = await dispatch(
        operator=_make_operator(sub="op-grp-delete"),
        connector_id="vault-1.x",
        op_id="vault.identity.group.delete",
        target=target,
        params={"name": "e2e-group"},
        _approved=True,
    )
    assert delete.status == "ok", delete.error
    assert delete.result == {"name": "e2e-group", "deleted": True}
    # The group is gone — Vault answers a read of a missing group with a
    # 404, which hvac surfaces as InvalidPath (the same not-found posture
    # vault.identity.group.read documents for production callers).
    with pytest.raises(hvac.exceptions.InvalidPath):
        _root_client(addr).secrets.identity.read_group_by_name(
            name="e2e-group", mount_point="identity"
        )


@pytest.mark.asyncio
async def test_identity_entity_alias_write_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """entity_alias.write links a userpass login to an entity (op_class=write)."""
    target, addr = vault_e2e
    # Need an entity to map onto and the userpass mount accessor.
    entity = await dispatch(
        operator=_make_operator(sub="op-alias-entity"),
        connector_id="vault-1.x",
        op_id="vault.identity.entity.write",
        target=target,
        params={"name": "alias-entity"},
        _approved=True,
    )
    assert entity.status == "ok", entity.error
    canonical_id = entity.result["entity_id"]
    auth_methods = _root_client(addr).sys.list_auth_methods()
    mount_accessor = auth_methods["userpass/"]["accessor"]

    result = await dispatch(
        operator=_make_operator(sub="op-alias-write"),
        connector_id="vault-1.x",
        op_id="vault.identity.entity_alias.write",
        target=target,
        params={
            "name": "ci-operator",
            "canonical_id": canonical_id,
            "mount_accessor": mount_accessor,
        },
        _approved=True,
    )
    assert result.status == "ok", result.error
    assert result.result["written"] is True
    assert result.result["canonical_id"] == canonical_id
    await _assert_audited(
        "vault.identity.entity_alias.write",
        operator_sub="op-alias-write",
        expected_op_class="write",
    )


@pytest.mark.asyncio
async def test_token_create_is_refused_and_makes_no_token_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """token.create is refused, also when approved, and Vault gets no new token."""
    target, addr = vault_e2e
    before = _root_client(addr).auth.token.list_accessors()["data"]["keys"]
    result = await dispatch(
        operator=_make_operator(sub="op-token-create"),
        connector_id="vault-1.x",
        op_id="vault.token.create",
        target=target,
        params={"policies": ["default"], "ttl": "30m", "num_uses": 1},
        _approved=True,
    )
    assert result.status == "error"
    assert result.extras["error_code"] == "invalid_params"
    assert "vault.token.create_and_store" in json.dumps(result.extras["validation_errors"])
    after = _root_client(addr).auth.token.list_accessors()["data"]["keys"]
    assert sorted(after) == sorted(before)


@pytest.mark.asyncio
async def test_token_list_and_revoke_accessor_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """list_accessors enumerates accessors; lookup_accessor reads one token's
    metadata; revoke_accessor surgically revokes one."""
    target, addr = vault_e2e
    # The token to revoke is made with the root client: vault.token.create
    # makes no token.
    minted = _root_client(addr).auth.token.create(policies=["default"], ttl="30m")
    accessor = minted["auth"]["accessor"]

    listing = await dispatch(
        operator=_make_operator(sub="op-token-list"),
        connector_id="vault-1.x",
        op_id="vault.token.list_accessors",
        target=target,
        params={},
    )
    assert listing.status == "ok", listing.error
    assert accessor in listing.result["keys"]

    looked_up = await dispatch(
        operator=_make_operator(sub="op-token-lookup"),
        connector_id="vault-1.x",
        op_id="vault.token.lookup_accessor",
        target=target,
        params={"accessor": accessor},
    )
    assert looked_up.status == "ok", looked_up.error
    # The audit fields the op exists to surface, against a real Vault.
    assert "default" in looked_up.result["policies"]
    assert looked_up.result["ttl"] > 0
    for field_name in ("expire_time", "display_name", "creation_time", "renewable"):
        assert field_name in looked_up.result, f"missing {field_name}"
    # lookup-accessor never returns the raw token id (Vault blanks it).
    assert not looked_up.result.get("id")

    revoke = await dispatch(
        operator=_make_operator(sub="op-token-revoke"),
        connector_id="vault-1.x",
        op_id="vault.token.revoke_accessor",
        target=target,
        params={"accessor": accessor},
        _approved=True,
    )
    assert revoke.status == "ok", revoke.error
    assert revoke.result == {"accessor": accessor, "revoked": True}
    # The accessor is gone from a fresh listing.
    after = _root_client(addr).auth.token.list_accessors()
    assert accessor not in (after["data"]["keys"] if after else [])


# ---------------------------------------------------------------------------
# token group — token roles
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_token_role_write_read_list_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """role.write stores an orphan periodic role; role.read and role.list see it.

    A second write that gives only ``renewable`` leaves ``orphan`` and the
    period as they were, which is why the handler posts only the given
    fields. The audit rows carry ``write`` for the write (its ``.write``
    suffix), ``other`` for the single read and ``read`` for the list.
    """
    target, addr = vault_e2e
    written = await dispatch(
        operator=_make_operator(sub="op-token-role-write"),
        connector_id="vault-1.x",
        op_id="vault.token.role.write",
        target=target,
        params={
            "role_name": "e2e-runner",
            "allowed_policies": ["default"],
            "orphan": True,
            "token_period": "1h",
        },
        _approved=True,
    )
    assert written.status == "ok", written.error
    assert written.result == {
        "role_name": "e2e-runner",
        "written": True,
        "settings": {"allowed_policies": ["default"], "orphan": True, "token_period": "1h"},
    }
    stored = _root_client(addr).auth.token.read_role(role_name="e2e-runner")["data"]
    assert stored["orphan"] is True
    assert stored["token_period"] == 3600
    await _assert_audited(
        "vault.token.role.write",
        operator_sub="op-token-role-write",
        expected_op_class="write",
    )

    read = await dispatch(
        operator=_make_operator(sub="op-token-role-read"),
        connector_id="vault-1.x",
        op_id="vault.token.role.read",
        target=target,
        params={"role_name": "e2e-runner"},
    )
    assert read.status == "ok", read.error
    assert read.result["name"] == "e2e-runner"
    assert read.result["orphan"] is True
    assert read.result["token_period"] == 3600
    assert "default" in read.result["allowed_policies"]
    await _assert_audited(
        "vault.token.role.read",
        operator_sub="op-token-role-read",
        expected_op_class="read",
    )

    listing = await dispatch(
        operator=_make_operator(sub="op-token-role-list"),
        connector_id="vault-1.x",
        op_id="vault.token.role.list",
        target=target,
        params={},
    )
    assert listing.status == "ok", listing.error
    assert "e2e-runner" in listing.result["keys"]
    await _assert_audited(
        "vault.token.role.list",
        operator_sub="op-token-role-list",
        expected_op_class="read",
    )

    # Change one field: the fields not sent keep their value in Vault.
    changed = await dispatch(
        operator=_make_operator(sub="op-token-role-change"),
        connector_id="vault-1.x",
        op_id="vault.token.role.write",
        target=target,
        params={"role_name": "e2e-runner", "renewable": False},
        _approved=True,
    )
    assert changed.status == "ok", changed.error
    after = _root_client(addr).auth.token.read_role(role_name="e2e-runner")["data"]
    assert after["renewable"] is False
    assert after["orphan"] is True
    assert after["token_period"] == 3600


# ---------------------------------------------------------------------------
# token group — make a token and store it (vault.token.create_and_store)
# ---------------------------------------------------------------------------

#: Policy for MEHO's own login in the create-and-store tests: make tokens from
#: the two test roles and write the KV path. No root, no sudo.
_STORE_LOGIN_POLICY = """
path "auth/token/create/e2e-store" { capabilities = ["update"] }
path "auth/token/create/e2e-with-parent" { capabilities = ["update"] }
path "secret/data/e2e-store/*" { capabilities = ["create", "read", "update"] }
"""


def _seed_token_store(addr: str) -> None:
    """Two token roles (orphan and not) and the policy MEHO's login gets."""
    root = _root_client(addr)
    root.sys.create_or_update_policy(name="e2e-store-login", policy=_STORE_LOGIN_POLICY)
    root.sys.create_or_update_policy(
        name="e2e-store-reader",
        policy='path "secret/data/e2e-store/*" {\n  capabilities = ["read"]\n}\n',
    )
    for role_name, orphan in (("e2e-store", True), ("e2e-with-parent", False)):
        root.auth.token.create_or_update_role(
            role_name=role_name, allowed_policies=["e2e-store-reader"], orphan=orphan
        )


def _production_like_login(addr: str) -> Any:
    """MEHO's login as in production: a normal token with no parent, revoked at the end.

    A JWT login token has no parent token, and ``vault_client_for_operator``
    revokes it when the block ends. So does this one; only the way the token
    is obtained differs (dev mode has no JWT auth method).
    """

    @asynccontextmanager
    async def _login(
        _operator: Any, *, role: str | None = None, mount_path: str | None = None
    ) -> AsyncIterator[hvac.Client]:
        login = _root_client(addr).auth.token.create_orphan(policies=["e2e-store-login"], ttl="10m")
        client = hvac.Client(url=addr, token=login["auth"]["client_token"])
        try:
            yield client
        finally:
            client.auth.token.revoke_self()

    return _login


def _live_accessors(addr: str) -> set[str]:
    listing = _root_client(addr).auth.token.list_accessors()
    return set(listing["data"]["keys"]) if listing else set()


@pytest.mark.asyncio
async def test_token_create_and_store_keeps_the_token_valid_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The stored token works after the call; it is in no result or audit row.

    MEHO's own login (not root) ends, and is revoked, when the call ends. The
    new token is an orphan, so it stays valid: ``lookup-self`` with it works.
    """
    target, addr = vault_e2e
    _seed_token_store(addr)
    monkeypatch.setattr(_auth_vault, "vault_client_for_operator", _production_like_login(addr))

    result = await dispatch(
        operator=_make_operator(sub="op-token-store"),
        connector_id="vault-1.x",
        op_id="vault.token.create_and_store",
        target=target,
        params={
            "role_name": "e2e-store",
            "ttl": "30m",
            "store": {"vault_kv": {"path": "e2e-store/app"}},
        },
        _approved=True,
    )

    assert result.status == "ok", result.error
    assert result.result["stored_to"]["kind"] == "vault_kv"
    assert "e2e-store-reader" in result.result["policies"]
    stored = _root_client(addr).secrets.kv.v2.read_secret_version(
        path="e2e-store/app", mount_point=_KV_MOUNT, raise_on_deleted_version=True
    )["data"]["data"]
    token = stored["token"]
    looked_up = hvac.Client(url=addr, token=token).auth.token.lookup_self()["data"]
    assert looked_up["accessor"] == result.result["accessor"]
    assert looked_up["orphan"] is True
    assert token not in json.dumps(result.model_dump(mode="json"))
    row = await _assert_audited(
        "vault.token.create_and_store",
        operator_sub="op-token-store",
        expected_op_class="credential_mint",
    )
    assert token not in json.dumps([row.payload, row.raw_payload], default=str)


@pytest.mark.asyncio
async def test_token_create_and_store_with_a_parent_leaves_no_token_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A role without ``orphan=true``: the call fails and no new token is left."""
    target, addr = vault_e2e
    _seed_token_store(addr)
    monkeypatch.setattr(_auth_vault, "vault_client_for_operator", _production_like_login(addr))
    before = _live_accessors(addr)

    result = await dispatch(
        operator=_make_operator(sub="op-token-store-parent"),
        connector_id="vault-1.x",
        op_id="vault.token.create_and_store",
        target=target,
        params={
            "role_name": "e2e-with-parent",
            "store": {"vault_kv": {"path": "e2e-store/parent"}},
        },
        _approved=True,
    )

    assert result.status == "error"
    assert "orphan=true" in result.extras["remediation"]
    assert _live_accessors(addr) <= before


@pytest.mark.asyncio
async def test_token_create_and_store_keeps_a_path_made_in_the_meantime_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A new path is created with ``cas=0``: a path another writer made first is kept.

    The patch handler is replaced by one that reads the path as missing,
    which is what happens when the other writer lands right after the
    read. The put then runs with ``cas=0`` against the real Vault, which
    refuses it; the other writer's fields stay and no new token is left.
    """
    from meho_backplane.connectors.vault import ops as kv_ops

    target, addr = vault_e2e
    _seed_token_store(addr)
    monkeypatch.setattr(_auth_vault, "vault_client_for_operator", _production_like_login(addr))
    root = _root_client(addr)
    root.secrets.kv.v2.create_or_update_secret(
        path="e2e-store/raced", secret={"owner": "other-writer"}, mount_point=_KV_MOUNT
    )
    before = _live_accessors(addr)

    async def _read_as_missing(*_args: Any) -> dict[str, Any]:
        raise hvac.exceptions.InvalidPath("no secret")

    monkeypatch.setattr(kv_ops, "vault_kv_patch", _read_as_missing)

    result = await dispatch(
        operator=_make_operator(sub="op-token-store-raced"),
        connector_id="vault-1.x",
        op_id="vault.token.create_and_store",
        target=target,
        params={
            "role_name": "e2e-store",
            "store": {"vault_kv": {"path": "e2e-store/raced"}},
        },
        _approved=True,
    )

    assert result.status == "error"
    assert "could not be written" in result.extras["remediation"]
    stored = root.secrets.kv.v2.read_secret_version(
        path="e2e-store/raced", mount_point=_KV_MOUNT, raise_on_deleted_version=True
    )["data"]["data"]
    assert stored == {"owner": "other-writer"}
    assert _live_accessors(addr) <= before


# ---------------------------------------------------------------------------
# auth group — JWT/OIDC login roles and mount config
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_auth_jwt_role_write_read_list_and_config_against_dev_vault(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """role.write creates a login role; a later write of one field keeps the rest.

    The second write gives only ``token_ttl``. Vault would set a missing
    ``role_type`` back to ``oidc`` (and then refuse the write, because an
    oidc role needs redirect URIs), so MEHO sends the current ``role_type``
    and ``bound_claims_type`` again. Every other field reads back as before. config.read returns the
    seeded issuer and default role. Audit classes: ``write`` for the write,
    ``other`` for the two single reads, ``read`` for the list.
    """
    target, addr = vault_e2e
    role_path = f"auth/{_JWT_MOUNT}/role/e2e-login"
    created = await dispatch(
        operator=_make_operator(sub="op-jwt-role-write"),
        connector_id="vault-1.x",
        op_id="vault.auth.jwt.role.write",
        target=target,
        params={
            "mount": _JWT_MOUNT,
            "role_name": "e2e-login",
            "role_type": "jwt",
            "user_claim": "sub",
            "groups_claim": "groups",
            "bound_audiences": ["meho-e2e"],
            "token_policies": ["default"],
            "token_ttl": "1h",
        },
        _approved=True,
    )
    assert created.status == "ok", created.error
    assert created.result["written"] is True
    assert "new logins" in created.result["note"]
    await _assert_audited(
        "vault.auth.jwt.role.write", operator_sub="op-jwt-role-write", expected_op_class="write"
    )

    before = _root_client(addr).read(role_path)["data"]
    assert before["token_ttl"] == 3600

    changed = await dispatch(
        operator=_make_operator(sub="op-jwt-role-change"),
        connector_id="vault-1.x",
        op_id="vault.auth.jwt.role.write",
        target=target,
        params={"mount": _JWT_MOUNT, "role_name": "e2e-login", "token_ttl": "4h"},
        _approved=True,
    )
    assert changed.status == "ok", changed.error
    assert changed.result["settings"] == {"token_ttl": "4h"}
    assert changed.result["kept_from_current_role"] == {
        "role_type": "jwt",
        "bound_claims_type": "string",
    }
    after = _root_client(addr).read(role_path)["data"]
    assert set(after) == set(before)
    assert {k for k in before if before[k] != after[k]} == {"token_ttl"}
    assert after["token_ttl"] == 4 * 3600

    read = await dispatch(
        operator=_make_operator(sub="op-jwt-role-read"),
        connector_id="vault-1.x",
        op_id="vault.auth.jwt.role.read",
        target=target,
        params={"mount": _JWT_MOUNT, "role_name": "e2e-login"},
    )
    assert read.status == "ok", read.error
    assert read.result == after
    await _assert_audited(
        "vault.auth.jwt.role.read", operator_sub="op-jwt-role-read", expected_op_class="read"
    )

    listing = await dispatch(
        operator=_make_operator(sub="op-jwt-role-list"),
        connector_id="vault-1.x",
        op_id="vault.auth.jwt.role.list",
        target=target,
        params={"mount": _JWT_MOUNT},
    )
    assert listing.status == "ok", listing.error
    assert listing.result == {"mount": _JWT_MOUNT, "keys": ["e2e-login"]}
    await _assert_audited(
        "vault.auth.jwt.role.list", operator_sub="op-jwt-role-list", expected_op_class="read"
    )

    config = await dispatch(
        operator=_make_operator(sub="op-jwt-config-read"),
        connector_id="vault-1.x",
        op_id="vault.auth.jwt.config.read",
        target=target,
        params={"mount": _JWT_MOUNT},
    )
    assert config.status == "ok", config.error
    assert config.result["bound_issuer"] == "https://issuer.example.test"
    assert config.result["default_role"] == "e2e-login"
    assert "oidc_client_secret" not in config.result
    await _assert_audited(
        "vault.auth.jwt.config.read",
        operator_sub="op-jwt-config-read",
        expected_op_class="read",
    )


# ---------------------------------------------------------------------------
# userpass: a password MEHO makes and stores, and turning a login off and on
# ---------------------------------------------------------------------------


async def _dispatch_approved(
    target: _VaultTarget, op_id: str, params: dict[str, Any], sub: str
) -> Any:
    """Run an approval-gated op as if a person had approved it."""
    return await dispatch(
        operator=_make_operator(sub=sub),
        connector_id="vault-1.x",
        op_id=op_id,
        target=target,
        params=params,
        _approved=True,
    )


@pytest.mark.asyncio
async def test_userpass_generated_password_is_only_in_kv_and_works_once(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """Create with ``generate_password``: the password is in KV and nowhere else."""
    target, addr = vault_e2e
    params = {
        "username": "gen-user",
        "generate_password": {"path": "labs/gen-user"},
        "token_policies": ["default"],
    }
    first = await _dispatch_approved(target, "vault.auth.userpass.write", params, "op-gen-1")
    assert first.status == "ok", first.error
    assert first.result["credential_generated"] is True
    assert first.result["stored_mount"] == "secret"
    assert first.result["stored_path"] == "labs/gen-user"
    assert first.result["stored_field"] == "password"

    root = _root_client(addr)
    stored = root.secrets.kv.v2.read_secret_version(
        path="labs/gen-user", mount_point="secret", raise_on_deleted_version=True
    )["data"]["data"]["password"]
    assert stored not in json.dumps(first.result)
    login = _root_client(addr).auth.userpass.login(
        username="gen-user", password=stored, mount_point="userpass"
    )
    assert login["auth"]["client_token"]
    row = await _assert_audited(
        "vault.auth.userpass.write", operator_sub="op-gen-1", expected_op_class="credential_write"
    )
    assert stored not in json.dumps(row.payload, default=str)

    # A second run changes nothing: same version in KV, same password.
    second = await _dispatch_approved(target, "vault.auth.userpass.write", params, "op-gen-2")
    assert second.status == "ok", second.error
    assert second.result["written"] is False
    again = root.secrets.kv.v2.read_secret_version(path="labs/gen-user", mount_point="secret")
    assert again["data"]["metadata"]["version"] == 1
    assert again["data"]["data"]["password"] == stored


def _token_policies(addr: str, username: str) -> list[str]:
    data = _root_client(addr).auth.userpass.read_user(username=username, mount_point="userpass")
    return sorted(data["data"]["token_policies"])


@pytest.mark.asyncio
async def test_userpass_rotated_password_keeps_the_login_policies(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """A rotation sets only the new password: Vault keeps the login's policies."""
    target, addr = vault_e2e
    root = _root_client(addr)
    root.auth.userpass.create_or_update_user(
        username="rot-keep",
        password="made-up-start",
        token_policies=["default", "e2e-rot-a", "e2e-rot-b"],
        mount_point="userpass",
    )
    before = _token_policies(addr, "rot-keep")
    assert before == ["default", "e2e-rot-a", "e2e-rot-b"]

    result = await _dispatch_approved(
        target,
        "vault.auth.userpass.write",
        {"username": "rot-keep", "generate_password": {"path": "labs/rot-keep"}, "rotate": True},
        "op-rot-keep",
    )

    assert result.status == "ok", result.error
    assert result.result["credential_generated"] is True
    assert _token_policies(addr, "rot-keep") == before
    stored = root.secrets.kv.v2.read_secret_version(
        path="labs/rot-keep", mount_point=_KV_MOUNT, raise_on_deleted_version=True
    )["data"]["data"]["password"]
    login = _root_client(addr).auth.userpass.login(
        username="rot-keep", password=stored, mount_point="userpass"
    )
    assert sorted(login["auth"]["token_policies"]) == before


@pytest.mark.asyncio
async def test_userpass_rotation_needs_only_the_login_path_and_the_kv_path(
    vault_e2e: tuple[_VaultTarget, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A role with create, update and read on the login path and the KV path can rotate."""
    target, addr = vault_e2e
    root = _root_client(addr)
    root.auth.userpass.create_or_update_user(
        username="rot-narrow",
        password="made-up-start",
        token_policies=["default"],
        mount_point="userpass",
    )
    root.sys.create_or_update_policy(
        name="e2e-rotate-narrow",
        policy=(
            'path "auth/userpass/users/rot-narrow" '
            '{ capabilities = ["create", "update", "read"] }\n'
            f'path "{_KV_MOUNT}/data/labs/rot-narrow" '
            '{ capabilities = ["create", "update", "read"] }\n'
        ),
    )

    @asynccontextmanager
    async def _narrow_login(
        _operator: Any, *, role: str | None = None, mount_path: str | None = None
    ) -> AsyncIterator[hvac.Client]:
        login = _root_client(addr).auth.token.create(
            policies=["e2e-rotate-narrow"], no_default_policy=True, ttl="10m"
        )
        token = login["auth"]["client_token"]
        try:
            yield hvac.Client(url=addr, token=token)
        finally:
            _root_client(addr).auth.token.revoke(token)

    monkeypatch.setattr(_auth_vault, "vault_client_for_operator", _narrow_login)

    result = await _dispatch_approved(
        target,
        "vault.auth.userpass.write",
        {
            "username": "rot-narrow",
            "generate_password": {"path": "labs/rot-narrow"},
            "rotate": True,
        },
        "op-rot-narrow",
    )

    assert result.status == "ok", result.error
    stored = root.secrets.kv.v2.read_secret_version(
        path="labs/rot-narrow", mount_point=_KV_MOUNT, raise_on_deleted_version=True
    )["data"]["data"]["password"]
    login = _root_client(addr).auth.userpass.login(
        username="rot-narrow", password=stored, mount_point="userpass"
    )
    assert login["auth"]["client_token"]
    assert _token_policies(addr, "rot-narrow") == ["default"]


@pytest.mark.asyncio
async def test_kv_generate_stores_a_value_that_meets_the_rules_and_shows_it_nowhere(
    vault_e2e: tuple[_VaultTarget, str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """``vault.kv.generate``: the value is in KV only, a repeat changes nothing, rotate adds one.

    The value is not in the result, the audit row, the approval preview or
    any log line (structlog events and standard logging records).
    """
    caplog.set_level(logging.DEBUG)
    target, addr = vault_e2e
    root = _root_client(addr)
    root.secrets.kv.v2.create_or_update_secret(
        path="labs/generated", secret={"username": "svc-user"}, mount_point=_KV_MOUNT
    )
    params = {
        "path": "labs/generated",
        "length": 20,
        "min_special": 1,
        "special_chars": "!#-_",
        "max_repeat": 2,
    }

    with capture_logs() as first_logs:
        first = await _dispatch_approved(target, "vault.kv.generate", params, "op-kvgen-1")
    assert first.status == "ok", first.error
    assert first.result == {
        "mount": _KV_MOUNT,
        "path": "labs/generated",
        "field": "password",
        "version": 2,
        "generated": True,
    }
    stored = root.secrets.kv.v2.read_secret_version(
        path="labs/generated", mount_point=_KV_MOUNT, raise_on_deleted_version=True
    )["data"]["data"]
    value = stored["password"]
    assert stored["username"] == "svc-user"
    assert len(value) == 20
    assert any(c in "!#-_" for c in value)
    assert all(not (a == b == c) for a, b, c in zip(value, value[1:], value[2:], strict=False))
    assert value not in json.dumps(first.result)
    row = await _assert_audited(
        "vault.kv.generate", operator_sub="op-kvgen-1", expected_op_class="credential_mint"
    )
    assert value not in json.dumps(row.payload, default=str)
    assert first_logs, "the run logged nothing, so the log check would prove nothing"
    assert value not in repr(first_logs)

    # The approval preview, built the way the approval step builds it.
    card = await live_card(
        _make_operator(sub="op-kvgen-1"),
        connector_id="vault-1.x",
        op_id="vault.kv.generate",
        target=target,
        params=params,
    )
    assert card is not None
    assert card["preview"]["path"] == "labs/generated"
    assert value not in json.dumps(card, default=str)

    # A second run changes nothing: same version, same value.
    with capture_logs() as second_logs:
        second = await _dispatch_approved(target, "vault.kv.generate", params, "op-kvgen-2")
    assert second.status == "ok", second.error
    assert second.result["generated"] is False
    assert second.result["version"] == 2
    again = root.secrets.kv.v2.read_secret_version(path="labs/generated", mount_point=_KV_MOUNT)
    assert again["data"]["metadata"]["version"] == 2
    assert again["data"]["data"]["password"] == value

    # rotate writes a new version with a new value and keeps the other field.
    with capture_logs() as rotate_logs:
        rotated = await _dispatch_approved(
            target, "vault.kv.generate", {**params, "rotate": True}, "op-kvgen-3"
        )
    assert rotated.status == "ok", rotated.error
    assert rotated.result["version"] == 3
    assert rotated.result["generated"] is True
    latest = root.secrets.kv.v2.read_secret_version(path="labs/generated", mount_point=_KV_MOUNT)
    new_value = latest["data"]["data"]["password"]
    assert new_value != value
    assert latest["data"]["data"]["username"] == "svc-user"
    assert value not in repr(second_logs)
    assert new_value not in repr(rotate_logs)
    assert new_value not in json.dumps(rotated.result)
    for record in caplog.records:
        line = record.getMessage() + repr(record.__dict__)
        assert value not in line
        assert new_value not in line


@pytest.mark.asyncio
async def test_userpass_disable_blocks_login_and_enable_restores_it(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """Disable: the login fails. Enable: it works again. A repeat changes nothing."""
    target, addr = vault_e2e
    root = _root_client(addr)
    password = "switch-user-pw-9f3a-test"
    root.auth.userpass.create_or_update_user(
        username="switch-user", password=password, policies=["default"], mount_point="userpass"
    )
    assert _root_client(addr).auth.userpass.login(
        username="switch-user", password=password, mount_point="userpass"
    )["auth"]["client_token"]

    off = await _dispatch_approved(
        target,
        "vault.auth.userpass.disable",
        {"username": "switch-user", "revoke_tokens": True},
        "op-switch-off",
    )
    assert off.status == "ok", off.error
    assert off.result["disabled"] is True
    assert off.result["revoke_requested"] is True
    with pytest.raises(hvac.exceptions.Forbidden):
        _root_client(addr).auth.userpass.login(
            username="switch-user", password=password, mount_point="userpass"
        )

    off_again = await _dispatch_approved(
        target, "vault.auth.userpass.disable", {"username": "switch-user"}, "op-switch-off-2"
    )
    assert off_again.result["changed"] is False

    on = await _dispatch_approved(
        target, "vault.auth.userpass.enable", {"username": "switch-user"}, "op-switch-on"
    )
    assert on.status == "ok", on.error
    assert on.result["disabled"] is False
    assert _root_client(addr).auth.userpass.login(
        username="switch-user", password=password, mount_point="userpass"
    )["auth"]["client_token"]


@pytest.mark.asyncio
async def test_userpass_disable_with_revoke_tokens_ends_open_tokens_for_good(
    vault_e2e: tuple[_VaultTarget, str],
) -> None:
    """Revoked tokens stay dead after enable, also one from a login typed in capitals."""
    target, addr = vault_e2e
    root = _root_client(addr)
    password = "revoke-user-pw-9f3a-test"
    root.auth.userpass.create_or_update_user(
        username="revoke-user", password=password, policies=["default"], mount_point="userpass"
    )
    holders = []
    for typed in ("revoke-user", "REVOKE-USER"):
        token = _root_client(addr).auth.userpass.login(
            username=typed, password=password, mount_point="userpass"
        )["auth"]["client_token"]
        holder = hvac.Client(url=addr, token=token)
        assert holder.is_authenticated()
        holders.append(holder)

    result = await _dispatch_approved(
        target,
        "vault.auth.userpass.disable",
        {"username": "revoke-user", "revoke_tokens": True},
        "op-revoke",
    )
    assert result.status == "ok", result.error
    on = await _dispatch_approved(
        target, "vault.auth.userpass.enable", {"username": "revoke-user"}, "op-revoke-on"
    )
    assert on.status == "ok", on.error

    # Vault revokes in the background; allow a short wait. The login is enabled
    # again here, so a token that still works was not revoked.
    import asyncio

    for _ in range(20):
        if not any(holder.is_authenticated() for holder in holders):
            break
        await asyncio.sleep(0.25)
    assert [holder.is_authenticated() for holder in holders] == [False, False]
    assert _root_client(addr).auth.userpass.login(
        username="revoke-user", password=password, mount_point="userpass"
    )["auth"]["client_token"]
