# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""VaultConnector — HashiCorp Vault connector reference implementation.

This module is the proof step for the G0.2 abstraction (Initiative #223)
**and** the reference proof that the G0.6 operation substrate (Initiative
#388) round-trips against already-shipped connector code. The
OIDC-login-then-read pattern already implemented in
:mod:`meho_backplane.auth.vault` is reused through module-level references
so the existing test seams (``vault_module._build_client`` monkeypatches)
remain valid without duplication.

Auth model: ``shared_service_account`` — every operator's JWT is
forwarded to Vault's JWT/OIDC auth method bound to the ``meho-mcp``
role. The resulting Vault token is per-request and revoked on context
exit (behaviour inherited from
:func:`~meho_backplane.auth.vault.vault_client_for_operator`).

Target contract (G0.3 #224, operator-aware dispatch G0.8-T3 #629):

The connector is typed against the real
:class:`~meho_backplane.targets.schemas.Target`. It reads Vault's
**address**, namespace, and timeout from
:func:`~meho_backplane.settings.get_settings` — there is one Vault, so
those stay deployment-global. The JWT **role** and the JWT auth-method
**mount path** are per-target as of #3274: a dispatch ``Target``
advertising ``extras["vault_role"]`` (and optionally
``extras["vault_mount"]``) logs in under that dedicated role, so a
governed teardown's ``vault.kv.delete`` runs under a narrow role
(``meho-teardown``) instead of the shared ``meho-mcp`` identity; a
target naming neither key keeps today's settings-global role byte-for-
byte. The KV, auth, policy, identity and token handlers resolve this off
the threaded ``Target`` via
:func:`~meho_backplane.connectors.vault.target_auth.vault_client_for_target`.
``probe``/``fingerprint`` still accept ``Target | None`` and ignore the
value entirely — ``/sys/health`` is unauthenticated, so no role
applies. The operator's bearer token is **not** on
the persisted ``Target`` row (a per-request token must not be
persisted on a shared target); typed KV/auth/sys handlers read it from
the request-scoped :class:`~meho_backplane.auth.operator.Operator` the
dispatcher threads (see
:func:`~meho_backplane.operations._branches.dispatch_typed`).

Operation dispatch (post-G0.6-T-Refactor-Vault):

Operations are **no longer** routed through an in-code ``_op_map``.
The full per-op surface lives in the ``endpoint_descriptor`` table;
:func:`~meho_backplane.connectors.vault.ops.register_vault_typed_operations`
is the upsert helper the lifespan calls at startup. Operation execution
flows through :func:`meho_backplane.operations.dispatch`, which handles
parameter validation, the policy gate, audit-log write, broadcast
publish, and JSONFlux reduction in one place. The connector's
:meth:`VaultConnector.execute` method is now a thin shim that delegates
to :func:`dispatch` so operator-less callers
(:mod:`meho_backplane.auth.vault.vault_readiness_probe`) keep working
unchanged while the typed-op pipeline carries the real semantics. The
pre-G0.6 chassis route at ``/api/v1/connectors/{product}/{op_id}`` that
used to depend on this shim was deprecated and removed by G0.6-T11
(#412); the canonical dispatch surface is ``POST /api/v1/operations/call``.
Operator-aware callers (``/api/v1/health`` post-refactor, the
``/api/v1/operations/call_operation`` meta-tool, MCP ``call_operation``)
construct the :class:`~meho_backplane.auth.operator.Operator` and call
:func:`dispatch` directly.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import hvac.exceptions
import requests.exceptions
import structlog
from packaging.version import InvalidVersion, Version

import meho_backplane.auth.vault as _auth_vault
from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.execute_shim import dispatch_as_shim
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.connectors.target_form import TargetField
from meho_backplane.settings import get_settings
from meho_backplane.targets.schemas import Target

__all__ = ["OpenBaoConnector", "VaultConnector"]

_log = structlog.get_logger(__name__)


# Nil UUID: the tenant of the system operator the old ``execute`` shim runs
# as (see :mod:`meho_backplane.connectors._shared.execute_shim`). Typed
# operations are global rows, so the value lands only on the audit row.
# ``tenant_scope`` keeps its own copy, and a test pins the two equal.
_SYSTEM_TENANT_ID: UUID = UUID(int=0)

# OpenBao is the open-source fork of Vault and starts at 2.0. Its health
# answer never has the ``enterprise`` key that every HashiCorp Vault
# answer has. Together: no ``enterprise`` key and a version of 2.0 or
# higher means OpenBao. A Vault too old to send the key is below 2.0.
_OPENBAO_FIRST_MAJOR: int = 2


def _is_openbao(payload: dict[str, Any], version: str | None) -> bool:
    """True when a ``/sys/health`` answer comes from OpenBao, not HashiCorp Vault."""
    if "enterprise" in payload or not isinstance(version, str):
        return False
    try:
        return Version(version).major >= _OPENBAO_FIRST_MAJOR
    except InvalidVersion:
        return False


class VaultConnector(Connector):
    """HashiCorp Vault connector — shared_service_account auth via OIDC.

    Registered against the v2 connector registry as
    ``(product="vault", version="1.x", impl_id="vault")`` so the G0.6
    dispatcher's :func:`~meho_backplane.connectors.resolver.resolve_connector`
    can pick it for a target whose fingerprint reports a Vault 1.x
    version. The v1-style :func:`~meho_backplane.connectors.registry.register_connector`
    entry point is **not** used for this connector post-refactor — the
    parallel v2 entry is the canonical registration.

    :attr:`supported_version_range` is ``>=1.18,<2.0``, the lines HashiCorp
    still supports. OpenBao has its own class, :class:`OpenBaoConnector`,
    because one class holds one range and OpenBao 2.x overlaps the numbers
    of HashiCorp Vault 2.x. ``strict_version_range`` makes the fallback
    registration respect the range too, so a known version outside it
    (Vault below 1.18, Vault 2.x) gets no connector. A target with no known
    version still resolves here.
    """

    #: The probe checks MEHO's own Vault connection, not the target: it is
    #: MEHO's own secret path, so the shared probe net leaves it out.
    probes_meho_secret_store = True

    product = "vault"
    version = "1.x"
    impl_id = "vault"
    supported_version_range = ">=1.18,<2.0"
    strict_version_range = True
    target_fields = (
        TargetField(
            key="vault_role",
            label="Login role",
            help="The JWT role MEHO logs in under for this target. Empty: the server's role.",
        ),
        TargetField(
            key="vault_mount",
            label="Login mount",
            help="The mount of the JWT auth method with the role. Empty: the server's mount.",
        ),
    )
    # No secret is stored: MEHO forwards the caller's own login to Vault.
    credential_ways = ()
    test_operation: str | None = "vault.sys.policy.list"

    async def fingerprint(
        self,
        target: Target | None,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Canonical fingerprint from ``GET /v1/sys/health``.

        Tells HashiCorp Vault from OpenBao (they share this connector and
        the same API): an OpenBao server gives vendor and product
        ``openbao``, a HashiCorp server gives ``hashicorp`` and ``vault``.
        See :func:`_is_openbao` for the rule.

        Reuses :func:`~meho_backplane.auth.vault._build_client` so the
        existing test seam applies and the vault_timeout / namespace
        settings are respected without duplicating the client-
        construction logic. ``target`` is part of the
        :class:`~meho_backplane.connectors.base.Connector` ABC contract
        but unused — Vault connection params come from settings.
        ``operator`` is also unused: the ``/sys/health`` endpoint is
        unauthenticated, so the route operator has no role here. The
        argument exists for ABC signature parity (G0.16-T4 #1306
        widened the ABC to support per-operator Vault credential reads
        on the connectors that need them).
        """
        del operator  # unused — health endpoint is unauthenticated
        settings = get_settings()
        client = _auth_vault._build_client(settings)
        payload = await _auth_vault._to_thread_read_health(client)

        version: str | None = None
        build: str | None = None
        extras: dict[str, Any] = {}
        vendor, product = "hashicorp", "vault"

        if isinstance(payload, dict):
            version = payload.get("version")
            build = payload.get("build_date")
            extras = {
                "cluster_id": payload.get("cluster_id"),
                "cluster_name": payload.get("cluster_name"),
                "sealed": payload.get("sealed"),
                "standby": payload.get("standby"),
                "replication_dr_mode": payload.get("replication_dr_mode"),
                "replication_performance_mode": payload.get("replication_performance_mode"),
            }
            if _is_openbao(payload, version):
                vendor, product = "openbao", "openbao"

        return FingerprintResult(
            vendor=vendor,
            product=product,
            version=version,
            build=build,
            reachable=True,
            probed_at=datetime.now(UTC),
            probe_method="GET /v1/sys/health",
            extras=extras,
        )

    async def probe(self, target: Target | None) -> ProbeResult:
        """Lightweight reachability check via unauthenticated ``/v1/sys/health``.

        Reuses :func:`~meho_backplane.auth.vault._build_client` so the
        test seam (``monkeypatch.setattr(vault_module, "_build_client",
        fake)``) applies to this method as well, keeping the existing
        ``test_auth_vault.py`` suite green after
        ``vault_readiness_probe`` is refactored to delegate here.

        The ``reason`` field carries the same detail strings that
        :func:`~meho_backplane.auth.vault.vault_readiness_probe`
        previously embedded directly (``"sealed=False"``, ``"sealed"``,
        ``"uninitialized"``, ``"http_429"``, etc.) — callers that need
        the old ``detail`` shape map from ``reason``.
        """
        settings = get_settings()
        client = _auth_vault._build_client(settings)
        try:
            payload = await _auth_vault._to_thread_read_health(client)
        except (
            requests.exceptions.ConnectionError,
            requests.exceptions.Timeout,
        ) as exc:
            return ProbeResult(
                ok=False,
                reason=f"unreachable: {type(exc).__name__}",
                probed_at=datetime.now(UTC),
            )
        except (hvac.exceptions.VaultError, _auth_vault.VaultClientError) as exc:
            # A VaultClientError here is a redirect that was not followed.
            return ProbeResult(
                ok=False,
                reason=f"vault_error: {type(exc).__name__}",
                probed_at=datetime.now(UTC),
            )

        ok, detail = _auth_vault._classify_health_response(payload)
        return ProbeResult(ok=ok, reason=detail, probed_at=datetime.now(UTC))

    async def execute(
        self,
        target: Target | None,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        """Old shim: run the operation through the dispatcher as a system operator.

        See :func:`~meho_backplane.connectors._shared.execute_shim.dispatch_as_shim`.
        The audit name stays ``system:vault-connector-shim`` for the OpenBao
        subclass too.
        """
        return await dispatch_as_shim(self, target, op_id, params, shim_name="vault")


class OpenBaoConnector(VaultConnector):
    """OpenBao 2.x, served by the same code as :class:`VaultConnector`.

    OpenBao speaks the same API as HashiCorp Vault. It registers under the
    same product slug ``vault``, so a target of product ``vault`` on an
    OpenBao server resolves here: the resolver picks this class by the
    version range and by the probed product. HashiCorp Vault 2.x uses the
    same numbers, so ``fingerprint_products`` limits this class to a target
    whose probe found OpenBao. The operations stay registered once, under
    ``vault-1.x``; this class adds only the range.
    """

    version = "2.x"
    impl_id = "vault-openbao"
    supported_version_range = ">=2.0,<3.0"
    fingerprint_products = frozenset({"openbao"})
    # The test read is written under the Vault line (vault-1.x). This class has no
    # operation rows of its own, so it declares none.
    test_operation = None
