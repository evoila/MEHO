# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Authenticated health endpoints — liveness probe + federation-proof deep check.

Two routes with deliberately different privilege requirements:

* ``GET /api/v1/health/live`` — a **cheap liveness probe** for
  low-privilege / monitoring principals. Requires only a valid JWT
  (any tenant role, including ``read_only``) and reports operator
  identity plus DB-migration liveness. Its code path never touches
  Vault: no connector call, no per-operator credential federation,
  no secret read.
* ``GET /api/v1/health`` — the **federation-proof deep check**, gated
  at :data:`~meho_backplane.auth.operator.TenantRole.OPERATOR` via
  :func:`~meho_backplane.auth.rbac.require_role`. Every call drives a
  live Vault JWT/OIDC login plus a KV v2 secret read under the
  caller's identity, so least privilege demands the gate: a
  ``read_only`` principal receives 403 ``insufficient_role`` before
  any Vault credential is federated. Low-privilege monitoring callers
  that only need "is the process up?" use ``/health/live`` instead.

The deep check is the load-bearing integration point for Goal #11's
smoke test. A single call exercises the entire authn / authz /
federation chain end-to-end:

1. The :func:`~meho_backplane.middleware.verify_jwt_and_bind` dependency
   runs :func:`~meho_backplane.auth.jwt.verify_jwt` against the incoming
   ``Authorization: Bearer <jwt>`` header, validates the JWT against
   Keycloak's JWKS, and binds the resulting ``operator_sub`` into
   structlog's contextvars (so every log line under this request carries
   the operator's identity).
2. The handler dispatches to
   :class:`~meho_backplane.connectors.vault.VaultConnector` (via the
   connector registry), which forwards the *same* validated JWT to
   Vault's JWT/OIDC auth method. Vault verifies the JWT against its own
   configured trust of Keycloak (via the ``meho-mcp`` role) and issues a
   Vault token bound to the operator's identity.
3. The handler reads ``secret/meho/test/federation`` (KV v2) using the
   per-operator Vault token. The read is the **federation proof**: if
   Vault's audit log shows this operator's ``sub`` against the read,
   the entire chain is wired correctly.
4. The handler returns a structured JSON document carrying operator
   identity, Vault status, and a placeholder for DB migration state
   (which G2.3 will wire). The CLI's ``meho status`` command renders
   this for the operator.

Failure handling is **never** a 5xx. Vault unreachable, Vault role
denied, secret read failure — each surfaces as the corresponding flag
on the response with a structured ``detail`` string the smoke test can
read. The authentication failure modes (missing / expired / tampered
JWT) are the responsibility of :func:`verify_jwt` and remain 401s; that
is the only error class operators routinely chase against this endpoint.

Detail strings deliberately surface only exception class names, never
their messages, so a misconfigured Vault role can't leak operator-
controllable URL substrings into a successful 200 response.

Backend-agnostic federation proof (#2231)
=========================================

The four-step chain above describes the Vault deployment — the default
and, until #2230, the only credential backend. The proof is now
dispatched on ``config.credentialBackend`` / ``CREDENTIAL_BACKEND``: a
Vault install takes the ``vault.kv.read_hidden`` path
(:func:`_probe_vault_federation`, zero migration); any other backend
(``gsm`` on a GCP-native install) reads its designated probe secret
through the credential-backend seam (:func:`_probe_backend_federation`).
Either way the response shape is identical — the ``vault`` field carries
whichever backend's federation status — so the CLI ``meho status`` and
the ``meho_status`` MCP tool render a GSM install exactly as they render
a Vault one. The ``gsm`` probe reads under MEHO's own deployment identity
(SA-direct, #2230), so its probe secret is reachable without the
per-operator Vault tenant-scope exemption in
:data:`~meho_backplane.connectors.vault.tenant_scope.PLATFORM_EXEMPT_PATHS`
(that guard is on the Vault op path only).
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict

from meho_backplane.auth.approval_sign_in_flow import (
    ApprovalSignInStatus,
    read_approval_sign_in,
    read_web_approval_sign_in,
)
from meho_backplane.auth.delegation import resolve_actor_sub
from meho_backplane.auth.jwt import verify_jwt_allow_unchosen
from meho_backplane.auth.operator import Operator, TenantMembership, TenantRole, group_grant
from meho_backplane.auth.rbac import require_role
from meho_backplane.auth.store_errors import log_without_store_text
from meho_backplane.auth.tenant_admins import admin_count
from meho_backplane.checks.watchdog import sensor_runner_liveness
from meho_backplane.connector_packages import ConnectorPackage, installed_connector_packages
from meho_backplane.connectors._shared.credential_backend import (
    UnknownCredentialBackendError,
    resolve_credential_backend,
    split_credential_ref,
)
from meho_backplane.db.migrations import DbMigrationStatus, db_migration_status
from meho_backplane.features import build_features_block
from meho_backplane.health import readiness_snapshot
from meho_backplane.mcp.registry import (
    ToolSurface,
    all_tools_for,
    get_tool,
    has_addon_gated_tools,
    registered_tool_names,
    role_at_least,
    surface_visible,
    tool_surface,
)
from meho_backplane.mcp.schemas import PROTOCOL_VERSION
from meho_backplane.mcp.server import mcp_session_id_capture_mode
from meho_backplane.middleware import verify_jwt_and_bind
from meho_backplane.operations import dispatch
from meho_backplane.operations.addon_pairing import AddonPairingService
from meho_backplane.operations.addon_pairing_contract import is_contract_compatible
from meho_backplane.operations.catalog_release import catalog_release_status
from meho_backplane.operations.unpriced_model import is_model_priced
from meho_backplane.settings import get_settings
from meho_backplane.version import build_git_sha
from meho_backplane.yolo_mode import yolo_mode_active, yolo_mode_label

__all__ = ["build_health_response", "router"]

#: Vault backend kind — the schemeless default (``config.credentialBackend`` /
#: ``CREDENTIAL_BACKEND`` default). When the deployment runs on Vault the
#: federation proof takes the unchanged :func:`_probe_vault_federation`
#: dispatch path; any other backend routes through the credential-backend
#: seam (:func:`_probe_backend_federation`).
_VAULT_BACKEND_KIND: str = "vault"

#: Hardcoded path inside the Vault KV v2 mount used to prove the
#: federation chain. The path is provisioned by the consumer (see
#: Goal #11's "Cross-repo dependencies" — Vault role + KV mount
#: ``secret/meho/`` + this path under it). Per-route customization of
#: which secret to read is explicitly out of scope for v0.1; product
#: routes added post-Goal-2 will read different paths.
_FEDERATION_PROOF_PATH: str = "meho/test/federation"

#: The operation of the proof read. It logs in to Vault as the caller and
#: reads the proof secret, and it answers with the key names and the version,
#: never a value. So it is ``safe`` and runs at once; ``vault.kv.read`` can
#: return values and waits for a person.
_FEDERATION_PROOF_OP_ID: str = "vault.kv.read_hidden"

#: GCP Secret Manager secret name the GSM-backend federation proof reads
#: under ``Settings.gsm_project`` (``config.gsmProject`` / ``GSM_PROJECT``).
#: The GSM analogue of :data:`_FEDERATION_PROOF_PATH` — hyphenated because
#: Secret Manager secret ids are ``[A-Za-z0-9_-]`` (no ``/``). A GSM-only
#: install provisions ``projects/<gsm_project>/secrets/meho-test-federation``
#: with a JSON-object value (e.g. ``{"ok": "true"}``) so the seam read
#: returns a field dict, exactly as the Vault probe reads a KV-v2 secret.
_FEDERATION_PROOF_GSM_SECRET: str = "meho-test-federation"

#: Target name threaded into the credential-backend seam for the probe read;
#: it never names a credential value, only labels the read in error/log
#: strings (the backend contract's ``target_name``).
_FEDERATION_PROOF_TARGET_NAME: str = "health-federation-proof"


class TenantEntry(BaseModel):
    """One tenant of the person, with the role there (#5239).

    ``current`` is ``True`` for the tenant this request works in.
    """

    model_config = ConfigDict(frozen=True)

    tenant_id: UUID
    name: str
    tenant_role: TenantRole
    current: bool


class OperatorIdentity(BaseModel):
    """Operator identity surface exposed to the CLI and MCP ``meho_status``.

    Excludes ``raw_jwt`` deliberately — the bearer token must never
    appear in a response body, and the :class:`Operator` model carries
    it for downstream Vault forward-auth only.

    ``tenant_id`` + ``tenant_role`` (#2746) let a connected MCP session
    confirm *which tenant and role it runs as* from inside the session —
    the check the clean-room program's "logged in as operator, not
    tenant_admin" discipline needs, and the identity the ``meho_status``
    tool's own doc (``docs/cross-repo/mcp-client-setup.md`` Step 4)
    already promises. Both are always present on the validated
    :class:`Operator` (JWT claims), so the surface can never omit them;
    they serialise as a UUID string / role value under
    ``model_dump(mode="json")`` — the same wire shape the
    ``meho://tenant/<id>/info`` resource returns.

    ``tenant_role`` is the role MEHO decides with
    (:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`):
    ``tenant_admin`` for a platform admin, whatever their role group in
    the tenant is. It is the same value as ``operator_role`` of the tenant
    info resource.

    ``tenants`` (#5239) lists every tenant of the person, with the role
    of the person's group in each, when the token carries a tenant list
    (empty otherwise). A
    login with several tenants that chose none gets ``tenant_id`` and
    ``tenant_role`` as ``None``: the status answer then only lists the
    tenants.

    Inside an agent run that a person started (an agent is bound as the
    actor), no role in ``tenants`` is higher than ``tenant_role``, the
    role of the run that every check uses (#5773). The person's own
    login groups may give a higher role, but the agent never gets it.
    """

    model_config = ConfigDict(frozen=True)

    sub: str
    name: str | None
    email: str | None
    tenant_id: UUID | None
    tenant_role: TenantRole | None
    tenants: list[TenantEntry] = []


def _operator_identity(operator: Operator) -> OperatorIdentity:
    """Build the identity block, with the person's tenants (#5239).

    In an agent run (an actor is bound), each tenant's role is capped at
    the run's own role (#5773).
    """
    chosen = operator.tenant_chosen
    in_agent_run = resolve_actor_sub() is not None

    def _entry_role(entry: TenantMembership) -> TenantRole:
        role = group_grant(entry.group).role
        if in_agent_run and not role_at_least(operator.effective_tenant_role, role):
            return operator.effective_tenant_role
        return role

    return OperatorIdentity(
        sub=operator.sub,
        name=operator.name,
        email=operator.email,
        tenant_id=operator.tenant_id if chosen else None,
        tenant_role=operator.effective_tenant_role if chosen else None,
        tenants=[
            TenantEntry(
                tenant_id=entry.tenant_id,
                name=entry.name,
                tenant_role=_entry_role(entry),
                current=chosen and entry.tenant_id == operator.tenant_id,
            )
            for entry in operator.tenants
        ],
    )


class VaultStatus(BaseModel):
    """Federation-chain status for the deployment's credential backend.

    The field is named ``vault`` on :class:`HealthResponse` for wire
    compatibility (it predates the credential-backend seam), but the value
    reflects whichever backend ``config.credentialBackend`` selects: the
    Vault OIDC-login + KV read on a Vault install, or the configured
    backend's probe-secret read (``gsm:<project>/<probe-secret>`` on a GSM
    install) through the credential-backend seam.

    ``reachable`` is true when the backend was reached — on Vault, the OIDC
    login succeeded (TCP + TLS + JWT forward); on a seam backend, the store
    was addressable (config resolved, backend registered). ``read_ok`` is
    true when the probe secret read succeeded. ``detail`` carries a short
    structured string for the CLI to render on failure paths — a class name
    or error code, never an unbounded exception message or a secret value.

    ``checked`` is false when MEHO ran no check at all. The check logs in
    to the credential backend as the caller and reads a secret, so it
    runs only for a caller with at least the ``operator`` role, the same
    rule ``GET /api/v1/health`` applies. A ``read_only`` caller of the
    ``meho_status`` MCP tool gets ``checked=false`` with
    ``detail="not checked: needs the operator role"``. A login that chose
    no tenant gets ``checked=false`` with ``detail="tenant_not_chosen"``.
    With ``checked=false``, ``reachable`` and ``read_ok`` are false and say
    nothing about the backend. The ``True`` default keeps older response
    decoders working.
    """

    model_config = ConfigDict(frozen=True)

    reachable: bool
    read_ok: bool
    detail: str | None = None
    checked: bool = True


class DbStatus(BaseModel):
    """Database migration status.

    ``migrated`` is ``True`` when the DB-migration-state probe reports
    healthy (current Alembic revision matches head), ``False`` when
    the probe reports unhealthy for any reason (DB unreachable,
    revision diverged, ``alembic_version`` table absent). v0.1 ships
    no opinions on retry / repair — operators see the probe's
    ``detail`` string on the ``/ready`` payload (and downstream tooling
    in T29 enforces the migration-runner contract). The field stays
    ``bool | None`` for forward compatibility with response decoders
    that were generated against the chassis-stage shape, but the
    handler now always populates it from the probe.

    ``revision``, ``head`` and ``detail`` (#4830) carry the probe's
    values, so an operator can confirm an upgrade from ``meho status``
    without a shell into the pod: ``revision`` is the revision stamped
    in the database, ``head`` the revision this build expects, and
    ``detail`` the same text ``/ready`` shows for the ``db`` check.
    ``revision`` is ``None`` when the database has no revision or could
    not be read; ``head`` is ``None`` when the migration scripts could
    not be loaded. After a rollback ``revision`` is newer than ``head``
    while ``migrated`` stays ``True`` (``docs/codebase/migrations.md``,
    "Rollback contract"). The defaults keep older response decoders
    working.
    """

    model_config = ConfigDict(frozen=True)

    migrated: bool | None
    revision: str | None = None
    head: str | None = None
    detail: str | None = None


class ReadinessCheck(BaseModel):
    """One readiness check, as ``/ready`` reports it (#4830)."""

    model_config = ConfigDict(frozen=True)

    name: str
    ok: bool
    detail: str = ""


class ReadinessStatus(BaseModel):
    """The ``/ready`` verdict and its checks (#4830).

    Built from :func:`meho_backplane.health.readiness_snapshot`, the
    helper the web console's dashboard already uses, so ``meho status``
    and ``meho_status`` show the same checks as ``/ready`` — which a
    deployment may block at its ingress, and which hides its
    ``features`` block from callers without the metrics token.
    """

    model_config = ConfigDict(frozen=True)

    ready: bool
    checks: list[ReadinessCheck] = []


class ApprovalsStatus(BaseModel):
    """The approval settings in force.

    ``custody`` is the state of the approval key: ``configured``,
    ``missing`` or ``malformed``.
    ``delegated_decision_posture`` says whether a decision made on
    someone else's instruction is allowed: ``lab_class_delegation_allowed``
    only while test mode (``YOLO_MODE``) is on, else
    ``production_own_hand_only``. ``custody`` comes from
    :func:`meho_backplane.features.build_features_block`; both are
    state words only, never a key value. ``sign_in`` is the state of the
    approval client's own login flow in Keycloak
    (:mod:`meho_backplane.auth.approval_sign_in_flow`), and ``web_sign_in``
    the same for the console's approval client. Both are shown only: they
    decide no approve.
    ``rights_change_admins`` is the number of tenant admins and platform
    admins of the caller's tenant together
    (:mod:`meho_backplane.auth.tenant_admins`), or ``None`` when MEHO cannot
    count them.
    """

    model_config = ConfigDict(frozen=True)

    custody: str
    delegated_decision_posture: str
    sign_in: ApprovalSignInStatus | None = None
    web_sign_in: ApprovalSignInStatus | None = None
    rights_change_admins: int | None = None


class FeatureStatus(BaseModel):
    """One gated feature from ``/ready``'s ``features`` block (#4830).

    ``configured`` is the feature's state; ``missing_env`` lists the
    names of the settings it still needs. Names only, never values.
    """

    model_config = ConfigDict(frozen=True)

    name: str
    configured: bool
    missing_env: list[str] = []


class OperationCatalogStatus(BaseModel):
    """Which release wrote the shared operation rows (#5019).

    The operation rows hold, for each built-in operation, which code
    runs, the parameter rules, the risk level and the approval flag.
    Every start writes them, and all pods share them. ``state`` is:

    * ``same_release`` -- this pod's release wrote them.
    * ``other_release`` -- another release wrote them, so this pod
      serves settings that were not made for its code. Usually a sign
      that two releases run at the same time; see
      ``docs/acceptance/rollback.md`` for what to do.
    * ``not_recorded`` -- no start since this check shipped has written
      them yet.
    * ``unknown`` -- the database could not be read (the ``db`` field
      says more).

    ``this_release`` and ``written_by_release`` are commit hashes, the
    ``git_sha`` value of ``GET /version``.
    """

    model_config = ConfigDict(frozen=True)

    state: str
    this_release: str
    written_by_release: str | None = None
    written_at: datetime | None = None


class SensorRunnerStatus(BaseModel):
    """Liveness of this process's sensor evaluation loop (#2763).

    The queryable half of the checks-runner watchdog: an external prober
    ("how we monitor the monitoring") alerts when
    ``seconds_since_last_tick`` exceeds ``stall_threshold_seconds`` — or
    simply on ``stalled``, which is that comparison server-side.
    ``stalled`` is derived live from the in-process tick stamp on every
    read (never from the watchdog task's emission latch), so it stays
    truthful even if the watchdog task itself has died.

    ``seconds_since_last_tick`` is ``None`` only in the window between
    process start and runner start — once the lifespan is up it is
    always a number. The value is per-process: each replica reports its
    own loop, which is exactly the failure mode observed (one process's
    loop coroutine going quiet).

    ``seconds_since_last_claim`` (#3010) measures from the last tick
    that actually **held** the runner's advisory lock. It diverges from
    ``seconds_since_last_tick`` when the loop is alive but never winning
    the lock — the stranded-lock starvation ``stalled`` is structurally
    blind to (every tick completes; nothing is ever claimed). Per-process
    and informational: on a multi-replica deploy only the lock-winning
    replica's claim stamp advances, so alert on the minimum across
    replicas, not per pod.
    """

    model_config = ConfigDict(frozen=True)

    seconds_since_last_tick: float | None
    seconds_since_last_claim: float | None
    stalled: bool
    stall_threshold_seconds: float


class PairingHealth(BaseModel):
    """Health of one active add-on pairing (#3025).

    ``contract_compatible`` re-evaluates the persisted pairing's negotiated
    version pair against the *current* backplane contract, in both pinning
    directions — so an add-on left behind by a backplane upgrade (or a
    backplane rolled back below an add-on's required minimum) reads as
    ``False`` here without a re-handshake. ``last_seen`` is the add-on's last
    liveness heartbeat, ``None`` until it first checks in.
    """

    model_config = ConfigDict(frozen=True)

    addon: str
    contract_version: int
    contract_compatible: bool
    last_seen: datetime | None


class AgentModelSpend(BaseModel):
    """Whether the spend limits count the cost of the default agent model (#5771).

    ``model`` is ``AGENT_DEFAULT_MODEL``. ``spend_counted`` is ``False``
    when MEHO has no price for that model: a run on it then costs 0, so
    the spend limit per login does not limit it.
    """

    model_config = ConfigDict(frozen=True)

    model: str
    spend_counted: bool


class SurfaceSummary(BaseModel):
    """Which working-surface MCP tools this session should see, and which it does.

    ``expected_working_tools`` is every tool the server registers on the
    working surface, sorted. ``listed_working_tools`` is the part of that
    set this session's ``tools/list`` returns. ``missing_working_tools`` is
    the difference: tools hidden from this session by its tenant role, a
    tenant capability it lacks, or an add-on that is not paired.
    ``operator_surface_listed`` is ``True`` when the session also sees the
    operator planes (its token carries the ``mcp:admin`` scope).

    A client compares its own ``tools/list`` result against
    ``listed_working_tools``. A tool the server lists but the client does not
    see is a gap on the client side (``meho doctor`` reports it).
    """

    model_config = ConfigDict(frozen=True)

    expected_working_tools: list[str] = []
    listed_working_tools: list[str] = []
    missing_working_tools: list[str] = []
    operator_surface_listed: bool = False


class HealthResponse(BaseModel):
    """``GET /api/v1/health`` response body.

    ``mcp_session_id_capture`` (G0.14-T6 #1147) reports the deploy's
    audit-replay capture mode in a single field:

    * ``"when_negotiated"`` — a ``Mcp-Session-Id`` header is captured
      into ``audit_log.agent_session_id`` only when the client
      negotiated a session via the ``initialize`` handshake and echoes
      the server-issued id; a header-less call is accepted and its row's
      session id lands as NULL (invisible to session-lineage replay).
      This is the default. It reads ``"when_negotiated"`` rather than
      ``"always"`` because capture is not a guarantee — #2700 reported
      the former ``"always"`` label as misleading, since header-less
      callers stay out of lineage. Distinguish an empty forest from an
      empty history via the replay surface's
      ``excluded_null_session_count``.
    * ``"enforced"`` — capture works the same way **plus** a missing
      header is a JSON-RPC ``-32600`` reject before any audit row is
      written, so every accepted MCP call carries a session id. Flipped
      on by ``MCP_REQUIRE_SESSION_ID=true`` in compliance deploys that
      forbid header-less calls.

    The field is the canonical operator-facing surface for the
    capture state until T7 #1148's ``/ready`` features block ships
    the richer enumeration (T7's ``audit_replay`` block pulls from
    the same
    :func:`~meho_backplane.mcp.server.mcp_session_id_capture_mode`
    helper so both surfaces stay consistent).

    ``sensor_runner`` (#2763) carries the checks evaluation-loop's
    liveness (:class:`SensorRunnerStatus`), and is ``None`` exactly
    when ``SENSOR_RUNNER_ENABLED=false`` — a deliberately disabled
    runner must not read as stalled. The ``None`` default keeps
    response decoders generated against the pre-#2763 shape working;
    the handler always populates it on an enabled runner.

    ``mcp_protocol_version`` (G0.14-T13 #1202) reports the server's
    pinned :data:`~meho_backplane.mcp.schemas.PROTOCOL_VERSION`.
    Mirrors the ``mcp_session_id_capture`` precedent: single-field
    operator visibility into the MCP layer's runtime state. The
    matching ``mcp.protocol_version`` entry on ``/ready``'s features
    block (see :func:`meho_backplane.features.build_features_block`)
    surfaces the same value on the unauthenticated readiness probe so
    a deploy operator can answer "which MCP revision will this server
    negotiate with my clients?" without an authenticated GET.

    ``pairings`` (#3025) carries the tenant's active add-on pairings —
    each add-on's negotiated contract version, whether it is still
    contract-compatible with this backplane build, and its last liveness
    heartbeat. The list is empty when nothing is paired; the empty-default
    keeps response decoders generated against the pre-#3025 shape working.

    ``granted_scopes`` (#3666) lists the OAuth scope names on the caller's
    token, sorted. It carries scope names only, never token material.
    ``surface_summary`` (#3666) compares the working-surface tools the
    server registers with the ones this session lists
    (:class:`SurfaceSummary`). Both have empty defaults so older response
    decoders keep working; the handler always fills them.

    ``yolo_mode`` is ``"on"`` or ``"off"``: whether test mode
    (``YOLO_MODE``, :mod:`meho_backplane.yolo_mode`) is on for this
    install. With it on, one robot login approves waiting requests in the
    web console. ``meho status`` and ``meho login`` print a warning then.

    ``readiness``, ``approvals`` and ``features`` (#4830) let an operator
    confirm an upgrade through MEHO: the same checks ``/ready`` returns
    (:class:`ReadinessStatus`), the approval settings in force
    (:class:`ApprovalsStatus`) and the gated features with the names of
    the settings they still need (:class:`FeatureStatus`). The route is
    OPERATOR-gated, so unlike ``/ready`` no metrics token is needed.
    ``None`` / empty defaults keep older response decoders working; the
    handler always fills them.

    ``connector_packages`` (#5036) lists the connector packages this image
    carries, the same list ``GET /version`` shows. It is empty for the
    plain public image.

    ``operation_catalog`` (#5019) names the release that wrote the shared
    operation rows and says whether it is this pod's release
    (:class:`OperationCatalogStatus`). The ``None`` default keeps older
    response decoders working; the handler always fills it.

    ``agent_model_spend`` (#5771) says whether the spend limits count the
    cost of runs on the default agent model (:class:`AgentModelSpend`).
    The ``None`` default keeps older response decoders working; the
    handler always fills it.

    ``server_time`` (#5504) is the server's time now, in UTC, to the
    second (ISO 8601 with a ``Z`` suffix). An agent with no shell has no
    other clock, so it reads this when it must write down the time. Both
    answers fill it, also the one for a login that chose no tenant. The
    ``None`` default keeps older response decoders working.
    """

    model_config = ConfigDict(frozen=True)

    operator: OperatorIdentity
    vault: VaultStatus
    db: DbStatus
    mcp_session_id_capture: str
    mcp_protocol_version: str = PROTOCOL_VERSION
    sensor_runner: SensorRunnerStatus | None = None
    pairings: list[PairingHealth] = []
    granted_scopes: list[str] = []
    surface_summary: SurfaceSummary = SurfaceSummary()
    yolo_mode: str = "off"
    readiness: ReadinessStatus | None = None
    approvals: ApprovalsStatus | None = None
    features: list[FeatureStatus] = []
    connector_packages: list[ConnectorPackage] = []
    operation_catalog: OperationCatalogStatus | None = None
    agent_model_spend: AgentModelSpend | None = None
    server_time: datetime | None = None


class LivenessResponse(BaseModel):
    """``GET /api/v1/health/live`` response body.

    The cheap, low-privilege liveness surface: operator identity (from
    the already-validated JWT — zero extra cost) plus DB-migration
    liveness from
    :func:`~meho_backplane.db.migrations.db_migration_probe`. No Vault
    field on purpose — this model must never grow one. The federation
    proof lives exclusively on the OPERATOR-gated
    :class:`HealthResponse` route so a low-privilege monitoring
    principal can never drive a per-operator Vault credential
    federation from the liveness path.

    ``sensor_runner`` (#2763) rides here as well as on the deep check:
    the external prober that watches the evaluation loop is precisely
    the ``read_only`` monitoring principal this route exists for, and
    polling the deep route instead would federate a Vault credential
    and write an audit row per poll. The facet honours this handler's
    constraints — an in-memory clock read; no connector, no credential,
    no secret.

    ``db`` shares :class:`DbStatus` with the deep check, so it carries
    the migration revision too (#4830). It still never touches Vault.

    ``server_time`` (#5504) is the same field as on the deep check: the
    server's time now, in UTC, to the second. ``meho status`` falls back
    to this route for a login with the ``read_only`` role, so that login
    reads the time here. A clock read; no Vault, no connector.
    """

    model_config = ConfigDict(frozen=True)

    operator: OperatorIdentity
    db: DbStatus
    sensor_runner: SensorRunnerStatus | None = None
    server_time: datetime | None = None


router = APIRouter(prefix="/api/v1", tags=["health"])

#: Module-level dependency singleton (sibling-router convention, and
#: what keeps ruff B008 happy): resolves the OPERATOR rank once at
#: import time so a typo'd role fails at boot, not per-request.
#: The lowest role that runs the credential-backend check. It is the role
#: :func:`authenticated_health` requires, so REST and the ``meho_status``
#: MCP tool agree on who runs it.
_FEDERATION_CHECK_ROLE: TenantRole = TenantRole.OPERATOR

_operator_role_check = require_role(_FEDERATION_CHECK_ROLE)

#: The ``vault`` answer for a caller below :data:`_FEDERATION_CHECK_ROLE`.
_FEDERATION_NOT_CHECKED_FOR_ROLE = VaultStatus(
    reachable=False,
    read_ok=False,
    checked=False,
    detail="not checked: needs the operator role",
)


#: Vault exception class names that indicate a login-phase failure (the
#: OIDC forward to Vault failed before any secret read attempted). The
#: dispatcher's ``connector_error`` branch reports the raised exception's
#: class name verbatim in ``extras["exception_class"]``; we string-match
#: by name rather than by ``issubclass`` so the health route avoids a
#: hard import of ``meho_backplane.auth.vault`` at module top-level
#: (which would pull the hvac client into every health probe import).
#:
#: ``VaultClientError`` covers any future subclass added under it; the
#: two named subclasses are listed explicitly so the rendered ``detail``
#: string is stable across hvac upgrades that swap which subclass fires.
_VAULT_LOGIN_PHASE_EXCEPTION_CLASSES: frozenset[str] = frozenset(
    {
        "VaultClientError",
        "VaultUnreachableError",
        "VaultRoleDeniedError",
    }
)


async def _probe_vault_federation(
    operator: Operator,
    log: Any,
) -> VaultStatus:
    """Run the federation-proof Vault chain via the G0.6 dispatcher.

    Dispatches the ``vault.kv.read_hidden`` typed op through
    :func:`~meho_backplane.operations.dispatch` so the route inherits the
    substrate's parameter validation, policy gate, audit-log write,
    broadcast publish, and JSONFlux wrapping in one place. The
    connector's
    :func:`~meho_backplane.connectors.vault.ops_kv_read_hidden.vault_kv_read_hidden`
    handler is module-level and is invoked by the dispatcher's typed
    branch directly — :class:`VaultConnector`'s ``execute`` shim is **not**
    in this call chain.

    The three failure axes (login failure, read failure, full success)
    are conveyed through:

    * ``result.status == "ok"`` -> full success; ``result.result``
      carries the key names and the ``version`` of the secret, never a value.
    * ``result.status == "error"`` + ``error_code == "connector_error"``
      with ``exception_class`` in :data:`_VAULT_LOGIN_PHASE_EXCEPTION_CLASSES`
      -> login-phase failure (Vault unreachable, role denied, or any
      future :class:`VaultClientError` subclass).
    * Any other error shape -> read-phase failure (KV miss, malformed
      hvac payload, jsonschema validation miss, etc.).

    Detail strings carry only exception class names; operator-
    controllable URL substrings never leak into a 200 response body
    or into a structlog payload.
    """
    # The vault.kv.read_hidden handler reads the operator JWT from the
    # request-scoped Operator (G0.8-T3 #629), not a target row; the
    # connector is resolved by connector_id, so target is None.
    with log_without_store_text():
        result = await dispatch(
            operator=operator,
            connector_id="vault-1.x",
            op_id=_FEDERATION_PROOF_OP_ID,
            target=None,
            params={"path": _FEDERATION_PROOF_PATH},
        )

    if result.status == "ok":
        # The handler returns the key names and ``version`` (never a value);
        # the dispatcher's default reducer passes this small scalar dict
        # through as ``result.result`` unchanged.
        payload = result.result if isinstance(result.result, dict) else {}
        version = payload.get("version")
        detail = f"version={version}" if version is not None else "ok"
        log.info("federation_health_ok", vault_read_path=_FEDERATION_PROOF_PATH)
        return VaultStatus(reachable=True, read_ok=True, detail=detail)

    exc_type = result.extras.get("exception_class")
    if not isinstance(exc_type, str):
        # Non-connector_error shapes (``unknown_op``, ``invalid_params``,
        # ``no_connector``, ``denied``) don't carry an
        # ``exception_class`` -- map them to the read-phase failure
        # path so the smoke test's "never a 5xx" contract holds. The
        # ``error_code`` value lands in the detail string so operators
        # see the dispatcher-side classification on the CLI without
        # parsing the audit log.
        error_code = result.extras.get("error_code", "unknown")
        log.warning(
            "federation_health_dispatch_failed",
            vault_read_path=_FEDERATION_PROOF_PATH,
            error_code=error_code,
            error_message=result.error,
        )
        return VaultStatus(
            reachable=True,
            read_ok=False,
            detail=f"read_failed: {error_code}",
        )

    if exc_type in _VAULT_LOGIN_PHASE_EXCEPTION_CLASSES:
        log.warning("federation_health_login_failed", exc_type=exc_type)
        return VaultStatus(reachable=False, read_ok=False, detail=f"login_failed: {exc_type}")

    log.warning(
        "federation_health_read_failed",
        vault_read_path=_FEDERATION_PROOF_PATH,
        exc_type=exc_type,
    )
    return VaultStatus(reachable=True, read_ok=False, detail=f"read_failed: {exc_type}")


def _federation_probe_ref(backend_kind: str) -> str | None:
    """Build the scheme-prefixed probe ref for a non-Vault *backend_kind*.

    Returns a ``<kind>:<store-ref>`` value the credential-backend seam
    resolves, or ``None`` when the backend has no probe convention or is
    not configured enough to address one (e.g. ``gsm`` without
    ``GSM_PROJECT`` set). ``None`` maps to a ``config_error`` status rather
    than a spurious store read against an empty project.

    * ``gsm`` → ``gsm:<gsm_project>/meho-test-federation`` (latest version),
      or ``None`` when ``Settings.gsm_project`` is unset.
    """
    if backend_kind == "gsm":
        project = get_settings().gsm_project.strip()
        if not project:
            return None
        return f"gsm:{project}/{_FEDERATION_PROOF_GSM_SECRET}"
    return None


async def _probe_backend_federation(
    operator: Operator,
    log: Any,
    backend_kind: str,
) -> VaultStatus:
    """Run the federation proof through the credential-backend seam.

    The non-Vault path (``config.credentialBackend != "vault"``): resolve
    the backend registered for *backend_kind* on the #2229 seam and read
    its designated probe secret. Success / failure map onto the same
    :class:`VaultStatus` axes the Vault dispatch path uses, so the
    ``/api/v1/health`` response shape is identical regardless of backend.

    The read forwards *operator* to satisfy the seam contract; a
    deployment-identity backend (GSM SA-direct, #2230) reads under MEHO's
    own identity and ignores it, so the GSM probe secret is reachable
    without a per-operator tenant-scope exemption (the Vault tenant-scope
    guard is not on this path — see
    :data:`~meho_backplane.connectors.vault.tenant_scope.PLATFORM_EXEMPT_PATHS`).

    Never raises: the module's never-a-5xx contract holds by mapping every
    failure axis (unconfigured probe, unknown backend kind, store read
    error) to a :class:`VaultStatus` with ``read_ok=False`` and a class-
    name / error-code ``detail`` that never echoes a secret value.
    """
    ref = _federation_probe_ref(backend_kind)
    if ref is None:
        log.warning("federation_health_probe_unconfigured", backend=backend_kind)
        return VaultStatus(
            reachable=False,
            read_ok=False,
            detail=f"config_error: {backend_kind}",
        )

    kind, store_ref = split_credential_ref(ref, default_backend=backend_kind)
    try:
        backend = resolve_credential_backend(kind)
    except UnknownCredentialBackendError:
        log.warning("federation_health_unknown_backend", backend=kind)
        return VaultStatus(reachable=False, read_ok=False, detail=f"unknown_backend: {kind}")

    try:
        await backend.load_secret_data(
            store_ref,
            operator,
            target_name=_FEDERATION_PROOF_TARGET_NAME,
            mount="",
        )
    except Exception as exc:
        # Never-a-5xx contract: any backend read failure (missing secret,
        # denied access, ADC error, malformed payload) surfaces as
        # read_ok=False with the exception class name, exactly as the Vault
        # dispatch path renders its read-phase failures. Only the class name
        # is surfaced — never the message, so operator-controllable
        # substrings can't leak into a 200 response body.
        exc_type = type(exc).__name__
        log.warning("federation_health_backend_read_failed", backend=kind, exc_type=exc_type)
        return VaultStatus(reachable=True, read_ok=False, detail=f"read_failed: {exc_type}")

    log.info("federation_health_ok", backend=kind)
    return VaultStatus(reachable=True, read_ok=True, detail="ok")


async def _probe_federation(operator: Operator, log: Any) -> VaultStatus:
    """Dispatch the federation proof to the deployment's credential backend.

    On Vault (the default, ``config.credentialBackend == "vault"``) this is
    the unchanged :func:`_probe_vault_federation` dispatch path — same
    ``vault.kv.read_hidden`` op, same audit / policy-gate / broadcast, zero
    migration. Any other backend routes through
    :func:`_probe_backend_federation` over the credential-backend seam.

    ``_probe_vault_federation`` is resolved as a module global so existing
    tests that monkeypatch it keep working through this dispatcher.
    """
    backend_kind = get_settings().credential_backend
    if backend_kind == _VAULT_BACKEND_KIND:
        return await _probe_vault_federation(operator, log)
    return await _probe_backend_federation(operator, log, backend_kind)


async def _federation_status_for(operator: Operator, log: Any) -> VaultStatus:
    """Run the federation proof when *operator* holds the role for it.

    A caller below :data:`_FEDERATION_CHECK_ROLE` gets
    :data:`_FEDERATION_NOT_CHECKED_FOR_ROLE`: no login to the credential
    backend and no secret read, whatever the backend is. The role is the
    one every role check reads, so a platform admin holds it in every
    tenant.
    """
    if not role_at_least(operator.effective_tenant_role, _FEDERATION_CHECK_ROLE):
        return _FEDERATION_NOT_CHECKED_FOR_ROLE
    return await _probe_federation(operator, log)


def _sensor_runner_status() -> SensorRunnerStatus | None:
    """Map the watchdog's liveness view onto the wire model.

    ``None`` when ``SENSOR_RUNNER_ENABLED=false`` — the facet's absence
    *is* the "deliberately disabled" signal, distinct from a present
    facet with a stale stamp (#2763 acceptance: a disabled runner must
    not read as stalled).
    """
    if not get_settings().sensor_runner_enabled:
        return None
    liveness = sensor_runner_liveness()
    return SensorRunnerStatus(
        seconds_since_last_tick=liveness.seconds_since_last_tick,
        seconds_since_last_claim=liveness.seconds_since_last_claim,
        stalled=liveness.stalled,
        stall_threshold_seconds=liveness.stall_threshold_seconds,
    )


async def _pairing_health(tenant_id: UUID) -> list[PairingHealth]:
    """Map the tenant's active add-on pairings onto the health wire model.

    Empty list when nothing is paired — an unpaired backplane surfaces no
    pairing content, keeping the facet's presence-vs-content distinction
    honest. ``contract_compatible`` is computed per pairing via
    :func:`~meho_backplane.operations.addon_pairing_contract.is_contract_compatible`.
    """
    pairings = await AddonPairingService().list_(tenant_id)
    return [
        PairingHealth(
            addon=pairing.name,
            contract_version=pairing.contract_version,
            contract_compatible=is_contract_compatible(
                addon_contract_version=pairing.addon_contract_version,
                addon_min_backplane_version=pairing.addon_min_backplane_version,
            ),
            last_seen=pairing.last_seen_at,
        )
        for pairing in pairings
    ]


async def _surface_summary(operator: Operator) -> SurfaceSummary:
    """Compare the registered working surface with what *operator* lists.

    Uses the same gates as ``tools/list``
    (:func:`~meho_backplane.mcp.registry.all_tools_for`), so the listed set
    matches what this session's ``tools/list`` returns. The add-on family
    read only runs when an add-on-gated tool is registered, like the
    listing handler. The import is function-local for the same reason as
    in :mod:`meho_backplane.mcp.handlers`: the capability plane imports
    the agent chain, which would form an import cycle at module load.
    """
    active_families: frozenset[str] = frozenset()
    if has_addon_gated_tools():
        from meho_backplane.operations.addon_capability import AddonCapabilityService

        active_families = await AddonCapabilityService().active_meta_tool_families(
            operator.tenant_id
        )
    expected = sorted(
        name
        for name in registered_tool_names()
        if (entry := get_tool(name)) is not None and tool_surface(entry[0]) is ToolSurface.WORKING
    )
    listed = sorted(
        defn.name
        for defn in all_tools_for(operator, active_addon_families=active_families)
        if tool_surface(defn) is ToolSurface.WORKING
    )
    listed_set = set(listed)
    return SurfaceSummary(
        expected_working_tools=expected,
        listed_working_tools=listed,
        missing_working_tools=[name for name in expected if name not in listed_set],
        operator_surface_listed=surface_visible(operator, ToolSurface.OPERATOR),
    )


def _db_status(state: DbMigrationStatus) -> DbStatus:
    """Project the probe's structured result onto the wire model."""
    return DbStatus(
        migrated=state.probe.ok,
        revision=state.revision,
        head=state.head,
        detail=state.probe.detail,
    )


async def _readiness_status() -> ReadinessStatus:
    """The ``/ready`` verdict and checks, from the shared cached snapshot."""
    return ReadinessStatus.model_validate(await readiness_snapshot())


def _approvals_and_features() -> tuple[ApprovalsStatus, list[FeatureStatus]]:
    """Read the approval settings and the gated features from the features block.

    Both come from the same :func:`build_features_block` call that
    ``/ready`` uses. Only state words and setting *names* leave this
    function; the block itself never carries a key value.
    """
    settings = get_settings()
    block = build_features_block(settings)
    approvals = ApprovalsStatus(
        custody=block["approval_custody"]["custody"],
        delegated_decision_posture=(
            "lab_class_delegation_allowed"
            if yolo_mode_active(settings)
            else "production_own_hand_only"
        ),
    )
    features = [
        FeatureStatus(
            name=name,
            configured=bool(entry["configured"]),
            missing_env=list(entry.get("missing_env", [])),
        )
        for name, entry in block.items()
    ]
    return approvals, features


def _with_sign_in(
    approvals: ApprovalsStatus, sign_in: ApprovalSignInStatus, web_sign_in: ApprovalSignInStatus
) -> ApprovalsStatus:
    """Add the state of both approval clients (#6280, #6282)."""
    return approvals.model_copy(update={"sign_in": sign_in, "web_sign_in": web_sign_in})


async def build_health_response(operator: Operator) -> HealthResponse:
    """Assemble the :class:`HealthResponse` for a validated operator.

    Lifted out of :func:`authenticated_health` so the MCP reference tool
    ``meho_status`` (G0.5-T4) can return the same federation-proof status
    bundle without re-implementing the Vault + DB probe chain. The route
    handler is now a thin wrapper around this helper plus the
    :class:`Operator` dependency the FastAPI router supplies; the MCP
    tool handler at :mod:`meho_backplane.mcp.tools.meho_status` calls
    this directly with the :class:`Operator` the MCP dispatcher already
    resolved.

    The credential-backend check runs only for a caller with at least the
    ``operator`` role (:data:`_FEDERATION_CHECK_ROLE`). The REST route
    refuses lower roles; the ``meho_status`` tool is open to every role,
    so a lower caller gets every other part of the answer and a ``vault``
    block with ``checked=false``.
    """
    if not operator.tenant_chosen:
        return await _tenant_not_chosen_response(operator)
    log = structlog.get_logger()
    vault_status = await _federation_status_for(operator, log)
    db_state = await db_migration_status()
    approvals, features = _approvals_and_features()
    sign_in, web_sign_in = await asyncio.gather(
        read_approval_sign_in(), read_web_approval_sign_in()
    )
    approvals = _with_sign_in(approvals, sign_in, web_sign_in)
    approvals = approvals.model_copy(
        update={"rights_change_admins": await admin_count(operator.tenant_id)}
    )
    return HealthResponse(
        operator=_operator_identity(operator),
        vault=vault_status,
        db=_db_status(db_state),
        mcp_session_id_capture=mcp_session_id_capture_mode(),
        mcp_protocol_version=PROTOCOL_VERSION,
        sensor_runner=_sensor_runner_status(),
        pairings=await _pairing_health(operator.tenant_id),
        granted_scopes=sorted(operator.scopes),
        surface_summary=await _surface_summary(operator),
        yolo_mode=yolo_mode_label(),
        readiness=await _readiness_status(),
        approvals=approvals,
        features=features,
        connector_packages=list(installed_connector_packages()),
        operation_catalog=await _operation_catalog_status(),
        agent_model_spend=_agent_model_spend(),
        server_time=_server_time(),
    )


def _server_time() -> datetime:
    """The time now in UTC, to the second (#5504)."""
    return datetime.now(UTC).replace(microsecond=0)


def _agent_model_spend() -> AgentModelSpend:
    """Whether the spend limits count the default agent model (#5771)."""
    model = get_settings().agent_default_model
    return AgentModelSpend(model=model, spend_counted=is_model_priced(model))


async def _tenant_not_chosen_response(operator: Operator) -> HealthResponse:
    """The status answer for a login with several tenants that chose none (#5239).

    It lists the person's tenants with the role in each, plus the database
    state. It runs no tenant work: no credential check, no add-on
    pairings, no tool list. The ``vault`` detail says why the check was
    skipped. ``yolo_mode`` says whether test mode is on, as in the full answer.
    """
    db_state = await db_migration_status()
    return HealthResponse(
        operator=_operator_identity(operator),
        vault=VaultStatus(
            reachable=False, read_ok=False, checked=False, detail="tenant_not_chosen"
        ),
        db=_db_status(db_state),
        mcp_session_id_capture=mcp_session_id_capture_mode(),
        server_time=_server_time(),
        yolo_mode=yolo_mode_label(),
    )


async def _operation_catalog_status() -> OperationCatalogStatus:
    """Compare the release that wrote the operation rows with this pod's (#5019).

    A database error gives ``unknown`` instead of failing the whole health
    answer; the ``db`` field reports the database problem itself.
    """
    try:
        status = await catalog_release_status()
    except Exception as exc:
        structlog.get_logger(__name__).warning(
            "operation_catalog_status_unreadable", error_class=type(exc).__name__
        )
        return OperationCatalogStatus(state="unknown", this_release=build_git_sha())
    return OperationCatalogStatus(
        state=status.state,
        this_release=status.this_release,
        written_by_release=status.written_by_release,
        written_at=status.written_at,
    )


@router.get("/health/live", response_model=LivenessResponse)
async def liveness(
    operator: Operator = Depends(verify_jwt_and_bind),
) -> LivenessResponse:
    """Cheap liveness probe for low-privilege / monitoring callers.

    Requires a valid JWT (``verify_jwt_and_bind`` — 401 on missing /
    invalid tokens, and ``operator_sub`` lands in structlog
    contextvars) but deliberately carries **no role gate**: the lowest
    tenant role (``read_only``) held by monitoring principals must be
    able to poll it. In exchange, this handler is forbidden from
    touching Vault — it must never invoke a connector, federate a
    per-operator Vault credential, or read a secret. The federation
    proof belongs to :func:`authenticated_health` behind the OPERATOR
    gate.
    """
    db_state = await db_migration_status()
    return LivenessResponse(
        operator=_operator_identity(operator),
        db=_db_status(db_state),
        sensor_runner=_sensor_runner_status(),
        server_time=_server_time(),
    )


async def _status_operator(
    request: Request,
    operator: Operator = Depends(verify_jwt_allow_unchosen),
) -> Operator:
    """The caller of ``GET /api/v1/health``, which may have no current tenant (#5239).

    With a current tenant: the usual bind step and the OPERATOR role
    check. A login with several tenants and no ``Meho-Tenant`` header is
    passed on with ``tenant_chosen=False`` and nothing bound: the answer
    only lists the person's tenants, so there is no tenant to record.
    """
    if not operator.tenant_chosen:
        return operator
    bound = await verify_jwt_and_bind(request, operator)
    return _operator_role_check(bound)


@router.get("/health", response_model=HealthResponse)
async def authenticated_health(
    operator: Operator = Depends(_status_operator),
) -> HealthResponse:
    """Federation-proof authenticated health check (OPERATOR-gated).

    See module docstring for the four-step chain this exercises. The
    :func:`_status_operator` dependency runs ``verify_jwt_and_bind`` and
    the ``require_role(TenantRole.OPERATOR)`` check — the JWT is validated *and*
    ``operator_sub`` is bound into structlog contextvars before the
    role check runs — and then enforces least privilege: every call
    here federates a live per-operator Vault credential and reads a
    KV secret, which is not a ``read_only``-rank capability. Callers
    below OPERATOR receive 403 ``insufficient_role`` before any Vault
    interaction; monitoring principals poll ``/health/live`` instead.

    A login with several tenants and no chosen tenant (#5239) skips the
    role check and gets only its tenants and roles (no Vault call).
    """
    return await build_health_response(operator)
