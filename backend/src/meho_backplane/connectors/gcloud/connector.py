# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""GcloudConnector — HttpConnector subclass for GCP REST APIs.

Skeleton-only — auth + fingerprint + probe + the G0.6 dispatch shim.
Operations arrive in G3.7-T5 (#848) via hand-registered typed ops against
GCP REST surfaces (cloudresourcemanager, compute, iam, serviceusage).

Registered against the v2 registry at module-import time via
:func:`~meho_backplane.connectors.registry.register_connector_v2` in
:mod:`meho_backplane.connectors.gcloud.__init__`.

Auth
----

The connector uses GCP **Application Default Credentials + Service Account
Impersonation** per decision #12 (transport = B). There are two layers:

1. **Source credentials**: ``google.auth.default()`` yields the operator's
   ambient ADC (Workload Identity, gcloud CLI credentials, or a
   ``GOOGLE_APPLICATION_CREDENTIALS`` env-var path to a non-key-file
   credential — e.g. an ``external_account`` credential file for Workload
   Identity Federation).

2. **Impersonated credentials**: ``google.auth.impersonated_credentials.Credentials``
   wraps the source, targeting ``target.gcp_impersonate_sa``, with
   ``https://www.googleapis.com/auth/cloud-platform`` scope and
   ``lifetime=3600`` (the GCP maximum for impersonated tokens).

The bearer token is cached per tenant-unique ``(tenant_id, target.id)``
tuple (#1642/#1672). On a 401 response,
:meth:`_refresh_token` re-calls ``creds.refresh()`` to get a new token and
retries the original request once.

SA-JSON-key refusal
-------------------

Org policy ``constraints/iam.disableServiceAccountKeyCreation`` is in force
on the consumer's GCP organization. :meth:`_ensure_token` — the single
token-acquisition chokepoint every operation, :meth:`fingerprint`,
:meth:`probe`, and :meth:`auth_headers` flow through — inspects the Vault
``secret_ref`` payload for SA-JSON-key field names (``private_key``,
``private_key_id``, ``client_email``, etc.) and raises a :exc:`ValueError`
with a clear message before building any token. The error names the target
and the offending fields so operators can identify and remove the misdirected
key material. Routing the gate through :meth:`_ensure_token` (rather than only
:meth:`auth_headers`, which no live path calls) makes the refusal fire on the
operation / fingerprint / probe paths too (#985).

Target conventions
------------------

``target.host`` is unused — the connector reaches GCP via the well-known
public API hostnames (``cloudresourcemanager.googleapis.com``,
``compute.googleapis.com``, etc.). The target settings ``gcp_project`` and
``gcp_impersonate_sa`` drive the auth and fingerprint flows. A registered
target keeps them in ``extras``; :func:`~meho_backplane.connectors.gcloud.session.gcp_project`
and :func:`~meho_backplane.connectors.gcloud.session.gcp_impersonate_sa`
read them.

Fingerprint
-----------

``GET https://cloudresourcemanager.googleapis.com/v1/projects/<gcp_project>``
returns the project resource. The fingerprint shape is:
- ``vendor="google"``, ``product="gcp-project"``
- ``version=None`` (GCP projects have no connector-visible "version")
- ``extras["project_number"]``, ``extras["lifecycle_state"]``,
  ``extras["organization"]`` (resolved from ``parent`` if present).

Probe
-----

``probe()`` exercises the same endpoint as ``fingerprint()`` but focuses on
verifying the impersonation flow end-to-end rather than the fingerprint shape.
``ok=True`` when the endpoint returns HTTP 200 with a valid JSON body;
``ok=False`` + ``reason`` on any transport, auth, or status failure.

Operations
----------

This module ships zero operations — the G0.6 dispatch shim :meth:`execute`
exists for ABC compatibility but operations land in G3.7-T5 (#848) via
``register_typed_operation()``. Until then, the connector is registered and
discoverable but ``execute(target, op_id, ...)`` resolves to
"unknown operation" at the dispatcher layer — the correct behaviour for a
registered-but-empty skeleton.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import httpx
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.cache_key import target_cache_key
from meho_backplane.connectors._shared.execute_shim import dispatch_as_shim
from meho_backplane.connectors._shared.fingerprint import unreachable_fingerprint
from meho_backplane.connectors._shared.log_host import host_for_log
from meho_backplane.connectors._shared.system_operator import synthesise_system_operator
from meho_backplane.connectors.adapters.http import HttpConnector, last_send_of_a_change
from meho_backplane.connectors.gcloud.backup_bucket import BackupBucketOps
from meho_backplane.connectors.gcloud.session import (
    GcloudCredentialsLoader,
    GcloudTargetLike,
    _contains_sa_key_fields,
    gcp_impersonate_sa,
    gcp_project,
    load_credentials_from_vault,
)
from meho_backplane.connectors.gcloud.workload_identity import (
    LOCATION_PATTERN,
    SERVICE_ACCOUNT_PATTERN,
    WorkloadIdentityOps,
    _checked,
)
from meho_backplane.connectors.gcloud.workload_identity_write import WorkloadIdentityWriteOps
from meho_backplane.connectors.schemas import (
    AuthModel,
    FingerprintResult,
    OperationResult,
    ProbeResult,
)
from meho_backplane.connectors.target_form import TargetField

if TYPE_CHECKING:
    from meho_backplane.retrieval.embedding import EmbeddingService

__all__ = ["GcloudConnector"]

_log = structlog.get_logger(__name__)

_GCP_CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
_CRM_API_BASE = "https://cloudresourcemanager.googleapis.com"
_IMPERSONATION_LIFETIME = 3600  # seconds — GCP maximum for impersonated tokens


def _is_acceptable_auth_model(value: Any) -> bool:
    """Return ``True`` iff *value* is IMPERSONATION mode or the pre-G0.3 None sentinel.

    Accepts the enum member, its string value, and ``None``.
    """
    if value is None:
        return True
    if value is AuthModel.IMPERSONATION:
        return True
    return bool(value == AuthModel.IMPERSONATION.value)


#: Curated ``when_to_use`` blurbs keyed by ``group_key``.
#: Each entry answers *"when should the agent search this group?"* — the
#: pairing signal for ``list_operation_groups`` (G0.9-T4b #732). Mirrors
#: the ``_WHEN_TO_USE_BY_GROUP`` pattern in Bind9Connector / KubernetesConnector.
_WHEN_TO_USE_BY_GROUP: dict[str, str] = {
    "identity": (
        "Use for project-identity questions before any resource drill-in: "
        "'which GCP project is this target?' or 'is the project active and "
        "reachable?'. The ``gcloud.about`` op is the fast first call; "
        "``gcloud.project.describe`` returns the full CRM resource. Use this "
        "group first when the agent needs the project_number for a downstream "
        "API path, the lifecycle_state to gate a write op, or the organization "
        "ID to scope a billing or org-policy query."
    ),
    "project": (
        "Use when the operator needs the full Cloud Resource Manager project "
        "resource — not just identity fields but also custom labels, creation "
        "timestamp, and exact parent type. Prefer 'identity' group for quick "
        "reachability checks; reach for this group when the full structured "
        "resource is required for downstream logic."
    ),
    "services": (
        "Use to audit which GCP APIs are enabled on the project. The right group "
        "when diagnosing a 'method not found' or 403 on a GCP API call ('is the "
        "compute API enabled?'), before deploying resources that require a specific "
        "API, or for a compliance audit of enabled services. "
        "``gcloud.services.list`` defaults to enabled-only; pass "
        "``enabled_only=false`` to include disabled services."
    ),
    "iam": (
        "Use for IAM questions: which service accounts exist on the project? "
        "Which principals have which roles? ``gcloud.iam.service_accounts.list`` "
        "enumerates SAs; ``gcloud.iam.policy.read`` returns the full project-level "
        "policy with all role bindings; ``gcloud.iam.service_accounts.policy.read`` "
        "shows who may use or act as one service account; "
        "``gcloud.iam.service_accounts.binding.add`` adds one member to one role there "
        "and ``gcloud.iam.service_accounts.binding.remove`` takes one member out of one "
        "role (both need a person's approval); ``gcloud.iam.service_accounts.create`` "
        "makes a service account with no key (a person must approve). The right group "
        "when the agent needs to verify a permission, pick an impersonation SA, or produce an "
        "access-review report. Pair with the 'identity' group when onboarding a new target."
    ),
    "workload_identity": (
        "Use for workload identity pools: the Google setting that lets an outside "
        "system (for example Vault or a CI runner) get Google access without a key "
        "file. ``gcloud.iam.workload_identity_pools.list`` lists the pools; "
        "``gcloud.iam.workload_identity_pools.providers.list`` shows which outside "
        "issuer a pool trusts (issuerUri) and on which condition "
        "(attributeCondition); ``gcloud.iam.workload_identity_pools.delete`` marks an "
        "old pool deleted (a person must approve; Google keeps it 30 days, and MEHO "
        "has no operation to restore it). To set up keyless access: "
        "``gcloud.iam.workload_identity_pools.create`` makes a pool, "
        "``gcloud.iam.workload_identity_pools.providers.create`` makes an OIDC provider "
        "(issuer, optional uploaded public keys, condition), and "
        "``gcloud.iam.workload_identity_pools.providers.update_keys`` replaces the "
        "uploaded keys; each needs a person's approval. Pair with the 'iam' group to add "
        "or remove the service-account binding that lets the pool act as an account."
    ),
    "storage": (
        "Use to set up and check a Cloud Storage bucket, for example for backups. "
        "``gcloud.storage.buckets.create`` makes a private bucket; "
        "``gcloud.storage.buckets.update_settings`` sets versioning, the retention period "
        "(not the lock) and lifecycle rules; ``gcloud.storage.buckets.read`` shows the "
        "settings, who has access and whether retention is locked; "
        "``gcloud.storage.buckets.access.add`` gives one member one role on the bucket. The "
        "changes need a person's approval. Pair with the 'iam' group to make the service "
        "account that writes to the bucket."
    ),
    "compute": (
        "Use for Compute Engine resource inventory: VMs, VPC networks, and subnets. "
        "``gcloud.compute.instances.list`` enumerates VMs project-wide (or per-zone); "
        "``gcloud.compute.networks.list`` maps the VPC topology; "
        "``gcloud.compute.subnetworks.list`` enumerates subnets per-region or "
        "project-wide. The right group when the operator asks about running VMs, "
        "network address space, or wants to pick a zone/region before deploying a "
        "resource. Large instance lists return a JSONFlux-compatible envelope."
    ),
}


def _instance_row(inst: dict[str, Any], *, zone: str) -> dict[str, Any]:
    """Extract a compact row dict from a Compute Engine instance resource."""
    internal_ips: list[str] = []
    external_ips: list[str] = []
    for iface in inst.get("networkInterfaces") or []:
        ip = iface.get("networkIP")
        if ip:
            internal_ips.append(ip)
        for access_config in iface.get("accessConfigs") or []:
            nat_ip = access_config.get("natIP")
            if nat_ip:
                external_ips.append(nat_ip)
    machine_type = inst.get("machineType", "")
    if "/" in machine_type:
        machine_type = machine_type.split("/")[-1]
    return {
        "zone": zone,
        "name": inst.get("name"),
        "machine_type": machine_type or None,
        "status": inst.get("status"),
        "internal_ips": internal_ips,
        "external_ips": external_ips,
        "creation_timestamp": inst.get("creationTimestamp"),
    }


def _subnet_row(sn: dict[str, Any], *, region: str) -> dict[str, Any]:
    """Extract a compact row dict from a Compute Engine subnetwork resource."""
    return {
        "region": region,
        "name": sn.get("name", ""),
        "cidr_range": sn.get("ipCidrRange"),
        "network": sn.get("network"),
        "purpose": sn.get("purpose"),
        "private_ip_google_access": sn.get("privateIpGoogleAccess"),
        "creation_timestamp": sn.get("creationTimestamp"),
    }


class GcloudConnector(
    WorkloadIdentityOps, WorkloadIdentityWriteOps, BackupBucketOps, HttpConnector
):
    """GCP REST connector with ADC + service-account impersonation.

    Auth: ``google.auth.default()`` for ADC source credentials, wrapped
    by ``google.auth.impersonated_credentials.Credentials`` targeting the
    SA in ``target.gcp_impersonate_sa``. Bearer token is cached per
    tenant-unique ``(tenant_id, target.id)`` tuple (#1642/#1672) so two
    same-named targets in different tenants never share a cached token;
    auto-refreshed on 401 via ``_ensure_token(target)``.

    SA-JSON-key material in the Vault ``secret_ref`` payload is refused
    before any token is built. The refusal is unconditional — org policy
    ``constraints/iam.disableServiceAccountKeyCreation`` applies at the
    GCP organization level and the connector encodes the same constraint.

    ``target.host`` is unused — all GCP calls use well-known public
    hostnames. ``_base_url()`` returns a placeholder; real calls use
    absolute URLs via ``_get_json_abs()``.
    """

    product = "gcloud"
    version = "1.0"
    impl_id = "gcloud-rest"
    supported_version_range: str | None = None
    version_range_reason = (
        "Google Cloud has no product version. Each call uses the versioned path of its API."
    )
    priority = 1
    target_fields = (
        TargetField(
            key="gcp_project",
            label="Project ID",
            help="The Google Cloud project ID.",
            required=True,
        ),
        TargetField(
            key="gcp_impersonate_sa",
            label="Service account to impersonate",
            help="The email of the service account MEHO impersonates.",
            required=True,
        ),
    )
    # No secret is stored: the login comes from the server's own Google identity
    # and the impersonated service account. A secret with key file fields is refused.
    credential_ways = ()
    test_operation = "gcloud.about"

    def __init__(
        self,
        *,
        credentials_loader: GcloudCredentialsLoader | None = None,
        adc_loader: Any | None = None,
    ) -> None:
        """Construct a GcloudConnector.

        Parameters
        ----------
        credentials_loader:
            Async callable resolving a target to its Vault secret dict. Used
            for the SA-JSON-key-refusal gate. Defaults to
            :func:`~meho_backplane.connectors.gcloud.session.load_credentials_from_vault`,
            which answers ``{}`` for a target without a ``secret_ref`` and
            otherwise reads the record under the operator's identity.
        adc_loader:
            Synchronous callable returning ``(source_credentials, project)``
            — the same shape as ``google.auth.default()``. Injected by unit
            tests to avoid touching the real ADC chain. Defaults to
            ``google.auth.default`` when ``None``.
        """
        super().__init__()
        self._credentials_loader: GcloudCredentialsLoader = (
            credentials_loader if credentials_loader is not None else load_credentials_from_vault
        )
        self._adc_loader = adc_loader
        # Per-target cache: token string + impersonated Credentials object.
        # Per-target locks allow concurrent fetch/refresh for different targets
        # without serialising across all targets (M1 fix). All three are keyed
        # on the tenant-unique ``(tenant_id, target.id)`` tuple
        # (``target_cache_key``) so two same-named targets in different tenants
        # never share a cached token / credential / lock (#1642/#1672).
        self._token_cache: dict[tuple[str, str], str] = {}
        # google.auth.impersonated_credentials.Credentials
        self._creds_cache: dict[tuple[str, str], Any] = {}
        self._token_locks: dict[tuple[str, str], asyncio.Lock] = {}

    # ------------------------------------------------------------------
    # HttpConnector overrides
    # ------------------------------------------------------------------

    def _base_url(self, target: GcloudTargetLike) -> str:
        """Placeholder base URL — GCP calls use absolute URIs.

        The httpx client is keyed by ``target.name``; when operations call
        GCP APIs they pass absolute URLs to :meth:`_get_json_abs`. The
        base_url set here is a placeholder so ``HttpConnector._http_client``
        can create the per-target client without a real host.
        """
        return f"https://{gcp_project(target)}.gcp.invalid"

    async def auth_headers(
        self,
        target: GcloudTargetLike,
        operator: Operator,
    ) -> dict[str, str]:
        """Return ``{"Authorization": "Bearer <token>"}`` for *target*.

        Enforces three things before building a token:

        1. **Auth model gate**: ``target.auth_model`` must be
           ``IMPERSONATION`` or ``None`` (pre-G0.3 sentinel). Any other
           value raises :exc:`NotImplementedError`.

        2. **SA-JSON-key refusal**: :meth:`_ensure_token` loads the Vault
           ``secret_ref`` payload and checks for SA-JSON-key field names
           before building any token. If any are found, it raises
           :exc:`ValueError` naming the target and the offending fields.
           No token is built.

        3. **Token fetch / cache**: :meth:`_ensure_token` builds
           impersonated credentials via ADC + impersonation if the cache
           is empty, then returns the bearer token.

        The ``operator`` is forwarded to :meth:`_ensure_token` (and from
        there to :meth:`_gate_sa_key_refusal`) so the credentials loader
        reads the per-target Vault secret under the operator's identity. It
        is NOT forwarded to GCP — ``IMPERSONATION`` auth drives all GCP
        calls through the google-auth impersonation chain, not the
        operator's OIDC JWT.

        ``auth_headers`` is no longer the only entry point that enforces the
        SA-JSON-key refusal: the gate now lives inside :meth:`_ensure_token`,
        the single token-acquisition chokepoint every operation,
        :meth:`fingerprint`, and :meth:`probe` flow through. See #985.
        """
        auth_model = getattr(target, "auth_model", None)
        if not _is_acceptable_auth_model(auth_model):
            raise NotImplementedError(
                f"GcloudConnector only supports auth_model="
                f"{AuthModel.IMPERSONATION.value!r}; target "
                f"{target.name!r} requested auth_model={auth_model!r}"
            )
        token = await self._ensure_token(target, operator)
        return {"Authorization": f"Bearer {token}"}

    # ------------------------------------------------------------------
    # SA-JSON-key refusal
    # ------------------------------------------------------------------

    async def _gate_sa_key_refusal(self, target: GcloudTargetLike, operator: Operator) -> None:
        """Raise :exc:`ValueError` if the Vault secret carries SA-JSON-key fields.

        The check runs on every :meth:`_ensure_token` call (not just the
        first) so a Vault secret rotation that introduces key material is
        caught on the next request rather than silently ignored due to token
        caching. Because every operation, :meth:`fingerprint`, and
        :meth:`probe` acquire their token through :meth:`_ensure_token`, the
        refusal fires on all of those paths — not only on a direct
        :meth:`auth_headers` call (#985). The credentials_loader is
        responsible for cache behaviour; this method only validates the
        shape. ``operator`` is forwarded to the loader so the per-target
        Vault read happens under the operator's identity.

        Raises
        ------
        ValueError
            When any SA-JSON-key field name is present in the loaded record,
            naming the target and the offending field names.
        """
        record = await self._credentials_loader(target, operator)
        if _contains_sa_key_fields(record):
            from meho_backplane.connectors.gcloud.session import _SA_KEY_FIELDS

            offending_fields = sorted(_SA_KEY_FIELDS & set(record.keys()))
            raise ValueError(
                f"GcloudConnector refuses SA-JSON-key material for target "
                f"{target.name!r}: secret_ref={target.secret_ref!r} contains "
                f"SA key fields {offending_fields!r}. "
                "Org policy constraints/iam.disableServiceAccountKeyCreation "
                "forbids SA JSON keys. Use ADC + impersonation instead. "
                "Remove SA key fields from the Vault secret and configure "
                "gcp_impersonate_sa on the target row."
            )

    # ------------------------------------------------------------------
    # Token management
    # ------------------------------------------------------------------

    async def _ensure_token(self, target: GcloudTargetLike, operator: Operator) -> str:
        """Return a valid bearer token for *target*, fetching if needed.

        Builds impersonated credentials on first use via
        ``google.auth.default()`` + ``google.auth.impersonated_credentials.Credentials``.
        Caches the token string and the Credentials object.

        A per-target lock (keyed by the tenant-unique ``(tenant_id, id)``
        tuple) serialises concurrent
        first-use callers for the same target without blocking callers for
        different targets (M1 fix). Subsequent calls take the fast path
        (cached token still valid) without acquiring any lock.

        The SA-JSON-key refusal gate runs on **every** call — before the
        cache fast path — so a Vault secret rotation that introduces key
        material is refused on the next request regardless of a still-valid
        cached token. This is the single token-acquisition chokepoint every
        operation, :meth:`fingerprint`, :meth:`probe`, and
        :meth:`auth_headers` flow through, so threading the gate here makes
        the refusal fire on all of those paths (#985). ``operator`` is
        forwarded to the gate so the per-target Vault read happens under the
        operator's identity.
        """
        await self._gate_sa_key_refusal(target, operator)

        cache_key = target_cache_key(target)
        # Fast path: cached and valid
        cached_token = self._token_cache.get(cache_key)
        if cached_token is not None:
            creds = self._creds_cache.get(cache_key)
            if creds is not None and getattr(creds, "valid", False):
                return cached_token

        lock = self._token_locks.setdefault(cache_key, asyncio.Lock())
        async with lock:
            # Re-check under lock in case another coroutine fetched first.
            cached_token = self._token_cache.get(cache_key)
            if cached_token is not None:
                creds = self._creds_cache.get(cache_key)
                if creds is not None and getattr(creds, "valid", False):
                    return cached_token

            return await self._fetch_token(target)

    async def _fetch_token(self, target: GcloudTargetLike) -> str:
        """Build impersonated credentials and fetch the initial bearer token.

        Runs in a thread pool executor because ``google.auth.default()`` and
        ``Credentials.refresh()`` call synchronous ``requests``-based HTTP
        under the hood (``google.auth.transport.requests.Request``).
        """
        loop = asyncio.get_running_loop()
        token, creds = await loop.run_in_executor(None, self._fetch_token_sync, target)
        cache_key = target_cache_key(target)
        self._token_cache[cache_key] = token
        self._creds_cache[cache_key] = creds
        _log.info(
            "gcloud_token_fetched",
            target=target.name,
            sa=gcp_impersonate_sa(target),
        )
        return token

    def _fetch_token_sync(self, target: GcloudTargetLike) -> tuple[str, Any]:
        """Synchronous token fetch — runs in a thread pool executor.

        Calls ``google.auth.default()`` to obtain ADC source credentials,
        wraps them with ``google.auth.impersonated_credentials.Credentials``
        targeting ``target.gcp_impersonate_sa``, then calls
        ``creds.refresh(Request())`` to materialise the bearer token.

        Returns ``(token_string, creds_object)``.
        """
        import google.auth
        import google.auth.impersonated_credentials
        import google.auth.transport.requests

        adc_loader = self._adc_loader if self._adc_loader is not None else google.auth.default
        source_credentials, _project = adc_loader(scopes=[_GCP_CLOUD_PLATFORM_SCOPE])

        creds = google.auth.impersonated_credentials.Credentials(  # type: ignore[no-untyped-call]
            source_credentials=source_credentials,
            target_principal=gcp_impersonate_sa(target),
            target_scopes=[_GCP_CLOUD_PLATFORM_SCOPE],
            lifetime=_IMPERSONATION_LIFETIME,
        )

        request = google.auth.transport.requests.Request()
        creds.refresh(request)  # type: ignore[no-untyped-call]

        token: str = creds.token  # type: ignore[assignment]
        return token, creds

    async def refresh_token(self, target: GcloudTargetLike) -> str:
        """Force-refresh the bearer token for *target* and return the new token.

        Called by :meth:`_get_json_abs` on a 401 response. Acquires the
        per-target token lock, calls ``creds.refresh()`` in the executor,
        updates the cache, and returns the new token.
        """
        loop = asyncio.get_running_loop()
        cache_key = target_cache_key(target)
        lock = self._token_locks.setdefault(cache_key, asyncio.Lock())
        async with lock:
            creds = self._creds_cache.get(cache_key)
            if creds is None:
                return await self._fetch_token(target)

            def _refresh_sync() -> str:
                import google.auth.transport.requests

                request = google.auth.transport.requests.Request()
                creds.refresh(request)
                return str(creds.token)

            new_token = await loop.run_in_executor(None, _refresh_sync)
            self._token_cache[cache_key] = new_token
            _log.info(
                "gcloud_token_refreshed",
                target=target.name,
                sa=gcp_impersonate_sa(target),
            )
            return new_token

    # ------------------------------------------------------------------
    # GCP-specific HTTP helper (absolute URLs)
    # ------------------------------------------------------------------

    async def _get_json_abs(
        self,
        target: GcloudTargetLike,
        abs_url: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """GET an absolute GCP API URL, handle 401 with one token refresh.

        GCP REST calls use absolute URIs (e.g.
        ``https://cloudresourcemanager.googleapis.com/v1/projects/<id>``).
        The ``httpx.AsyncClient`` base_url is a placeholder; ``abs_url``
        overrides it fully.

        ``operator`` is required and forwarded to :meth:`_ensure_token` so
        the SA-JSON-key refusal gate runs (under the operator's identity)
        before any token is built or GCP request issued (#985).

        On a 401 response, the token is refreshed once and the request
        retried. Any subsequent non-2xx raises ``httpx.HTTPStatusError``.
        """
        token = await self._ensure_token(target, operator)
        client = await self._http_client(target)
        headers = {"Authorization": f"Bearer {token}"}

        resp = await client.get(abs_url, params=params, headers=headers)

        if resp.status_code == 401:
            _log.info("gcloud_401_token_refresh", target=target.name, url=host_for_log(abs_url))
            new_token = await self.refresh_token(target)
            headers = {"Authorization": f"Bearer {new_token}"}
            resp = await client.get(abs_url, params=params, headers=headers)

        resp.raise_for_status()
        return resp.json()  # type: ignore[no-any-return]

    # ------------------------------------------------------------------
    # ABC methods
    # ------------------------------------------------------------------

    async def fingerprint(
        self,
        target: GcloudTargetLike,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Canonical fingerprint via Cloud Resource Manager ``projects.get``.

        Calls ``GET https://cloudresourcemanager.googleapis.com/v1/projects/<gcp_project>``.
        The response's ``projectNumber``, ``lifecycleState``, and ``parent``
        fields populate ``extras``. ``vendor="google"``,
        ``product="gcp-project"`` — this fingerprints the project resource
        itself, not the GCP API surface.

        The SA-JSON-key refusal gate runs at token acquisition (inside
        :meth:`_get_json_abs` → :meth:`_ensure_token`). ``fingerprint`` and
        :meth:`probe` are operator-less ABC entry points, so they synthesise
        a frozen system operator (empty ``raw_jwt``) for the gate's Vault
        read — the same stand-in the other operator-less probe paths use. A
        target whose ``secret_ref`` carries SA-JSON-key fields therefore
        raises :exc:`ValueError` from the gate, which is caught below and
        surfaced as ``reachable=False`` rather than silently proceeding to a
        GCP call (#985).

        On any transport, auth, or status failure (including the SA-JSON-key
        refusal), returns a non-reachable :class:`FingerprintResult` whose
        ``extras["error"]`` carries the error's class name and the
        ``reason`` (never the text of the system).

        ``operator`` exists for ABC parity with the G0.16-T4 (#1306)
        widening; the route operator is forwarded into the SA-token
        acquisition chain when provided, which means the token-loader's
        Vault read happens under the operator's identity instead of the
        system-operator placeholder (matching the dispatch path).
        """
        probed_at = datetime.now(UTC)
        eff_operator = operator if operator is not None else synthesise_system_operator()
        url = f"{_CRM_API_BASE}/v1/projects/{gcp_project(target)}"
        try:
            payload = await self._get_json_abs(target, url, operator=eff_operator)
        except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
            return unreachable_fingerprint(
                exc,
                vendor="google",
                product="gcp-project",
                probe_method="GET cloudresourcemanager.googleapis.com/v1/projects",
                probed_at=probed_at,
            )

        organization: str | None = None
        parent = payload.get("parent") or {}
        if parent.get("type") == "organization":
            organization = parent.get("id")

        return FingerprintResult(
            vendor="google",
            product="gcp-project",
            reachable=True,
            probed_at=probed_at,
            probe_method="GET cloudresourcemanager.googleapis.com/v1/projects",
            extras={
                "project_number": payload.get("projectNumber"),
                "lifecycle_state": payload.get("lifecycleState"),
                "organization": organization,
                "project_id": payload.get("projectId"),
            },
        )

    async def probe(self, target: GcloudTargetLike) -> ProbeResult:
        """Reachability check that exercises the full impersonation flow.

        Calls the same Cloud Resource Manager endpoint as
        :meth:`fingerprint` so the probe validates that:

        1. ADC source credentials are present and valid.
        2. The impersonation chain succeeds (SA email is correct; Token
           Creator role is granted).
        3. The Cloud Resource Manager API is reachable.
        4. The project exists and the impersonated SA has at minimum
           ``resourcemanager.projects.get`` permission.

        The SA-JSON-key refusal gate runs at token acquisition (inside
        :meth:`_get_json_abs` → :meth:`_ensure_token`). ``probe`` is an
        operator-less ABC entry point, so it synthesises a frozen system
        operator (empty ``raw_jwt``) for the gate's Vault read. A target
        whose ``secret_ref`` carries SA-JSON-key fields raises
        :exc:`ValueError` from the gate, which is caught below and surfaced
        as ``ok=False`` + ``reason`` rather than silently proceeding (#985).

        Returns ``ok=True`` when the response is HTTP 200 with a
        ``projectId`` field matching ``target.gcp_project``.
        Returns ``ok=False`` + ``reason`` on any failure (including the
        SA-JSON-key refusal).
        """
        probed_at = datetime.now(UTC)
        url = f"{_CRM_API_BASE}/v1/projects/{gcp_project(target)}"
        try:
            payload = await self._get_json_abs(target, url, operator=synthesise_system_operator())
        except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
            return ProbeResult(
                ok=False,
                reason=f"{type(exc).__name__}: {exc}",
                probed_at=probed_at,
            )

        if payload.get("projectId") != gcp_project(target):
            return ProbeResult(
                ok=False,
                reason=(
                    f"project_id mismatch: expected {gcp_project(target)!r}, "
                    f"got {payload.get('projectId')!r}"
                ),
                probed_at=probed_at,
            )

        return ProbeResult(ok=True, probed_at=probed_at)

    async def execute(
        self,
        target: GcloudTargetLike,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        """Old shim: run the operation through the dispatcher as a system operator.

        See :func:`~meho_backplane.connectors._shared.execute_shim.dispatch_as_shim`.
        """
        return await dispatch_as_shim(self, target, op_id, params)

    # ------------------------------------------------------------------
    # GCP-specific HTTP helper — POST with absolute URL
    # ------------------------------------------------------------------

    async def _post_json_abs(
        self,
        target: GcloudTargetLike,
        abs_url: str,
        *,
        operator: Operator,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """POST to an absolute GCP API URL, handle 401 with one token refresh.

        Used by ops that call GCP APIs with POST semantics (e.g.
        ``cloudresourcemanager.googleapis.com/v1/projects/<id>:getIamPolicy``).

        ``operator`` is required and forwarded to :meth:`_ensure_token` so
        the SA-JSON-key refusal gate runs (under the operator's identity)
        before any token is built or GCP request issued (#985).

        On a 401 response, the token is refreshed once and the request retried
        (:meth:`_send_change_abs`). Any subsequent non-2xx raises
        ``httpx.HTTPStatusError``.
        """
        resp = await self._send_change_abs(
            target, "POST", abs_url, operator=operator, json_body=json_body or {}
        )
        resp.raise_for_status()
        return resp.json()  # type: ignore[no-any-return]

    async def _send_change_abs(
        self,
        target: GcloudTargetLike,
        method: str,
        abs_url: str,
        *,
        operator: Operator,
        json_body: dict[str, Any] | None,
    ) -> httpx.Response:
        """Send a change to an absolute GCP API URL; on a 401, send it once more.

        The change reaches the target at most twice. Every request counts:
        the first send, a followed redirect and the send after the token
        refresh. So after a 401 MEHO sends the change again only when the
        first send was one request, and that second send follows no
        redirect. Each send goes through :meth:`_send_traced`, so the trace
        holds every request. The answer is returned as it is; the caller
        checks it.
        """
        token = await self._ensure_token(target, operator)
        client = await self._http_client(target)
        resp = await self._send_traced(
            client, method, abs_url, json=json_body, headers={"Authorization": f"Bearer {token}"}
        )
        if resp.status_code == 401 and not resp.history:
            _log.info(
                "gcloud_401_token_refresh_post", target=target.name, url=host_for_log(abs_url)
            )
            new_token = await self.refresh_token(target)
            with last_send_of_a_change():
                resp = await self._send_traced(
                    client,
                    method,
                    abs_url,
                    json=json_body,
                    headers={"Authorization": f"Bearer {new_token}"},
                )
        return resp

    # ------------------------------------------------------------------
    # Typed-op registration (G3.7-T5 #848)
    # ------------------------------------------------------------------

    @classmethod
    async def register_gcloud_typed_operations(
        cls, *, embedding_service: EmbeddingService | None = None
    ) -> None:
        """Register all G3.7-T5 gcloud typed ops into ``endpoint_descriptor``.

        Called from the application lifespan after the registry has
        eager-imported every connector module. Walks :data:`GCLOUD_OPS`
        and routes each row through
        :func:`~meho_backplane.operations.typed_register.register_typed_operation`,
        which derives ``handler_ref`` from the bound method's
        ``__module__`` + ``__qualname__``, upserts the ``endpoint_descriptor``
        row, and skips the embedding compute when the summary/description/tags
        are unchanged.

        Idempotent across pod restarts — mirrors the
        :meth:`Bind9Connector.register_operations` shape.

        The keyword-only ``embedding_service`` is required for
        runner-compatibility:
        :func:`~meho_backplane.operations.typed_register.run_typed_op_registrars`
        passes the process-wide :class:`EmbeddingService` (or a chassis-test
        stub) to every queued registrar via ``registrar(embedding_service=...)``,
        so a registrar that does not accept the kwarg crashes the lifespan with
        :class:`TypeError`. It is accepted-and-discarded here (matching the
        bind9 / k8s siblings) because :func:`register_typed_operation` resolves
        the embedding service via its process-wide singleton fallback.
        """
        del embedding_service  # see docstring — kwarg accepted for runner-compatibility
        from meho_backplane.connectors.gcloud.ops import GCLOUD_OPS
        from meho_backplane.operations.typed_register import register_typed_operation

        bindings: list[tuple[Any, Any]] = []
        for op in GCLOUD_OPS:
            handler = getattr(cls, op.handler_attr, None)
            if handler is None:
                raise AttributeError(
                    f"GcloudConnector op {op.op_id!r} declares "
                    f"handler_attr={op.handler_attr!r} but the class has no such attribute"
                )
            bindings.append((op, handler))

        for op, handler in bindings:
            when_to_use: str | None
            if op.group_key is None:
                when_to_use = None
            else:
                when_to_use = _WHEN_TO_USE_BY_GROUP.get(op.group_key)
                if when_to_use is None:
                    raise ValueError(
                        f"GcloudConnector op {op.op_id!r} declares "
                        f"group_key={op.group_key!r} but no curated "
                        f"when_to_use exists for that key. Add an entry "
                        f"to _WHEN_TO_USE_BY_GROUP in "
                        f"meho_backplane.connectors.gcloud.connector."
                    )
            await register_typed_operation(
                product=cls.product,
                version=cls.version,
                impl_id=cls.impl_id,
                op_id=op.op_id,
                handler=handler,
                summary=op.summary,
                description=op.description,
                parameter_schema=op.parameter_schema,
                response_schema=op.response_schema,
                group_key=op.group_key,
                when_to_use=when_to_use,
                tags=list(op.tags),
                safety_level=op.safety_level,
                requires_approval=op.requires_approval,
                hard_to_undo=op.hard_to_undo,
                changes_rights=op.changes_rights,
                effect=op.effect,
                deletes=op.deletes,
                cannot_be_undone=op.cannot_be_undone,
                runs_caller_code=op.runs_caller_code,
                turns_off_safeguard=op.turns_off_safeguard,
                interrupts_service=op.interrupts_service,
                credential=op.credential,
                caller_address=op.caller_address,
                llm_instructions=op.llm_instructions,
            )
        _log.info(
            "gcloud_operations_registered",
            count=len(bindings),
            product=cls.product,
            version=cls.version,
            impl_id=cls.impl_id,
        )

    # ------------------------------------------------------------------
    # Op handlers (G3.7-T5 #848)
    # ------------------------------------------------------------------

    async def gcloud_about(
        self,
        operator: Operator,
        target: GcloudTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Return GCP project identity summary.

        Op-id: ``gcloud.about``. Exposes the same project-identity data as
        :meth:`fingerprint` through the typed-op dispatcher as a flat dict,
        but fetches the CRM project resource directly with the real
        ``operator`` so the SA-JSON-key refusal gate runs under the
        operator's identity (the dispatcher threads ``operator`` because the
        handler signature names it — #985). Delegating to :meth:`fingerprint`
        would instead run the gate under a synthesised system operator,
        losing the operation's identity context.
        """
        del params
        url = f"{_CRM_API_BASE}/v1/projects/{gcp_project(target)}"
        payload = await self._get_json_abs(target, url, operator=operator)
        organization: str | None = None
        parent = payload.get("parent") or {}
        if parent.get("type") == "organization":
            organization = parent.get("id")
        return {
            "project_id": payload.get("projectId"),
            "project_number": payload.get("projectNumber"),
            "lifecycle_state": payload.get("lifecycleState"),
            "organization": organization,
        }

    async def gcloud_project_describe(
        self,
        operator: Operator,
        target: GcloudTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Return the full CRM project resource.

        Op-id: ``gcloud.project.describe``. Returns the raw dict from
        ``GET cloudresourcemanager.googleapis.com/v1/projects/<id>``.
        """
        del params
        url = f"{_CRM_API_BASE}/v1/projects/{gcp_project(target)}"
        return await self._get_json_abs(target, url, operator=operator)

    async def gcloud_services_list(
        self,
        operator: Operator,
        target: GcloudTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List GCP services (APIs) on the project.

        Op-id: ``gcloud.services.list``. Follows ``nextPageToken`` pagination.
        ``params.enabled_only`` defaults to ``True`` — applies
        ``filter=state:ENABLED`` to the Service Usage API request.
        """
        enabled_only: bool = params.get("enabled_only", True)
        query_params: dict[str, Any] = {}
        if enabled_only:
            query_params["filter"] = "state:ENABLED"

        base_url = f"https://serviceusage.googleapis.com/v1/projects/{gcp_project(target)}/services"
        rows: list[dict[str, Any]] = []
        page_token: str | None = None

        while True:
            if page_token:
                query_params["pageToken"] = page_token
            payload = await self._get_json_abs(
                target, base_url, operator=operator, params=query_params
            )
            for svc in payload.get("services") or []:
                config = svc.get("config") or {}
                rows.append(
                    {
                        "name": svc.get("name", "").split("/")[-1],
                        "title": config.get("title"),
                        "state": svc.get("state", ""),
                    }
                )
            page_token = payload.get("nextPageToken")
            if not page_token:
                break

        return {"rows": rows, "total": len(rows)}

    async def gcloud_iam_service_accounts_list(
        self,
        operator: Operator,
        target: GcloudTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List IAM service accounts in the project.

        Op-id: ``gcloud.iam.service_accounts.list``. Follows ``nextPageToken``
        pagination against the IAM v1 serviceAccounts.list API.
        """
        del params
        base_url = f"https://iam.googleapis.com/v1/projects/{gcp_project(target)}/serviceAccounts"
        rows: list[dict[str, Any]] = []
        page_token: str | None = None

        while True:
            query_params: dict[str, Any] = {}
            if page_token:
                query_params["pageToken"] = page_token
            payload = await self._get_json_abs(
                target, base_url, operator=operator, params=query_params or None
            )
            for sa in payload.get("accounts") or []:
                rows.append(
                    {
                        "email": sa.get("email", ""),
                        "unique_id": sa.get("uniqueId"),
                        "display_name": sa.get("displayName"),
                        "description": sa.get("description"),
                        "disabled": bool(sa.get("disabled", False)),
                    }
                )
            page_token = payload.get("nextPageToken")
            if not page_token:
                break

        return {"rows": rows, "total": len(rows)}

    async def gcloud_iam_service_account_keys_list(
        self,
        operator: Operator,
        target: GcloudTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List the keys on a single service account.

        Op-id: ``gcloud.iam.service_account_keys.list``. Calls IAM v1
        ``projects.serviceAccounts.keys.list``
        (``GET .../serviceAccounts/<email>/keys``). Required
        ``params.service_account_email`` selects the SA — the endpoint is
        per-SA, not project-wide. Optional ``params.key_types`` forwards to
        the API's repeated ``keyTypes[]`` query filter; omit it to return both
        managed types.

        Unlike ``keys.get``, the list endpoint returns no ``privateKeyData``
        or ``publicKeyData``; each row exposes only key metadata. ``keyType``
        is what the org-policy compliance question keys on: ``USER_MANAGED``
        is the violation, ``SYSTEM_MANAGED`` is Google-rotated and expected;
        ``validBeforeTime`` is the expiry.

        No ``nextPageToken`` pagination — ``keys.list`` returns the full key
        set in one response (unlike the ``serviceAccounts.list`` sibling), so
        this is a single GET rather than a pagination loop.
        """
        email = _checked(
            params,
            "service_account_email",
            SERVICE_ACCOUNT_PATTERN,
            "a service account e-mail (...gserviceaccount.com) or numeric ID",
        )

        query_params: dict[str, Any] = {}
        key_types = params.get("key_types")
        if key_types:
            query_params["keyTypes"] = key_types

        base_url = (
            f"https://iam.googleapis.com/v1/projects/{gcp_project(target)}"
            f"/serviceAccounts/{email}/keys"
        )
        payload = await self._get_json_abs(
            target, base_url, operator=operator, params=query_params or None
        )
        rows: list[dict[str, Any]] = [
            {
                "name": key.get("name", ""),
                "key_type": key.get("keyType"),
                "key_origin": key.get("keyOrigin"),
                "valid_after_time": key.get("validAfterTime"),
                "valid_before_time": key.get("validBeforeTime"),
                "disabled": bool(key.get("disabled", False)),
            }
            for key in payload.get("keys") or []
        ]
        return {"rows": rows, "total": len(rows)}

    # C901 pre-existing (11>10): the zone/aggregated branch + paginated
    # while-loops predate this Task. #985 only threads `operator` for the
    # SA-key gate; complexity is unchanged from main. Refactoring the
    # pagination shape is a separate concern.  # code-quality-allow: C901
    async def gcloud_compute_instances_list(
        self,
        operator: Operator,
        target: GcloudTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List Compute Engine instances (project-wide or per-zone).

        Op-id: ``gcloud.compute.instances.list``. Uses ``aggregatedList``
        when no zone is specified, or the per-zone list API when
        ``params.zone`` is set. Follows ``nextPageToken`` pagination.
        The response envelope (``rows`` + ``total``) is compatible with
        the JSONFlux reducer.
        """
        zone: str | None = None
        if params.get("zone"):
            zone = _checked(
                params, "zone", LOCATION_PATTERN, "a zone name such as 'europe-west3-a'"
            )
        rows: list[dict[str, Any]] = []
        page_token: str | None = None

        if zone:
            base_url = (
                f"https://compute.googleapis.com/compute/v1/projects/"
                f"{gcp_project(target)}/zones/{zone}/instances"
            )
            while True:
                query_params: dict[str, Any] = {}
                if page_token:
                    query_params["pageToken"] = page_token
                payload = await self._get_json_abs(
                    target, base_url, operator=operator, params=query_params or None
                )
                for inst in payload.get("items") or []:
                    rows.append(_instance_row(inst, zone=zone))
                page_token = payload.get("nextPageToken")
                if not page_token:
                    break
        else:
            base_url = (
                f"https://compute.googleapis.com/compute/v1/projects/"
                f"{gcp_project(target)}/aggregated/instances"
            )
            while True:
                query_params = {}
                if page_token:
                    query_params["pageToken"] = page_token
                payload = await self._get_json_abs(
                    target, base_url, operator=operator, params=query_params or None
                )
                for zone_key, zone_data in (payload.get("items") or {}).items():
                    zone_name = zone_key.removeprefix("zones/")
                    for inst in zone_data.get("instances") or []:
                        rows.append(_instance_row(inst, zone=zone_name))
                page_token = payload.get("nextPageToken")
                if not page_token:
                    break

        return {"rows": rows, "total": len(rows)}

    async def gcloud_compute_networks_list(
        self,
        operator: Operator,
        target: GcloudTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List VPC networks in the project.

        Op-id: ``gcloud.compute.networks.list``. Follows ``nextPageToken``
        pagination against the Compute Engine global networks API.
        """
        del params
        base_url = (
            f"https://compute.googleapis.com/compute/v1/projects/"
            f"{gcp_project(target)}/global/networks"
        )
        rows: list[dict[str, Any]] = []
        page_token: str | None = None

        while True:
            query_params: dict[str, Any] = {}
            if page_token:
                query_params["pageToken"] = page_token
            payload = await self._get_json_abs(
                target, base_url, operator=operator, params=query_params or None
            )
            for net in payload.get("items") or []:
                routing_config = net.get("routingConfig") or {}
                rows.append(
                    {
                        "name": net.get("name", ""),
                        "auto_create_subnetworks": net.get("autoCreateSubnetworks"),
                        "routing_mode": routing_config.get("routingMode"),
                        "mtu": net.get("mtu"),
                        "creation_timestamp": net.get("creationTimestamp"),
                    }
                )
            page_token = payload.get("nextPageToken")
            if not page_token:
                break

        return {"rows": rows, "total": len(rows)}

    # C901 pre-existing (11>10): the region/aggregated branch + paginated
    # while-loops predate this Task. #985 only threads `operator` for the
    # SA-key gate; complexity is unchanged from main. Refactoring the
    # pagination shape is a separate concern.  # code-quality-allow: C901
    async def gcloud_compute_subnetworks_list(
        self,
        operator: Operator,
        target: GcloudTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List VPC subnets (project-wide or per-region).

        Op-id: ``gcloud.compute.subnetworks.list``. Uses ``aggregatedList``
        when no region is specified, or the per-region API when
        ``params.region`` is set. Follows ``nextPageToken`` pagination.
        """
        region: str | None = None
        if params.get("region"):
            region = _checked(
                params, "region", LOCATION_PATTERN, "a region name such as 'europe-west3'"
            )
        rows: list[dict[str, Any]] = []
        page_token: str | None = None

        if region:
            base_url = (
                f"https://compute.googleapis.com/compute/v1/projects/"
                f"{gcp_project(target)}/regions/{region}/subnetworks"
            )
            while True:
                query_params: dict[str, Any] = {}
                if page_token:
                    query_params["pageToken"] = page_token
                payload = await self._get_json_abs(
                    target, base_url, operator=operator, params=query_params or None
                )
                for sn in payload.get("items") or []:
                    rows.append(_subnet_row(sn, region=region))
                page_token = payload.get("nextPageToken")
                if not page_token:
                    break
        else:
            base_url = (
                f"https://compute.googleapis.com/compute/v1/projects/"
                f"{gcp_project(target)}/aggregated/subnetworks"
            )
            while True:
                query_params = {}
                if page_token:
                    query_params["pageToken"] = page_token
                payload = await self._get_json_abs(
                    target, base_url, operator=operator, params=query_params or None
                )
                for region_key, region_data in (payload.get("items") or {}).items():
                    region_name = region_key.removeprefix("regions/")
                    for sn in region_data.get("subnetworks") or []:
                        rows.append(_subnet_row(sn, region=region_name))
                page_token = payload.get("nextPageToken")
                if not page_token:
                    break

        return {"rows": rows, "total": len(rows)}

    async def gcloud_iam_policy_read(
        self,
        operator: Operator,
        target: GcloudTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Read the project-level IAM policy.

        Op-id: ``gcloud.iam.policy.read``. Calls
        ``POST cloudresourcemanager.googleapis.com/v1/projects/<id>:getIamPolicy``
        and returns the full policy (version, etag, bindings).
        """
        del params
        url = f"{_CRM_API_BASE}/v1/projects/{gcp_project(target)}:getIamPolicy"
        payload = await self._post_json_abs(target, url, operator=operator)
        return {
            "version": payload.get("version"),
            "etag": payload.get("etag"),
            "bindings": [
                {
                    "role": b.get("role", ""),
                    "members": b.get("members") or [],
                    "condition": b.get("condition"),
                }
                for b in (payload.get("bindings") or [])
            ],
        }

    async def invalidate_credentials(self, target: GcloudTargetLike) -> None:
        """Duck-typed credential-eviction hook for the dispatch path (#2396).

        Drops both the cached impersonated-credentials object and the derived
        bearer token for *target* so the next :meth:`auth_headers` re-runs
        ADC + impersonation from a cold cache. Called by the dispatcher on an
        establish-auth failure so a corrected ADC / impersonation-grant
        converges on the next dispatch without a backplane restart. Acquires
        the per-target token lock so the pop is serialised against an in-flight
        fetch/refresh.
        """
        cache_key = target_cache_key(target)
        lock = self._token_locks.setdefault(cache_key, asyncio.Lock())
        async with lock:
            self._creds_cache.pop(cache_key, None)
            self._token_cache.pop(cache_key, None)

    async def aclose(self) -> None:
        """Clear cached tokens and credentials, then tear down the httpx pool.

        No server-side session to revoke — impersonated tokens expire
        server-side after ``lifetime`` seconds. The token cache is cleared
        so a post-aclose reuse of the same connector instance starts clean.
        """
        self._token_cache.clear()
        self._creds_cache.clear()
        self._token_locks.clear()
        await super().aclose()
