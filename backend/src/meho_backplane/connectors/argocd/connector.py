# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""ArgoCdConnector — hand-rolled HttpConnector subclass for ArgoCD 3.x.

Skeleton-only — bearer-token auth + fingerprint + probe + the G0.6
dispatch shim. The curated read ops (``argocd.app.list`` /
``argocd.app.get`` / ``argocd.app.diff`` / ``argocd.app.resource_tree`` /
``argocd.appproject.list`` / ``argocd.repo.list``) arrive in G3.12-T2 via
``register_typed_operation``.

Registered against the v2 registry at module-import time via
:func:`~meho_backplane.connectors.registry.register_connector_v2` in
:mod:`meho_backplane.connectors.argocd.__init__` (versioned + wildcard,
per G0.15-T6 dual registration).

Auth
----

``argocd-server`` authenticates with a JWT **bearer token** sent on every
request: ``Authorization: Bearer <token>``. The token is an ArgoCD
project/account API token minted in ArgoCD (``argocd account
generate-token`` or a ``project`` token) and stored under the target's
``secret_ref`` as a KV-v2 secret with a ``token`` field. The connector
caches the loaded token (read once from Vault via an injectable loader)
and computes the ``Authorization: Bearer`` header on each
:meth:`auth_headers` call.

This is simpler than the SDDC Manager / vmware session-POST (no login
round-trip, no session cookie) and the GitHub App-JWT exchange (no
short-lived-token mint): the stored token is sent verbatim. There is no
username component — unlike Harbor's Basic auth, the credential is a
single opaque string.

Auth model gating
-----------------

The bearer token is a shared service-account credential, so this
connector locks to :attr:`AuthModel.SHARED_SERVICE_ACCOUNT` (or ``None``
for pre-G0.3 targets where the column hasn't been populated yet).
:meth:`auth_headers` rejects any other ``target.auth_model`` value with a
clear :exc:`NotImplementedError` naming both the target and the requested
mode — the same boundary the Harbor and SDDC Manager connectors enforce.

Fingerprint
-----------

``GET /api/version`` returns ArgoCD's ``VersionMessage`` payload (an
unauthenticated endpoint on ``argocd-server``). The connector surfaces
``Version`` as the canonical ``version`` and carries the build-tool
versions (``BuildDate``, ``KustomizeVersion``, ``HelmVersion``,
``KubectlVersion``) under ``extras`` — the same payload an operator gets
from ``argocd version -o json`` (server block). Field names are the
gRPC-gateway-serialized proto field names (PascalCase) from
``server/version/version.proto``.

Probe
-----

``probe()`` delegates to ``fingerprint()`` — the same precedent the SDDC
Manager and NSX connectors established. ``GET /api/version`` is a cheap,
unauthenticated reachability check; ArgoCD exposes no dedicated composite
health endpoint comparable to Harbor's ``/api/v2.0/health``, so the
version probe is the right reachability surface.

Operations
----------

This module ships zero operations — the G0.6 dispatch shim :meth:`execute`
exists for ABC compatibility but the curated read ops land via
G3.12-T2's ``register_typed_operation`` upserts. Until then, the
connector is registered and discoverable but ``execute(target, op_id,
...)`` against any ``op_id`` resolves to "unknown operation" at the
dispatcher layer — the correct behaviour for a registered-but-empty
connector at this Task's stage.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog
from tenacity import retry, retry_if_exception, stop_after_attempt, wait_exponential

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.cache_key import (
    target_entry_keys,
    target_secret_cache_key,
)
from meho_backplane.connectors._shared.fingerprint import unreachable_fingerprint
from meho_backplane.connectors._shared.secret_readers import SecretReaders
from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.argocd import trace_mask
from meho_backplane.connectors.argocd.redaction import redact_argocd_credentials
from meho_backplane.connectors.argocd.routes import (
    APP_GET_ROUTE,
    APP_LIST_ROUTE,
    APP_MANAGED_RESOURCES_ROUTE,
    APP_RESOURCE_TREE_ROUTE,
    CLUSTER_LIST_ROUTE,
    PROJECT_LIST_ROUTE,
    REPO_LIST_ROUTE,
    VERSION_ROUTE,
    route_path,
)
from meho_backplane.connectors.argocd.session import (
    ARGOCD_TOKEN_FIELD,
    ArgoCdCredentialsLoader,
    ArgoCdTargetLike,
    load_credentials_from_vault,
)
from meho_backplane.connectors.schemas import (
    AuthModel,
    FingerprintResult,
    OperationResult,
    ProbeResult,
)
from meho_backplane.connectors.target_form import CredentialField, CredentialWay
from meho_backplane.flight_recorder._capture_util import MAX_SPAN_BODY_BYTES
from meho_backplane.redaction.flight_recorder import redact_body

__all__ = ["ArgoCdConnector"]

_log = structlog.get_logger(__name__)

#: The ArgoCD server version endpoint. Unauthenticated; returns the
#: ``VersionMessage`` payload. Used by both fingerprint() and probe().
#: Sourced from the connector's route table (#2987) so the reconcile
#: lane's declared set covers the probe path by construction.
_VERSION_PATH = route_path(VERSION_ROUTE)
_PROBE_METHOD = f"GET {_VERSION_PATH}"


def _version_retryable(exc: BaseException) -> bool:
    """Retry the version probe on connection errors and 5xx; never on 4xx.

    Mirrors :func:`HttpConnector._retryable`'s policy. Defined locally so
    the unauthenticated version GET (which bypasses the base
    ``_request_json`` retry wrapper because it must not send an
    ``Authorization`` header) keeps the same idempotent-GET retry
    semantics without reaching into the adapter module's private name.
    """
    if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadError)):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return 500 <= exc.response.status_code < 600
    return False


def _is_acceptable_auth_model(value: Any) -> bool:
    """Return ``True`` iff *value* is the SHARED_SERVICE_ACCOUNT mode or unset.

    Accepts the enum member, the equivalent string, and ``None`` (the
    "auth_model column not yet populated" sentinel for pre-G0.3 targets).
    Any other value is rejected by the caller. Same predicate the Harbor /
    SDDC Manager / NSX precedents use; inlined here to keep connectors
    decoupled.
    """
    if value is None:
        return True
    if value is AuthModel.SHARED_SERVICE_ACCOUNT:
        return True
    return bool(value == AuthModel.SHARED_SERVICE_ACCOUNT.value)


#: Bucket for a derived column whose vendor field is missing or not a
#: non-empty string. Lowercase on purpose: ArgoCD's own ``"Unknown"`` health /
#: sync value is kept verbatim, so the two stay apart in a ``GROUP BY``.
_MISSING = "unknown"


def _nested_str(obj: Any, *keys: str) -> str:
    """Return the non-empty string at ``obj[k1][k2]...``, else :data:`_MISSING`."""
    for key in keys:
        if not isinstance(obj, dict):
            return _MISSING
        obj = obj.get(key)
    return obj if isinstance(obj, str) and obj else _MISSING


def _checked_list(payload: Any, what: str) -> dict[str, Any]:
    """Return *payload* when it is an ArgoCD list answer, else raise.

    ArgoCD sends ``{"items": [...], "metadata": {...}}``, with
    ``items: null`` (or no ``items``) when the list is empty. Any other
    shape, or an item that is not an object, is a broken answer and must
    not read as "nothing there". The error names only the shape.
    """
    if not isinstance(payload, dict):
        raise RuntimeError(f"{what}: the ArgoCD answer is not an object")
    items = payload.get("items")
    if items is not None and (
        not isinstance(items, list) or not all(isinstance(item, dict) for item in items)
    ):
        raise RuntimeError(f"{what}: 'items' in the ArgoCD answer is not a list of objects")
    return payload


def _augment_app_health(payload: dict[str, Any]) -> dict[str, Any]:
    """Attach flat ``health_status`` / ``sync_status`` / ``name`` to each app.

    ArgoCD carries an app's state only nested (``status.health.status``,
    ``status.sync.status``, ``metadata.name``), and ``result_query`` groups
    and counts over top-level columns only. These derived string siblings let
    ``COUNT`` + ``GROUP BY health_status`` answer "how many apps are
    unhealthy" -- the prometheus ``_augment_numeric_samples`` shape (#2964).
    The raw ``status`` / ``metadata`` fields stay byte-identical.

    A missing or non-string vendor field derives to ``"unknown"``, so a group
    has no NULL gap. Mutates *payload* in place -- it is the freshly parsed
    body ``_get_json`` owns per call -- and returns it. A body without an
    ``items`` list (``items: null`` for no apps, errors) is untouched.
    """
    items = payload.get("items")
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict):
                item["health_status"] = _nested_str(item, "status", "health", "status")
                item["sync_status"] = _nested_str(item, "status", "sync", "status")
                item["name"] = _nested_str(item, "metadata", "name")
    return payload


class ArgoCdConnector(HttpConnector):
    """ArgoCD 3.x REST connector with bearer-token auth.

    Per-target token cached in :attr:`_creds_cache` keyed on the
    tenant-unique ``(tenant_id, target.id)`` tuple and the secret reference
    (#1642/#1672), loaded
    once via the injectable :class:`ArgoCdCredentialsLoader`. The bearer
    token is sent
    on every request via ``Authorization: Bearer <token>`` — no session is
    established and no 401-driven re-login is needed.

    The :attr:`priority` is set to ``1`` so a future ``GenericRestConnector``
    auto-shim that somehow registers for the same triple loses the
    registry's tie-break ladder.
    """

    # G0.6 v2 registry metadata. The (product, version, impl_id) triple
    # matches the dispatcher's parse_connector_id contract:
    # ``"argocd-api-3.x"`` -> (``"argocd"``, ``"3.x"``, ``"argocd-api"``).
    product = "argocd"
    version = "3.x"
    impl_id = "argocd-api"
    supported_version_range = ">=3.0,<4.0"
    priority = 1
    default_port = 443
    credential_ways = (
        CredentialWay(
            key="token",
            label="API token",
            fields=(
                CredentialField(
                    name="token", label="API token", help="An ArgoCD account or project token."
                ),
            ),
        ),
    )
    test_operation = "argocd.app.list"
    # This class serves the operations of its ingested catalog.
    accepts_ingested_operations = True

    def __init__(
        self,
        *,
        credentials_loader: ArgoCdCredentialsLoader | None = None,
    ) -> None:
        super().__init__()
        # Keyed on the tenant-unique ``(tenant_id, target.id)`` tuple and the
        # secret reference (``target_secret_cache_key``) so two same-named
        # targets in different tenants never share a cached token
        # (#1642/#1672), and a call uses only a token from the secret its
        # caller read.
        self._creds_cache: dict[tuple[str, str, str], dict[str, str]] = {}
        # The callers whose own Vault read of a target's secret passed.
        self._readers = SecretReaders()
        self._creds_lock = asyncio.Lock()
        self._credentials_loader: ArgoCdCredentialsLoader = (
            credentials_loader if credentials_loader is not None else load_credentials_from_vault
        )

    async def auth_headers(self, target: ArgoCdTargetLike, operator: Operator) -> dict[str, str]:
        """Return ``{"Authorization": "Bearer <token>"}`` for the request.

        Loads the API token from Vault on first call against *target*,
        caches it, and reuses the cached value on subsequent calls. The
        full ``operator`` is forwarded to :meth:`_load_credentials` so the
        live default loader reads the per-target Vault secret under the
        operator's identity (``vault_client_for_operator(operator)``).
        :attr:`AuthModel.SHARED_SERVICE_ACCOUNT` selects the Vault-sourced
        token once the loader has resolved it; the operator's JWT only
        authenticates the read, not the ArgoCD request itself.

        Raises :exc:`NotImplementedError` if ``target.auth_model`` is
        anything other than ``shared_service_account`` or ``None``.
        """
        auth_model = getattr(target, "auth_model", None)
        if not _is_acceptable_auth_model(auth_model):
            raise NotImplementedError(
                f"ArgoCdConnector only supports auth_model="
                f"{AuthModel.SHARED_SERVICE_ACCOUNT.value!r}; target "
                f"{target.name!r} requested auth_model={auth_model!r}"
            )
        creds = await self._load_credentials(target, operator)
        return {"Authorization": f"Bearer {creds[ARGOCD_TOKEN_FIELD]}"}

    async def _load_credentials(
        self, target: ArgoCdTargetLike, operator: Operator
    ) -> dict[str, str]:
        """Return the cached token for *target*, loading from Vault on first use.

        The lock serialises concurrent first-use callers for the same
        target; subsequent calls take the fast path under the same lock.
        The loaded dict must contain a ``"token"`` key; a missing key
        raises a :exc:`RuntimeError` naming the target and the missing key
        so operators can identify a misconfigured Vault path.

        ``operator`` is forwarded to the :class:`ArgoCdCredentialsLoader`
        so the default loader can read the per-target Vault secret under
        the operator's identity (G3.10-T1's live read). The default loader
        is the thin argocd-specific entry point to the shared
        operator-context Vault read; injected test loaders accept the same
        ``(target, operator)`` pair.

        A cached entry is handed to a caller only after that caller's own
        Vault read of the target's secret passed once in this process
        (:class:`~meho_backplane.connectors._shared.secret_readers.SecretReaders`).
        A hit for another caller runs the loader under their login first.
        The synthesised system operator is never recorded, so it always runs
        the loader. A caller who has read keeps cold load → cache →
        reuse.
        """
        cache_key = target_secret_cache_key(target)
        async with self._creds_lock:
            cached = self._creds_cache.get(cache_key)
            if cached is not None and self._readers.has_read(target, operator):
                return cached
            raw = await self._credentials_loader(target, operator)
            if ARGOCD_TOKEN_FIELD not in raw:
                raise RuntimeError(
                    f"argocd credentials loader for target {target.name!r} returned a "
                    f"dict missing required key {ARGOCD_TOKEN_FIELD!r}; need "
                    "{'token': str}"
                )
            self._creds_cache[cache_key] = raw
            self._readers.record(target, operator)
            _log.info(
                "argocd_credentials_loaded",
                target=target.name,
                host=target.host,
            )
            return raw

    async def _get_version_unauthenticated(self, target: ArgoCdTargetLike) -> dict[str, Any]:
        """Retried ``GET /api/version`` with **no** ``Authorization`` header.

        ``argocd-server`` serves ``/api/version`` unauthenticated, so the
        fingerprint/probe path must not require a resolvable bearer token —
        it has to work on a freshly-registered target before its Vault
        secret is configured. The base :meth:`HttpConnector._get_json`
        always calls :meth:`auth_headers` (and thus the credential loader),
        so this helper hits the pooled client directly. Retry semantics
        match the base class: idempotent GET, 3 retries on connection
        errors / 5xx with exponential backoff.
        """

        @retry(
            stop=stop_after_attempt(4),
            wait=wait_exponential(multiplier=0.5, min=0.5, max=2.0),
            retry=retry_if_exception(_version_retryable),
            reraise=True,
        )
        async def _do_get() -> dict[str, Any]:
            client = await self._http_client(target)
            resp = await client.get(_VERSION_PATH)
            resp.raise_for_status()
            return resp.json()  # type: ignore[no-any-return]

        return await _do_get()

    async def fingerprint(
        self,
        target: ArgoCdTargetLike,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Canonical fingerprint built from ``GET /api/version``.

        ArgoCD's ``VersionMessage`` carries ``Version`` (the server
        version, e.g. ``"v3.3.9+abc1234"``) plus the bundled build-tool
        versions. ``Version`` becomes the canonical ``version``; the
        build-tool fields land under ``extras`` so an operator gets the
        same view ``argocd version -o json`` exposes for the server block.

        The ``/api/version`` endpoint is unauthenticated, so the fingerprint
        does not depend on a resolvable bearer token — it is reachable on a
        freshly-registered target before its Vault secret is configured.

        On transport or status failure, returns a non-reachable
        :class:`FingerprintResult` whose ``extras["error"]`` carries
        the error's class name and the ``reason`` (never the text of the system).

        ``operator`` exists for ABC parity with the G0.16-T4 (#1306)
        widening of the fingerprint surface. ArgoCD's version probe is
        unauthenticated, so a system-context call suffices and no
        per-operator Vault read is needed here.
        """
        del operator  # /api/version is unauthenticated — no per-operator read needed
        probed_at = datetime.now(UTC)
        try:
            payload = await self._get_version_unauthenticated(target)
        except (httpx.HTTPError, OSError, RuntimeError) as exc:
            return unreachable_fingerprint(
                exc,
                vendor="argoproj",
                product="argocd",
                probe_method=_PROBE_METHOD,
                probed_at=probed_at,
            )
        return FingerprintResult(
            vendor="argoproj",
            product="argocd",
            version=payload.get("Version") or None,
            reachable=True,
            probed_at=probed_at,
            probe_method=_PROBE_METHOD,
            extras={
                "BuildDate": payload.get("BuildDate"),
                "KustomizeVersion": payload.get("KustomizeVersion"),
                "HelmVersion": payload.get("HelmVersion"),
                "KubectlVersion": payload.get("KubectlVersion"),
            },
        )

    async def probe(self, target: ArgoCdTargetLike) -> ProbeResult:
        """Reachability check delegating to :meth:`fingerprint`.

        Same precedent as the SDDC Manager / NSX connectors: ArgoCD exposes
        no dedicated composite health endpoint, so the unauthenticated
        ``GET /api/version`` probe doubles as the reachability surface. A
        reachable fingerprint maps to ``ProbeResult(ok=True)``; an
        unreachable one carries the fingerprint's structured error string
        as ``reason``.
        """
        probed_at = datetime.now(UTC)
        fp = await self.fingerprint(target)
        if fp.reachable:
            return ProbeResult(ok=True, probed_at=probed_at)
        return ProbeResult(
            ok=False,
            reason=str(fp.extras.get("error")) if fp.extras.get("error") else "unreachable",
            probed_at=probed_at,
        )

    def trace_response_body(self, response: httpx.Response) -> Any:
        """Record argocd-server's answer with the free-form source values masked.

        Every read goes through the shared JSON reader, so this hook sees the
        answer of each recorded call: the curated reads, the reads inside the
        write operations and the ingested operations alike. The trace gets
        Argo CD's JSON with the Helm values and parameter values, the plugin
        env and parameter values, the Kustomize patches and the Jsonnet
        variables replaced
        (:func:`~meho_backplane.connectors.argocd.trace_mask.mask_answer`).
        The caller's answer is parsed on its own and stays as it is.

        An empty answer gives ``None``. An answer that the shared filter keeps
        for operators only when it reads the bytes as sent (a content type
        that is not JSON, text that does not parse, or a body over the size
        limit of the trace) is not masked, so none of its body goes to the
        recorder: the fixed sentence
        (:data:`~meho_backplane.connectors.argocd.trace_mask.TRACE_BODY_WITHHELD`)
        goes as plain text, and the shared filter keeps the trace for
        operators only. A masked string goes out as JSON text, the form the
        shared filter reads, with its letters as they are. An answer the mask
        cannot walk is left out with the same fixed sentence. Never raises.
        """
        try:
            content = response.content
            if not content:
                return None
            content_type = response.headers.get("content-type")
            if (
                len(content) > MAX_SPAN_BODY_BYTES
                or redact_body(content, content_type=content_type).uncertain
            ):
                return trace_mask.TRACE_BODY_WITHHELD
            masked = trace_mask.mask_answer(response.json())
            if isinstance(masked, str):
                return json.dumps(masked, ensure_ascii=False)
            return masked
        except Exception:  # a trace must never break the call, and never hold a secret
            return json.dumps(trace_mask.TRACE_BODY_WITHHELD, ensure_ascii=False)

    async def execute(
        self,
        target: ArgoCdTargetLike,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        """Legacy shim — delegates to the G0.6 dispatcher.

        Mirrors :meth:`HarborConnector.execute`'s shape. Post-G0.6 callers
        (``/api/v1/operations/call``, MCP ``call_operation``, the CLI verbs
        once G3.12-T3 lands) construct a real :class:`Operator` and call
        :func:`meho_backplane.operations.dispatch` directly — they don't
        reach this method.

        The connector's natural key is encoded as the dispatcher's
        ``connector_id`` per ``parse_connector_id``'s contract:
        ``"argocd-api-3.x"`` → (product=``"argocd"``, version=``"3.x"``,
        impl_id=``"argocd-api"``).
        """
        from uuid import UUID

        from meho_backplane.auth.operator import TenantRole
        from meho_backplane.operations import dispatch

        operator = Operator(
            sub="system:argocd-api-connector-shim",
            name=None,
            email=None,
            raw_jwt="",
            tenant_id=UUID(int=0),
            tenant_role=TenantRole.OPERATOR,
            in_code_kind="system",
        )
        connector_id = f"{self.impl_id}-{self.version}"
        return await dispatch(
            operator=operator,
            connector_id=connector_id,
            op_id=op_id,
            target=target,
            params=params,
        )

    # ------------------------------------------------------------------
    # Curated read ops (G3.12-T2 #1391)
    #
    # Each handler is a thin retried-GET against an argocd-server endpoint.
    # The dispatcher binds these bound methods to the per-process connector
    # instance at dispatch time and threads ``operator`` by parameter name
    # (see :func:`~meho_backplane.operations._branches.dispatch_typed`); the
    # ``operator`` is forwarded to :meth:`_get_json` so the credential loader
    # reads the per-target bearer token under the operator's identity. All
    # seven are read-only — no write/mutating op ships in this section.
    # ------------------------------------------------------------------

    async def app_list(
        self,
        operator: Operator,
        target: ArgoCdTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``argocd.app.list`` — ``GET /api/v1/applications``.

        Optional ``projects`` (list of AppProject names) and ``selector``
        (Kubernetes label selector) narrow the result. Returns ArgoCD's
        ``ApplicationList`` (``{"items": [...], "metadata": {...}}``); each
        item carries the app's sync + health status, plus flat derived
        ``health_status`` / ``sync_status`` / ``name`` columns (see
        :func:`_augment_app_health`).
        """
        query: dict[str, Any] = {}
        projects = params.get("projects")
        if projects:
            # ArgoCD's gRPC-gateway accepts the repeated ``projects`` query
            # param as a list; httpx serialises a list value into repeated
            # ``projects=a&projects=b`` pairs, which is exactly the wire shape.
            query["projects"] = list(projects)
        selector = params.get("selector")
        if selector:
            query["selector"] = selector
        payload = await self._get_json(
            target, route_path(APP_LIST_ROUTE), operator=operator, params=query or None
        )
        return _augment_app_health(_checked_list(payload, "argocd.app.list"))

    async def app_get(
        self,
        operator: Operator,
        target: ArgoCdTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``argocd.app.get`` — ``GET /api/v1/applications/{name}``.

        Returns the full ``Application`` object (spec + status). The
        optional ``project`` query param scopes the lookup (ArgoCD returns
        404 rather than the app if it is not in that project).
        """
        path = route_path(APP_GET_ROUTE, name=params["name"])
        query: dict[str, Any] = {}
        project = params.get("project")
        if project:
            query["project"] = project
        return await self._get_json(target, path, operator=operator, params=query or None)

    async def app_diff(
        self,
        operator: Operator,
        target: ArgoCdTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``argocd.app.diff`` — ``GET /api/v1/applications/{name}/managed-resources``.

        Returns the managed-resources delta — the same desired-vs-live drift
        ``argocd app diff <app>`` renders. Each ``items`` entry carries
        ``liveState`` / ``targetState`` (and the normalized / predicted pair
        the controller compares) for one managed resource.
        """
        path = route_path(APP_MANAGED_RESOURCES_ROUTE, name=params["name"])
        query: dict[str, Any] = {}
        project = params.get("project")
        if project:
            query["project"] = project
        return await self._get_json(target, path, operator=operator, params=query or None)

    async def app_resource_tree(
        self,
        operator: Operator,
        target: ArgoCdTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``argocd.app.resource_tree`` — ``GET /api/v1/applications/{name}/resource-tree``.

        Returns the reconciled resource tree (``nodes`` / ``orphanedNodes`` /
        ``hosts`` / ``shardsCount``); each node carries per-resource health
        and sync status plus ``parentRefs`` linking it into the hierarchy.
        """
        path = route_path(APP_RESOURCE_TREE_ROUTE, name=params["name"])
        query: dict[str, Any] = {}
        project = params.get("project")
        if project:
            query["project"] = project
        return await self._get_json(target, path, operator=operator, params=query or None)

    async def appproject_list(
        self,
        operator: Operator,
        target: ArgoCdTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``argocd.appproject.list`` — ``GET /api/v1/projects``.

        Returns the ``AppProjectList`` (``{"items": [...], "metadata": {...}}``);
        each item's ``spec`` carries the project allow-lists (``sourceRepos`` /
        ``destinations`` / resource allow- and deny-lists).
        """
        del params  # schema declares the param object empty
        payload = await self._get_json(target, route_path(PROJECT_LIST_ROUTE), operator=operator)
        return _checked_list(payload, "argocd.appproject.list")

    async def repo_list(
        self,
        operator: Operator,
        target: ArgoCdTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``argocd.repo.list`` — ``GET /api/v1/repositories``.

        Returns the ``RepositoryList`` (``{"items": [...], "metadata": {...}}``);
        each item carries the repo URL/type plus ``connectionState`` (whether
        ArgoCD can currently reach and authenticate to the repo).

        Read-side redaction (#3501): a ``Repository`` object can echo the
        credentials configured for the repo (``password`` / ``sshPrivateKey``
        / ``tlsClientCertKey`` / ``bearerToken`` / ``githubAppPrivateKey``).
        The payload is passed through
        :func:`~meho_backplane.connectors.argocd.redaction.redact_argocd_credentials`
        before it leaves the handler, so no repo secret rides back in the
        envelope / audit row / broadcast feed even for a broad-RBAC token.
        """
        del params  # schema declares the param object empty
        payload = await self._get_json(target, route_path(REPO_LIST_ROUTE), operator=operator)
        redacted: dict[str, Any] = redact_argocd_credentials(
            _checked_list(payload, "argocd.repo.list")
        )
        return redacted

    async def cluster_list(
        self,
        operator: Operator,
        target: ArgoCdTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``argocd.cluster.list`` — ``GET /api/v1/clusters``.

        Returns the ``ClusterList`` (``{"items": [...], "metadata": {...}}``);
        each item carries the destination cluster's ``server`` URL, ``name``,
        ``connectionState`` (whether ArgoCD can currently reach and
        authenticate to the cluster), ``serverVersion``, and ``info``
        (``applicationsCount`` + the cached connection state).

        Defense in depth: ArgoCD's ``Cluster.config`` carries the destination
        cluster's own credentials (bearer token, TLS client cert/key,
        basic-auth username/password, AWS/exec provider config). The handler
        strips the whole ``config`` object from every item before returning so
        no destination credential ever rides back in the envelope — even if a
        broad-RBAC token makes ``argocd-server`` include it.
        """
        del params  # schema declares the param object empty
        payload = _checked_list(
            await self._get_json(target, route_path(CLUSTER_LIST_ROUTE), operator=operator),
            "argocd.cluster.list",
        )
        for item in payload.get("items") or []:
            item.pop("config", None)
        return payload

    # ------------------------------------------------------------------
    # Write primitive + approval-gated write handlers (G3.12-T4 #1405)
    #
    # Every write op registers ``requires_approval=True`` so the dispatcher's
    # policy gate routes a USER-principal dispatch to the human approve-queue
    # (G11.7-T1 #1401) and floors an agent dispatch to needs-approval — the
    # handlers below run only on the ``_approved=True`` resume path. The op
    # metadata + handler bodies live in
    # :mod:`meho_backplane.connectors.argocd.ops_write`; these are the
    # bound-method shims the registrar resolves ``handler_attr`` against.
    # ------------------------------------------------------------------

    async def _write_json(
        self,
        target: ArgoCdTargetLike,
        method: str,
        path: str,
        *,
        operator: Operator,
        json: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Issue a mutating (POST/PUT/DELETE) argocd-server request — never retried.

        The base :meth:`HttpConnector._request_json` rejects non-idempotent
        verbs to keep a side-effecting call from being silently re-fired on a
        5xx; the write ops therefore go through this helper, which hits the
        pooled client directly with the Vault-sourced bearer header. A
        non-2xx raises :exc:`httpx.HTTPStatusError` (the dispatcher's
        ``connector_error`` branch records it). A 204 / empty body parses to
        ``{}`` so callers never index into ``None``.

        Every write names the content type ``application/json``, also one
        with no body (the application delete): argocd-server answers a
        write without it with HTTP 415.
        """
        verb = method.upper()
        if verb not in {"POST", "PUT", "DELETE"}:
            raise ValueError(f"_write_json only accepts POST/PUT/DELETE; got {verb!r}")
        client = await self._http_client(target)
        headers = {
            **await self.auth_headers(target, operator),
            "Content-Type": "application/json",
        }
        resp = await self._send_traced(
            client, verb, path, params=params, json=json, headers=headers
        )
        resp.raise_for_status()
        if not resp.content:
            return {}
        parsed = resp.json()
        return parsed if isinstance(parsed, dict) else {"result": parsed}

    async def app_sync(
        self, operator: Operator, target: ArgoCdTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """Bound-method shim for ``argocd.app.sync`` (G3.12-T4 #1405)."""
        from meho_backplane.connectors.argocd.ops_write import argocd_app_sync

        return await argocd_app_sync(self, operator, target, params)

    async def app_rollback(
        self, operator: Operator, target: ArgoCdTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """Bound-method shim for ``argocd.app.rollback`` (G3.12-T4 #1405)."""
        from meho_backplane.connectors.argocd.ops_write import argocd_app_rollback

        return await argocd_app_rollback(self, operator, target, params)

    async def app_set(
        self, operator: Operator, target: ArgoCdTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """Bound-method shim for ``argocd.app.set`` (G3.12-T4 #1405)."""
        from meho_backplane.connectors.argocd.ops_write import argocd_app_set

        return await argocd_app_set(self, operator, target, params)

    async def app_refresh(
        self, operator: Operator, target: ArgoCdTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """Bound-method shim for ``argocd.app.refresh`` (G3.12-T4 #1405)."""
        from meho_backplane.connectors.argocd.ops_write import argocd_app_refresh

        return await argocd_app_refresh(self, operator, target, params)

    async def app_delete(
        self, operator: Operator, target: ArgoCdTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """Bound-method shim for ``argocd.app.delete`` (G3.12-T4 #1405)."""
        from meho_backplane.connectors.argocd.ops_write import argocd_app_delete

        return await argocd_app_delete(self, operator, target, params)

    async def appproject_create(
        self, operator: Operator, target: ArgoCdTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """Bound-method shim for ``argocd.appproject.create`` (G3.12-T4 #1405)."""
        from meho_backplane.connectors.argocd.ops_write import argocd_appproject_create

        return await argocd_appproject_create(self, operator, target, params)

    async def appproject_update(
        self, operator: Operator, target: ArgoCdTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """Bound-method shim for ``argocd.appproject.update`` (G3.12-T4 #1405)."""
        from meho_backplane.connectors.argocd.ops_write import argocd_appproject_update

        return await argocd_appproject_update(self, operator, target, params)

    @classmethod
    async def register_operations(cls) -> None:
        """Upsert every op in :data:`ARGOCD_OPS` into ``endpoint_descriptor``.

        Called from the application lifespan (via the registrar queued in
        :mod:`meho_backplane.connectors.argocd.__init__`) after the registry
        has eager-imported every connector module. Walks
        :data:`~meho_backplane.connectors.argocd.ops.ARGOCD_OPS`, resolves
        each op's ``handler_attr`` to the bound classmethod-visible handler,
        looks the group's curated ``when_to_use`` blurb up in
        :data:`~meho_backplane.connectors.argocd.ops.ARGOCD_WHEN_TO_USE_BY_GROUP`,
        and routes each row through
        :func:`~meho_backplane.operations.typed_register.register_typed_operation`.
        Idempotent across pod restarts (the helper skips the embedding
        recompute on unchanged summary / description / tags) — mirrors the
        :meth:`Bind9Connector.register_operations` / Kubernetes shape.
        """
        # Lazy import: the operations package pulls in the embedding pipeline
        # (ONNX runtime + model), which pure-fingerprint/probe unit tests
        # should not pay. Lifespan callers have it warmed by the time this runs.
        from meho_backplane.connectors.argocd.ops import (
            ARGOCD_OPS,
            ARGOCD_WHEN_TO_USE_BY_GROUP,
        )
        from meho_backplane.connectors.argocd.ops_write import (
            ARGOCD_WHEN_TO_USE_WRITE_BY_GROUP,
            ARGOCD_WRITE_OPS,
        )
        from meho_backplane.operations.typed_register import register_typed_operation

        # The read / write when_to_use maps are disjoint by group_key suffix
        # (read groups are bare nouns; write groups carry a ``-write``
        # suffix) so the merge never clobbers a read blurb with a write one.
        when_to_use_by_group = {
            **ARGOCD_WHEN_TO_USE_BY_GROUP,
            **ARGOCD_WHEN_TO_USE_WRITE_BY_GROUP,
        }

        for op in (*ARGOCD_OPS, *ARGOCD_WRITE_OPS):
            handler = getattr(cls, op.handler_attr, None)
            if handler is None:
                raise AttributeError(
                    f"ArgoCdConnector op {op.op_id!r} declares "
                    f"handler_attr={op.handler_attr!r} but the class has no such attribute"
                )
            when_to_use: str | None
            if op.group_key is None:
                when_to_use = None
            else:
                when_to_use = when_to_use_by_group.get(op.group_key)
                if when_to_use is None:
                    raise ValueError(
                        f"ArgoCdConnector op {op.op_id!r} declares "
                        f"group_key={op.group_key!r} but no curated when_to_use "
                        f"exists for that key. Add an entry to "
                        f"ARGOCD_WHEN_TO_USE_BY_GROUP (ops.py) or "
                        f"ARGOCD_WHEN_TO_USE_WRITE_BY_GROUP (ops_write_schemas.py)."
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
                effect=op.effect,
                deletes=op.deletes,
                cannot_be_undone=op.cannot_be_undone,
                runs_caller_code=op.runs_caller_code,
                turns_off_safeguard=op.turns_off_safeguard,
                interrupts_service=op.interrupts_service,
                credential=op.credential,
                caller_address=op.caller_address,
                hard_to_undo=op.hard_to_undo,
                changes_rights=op.changes_rights,
                llm_instructions=op.llm_instructions,
            )
        _log.info(
            "argocd_operations_registered",
            count=len(ARGOCD_OPS) + len(ARGOCD_WRITE_OPS),
            read_count=len(ARGOCD_OPS),
            write_count=len(ARGOCD_WRITE_OPS),
            product=cls.product,
            version=cls.version,
            impl_id=cls.impl_id,
        )

    async def invalidate_credentials(self, target: ArgoCdTargetLike) -> None:
        """Duck-typed credential-eviction hook for the dispatch path (#2396).

        Drops the cached token/credentials for *target* so the next credential
        read re-reads Vault. Called by the dispatcher on an establish-auth
        failure so an operator's out-of-band restage converges on the next
        dispatch without a backplane restart. Holds :attr:`_creds_lock` so the
        pop is serialised against an in-flight load.
        """
        async with self._creds_lock:
            for key in target_entry_keys(self._creds_cache, target):
                del self._creds_cache[key]
            self._readers.forget(target)

    async def aclose(self) -> None:
        """Clear the cached token, then tear down the httpx pool.

        No server-side session to revoke — the bearer token is a static
        credential. The cache is cleared so a post-aclose reuse of the same
        connector instance starts clean.
        """
        async with self._creds_lock:
            self._creds_cache.clear()
            self._readers.clear()
        await super().aclose()
