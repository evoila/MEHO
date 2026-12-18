# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# code-quality-allow: file-size — the connector hosts fingerprint / probe /
# auth, the two robot write handlers, the nine typed-read shims (#2856), the
# artifact_vulnerabilities CVE read (#2857), and the project.summary /
# quota.list storage-quota reads (#2858). The nine core read *bodies* live in
# ``typed_reads`` (this file keeps only their thin shims); the standalone
# reads keep full bodies here. Every op handler must be a method on the
# connector class because the dispatcher binds the resolved handler to the
# per-process connector instance at dispatch time (``_maybe_bind_method``), so
# the handler bodies that remain here cannot move off this file without losing
# that binding. Matches the NSX/SDDC on-connector shim placement and the other
# >600-line connectors in this package.

"""HarborConnector — hand-rolled HttpConnector subclass for Harbor 2.x.

Auth + fingerprint + probe + the G0.6 dispatch shim, plus the bound-method
handlers backing the typed operations. Registered against the v2 registry at
import time via :func:`~meho_backplane.connectors.registry.register_connector_v2`
in :mod:`meho_backplane.connectors.harbor.__init__`.

Operations
----------

The audited read core (``harbor.about`` / ``harbor.health`` /
``harbor.project.*`` / ``harbor.repository.*`` / ``harbor.artifact.*`` /
``harbor.robot.list``) ships as **typed** ops (#2856): the bodies live in
:mod:`meho_backplane.connectors.harbor.typed_reads`, the metadata + registrar
in :mod:`meho_backplane.connectors.harbor.typed_ops`, and the thin shims
:meth:`about` … :meth:`robot_list` below delegate to them. The robot
**writes** (:meth:`robot_create` / :meth:`robot_delete`) are registered from
:mod:`meho_backplane.connectors.harbor.ops`. All dispatch on a fresh boot
with zero catalog ingest — the #2358 typed-op conversion the NSX and SDDC
Manager connectors already carry.

Auth
----

Harbor uses HTTP Basic auth on every request — no session cookie or XSRF
token is established. The connector caches the raw service-account
credentials (loaded once from Vault via an injectable loader) and computes
the ``Authorization: Basic`` header on each :meth:`auth_headers` call; both
admin (``"admin"``) and robot (``"robot$project+name"``) usernames are sent
verbatim, with no ``sso_realm`` suffix. :attr:`AuthModel.SHARED_SERVICE_ACCOUNT`
(or ``None`` for pre-G0.3 targets) is the only accepted ``auth_model``; any
other value raises :exc:`NotImplementedError`.

Fingerprint / probe
-------------------

:meth:`fingerprint` reads ``GET /api/v2.0/systeminfo`` and splits
``harbor_version`` into separate ``version`` + ``build`` values;
:meth:`probe` reads Harbor's purpose-built ``GET /api/v2.0/health`` composite
healthcheck (DB / redis / registry / jobservice), mapping the per-component
status fields to a single ``ok`` boolean + a ``reason`` string.
"""

from __future__ import annotations

import asyncio
import base64
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors._shared.cache_key import (
    target_entry_keys,
    target_secret_cache_key,
)
from meho_backplane.connectors._shared.fingerprint import unreachable_fingerprint
from meho_backplane.connectors._shared.secret_readers import SecretReaders
from meho_backplane.connectors._shared.system_operator import (
    synthesise_system_operator,
)
from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.harbor._paths import (
    _ARTIFACT_VULNERABILITIES_PATH,
    _HEALTH_PATH,
    _PROJECT_SUMMARY_PATH,
    _QUOTAS_PATH,
    _ROBOT_PATH,
    _ROBOTS_PATH,
    _SYSTEMINFO_PATH,
    encode_segment,
    fill_path,
)
from meho_backplane.connectors.harbor.robot_scope import check_robot_in_project
from meho_backplane.connectors.harbor.session import (
    HarborCredentialsLoader,
    HarborTargetLike,
    load_credentials_from_vault,
)
from meho_backplane.connectors.schemas import (
    AuthModel,
    FingerprintResult,
    OperationResult,
    ProbeResult,
)
from meho_backplane.connectors.target_form import CredentialField, CredentialWay

__all__ = ["HarborConnector", "robot_access_actions"]

_log = structlog.get_logger(__name__)


def _is_acceptable_auth_model(value: Any) -> bool:
    """Return ``True`` iff *value* is the SHARED_SERVICE_ACCOUNT mode or unset.

    Accepts the enum member, the equivalent string, and ``None`` (the
    "auth_model column not yet populated" sentinel for pre-G0.3 targets).
    Any other value is rejected by the caller. Same predicate the SDDC
    Manager and NSX precedents use; lifted into this module to keep
    connectors decoupled.
    """
    if value is None:
        return True
    if value is AuthModel.SHARED_SERVICE_ACCOUNT:
        return True
    return bool(value == AuthModel.SHARED_SERVICE_ACCOUNT.value)


def _basic_auth_header(username: str, password: str) -> str:
    """Compute the ``Authorization: Basic`` header value for *username*:*password*."""
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
    return f"Basic {encoded}"


def _parse_harbor_version(harbor_version: str) -> tuple[str | None, str | None]:
    """Split ``harbor_version`` into (version, build).

    ``harbor_version`` from ``GET /api/v2.0/systeminfo`` is typically
    ``"v2.11.0-abc1234"`` (version + git hash) or bare ``"v2.11.0"``.
    Returns ``(version_str, build_str)`` where ``build_str`` is ``None``
    when no ``-`` separator is present.
    """
    if not harbor_version:
        return None, None
    if "-" in harbor_version:
        version_str, build_str = harbor_version.split("-", 1)
        return version_str or None, build_str or None
    return harbor_version, None


#: The current-format native vulnerability report media type. Sent as the
#: ``X-Accept-Vulnerabilities`` request header so Harbor renders the report
#: in the pluggable-scanner-spec v1.1 shape (per-item field names ``id`` /
#: ``fix_version`` / ``description``). Harbor's own ``acceptVulnerabilities``
#: parameter default comma-joins this type with the legacy
#: ``vnd.scanner.adapter.vuln.report.harbor+json; version=1.0`` (first-match
#: wins); pinning the current type alone keeps the projected field names
#: stable instead of depending on which format Harbor falls back to.
def robot_access_actions(params: dict[str, Any]) -> list[str]:
    """The repository actions ``harbor.robot.create`` grants, in Harbor order.

    Reads the optional ``access`` param (default push and pull). The handler
    and the approval card preview both use it, so the card shows what the
    handler sends.
    """
    requested = set(params.get("access", ("push", "pull")))
    actions = [a for a in ("push", "pull") if a in requested]
    if not actions or requested - {"push", "pull"}:
        raise ValueError("access must be a non-empty list of 'push' and 'pull'")
    return actions


_VULN_REPORT_MIME = "application/vnd.security.vulnerability.report; version=1.1"


def _project_vulnerability(item: dict[str, Any]) -> dict[str, Any]:
    """Project one native-report ``VulnerabilityItem`` to the agent shape.

    Reads the pluggable-scanner-spec v1.1 field names (``id`` / ``fix_version``
    / ``description``), NOT the Harbor Security-Hub ``VulnerabilityItem``
    spellings (``cve_id`` / ``fixed_version`` / ``desc``) — the
    ``additions/vulnerabilities`` endpoint returns the scanner-native report,
    not a Security-Hub row. ``links`` is coerced to a list so the projected
    shape stays uniform even when a scanner omits it.
    """
    links = item.get("links")
    return {
        "id": item.get("id"),
        "package": item.get("package"),
        "version": item.get("version"),
        "fix_version": item.get("fix_version"),
        "severity": item.get("severity"),
        "description": item.get("description"),
        "links": links if isinstance(links, list) else [],
    }


def _extract_vuln_report(payload: Any) -> dict[str, Any]:
    """Pull the ``HarborVulnerabilityReport`` out of the endpoint response.

    Harbor keys the report by the resolved MIME type (mirroring
    ``scan_overview``): ``{"application/vnd.security.vulnerability.report;
    version=1.1": {..report..}}``. Prefer the exact requested key, then a bare
    already-unwrapped report, then any single MIME-keyed value carrying a
    ``vulnerabilities`` array (tolerating whitespace / version variance in the
    returned key).

    Raises :exc:`ValueError` when no report is found. Harbor answers ``{}``
    for an artifact it has not scanned; that is not a clean artifact, so it
    must never read as an empty list of findings.
    """
    if isinstance(payload, dict):
        report = payload.get(_VULN_REPORT_MIME)
        if isinstance(report, dict) and "vulnerabilities" in report:
            return report
        if "vulnerabilities" in payload:
            return payload
        for value in payload.values():
            if isinstance(value, dict) and "vulnerabilities" in value:
                return value
    raise ValueError(
        "Harbor sent no vulnerability report in a known shape; the artifact may not "
        "be scanned yet, so its findings are not known"
    )


def _report_vulnerabilities(report: dict[str, Any]) -> list[dict[str, Any]]:
    """The report's ``vulnerabilities`` rows, checked.

    ``null`` is a clean report (Harbor's Go code writes an empty list as
    ``null``). A report with no ``vulnerabilities`` key, or one that is not a
    list of objects, raises :exc:`ValueError`: a row MEHO could not read is
    never dropped.
    """
    if "vulnerabilities" not in report:
        raise ValueError(
            "Harbor's vulnerability report has no findings list; the findings are not known"
        )
    rows = report["vulnerabilities"]
    if rows is None:
        return []
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError(
            "Harbor's vulnerability report has findings in an unknown shape; "
            "the findings are not known"
        )
    return rows


class HarborConnector(HttpConnector):
    """Harbor 2.x REST connector with HTTP Basic auth.

    Per-target credentials cached in :attr:`_creds_cache` (loaded once via
    the injectable :class:`HarborCredentialsLoader`). HTTP Basic auth is sent
    on every request via ``Authorization: Basic <base64>`` — no session
    token is established and no 401-driven re-login is needed.

    The :attr:`priority` is set to ``1`` so a future
    ``GenericRestConnector`` auto-shim that somehow registers for the same
    triple loses the registry's tie-break ladder.
    """

    # G0.6 v2 registry metadata. The (product, version, impl_id) triple
    # matches the dispatcher's parse_connector_id contract:
    # ``"harbor-rest-2.x"`` -> (``"harbor"``, ``"2.x"``, ``"harbor-rest"``).
    product = "harbor"
    version = "2.x"
    impl_id = "harbor-rest"
    supported_version_range = ">=2.0,<3.0"
    priority = 1
    # This class serves the operations of its ingested catalog.
    accepts_ingested_operations = True
    credential_ways = (
        CredentialWay(
            key="basic",
            label="User name and password",
            fields=(
                CredentialField(
                    name="username",
                    label="User name",
                    help="A Harbor user or a robot account name.",
                    hidden=False,
                ),
                CredentialField(
                    name="password",
                    label="Password",
                    help="The password of the user, or the secret of the robot account.",
                ),
            ),
        ),
    )
    test_operation = "harbor.project.list"

    def __init__(
        self,
        *,
        credentials_loader: HarborCredentialsLoader | None = None,
    ) -> None:
        super().__init__()
        self._creds_cache: dict[tuple[str, str, str], dict[str, str]] = {}
        # The callers whose own Vault read of a target's secret passed.
        self._readers = SecretReaders()
        self._creds_lock = asyncio.Lock()
        self._credentials_loader: HarborCredentialsLoader = (
            credentials_loader if credentials_loader is not None else load_credentials_from_vault
        )

    async def _http_client(self, target: HarborTargetLike) -> httpx.AsyncClient:
        """Return the pooled client with Harbor's session cookie discarded.

        Harbor sets a ``sid`` session cookie on every authenticated
        response. httpx's default cookie jar would store it and replay it
        on the next request, which flips Harbor out of stateless Basic
        auth into session mode — and session mode rejects state-changing
        verbs (POST/PUT/DELETE) that lack an ``X-Harbor-CSRF-Token``
        header with ``403 {"code":"FORBIDDEN","message":"CSRF token not
        found in request"}``. This connector authenticates with HTTP
        Basic on every call by design (see :mod:`.session` — "no session
        token is established"), so the cookie is never wanted: clear the
        jar before each request to keep every call stateless.
        """
        client = await super()._http_client(target)
        client.cookies.clear()
        return client

    async def auth_headers(self, target: HarborTargetLike, operator: Operator) -> dict[str, str]:
        """Return ``{"Authorization": "Basic ..."}`` for the request.

        Loads credentials from Vault on first call against *target*, caches
        them, and reuses the cached values on subsequent calls. The full
        ``operator`` is forwarded to :meth:`_load_credentials` so the live
        default loader (G3.10-T1 #945) reads the per-target Vault secret
        under the operator's identity (``vault_client_for_operator(operator)``).
        :attr:`AuthModel.SHARED_SERVICE_ACCOUNT` selects the Vault-sourced
        service account once the loader has resolved it; the operator's
        JWT only authenticates the read, not the Harbor request itself.

        The Basic auth username is sent verbatim from the Vault-loaded
        credentials — no ``sso_realm`` suffix is appended. Both admin
        usernames (``"admin"``) and robot account usernames
        (``"robot$project+name"``) are passed through unchanged.

        Raises :exc:`NotImplementedError` if ``target.auth_model`` is
        anything other than ``shared_service_account`` or ``None``.
        """
        auth_model = getattr(target, "auth_model", None)
        if not _is_acceptable_auth_model(auth_model):
            raise NotImplementedError(
                f"HarborConnector only supports auth_model="
                f"{AuthModel.SHARED_SERVICE_ACCOUNT.value!r}; target "
                f"{target.name!r} requested auth_model={auth_model!r}"
            )
        creds = await self._load_credentials(target, operator)
        return {"Authorization": _basic_auth_header(creds["username"], creds["password"])}

    async def _load_credentials(
        self, target: HarborTargetLike, operator: Operator
    ) -> dict[str, str]:
        """Return the cached credentials for *target*, loading from Vault on first use.

        The lock serialises concurrent first-use callers for the same target;
        subsequent calls take the fast path under the same lock. The loaded
        dict must contain ``"username"`` and ``"password"`` keys; missing
        keys raise a :exc:`RuntimeError` naming the target and the missing
        key so operators can identify a misconfigured Vault path.

        ``operator`` is forwarded to the
        :class:`HarborCredentialsLoader` so the default loader can read
        the per-target Vault secret under the operator's identity
        (G3.10-T1's live read). The default loader is the thin
        harbor-specific entry point to the shared operator-context
        Vault read; injected test loaders accept the same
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
            try:
                _ = raw["username"]
                _ = raw["password"]
            except KeyError as exc:
                raise RuntimeError(
                    f"harbor credentials loader for target {target.name!r} returned "
                    f"a dict missing required key {exc.args[0]!r}; need "
                    "{'username': str, 'password': str}"
                ) from exc
            self._creds_cache[cache_key] = raw
            self._readers.record(target, operator)
            _log.info(
                "harbor_credentials_loaded",
                target=target.name,
                host=target.host,
            )
            return raw

    async def fingerprint(
        self,
        target: HarborTargetLike,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Canonical fingerprint built from ``GET /api/v2.0/systeminfo``.

        The ``harbor_version`` field is split on the first ``-`` to produce
        separate ``version`` and ``build`` values. ``extras["auth_mode"]``
        carries the Harbor auth mode (``"db_auth"``, ``"ldap_auth"``, etc.).

        On transport or status failure, returns a non-reachable
        :class:`FingerprintResult` whose ``extras["error"]`` carries
        the error's class name and the ``reason`` (never the text of the system).

        ``operator`` exists for ABC parity with the G0.16-T4 (#1306)
        widening of the K8s/vmware/sddc/NSX fingerprint surface. Harbor
        was not in the v0.8.0 dogfood's affected-targets list; leaving
        the system-context path in place avoids changing behaviour for
        targets that were not observed to misbehave. A future deliberate
        convergence sweep could route the operator through here on the
        same shape as the four affected connectors.
        """
        del operator  # see docstring — out of #1306's scope
        probed_at = datetime.now(UTC)
        try:
            payload = await self._get_json(
                target, _SYSTEMINFO_PATH, operator=synthesise_system_operator()
            )
        except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
            # ValueError: an answer that is not JSON (``other``), or the
            # address rule's own error (``address_refused``).
            return unreachable_fingerprint(
                exc,
                vendor="vmware",
                product="harbor",
                probe_method=f"GET {_SYSTEMINFO_PATH}",
                probed_at=probed_at,
                # v0.49.0 let a ValueError out (an answer that is not JSON): its
                # caller answered an error. A ValueError that is also of a class
                # v0.49.0 caught here (a raw certificate error is an OSError too)
                # stays as on the release.
                released_as_error=isinstance(exc, ValueError)
                and not isinstance(exc, (httpx.HTTPError, OSError, RuntimeError)),
            )
        harbor_version = payload.get("harbor_version") or ""
        version_str, build_str = _parse_harbor_version(harbor_version)
        return FingerprintResult(
            vendor="vmware",
            product="harbor",
            version=version_str,
            build=build_str,
            reachable=True,
            probed_at=probed_at,
            probe_method=f"GET {_SYSTEMINFO_PATH}",
            extras={
                "auth_mode": payload.get("auth_mode"),
                "registry_url": payload.get("registry_url"),
                "external_url": payload.get("external_url"),
            },
        )

    async def probe(self, target: HarborTargetLike) -> ProbeResult:
        """Composite reachability check via ``GET /api/v2.0/health``.

        Harbor's health endpoint covers DB, redis, registry, jobservice, and
        related subsystems. The connector maps per-component ``status`` fields
        to a single ``ok`` boolean; when any component is unhealthy, ``reason``
        lists the unhealthy component names.

        Unlike the SDDC Manager / NSX precedents that delegate to
        ``fingerprint()``, Harbor's dedicated health endpoint is the
        purpose-built reachability surface — it checks subsystem state that
        ``systeminfo`` does not expose.

        A failed call gives a ``reason`` with the error class and, for an
        HTTP error answer, its status code. The error text is left out: it can
        hold the URL, the system's own answer, or a secret.
        """
        probed_at = datetime.now(UTC)
        try:
            payload = await self._get_json(
                target, _HEALTH_PATH, operator=synthesise_system_operator()
            )
        except (httpx.HTTPError, OSError, RuntimeError) as exc:
            reason = type(exc).__name__
            if isinstance(exc, httpx.HTTPStatusError):
                reason = f"{reason}: HTTP {exc.response.status_code}"
            return ProbeResult(ok=False, reason=reason, probed_at=probed_at)
        overall = payload.get("status", "unknown")
        if overall == "healthy":
            return ProbeResult(ok=True, probed_at=probed_at)
        components = payload.get("components") or []
        unhealthy = [c.get("name", "unknown") for c in components if c.get("status") != "healthy"]
        reason = (
            f"unhealthy components: {', '.join(unhealthy)}" if unhealthy else f"status={overall!r}"
        )
        return ProbeResult(ok=False, reason=reason, probed_at=probed_at)

    async def execute(
        self,
        target: HarborTargetLike,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        """Legacy shim — delegates to the G0.6 dispatcher.

        Mirrors :meth:`SddcManagerConnector.execute`'s shape. Post-G0.6
        callers (``/api/v1/operations/call``, MCP ``call_operation``, the CLI
        verbs once #622 lands) construct a real :class:`Operator` and call
        :func:`meho_backplane.operations.dispatch` directly — they don't
        reach this method.

        The connector's natural key is encoded as the dispatcher's
        ``connector_id`` per ``parse_connector_id``'s contract:
        ``"harbor-rest-2.x"`` → (product=``"harbor"``,
        version=``"2.x"``, impl_id=``"harbor-rest"``).
        """
        from uuid import UUID

        from meho_backplane.auth.operator import Operator, TenantRole
        from meho_backplane.operations import dispatch

        operator = Operator(
            sub="system:harbor-rest-connector-shim",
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

    async def robot_create(
        self,
        operator: Operator,
        target: HarborTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any] | OperationResult:
        """Create a project-scoped robot account via Harbor 2.x.

        Op-id: ``harbor.robot.create``. Classified ``credential_mint``:
        the broadcast collapses to aggregate-only so the minted secret
        never appears in the SSE feed or any Slack mirror channel.

        Uses :meth:`_post_json` (non-retried POST — Harbor's create
        endpoint is non-idempotent; a retry could mint a second account
        with the same name, which Harbor rejects with 409 anyway, but
        the tenacity decorator must not trigger).

        The handler grants the access in ``params["access"]`` (``push`` and/or
        ``pull``; default both) on the named project via the
        Harbor v2 robot API (``POST /api/v2.0/robots`` with ``level=project``).
        System-level access (omit ``level`` + ``namespace``) is out of scope.

        The dispatched ``operator`` is forwarded to :meth:`_post_json`
        (and onward to :meth:`auth_headers` → :meth:`_load_credentials`)
        so the live default loader reads the per-target service-account
        credential under the operator's identity (the operator-context
        Vault read, G3.10). The dispatcher threads ``operator`` by
        parameter name — see
        :func:`~meho_backplane.operations._branches.dispatch_typed`. The
        operator's JWT authenticates the credential read, not the Harbor
        request itself.

        Parameters
        ----------
        operator
            Request-scoped operator dispatched into the handler. Its
            validated JWT authenticates the per-target Vault credential
            read.
        target
            Resolved Harbor target (must satisfy :class:`HarborTargetLike`).
        params
            Schema-validated: ``name`` (str), ``project`` (str),
            ``duration`` (int, -1 for never-expire); optional ``access``
            (list of ``push`` / ``pull``, default both); required
            ``vault_target`` (``vault:<path>#<field>``).

        Returns
        -------
        dict[str, Any] | OperationResult
            The secret Harbor returns is written to ``vault_target``;
            the answer holds the robot id and name, the place, a
            fingerprint and the length, never the secret
            (:mod:`~meho_backplane.connectors.harbor.ops_robot_vault`).
            When that write fails, an error result says whether the new
            robot was deleted.

        Raises
        ------
        httpx.HTTPStatusError
            On any 4xx/5xx from Harbor (e.g. 409 Conflict if a robot
            with this name already exists in the project). The dispatcher
            catches all exceptions and wraps them as ``connector_error``
            OperationResults.
        """
        from meho_backplane.connectors.harbor.ops_robot_vault import (
            parse_vault_target,
            store_new_robot_secret,
        )

        name = str(params["name"])
        project = str(params["project"])
        duration = int(params["duration"])
        actions = robot_access_actions(params)
        vault_dest = parse_vault_target(operator, params)

        body: dict[str, Any] = {
            "name": name,
            "duration": duration,
            "disable": False,
            "level": "project",
            "permissions": [
                {
                    "kind": "project",
                    "namespace": project,
                    "access": [{"resource": "repository", "action": action} for action in actions],
                }
            ],
        }
        result = await self._post_json(target, _ROBOTS_PATH, operator=operator, json=body)
        return await store_new_robot_secret(self, operator, target, params, vault_dest, result)

    async def artifact_copy(
        self,
        operator: Operator,
        target: HarborTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``harbor.artifact.copy`` shim: copy an image inside Harbor, a held image is a no-op."""
        from meho_backplane.connectors.harbor.ops_artifact_copy import (
            harbor_artifact_copy_impl,
        )

        return await harbor_artifact_copy_impl(self, operator, target, params)

    async def project_create(
        self,
        operator: Operator,
        target: HarborTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``harbor.project.create`` shim: create a project, a taken name is a no-op."""
        from meho_backplane.connectors.harbor.ops_project_create import (
            harbor_project_create_impl,
        )

        return await harbor_project_create_impl(self, operator, target, params)

    async def robot_delete(
        self,
        operator: Operator,
        target: HarborTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Delete a project-scoped robot account via Harbor 2.x.

        Op-id: ``harbor.robot.delete``. Classified ``write`` (suffix-based).
        No secret material in the response.

        Before the delete, the handler reads the robot
        (``GET /api/v2.0/robots/{robot_id}``) and deletes it only when it is
        a project-level robot of ``params["project"]``
        (:func:`~meho_backplane.connectors.harbor.robot_scope.check_robot_in_project`).
        Any other robot raises
        :class:`~meho_backplane.connectors.harbor.robot_scope.RobotOutsideProjectError`
        and no ``DELETE`` is sent.

        Uses the pooled httpx client directly (non-retried DELETE —
        ``HttpConnector._IDEMPOTENT_METHODS`` is ``{GET, HEAD, OPTIONS}``
        and ``_request_json`` rejects non-idempotent verbs; no
        ``_delete_json`` helper exists on the base class). Permanent
        removal — irreversible.

        The dispatched ``operator`` is forwarded to :meth:`auth_headers`
        (and onward to :meth:`_load_credentials`) so the live default
        loader reads the per-target service-account credential under the
        operator's identity (the operator-context Vault read, G3.10). The
        dispatcher threads ``operator`` by parameter name — see
        :func:`~meho_backplane.operations._branches.dispatch_typed`.

        Parameters
        ----------
        operator
            Request-scoped operator dispatched into the handler. Its
            validated JWT authenticates the per-target Vault credential
            read.
        target
            Resolved Harbor target.
        params
            Schema-validated: ``project`` (str), ``id`` (int ≥ 1).

        Returns
        -------
        dict[str, Any]
            ``{id: int, deleted: True}`` — Harbor returns HTTP 200 with an
            empty body; the ``id`` echo is synthesized for a useful
            agent-facing result.

        Raises
        ------
        httpx.HTTPStatusError
            On any 4xx/5xx from Harbor (e.g. 404 if the robot ID does
            not exist).
        RobotOutsideProjectError
            When the robot is not a project robot of the named project.
        """
        robot_id = int(params["id"])
        project = str(params["project"])

        path = fill_path(_ROBOT_PATH, {"robot_id": str(robot_id)})
        robot = await self._get_json(target, path, operator=operator)
        check_robot_in_project(robot, robot_id=robot_id, project=project)
        client = await self._http_client(target)
        headers = await self.auth_headers(target, operator)
        resp = await self._send_traced(client, "DELETE", path, headers=headers)
        resp.raise_for_status()
        return {"id": robot_id, "deleted": True}

    # Typed read ops (#2856): thin bound-method shims delegating to the
    # ``harbor.typed_reads`` bodies (kept in a sibling module for the
    # file-length budget). All read-only, safety_level=safe.

    async def about(
        self, operator: Operator, target: HarborTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``harbor.about`` shim (#2856)."""
        from meho_backplane.connectors.harbor.typed_reads import harbor_about_impl

        return await harbor_about_impl(self, operator, target, params)

    async def health(
        self, operator: Operator, target: HarborTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``harbor.health`` shim (#2856)."""
        from meho_backplane.connectors.harbor.typed_reads import harbor_health_impl

        return await harbor_health_impl(self, operator, target, params)

    async def project_list(
        self, operator: Operator, target: HarborTargetLike, params: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """``harbor.project.list`` shim (#2856)."""
        from meho_backplane.connectors.harbor.typed_reads import harbor_project_list_impl

        return await harbor_project_list_impl(self, operator, target, params)

    async def project_info(
        self, operator: Operator, target: HarborTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``harbor.project.info`` shim (#2856)."""
        from meho_backplane.connectors.harbor.typed_reads import harbor_project_info_impl

        return await harbor_project_info_impl(self, operator, target, params)

    async def repository_list(
        self, operator: Operator, target: HarborTargetLike, params: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """``harbor.repository.list`` shim (#2856)."""
        from meho_backplane.connectors.harbor.typed_reads import harbor_repository_list_impl

        return await harbor_repository_list_impl(self, operator, target, params)

    async def repository_info(
        self, operator: Operator, target: HarborTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``harbor.repository.info`` shim (#2856)."""
        from meho_backplane.connectors.harbor.typed_reads import harbor_repository_info_impl

        return await harbor_repository_info_impl(self, operator, target, params)

    async def artifact_list(
        self, operator: Operator, target: HarborTargetLike, params: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """``harbor.artifact.list`` shim (#2856)."""
        from meho_backplane.connectors.harbor.typed_reads import harbor_artifact_list_impl

        return await harbor_artifact_list_impl(self, operator, target, params)

    async def artifact_info(
        self, operator: Operator, target: HarborTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``harbor.artifact.info`` shim (#2856)."""
        from meho_backplane.connectors.harbor.typed_reads import harbor_artifact_info_impl

        return await harbor_artifact_info_impl(self, operator, target, params)

    async def robot_list(
        self, operator: Operator, target: HarborTargetLike, params: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """``harbor.robot.list`` shim (#2856)."""
        from meho_backplane.connectors.harbor.typed_reads import harbor_robot_list_impl

        return await harbor_robot_list_impl(self, operator, target, params)

    async def artifact_vulnerabilities(
        self,
        operator: Operator,
        target: HarborTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Read one artifact's full CVE list via Harbor 2.x.

        Op-id: ``harbor.artifact.vulnerabilities``. Classified ``read``
        (:func:`~meho_backplane.broadcast.events.classify_op`), safety_level
        ``safe``, no approval — a non-mutating supply-chain / promotion-gate
        read.

        ``GET .../artifacts/{reference}/additions/vulnerabilities`` with the
        ``X-Accept-Vulnerabilities`` header pinned to the current native report
        format. This is the detail behind ``harbor.artifact.info``'s
        ``scan_overview`` (which carries severity *counts* only); it answers
        "is CVE-X in image Y" and "what is the fixed-in version for package P"
        that counts alone cannot.

        The response is the scanner-native report keyed by MIME type; the
        handler unwraps it, projects each ``VulnerabilityItem`` to
        ``{id, package, version, fix_version, severity, description, links}``,
        and returns ``{severity, scanner, generated_at, vulnerabilities}``.
        ``vulnerabilities`` is the single set-shaped field, so the dispatcher's
        JSONFlux reducer materialises it into a result handle when a real
        image's CVE list crosses the ~50-row / 4 KB threshold (CLAUDE.md
        postulate 6); a named-CVE lookup means paging that handle with
        ``result_query(handle_id, offset, limit)`` and scanning the rows
        client-side -- server-side filtering is not available.

        Uses :meth:`_request_json` (not :meth:`_get_json`) because the read
        needs the per-call ``X-Accept-Vulnerabilities`` header, which
        ``_get_json`` does not forward; GET stays idempotent so the tenacity
        retry still applies. The dispatched ``operator`` threads to the
        operator-context Vault credential read the same way the robot ops
        thread it.

        Parameters
        ----------
        operator
            Request-scoped operator; its validated JWT authenticates the
            per-target Vault credential read.
        target
            Resolved Harbor target.
        params
            Schema-validated: ``project_name`` (str), ``repository_name``
            (str), ``reference`` (str — a tag name or a ``sha256:`` digest).

        Returns
        -------
        dict[str, Any]
            ``{severity, scanner, generated_at, vulnerabilities: [...]}`` — the
            overall severity, scanner provenance, and the projected per-CVE
            list. ``vulnerabilities`` is ``[]`` for a clean (scanned,
            zero-finding) artifact.

        Raises
        ------
        httpx.HTTPStatusError
            On any 4xx/5xx from Harbor (e.g. 404 when the artifact has never
            been scanned). The dispatcher wraps it as a ``connector_error``
            OperationResult.
        ValueError
            The answer holds no report (``{}``: the artifact is not scanned),
            or its findings are in an unknown shape.
        """
        path = fill_path(
            _ARTIFACT_VULNERABILITIES_PATH,
            {
                "project_name": encode_segment(params["project_name"]),
                "repository_name": encode_segment(params["repository_name"]),
                "reference": encode_segment(params["reference"]),
            },
        )
        payload = await self._request_json(
            target,
            "GET",
            path,
            operator=operator,
            extra_headers={"X-Accept-Vulnerabilities": _VULN_REPORT_MIME},
        )
        report = _extract_vuln_report(payload)
        vulnerabilities = [_project_vulnerability(item) for item in _report_vulnerabilities(report)]
        return {
            "severity": report.get("severity"),
            "scanner": report.get("scanner"),
            "generated_at": report.get("generated_at"),
            "vulnerabilities": vulnerabilities,
        }

    async def project_summary(
        self,
        operator: Operator,
        target: HarborTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Read one project's storage-quota occupancy via Harbor 2.x.

        Op-id: ``harbor.project.summary`` (#2858). Classified ``read``
        (:func:`~meho_backplane.broadcast.events.classify_op`; ``.summary``
        is a ``_READ_SUFFIXES`` entry), ``safety_level=safe``, no approval —
        the per-project capacity pre-flight / denied-push diagnostic read.

        ``GET /api/v2.0/projects/{project_name_or_id}/summary`` with the
        ``X-Is-Resource-Name: true`` header so Harbor always resolves the
        path segment as a project *name* (its default treats a
        numeric-looking segment as an id). This is the storage-quota detail
        ``harbor.project.info`` does NOT carry — the vendor ``Project``
        object has no ``quota`` field; ``quota.hard`` / ``quota.used`` live
        only on the summary endpoint.

        The native ``ProjectSummary`` is projected to the fields the
        operator question needs: ``repo_count``, the native ``quota`` object
        (``{hard, used}``, each a ``ResourceList`` map keyed by resource
        name — ``storage`` is bytes, hard ``-1`` = unlimited), and the
        per-role ``member_counts``. The ``registry`` field (present only for
        proxy-cache projects) is dropped.

        Uses :meth:`_request_json` (not :meth:`_get_json`) because the read
        needs the per-call ``X-Is-Resource-Name`` header, which
        ``_get_json`` does not forward; GET stays idempotent so the tenacity
        retry still applies. The dispatched ``operator`` threads to the
        operator-context Vault credential read the same way the robot ops do.

        Parameters
        ----------
        operator
            Request-scoped operator; its validated JWT authenticates the
            per-target Vault credential read.
        target
            Resolved Harbor target.
        params
            Schema-validated: ``project_name`` (str).

        Returns
        -------
        dict[str, Any]
            ``{repo_count, quota: {hard, used}, member_counts: {...}}`` —
            ``quota.hard.storage`` / ``quota.used.storage`` are bytes.

        Raises
        ------
        httpx.HTTPStatusError
            On any 4xx/5xx from Harbor (e.g. 404 for an unknown project).
            The dispatcher wraps it as a ``connector_error`` OperationResult.
        """
        path = fill_path(
            _PROJECT_SUMMARY_PATH,
            {"project_name_or_id": encode_segment(params["project_name"])},
        )
        payload = await self._request_json(
            target,
            "GET",
            path,
            operator=operator,
            extra_headers={"X-Is-Resource-Name": "true"},
        )
        quota = payload.get("quota") or {}
        return {
            "repo_count": payload.get("repo_count"),
            "quota": {
                "hard": quota.get("hard") or {},
                "used": quota.get("used") or {},
            },
            "member_counts": {
                "project_admin": payload.get("project_admin_count"),
                "maintainer": payload.get("maintainer_count"),
                "developer": payload.get("developer_count"),
                "guest": payload.get("guest_count"),
                "limited_guest": payload.get("limited_guest_count"),
            },
        }

    async def quota_list(
        self,
        operator: Operator,
        target: HarborTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """List project storage quotas fleet-wide via Harbor 2.x.

        Op-id: ``harbor.quota.list`` (#2858). Classified ``read`` (``.list``
        suffix), ``safety_level=safe``, no approval — the fleet-wide "which
        projects are near their storage quota" read that saves the operator
        an N-way per-project ``harbor.project.summary`` fan-out.

        ``GET /api/v2.0/quotas?reference=project&sort=<sort>``. The
        ``reference=project`` filter is fixed: project quotas are the only
        quota reference type in the stable Harbor 2.x line. The default
        ``sort=-used.storage`` returns the highest-usage projects first, so
        the head of the list answers the capacity question directly.
        ``page`` / ``page_size`` page a large fleet.

        Each native ``Quota`` is projected to ``{id, ref, hard, used}``:
        ``ref`` is the project reference object (``{id, name, owner_name}`` —
        which project this quota belongs to) and ``hard`` / ``used`` are
        ``ResourceList`` maps (``storage`` in bytes, hard ``-1`` = unlimited).
        The projected rows are returned under a single ``quotas`` key — the
        one set-shaped field — so the dispatcher's JSONFlux reducer
        materialises them into a result handle once the fleet crosses the
        ~50-row / 4 KB threshold (CLAUDE.md postulate 6); a "projects over N
        bytes used" question means paging that handle with
        ``result_query(handle_id, offset, limit)`` and comparing rows
        client-side -- server-side filtering is not available.

        Uses :meth:`_get_json` (idempotent GET with query params; no per-call
        header needed). The dispatched ``operator`` threads to the
        operator-context Vault credential read the same way the robot ops do.

        Parameters
        ----------
        operator
            Request-scoped operator; its validated JWT authenticates the
            per-target Vault credential read.
        target
            Resolved Harbor target.
        params
            Schema-validated: ``sort`` (str, default ``-used.storage``),
            ``page`` (int ≥ 1, default 1), ``page_size`` (int, default 50).

        Returns
        -------
        dict[str, Any]
            ``{"quotas": [{id, ref, hard, used}, ...]}`` ordered per ``sort``;
            ``quotas`` is ``[]`` when no project quotas exist and is
            JSONFlux-reduced to a result handle by the dispatcher for large
            fleets.

        Raises
        ------
        httpx.HTTPStatusError
            On any 4xx/5xx from Harbor. The dispatcher wraps it as a
            ``connector_error`` OperationResult.
        """
        query: dict[str, Any] = {
            "reference": "project",
            "sort": str(params.get("sort") or "-used.storage"),
            "page": int(params.get("page") or 1),
            "page_size": int(params.get("page_size") or 50),
        }
        payload: Any = await self._get_json(target, _QUOTAS_PATH, operator=operator, params=query)
        quotas = payload if isinstance(payload, list) else []
        return {
            "quotas": [
                {
                    "id": quota.get("id"),
                    "ref": quota.get("ref"),
                    "hard": quota.get("hard") or {},
                    "used": quota.get("used") or {},
                }
                for quota in quotas
                if isinstance(quota, dict)
            ]
        }

    async def invalidate_credentials(self, target: HarborTargetLike) -> None:
        """Duck-typed credential-eviction hook for the dispatch path (#2396).

        Drops the cached credentials for *target* so the next credential read
        re-reads Vault. Called by the dispatcher on an establish-auth failure
        so an operator's out-of-band restage converges on the next dispatch
        without a backplane restart. Holds :attr:`_creds_lock` so the pop is
        serialised against an in-flight load.
        """
        async with self._creds_lock:
            for key in target_entry_keys(self._creds_cache, target):
                del self._creds_cache[key]
            self._readers.forget(target)

    async def aclose(self) -> None:
        """Clear cached credentials, then tear down the httpx pool.

        No server-side session to revoke — HTTP Basic is stateless.
        The credential cache is cleared so a post-aclose reuse of the same
        connector instance (e.g. a test that builds one connector across two
        contexts) starts clean.
        """
        async with self._creds_lock:
            self._creds_cache.clear()
            self._readers.clear()
        await super().aclose()
