# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""HetznerRobotConnector — hand-rolled HttpConnector subclass for Hetzner Robot.

Skeleton-only — auth + fingerprint + probe + the G0.6 dispatch shim.
Operations arrive in T8 via G0.7 spec ingestion against the Robot Webservice
OpenAPI spec into the ``endpoint_descriptor`` table.

Registered against the v2 registry at module-import time via
:func:`~meho_backplane.connectors.registry.register_connector_v2` in
:mod:`meho_backplane.connectors.hetzner_robot.__init__`.

Auth
----

Hetzner Robot uses HTTP Basic auth against the **Webservice user** — a
distinct account from the Robot login user that must be created in the Robot
portal.  Credentials are loaded once from Vault via an injectable loader and
cached per-target.  The ``Authorization: Basic`` header is recomputed on each
``auth_headers()`` call from the cached values.

IP-block protection
-------------------

Hetzner Robot **blocks the source IP for 10 minutes after 3 failed 401
responses**.  Because MEHO operates on a shared egress IP, a single
misconfigured target could lock every operator off the Robot API for 10
minutes.  The connector therefore raises :exc:`RuntimeError` with an
``auth_failed`` label and a remediation message on the **first** 401 response
— it never retries, never consumes the 2 remaining attempts.

The base :meth:`HttpConnector._retryable` already excludes 4xx from the
tenacity retry predicate.  This connector adds an explicit 401-before-raise
check in ``_request_robot`` so the failure is surfaced with a useful message
before the HTTP status error propagates.

Form-encoded writes
-------------------

The Robot Webservice API reads write bodies only as
``application/x-www-form-urlencoded`` — it rejects ``application/json``.
The dispatcher hands every ingested POST / PUT / PATCH / DELETE body to
:meth:`HetznerRobotConnector._post_json` as ``json=``; this connector
overrides that seam and sends the body as form fields instead
(:func:`robot_form_fields`, #3973). Text and numbers go as they are,
booleans as ``true`` / ``false``, and a list as repeated ``name[]`` fields
(``server[]=1&server[]=2``). A nested object, or a list inside a list, has
no form shape Robot reads, so it is refused before any HTTP call. The
override keeps the base seam's no-retry rule, so a write is sent at most
once. The older ``_post_form`` helper stays for direct callers.

Fingerprint
-----------

``GET /server`` returns the list of dedicated servers owned by the account.
The connector uses the response to derive ``vendor="hetzner"``,
``product="robot-webservice"``, the account's server count, and the
account ID extracted from the first server's ``server_ip`` field (or the
first 401-not-retried result if unauthenticated).  ``extras["account_id"]``
and ``extras["server_count"]`` are set when the probe succeeds.

Probe
-----

TCP reachability check (implicit via httpx ``AsyncClient``) + TLS cert
validation + ``GET /server`` (the cheapest authenticated endpoint).  A 401
during probe is **not** retried — ``ok=False`` with the auth_failed reason.

Operations
----------

This module ships zero operations — the G0.6 dispatch shim :meth:`execute`
exists for ABC compatibility.  Operations land via T8 spec ingestion.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Mapping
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
from meho_backplane.connectors.hetzner_robot._topology import discover_robot_topology
from meho_backplane.connectors.hetzner_robot.session import (
    HetznerRobotCredentialsLoader,
    HetznerRobotTargetLike,
    load_credentials_from_vault,
)
from meho_backplane.connectors.schemas import (
    AuthModel,
    FingerprintResult,
    OperationResult,
    ProbeResult,
    TopologyHints,
)
from meho_backplane.connectors.target_form import CredentialField, CredentialWay

__all__ = ["HetznerRobotConnector", "RobotLoginRefusedError", "robot_form_fields"]

_log = structlog.get_logger(__name__)

# Instructional message appended to auth_failed errors so operators know
# which credential to fix without having to read the source.  The 10-minute
# IP block risk is called out explicitly — operators may not be aware of
# Hetzner Robot's unusual shared-egress policy.
_AUTH_FAILED_HINT = (
    "Check the Webservice-user credentials at the target's secret_ref Vault "
    "path. NOTE: Hetzner Robot blocks the source IP for 10 minutes after 3 "
    "consecutive 401 responses — this connector fails fast on the first 401 "
    "to protect shared-egress operators."
)


def _is_acceptable_auth_model(value: Any) -> bool:
    """Return ``True`` iff *value* is ``SHARED_SERVICE_ACCOUNT`` or unset (pre-G0.3 ``None``)."""
    if value is None:
        return True
    if value is AuthModel.SHARED_SERVICE_ACCOUNT:
        return True
    return bool(value == AuthModel.SHARED_SERVICE_ACCOUNT.value)


def _basic_auth_header(username: str, password: str) -> str:
    """Compute the ``Authorization: Basic`` header value for *username*:*password*."""
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
    return f"Basic {encoded}"


def _form_value(field: str, value: Any) -> str:
    """Return one form value as text, or refuse a value Robot cannot read."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    raise ValueError(
        f"Hetzner Robot reads write bodies only as form fields: field {field!r} "
        f"holds a {type(value).__name__}, but a form field takes text, a number, "
        "a boolean, or a flat list of those. Nothing was sent."
    )


def robot_form_fields(body: Any) -> dict[str, str | list[str]]:
    """Turn a write body into the form fields Robot reads.

    Text and numbers go as they are, booleans as ``true`` / ``false``, and a
    list as repeated ``name[]`` fields (``{"server": [1, 2]}`` becomes
    ``server[]=1&server[]=2`` on the wire). A nested object, a list inside a
    list, or ``None`` raises :exc:`ValueError`, so the caller refuses the
    write before any HTTP call.
    """
    if not isinstance(body, Mapping):
        raise ValueError(
            "Hetzner Robot reads write bodies only as form fields: the body must "
            f"be an object of fields, not a {type(body).__name__}. Nothing was sent."
        )
    fields: dict[str, str | list[str]] = {}
    for name, value in body.items():
        if isinstance(value, (list, tuple)):
            fields[f"{name}[]"] = [_form_value(name, item) for item in value]
        else:
            fields[name] = _form_value(name, value)
    return fields


def _non_json_text(path: str, resp: httpx.Response) -> str:
    """The error text for an answer that is not JSON. It leaves the body out.

    Some Robot answers hold a password, so a broken body must not reach the
    error, the audit row or the log.
    """
    return (
        f"Non-JSON response from {path}: HTTP {resp.status_code}, "
        f"{len(resp.content)} bytes. The body is left out: it may hold a secret."
    )


class RobotLoginRefusedError(RuntimeError):
    """The Robot Webservice answered 401: it refused the login."""


class HetznerRobotConnector(HttpConnector):
    """Hetzner Robot Webservice connector with HTTP Basic auth.

    Per-target credentials cached in :attr:`_creds_cache` keyed on the
    tenant-unique ``(tenant_id, target.id)`` tuple and the secret reference
    (#1642/#1672), loaded
    once via the injectable :class:`HetznerRobotCredentialsLoader`. HTTP
    Basic auth
    is sent on every request via ``Authorization: Basic <base64>`` — no
    session token is established.

    **A 401 response is never retried.**  Three consecutive 401s from a single
    source IP trigger a 10-minute IP block on Hetzner Robot.  On the first 401,
    this connector raises :exc:`RuntimeError` with an instructional message
    naming the target and the Vault path to check.

    The :attr:`priority` is set to ``1`` so a future ``GenericRestConnector``
    auto-shim (priority=0) loses the registry tie-break if both register for
    the same triple.
    """

    product = "hetzner"
    version = "2026.04"
    impl_id = "hetzner-rest"
    supported_version_range = None
    version_range_reason = (
        "Hetzner Robot has no product version. The connector version 2026.04 is a date."
    )
    priority = 1
    default_port = 443
    credential_ways = (
        CredentialWay(
            key="basic",
            label="Web service user",
            fields=(
                CredentialField(
                    name="username",
                    label="User name",
                    help="The Robot web service user name.",
                    hidden=False,
                ),
                CredentialField(
                    name="password", label="Password", help="The password of the web service user."
                ),
            ),
        ),
    )
    # This class serves the operations of its ingested catalog.
    accepts_ingested_operations = True

    def __init__(
        self,
        *,
        credentials_loader: HetznerRobotCredentialsLoader | None = None,
    ) -> None:
        super().__init__()
        # Keyed on the tenant-unique ``(tenant_id, target.id)`` tuple and the
        # secret reference (``target_secret_cache_key``) so two same-named
        # targets in different tenants never share cached credentials
        # (#1642/#1672), and a call uses only the secret its caller read.
        self._creds_cache: dict[tuple[str, str, str], dict[str, str]] = {}
        # The callers whose own Vault read of a target's secret passed.
        self._readers = SecretReaders()
        self._creds_lock = asyncio.Lock()
        self._credentials_loader: HetznerRobotCredentialsLoader = (
            credentials_loader if credentials_loader is not None else load_credentials_from_vault
        )

    async def auth_headers(
        self, target: HetznerRobotTargetLike, operator: Operator
    ) -> dict[str, str]:
        """Return ``{"Authorization": "Basic ..."}`` for the request.

        Loads credentials from Vault on first call against *target*, caches
        them, and reuses the cached values on subsequent calls.  The full
        ``operator`` is forwarded to :meth:`_load_credentials` so the live
        default loader (#2079) reads the per-target Vault secret under the
        operator's identity (``vault_client_for_operator(operator)``).
        :attr:`AuthModel.SHARED_SERVICE_ACCOUNT` selects the Vault-sourced
        Webservice-user credential once the loader has resolved it; the
        operator's JWT only authenticates the Vault read, not the Robot
        request itself.

        Raises :exc:`NotImplementedError` if ``target.auth_model`` is anything
        other than ``shared_service_account`` or ``None``.
        """
        auth_model = getattr(target, "auth_model", None)
        if not _is_acceptable_auth_model(auth_model):
            raise NotImplementedError(
                f"HetznerRobotConnector only supports auth_model="
                f"{AuthModel.SHARED_SERVICE_ACCOUNT.value!r}; target "
                f"{target.name!r} requested auth_model={auth_model!r}"
            )
        creds = await self._load_credentials(target, operator)
        return {"Authorization": _basic_auth_header(creds["username"], creds["password"])}

    async def _load_credentials(
        self, target: HetznerRobotTargetLike, operator: Operator
    ) -> dict[str, str]:
        """Return the cached credentials for *target*, loading from Vault on first use.

        The lock serialises concurrent first-use callers for the same target.
        The loaded dict must contain ``"username"`` and ``"password"`` keys;
        missing keys raise :exc:`RuntimeError` naming the target and the missing
        key so operators can identify a misconfigured Vault path.

        ``operator`` is forwarded to the :class:`HetznerRobotCredentialsLoader`
        so the default loader reads the per-target Vault secret under the
        operator's identity.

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
                    f"hetzner-robot credentials loader for target {target.name!r} returned "
                    f"a dict missing required key {exc.args[0]!r}; need "
                    "{'username': str, 'password': str}"
                ) from exc
            self._creds_cache[cache_key] = raw
            self._readers.record(target, operator)
            _log.info(
                "hetzner_robot_credentials_loaded",
                target=target.name,
                host=target.host,
            )
            return raw

    async def _get_robot_json(
        self,
        target: HetznerRobotTargetLike,
        path: str,
        operator: Operator | None = None,
    ) -> Any:
        """Perform a GET against the Robot Webservice, raising auth_failed on 401.

        Wraps :meth:`HttpConnector._get_json` with an explicit 401-intercept
        so operators see the instructional error before httpx's generic
        ``HTTPStatusError`` propagates.  The base ``_retryable`` predicate
        already excludes 4xx, so tenacity does not retry — this method adds
        the human-readable failure on top.

        ``operator`` is the caller whose login reads the target's secret.
        Without one, the system operator is used (fingerprint and probe).
        """
        client = await self._http_client(target)
        eff_operator = operator if operator is not None else synthesise_system_operator()
        headers = await self.auth_headers(target, eff_operator)
        resp = await client.request("GET", path, headers=headers)
        if resp.status_code == 401:
            raise RobotLoginRefusedError(
                f"auth_failed: Hetzner Robot returned 401 for target "
                f"{target.name!r} (host={target.host!r}). {_AUTH_FAILED_HINT}"
            )
        resp.raise_for_status()
        try:
            return resp.json()
        except ValueError as exc:
            raise RuntimeError(_non_json_text(path, resp)) from exc

    async def _post_form(
        self,
        target: HetznerRobotTargetLike,
        path: str,
        data: dict[str, Any],
    ) -> Any:
        """Non-retried POST with ``application/x-www-form-urlencoded`` body.

        The Robot Webservice API requires form-encoded bodies for all write
        verbs.  httpx's ``data=`` parameter encodes a dict as
        ``application/x-www-form-urlencoded`` (RFC 3986 percent-encoding).
        A 401 during a form POST is intercepted and raised as ``auth_failed``
        — same discipline as :meth:`_get_robot_json`.

        Dispatched writes do not use this helper; they go through the
        :meth:`_post_json` override, which sends form fields the same way.
        """
        client = await self._http_client(target)
        headers = await self.auth_headers(target, synthesise_system_operator())
        resp = await self._send_traced(client, "POST", path, data=data, headers=headers)
        if resp.status_code == 401:
            raise RobotLoginRefusedError(
                f"auth_failed: Hetzner Robot returned 401 for target "
                f"{target.name!r} (host={target.host!r}). {_AUTH_FAILED_HINT}"
            )
        resp.raise_for_status()
        try:
            return resp.json()
        except ValueError as exc:
            raise RuntimeError(_non_json_text(path, resp)) from exc

    async def _post_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        verb: str = "POST",
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: Any = httpx.USE_CLIENT_DEFAULT,
    ) -> dict[str, Any]:
        """Send a Robot write body as form fields, never as JSON (#3973).

        The dispatcher passes every ingested write body as ``json=``. Robot
        rejects JSON, so this override turns it into form fields with
        :func:`robot_form_fields` and calls the base seam with ``data=``.
        A body Robot cannot read raises :exc:`ValueError` before any HTTP
        call. Everything else is the base seam: the real verb (POST or
        DELETE), no retry, an empty answer mapped to ``{}``, and a 401
        raised as :exc:`httpx.HTTPStatusError` after exactly one request.
        The dispatcher reports that 401 as ``connector_auth_failed``.
        """
        if json is not None:
            if data is not None:
                raise ValueError("_post_json accepts json= or data=, not both")
            data = robot_form_fields(json)
        return await super()._post_json(
            target,
            path,
            operator=operator,
            verb=verb,
            params=params,
            data=data,
            extra_headers=extra_headers,
            timeout=timeout,
        )

    async def fingerprint(
        self,
        target: HetznerRobotTargetLike,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Canonical fingerprint built from ``GET /server``.

        Returns ``vendor="hetzner"``, ``product="robot-webservice"``,
        ``extras["account_id"]`` (extracted from the first server entry, or
        ``None`` when the account has no servers), and
        ``extras["server_count"]`` (number of dedicated servers visible to
        the Webservice user).

        On transport, status, or auth failure, returns a non-reachable
        :class:`FingerprintResult` whose ``extras["error"]`` carries
        the error's class name and the ``reason`` (never the text of the
        system). A 401 gives ``auth_failed``.

        ``operator`` exists for ABC signature parity (G0.16-T4 #1306
        widened the ABC for the affected K8s/vmware/sddc/NSX surface).
        The Robot Webservice fingerprint still goes through
        :meth:`_get_robot_json`, which uses a system operator
        internally — this connector was not in the v0.8.0 dogfood's
        affected-targets list and is left on the system-context path
        until a deliberate convergence sweep widens it
        (adjacent finding from #1306).
        """
        del operator  # unused here — see docstring
        probed_at = datetime.now(UTC)
        try:
            payload = await self._get_robot_json(target, "/server")
        except (httpx.HTTPError, OSError, RuntimeError) as exc:
            return unreachable_fingerprint(
                exc,
                vendor="hetzner",
                product="robot-webservice",
                probe_method="GET /server",
                probed_at=probed_at,
                reason="auth_failed" if isinstance(exc, RobotLoginRefusedError) else None,
            )
        # The Robot API wraps list responses as {"servers": [...]} or
        # returns the list directly depending on the endpoint version.
        # Normalise both shapes.
        servers: list[dict[str, Any]] = []
        if isinstance(payload, dict) and "servers" in payload:
            servers = payload["servers"]
        elif isinstance(payload, list):
            servers = payload

        account_id: str | None = None
        if servers:
            # account_id is not a first-class field in the Robot API; the
            # Webservice URL itself encodes the account implicitly. Use the
            # first server's numeric id as a stable account fingerprint.
            first = servers[0]
            server_obj = first.get("server", first)
            account_id = str(server_obj.get("server_number") or server_obj.get("id") or "")
            account_id = account_id or None

        return FingerprintResult(
            vendor="hetzner",
            product="robot-webservice",
            reachable=True,
            probed_at=probed_at,
            probe_method="GET /server",
            extras={
                "account_id": account_id,
                "server_count": len(servers),
            },
        )

    async def probe(self, target: HetznerRobotTargetLike) -> ProbeResult:
        """Reachability check via TCP + TLS + ``GET /server`` (401-not-retried).

        Returns ``ok=True`` when the authenticated GET succeeds.
        Returns ``ok=False`` with ``reason`` on any transport, TLS, auth, or
        status failure.  A 401 is captured as a one-shot failure (no retry)
        per the IP-block protection contract.
        """
        probed_at = datetime.now(UTC)
        try:
            await self._get_robot_json(target, "/server")
        except (httpx.HTTPError, OSError, RuntimeError) as exc:
            return ProbeResult(
                ok=False,
                reason=f"{type(exc).__name__}: {exc}",
                probed_at=probed_at,
            )
        return ProbeResult(ok=True, probed_at=probed_at)

    async def discover_topology(
        self,
        target: HetznerRobotTargetLike,
        *,
        operator: Operator | None = None,
    ) -> TopologyHints:
        """Return the account's servers, subnets and vSwitches for the topology map.

        Only GET calls: ``GET /server``, ``GET /subnet``, ``GET /vswitch`` and
        ``GET /vswitch/{id}`` for each vSwitch (the list does not name the
        member servers). The refresh service passes the acting ``operator``,
        whose login reads the target's secret. Without one, the system
        operator is used. A failed read raises, so the refresh rolls back
        and the map keeps its last good state. See
        :mod:`~meho_backplane.connectors.hetzner_robot._topology`.
        """
        eff_operator = operator if operator is not None else synthesise_system_operator()

        async def get_json(path: str) -> Any:
            return await self._get_robot_json(target, path, eff_operator)

        return await discover_robot_topology(target.name, get_json)

    async def execute(
        self,
        target: HetznerRobotTargetLike,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        """Legacy shim — delegates to the G0.6 dispatcher.

        Mirrors :meth:`HarborConnector.execute`'s shape.  Post-G0.6 callers
        (``/api/v1/operations/call``, MCP ``call_operation``) construct a real
        :class:`Operator` and call :func:`meho_backplane.operations.dispatch`
        directly — they don't reach this method.

        The connector's natural key is encoded as the dispatcher's
        ``connector_id``: ``"hetzner-rest-2026.04"`` →
        (product=``"hetzner"``, version=``"2026.04"``,
        impl_id=``"hetzner-rest"``).
        """
        from uuid import UUID

        from meho_backplane.auth.operator import Operator, TenantRole
        from meho_backplane.operations import dispatch

        operator = Operator(
            sub="system:hetzner-rest-connector-shim",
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

    async def invalidate_credentials(self, target: HetznerRobotTargetLike) -> None:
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
        """Clear cached credentials, then tear down the httpx pool."""
        async with self._creds_lock:
            self._creds_cache.clear()
            self._readers.clear()
        await super().aclose()
