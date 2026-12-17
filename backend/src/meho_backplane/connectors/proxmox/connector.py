# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""ProxmoxConnector — hand-rolled HttpConnector subclass for Proxmox VE 8.x (#2238).

The one **read/write** connector of Initiative #2228 (the other five are
read-only). Over the Proxmox VE REST API (``/api2/json`` on :8006, self-signed
TLS by default), it ships a generic ``<METHOD> <path>`` passthrough split into
a read op (``proxmox.api.get``) and an approval-gated write op
(``proxmox.api.write``), a ``proxmox.about`` fingerprint wrapper, and a
``proxmox.task.status`` UPID poll. There is **no code-level GET gate**: write
authorisation leans entirely on MEHO's policy gate + approval queue — the
write op registers ``requires_approval=True`` and its handler runs only on the
``_approved=True`` resume path.

Auth (token preferred over ticket)
==================================

Credential resolution lives in
:mod:`meho_backplane.connectors.proxmox.session`; this connector turns the
resolved :class:`~meho_backplane.connectors.proxmox.session.ProxmoxCredentials`
into request auth:

* **API token** — ``Authorization: PVEAPIToken=<token_id>=<token_secret>`` on
  every request. CSRF-exempt, so writes need no extra header. Preferred.
* **Ticket** — one ``POST /api2/json/access/ticket`` mints a ticket + a
  ``CSRFPreventionToken``; the ticket rides as the ``PVEAuthCookie`` cookie
  and the CSRF token is attached on every write (ticket auth is *not*
  CSRF-exempt). Tickets last ~2h; the minted ticket is cached and is **not**
  auto-re-minted on expiry — a 401 after expiry surfaces as a
  ``connector_error`` (transparent re-mint is a documented future
  follow-up). Token auth (preferred) has no such expiry.

Self-signed TLS
===============

Inherited from :class:`HttpConnector`: the operator pins a CA
(``tls_ca_pin`` — verification stays on) or opts out per-target
(``verify_tls=false``). No connector-level TLS handling is needed.
"""

from __future__ import annotations

import asyncio
import time
from datetime import UTC, datetime
from typing import Any

import httpx
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.vault import VaultClientError
from meho_backplane.connectors._shared.cache_key import (
    credential_cache_key,
    target_entry_keys,
    target_secret_cache_key,
)
from meho_backplane.connectors._shared.fingerprint import unreachable_fingerprint
from meho_backplane.connectors._shared.log_host import (
    followed_redirect_status_text,
    redirect_status_text,
)
from meho_backplane.connectors._shared.login_mark import login_request
from meho_backplane.connectors._shared.secret_readers import SecretReaders
from meho_backplane.connectors._shared.system_operator import (
    is_system_operator,
    synthesise_system_operator,
)
from meho_backplane.connectors._shared.vault_creds import CredentialsReadError
from meho_backplane.connectors.adapters.http import HttpConnector, follow_no_redirect
from meho_backplane.connectors.proxmox.op_classes import path_reads_guest_or_secret
from meho_backplane.connectors.proxmox.ops import (
    PLAIN_READ_REFUSAL,
    PROXMOX_READ_OPS,
    READ_METHODS,
    ProxmoxPathError,
    join_api_path,
    secret_read_refusal,
    state_changing_read,
    validate_api_path,
    validate_method,
)
from meho_backplane.connectors.proxmox.session import (
    ProxmoxCredentials,
    ProxmoxCredentialsLoader,
    ProxmoxTargetLike,
    load_credentials_from_vault,
)
from meho_backplane.connectors.schemas import (
    AuthModel,
    FingerprintResult,
    OperationResult,
    ProbeResult,
)
from meho_backplane.connectors.target_form import CredentialField, CredentialWay

__all__ = ["ProxmoxConnector"]

_log = structlog.get_logger(__name__)

#: Proxmox REST paths used by the fingerprint. Both require authentication —
#: unlike ArgoCD's /api/version, PVE has no unauthenticated identity endpoint.
_VERSION_PATH = f"{join_api_path('version')}"
_NODES_PATH = f"{join_api_path('nodes')}"
_TICKET_PATH = join_api_path("access/ticket")
_PROBE_METHOD = f"GET {_VERSION_PATH}"

#: Terminal Proxmox task status. A task's ``status`` is ``running`` until the
#: task finishes, then ``stopped`` (with ``exitstatus`` carrying the outcome).
_TERMINAL_TASK_STATUS = "stopped"
_DEFAULT_TASK_POLL_TIMEOUT = 300
_TASK_POLL_INTERVAL = 2.0


def _is_acceptable_auth_model(value: Any) -> bool:
    """Return ``True`` iff *value* is the SHARED_SERVICE_ACCOUNT mode or unset.

    Proxmox credentials (API token or username/password) are shared
    service-account material, so the connector locks to
    :attr:`AuthModel.SHARED_SERVICE_ACCOUNT` (or ``None`` for pre-G0.3
    targets whose column is unpopulated) — the Harbor / argocd boundary.
    """
    if value is None:
        return True
    if value is AuthModel.SHARED_SERVICE_ACCOUNT:
        return True
    return bool(value == AuthModel.SHARED_SERVICE_ACCOUNT.value)


def _error_text(exc: BaseException) -> str:
    """Return the text of *exc*; an answer after a redirect names host names only."""
    return redirect_status_text(exc) or followed_redirect_status_text(exc) or str(exc)


#: The errors of the identity read that mean "not reachable".
_IDENTITY_ERRORS: tuple[type[BaseException], ...] = (
    httpx.HTTPError,
    OSError,
    VaultClientError,
    CredentialsReadError,
)


class ProxmoxConnector(HttpConnector):
    """Proxmox VE 8.x REST connector — token/ticket auth, approval-gated writes.

    Per-target credential material is cached under the tenant-unique
    ``(tenant_id, target.id)`` key and the secret reference. The minted
    ticket (ticket auth) is cached
    per credential (``credential_cache_key``: tenant, secret and login host),
    so two targets that share one credential share one ticket. The tenant in
    both keys keeps tenants apart.
    """

    product = "proxmox"
    version = "8.x"
    impl_id = "proxmox-api"
    supported_version_range = ">=7.0,<9.0"
    priority = 1
    default_port = 8006
    topology_requires_estate_graph_switch = True
    credential_ways = (
        CredentialWay(
            key="token",
            label="API token",
            fields=(
                CredentialField(
                    name="token_id",
                    label="Token ID",
                    help="The full token ID, for example user@realm!name.",
                    hidden=False,
                ),
                CredentialField(
                    name="token_secret", label="Token secret", help="The secret of the API token."
                ),
            ),
        ),
        CredentialWay(
            key="ticket",
            label="User name and password",
            fields=(
                CredentialField(
                    name="username",
                    label="User name",
                    help="The user name, with or without @realm.",
                    hidden=False,
                ),
                CredentialField(name="password", label="Password"),
                CredentialField(
                    name="realm",
                    label="Realm",
                    help="The login realm. pam when empty.",
                    required=False,
                    hidden=False,
                ),
            ),
        ),
    )
    test_operation = "proxmox.about"

    def __init__(
        self,
        *,
        credentials_loader: ProxmoxCredentialsLoader | None = None,
    ) -> None:
        super().__init__()
        self._creds_cache: dict[tuple[str, str, str], ProxmoxCredentials] = {}
        #: Ticket-auth session cache: ``{"ticket": ..., "csrf": ...}`` per target.
        self._ticket_cache: dict[tuple[str, ...], dict[str, str]] = {}
        # The callers whose own Vault read of a target's secret passed.
        self._readers = SecretReaders()
        self._creds_lock = asyncio.Lock()
        self._ticket_lock = asyncio.Lock()
        self._credentials_loader: ProxmoxCredentialsLoader = (
            credentials_loader if credentials_loader is not None else load_credentials_from_vault
        )

    # ------------------------------------------------------------------
    # Auth
    # ------------------------------------------------------------------

    async def auth_headers(self, target: ProxmoxTargetLike, operator: Operator) -> dict[str, str]:
        """Return the request auth headers for *target* under *operator*.

        Token auth → ``Authorization: PVEAPIToken=<id>=<secret>``. Ticket auth
        → ``Cookie: PVEAuthCookie=<ticket>`` (minting the ticket on first
        use). Writes add the ``CSRFPreventionToken`` in :meth:`_write_json`;
        it is omitted here so GET/HEAD reads stay header-minimal and the
        CSRF-exempt token path never carries a spurious CSRF header.

        Raises :exc:`NotImplementedError` if ``target.auth_model`` is anything
        other than ``shared_service_account`` or ``None``.
        """
        auth_model = getattr(target, "auth_model", None)
        if not _is_acceptable_auth_model(auth_model):
            raise NotImplementedError(
                f"ProxmoxConnector only supports auth_model="
                f"{AuthModel.SHARED_SERVICE_ACCOUNT.value!r}; target "
                f"{target.name!r} requested auth_model={auth_model!r}"
            )
        creds = await self._resolve_creds(target, operator)
        if creds.mode == "token":
            return {"Authorization": f"PVEAPIToken={creds.token_id}={creds.token_secret}"}
        session = await self._ticket_session(target, operator, creds)
        return {"Cookie": f"PVEAuthCookie={session['ticket']}"}

    async def _resolve_creds(
        self, target: ProxmoxTargetLike, operator: Operator
    ) -> ProxmoxCredentials:
        """Return the cached credential material, loading from Vault on first use.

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
            creds = await self._credentials_loader(target, operator)
            self._creds_cache[cache_key] = creds
            self._readers.record(target, operator)
            _log.info(
                "proxmox_credentials_loaded",
                target=target.name,
                host=target.host,
                auth_mode=creds.mode,
            )
            return creds

    async def _ticket_session(
        self,
        target: ProxmoxTargetLike,
        operator: Operator,
        creds: ProxmoxCredentials,
    ) -> dict[str, str]:
        """Return a cached ``{ticket, csrf}``, minting one via the login POST.

        POSTs ``username`` + ``password`` (form-encoded) to
        ``/api2/json/access/ticket`` and stores the returned ``ticket`` +
        ``CSRFPreventionToken``. Uses the pooled client directly — the login
        itself sends no auth header. The caller's own Vault read happened in
        :meth:`_resolve_creds` before this method runs. The system-operator
        fast-path carve-out mirrors :meth:`_resolve_creds`.
        """
        cache_key = credential_cache_key(target)
        async with self._ticket_lock:
            cached = self._ticket_cache.get(cache_key)
            if cached is not None and not is_system_operator(operator):
                return cached
            client = await self._http_client(target)
            with login_request():
                resp = await client.post(
                    _TICKET_PATH,
                    data={"username": creds.username, "password": creds.password},
                    extensions=self._request_extensions(target),
                )
            resp.raise_for_status()
            data = resp.json().get("data") or {}
            session = {
                "ticket": str(data.get("ticket", "")),
                "csrf": str(data.get("CSRFPreventionToken", "")),
            }
            self._ticket_cache[cache_key] = session
            _log.info("proxmox_ticket_minted", target=target.name, host=target.host)
            return session

    async def _write_json(
        self,
        target: ProxmoxTargetLike,
        method: str,
        path: str,
        *,
        operator: Operator,
        data: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Issue a mutating (POST/PUT/DELETE) request — never retried.

        Attaches the ``CSRFPreventionToken`` header when the target
        authenticates by ticket (token auth is CSRF-exempt). A non-2xx raises
        :exc:`httpx.HTTPStatusError` (the dispatcher's ``connector_error``
        branch records it). An empty / 204 body parses to ``{}``.
        """
        verb = method.upper()
        if verb not in {"POST", "PUT", "DELETE"}:
            raise ValueError(f"_write_json only accepts POST/PUT/DELETE; got {verb!r}")
        headers = await self.auth_headers(target, operator)
        creds = await self._resolve_creds(target, operator)
        if creds.mode == "ticket":
            session = await self._ticket_session(target, operator, creds)
            headers["CSRFPreventionToken"] = session["csrf"]
        client = await self._http_client(target)
        resp = await self._send_traced(
            client,
            verb,
            path,
            data=data or None,
            params=params or None,
            headers=headers,
            extensions=self._request_extensions(target),
        )
        resp.raise_for_status()
        if not resp.content:
            return {}
        parsed = resp.json()
        return parsed if isinstance(parsed, dict) else {"data": parsed}

    # ------------------------------------------------------------------
    # Fingerprint / probe
    # ------------------------------------------------------------------

    async def fingerprint(
        self,
        target: ProxmoxTargetLike,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Canonical fingerprint from ``GET /version`` + ``GET /nodes``.

        ``version`` becomes the canonical version; ``release`` and the
        ``repoid`` build hash plus a per-node ``[{node, status}]`` list land
        under ``extras``. Both endpoints require authentication (PVE has no
        unauthenticated identity endpoint), so a background call with
        ``operator=None`` runs under the synthesised system operator; on a
        Vault backend that fails closed at the live JWT round-trip →
        ``reachable=False``. Transport / auth / credential failures map to
        ``reachable=False`` with ``extras["error"]`` (a 3xx answer, and an
        error answer after a followed redirect, name host names only) — the credential arm
        catches the backend-neutral ``CredentialsReadError``, so a ``gsm:``
        read failure degrades the same way a Vault one does.
        """
        probed_at = datetime.now(UTC)
        try:
            return await self._read_identity(target, operator, probed_at)
        except _IDENTITY_ERRORS as exc:
            return unreachable_fingerprint(
                exc,
                vendor="proxmox",
                product="proxmox",
                probe_method=_PROBE_METHOD,
                probed_at=probed_at,
            )

    async def _read_identity(
        self,
        target: ProxmoxTargetLike,
        operator: Operator | None,
        probed_at: datetime,
    ) -> FingerprintResult:
        """The reachable fingerprint from ``GET /version`` + ``GET /nodes``; raises on failure."""
        effective_operator = operator or synthesise_system_operator()
        version_payload = await self._get_json(target, _VERSION_PATH, operator=effective_operator)
        nodes_payload = await self._get_json(target, _NODES_PATH, operator=effective_operator)
        version_data = version_payload.get("data") if isinstance(version_payload, dict) else None
        version_data = version_data if isinstance(version_data, dict) else {}
        return FingerprintResult(
            vendor="proxmox",
            product="proxmox",
            version=version_data.get("version") or None,
            reachable=True,
            probed_at=probed_at,
            probe_method=_PROBE_METHOD,
            extras={
                "release": version_data.get("release"),
                "repoid": version_data.get("repoid"),
                "nodes": _node_status_list(nodes_payload),
            },
        )

    async def probe(self, target: ProxmoxTargetLike) -> ProbeResult:
        """Reachability check delegating to :meth:`fingerprint`.

        The probe route carries no operator, so the fingerprint's Vault read
        runs under the synthesised system operator and fails closed on a
        credential-guarded endpoint — the pfSense/argocd precedent. A
        reachable fingerprint maps to ``ok=True``; an unreachable one carries
        the structured error as ``reason``.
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

    # ------------------------------------------------------------------
    # Read op handlers
    # ------------------------------------------------------------------

    async def about(
        self,
        operator: Operator,
        target: ProxmoxTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``proxmox.about`` — version/repoid/per-node identity snapshot."""
        del params  # schema declares the param object empty
        try:
            fp = await self._read_identity(target, operator, datetime.now(UTC))
        except _IDENTITY_ERRORS as exc:
            # The operation's error keeps its own text (host names only after a
            # redirect); the stored probe result holds only the class and reason.
            raise httpx.HTTPError(f"{type(exc).__name__}: {_error_text(exc)}") from None
        return {
            "vendor": fp.vendor,
            "product": fp.product,
            "version": fp.version,
            "release": fp.extras.get("release"),
            "repoid": fp.extras.get("repoid"),
            "reachable": True,
            "nodes": fp.extras.get("nodes"),
        }

    async def api_get(
        self,
        operator: Operator,
        target: ProxmoxTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``proxmox.api.get`` — allowlisted GET/HEAD passthrough.

        Re-validates path + method (handler-layer allowlist), prepends the
        constant ``/api2/json`` base, and returns the endpoint's ``data``
        payload (GET) or a ``{reachable, status_code}`` marker (HEAD).
        """
        rel_path = validate_api_path(str(params["path"]))
        refusal = state_changing_read(rel_path) or secret_read_refusal(rel_path)
        if refusal is not None:
            raise ProxmoxPathError(refusal)
        method = validate_method(str(params.get("method", "GET")), READ_METHODS)
        return await self._read_path(operator, target, rel_path, method, params.get("query"))

    async def api_get_secret(
        self,
        operator: Operator,
        target: ProxmoxTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``proxmox.api.get_secret`` — GET of a path whose answer can hold a secret.

        Reads only the paths ``proxmox.api.get`` refuses
        (:func:`~meho_backplane.connectors.proxmox.op_classes.path_reads_guest_or_secret`),
        and never a path whose GET changes something.
        """
        rel_path = validate_api_path(str(params["path"]))
        refusal = state_changing_read(rel_path)
        if refusal is None and not path_reads_guest_or_secret({"path": rel_path}):
            refusal = PLAIN_READ_REFUSAL
        if refusal is not None:
            raise ProxmoxPathError(refusal)
        return await self._read_path(operator, target, rel_path, "GET", params.get("query"))

    async def _read_path(
        self,
        operator: Operator,
        target: ProxmoxTargetLike,
        rel_path: str,
        method: str,
        query: Any,
    ) -> dict[str, Any]:
        """Send one GET or HEAD of the checked *rel_path* and return its ``data``."""
        query = query if isinstance(query, dict) else None
        wire_path = join_api_path(rel_path)
        # The call reads only the path it was given: a redirect answer
        # ends it with an error that names host names only.
        with follow_no_redirect():
            if method == "HEAD":
                client = await self._http_client(target)
                headers = await self.auth_headers(target, operator)
                resp = await client.head(
                    wire_path,
                    params=query,
                    headers=headers,
                    extensions=self._request_extensions(target),
                )
                resp.raise_for_status()
                return {"reachable": True, "status_code": resp.status_code}
            payload = await self._get_json(target, wire_path, operator=operator, params=query)
        data = payload.get("data") if isinstance(payload, dict) else payload
        return {"data": data}

    async def api_write(
        self,
        operator: Operator,
        target: ProxmoxTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """Bound-method shim for ``proxmox.api.write`` (approval-gated)."""
        from meho_backplane.connectors.proxmox.ops_write import proxmox_api_write

        return await proxmox_api_write(self, operator, target, params)

    async def task_status(
        self,
        operator: Operator,
        target: ProxmoxTargetLike,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        """``proxmox.task.status`` — read (or poll) a UPID task to completion.

        Reads ``GET /nodes/{node}/tasks/{upid}/status``. With ``wait=true``,
        polls until ``status == "stopped"`` (terminal) or the bounded timeout
        elapses, returning the last-observed status with ``timed_out=True`` on
        expiry.
        """
        node = validate_api_path(str(params["node"]))
        upid = validate_api_path(str(params["upid"]))
        wire_path = join_api_path(f"nodes/{node}/tasks/{upid}/status")
        wait = bool(params.get("wait", False))
        timeout = int(params.get("poll_timeout_seconds") or _DEFAULT_TASK_POLL_TIMEOUT)

        async def _read_once() -> dict[str, Any]:
            payload = await self._get_json(target, wire_path, operator=operator)
            data = payload.get("data") if isinstance(payload, dict) else None
            return data if isinstance(data, dict) else {}

        if not wait:
            data = await _read_once()
            return {**data, "timed_out": False}

        deadline = time.monotonic() + timeout
        last: dict[str, Any] = {}
        while time.monotonic() < deadline:
            last = await _read_once()
            if last.get("status") == _TERMINAL_TASK_STATUS:
                return {**last, "timed_out": False}
            await asyncio.sleep(_TASK_POLL_INTERVAL)
        return {**last, "timed_out": True}

    # ------------------------------------------------------------------
    # Registration + dispatch shim
    # ------------------------------------------------------------------

    @classmethod
    async def register_operations(cls) -> None:
        """Upsert every read + write op into ``endpoint_descriptor``.

        Walks :data:`PROXMOX_READ_OPS` + ``PROXMOX_WRITE_OPS``, resolves each
        op's ``handler_attr`` to its bound handler, looks the group's curated
        ``when_to_use`` blurb up in the merged read/write map, and routes each
        row through
        :func:`~meho_backplane.operations.typed_register.register_typed_operation`.
        Idempotent across pod restarts.
        """
        from meho_backplane.connectors.proxmox.ops import PROXMOX_WHEN_TO_USE_BY_GROUP
        from meho_backplane.connectors.proxmox.ops_write import (
            PROXMOX_WHEN_TO_USE_WRITE_BY_GROUP,
            PROXMOX_WRITE_OPS,
        )
        from meho_backplane.operations.typed_register import register_typed_operation

        read_count = len(PROXMOX_READ_OPS)
        write_count = len(PROXMOX_WRITE_OPS)

        when_to_use_by_group = {
            **PROXMOX_WHEN_TO_USE_BY_GROUP,
            **PROXMOX_WHEN_TO_USE_WRITE_BY_GROUP,
        }

        for op in (*PROXMOX_READ_OPS, *PROXMOX_WRITE_OPS):
            handler = getattr(cls, op.handler_attr, None)
            if handler is None:
                raise AttributeError(
                    f"ProxmoxConnector op {op.op_id!r} declares "
                    f"handler_attr={op.handler_attr!r} but the class has no such attribute"
                )
            when_to_use: str | None
            if op.group_key is None:
                when_to_use = None
            else:
                when_to_use = when_to_use_by_group.get(op.group_key)
                if when_to_use is None:
                    raise ValueError(
                        f"ProxmoxConnector op {op.op_id!r} declares "
                        f"group_key={op.group_key!r} but no curated when_to_use "
                        f"exists for that key. Add an entry to "
                        f"PROXMOX_WHEN_TO_USE_BY_GROUP (ops.py) or "
                        f"PROXMOX_WHEN_TO_USE_WRITE_BY_GROUP (ops_write.py)."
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
            "proxmox_operations_registered",
            count=read_count + write_count,
            read_count=read_count,
            write_count=write_count,
            product=cls.product,
            version=cls.version,
            impl_id=cls.impl_id,
        )

    async def execute(
        self,
        target: ProxmoxTargetLike,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        """Legacy shim — delegates to the G0.6 dispatcher.

        Mirrors :meth:`ArgoCdConnector.execute`. Post-G0.6 callers construct a
        real :class:`Operator` and call
        :func:`meho_backplane.operations.dispatch` directly. The connector's
        natural key encodes as ``"proxmox-api-8.x"`` per ``parse_connector_id``.
        """
        from uuid import UUID

        from meho_backplane.auth.operator import TenantRole
        from meho_backplane.operations import dispatch

        operator = Operator(
            sub="system:proxmox-api-connector-shim",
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

    async def invalidate_credentials(self, target: ProxmoxTargetLike) -> None:
        """Duck-typed credential-eviction hook for the dispatch path (#2396, #3879).

        Drops the cached credentials for *target* so the next credential read
        re-reads Vault, and the login ticket minted from them so the next
        call logs in again with the new username and password. Without the
        ticket drop a narrower credential would still send the old ticket
        until it expires. Called by the dispatcher on an establish-auth
        failure and by the target update route after a target change. Each
        pop holds its own lock so it is serialised against an in-flight load
        or login.
        """
        async with self._creds_lock:
            for key in target_entry_keys(self._creds_cache, target):
                del self._creds_cache[key]
            self._readers.forget(target)
        async with self._ticket_lock:
            self._ticket_cache.pop(credential_cache_key(target), None)

    async def discover_topology(
        self,
        target: ProxmoxTargetLike,
        *,
        operator: Operator | None = None,
    ) -> Any:
        """Discover Proxmox nodes, QEMU VMs, LXC containers, and storage pools."""
        from meho_backplane.connectors.proxmox._topology import discover_proxmox_topology

        eff_operator = operator if operator is not None else synthesise_system_operator()

        async def get_json(path: str) -> dict[str, Any]:
            with follow_no_redirect():
                return await self._get_json(target, path, operator=eff_operator)

        return await discover_proxmox_topology(
            target.name,
            get_json,
            target_host=getattr(target, "host", None),
        )

    async def aclose(self) -> None:
        """Clear cached credentials + tickets, then tear down the httpx pool."""
        async with self._creds_lock:
            self._creds_cache.clear()
            self._readers.clear()
        async with self._ticket_lock:
            self._ticket_cache.clear()
        await super().aclose()


def _node_status_list(nodes_payload: Any) -> list[dict[str, Any]]:
    """Return ``[{node, status}]`` from a ``GET /nodes`` payload.

    ``GET /api2/json/nodes`` returns ``{"data": [{"node": ..., "status":
    "online"|"offline", ...}, ...]}``. Non-list / malformed payloads yield an
    empty list rather than raising — the fingerprint stays best-effort on the
    per-node detail while the version block is authoritative.
    """
    data = nodes_payload.get("data") if isinstance(nodes_payload, dict) else None
    if not isinstance(data, list):
        return []
    result: list[dict[str, Any]] = []
    for entry in data:
        if isinstance(entry, dict):
            result.append({"node": entry.get("node"), "status": entry.get("status")})
    return result
