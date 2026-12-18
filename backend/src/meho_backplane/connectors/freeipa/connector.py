# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""FreeipaConnector: typed reads and writes of Red Hat Identity Management (FreeIPA).

One target is one IPA server. FreeIPA has no OpenAPI description; its API is
JSON-RPC (:mod:`meho_backplane.connectors.freeipa.rpc`).

Login
-----

1. ``POST /ipa/session/login_password`` with the form fields ``user`` and
   ``password`` (an IPA user, read from Vault through the
   :class:`~meho_backplane.connectors.freeipa.session.FreeipaCredentialsLoader`).
   The answer sets the session cookies. A refused login answers ``401`` and
   names the reason in the ``X-IPA-Rejection-Reason`` header, for example
   ``invalid-password`` or ``password-expired``.
2. Every call is ``POST /ipa/session/json`` with the cookies.
3. Every request, the login too, sends ``Referer: https://<server>/ipa``.
   FreeIPA refuses a request whose ``Referer`` does not name the server's
   own host name with ``400``. The name is ``tls_server_name`` when the
   target sets it, else ``host``. When the target sets ``tls_server_name``,
   every request also sends it as the HTTP ``Host``, because FreeIPA answers
   a foreign ``Host`` with a redirect to its own name. The connection still
   goes to ``host``.
4. The session is cached per credential (``credential_cache_key``: tenant,
   secret and login host), with one lock per credential, so a login that
   hangs never holds up another credential. A cached session is handed to
   a caller only after that caller's own Vault read of the target's secret
   passed once (:class:`~meho_backplane.connectors._shared.secret_readers.SecretReaders`).
   The session keeps only the cookie. Every call builds the ``Referer`` and
   the ``Host`` from its own target, so two targets that share one session
   each send their own.
   A call that runs as MEHO's system identity never reads a cached session.
5. An expired session answers ``401``. The dispatcher then calls
   :meth:`FreeipaConnector.invalidate_session` with the rejected request and
   runs the call once more; the next call logs in again.

The read bodies live in :mod:`meho_backplane.connectors.freeipa.reads`, the
host write bodies in :mod:`meho_backplane.connectors.freeipa.writes`. The
other writes are methods of ``FreeipaAccessWriteOps`` (``access_writes.py``) and
``FreeipaIdentityWriteOps`` (``identity_writes.py``), which the connector inherits.
``docs/codebase/connectors-freeipa.md`` describes the whole flow.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

import httpx
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.vault import VaultClientError
from meho_backplane.connectors._shared.cache_key import credential_cache_key
from meho_backplane.connectors._shared.credential_backend import CredentialsReadError
from meho_backplane.connectors._shared.fingerprint import unreachable_fingerprint
from meho_backplane.connectors._shared.login_mark import login_request
from meho_backplane.connectors._shared.rejected_token import drop_rejected_token
from meho_backplane.connectors._shared.secret_echo import mentions_secret
from meho_backplane.connectors._shared.secret_readers import SecretReaders
from meho_backplane.connectors._shared.system_operator import (
    is_system_operator,
    synthesise_system_operator,
)
from meho_backplane.connectors._shared.vcf_auth import (
    is_acceptable_auth_model,
    session_establish_auth_error,
)
from meho_backplane.connectors.adapters.http import (
    HttpConnector,
    ResponseTooLargeError,
    _read_capped_json_response,
)
from meho_backplane.connectors.freeipa.access_writes import FreeipaAccessWriteOps
from meho_backplane.connectors.freeipa.identity_writes import FreeipaIdentityWriteOps
from meho_backplane.connectors.freeipa.rpc import (
    JSON_PATH,
    LOGIN_PATH,
    PING_COMMAND,
    FreeipaAnswer,
    build_request,
    parse_ping_summary,
    unwrap_answer,
)
from meho_backplane.connectors.freeipa.session import (
    FreeipaCredentialsLoader,
    FreeipaTargetLike,
    load_credentials_from_vault,
)
from meho_backplane.connectors.schemas import (
    AuthModel,
    FingerprintResult,
    OperationResult,
    ProbeResult,
)
from meho_backplane.connectors.target_form import CredentialField, CredentialWay, TargetField

__all__ = ["FreeipaConnector", "FreeipaRequestRefusedError"]

_log = structlog.get_logger(__name__)

#: The probe's description, stored with the fingerprint.
_PROBE_METHOD: Final[str] = f"POST {JSON_PATH} {PING_COMMAND}"

#: The header in which FreeIPA names why it refused a login.
_REJECTION_HEADER: Final[str] = "X-IPA-Rejection-Reason"

#: Longest rejection reason kept in a login error.
_REJECTION_REASON_LIMIT: Final[int] = 200

#: Errors that mean "the target cannot be read now". The fingerprint turns them
#: into ``reachable=False`` with the reason, instead of failing the probe.
#: ``RuntimeError`` covers a refused login, a command error and a ``400``.
#: ``ResponseTooLargeError`` is a login answer over the byte cap.
_UNREACHABLE_ERRORS: Final[tuple[type[BaseException], ...]] = (
    httpx.HTTPError,
    ResponseTooLargeError,
    OSError,
    ValueError,
    RuntimeError,
    VaultClientError,
    CredentialsReadError,
)

#: What every refused request with ``400`` most likely means.
_REFERER_HINT: Final[str] = (
    "FreeIPA refuses a request whose Referer header does not name the IPA "
    "server's own host name. When the target's host is an IP address or an "
    "alias, set tls_server_name to the server's host name; MEHO then sends it "
    "as the Referer and as the HTTP Host."
)


def _rejection_reason(resp: httpx.Response, password: str) -> str | None:
    """FreeIPA's reason for a refused login, cut short; ``None`` when it repeats the password.

    The reason goes into the error message, and from there into logs and the
    audit row. A server or a proxy in front of it that repeats the password
    (as is or encoded) loses the whole reason, not just the password.
    """
    reason: str | None = resp.headers.get(_REJECTION_HEADER)
    if not reason or mentions_secret([reason], password):
        return None
    return reason[:_REJECTION_REASON_LIMIT]


class FreeipaRequestRefusedError(RuntimeError):
    """FreeIPA answered ``400``: most likely the ``Referer`` named the wrong host."""


@dataclass(frozen=True)
class _FreeipaSession:
    """One logged-in IPA session. Every call sends its cookie.

    ``referer`` is the ``Referer`` of the login only. A call sends the
    ``Referer`` and ``Host`` of its own target (:func:`request_headers`).
    """

    cookie: str
    referer: str


def referer_for(target: FreeipaTargetLike) -> str:
    """The ``Referer`` FreeIPA accepts: ``https://<server name>/ipa``."""
    server_name = getattr(target, "tls_server_name", None) or target.host
    return f"https://{server_name}/ipa"


def request_headers(target: FreeipaTargetLike) -> dict[str, str]:
    """The ``Referer`` of a request to *target*, and ``tls_server_name`` as ``Host`` when set."""
    server_name = getattr(target, "tls_server_name", None)
    return {"Referer": referer_for(target), **({"Host": server_name} if server_name else {})}


class FreeipaConnector(FreeipaIdentityWriteOps, FreeipaAccessWriteOps, HttpConnector):
    """FreeIPA JSON-RPC connector: password login, session cookie, ``Referer``.

    The handler methods of the other writes come from
    :class:`FreeipaAccessWriteOps` and :class:`FreeipaIdentityWriteOps`.

    Registered as ``("freeipa", "4.x", "freeipa-jsonrpc")``, so the connector
    ID is ``freeipa-jsonrpc-4.x``, plus the ``("freeipa", "", "")`` row that
    lets every ``freeipa`` target find it.
    """

    product = "freeipa"
    version = "4.x"
    impl_id = "freeipa-jsonrpc"
    summary = (
        "Reads FreeIPA users, groups, hosts and access rules; creates users, groups, hosts, host "
        "groups and rules, adds members, deletes hosts, users and roles, and sets the password "
        "policy."
    )
    supported_version_range = ">=4.9,<5.0"
    priority = 1
    default_port = 443
    target_fields = (
        TargetField(
            key="scheme",
            label="Scheme",
            help="How MEHO connects to the server: https (the default) or http.",
            required=False,
            kind="choice",
            choices=("https", "http"),
            default="https",
        ),
    )
    credential_ways = (
        CredentialWay(
            key="password",
            label="User name and password",
            fields=(
                CredentialField(
                    name="username",
                    label="User name",
                    help="An IPA user that may read the domain. MEHO logs in with a password.",
                    hidden=False,
                ),
                CredentialField(
                    name="password", label="Password", help="The password of the user."
                ),
            ),
        ),
    )
    test_operation = "freeipa.about"

    def __init__(self, *, credentials_loader: FreeipaCredentialsLoader | None = None) -> None:
        super().__init__()
        self._sessions: dict[tuple[str, ...], _FreeipaSession] = {}
        # One lock per credential: a login that hangs for one IPA server never
        # holds up a call for another credential, or another tenant.
        self._session_locks: dict[tuple[str, ...], asyncio.Lock] = {}
        # Who has read each target's secret: a cached session goes only to them.
        self._readers = SecretReaders()
        self._credentials_loader: FreeipaCredentialsLoader = (
            credentials_loader if credentials_loader is not None else load_credentials_from_vault
        )

    # ------------------------------------------------------------------
    # Login and session
    # ------------------------------------------------------------------

    async def auth_headers(self, target: FreeipaTargetLike, operator: Operator) -> dict[str, str]:
        """Return the session cookie and *target*'s own headers, logging in on first use.

        Raises :exc:`NotImplementedError` when ``target.auth_model`` is
        anything other than ``shared_service_account`` or ``None``.
        """
        auth_model = getattr(target, "auth_model", None)
        if not is_acceptable_auth_model(auth_model):
            raise NotImplementedError(
                f"FreeipaConnector only supports auth_model="
                f"{AuthModel.SHARED_SERVICE_ACCOUNT.value!r}; target "
                f"{target.name!r} requested auth_model={auth_model!r}"
            )
        session = await self._session(target, operator)
        return {"Cookie": session.cookie, **request_headers(target)}

    async def _session(self, target: FreeipaTargetLike, operator: Operator) -> _FreeipaSession:
        """Return the cached session for *target*, logging in on first use.

        A cached session goes only to a caller whose own Vault read of the
        target's secret passed once in this process. A caller who has read
        gets the session without a lock. Everyone else takes the lock of the
        credential: a caller who has not read reads the secret once under
        their own login, and a refused read raises. Many calls at the same
        moment start one login.
        """
        cache_key = credential_cache_key(target)
        use_cache = not is_system_operator(operator)
        cached = self._sessions.get(cache_key)
        if use_cache and cached is not None and self._readers.has_read(target, operator):
            return cached
        async with self._session_locks.setdefault(cache_key, asyncio.Lock()):
            cached = self._sessions.get(cache_key)
            if use_cache and cached is not None:
                await self._readers.ensure_read(
                    target, operator, lambda: self._credentials_loader(target, operator)
                )
                return cached
            creds = await self._credentials_loader(target, operator)
            try:
                username, password = creds["username"], creds["password"]
            except KeyError as exc:
                raise RuntimeError(
                    f"freeipa credentials loader for target {target.name!r} returned "
                    f"a dict missing required key {exc.args[0]!r}; need "
                    "{'username': str, 'password': str}"
                ) from exc
            session = await self._login(target, username, password)
            self._sessions[cache_key] = session
            self._readers.record(target, operator)
            return session

    async def _login(
        self, target: FreeipaTargetLike, username: str, password: str
    ) -> _FreeipaSession:
        """Log in with a password and return the session. The login is never traced."""
        referer = referer_for(target)
        client = await self._http_client(target)
        with login_request():
            resp = await _read_capped_json_response(
                client,
                "POST",
                LOGIN_PATH,
                data={"user": username, "password": password},
                headers={**request_headers(target), "Accept": "text/plain"},
                extensions=self._request_extensions(target),
            )
        try:
            resp.raise_for_status()
        except httpx.HTTPStatusError as exc:
            reason = _rejection_reason(resp, password)
            message = (
                f"freeipa login failed for target {target.name!r}: POST {LOGIN_PATH} "
                f"returned HTTP {resp.status_code}" + (f" ({reason})" if reason else "")
            )
            if resp.status_code == httpx.codes.BAD_REQUEST:
                raise FreeipaRequestRefusedError(f"{message}. {_REFERER_HINT}") from exc
            raise (
                session_establish_auth_error(exc, message=message, target=target)
                or RuntimeError(message)
            ) from exc
        cookies = {cookie.name: cookie.value for cookie in resp.cookies.jar if cookie.value}
        if not cookies:
            raise RuntimeError(
                f"freeipa login for target {target.name!r} answered without a session cookie"
            )
        _log.info(
            "freeipa_session_established",
            target=target.name,
            host=target.host,
            cookie_names=sorted(cookies),
        )
        return _FreeipaSession(
            cookie="; ".join(f"{name}={value}" for name, value in cookies.items()),
            referer=referer,
        )

    async def invalidate_session(
        self, target: FreeipaTargetLike, *, rejected: httpx.Request | None = None
    ) -> None:
        """Drop the cached session of *target*'s credential (the dispatcher's 401 hook).

        With *rejected*, the session is dropped only when that request sent
        it; a newer session stays. When it is dropped, the pooled client's
        cookie jar for this target is cleared too, and the next call logs in
        again with credentials read again through the loader.
        """
        cache_key = credential_cache_key(target)
        async with self._session_locks.setdefault(cache_key, asyncio.Lock()):
            dropped = drop_rejected_token(
                self._sessions, cache_key, rejected, lambda session: {"Cookie": session.cookie}
            )
            client = self._clients.get(self._client_cache_key(target)) if dropped else None
            if client is not None:
                client.cookies.clear()

    async def invalidate_credentials(self, target: FreeipaTargetLike) -> None:
        """Drop the session of *target* and forget who has read its secret.

        Called after a failed login and after a target change. The next call
        of every caller reads the secret from Vault again, under their own
        login.
        """
        await self.invalidate_session(target)
        async with self._session_locks.setdefault(credential_cache_key(target), asyncio.Lock()):
            self._readers.forget(target)

    # ------------------------------------------------------------------
    # Commands
    # ------------------------------------------------------------------

    async def call(
        self,
        target: FreeipaTargetLike,
        operator: Operator,
        command: str,
        args: list[Any] | None = None,
        options: dict[str, Any] | None = None,
    ) -> FreeipaAnswer:
        """Run one IPA command and return its decoded answer.

        A command error raises
        :class:`~meho_backplane.connectors.freeipa.rpc.FreeipaCommandError`.
        A ``400`` raises :class:`FreeipaRequestRefusedError`; every other
        HTTP error (a ``401`` included) reaches the dispatcher as it is.
        """
        try:
            payload = await self._post_json(
                target,
                JSON_PATH,
                operator=operator,
                json=build_request(command, args, options),
                extra_headers={"Accept": "application/json"},
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == httpx.codes.BAD_REQUEST:
                raise FreeipaRequestRefusedError(
                    f"freeipa {command} on target {target.name!r} returned HTTP 400. "
                    f"{_REFERER_HINT}"
                ) from exc
            raise
        return unwrap_answer(payload, command)

    def trace_response_body(self, response: httpx.Response) -> Any:
        """Record FreeIPA answers with a new host's one-time password masked.

        See :func:`~meho_backplane.connectors.freeipa.host_create.trace_body_without_password`.
        """
        from meho_backplane.connectors.freeipa.host_create import trace_body_without_password

        return trace_body_without_password(response)

    # ------------------------------------------------------------------
    # Fingerprint and probe
    # ------------------------------------------------------------------

    async def fingerprint(
        self,
        target: FreeipaTargetLike,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Run ``ping`` and describe the target.

        ``vendor`` and ``product`` are ``freeipa``. ``version`` is the server
        version; ``extras`` holds the API version and the IPA principal MEHO
        logged in as. A call without an operator runs as MEHO's system
        identity, which cannot read the secret, so it reports
        ``reachable=False`` with the reason.
        """
        probed_at = datetime.now(UTC)
        effective_operator = operator if operator is not None else synthesise_system_operator()
        try:
            answer = await self.call(target, effective_operator, PING_COMMAND)
        except _UNREACHABLE_ERRORS as exc:
            if (
                isinstance(exc, httpx.HTTPStatusError)
                and exc.response.status_code == httpx.codes.UNAUTHORIZED
            ):
                await self.invalidate_session(target, rejected=exc.request)
            return unreachable_fingerprint(
                exc,
                vendor="freeipa",
                product="freeipa",
                probe_method=_PROBE_METHOD,
                probed_at=probed_at,
            )
        summary = answer.result.get("summary") if isinstance(answer.result, dict) else None
        server_version, api_version = parse_ping_summary(summary)
        return FingerprintResult(
            vendor="freeipa",
            product="freeipa",
            version=server_version or answer.server_version,
            reachable=True,
            probed_at=probed_at,
            probe_method=_PROBE_METHOD,
            extras={"api_version": api_version, "principal": answer.principal},
        )

    async def probe(self, target: FreeipaTargetLike) -> ProbeResult:
        """Check the target with the same ``ping`` as :meth:`fingerprint`."""
        fp = await self.fingerprint(target)
        if fp.reachable:
            return ProbeResult(ok=True, probed_at=fp.probed_at)
        return ProbeResult(
            ok=False,
            reason=str(fp.extras.get("error", "unreachable")),
            probed_at=fp.probed_at,
        )

    async def execute(
        self,
        target: FreeipaTargetLike,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        """Old entry point. Sends the call through the dispatcher.

        This path runs as MEHO's system identity, which cannot read the
        target's secret, so a FreeIPA call through it fails on purpose.
        """
        from uuid import UUID

        from meho_backplane.auth.operator import TenantRole
        from meho_backplane.operations import dispatch

        operator = Operator(
            sub="system:freeipa-jsonrpc-connector-shim",
            name=None,
            email=None,
            raw_jwt="",
            tenant_id=UUID(int=0),
            tenant_role=TenantRole.OPERATOR,
            in_code_kind="system",
        )
        return await dispatch(
            operator=operator,
            connector_id=f"{self.impl_id}-{self.version}",
            op_id=op_id,
            target=target,
            params=params,
        )

    # ------------------------------------------------------------------
    # Typed operations (bodies in reads.py). The dispatcher resolves
    # ``module.ClassName.method`` and passes operator, target and params.
    # ------------------------------------------------------------------

    async def about(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.about``: server version, API version, MEHO's IPA login."""
        from meho_backplane.connectors.freeipa.reads import about_impl

        return await about_impl(self, operator, target, params)

    async def host_list(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.host.list``: hosts, also by host group."""
        from meho_backplane.connectors.freeipa.reads import host_list_impl

        return await host_list_impl(self, operator, target, params)

    async def host_show(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.host.show``: one host."""
        from meho_backplane.connectors.freeipa.reads import host_show_impl

        return await host_show_impl(self, operator, target, params)

    async def hostgroup_list(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.hostgroup.list``: host groups."""
        from meho_backplane.connectors.freeipa.reads import hostgroup_list_impl

        return await hostgroup_list_impl(self, operator, target, params)

    async def hostgroup_show(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.hostgroup.show``: one host group and its members."""
        from meho_backplane.connectors.freeipa.reads import hostgroup_show_impl

        return await hostgroup_show_impl(self, operator, target, params)

    async def user_list(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.user.list``: users."""
        from meho_backplane.connectors.freeipa.reads import user_list_impl

        return await user_list_impl(self, operator, target, params)

    async def user_show(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.user.show``: one user."""
        from meho_backplane.connectors.freeipa.reads import user_show_impl

        return await user_show_impl(self, operator, target, params)

    async def group_list(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.group.list``: user groups."""
        from meho_backplane.connectors.freeipa.reads import group_list_impl

        return await group_list_impl(self, operator, target, params)

    async def group_show(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.group.show``: one user group and its members."""
        from meho_backplane.connectors.freeipa.reads import group_show_impl

        return await group_show_impl(self, operator, target, params)

    async def role_list(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.role.list``: roles."""
        from meho_backplane.connectors.freeipa.reads import role_list_impl

        return await role_list_impl(self, operator, target, params)

    async def role_show(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.role.show``: one role, its members and privileges."""
        from meho_backplane.connectors.freeipa.reads import role_show_impl

        return await role_show_impl(self, operator, target, params)

    async def sudorule_list(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.sudorule.list``: sudo rules."""
        from meho_backplane.connectors.freeipa.reads import sudorule_list_impl

        return await sudorule_list_impl(self, operator, target, params)

    async def sudorule_show(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.sudorule.show``: one sudo rule."""
        from meho_backplane.connectors.freeipa.reads import sudorule_show_impl

        return await sudorule_show_impl(self, operator, target, params)

    async def hbacrule_list(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.hbacrule.list``: access rules (HBAC)."""
        from meho_backplane.connectors.freeipa.reads import hbacrule_list_impl

        return await hbacrule_list_impl(self, operator, target, params)

    async def hbacrule_show(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.hbacrule.show``: one access rule."""
        from meho_backplane.connectors.freeipa.reads import hbacrule_show_impl

        return await hbacrule_show_impl(self, operator, target, params)

    async def hbac_test(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.hbac.test``: may this user use this service on this host?"""
        from meho_backplane.connectors.freeipa.reads import hbac_test_impl

        return await hbac_test_impl(self, operator, target, params)

    async def pwpolicy_show(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.pwpolicy.show``: a group's password policy, or the global one."""
        from meho_backplane.connectors.freeipa.reads import pwpolicy_show_impl

        return await pwpolicy_show_impl(self, operator, target, params)

    # Writes (bodies in writes.py). The dispatcher runs them only after a
    # second person approved.

    async def hostgroup_create(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.hostgroup.create``: a new, empty host group."""
        from meho_backplane.connectors.freeipa.writes import hostgroup_create_impl

        return await hostgroup_create_impl(self, operator, target, params)

    async def hostgroup_member_add(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.hostgroup.member.add``: add hosts and host groups to a host group."""
        from meho_backplane.connectors.freeipa.writes import hostgroup_member_add_impl

        return await hostgroup_member_add_impl(self, operator, target, params)

    async def automember_rule_create(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.automember.rule.create``: a rule that fills a host group."""
        from meho_backplane.connectors.freeipa.writes import automember_rule_create_impl

        return await automember_rule_create_impl(self, operator, target, params)

    async def automember_condition_add(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.automember.condition.add``: conditions of a host group's rule."""
        from meho_backplane.connectors.freeipa.writes import automember_condition_add_impl

        return await automember_condition_add_impl(self, operator, target, params)

    async def host_create(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.host.create``: a new host; its one-time password goes to Vault."""
        from meho_backplane.connectors.freeipa.host_create import host_create_impl

        return await host_create_impl(self, operator, target, params)

    async def host_delete(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.host.delete``: delete one host."""
        from meho_backplane.connectors.freeipa.writes import host_delete_impl

        return await host_delete_impl(self, operator, target, params)

    async def hostgroup_delete(
        self, operator: Operator, target: FreeipaTargetLike, params: dict[str, Any]
    ) -> dict[str, Any]:
        """``freeipa.hostgroup.delete``: delete one host group."""
        from meho_backplane.connectors.freeipa.writes import hostgroup_delete_impl

        return await hostgroup_delete_impl(self, operator, target, params)

    async def aclose(self) -> None:
        """Forget every cached session, then close the HTTP clients."""
        self._sessions.clear()
        self._session_locks.clear()
        self._readers.clear()
        await super().aclose()
