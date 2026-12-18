# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Abstract SSH-transport connector with asyncssh plumbing.

Every SSH-based connector (bind9, pfsense, Holodeck, etc.) inherits
:class:`SshConnector` and overrides ``fingerprint``, ``probe``, and
``execute``. Auth is centralised — vendor connectors do not override
``_auth_config`` (pfSense narrows it to key-only, but the Vault
resolution itself stays here).

**Credential resolution.** ``target.secret_ref`` is a Vault KV-v2 path
**string** (``Target.secret_ref`` is ``str | None``; the DB column is
``Text``) — *not* an embedded credential dict (the bind9 anti-shape;
see :mod:`meho_backplane.connectors._shared.vault_creds`). ``_auth_config``
resolves the path to the secret's data dict via
:func:`~meho_backplane.connectors._shared.vault_creds.load_vault_secret_data`
under the request operator's identity — the same operator-context read
every REST connector loader performs. ``load_vault_secret_data`` (not
``load_basic_credentials``) because the SSH auth contract is
*either/or*: a key-only secret legitimately has no ``password`` and a
password-only secret no ``ssh_private_key``, while the named-fields
loader requires every requested field to be present. Operator-less
callers (readiness probe, ``probe()``) fall back to
:func:`~meho_backplane.connectors._shared.system_operator.synthesise_system_operator`,
whose placeholder JWT the live Vault JWT/OIDC auth method rejects —
system-initiated calls cannot read per-target vendor credentials
(fail-closed carve-out).

**Auth flavours.** From the resolved secret data dict:

* **Key auth (preferred):** the secret carries a ``ssh_private_key``
  field (PEM-encoded text) plus ``username``; the key is parsed via
  ``asyncssh.import_private_key`` and passed as ``client_keys``. When
  ``ssh_private_key`` is absent, a ``private_key`` field is used instead
  (#3711), so a secret written by an automation pack under that name works
  with no ``secret_field_map`` on the target.
* **Password auth (fallback):** the secret carries ``username`` and
  ``password``; used when ``ssh_private_key`` is absent.
* **Missing credentials:** raises :exc:`ValueError` immediately so callers
  fail fast rather than hitting an opaque asyncssh auth error.

**Connection pool, one login per caller and target.** Each
:class:`SshConnector` instance keeps a pool of live
``asyncssh.SSHClientConnection`` objects keyed on
:func:`_pool_key`: the tenant-unique target key, the target's secret
reference, the kind of login
(:func:`_pool_login_kind`: a person or machine login, a call without a
token, the check runner, or the system caller for ``operator=None``),
the caller's ``operator.sub``, and the time the target's connection
settings last changed (:func:`_change_stamp`). So every caller logs in
once, after their own Vault read of the target's secret, and reuses only
the connection they opened with the target values they were given.
Callers of different kinds never share one login, also when they carry
the same ``sub``: the check runner runs a Sensor under its
creator's ``sub`` with the runner's own token and Vault role, and a
runbook verification runs under the assigned person's ``sub`` with no
token at all, so its Vault read is refused and it must not find that
person's open connection. A connection is reused until closed or idle
past ``_POOL_TTL_S`` (default 5 min); every connect closes the
connections of other keys idle that long, unless a command still runs on
them, so a caller who never comes back leaves no open session. A per-key
lock, forgotten when no call uses it,
lets concurrent requests to distinct keys proceed in parallel; only
requests for the *same* caller and target serialize during the SSH
handshake. SSH key exchange is expensive — pooling matters more here than
for HTTP. :meth:`SshConnector.invalidate_credentials` drops every
connection of a target, whoever opened it.

**Host key checking (fail-closed).** The Vault secret at ``secret_ref`` is
the key store the v0.2 deferral was waiting on, so host-key verification
is now enforced by default. Two optional fields on the resolved secret
drive it:

* ``known_hosts`` — one or more OpenSSH ``known_hosts``-format lines
  pinning the target's host key(s) (``<host-pattern> <keytype>
  <base64>``). When present it is parsed via
  ``asyncssh.import_known_hosts`` and passed to ``asyncssh.connect``;
  an unexpected or unknown host key then raises
  :exc:`asyncssh.HostKeyNotVerifiable` during key exchange, **before**
  any password or private key is offered to the peer.
* ``known_hosts_insecure`` — a truthy escape hatch that restores the
  old ``known_hosts=None`` (no verification) behaviour for a single
  target, logging a loud ``ssh_host_key_check_disabled`` warning on
  every connect. Mirrors the ``meho admin keycloak
  --insecure-skip-tls-verify`` opt-in and the target-level
  ``verify_tls=false`` posture: opt-in, per-target, never the default.

A secret carrying neither field fails closed:
:exc:`SshHostKeyUnpinnedError` is raised before the connection opens,
so an unpinned target can never disclose a password to an impostor
host by default. The host-key material is threaded through
``_auth_config``'s return dict alongside the auth kwargs (subclasses
that override ``_auth_config`` MUST include a ``known_hosts`` entry).

**Timeouts.** ``_run_command`` wraps :func:`run_capped` in
``asyncio.wait_for``; expiry raises :exc:`asyncio.TimeoutError`.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Final

import asyncssh
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.principal_block import raise_if_send_refused
from meho_backplane.auth.secret_read_as import (
    KEPT_LOGIN_READER_UNKNOWN,
    current_secret_read_as,
    record_secret_read_as,
)
from meho_backplane.connectors._shared.cache_key import target_cache_key, target_secret_cache_key
from meho_backplane.connectors._shared.dial_guard import connect_checked
from meho_backplane.connectors._shared.fingerprint import (
    failure_reason,
    redact_fingerprint_error,
    unreachable_fingerprint,
)
from meho_backplane.connectors._shared.system_operator import (
    SYSTEM_OPERATOR_SUB,
    is_system_operator,
    synthesise_system_operator,
)
from meho_backplane.connectors._shared.vault_creds import (
    OperatorTokenRequiredError,
    load_vault_secret_data,
    strip_credential_value,
)
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.schemas import FingerprintResult, ProbeFailureReason
from meho_backplane.flight_recorder import typed as flight_recorder_typed

logger = structlog.get_logger()

# Forward declaration — replaced with `from meho_backplane.targets import Target`
# once G0.3 lands the Target model.
type Target = Any

_POOL_TTL_S: float = 300.0  # 5-minute idle eviction window

type PoolKey = tuple[str, str, str, str, str, str]


def _pool_login_kind(operator: Operator | None) -> str:
    """Return the kind of caller the pool files a connection under.

    Each kind logs in to Vault in its own way, so each gets its own slot
    even for the same ``sub``: ``operator=None`` is the system caller,
    whose Vault read fails closed on a live Vault; an operator with an
    empty ``raw_jwt`` (a runbook verification runs under the assigned
    person's ``sub`` this way) has no token, so Vault refuses its read;
    the check runner (``check_runner_dispatch``) uses its own token and
    role but runs a Sensor under its creator's ``sub``; everything else
    is a person or machine login reading with its own token.
    """
    if operator is None:
        return "system"
    if not operator.raw_jwt:
        return "no-token"
    if operator.check_runner_dispatch:
        return "check-runner"
    return "operator"


def _change_stamp(target: Target) -> str:
    """Return the time *target*'s connection settings last changed, as text.

    ``connection_changed_at``, else ``updated_at``, else ``""``. The time is
    written in UTC with microseconds, so two stamps sort as their times do,
    and ``""`` sorts before every time.
    """
    for attr in ("connection_changed_at", "updated_at"):
        value = getattr(target, attr, None)
        if isinstance(value, datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=UTC)
            return value.astimezone(UTC).isoformat(timespec="microseconds")
    return ""


def _pool_key(target: Target, operator: Operator | None) -> PoolKey:
    """Return the pool key of *target* and the caller.

    The key is ``(tenant_id, id, secret_ref, caller kind, sub, change time)``.
    The first three parts are :func:`target_secret_cache_key`. The login kind
    (:func:`_pool_login_kind`) and the ``sub`` name the caller, so two callers
    to one target hold two logins, each opened after their own Vault read.
    The change time (:func:`_change_stamp`) moves on every change of how MEHO
    reaches or logs in to the target, so a call uses only a connection
    opened with the target values it was given.
    """
    sub = operator.sub if operator is not None else SYSTEM_OPERATOR_SUB
    return (
        *target_secret_cache_key(target),
        _pool_login_kind(operator),
        sub,
        _change_stamp(target),
    )


class SshHostKeyUnpinnedError(ValueError):
    """A target's Vault secret configures no host-key trust and no opt-out.

    Raised (fail-closed) by :func:`_known_hosts_from_secret` before a
    connection is opened when the resolved secret carries neither a
    ``known_hosts`` pin nor a truthy ``known_hosts_insecure`` escape
    hatch. Without a pin, host-key verification cannot be performed, and
    connecting anyway would let an impostor host collect a password (or
    supply forged command output on a key-only session) — the F08
    finding this guard closes. Subclasses :exc:`ValueError` so the
    G0.6 dispatcher shim maps it to a ``connector_error`` result, the
    same class the missing-credentials guard in :meth:`SshConnector._auth_config`
    already uses.
    """

    def __init__(self, target_name: str) -> None:
        super().__init__(
            f"target '{target_name}': host-key verification is unconfigured. "
            "Add a `known_hosts` pin (OpenSSH known_hosts lines for the target's "
            "host key) to the target's Vault secret, or set "
            "`known_hosts_insecure: true` to opt out of verification for this "
            "target (logged loudly on every connect)."
        )


def _secret_flag_is_true(value: object) -> bool:
    """Interpret a Vault secret field as a boolean opt-in flag.

    A KV-v2 field can round-trip as a native ``bool`` (JSON write) or as
    a string (``vault kv put k=true``), so both shapes are honoured;
    everything else is falsey.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return False


def _known_hosts_from_secret(
    target_name: str, secret: dict[str, Any]
) -> asyncssh.SSHKnownHosts | None:
    """Resolve the ``asyncssh.connect(known_hosts=...)`` value for a secret.

    Returns a parsed :class:`asyncssh.SSHKnownHosts` when the secret pins
    ``known_hosts`` (enforced: an unexpected key raises
    :exc:`asyncssh.HostKeyNotVerifiable` before auth), or ``None`` when
    the secret sets a truthy ``known_hosts_insecure`` escape hatch
    (verification disabled, warned). A secret with neither fails closed
    via :exc:`SshHostKeyUnpinnedError`. A pin always wins over the
    escape hatch when both are set — the secure reading of contradictory
    config.
    """
    pin_raw = secret.get("known_hosts")
    if pin_raw:
        pin = strip_credential_value(pin_raw)
        if pin:
            return asyncssh.import_known_hosts(pin)
    if _secret_flag_is_true(secret.get("known_hosts_insecure")):
        logger.warning("ssh_host_key_check_disabled", target=target_name)
        return None
    raise SshHostKeyUnpinnedError(target_name)


def _ssh_output(result: Any) -> str | None:
    """Combine an ``SSHCompletedProcess``'s stdout + stderr, never raising (F7).

    The value is handed to the flight recorder's redaction engine as plain
    text and dropped fail-closed there; this helper only assembles it and
    must not propagate any attribute-access fault into the dispatch path.
    """
    try:
        chunks: list[str] = []
        for attr in ("stdout", "stderr"):
            value = getattr(result, attr, None)
            if value:
                chunks.append(value if isinstance(value, str) else str(value))
        return "\n".join(chunks) if chunks else None
    except Exception:
        return None


def _record_ssh_span(
    start: flight_recorder_typed.TypedSpanStart | None,
    *,
    cmd: str,
    result: Any,
) -> None:
    """Record one SSH command as a ``typed`` span, best-effort (F7).

    Extracts the exit status + output *inside* this guarded function so the
    call site never touches an attribute that could raise into the dispatch
    (the same discipline the vendor-call seam uses). ``record_typed_call``
    passes the command + output through the fail-closed redaction engine.
    """
    if start is None:
        return
    try:
        exit_status = getattr(result, "exit_status", None)
        flight_recorder_typed.record_typed_call(
            start,
            kind="typed",
            status=str(exit_status) if exit_status is not None else "ok",
            request_body=cmd,
            response_body=_ssh_output(result),
            request_content_type="text/plain",
            response_content_type="text/plain",
            extra={"transport": "ssh", "exit_status": exit_status},
        )
    except Exception:
        logger.warning("flight_recorder_ssh_span_failed", exc_info=True)


#: Cap on the bytes of stdout plus stderr one SSH command may return. The
#: output is read in chunks against this budget, and the command is cut
#: off the moment the budget is crossed, so the memory held for one
#: command's output never goes much past the cap. A command that crosses
#: it fails with :class:`SshOutputTooLargeError` before any output is
#: decoded, recorded or handed to the connector.
_MAX_OUTPUT_BYTES: Final[int] = 16 * 1024 * 1024

#: Size of one read from an SSH output stream.
_OUTPUT_READ_CHUNK: Final[int] = 64 * 1024


class SshOutputTooLargeError(RuntimeError):
    """A command's output crossed :data:`_MAX_OUTPUT_BYTES`."""

    def __init__(self, target_name: str) -> None:
        super().__init__(
            f"ssh command output on {target_name!r} is above the {_MAX_OUTPUT_BYTES}-byte cap"
        )


async def run_capped(
    conn: asyncssh.SSHClientConnection,
    cmd: str,
    *,
    target_name: str,
    stdin: str | None = None,
    max_bytes: int | None = None,
) -> asyncssh.SSHCompletedProcess:
    """Run *cmd* on *conn* and collect its output, stopping at the byte cap.

    The one way to run a command on a pooled connection: every caller
    goes through here so no command can hand back an unbounded output.
    Both streams are read as bytes, in chunks, against one shared budget
    (*max_bytes*, :data:`_MAX_OUTPUT_BYTES` by default). The reads run
    side by side so a command that fills one stream while the other is
    quiet never stalls on the channel window. Crossing the budget closes
    the channel, which ends the remote command, and raises
    :class:`SshOutputTooLargeError`; the output is decoded only after
    both streams ended under the cap. *stdin*, when set, is written to
    the command's standard input followed by end-of-file.

    Right before the command goes out, the login of the running call is
    checked (:func:`raise_if_send_refused`). Every SSH command passes
    here, also the sudo helpers that run a command on their own.
    """
    await raise_if_send_refused()
    cap = _MAX_OUTPUT_BYTES if max_bytes is None else max_bytes
    total = 0

    async def drain(stream: asyncssh.SSHReader[bytes]) -> bytes:
        nonlocal total
        chunks: list[bytes] = []
        while chunk := await stream.read(_OUTPUT_READ_CHUNK):
            total += len(chunk)
            if total > cap:
                logger.warning("ssh_command_output_too_large", target=target_name, max_bytes=cap)
                raise SshOutputTooLargeError(target_name)
            chunks.append(chunk)
        return b"".join(chunks)

    # The streams are opened without an encoding so the cap counts bytes;
    # asyncssh then wants the stdin value as bytes too.
    stdin_bytes = None if stdin is None else stdin.encode("utf-8")
    async with conn.create_process(cmd, input=stdin_bytes, encoding=None) as process:
        try:
            async with asyncio.TaskGroup() as group:
                stdout_task = group.create_task(drain(process.stdout))
                stderr_task = group.create_task(drain(process.stderr))
        except ExceptionGroup as failures:
            # The group holds the read that failed first; the task group
            # cancelled the other read. Callers expect the plain error.
            raise failures.exceptions[0] from None
        await process.wait_closed()
    return asyncssh.SSHCompletedProcess(
        process.env,
        process.command,
        process.subsystem,
        process.exit_status,
        process.exit_signal,
        process.returncode,
        stdout_task.result().decode("utf-8"),
        stderr_task.result().decode("utf-8"),
    )


class SshTargetChangedError(RuntimeError):
    """The target changed while MEHO was logging in to it (#3879).

    The login was started with the target's old values, or the pool already
    keeps a connection opened with newer values. Its result is not kept, so
    the next call logs in with the new values.
    """

    def __init__(self, target_name: str) -> None:
        super().__init__(
            f"target {target_name!r} changed while MEHO was logging in to it; "
            "the login was dropped. Retry the call."
        )


class ConnectorUnreachableError(RuntimeError):
    """An ``about``-style op ran against an unreachable target.

    Raised by :meth:`SshConnector._assert_reachable` when a connector's
    :meth:`fingerprint` returned ``reachable=False`` (connection drop,
    auth failure, command failure mid-fingerprint). The G0.6 dispatcher
    shim (``execute``) catches every handler exception and maps it to a
    ``connector_error`` :class:`~meho_backplane.connectors.schemas.OperationResult`
    (``status="error"``). Raising here is what stops an unreachable
    target from being reported as a successful (``status="ok"``)
    operation carrying a dict of empty/None identity fields — the
    failure mode #986 fixes.
    """


class ConnectorLoginRequiredError(RuntimeError):
    """An ``about``-style op ran with no login of a person.

    Raised by :meth:`SshConnector._assert_reachable` when the call carried
    no token, so MEHO could not read the target's secret. The target may
    well be reachable. The fix is to give the caller a login (for a
    Sensor: a login for the check runner), not to look at the network.
    The dispatcher shows ``remediation`` to the caller.
    """

    remediation = (
        "The call has no login. Give the caller a login. For a Sensor, give "
        "the check runner a login (the check-runner client id and secret)."
    )


_NO_LOGIN_KEY: Final = "no_login"


def _ssh_failure_reason(exc: BaseException) -> ProbeFailureReason:
    """The reason of an SSH failure: a login the server refused is ``auth_failed``."""
    return failure_reason(exc, login_refused=isinstance(exc, asyncssh.PermissionDenied))


def fingerprint_error_extras(exc: BaseException) -> dict[str, Any]:
    """The ``extras`` of an SSH connector's failed fingerprint, with no ``reason`` field.

    Kept for a connector package built against an older MEHO. New code uses
    :func:`ssh_unreachable_fingerprint`, which also sets ``reason``. The
    error is the class name and the reason, never the text of the error.
    """
    extras: dict[str, Any] = {"error": redact_fingerprint_error(exc, _ssh_failure_reason(exc))}
    if isinstance(exc, OperatorTokenRequiredError):
        extras[_NO_LOGIN_KEY] = True
    return extras


def ssh_unreachable_fingerprint(
    exc: BaseException,
    *,
    vendor: str,
    product: str,
    probe_method: str,
    probed_at: datetime,
) -> FingerprintResult:
    """The ``reachable=False`` result of an SSH connector's failed fingerprint.

    Sets the reason from the class of *exc* (:func:`failure_reason`): a
    login the server refused (:exc:`asyncssh.PermissionDenied`) is
    ``auth_failed``. The stored error is the class name and the reason, never
    the text of the error. Also marks the failure when the cause is a call
    with no login, so :meth:`SshConnector._assert_reachable` can say so.
    """
    return unreachable_fingerprint(
        exc,
        vendor=vendor,
        product=product,
        probe_method=probe_method,
        probed_at=probed_at,
        reason=_ssh_failure_reason(exc),
        extras={_NO_LOGIN_KEY: True} if isinstance(exc, OperatorTokenRequiredError) else None,
    )


async def _dial(
    target: Target,
    auth_kwargs: dict[str, Any],
    still_current: Callable[[], bool] | None = None,
) -> asyncssh.SSHClientConnection:
    """Check the target address and open the SSH connection to a checked IP.

    Only checked IP addresses are dialed, the next one when a connection
    attempt fails
    (:func:`~meho_backplane.connectors._shared.dial_guard.connect_checked`).
    When the dialed IP differs from the target's host name, the host key is
    still matched against the name (``host_key_alias``). When
    *still_current* is given, it is asked right before each connection
    attempt; when it says no, no attempt starts and
    :class:`SshTargetChangedError` is raised.
    """

    port = target.port or 22

    async def _open(address: str) -> asyncssh.SSHClientConnection:
        if still_current is not None and not still_current():
            logger.info("ssh_login_dropped_target_changed", target=target.name)
            raise SshTargetChangedError(target.name)
        alias_kwargs: dict[str, Any] = (
            {"host_key_alias": target.host} if address != target.host else {}
        )
        return await asyncssh.connect(
            address,
            port=port,
            username=auth_kwargs["username"],
            client_keys=auth_kwargs.get("client_keys"),
            password=auth_kwargs.get("password"),
            known_hosts=auth_kwargs["known_hosts"],
            **alias_kwargs,
        )

    return await connect_checked(target.host, _open, port=port)


class SshConnector(Connector):
    """Abstract SSH-transport connector.

    Subclasses MUST override ``fingerprint``, ``probe``, and ``execute``.
    Auth plumbing and connection pooling are provided here.
    """

    def __init__(self) -> None:
        # Maps the pool key ``(tenant_id, id, secret_ref, caller kind, sub, change time)``
        # (``_pool_key``) → (SSHClientConnection, last_used monotonic
        # timestamp). The tenant-unique ``(tenant_id, id)`` part keeps two
        # tenants' same-named targets apart (evoila/meho#1682). The caller
        # part keeps one login per caller: a connection is handed back only
        # to the caller whose own Vault read opened it. The change time
        # keeps a connection to the target values it was opened with; a kept
        # connection with a newer change time closes the older ones.
        self._connections: dict[PoolKey, tuple[asyncssh.SSHClientConnection, float]] = {}
        # Per pool key: the login id that the Vault read before the connection
        # was opened noted (``secret_read_as``). A reuse notes it again for the
        # audit row of the call that uses the connection.
        self._read_as: dict[PoolKey, str | None] = {}
        # Short-lived lock protecting only _connections and _connect_locks dicts.
        self._pool_lock = asyncio.Lock()
        # Per-key connect locks — SSH handshakes for distinct callers or
        # targets run in parallel. Keyed on the same tuple as the pool.
        self._connect_locks: dict[PoolKey, asyncio.Lock] = {}
        # Per pool key: how many calls hold or wait on its connect lock. The
        # last one to leave forgets the lock, so the lock map does not grow
        # with every caller that ever logged in.
        self._connect_lock_users: dict[PoolKey, int] = {}
        # Per connection: how many ``_run_command`` calls run on it right
        # now. The idle sweep leaves such a connection alone.
        self._in_use: dict[asyncssh.SSHClientConnection, int] = {}
        # Per-target drop counter (#3879), keyed on ``target_cache_key`` so
        # one drop covers every caller's login to the target.
        # ``invalidate_credentials`` raises it; ``_connect`` reads it on
        # entry, checks it again once it holds the connect lock, and keeps
        # the new connection only when it is still unchanged after the
        # handshake. So a call that was started with the old target values
        # never puts a login in the pool, whether it was waiting for the
        # lock or already logging in during the drop.
        self._pool_generations: dict[tuple[str, str], int] = {}
        # Per target: the newest change time (:func:`_change_stamp`) of a
        # connection this pool kept. ``invalidate_credentials`` does not clear
        # it, so a call with older values does not log in, also after the
        # newer connection was dropped.
        self._newest_change: dict[tuple[str, str], str] = {}

    async def _resolve_secret(self, target: Target, operator: Operator | None) -> dict[str, Any]:
        """Resolve ``target.secret_ref`` (a Vault KV-v2 path string) to the secret dict.

        The single Vault seam for the SSH family — auth
        (:meth:`_auth_config`) and any per-op credential need (the bind9
        sudo password) resolve through here so tests and callers have one
        place to stub. ``operator=None`` (readiness probe, ``probe()``)
        falls back to the synthesised system operator, whose placeholder
        JWT the live Vault JWT/OIDC auth method rejects — preserving the
        "system-initiated calls cannot read per-target vendor
        credentials" carve-out.

        Raises
        ------
        meho_backplane.connectors._shared.vault_creds.VaultCredentialsReadError
            Read-phase failure: unset ``secret_ref``, API-path-shaped
            ``secret_ref``, empty operator JWT, malformed KV-v2 payload.
        meho_backplane.auth.vault.VaultClientError
            Login-phase failure (Vault unreachable, role/JWT denied —
            including the synthesised system operator's placeholder JWT).
        """
        resolved = operator if operator is not None else synthesise_system_operator()
        return await load_vault_secret_data(target, resolved)

    async def _auth_config(
        self, target: Target, operator: Operator | None = None
    ) -> dict[str, Any]:
        """Resolve ``target.secret_ref`` from Vault and derive connect kwargs.

        Returns ``{username, known_hosts, client_keys=[key]}`` for key
        auth, or ``{username, known_hosts, password}`` for password auth.
        ``known_hosts`` is the fail-closed host-key trust value resolved
        by :func:`_known_hosts_from_secret` (a parsed
        :class:`asyncssh.SSHKnownHosts` pin, or ``None`` for the audited
        per-target opt-out); it is threaded here so :meth:`_connect`
        never has to re-read the secret. Raises :exc:`ValueError` when
        the resolved secret carries none of ``ssh_private_key``,
        ``private_key`` or ``password``, and :exc:`SshHostKeyUnpinnedError` when it pins no
        host key and sets no opt-out; Vault resolution failures propagate
        per :meth:`_resolve_secret`'s two-phase error contract.
        """
        secret = await self._resolve_secret(target, operator)
        username: str = strip_credential_value(secret.get("username", "root"))
        known_hosts = _known_hosts_from_secret(target.name, secret)
        # #3711: ``private_key`` is an alias used only when ``ssh_private_key``
        # is absent.
        private_key_raw = secret.get("ssh_private_key") or secret.get("private_key")
        if private_key_raw:
            key = asyncssh.import_private_key(strip_credential_value(private_key_raw))
            return {"username": username, "known_hosts": known_hosts, "client_keys": [key]}
        password_raw = secret.get("password")
        if password_raw:
            return {
                "username": username,
                "known_hosts": known_hosts,
                "password": strip_credential_value(password_raw),
            }
        raise ValueError(
            f"target '{target.name}': the Vault secret at secret_ref must include "
            "ssh_private_key or password (private_key is accepted in place of "
            "ssh_private_key)"
        )

    async def _connect(
        self, target: Target, operator: Operator | None = None
    ) -> asyncssh.SSHClientConnection:
        """Return a live SSH connection for *target*, opened by this caller.

        The pool is keyed on the caller too (:func:`_pool_key`), so a hit
        is always a connection the same caller opened after their own
        Vault read. Fast path (no lock): returns the cached connection when
        it is open and within the idle TTL. Slow path: acquires the per-key
        connect lock, evicts stale/closed entries, and opens a fresh
        connection. Every call first closes the other keys' connections that
        are idle past the TTL (:meth:`_close_idle_entries`).
        """
        target_key = target_cache_key(target)
        cache_key = _pool_key(target, operator)
        await self._close_idle_entries(cache_key)
        # Read the drop counter first (#3879). A call that waits for the
        # connect lock keeps the target values it was given. When a drop
        # runs while it waits, those values are old, and the call must not
        # log in with them after it gets the lock.
        generation = self._pool_generations.get(target_key, 0)
        # Fast path: check without acquiring any lock.
        entry = self._connections.get(cache_key)
        if entry is not None:
            conn, last_used = entry
            now = time.monotonic()
            if not conn.is_closed() and (now - last_used) <= _POOL_TTL_S:
                return self._reuse(cache_key, conn, operator)

        # Get or create the per-key connect lock and count this call as its
        # user. The lock is forgotten when its last user leaves, so the map
        # holds only the keys a call is logging in or waiting on right now.
        async with self._pool_lock:
            t_lock = self._connect_locks.setdefault(cache_key, asyncio.Lock())
            self._connect_lock_users[cache_key] = self._connect_lock_users.get(cache_key, 0) + 1

        try:
            async with t_lock:
                # Double-check under per-target lock.
                now = time.monotonic()
                entry = self._connections.get(cache_key)
                if entry is not None:
                    conn, last_used = entry
                    if not conn.is_closed() and (now - last_used) <= _POOL_TTL_S:
                        return self._reuse(cache_key, conn, operator)
                    # Evict closed or idle-expired entry. It leaves the pool
                    # before the wait, so a drop that runs meanwhile finds it gone.
                    async with self._pool_lock:
                        self._connections.pop(cache_key, None)
                        self._read_as.pop(cache_key, None)
                    if not conn.is_closed():
                        conn.close()
                        await conn.wait_closed()

                if self._values_are_old(cache_key, generation):
                    # The target changed while this call waited for the lock, or
                    # a call with newer values already keeps a connection. The
                    # values this call was given are old; it must not log in.
                    logger.info("ssh_login_dropped_target_changed", target=target.name)
                    raise SshTargetChangedError(target.name)
                auth_kwargs = await self._auth_config(target, operator)
                # ``known_hosts`` is fail-closed: the base ``_auth_config`` (and
                # every subclass override) resolves it via
                # ``_known_hosts_from_secret``. A missing key here means a
                # subclass override forgot to thread it — refuse rather than
                # silently disable verification.
                if "known_hosts" not in auth_kwargs:
                    raise SshHostKeyUnpinnedError(getattr(target, "name", "?"))
                if self._values_are_old(cache_key, generation):
                    # The target changed while this call read the secret.
                    logger.info("ssh_login_dropped_target_changed", target=target.name)
                    raise SshTargetChangedError(target.name)

                conn = await _dial(
                    target, auth_kwargs, lambda: not self._values_are_old(cache_key, generation)
                )
                if self._values_are_old(cache_key, generation):
                    # The target was changed while this login ran: the secret
                    # read above, and maybe the host, are the old ones. Keeping
                    # the connection would serve later calls with the old login.
                    conn.close()
                    await conn.wait_closed()
                    logger.info("ssh_login_dropped_target_changed", target=target.name)
                    raise SshTargetChangedError(target.name)
                self._connections[cache_key] = (conn, time.monotonic())
                self._read_as[cache_key] = current_secret_read_as()
                self._newest_change[target_key] = max(
                    self._newest_change.get(target_key, ""), cache_key[5]
                )
                await self._close_older_entries(cache_key)
                logger.info("ssh_connected", target=target.name, host=target.host)
                return conn
        finally:
            users = self._connect_lock_users.pop(cache_key, 1) - 1
            if users:
                self._connect_lock_users[cache_key] = users
            else:
                self._connect_locks.pop(cache_key, None)

    def _values_are_old(self, cache_key: PoolKey, generation: int) -> bool:
        """Say whether the target values a call was given are out of date.

        True when a drop ran since the call read *generation*, or when the
        pool kept a connection of the same target (any caller) with a newer
        change time than *cache_key*, also one that was dropped since.
        """
        target_key = (cache_key[0], cache_key[1])
        if self._pool_generations.get(target_key, 0) != generation:
            return True
        return self._newest_change.get(target_key, "") > cache_key[5]

    async def _close_idle_entries(self, cache_key: PoolKey) -> None:
        """Close and drop the connections of other keys idle past ``_POOL_TTL_S``.

        Such a connection is never handed out again (the same rule
        :meth:`_connect` applies to its own key), but without this sweep it
        stays open until its own caller comes back, which may be never.
        *cache_key* is left to the calling :meth:`_connect`, and so is a
        connection a :meth:`_run_command` still runs on. A close error is
        logged, not raised: the call uses another connection.
        """
        now = time.monotonic()
        async with self._pool_lock:
            idle = [
                key
                for key, (_, last_used) in self._connections.items()
                if key != cache_key
                and not self._in_use.get(self._connections[key][0])
                and now - last_used > _POOL_TTL_S
            ]
            dropped = [self._connections.pop(key)[0] for key in idle]
            for key in idle:
                self._read_as.pop(key, None)
        for conn in dropped:
            try:
                if not conn.is_closed():
                    conn.close()
                    await conn.wait_closed()
            except Exception as exc:
                logger.warning("ssh_idle_connection_close_failed", error_type=type(exc).__name__)

    async def _close_older_entries(self, cache_key: PoolKey) -> None:
        """Close and drop every connection of the same target with an older change time.

        Any caller's connection counts. Those connections were opened with
        target values that are out of date, and no call uses their keys.
        """
        async with self._pool_lock:
            older = [
                key
                for key in self._connections
                if key[:2] == cache_key[:2] and key[5] < cache_key[5]
            ]
            dropped = [self._connections.pop(key) for key in older]
            for key in older:
                self._read_as.pop(key, None)
        for conn, _ in dropped:
            if not conn.is_closed():
                conn.close()
                await conn.wait_closed()

    def _reuse(
        self,
        cache_key: PoolKey,
        conn: asyncssh.SSHClientConnection,
        operator: Operator | None,
    ) -> asyncssh.SSHClientConnection:
        """Hand back a pooled connection and note who read its secret.

        The call uses a login MEHO kept open, so the audit row names the login
        that read the secret when the connection was opened, or
        :data:`~meho_backplane.auth.secret_read_as.KEPT_LOGIN_READER_UNKNOWN`
        when that is not known and the call has noted no login. The system
        caller notes nothing.
        """
        self._connections[cache_key] = (conn, time.monotonic())
        if operator is not None and not is_system_operator(operator):
            record_secret_read_as(self._read_as.get(cache_key) or KEPT_LOGIN_READER_UNKNOWN)
        return conn

    async def _run_command(
        self,
        target: Target,
        cmd: str,
        *,
        operator: Operator | None = None,
        timeout: float = 30.0,
        stdin: str | None = None,
    ) -> asyncssh.SSHCompletedProcess:
        """Run *cmd* on *target* via the pooled SSH connection.

        ``operator`` is threaded to :meth:`_connect` → :meth:`_auth_config`
        for the operator-context Vault credential read on a pool miss;
        ``None`` fails closed at Vault per :meth:`_resolve_secret`.
        Raises :exc:`asyncio.TimeoutError` when *timeout* is exceeded.

        ``stdin``, when set, is written to the command's standard input,
        followed by end-of-file. Use it for a value that must not appear on
        the remote command line, such as a password. It is never logged and
        never reaches the flight-recorder span (only *cmd* and the result do).
        """
        conn = await self._connect(target, operator)
        # Count the command as a user of its connection while it runs, so the
        # idle sweep (:meth:`_close_idle_entries`) never closes a connection
        # under a long command (some run for minutes).
        self._in_use[conn] = self._in_use.get(conn, 0) + 1
        try:
            return await self._run_on(conn, target, cmd, timeout, stdin)
        finally:
            users = self._in_use.pop(conn, 1) - 1
            if users:
                self._in_use[conn] = users
            for key, (pooled, _) in list(self._connections.items()):
                if pooled is conn:
                    self._connections[key] = (conn, time.monotonic())

    async def _run_on(
        self,
        conn: asyncssh.SSHClientConnection,
        target: Target,
        cmd: str,
        timeout: float,
        stdin: str | None,
    ) -> asyncssh.SSHCompletedProcess:
        """The body of :meth:`_run_command` on its connection: run, record the span."""
        # Flight-recorder typed span (#3217, F8) -- the shared SSH-transport
        # seam, so every SSH-based typed connector (bind9 / holodeck / pfsense
        # / rke2 / windows_dns) records one span per command with no
        # per-connector edit. ``typed_span_start`` is one contextvar read
        # (``None`` when capture is off, so the seam pays nothing). The
        # command + output are handed to the fail-closed redaction engine as
        # plain text: it cannot prove a free-text shell blob secret-free, so it
        # omits both and degrades the trace to operator-only (F5) -- an SSH
        # command / its output never reaches a span un-redacted.
        _fr_start = flight_recorder_typed.typed_span_start(f"ssh {getattr(target, 'name', '?')}")
        result = await asyncio.wait_for(
            run_capped(conn, cmd, target_name=target.name, stdin=stdin), timeout=timeout
        )
        _record_ssh_span(_fr_start, cmd=cmd, result=result)
        logger.info(
            "ssh_command_executed",
            target=target.name,
            cmd_len=len(cmd),
            exit_code=result.exit_status,
        )
        return result

    def _assert_reachable(self, result: FingerprintResult) -> None:
        """Raise when ``result`` is unreachable.

        Raises :exc:`ConnectorLoginRequiredError` when the cause is a call
        with no login, else :exc:`ConnectorUnreachableError`.

        Shared guard for typed-SSH ``about``-style ops that delegate to
        :meth:`fingerprint`. A subclass ``fingerprint`` that catches a
        mid-call SSH failure returns ``FingerprintResult(reachable=False,
        extras["error"]=...)`` rather than raising; without this check the
        ``about`` op would map those empty/None identity fields into a
        successful (``status="ok"``) :class:`~meho_backplane.connectors.schemas.OperationResult`,
        masking the failure. Calling this immediately after ``fingerprint``
        re-raises the failure as a connector error the dispatcher maps to
        a non-ok result (#986). The stored error (the class name and the
        reason) is included, and for a refused address the address rule's
        own text, so the caller sees the cause. No text of the system is.
        """
        if result.reachable:
            return
        cause = result.extras.get("error")
        if result.refusal:
            cause = f"{cause}: {result.refusal}" if cause else result.refusal
        detail = f": {cause}" if cause else ""
        if result.extras.get(_NO_LOGIN_KEY):
            raise ConnectorLoginRequiredError(
                f"no login: this call carries no person's token, so MEHO cannot read "
                f"the secret of the target{detail}"
            )
        raise ConnectorUnreachableError(
            f"target unreachable for {result.product!r} via {result.probe_method!r}{detail}"
        )

    async def invalidate_credentials(self, target: Target) -> None:
        """Close and drop every pooled connection of *target* (#2396, #3879).

        The pool holds one connection per caller, so a target may have
        several. All of them were opened with the old host and secret, and
        all are dropped, so the next command of each caller opens a new one
        with the current values. Called after a failed login and after a
        target change. A login that is still running is not waited for: the
        drop counter tells :meth:`_connect` to discard its result instead.
        """
        target_key = target_cache_key(target)
        async with self._pool_lock:
            dropped = [
                self._connections.pop(key)
                for key in list(self._connections)
                if key[:2] == target_key
            ]
            for key in [key for key in self._read_as if key[:2] == target_key]:
                del self._read_as[key]
            self._pool_generations[target_key] = self._pool_generations.get(target_key, 0) + 1
        for conn, _ in dropped:
            if not conn.is_closed():
                conn.close()
                await conn.wait_closed()

    async def aclose(self) -> None:
        """Close all pooled connections. Called by lifespan or cleanup."""
        async with self._pool_lock:
            to_close = list(self._connections.values())
            self._connections.clear()
            self._read_as.clear()
            self._connect_locks.clear()
            self._connect_lock_users.clear()
            self._pool_generations.clear()
            self._newest_change.clear()
        for conn, _ in to_close:
            if not conn.is_closed():
                conn.close()
                await conn.wait_closed()
