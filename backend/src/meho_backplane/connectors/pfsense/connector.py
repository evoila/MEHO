# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: connector aggregator module -- the PfSenseConnector class
# (auth/fingerprint/probe/execute) plus one thin bound-method shim per typed op
# and the group when_to_use table the registration walk reads must co-locate with
# the class definition; splitting the shim surface out is a separate refactor.

"""PfSenseConnector -- typed SSH-transport connector for pfSense 2.7.

G3.7-T1 (#844) skeleton -- the second ``SshConnector`` tier-3 child
(after Bind9Connector). This module ships:

* :class:`PfSenseConnector`, subclass of
  :class:`~meho_backplane.connectors.adapters.ssh.SshConnector`,
  carrying the registry-v2 triple ``("pfsense", "2.7", "pfsense-ssh")``.
* :meth:`PfSenseConnector._auth_config` -- overrides the base
  ``SshConnector._auth_config`` to **require** ``ssh_private_key`` and
  **reject** password auth. pfSense's default ``admin`` account over
  SSH with a password opens the console menu (interactive PHP shell)
  and hangs; allowing password fallback would create a deadlock-by-
  default failure mode. The override raises :exc:`ValueError` with a
  message naming the WebGUI break-glass credential when
  ``ssh_private_key`` is absent, rather than silently attempting the
  password path.
* :meth:`PfSenseConnector.fingerprint` -- SSH plus ``cat /etc/version``
  which emits the pfSense version string (e.g.
  ``2.7.2-RELEASE (amd64)\\nbuilt on Fri Jan 12 ...\\nFreeBSD ...``).
  Parses product, version, build, and kernel from the multi-line
  output. Unreachable → ``reachable=False`` + ``extras["error"]``.
* :meth:`PfSenseConnector.probe` -- TCP + SSH handshake +
  ``cat /etc/version`` asserting shell access. A console-menu / hang
  response (no ``/etc/version`` content in stdout) maps to
  ``ok=False`` + ``reason="no_shell_access"``. The check is
  deliberately conservative: if stdout is empty the probe fails rather
  than assuming the target is healthy.
* :meth:`PfSenseConnector.about` -- operator-facing wrapper around
  :meth:`fingerprint` registered as the ``pfsense.about`` typed op.
* :meth:`PfSenseConnector.execute` -- the dispatcher shim (same shape
  as :meth:`Bind9Connector.execute`) that routes a typed ``op_id``
  to its registered handler via the ``endpoint_descriptor`` substrate.

G3.7-T2 (#847) adds 7 read ops (``pfctl``/config.xml reads) via
:mod:`~meho_backplane.connectors.pfsense.ops_read`. Each op has a
bound-method shim on :class:`PfSenseConnector` that delegates to the
pure handler function in that module. The dispatcher shim does not
change. #3954 adds the allow-listed config reads ``pfsense.user.list``
and ``pfsense.route.static.list`` via
:mod:`~meho_backplane.connectors.pfsense.ops_config_reads`. #3937 adds
the governed user writes ``pfsense.user.disable`` / ``pfsense.user.enable``
via :mod:`~meho_backplane.connectors.pfsense.ops_user_write`. #3965 adds
the read ``pfsense.diag.ping`` (a short ping from one of the firewall's own
addresses) via :mod:`~meho_backplane.connectors.pfsense.ops_diag`.
"""

from __future__ import annotations

import asyncio
import re
import time
from datetime import UTC, datetime
from typing import Any

import asyncssh
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.vault import VaultClientError
from meho_backplane.connectors._shared.vault_creds import (
    CredentialsReadError,
    strip_credential_value,
)
from meho_backplane.connectors.adapters.ssh import (
    SshConnector,
    _known_hosts_from_secret,
    ssh_unreachable_fingerprint,
)
from meho_backplane.connectors.adapters.ssh_target_form import (
    SSH_DEFAULT_PORT,
    ssh_known_hosts_field,
)
from meho_backplane.connectors.pfsense.ops import PFSENSE_OPS
from meho_backplane.connectors.schemas import (
    FingerprintResult,
    OperationResult,
    ProbeResult,
    TopologyHints,
)
from meho_backplane.connectors.target_form import CredentialField, CredentialWay

__all__ = ["PfSenseConnector"]

_log = structlog.get_logger(__name__)

# Forward declaration -- replaced with `from meho_backplane.targets import Target`
# in G0.3's Target model rollout. Mirrors the placeholder in the SSH adapter
# and the Bind9Connector sibling.
type Target = Any

# pfSense /etc/version line 1 shape, as a whole line:
#   "2.7.2-RELEASE (amd64)" or "2.7.2-RELEASE"
# The version (digit.digit[.digit] with an optional suffix such as
# ``-RELEASE``), then an optional parenthesised arch token. A line with any
# other text (``2.7.2 is unavailable``) is not a version line.
#: The architecture names of FreeBSD that the line may name in brackets: a
#: closed list. Any other text in brackets (``(update failed)``) means the
#: line is not a version line.
_ARCHITECTURES: tuple[str, ...] = ("amd64", "arm64", "aarch64", "armv7", "i386")
_VERSION_LINE_RE: re.Pattern[str] = re.compile(
    r"(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.+_-]+)?)"
    r"(?:[ \t]+\((" + "|".join(re.escape(arch) for arch in _ARCHITECTURES) + r")\))?"
)

# pfSense /etc/version line 3+ shape:
#   "FreeBSD 14.1-RELEASE-p5 #1 ..."
# The kernel token is the first "FreeBSD <version>" group on any line.
_KERNEL_RE: re.Pattern[str] = re.compile(
    r"^(FreeBSD\s+\S+)",
    re.MULTILINE,
)


def _release_number(version: str | None) -> str | None:
    """Drop the ``-RELEASE`` suffix so the resolver can compare the version.

    The resolver reads the fingerprint version as a PEP 440 version, and
    ``2.7.2-RELEASE`` is not one. The full ``/etc/version`` line stays in
    ``build``.
    """
    if version is None:
        return None
    return version.removesuffix("-RELEASE")


def parse_pfsense_version(content: str) -> dict[str, str | None]:
    """Parse ``/etc/version`` content into version, build, and kernel fields.

    Returns a dict with keys ``version``, ``build``, ``kernel`` --
    all ``str | None``. ``version`` is the pfSense release string
    (e.g. ``"2.7.2-RELEASE"``); ``build`` is the full first line when the
    whole line is a version line (``2.7.2-RELEASE (amd64)``), else ``None``
    and ``version`` is ``None`` too;
    ``kernel`` is the first ``FreeBSD <token>`` fragment found on any
    line (e.g. ``"FreeBSD 14.1-RELEASE-p5"``).

    Examples
    --------

    >>> result = parse_pfsense_version(
    ...     "2.7.2-RELEASE (amd64)\\n"
    ...     "built on Fri Jan 12 18:00:00 UTC 2024\\n"
    ...     "FreeBSD 14.1-RELEASE-p5 #1 releng/14.1"
    ... )
    >>> result["version"]
    '2.7.2-RELEASE'
    >>> result["kernel"]
    'FreeBSD 14.1-RELEASE-p5'

    >>> parse_pfsense_version("")["version"] is None
    True
    """
    if not content.strip():
        return {"version": None, "build": None, "kernel": None}

    lines = content.strip().splitlines()
    first_line = lines[0].strip() if lines else ""

    version: str | None = None
    # The whole first line must be a version line: never another answer.
    m_ver = _VERSION_LINE_RE.fullmatch(first_line)
    if m_ver:
        version = m_ver.group(1)

    build: str | None = first_line if version else None

    kernel: str | None = None
    m_kernel = _KERNEL_RE.search(content)
    if m_kernel:
        kernel = m_kernel.group(1)

    return {"version": version, "build": build, "kernel": kernel}


#: Curated ``when_to_use`` strings per group key, indexed by
#: :meth:`PfSenseConnector.register_operations`. Each entry is the
#: operator-facing prose answering "which group for my question?".
#: Must cover every ``group_key`` declared in :data:`PFSENSE_OPS`.
_WHEN_TO_USE_BY_GROUP: dict[str, str] = {
    "identity": (
        "Use for pfSense firewall identity questions before any "
        "per-operation drill-in: 'which pfSense version is this "
        "target running?'. The single ``pfsense.about`` op returns "
        "vendor / product / version (parsed from ``/etc/version``), "
        "the full build line, and the FreeBSD kernel identifier. "
        "Call this first when the agent needs to confirm the firewall "
        "is reachable over SSH with shell access before issuing "
        "higher-level pfctl or config.xml ops."
    ),
    "firewall": (
        "Use for pfSense firewall operations: reading active filter rules "
        "(``pfsense.firewall.rules``) or the active state table "
        "(``pfsense.firewall.state``), and adding or removing ONE filter rule "
        "(``pfsense.filter.rule.add`` / ``pfsense.filter.rule.delete``). Call "
        "``pfsense.firewall.rules`` when the operator wants to audit the "
        "ruleset; call ``pfsense.firewall.state`` when the operator wants to "
        "inspect active connections. The state table can be large on busy "
        "firewalls. ``pfsense.filter.rule.add`` adds a block / pass / match "
        "rule with a caller-chosen 9-digit ``ridentifier`` (safety_level="
        "dangerous: it waits for a human approval, unless an operator gave a "
        "standing grant for this op); ``pfsense.filter.rule.delete`` removes "
        "it by that id (GOVERNED DESTRUCTIVE delete). Both refuse a change "
        "that could cut the SSH path MEHO uses to manage the firewall."
    ),
    "nat": (
        "Use for pfSense NAT operations: reading the active NAT ruleset "
        "(``pfsense.nat.rules``) or permanently deleting one port-forward "
        "NAT rule (``pfsense.nat.delete``). Call ``pfsense.nat.rules`` to "
        "audit port-forwarding, outbound NAT, or 1:1 NAT rules. Call "
        "``pfsense.nat.delete`` to retire ONE port-forward rule by its "
        "stable tracker id -- a GOVERNED DESTRUCTIVE delete "
        "(safety_level=destructive, mandatory human approval, preview-hash "
        "binding, blast-radius statement); it deletes exactly one rule and "
        "refuses fail-closed on an ambiguous or missing tracker."
    ),
    "alias": (
        "Use for pfSense firewall-alias lifecycle: permanently deleting one "
        "alias (``pfsense.alias.delete``) or trimming ONE member out of a "
        "shared alias without deleting it (``pfsense.alias.member.remove``). "
        "Call ``pfsense.alias.delete`` to retire ONE alias by exact name -- it "
        "refuses fail-closed when the alias is still referenced by any filter "
        "rule, NAT rule, or other alias, naming every referrer. Call "
        "``pfsense.alias.member.remove`` to remove one host / network entry "
        "from an alias shared across environments while keeping the alias and "
        "its other members -- it refuses ``last_member`` so a shared alias is "
        "never emptied into deletion. Both are GOVERNED DESTRUCTIVE ops "
        "(safety_level=destructive, mandatory human approval, preview-hash "
        "binding, blast-radius statement, read-back verify). Read the current "
        "config first with ``pfsense.config.show``."
    ),
    "network": (
        "Use for pfSense network-interface operations: listing all "
        "interfaces (``pfsense.interface.list``) or listing configured "
        "gateways (``pfsense.gateway.list``). Call "
        "``pfsense.interface.list`` when the operator wants IP address, "
        "MAC, MTU, or link-status information. Call "
        "``pfsense.gateway.list`` when the operator wants routing-gateway "
        "configuration from the pfSense config."
    ),
    "config": (
        "Use for pfSense configuration operations: reading the pfSense "
        "configuration with its known secrets removed "
        "(``pfsense.config.show``) or getting a structured version summary "
        "(``pfsense.version``). Call ``pfsense.config.show`` when the "
        "operator needs to inspect the pfSense config.xml; known secret "
        "fields and known secret shapes come back redacted, so the output "
        "is not a restorable backup. Free-text fields (descriptions, notes, "
        "cron or shell commands, custom config text, URLs) can still hold "
        "secrets that someone typed in. So with the shipped policy a call of "
        "``pfsense.config.show`` waits for a person, unless a standing grant "
        "or a run approval that a person gave for this operation covers it. "
        "To check local users or static "
        "routes, do not read the whole file: call ``pfsense.user.list`` or "
        "``pfsense.route.static.list``, which return only a short list of "
        "fields and never read secret fields."
    ),
    "dhcp": (
        "Use for pfSense DHCP lease-state operations: reading the live "
        "DHCPv4 lease table (``pfsense.dhcp.leases``). Call when the "
        "operator wants to know which IPs are currently leased, to whom, "
        "or how close a DHCP pool is to exhaustion before provisioning "
        "more hosts on a segment. Rows carry the client IP, MAC, hostname, "
        "lease start/end, and effective binding state."
    ),
    "routing": (
        "Use for pfSense static routes and routing-plane provisioning and "
        "teardown: listing the static routes (``pfsense.route.static.list``, "
        "a ``safe`` read of network / gateway / descr / disabled; for a CIDR "
        "destination its ``network`` is what the delete op takes), appending "
        "a named gateway (``pfsense.gateway.add``) or a static route "
        "(``pfsense.route.static.add``) to ``config.xml``, or removing "
        "either in a governed teardown -- ``pfsense.route.static.delete`` "
        "(delete one route by canonical network) and ``pfsense.gateway.delete`` "
        "(delete one gateway by name, refused fail-closed while any static "
        "route / gateway group / default-gateway setting / filter rule / "
        "interface binding still uses it). The "
        "``gateway.add`` is ``caution`` and ``route.static.add`` is ``dangerous`` "
        "with approval; both are idempotent (re-adding "
        "an existing gateway name or route network is a reported no-op); the "
        "two teardown ops are GOVERNED DESTRUCTIVE deletes (``destructive``, "
        "mandatory human approval, preview-hash binding, blast-radius "
        "statement, read-back verify). All are surgical (they touch only the "
        "gateway / static-route config, never interfaces). "
        "Read the current state first with ``pfsense.gateway.list`` / "
        "``pfsense.route.static.list``. Both ``add`` ops take an optional "
        "one-line ``descr``. To prove that a new route carries traffic, ping "
        "through it with ``pfsense.diag.ping``."
    ),
    "diagnostics": (
        "Use to check from the firewall itself that traffic passes: "
        "``pfsense.diag.ping`` sends a few pings from one of the firewall's own "
        "addresses (for example its VPN-side address) to a host, and returns "
        "sent, received and loss. Use it after a route or gateway change to "
        "prove that the path works. It changes nothing on the firewall, but it "
        "is ``dangerous`` and a person must approve each call."
    ),
    "openvpn": (
        "Use for OpenVPN sessions on the firewall. ``pfsense.openvpn.clients`` "
        "lists the clients that are connected now, per server, with addresses, "
        "traffic and connect time. ``pfsense.openvpn.log`` reads the OpenVPN log "
        "for one user in a time window and names each event (connect, "
        "disconnect, restart, error). Both are ``safe`` reads that change "
        "nothing. Start with the client list, then read the log for the user."
    ),
    "users": (
        "Use for pfSense local-user questions: which local users exist, "
        "whether an account (for example a VPN user) is disabled, when it "
        "expires, and which groups it is in. ``pfsense.user.list`` is a "
        "``safe`` read that returns only name / descr / scope / disabled / "
        "expires / uid / groups. It never reads secret fields (password "
        "hashes, keys, the IPsec pre-shared key, SSH authorized keys, "
        "certificate data), and a returned value with a known secret shape "
        "is redacted; a secret typed in plain words into ``descr`` can still "
        "show, the same limit as ``pfsense.config.show``. Use it instead of "
        "``pfsense.config.show`` for any question about users. To turn one "
        "user off or on again (for example a VPN user after an event ends), "
        "use ``pfsense.user.disable`` / ``pfsense.user.enable``: they change "
        "only that user's ``disabled`` flag, a second person must approve, "
        "and the built-in admin account is refused."
    ),
    "vpn": (
        "Use to give a person VPN access on a pfSense firewall with OpenVPN "
        "servers that log users in by name and password. Call "
        "``pfsense.openvpn.address.next_free`` first: it finds the lowest tunnel "
        "address that is free on every such server. Then create the user with "
        "``pfsense.openvpn.user.create`` (the password goes to Vault and is never "
        "shown; needs approval) and give the user a fixed address and routes with "
        "``pfsense.openvpn.csc.sync`` (run it with ``compare_only`` first; "
        "a ``compare_only`` call also waits for approval). "
        "``pfsense.openvpn.rule.sync`` adds the tagged pass rules each user needs "
        "(needs approval; also has ``compare_only``, which waits for approval too). "
        "``pfsense.openvpn.user.delete`` removes a VPN user and its overrides "
        "(needs approval; refused while the user is connected unless ``force``)."
    ),
}


class PfSenseConnector(SshConnector):
    """pfSense connector built on the :class:`SshConnector` adapter.

    Registry v2 triple: ``("pfsense", "2.7", "pfsense-ssh")``. The
    ``2.7`` label is kept so the connector id does not change. The
    declared range ``>=2.7,<2.10`` covers pfSense CE 2.7.x to 2.9.x. A
    future ``("pfsense", "3.0", ...)`` entry can ship alongside without
    disturbing these targets.

    **Auth: key-only.** The base :class:`SshConnector` supports a
    password fallback; this override removes it. pfSense's ``admin``
    user connected via SSH with a password opens the pfSense console
    menu (an interactive PHP shell) rather than a standard shell,
    causing any ``conn.run()`` command to hang indefinitely. The
    connector requires ``ssh_private_key`` in ``target.secret_ref``
    and raises :exc:`ValueError` with an actionable message when the
    key is absent. The ``password`` field in the Vault secret is the
    WebGUI break-glass credential and must not be used for SSH auth.
    """

    product = "pfsense"
    version = "2.7"
    impl_id = "pfsense-ssh"
    supported_version_range = ">=2.7,<2.10"
    default_port = SSH_DEFAULT_PORT
    target_fields = ()
    # Key login only: ``_auth_config`` below refuses a password for SSH.
    credential_ways = (
        CredentialWay(
            key="key",
            label="SSH key",
            fields=(
                CredentialField(
                    name="username",
                    label="User name",
                    help="The user to log in as. MEHO uses admin when you leave it out.",
                    required=False,
                    hidden=False,
                ),
                CredentialField(
                    name="ssh_private_key",
                    label="Private key",
                    help=(
                        "The private key of the user, as text. "
                        "pfSense does not take a password for SSH."
                    ),
                    multiline=True,
                ),
                ssh_known_hosts_field(),
            ),
        ),
    )
    # pfsense.version answers a failed read as a normal result; user.list
    # fails the call when config.xml cannot be read.
    test_operation = "pfsense.user.list"

    def __init__(self) -> None:
        super().__init__()
        # One lock per pfSense appliance, held by every op that edits
        # config.xml (see ``ops_write.serialized_config_write``, #3544).
        self._config_write_locks: dict[str, asyncio.Lock] = {}

    def config_write_lock(self, target: Target) -> asyncio.Lock:
        """Return the lock that serializes config.xml edits on *target*'s appliance.

        Keyed on the SSH host, not the target row: two targets that point at
        the same pfSense must still share one lock. The dict is only read and
        written between ``await`` points, so it needs no lock of its own.
        """
        key = str(getattr(target, "host", None) or "").lower()
        lock = self._config_write_locks.get(key)
        if lock is None:
            lock = self._config_write_locks[key] = asyncio.Lock()
        return lock

    async def _auth_config(
        self, target: Target, operator: Operator | None = None
    ) -> dict[str, Any]:
        """Require ``ssh_private_key`` -- reject password auth.

        Overrides :meth:`SshConnector._auth_config` to enforce the
        pfSense-specific constraint that the ``password`` field in the
        Vault secret is the WebGUI break-glass credential and MUST NOT
        be used for SSH sessions. Password-based SSH on pfSense opens
        the console menu and hangs rather than providing a shell.

        The secret itself resolves through the base adapter's
        :meth:`~meho_backplane.connectors.adapters.ssh.SshConnector._resolve_secret`
        (``target.secret_ref`` is a Vault KV-v2 path string read under
        the operator's identity, #2155); only the key-only selection
        policy lives here.

        Raises :exc:`ValueError` when the resolved secret has no
        ``ssh_private_key``, with a message directing the operator to
        configure SSH key auth on the pfSense WebGUI and store the key
        in the target's Vault secret under ``ssh_private_key``.
        """
        secret = await self._resolve_secret(target, operator)
        username = strip_credential_value(secret.get("username", "admin"))
        # Host-key trust is resolved by the shared SSH-adapter helper so the
        # fail-closed pin / opt-out contract is identical to the base
        # connector — the key-only *auth* policy is the only pfSense-specific
        # narrowing here.
        known_hosts = _known_hosts_from_secret(getattr(target, "name", str(target)), secret)
        private_key_raw = secret.get("ssh_private_key")
        if private_key_raw:
            key = asyncssh.import_private_key(strip_credential_value(private_key_raw))
            return {"username": username, "known_hosts": known_hosts, "client_keys": [key]}
        raise ValueError(
            f"target '{getattr(target, 'name', target)!r}': pfSense connector requires "
            f"ssh_private_key in the target's Vault secret — password auth is not "
            f"supported. "
            f"The 'password' field in the Vault secret is the WebGUI break-glass "
            f"credential; configure SSH public-key auth on the pfSense WebGUI "
            f"(System > User Manager > admin > Authorized SSH Keys) and store the "
            f"private key in the target's Vault secret under ssh_private_key."
        )

    async def fingerprint(
        self,
        target: Target,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Read ``/etc/version`` -- canonical pfSense fingerprint.

        Runs a single ``_run_command`` call against ``cat /etc/version``.
        The file ships on every pfSense release and contains:

        1. The pfSense release string (e.g. ``2.7.2-RELEASE (amd64)``).
        2. A build timestamp line (e.g. ``built on Fri Jan 12 ...``).
        3. A FreeBSD kernel line (e.g. ``FreeBSD 14.1-RELEASE-p5 ...``).

        The parsed version, full build line, and kernel fragment land in
        ``version``, ``build``, and ``extras["kernel"]`` respectively.
        Unreachable or auth-failure → ``reachable=False`` +
        ``extras["error"]`` with the exception message.

        ``probe_method="ssh: cat /etc/version"`` mirrors the bind9
        sibling's ``probe_method="ssh: named -v"`` convention.

        ``operator`` is threaded to the SSH adapter's ``_auth_config``,
        which resolves ``target.secret_ref`` (a Vault KV-v2 path string)
        under the operator's identity on an SSH pool miss (#2155).
        ``None`` (background callers) fails closed at Vault and maps to
        ``reachable=False``.
        """
        probed_at = datetime.now(UTC)

        # Catch tuple: transport failures plus credential-resolution
        # failures (ValueError — key missing from the resolved secret;
        # VaultClientError — the Vault login phase; CredentialsReadError
        # — a failed store read on whichever credential backend is
        # configured, Vault or GSM). An unresolvable credential is an
        # unreachable target, not an unhandled exception (#986
        # discipline).
        try:
            proc = await self._run_command(target, "cat /etc/version", operator=operator)
        except (
            OSError,
            asyncssh.Error,
            ValueError,
            VaultClientError,
            CredentialsReadError,
        ) as exc:
            result = ssh_unreachable_fingerprint(
                exc,
                vendor="netgate",
                product="pfsense",
                probe_method="ssh: cat /etc/version",
                probed_at=probed_at,
            )
            _log.warning(
                "pfsense_fingerprint_unreachable",
                target=getattr(target, "name", None),
                error=result.extras["error"],
            )
            return result

        stdout = (proc.stdout or "") if hasattr(proc, "stdout") else ""
        content = stdout if isinstance(stdout, str) else ""
        parsed = parse_pfsense_version(content)

        return FingerprintResult(
            vendor="netgate",
            product="pfsense",
            version=_release_number(parsed["version"]),
            build=parsed["build"],
            reachable=True,
            probed_at=probed_at,
            probe_method="ssh: cat /etc/version",
            extras={"kernel": parsed["kernel"]},
        )

    async def probe(self, target: Target) -> ProbeResult:
        """Reachability + auth + shell-access check.

        Failure modes (each surfaces a distinct ``reason``):

        * ``tcp_unreachable`` -- the SSH TCP socket cannot connect
          (host down, firewall, wrong port). Catches :exc:`OSError`
          raised inside asyncssh's connect() before the SSH handshake.
        * ``ssh_handshake_failed`` -- the TCP socket opened but the
          SSH handshake failed for a non-auth reason. Catches
          :exc:`asyncssh.DisconnectError`.
        * ``auth_failed`` -- credentials were rejected. Catches
          :exc:`asyncssh.PermissionDenied`. Also covers the case
          where ``ssh_private_key`` is absent in ``secret_ref``
          (``_auth_config`` raises :exc:`ValueError` before opening
          a wire connection, which surfaces here as ``auth_failed``).
        * ``no_shell_access`` -- the SSH handshake succeeded but
          ``cat /etc/version`` returned empty stdout. This is the
          console-menu trap: pfSense's ``admin`` SSH session without
          a forced-command may land in the interactive console menu
          (a PHP REPL) instead of a POSIX shell; the command then
          hangs or produces no file output. An empty stdout is treated
          as a definitive "no shell access" signal rather than a
          transient failure so operators get an actionable message
          ("enable SSH shell access on the pfSense WebGUI") rather
          than a generic timeout.
        * ``command_failed`` -- the SSH handshake succeeded but the
          post-connect ``cat /etc/version`` raised (connection dropped
          mid-probe, an :exc:`asyncssh.Error`, or an
          :exc:`asyncio.TimeoutError` from the command timeout). Caught
          here so a mid-probe failure maps to a non-ok
          :class:`~meho_backplane.connectors.schemas.ProbeResult` rather
          than escaping ``probe`` as an unhandled exception (#986).

        The probe does not mutate state and does not write to any
        filesystem -- ``cat /etc/version`` is read-only.
        """
        start = time.monotonic()
        probed_at = datetime.now(UTC)

        def _result(ok: bool, reason: str | None) -> ProbeResult:
            latency_ms = (time.monotonic() - start) * 1000.0
            return ProbeResult(
                ok=ok,
                reason=reason,
                latency_ms=latency_ms,
                probed_at=probed_at,
            )

        # Order matters: PermissionDenied (subclass of DisconnectError)
        # must be caught before DisconnectError; OSError is the TCP-
        # level failure. Credential-resolution failures map to
        # auth_failed: ValueError (no ssh_private_key in the resolved
        # secret), VaultClientError (the Vault login phase) and
        # CredentialsReadError (a failed store read on whichever
        # credential backend is configured, Vault or GSM) -- ``probe()``
        # carries no operator, so on Vault the read runs under the
        # synthesised system operator and fails closed. Auth
        # configuration problems, not network problems.
        try:
            conn = await self._connect(target)
        except asyncssh.PermissionDenied:
            return _result(False, "auth_failed")
        except asyncssh.DisconnectError:
            return _result(False, "ssh_handshake_failed")
        except OSError:
            return _result(False, "tcp_unreachable")
        except (ValueError, VaultClientError, CredentialsReadError):
            return _result(False, "auth_failed")

        del conn  # connection is pooled; _run_command will reuse it

        # Shell access check: ``cat /etc/version`` must produce non-empty
        # stdout. An empty stdout (exit_status 0 but no output) signals the
        # console-menu trap -- the admin SSH session landed in the interactive
        # pfSense console menu and the command was swallowed. A non-zero
        # exit_status (file not found, permission denied) also signals a
        # broken shell environment and maps to no_shell_access.
        #
        # The post-connect command is guarded: a connection drop, an
        # ``asyncssh.Error``, or a timeout after a successful handshake must
        # map to ``command_failed`` rather than propagating an unhandled
        # exception out of ``probe`` (#986). ``(OSError, asyncssh.Error)``
        # is the same catch tuple ``fingerprint`` uses; ``TimeoutError`` is
        # an ``OSError`` subclass so ``_run_command``'s ``asyncio.wait_for``
        # expiry is covered.
        try:
            version_proc = await self._run_command(target, "cat /etc/version")
        except (OSError, asyncssh.Error):
            return _result(False, "command_failed")
        stdout = (version_proc.stdout or "") if hasattr(version_proc, "stdout") else ""
        content = stdout if isinstance(stdout, str) else ""
        if not content.strip() or version_proc.exit_status != 0:
            return _result(False, "no_shell_access")

        return _result(True, None)

    async def about(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Return the pfSense firewall's product/version/build snapshot.

        Op-id: ``pfsense.about``. The dispatcher routes here after the
        JSON Schema validator has accepted *params* (declared empty in
        :mod:`~meho_backplane.connectors.pfsense.ops`). Reuses
        :meth:`fingerprint` so the operator-facing op and the canonical
        fingerprint share one SSH command execution. The returned dict
        is flat (no nested ``extras``) because the dispatcher's default
        reducer forwards the value verbatim.

        When the target is unreachable, :meth:`fingerprint` returns
        ``reachable=False`` rather than raising. ``_assert_reachable``
        re-raises that as a
        :exc:`~meho_backplane.connectors.adapters.ssh.ConnectorUnreachableError`
        so the dispatcher reports a non-ok op instead of a successful op
        carrying empty/None identity fields (#986).
        """
        del params  # declared empty in schema; intentionally ignored
        result = await self.fingerprint(target, operator)
        self._assert_reachable(result)
        return {
            "vendor": result.vendor,
            "product": result.product,
            "version": result.version,
            "build": result.build,
            "kernel": result.extras.get("kernel"),
        }

    async def get_version(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.version`` (G3.7-T2 #847).

        Named ``get_version`` to avoid shadowing the class-level
        ``version = "2.7"`` registry attribute. The ``handler_attr``
        on the op metadata is ``"get_version"`` accordingly. Delegates
        to
        :func:`~meho_backplane.connectors.pfsense.ops_read.pfsense_version`.
        """
        from meho_backplane.connectors.pfsense.ops_read import (
            pfsense_version as _pfsense_version,
        )

        return await _pfsense_version(self, target, params, operator)

    async def firewall_rules(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.firewall.rules`` (G3.7-T2 #847).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_read.pfsense_firewall_rules`.
        """
        from meho_backplane.connectors.pfsense.ops_read import (
            pfsense_firewall_rules as _pfsense_firewall_rules,
        )

        return await _pfsense_firewall_rules(self, target, params, operator)

    async def firewall_state(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.firewall.state`` (G3.7-T2 #847).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_read.pfsense_firewall_state`.
        The state table can contain thousands of rows on busy firewalls;
        the dispatcher's default
        :class:`~meho_backplane.operations.jsonflux_reducer.JsonFluxReducer`
        wraps the result in a ``ResultHandle`` when ``total`` exceeds its
        configured threshold.
        """
        from meho_backplane.connectors.pfsense.ops_read import (
            pfsense_firewall_state as _pfsense_firewall_state,
        )

        return await _pfsense_firewall_state(self, target, params, operator)

    async def nat_rules(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.nat.rules`` (G3.7-T2 #847).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_read.pfsense_nat_rules`.
        """
        from meho_backplane.connectors.pfsense.ops_read import (
            pfsense_nat_rules as _pfsense_nat_rules,
        )

        return await _pfsense_nat_rules(self, target, params, operator)

    async def interface_list(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.interface.list`` (G3.7-T2 #847).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_read.pfsense_interface_list`.
        """
        from meho_backplane.connectors.pfsense.ops_read import (
            pfsense_interface_list as _pfsense_interface_list,
        )

        return await _pfsense_interface_list(self, target, params, operator)

    async def gateway_list(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.gateway.list`` (G3.7-T2 #847).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_read.pfsense_gateway_list`.
        """
        from meho_backplane.connectors.pfsense.ops_read import (
            pfsense_gateway_list as _pfsense_gateway_list,
        )

        return await _pfsense_gateway_list(self, target, params, operator)

    async def config_show(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.config.show`` (G3.7-T2 #847).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_read.pfsense_config_show`.
        """
        from meho_backplane.connectors.pfsense.ops_read import (
            pfsense_config_show as _pfsense_config_show,
        )

        return await _pfsense_config_show(self, target, params, operator)

    async def dhcp_leases(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.dhcp.leases`` (#2849).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_read.pfsense_dhcp_leases`.
        A busy pool's lease table can be large; the dispatcher's default
        :class:`~meho_backplane.operations.jsonflux_reducer.JsonFluxReducer`
        wraps the result in a ``ResultHandle`` when ``total`` exceeds its
        configured threshold.
        """
        from meho_backplane.connectors.pfsense.ops_read import (
            pfsense_dhcp_leases as _pfsense_dhcp_leases,
        )

        return await _pfsense_dhcp_leases(self, target, params, operator)

    async def discover_topology(
        self,
        target: Target,
        *,
        operator: Operator | None = None,
    ) -> TopologyHints:
        """Return the firewall's subnets and active DHCP leases for the map (#4131).

        Runs the commands of ``pfsense.interface.list`` and
        ``pfsense.dhcp.leases``, parses them with the same parsers, and
        builds the map entries with
        :func:`~meho_backplane.connectors.pfsense._topology.build_topology_hints`.
        A command that exits with any status other than 0 raises
        :class:`~meho_backplane.connectors.pfsense._topology.PfSenseTopologyReadError`,
        also when it printed some output, so the refresh changes nothing
        instead of removing the entries a partial list leaves out.
        One exception: when the lease read fails because the lease file
        surely does not exist (the DHCP server is off, or the firewall uses
        the Kea DHCP server), there are no leases, and the subnets still go
        on the map.

        ``operator`` is keyword-only: the refresh service passes it when the
        method accepts it (the same seam the Kubernetes connector uses). It
        reaches the SSH login, which reads the target's key under the
        operator's identity.
        """
        from meho_backplane.connectors.pfsense._topology import (
            INTERFACE_COMMAND,
            INTERFACE_SOURCE,
            LEASE_COMMAND,
            LEASE_FILE_MISSING_CHECK,
            LEASE_SOURCE,
            build_topology_hints,
            output_or_raise,
        )
        from meho_backplane.connectors.pfsense.ops_read import (
            parse_dhcp_leases,
            parse_ifconfig,
        )

        name = str(getattr(target, "name", target))
        ifconfig = await self._run_command(target, INTERFACE_COMMAND, operator=operator)
        interfaces = parse_ifconfig(
            output_or_raise(INTERFACE_SOURCE, name, INTERFACE_COMMAND, ifconfig)
        )
        lease_file = await self._run_command(target, LEASE_COMMAND, operator=operator)
        leases: list[dict[str, Any]]
        if lease_file.exit_status != 0 and await self._lease_file_missing(
            target, LEASE_FILE_MISSING_CHECK, operator
        ):
            leases = []
        else:
            leases = parse_dhcp_leases(
                output_or_raise(LEASE_SOURCE, name, LEASE_COMMAND, lease_file)
            )
        return build_topology_hints(name, interfaces, leases)

    async def _lease_file_missing(
        self, target: Target, check: str, operator: Operator | None
    ) -> bool:
        """Return ``True`` only when *check* exits 0: the lease file surely does not exist.

        Any other answer (no access, an unknown error) means we do not know,
        so the caller treats the read as failed.
        """
        proc = await self._run_command(target, check, operator=operator)
        return proc.exit_status == 0

    async def user_list(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.user.list`` (#3954).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_config_reads.pfsense_user_list`.
        Returns allow-listed fields only -- never hashes, keys or certificates.
        """
        from meho_backplane.connectors.pfsense.ops_config_reads import (
            pfsense_user_list as _pfsense_user_list,
        )

        return await _pfsense_user_list(self, target, params, operator)

    async def config_history(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.config.history`` (#4989).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_config_history.pfsense_config_history`.
        Secrets are removed before any diff leaves the handler.
        """
        from meho_backplane.connectors.pfsense.ops_config_history import (
            pfsense_config_history as _pfsense_config_history,
        )

        return await _pfsense_config_history(self, target, params, operator)

    async def user_disable(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.user.disable`` (#3937).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_user_write.pfsense_user_disable`.
        Sets the ``disabled`` flag of ONE local user (needs approval).
        """
        from meho_backplane.connectors.pfsense.ops_user_write import (
            pfsense_user_disable as _pfsense_user_disable,
        )

        return await _pfsense_user_disable(self, target, params, operator)

    async def user_enable(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.user.enable`` (#3937).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_user_write.pfsense_user_enable`.
        Clears the ``disabled`` flag of ONE local user (needs approval).
        """
        from meho_backplane.connectors.pfsense.ops_user_write import (
            pfsense_user_enable as _pfsense_user_enable,
        )

        return await _pfsense_user_enable(self, target, params, operator)

    async def openvpn_address_next_free(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.openvpn.address.next_free`` (#3993).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_openvpn_csc.pfsense_openvpn_address_next_free`.
        Reads the next VPN tunnel address that is free on every user-login server.
        """
        from meho_backplane.connectors.pfsense.ops_openvpn_csc import (
            pfsense_openvpn_address_next_free as _pfsense_openvpn_address_next_free,
        )

        return await _pfsense_openvpn_address_next_free(self, target, params, operator)

    async def openvpn_csc_sync(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.openvpn.csc.sync`` (#3993).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_openvpn_csc.pfsense_openvpn_csc_sync`.
        Creates or extends client overrides (can compare only).
        """
        from meho_backplane.connectors.pfsense.ops_openvpn_csc import (
            pfsense_openvpn_csc_sync as _pfsense_openvpn_csc_sync,
        )

        return await _pfsense_openvpn_csc_sync(self, target, params, operator)

    async def openvpn_rule_sync(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.openvpn.rule.sync`` (#3993).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_openvpn_rule.pfsense_openvpn_rule_sync`.
        Adds the missing tagged per-user VPN pass rules (can compare only).
        """
        from meho_backplane.connectors.pfsense.ops_openvpn_rule import (
            pfsense_openvpn_rule_sync as _pfsense_openvpn_rule_sync,
        )

        return await _pfsense_openvpn_rule_sync(self, target, params, operator)

    async def openvpn_user_create(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.openvpn.user.create`` (#3993).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_openvpn_user.pfsense_openvpn_user_create`.
        Makes a VPN user and stores its password in Vault (needs approval).
        """
        from meho_backplane.connectors.pfsense.ops_openvpn_user import (
            pfsense_openvpn_user_create as _pfsense_openvpn_user_create,
        )

        return await _pfsense_openvpn_user_create(self, target, params, operator)

    async def openvpn_user_delete(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.openvpn.user.delete`` (#3993).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_openvpn_user.pfsense_openvpn_user_delete`.
        Removes a VPN user and its overrides (needs approval).
        """
        from meho_backplane.connectors.pfsense.ops_openvpn_user import (
            pfsense_openvpn_user_delete as _pfsense_openvpn_user_delete,
        )

        return await _pfsense_openvpn_user_delete(self, target, params, operator)

    async def route_static_list(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.route.static.list`` (#3954).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_config_reads.pfsense_route_static_list`.
        Returns allow-listed fields only (network, gateway, descr, disabled).
        """
        from meho_backplane.connectors.pfsense.ops_config_reads import (
            pfsense_route_static_list as _pfsense_route_static_list,
        )

        return await _pfsense_route_static_list(self, target, params, operator)

    async def diag_ping(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Handler shim for ``pfsense.diag.ping``.

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_diag.pfsense_diag_ping`.
        """
        from meho_backplane.connectors.pfsense.ops_diag import (
            pfsense_diag_ping as _pfsense_diag_ping,
        )

        return await _pfsense_diag_ping(self, target, params, operator)

    async def openvpn_clients(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Handler shim for ``pfsense.openvpn.clients``.

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_openvpn.pfsense_openvpn_clients`.
        """
        from meho_backplane.connectors.pfsense.ops_openvpn import (
            pfsense_openvpn_clients as _pfsense_openvpn_clients,
        )

        return await _pfsense_openvpn_clients(self, target, params, operator)

    async def openvpn_log(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Handler shim for ``pfsense.openvpn.log``.

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_openvpn.pfsense_openvpn_log`.
        """
        from meho_backplane.connectors.pfsense.ops_openvpn import (
            pfsense_openvpn_log as _pfsense_openvpn_log,
        )

        return await _pfsense_openvpn_log(self, target, params, operator)

    async def mgmt_flow_summary(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.mgmt_flow.summary``.

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_mgmt_flow.pfsense_mgmt_flow_summary`.
        Reads the live state table and returns a compact per-leg
        sanctioned / non-sanctioned / unexpected-source classification —
        the assertable read a stage-2 alert Sensor pins.
        """
        from meho_backplane.connectors.pfsense.ops_mgmt_flow import (
            pfsense_mgmt_flow_summary as _pfsense_mgmt_flow_summary,
        )

        return await _pfsense_mgmt_flow_summary(self, target, params, operator)

    async def gateway_add(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.gateway.add`` (#3090).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_write.pfsense_gateway_add`.
        Guarded + idempotent additive config write (``safety_level=caution``).
        """
        from meho_backplane.connectors.pfsense.ops_write import (
            pfsense_gateway_add as _pfsense_gateway_add,
        )

        return await _pfsense_gateway_add(self, target, params, operator)

    async def route_static_add(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.route.static.add`` (#3090).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_write.pfsense_route_static_add`.
        Guarded + idempotent additive config write (``safety_level=dangerous``).
        """
        from meho_backplane.connectors.pfsense.ops_write import (
            pfsense_route_static_add as _pfsense_route_static_add,
        )

        return await _pfsense_route_static_add(self, target, params, operator)

    async def nat_delete(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.nat.delete`` (#3232).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_delete.pfsense_nat_delete`.
        Governed destructive delete of one port-forward NAT rule by stable
        tracker id (``safety_level=destructive`` / ``requires_approval=True``).
        """
        from meho_backplane.connectors.pfsense.ops_delete import (
            pfsense_nat_delete as _pfsense_nat_delete,
        )

        return await _pfsense_nat_delete(self, target, params, operator)

    async def alias_delete(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.alias.delete`` (#3232).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_delete.pfsense_alias_delete`.
        Governed destructive delete of one firewall alias by exact name,
        fail-closed on any live reference (``safety_level=destructive`` /
        ``requires_approval=True``).
        """
        from meho_backplane.connectors.pfsense.ops_delete import (
            pfsense_alias_delete as _pfsense_alias_delete,
        )

        return await _pfsense_alias_delete(self, target, params, operator)

    async def route_static_delete(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.route.static.delete`` (#3313).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_delete.pfsense_route_static_delete`.
        Governed destructive delete of one static route by canonical network --
        the inverse of ``pfsense.route.static.add`` (``safety_level=destructive``
        / ``requires_approval=True``).
        """
        from meho_backplane.connectors.pfsense.ops_delete import (
            pfsense_route_static_delete as _pfsense_route_static_delete,
        )

        return await _pfsense_route_static_delete(self, target, params, operator)

    async def gateway_delete(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.gateway.delete`` (#3313).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_delete.pfsense_gateway_delete`.
        Governed destructive delete of one gateway by exact name, fail-closed on
        any live reference (static route / gateway group / default-gateway
        setting / filter rule / interface binding) -- the inverse of
        ``pfsense.gateway.add``
        (``safety_level=destructive`` / ``requires_approval=True``).
        """
        from meho_backplane.connectors.pfsense.ops_delete import (
            pfsense_gateway_delete as _pfsense_gateway_delete,
        )

        return await _pfsense_gateway_delete(self, target, params, operator)

    async def alias_member_remove(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.alias.member.remove`` (#3313).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_delete.pfsense_alias_member_remove`.
        Governed destructive removal of ONE member from a firewall alias without
        deleting the alias (the shared-alias case), fail-closed on
        ``not_found`` / ``member_not_found`` / ``ambiguous`` / ``last_member``
        (``safety_level=destructive`` / ``requires_approval=True``).
        """
        from meho_backplane.connectors.pfsense.ops_delete import (
            pfsense_alias_member_remove as _pfsense_alias_member_remove,
        )

        return await _pfsense_alias_member_remove(self, target, params, operator)

    async def filter_rule_add(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.filter.rule.add`` (#3850).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_filter_rule.pfsense_filter_rule_add`.
        Adds ONE filter rule by caller-chosen ``ridentifier``
        (``safety_level=dangerous`` / ``requires_approval=True``).
        """
        from meho_backplane.connectors.pfsense.ops_filter_rule import (
            pfsense_filter_rule_add as _pfsense_filter_rule_add,
        )

        return await _pfsense_filter_rule_add(self, target, params, operator)

    async def filter_rule_delete(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``pfsense.filter.rule.delete`` (#3850).

        Delegates to
        :func:`~meho_backplane.connectors.pfsense.ops_filter_rule.pfsense_filter_rule_delete`.
        Governed destructive delete of ONE filter rule by ``ridentifier``
        (``safety_level=destructive`` / ``requires_approval=True``).
        """
        from meho_backplane.connectors.pfsense.ops_filter_rule import (
            pfsense_filter_rule_delete as _pfsense_filter_rule_delete,
        )

        return await _pfsense_filter_rule_delete(self, target, params, operator)

    @classmethod
    async def register_operations(cls) -> None:
        """Upsert every op in :data:`PFSENSE_OPS` into ``endpoint_descriptor``.

        Called from the application lifespan after the registry has
        eager-imported every connector module. Walks
        :data:`~meho_backplane.connectors.pfsense.ops.PFSENSE_OPS` and
        routes each row through
        :func:`~meho_backplane.operations.typed_register.register_typed_operation`.
        Idempotent across pod restarts -- mirrors the
        :meth:`Bind9Connector.register_operations` shape.
        """
        from meho_backplane.operations.typed_register import register_typed_operation

        bindings: list[tuple[Any, Any]] = []
        for op in PFSENSE_OPS:
            handler = getattr(cls, op.handler_attr, None)
            if handler is None:
                raise AttributeError(
                    f"PfSenseConnector op {op.op_id!r} declares "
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
                        f"PfSenseConnector op {op.op_id!r} declares "
                        f"group_key={op.group_key!r} but no curated "
                        f"when_to_use exists for that key. Add an entry "
                        f"to _WHEN_TO_USE_BY_GROUP in "
                        f"meho_backplane.connectors.pfsense.connector so "
                        f"list_operation_groups surfaces a real "
                        f"selection signal instead of the auto-derive "
                        f"template."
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
            "pfsense_operations_registered",
            count=len(bindings),
            product=cls.product,
            version=cls.version,
            impl_id=cls.impl_id,
        )

    async def execute(
        self,
        target: Target,
        op_id: str,
        params: dict[str, Any],
    ) -> OperationResult:
        """Dispatcher shim -- delegate to the G0.6 lookup + invoke path.

        Mirrors :meth:`Bind9Connector.execute`. The dispatch shape is
        operator-less (no policy gate, no audit row, no broadcast)
        because direct callers like the chassis and typed-connector
        internals do not carry an
        :class:`~meho_backplane.auth.operator.Operator`; the
        operator-aware surface is ``POST /api/v1/operations/call``
        via the G0.6 meta-tools. Contract:

        * Unknown ``op_id`` → the structured ``unknown_op`` envelope.
        * Params failing the descriptor's JSON Schema → ``invalid_params``.
        * Handler exception → ``connector_error`` envelope.
        * Happy path → ``OperationResult(status="ok", ...)``.
        """
        from sqlalchemy import select

        from meho_backplane.db.engine import get_sessionmaker
        from meho_backplane.db.models import EndpointDescriptor
        from meho_backplane.operations._errors import (
            result_connector_error,
            result_if_left_out,
            result_invalid_params,
            result_unknown_op,
        )
        from meho_backplane.operations._handler_resolve import (
            import_handler,
            is_unbound_method,
        )
        from meho_backplane.operations._left_out import left_out_row_clause
        from meho_backplane.operations._lookup import count_known_ops
        from meho_backplane.operations._validate import validate_params

        start = time.monotonic()

        def _elapsed() -> float:
            return (time.monotonic() - start) * 1000.0

        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            result = await session.execute(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.tenant_id.is_(None),
                    EndpointDescriptor.product == self.product,
                    EndpointDescriptor.version == self.version,
                    EndpointDescriptor.impl_id == self.impl_id,
                    EndpointDescriptor.op_id == op_id,
                    EndpointDescriptor.is_enabled.is_(True),
                    left_out_row_clause(),
                )
            )
            descriptor = result.scalar_one_or_none()

        if descriptor is None:
            left_out = result_if_left_out(
                product=self.product,
                version=self.version,
                impl_id=self.impl_id,
                op_id=op_id,
                duration_ms=_elapsed(),
            )
            if left_out is not None:
                return left_out
            known_op_count = await count_known_ops(
                tenant_id=None,  # operator-less chassis path: global rows only
                product=self.product,
                version=self.version,
                impl_id=self.impl_id,
            )
            return result_unknown_op(op_id, known_op_count, _elapsed())

        validation_errors = validate_params(descriptor.parameter_schema, params)
        if validation_errors:
            return result_invalid_params(op_id, validation_errors, _elapsed())

        handler = import_handler(descriptor.handler_ref or "")
        if is_unbound_method(handler, type(self)):
            handler = handler.__get__(self, type(self))

        try:
            raw = await handler(target=target, params=params)
        except Exception as exc:
            return result_connector_error(op_id, exc, _elapsed())

        return OperationResult(
            status="ok",
            op_id=op_id,
            result=raw if isinstance(raw, (dict, list)) else {"value": raw},
            duration_ms=_elapsed(),
        )
