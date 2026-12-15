# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Rke2SshConnector -- typed plain-SSH connector for RKE2 cluster nodes.

G-Node/RKE2-T1 (#2221) scaffold -- the read-only entry in the SSH
node-OS-lifecycle family (Initiative #2172), built on the same
approval-gated write-op mold as the other SSH connectors (G3.18 #2145). RKE2 nodes
expose no MEHO REST surface; the connector's only transport is plain SSH
to the node OS over the shared
:class:`~meho_backplane.connectors.adapters.ssh.SshConnector` adapter.

This module ships:

* :class:`Rke2SshConnector`, subclass of :class:`SshConnector`, carrying
  the registry-v2 triple ``("rke2", "1.x", "rke2-ssh")``.
* :meth:`Rke2SshConnector.fingerprint` -- SSH + ``rke2 --version`` +
  ``cat /etc/os-release``. Returns the canonical :class:`FingerprintResult`
  with ``vendor="rancher"`` / ``product="rke2"``; ``version`` is the
  parsed RKE2 release string; ``extras`` carries ``node_os``. Unreachable
  / SSH-failed targets surface as ``reachable=False`` + ``extras["error"]``.
* :meth:`Rke2SshConnector.probe` -- TCP + SSH handshake + RKE2-presence
  check with distinct ``ProbeResult.reason`` values.
* :meth:`Rke2SshConnector.about` -- operator-facing wrapper around
  :meth:`fingerprint`, registered as the ``rke2.about`` typed op.
* :meth:`Rke2SshConnector.posture_show` -- the read-only posture tier
  (``rke2.posture.show``): config-file modes + redacted token presence.
* :meth:`Rke2SshConnector.service_status` -- the read-only service-state
  probe (``rke2.node.service.status``, #2833 / #2852): live systemd state
  of the ``rke2-server`` / ``rke2-agent`` units via ``systemctl show``.
* :meth:`Rke2SshConnector.etcd_snapshot_save` -- the approval-waiting
  ``rke2.etcd-snapshot.save`` op (T4 #2431): an on-demand managed-etcd
  snapshot on a server node, returning a snapshot name + path.
* :meth:`Rke2SshConnector.etcd_snapshot_list` -- the safe, read-only
  ``rke2.etcd-snapshot.list`` op (#2853): enumerates the managed-etcd
  snapshots that already exist on a server node (the ``.save`` read
  counterpart), returning name / location / size / timestamp rows.
* :meth:`Rke2SshConnector.execute` -- the G0.6 dispatcher shim (same
  shape as :meth:`Bind9Connector.execute` / :meth:`HolodeckConnector.execute`).

Auth uses the base :class:`SshConnector` ``_auth_config`` unchanged --
key-preferred, password-fallback -- resolving ``target.secret_ref`` (a
Vault KV-v2 path string) via ``load_vault_secret_data`` under the
operator's identity (the #2155 either/or key-or-password shape). The
connector does **not** override ``_auth_config`` and does **not** touch
the bind9 anti-shape.

The approval-gated write ops (``rke2.token.rotate`` /
``rke2.node.service.restart`` / ``rke2.node.config.update``) land in
:mod:`~meho_backplane.connectors.rke2.ops_write`. The snapshot ops land in
:mod:`~meho_backplane.connectors.rke2.ops_snapshot`: ``rke2.etcd-snapshot.save``
waits for approval, and ``rke2.etcd-snapshot.list`` is safe. All are
composed onto :data:`~meho_backplane.connectors.rke2.ops.RKE2_OPS` and
their bound-method shims live here. The dispatcher shim does not change.
"""

from __future__ import annotations

import re
import shlex
import time
from datetime import UTC, datetime
from typing import Any

import asyncssh
import structlog

from meho_backplane.auth.operator import Operator
from meho_backplane.auth.vault import VaultClientError
from meho_backplane.connectors._shared.vault_creds import CredentialsReadError
from meho_backplane.connectors.adapters.ssh import SshConnector, ssh_unreachable_fingerprint
from meho_backplane.connectors.adapters.ssh_target_form import (
    SSH_DEFAULT_PORT,
    ssh_credential_ways,
)
from meho_backplane.connectors.rke2._rke2_bin import RKE2_VERSION_SCRIPT
from meho_backplane.connectors.rke2.ops import RKE2_OPS
from meho_backplane.connectors.rke2.ops_write import RKE2_WHEN_TO_USE_WRITE_BY_GROUP
from meho_backplane.connectors.schemas import (
    FingerprintResult,
    OperationResult,
    ProbeResult,
)

__all__ = ["Rke2SshConnector"]

_log = structlog.get_logger(__name__)

# Forward declaration -- replaced with `from meho_backplane.targets import Target`
# in G0.3's Target model rollout. Mirrors the placeholder in the SSH
# adapter and the bind9 / holodeck siblings.
type Target = Any


# ``rke2 --version`` prints ``rke2 version v1.28.5+rke2r1 (<hash>)`` on
# the first line. The token after ``rke2 version`` is the release string.
_RKE2_VERSION_RE: re.Pattern[str] = re.compile(r"rke2 version\s+(\S+)")

# ``/etc/os-release`` carries ``PRETTY_NAME="Ubuntu 22.04.3 LTS"`` on
# every systemd distro RKE2 supports. Quotes are optional per the spec.
_OS_PRETTY_NAME_RE: re.Pattern[str] = re.compile(
    r'^PRETTY_NAME=(?:"([^"\n]*)"|([^\n]*))', re.MULTILINE
)

# Marker used by :meth:`probe` to confirm the node is an RKE2 node: the
# config directory RKE2 always creates, or the binary on PATH.
_RKE2_MARKER_CMD: str = (
    "test -e /etc/rancher/rke2 && echo present || "
    "(command -v rke2 >/dev/null 2>&1 && echo present) || echo absent"
)


def parse_rke2_version(banner: str) -> str | None:
    """Return the RKE2 release string from ``rke2 --version`` output.

    Examples
    --------

    >>> parse_rke2_version("rke2 version v1.28.5+rke2r1 (abc123)\\ngo version go1.21")
    'v1.28.5+rke2r1'
    >>> parse_rke2_version("") is None
    True
    """
    match = _RKE2_VERSION_RE.search(banner)
    return match.group(1) if match else None


def parse_os_pretty_name(content: str) -> str | None:
    """Return the ``PRETTY_NAME`` from ``/etc/os-release``, or ``None``.

    Examples
    --------

    >>> parse_os_pretty_name('NAME="Ubuntu"\\nPRETTY_NAME="Ubuntu 22.04 LTS"\\n')
    'Ubuntu 22.04 LTS'
    >>> parse_os_pretty_name("") is None
    True
    """
    match = _OS_PRETTY_NAME_RE.search(content)
    if match is None:
        return None
    value = match.group(1) if match.group(1) is not None else match.group(2)
    value = (value or "").strip()
    return value or None


class Rke2SshConnector(SshConnector):
    """RKE2 node connector built on the :class:`SshConnector` adapter.

    Registry v2 triple: ``("rke2", "1.x", "rke2-ssh")``. The ``1.x``
    version spans the RKE2 1.x release line; a future ``("rke2", "2.x",
    ...)`` entry can ship alongside without disturbing 1.x targets.

    **Auth: key-preferred + password-fallback.** Inherits the base
    :class:`SshConnector` ``_auth_config`` unchanged: a Vault secret with
    ``ssh_private_key`` prefers key auth, otherwise password auth runs.
    Credentials resolve via ``load_vault_secret_data`` (the #2155
    either/or shape), never the bind9 anti-shape.

    **Transport: plain SSH.** Every op runs a fixed, typed command over
    the pooled SSH connection. The read-only posture tier never reads
    secret material -- it ``stat``s modes + presence only.
    """

    product = "rke2"
    version = "1.x"
    impl_id = "rke2-ssh"
    # RKE2 follows the Kubernetes minor lines. The token-rotate version check
    # in ops_write.py is separate and stays as it is.
    supported_version_range = ">=1.32,<1.38"

    default_port = SSH_DEFAULT_PORT
    target_fields = ()
    credential_ways = ssh_credential_ways(
        user_help="The user to log in as. MEHO uses root when you leave it out.", sudo_password=True
    )
    test_operation = "rke2.node.service.status"

    async def _run_command(
        self,
        target: Target,
        cmd: str,
        *,
        operator: Operator | None = None,
        timeout: float = 30.0,
        stdin: str | None = None,
    ) -> asyncssh.SSHCompletedProcess:
        """Run *cmd* in ``sh`` that MEHO starts: the login shell sees one quoted word.

        A login shell such as fish reads ``$(...)`` or ``if ...; then`` its own
        way. ``sh -c`` with *cmd* as one argument keeps every script POSIX.
        """
        return await super()._run_command(
            target, "sh -c " + shlex.quote(cmd), operator=operator, timeout=timeout, stdin=stdin
        )

    async def fingerprint(
        self,
        target: Target,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        """Read ``rke2 --version`` + ``/etc/os-release`` -- canonical fingerprint.

        Runs two ``_run_command`` calls in sequence (the SSH adapter's
        pool ensures both share one connection): the RKE2 version probe
        (non-fatal -- ``version`` is ``None`` when the binary is in no
        known place) and ``cat /etc/os-release`` for the node OS pretty-name.

        Unreachable / SSH-failed / credential-unresolvable → ``reachable
        =False`` + ``extras["error"]`` rather than propagating, so the
        shared :meth:`SshConnector._assert_reachable` guard surfaces the
        failure consistently from :meth:`about` (#986). The catch tuple
        covers the transport (``OSError`` / ``asyncssh.Error``) plus the
        credential-resolution failures ``_auth_config`` raises (the
        two-phase Vault contract + ``ValueError``).

        ``operator`` is threaded to the SSH adapter's ``_auth_config``,
        which resolves ``target.secret_ref`` under the operator's identity
        on a pool miss (#2155). ``None`` (background callers) fails closed
        at Vault and maps to ``reachable=False``.
        """
        probed_at = datetime.now(UTC)
        try:
            os_proc = await self._run_command(target, "cat /etc/os-release", operator=operator)
            ver_proc = await self._run_command(target, RKE2_VERSION_SCRIPT, operator=operator)
        except (
            OSError,
            asyncssh.Error,
            ValueError,
            VaultClientError,
            CredentialsReadError,
        ) as exc:
            result = ssh_unreachable_fingerprint(
                exc,
                vendor="rancher",
                product="rke2",
                probe_method="ssh: rke2 --version",
                probed_at=probed_at,
            )
            _log.warning(
                "rke2_fingerprint_unreachable",
                target=getattr(target, "name", None),
                error=result.extras["error"],
            )
            return result

        os_raw = (os_proc.stdout or "") if hasattr(os_proc, "stdout") else ""
        os_content = os_raw if isinstance(os_raw, str) else ""
        node_os = parse_os_pretty_name(os_content)

        ver_raw = (ver_proc.stdout or "") if hasattr(ver_proc, "stdout") else ""
        ver_content = ver_raw if isinstance(ver_raw, str) else ""
        rke2_version = parse_rke2_version(ver_content)

        return FingerprintResult(
            vendor="rancher",
            product="rke2",
            version=rke2_version,
            reachable=True,
            probed_at=probed_at,
            probe_method="ssh: rke2 --version",
            extras={"node_os": node_os},
        )

    async def probe(self, target: Target) -> ProbeResult:
        """Reachability + auth + RKE2-presence check.

        Failure modes (each surfaces a distinct ``reason``):

        * ``tcp_unreachable`` -- the SSH TCP socket cannot connect (host
          down, firewall, wrong port). Catches :exc:`OSError`.
        * ``ssh_auth_failed`` -- credentials were rejected
          (:exc:`asyncssh.PermissionDenied`) or the handshake failed for
          a non-auth reason (:exc:`asyncssh.DisconnectError`), or the
          Vault credential read failed. ``probe()`` carries no operator,
          so the read runs under the synthesised system operator and
          fails closed -- the remediation is the same as a rejected
          password: check the target's Vault secret.
        * ``rke2_undetected`` -- SSH succeeded but neither
          ``/etc/rancher/rke2`` nor an ``rke2`` binary on PATH is present;
          the target is reachable but is not an RKE2 node.

        The probe does not mutate state -- ``test`` / ``stat`` are
        read-only.
        """
        start = time.monotonic()
        probed_at = datetime.now(UTC)

        def _result(ok: bool, reason: str | None) -> ProbeResult:
            latency_ms = (time.monotonic() - start) * 1000.0
            return ProbeResult(ok=ok, reason=reason, latency_ms=latency_ms, probed_at=probed_at)

        # Order matters: PermissionDenied (subclass of DisconnectError)
        # must be caught before DisconnectError; OSError is the TCP-level
        # failure. Credential-resolution failures fold into ssh_auth_failed.
        try:
            await self._connect(target)
        except asyncssh.PermissionDenied:
            return _result(False, "ssh_auth_failed")
        except asyncssh.DisconnectError:
            return _result(False, "ssh_auth_failed")
        except OSError:
            return _result(False, "tcp_unreachable")
        except (ValueError, VaultClientError, CredentialsReadError):
            return _result(False, "ssh_auth_failed")

        try:
            marker_proc = await self._run_command(target, _RKE2_MARKER_CMD)
        except (OSError, asyncssh.Error):
            return _result(False, "ssh_auth_failed")
        marker_raw = (marker_proc.stdout or "") if hasattr(marker_proc, "stdout") else ""
        marker = marker_raw.strip() if isinstance(marker_raw, str) else ""
        if marker != "present":
            return _result(False, "rke2_undetected")

        return _result(True, None)

    async def about(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Return the RKE2 node's vendor/product/version/node-OS snapshot.

        Op-id: ``rke2.about``. Reuses :meth:`fingerprint` so the
        operator-facing op and the canonical fingerprint share one
        network round-trip. :meth:`SshConnector._assert_reachable` maps an
        unreachable target to a :exc:`ConnectorUnreachableError` the
        dispatcher reports as a non-ok result (#986) rather than a hollow
        ``status="ok"`` envelope of None fields.
        """
        del params  # declared empty in schema; intentionally ignored
        result = await self.fingerprint(target, operator)
        self._assert_reachable(result)
        return {
            "vendor": result.vendor,
            "product": result.product,
            "version": result.version,
            "node_os": result.extras.get("node_os"),
        }

    async def posture_show(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``rke2.posture.show`` (G-Node/RKE2-T1 #2221).

        Delegates to
        :func:`~meho_backplane.connectors.rke2.ops_read.rke2_posture_show`,
        which ``stat``s the RKE2 config-file modes + the redacted
        join-token presence over the shared SSH adapter.
        """
        from meho_backplane.connectors.rke2.ops_read import (
            rke2_posture_show as _rke2_posture_show,
        )

        return await _rke2_posture_show(self, target, params, operator)

    async def service_status(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``rke2.node.service.status`` (#2833 / #2852).

        Delegates to
        :func:`~meho_backplane.connectors.rke2.ops_read.rke2_service_status`,
        which runs one read-only ``systemctl show`` probe over the shared SSH
        adapter across the fixed ``rke2-server`` / ``rke2-agent`` pair and
        returns their live systemd state (load/active/sub state, start time,
        restart count) without mutating anything. Safe / non-gated like the
        sibling ``posture_show``.
        """
        from meho_backplane.connectors.rke2.ops_read import (
            rke2_service_status as _rke2_service_status,
        )

        return await _rke2_service_status(self, target, params, operator)

    async def config_get(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``rke2.node.config.get`` (#2854).

        Delegates to
        :func:`~meho_backplane.connectors.rke2.ops_read.rke2_config_get`,
        which ``cat``s the RKE2 server ``config.yaml`` (or a ``config.yaml.d``
        drop-in) over SSH and
        returns its parsed content with the join tokens + etcd S3 credentials
        redacted. Read-only; with the shipped policy a call waits for a
        person, unless a standing grant or a run approval that a person gave
        for this operation covers it -- the write-side reader lives in
        ``config_update``.
        """
        from meho_backplane.connectors.rke2.ops_read import (
            rke2_config_get as _rke2_config_get,
        )

        return await _rke2_config_get(self, target, params, operator)

    async def token_rotate(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``rke2.token.rotate`` (G-Node/RKE2-T2 #2429).

        **Approval-gated write.** Delegates to
        :func:`~meho_backplane.connectors.rke2.ops_write.rke2_token_rotate`;
        runs only on the ``_approved=True`` resume path. Mints a new server
        join token, rotates it over sudo-SSH, and stashes it in Vault --
        returning only a pointer, never the token value.
        """
        from meho_backplane.connectors.rke2.ops_write import (
            rke2_token_rotate as _rke2_token_rotate,
        )

        return await _rke2_token_rotate(self, target, params, operator)

    async def service_restart(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``rke2.node.service.restart`` (G-Node/RKE2-T3 #2430).

        Delegates to
        :func:`~meho_backplane.connectors.rke2.ops_write.rke2_service_restart`,
        which restarts an allow-listed RKE2 unit and health-gates on
        ``systemctl is-active``. Approval-gated -- runs only on the
        ``_approved=True`` resume path.
        """
        from meho_backplane.connectors.rke2.ops_write import (
            rke2_service_restart as _rke2_service_restart,
        )

        return await _rke2_service_restart(self, target, params, operator)

    async def config_update(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``rke2.node.config.update`` (G-Node/RKE2-T3 #2430).

        Delegates to
        :func:`~meho_backplane.connectors.rke2.ops_write.rke2_config_update`,
        which applies a backplane-owned key merge to a bounded
        ``/etc/rancher/rke2/*.yaml`` file and writes it back ``0600 root:root``
        atomically. Approval-gated -- runs only on the ``_approved=True``
        resume path.
        """
        from meho_backplane.connectors.rke2.ops_write import (
            rke2_config_update as _rke2_config_update,
        )

        return await _rke2_config_update(self, target, params, operator)

    async def etcd_snapshot_save(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``rke2.etcd-snapshot.save`` (T4 #2431).

        Delegates to
        :func:`~meho_backplane.connectors.rke2.ops_snapshot.rke2_etcd_snapshot_save`,
        which guards the embedded-etcd server precondition and triggers an
        on-demand managed-etcd snapshot over the shared SSH adapter. Caution
        tier, waits for approval -- the result carries a snapshot name + path only.
        """
        from meho_backplane.connectors.rke2.ops_snapshot import (
            rke2_etcd_snapshot_save as _rke2_etcd_snapshot_save,
        )

        return await _rke2_etcd_snapshot_save(self, target, params, operator)

    async def etcd_snapshot_list(
        self,
        target: Target,
        params: dict[str, Any],
        operator: Operator | None = None,
    ) -> dict[str, Any]:
        """Bound-method shim for ``rke2.etcd-snapshot.list`` (#2853).

        Delegates to
        :func:`~meho_backplane.connectors.rke2.ops_snapshot.rke2_etcd_snapshot_list`,
        which runs the shared embedded-etcd-server precondition guard and
        enumerates the existing managed-etcd snapshots over the shared SSH
        adapter. Safe tier, non-gated, and genuinely read-only -- the result
        carries snapshot names / locations / sizes / timestamps only, never
        etcd contents. Set-shaped, so the JSONFlux reducer materialises a
        result handle above threshold.
        """
        from meho_backplane.connectors.rke2.ops_snapshot import (
            rke2_etcd_snapshot_list as _rke2_etcd_snapshot_list,
        )

        return await _rke2_etcd_snapshot_list(self, target, params, operator)

    @classmethod
    async def register_operations(cls) -> None:
        """Upsert every op in :data:`RKE2_OPS` into ``endpoint_descriptor``.

        Called from the application lifespan after the registry has
        eager-imported every connector module. Mirrors the
        :meth:`Bind9Connector.register_operations` /
        :meth:`HolodeckConnector.register_operations` shape -- idempotent
        across pod restarts.
        """
        from meho_backplane.operations.typed_register import register_typed_operation

        bindings: list[tuple[Any, Any]] = []
        for op in RKE2_OPS:
            handler = getattr(cls, op.handler_attr, None)
            if handler is None:
                raise AttributeError(
                    f"Rke2SshConnector op {op.op_id!r} declares "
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
                        f"Rke2SshConnector op {op.op_id!r} declares "
                        f"group_key={op.group_key!r} but no curated when_to_use "
                        f"exists for that key. Add an entry to "
                        f"_WHEN_TO_USE_BY_GROUP in "
                        f"meho_backplane.connectors.rke2.connector."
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
            "rke2_operations_registered",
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

        Mirrors :meth:`Bind9Connector.execute` and
        :meth:`HolodeckConnector.execute`. Operator-less (no policy gate,
        no audit row, no broadcast) because direct callers do not carry an
        :class:`~meho_backplane.auth.operator.Operator`; the operator-aware
        surface is ``POST /api/v1/operations/call`` via the G0.6 meta-tools.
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


#: Curated ``when_to_use`` strings per group key, indexed by
#: :meth:`Rke2SshConnector.register_operations`. Each entry covers a
#: ``group_key`` declared in :data:`RKE2_OPS`; the registration walk fails
#: closed with a :class:`ValueError` if a ``group_key`` lacks a curated
#: entry (the bind9 / holodeck precedent). Defined after the class so the
#: strings can reference the transport note without a forward import. The
#: write-op groups (``rke2-token-write`` / ``rke2-node-write``) are merged in
#: from
#: :data:`~meho_backplane.connectors.rke2.ops_write.RKE2_WHEN_TO_USE_WRITE_BY_GROUP`
#: (the holodeck precedent -- write blurbs live next to the write ops).
_WHEN_TO_USE_BY_GROUP: dict[str, str] = {
    **RKE2_WHEN_TO_USE_WRITE_BY_GROUP,
    "identity": (
        "Use for RKE2 node identity questions before any posture or "
        "(future) maintenance op: 'which RKE2 version is this node "
        "running, on which node OS, and is it reachable via SSH?'. The "
        "single ``rke2.about`` op returns vendor / product / RKE2 version "
        "/ node OS. Transport: plain SSH (no REST surface)."
    ),
    "posture": (
        "Use to audit an RKE2 node's config-surface security posture: "
        "``rke2.posture.show`` reports the permission modes of "
        "``/etc/rancher/rke2/config.yaml`` and the admin kubeconfig "
        "``rke2.yaml``, plus whether the on-disk server join token "
        "exists (presence + mode only -- the token VALUE is never read). "
        "Pair with a rotation runbook to confirm the token is present "
        "before rotating. Transport: plain SSH (``stat``, read-only)."
    ),
    "rke2-service-read": (
        "Use to check whether an RKE2 node's systemd service is up WITHOUT "
        "changing it: ``rke2.node.service.status`` runs a read-only "
        "``systemctl show`` over the fixed ``rke2-server`` / ``rke2-agent`` "
        "pair and reports each unit's load / active / sub state, start time, "
        "and restart count. The unit reporting ``not-found`` is not installed "
        "on the node, so the result also reveals the node's role. Reach for "
        "it when the Kubernetes API is unreachable and ``kubernetes.*`` ops "
        "cannot answer 'is rke2-server actually up, and is it crash-looping?'. "
        "Read-only -- the restart itself is the approval-gated "
        "``rke2.node.service.restart``. Transport: plain SSH."
    ),
    "rke2-config-read": (
        "Use to read an RKE2 node's ``config.yaml`` CONTENT (not just its "
        "permission modes) before or after an ``rke2.node.config.update`` "
        "patch: ``rke2.node.config.get`` ``cat``s the server ``config.yaml`` "
        "(or a ``config.yaml.d/*.yaml`` drop-in) and returns the parsed "
        "top-level "
        "mapping so an operator can verify ``tls-san`` / ``datastore-endpoint`` "
        "/ ``node-taint``. The join tokens and etcd S3 credentials are "
        "redacted (names surfaced in ``redacted_keys``, values never), so it "
        "replaces the untracked ``ssh cat`` that would leak the token. "
        "Read-only. The other keys are returned as they are, so with the "
        "shipped policy a call waits for a person, unless a standing grant or "
        "a run approval that a person gave for this operation covers it. "
        "Transport: plain SSH."
    ),
    "rke2-etcd-snapshot": (
        "Use for managed-etcd snapshots on an RKE2 server node. "
        "``rke2.etcd-snapshot.save`` runs ``rke2 etcd-snapshot save`` as "
        "root over SSH and returns the snapshot name + on-disk path (never "
        "etcd contents) -- capture one before a risky change as the "
        "recovery point, ahead of the approval-gated node-write ops (token "
        "rotate / config update / service restart). The save waits for a "
        "person to approve it, unless a standing grant of a service login "
        "covers the call: it runs as root and writes a file with all "
        "cluster data on the node. "
        "``rke2.etcd-snapshot.list`` runs ``rke2 etcd-snapshot list`` and "
        "returns the existing snapshots as ``{name, location, size_bytes, "
        "created_at}`` rows -- read-only, and the way to CONFIRM a fresh "
        "snapshot landed after a rotation (a snapshot taken before the "
        "rotation was made with the retired token); the list is safe and "
        "read-only. Both refuse non-server or external-datastore nodes "
        "with a structured error. Transport: plain SSH."
    ),
}
