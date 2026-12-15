# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""G3.7-T3 pfSense recorded-fixture/fake-shell E2E test (#850).

Drives every pfSense read op through the full ``call_operation`` dispatch
stack against an in-process asyncssh fake-shell server that replays
pre-recorded fixture responses — no Docker dependency, no live pfSense.

Acceptance criteria verified (Issue #850)
==========================================

(a) All 9 pfSense ops dispatch through ``call_operation`` and return
    ``status="ok"`` results against the fake-shell server.
(b) This file passes in the ``meho-runners`` CI lane with no Docker
    dependency (asyncssh in-process server; SQLite via the autouse
    ``_default_database_url`` conftest fixture).
(c) ``pfsense.firewall.state`` E2E asserts the JSONFlux handle path
    (handle → ``result_query`` drills in) via the real
    ``JsonFluxReducer`` in force mode (``row_threshold=0``).
(d) All enabled ops write an audit row carrying ``op_id`` +
    ``target_id`` + ``params_hash``.
(e) ``docs/cross-repo/pfsense-onboarding.md`` exists — not asserted
    here, verified on the doc side.

Fake-shell design
=================

The fake-shell is an in-process ``asyncssh.SSHServer`` whose
``process_factory`` dispatches by command string to pre-recorded fixture
outputs.  The SSH user authenticates with an Ed25519 key pair generated
once per test session.  The :class:`PfSenseConnector` connects to
``127.0.0.1`` on the ephemeral server port, which means the connector's
per-target connection pool is populated by a real asyncssh round-trip
(``asyncssh.connect``) rather than a mock — the only stub is the
*server side* returning fixture bytes.

Fixture responses reproduce realistic but minimal pfSense 2.7 output:
- ``cat /etc/version`` → version string used by ``about`` and ``version``
- ``pfctl -sr``        → 2-rule filter set
- ``pfctl -ss``        → 3-entry state table (exercised by handle path)
- ``pfctl -sn``        → 1 NAT rule
- ``ifconfig -a``      → 2-interface output
- ``cat /cf/conf/config.xml`` → minimal config.xml snippet (gateways +
  version) used by ``gateway.list``, ``config.show``, ``user.list`` and
  ``route.static.list``
- ``cat /var/dhcpd/var/db/dhcpd.leases`` → 2-lease ISC dhcpd DB
  (one active, one past-``ends`` → expired) used by ``dhcp.leases``
"""

from __future__ import annotations

import asyncio
import json
import types
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock

import asyncssh
import pytest
from sqlalchemy import select

import meho_backplane.connectors.pfsense  # noqa: F401 -- import for registry side-effects
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.pfsense import PFSENSE_OPS, PfSenseConnector
from meho_backplane.connectors.registry import all_connectors_v2
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.jsonflux_reducer import JsonFluxReducer
from meho_backplane.operations.meta_tools import call_operation, call_operation_with_approval
from meho_backplane.operations.reducer import PassThroughReducer
from tests.test_connectors_pfsense_config_redaction import FAKE_PEM_KEY

# ---------------------------------------------------------------------------
# Module-level key material (generated once per session)
# ---------------------------------------------------------------------------

_SERVER_KEY = asyncssh.generate_private_key("ssh-ed25519")
_CLIENT_KEY = asyncssh.generate_private_key("ssh-ed25519")
_CLIENT_PUB = _CLIENT_KEY.convert_to_public()
_CLIENT_KEY_PEM: str = _CLIENT_KEY.export_private_key("pkcs8-pem").decode()

# ---------------------------------------------------------------------------
# Fixture responses — minimal pre-recorded pfSense 2.7 output
# ---------------------------------------------------------------------------

_FIXTURE_VERSION = "2.7.2-RELEASE\npfSense-CE-2.7.2-RELEASE-amd64\nFreeBSD 14.1-RELEASE-p5\n"

_FIXTURE_PFCTL_SR = (
    "pass out all keep state\n"
    "block drop in log quick on em0 proto tcp from <bruteforce> to any port = 22\n"
)

# Real captured pfctl -ss format: interface first, protocol second
# (pfSense 2.7; pf state format, redmine #2121).
_FIXTURE_PFCTL_SS = (
    "em0 tcp 93.184.216.34:443 <- 10.0.0.1:55234  ESTABLISHED:ESTABLISHED\n"
    "em0 udp 10.0.0.2:1234 <-> 8.8.8.8:53\n"
    "em0 tcp 1.1.1.1:443 <- 10.0.0.3:44100  ESTABLISHED:ESTABLISHED\n"
)

_FIXTURE_PFCTL_SN = "nat on em0 from 192.168.1.0/24 to any -> (em0)\n"

_FIXTURE_IFCONFIG = """\
em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\toptions=81009b<RXCSUM,TXCSUM,VLAN_MTU,VLAN_HWTAGGING,VLAN_HWCSUM,VLAN_HWFILTER>
\tether 08:00:27:ab:cd:ef
\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255
\tinet6 fe80::a00:27ff:feab:cdef%em0 prefixlen 64 scopeid 0x1
\tnd6 options=23<PERFORMNUD,ACCEPT_RTADV,AUTO_LINKLOCAL>
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active

lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
\tnd6 options=23<PERFORMNUD,ACCEPT_RTADV,AUTO_LINKLOCAL>
"""

_FIXTURE_CONFIG_XML = """\
<?xml version="1.0"?>
<pfsense>
  <version>21.7</version>
  <gateways>
    <gateway_item>
      <name>WAN_DHCP</name>
      <interface>wan</interface>
      <gateway>192.168.1.254</gateway>
      <monitor>192.168.1.254</monitor>
      <descr>WAN gateway</descr>
      <defaultgw/>
    </gateway_item>
  </gateways>
</pfsense>
"""

_FIXTURE_DHCP_LEASES = """\
# The format of this file is documented in the dhcpd.leases(5) manual page.
lease 192.168.1.100 {
  starts 3 2026/08/12 10:00:00;
  ends 5 2099/01/01 00:00:00;
  binding state active;
  hardware ethernet 08:00:27:aa:bb:cc;
  client-hostname "lab-vm-01";
}
lease 192.168.1.150 {
  starts 3 2000/01/01 08:00:00;
  ends 3 2000/01/01 09:00:00;
  binding state active;
  hardware ethernet 08:00:27:44:55:66;
}
"""

# Live ``dpinger`` view for the single WAN_DHCP gateway in the config
# fixture above -- monitor IP matches so the merge lands on that row.
_FIXTURE_GATEWAY_STATUS = """\
Name      Monitor        Source        Delay     StdDev    Loss    Status  Substatus
WAN_DHCP  192.168.1.254  192.168.1.1   0.651ms   0.112ms   0.0%    online  none
"""

# Map SSH command string → pre-recorded stdout.
_FIXTURE_RESPONSES: dict[str, str] = {
    "cat /etc/version": _FIXTURE_VERSION,
    "pfctl -sr": _FIXTURE_PFCTL_SR,
    "pfctl -ss": _FIXTURE_PFCTL_SS,
    "pfctl -sn": _FIXTURE_PFCTL_SN,
    "ifconfig -a": _FIXTURE_IFCONFIG,
    "cat /cf/conf/config.xml": _FIXTURE_CONFIG_XML,
    "cat /var/dhcpd/var/db/dhcpd.leases": _FIXTURE_DHCP_LEASES,
    "pfSsh.php playback gatewaystatus": _FIXTURE_GATEWAY_STATUS,
}

# ---------------------------------------------------------------------------
# In-process fake-shell SSH server
# ---------------------------------------------------------------------------


class _FakeShellSSHServer(asyncssh.SSHServer):
    """In-process asyncssh server that accepts key auth for the test client key."""

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: Any) -> bool:  # type: ignore[override]
        return bool(key == _CLIENT_PUB)


async def _fake_shell_process_factory(process: Any) -> None:
    """Return pre-recorded fixture bytes for each pfSense SSH command."""
    cmd: str = process.command or ""
    response = _FIXTURE_RESPONSES.get(cmd)
    if response is not None:
        process.stdout.write(response)
        process.exit(0)
    else:
        process.stderr.write(f"fake-shell: unknown command: {cmd!r}\n")
        process.exit(127)


@pytest.fixture(scope="module")
def event_loop_policy() -> asyncio.DefaultEventLoopPolicy:
    """Use the default event loop policy for this module's async tests."""
    return asyncio.DefaultEventLoopPolicy()


@pytest.fixture
async def fake_shell_server() -> AsyncIterator[types.SimpleNamespace]:
    """Yield a running in-process fake-shell asyncssh server.

    Shuts the server down after the test (RAII). The ephemeral port is
    available as ``server.port``; ``server.host`` is always
    ``"127.0.0.1"``.
    """
    srv = await asyncssh.create_server(
        _FakeShellSSHServer,
        "127.0.0.1",
        0,
        server_host_keys=[_SERVER_KEY],
        process_factory=_fake_shell_process_factory,
    )
    port: int = srv.sockets[0].getsockname()[1]
    yield types.SimpleNamespace(host="127.0.0.1", port=port)
    srv.close()
    await srv.wait_closed()


# ---------------------------------------------------------------------------
# Environment + DB fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin env vars that :class:`Settings` requires for this module."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    from meho_backplane.settings import get_settings

    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    """Reset dispatcher caches around every test."""
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()


# ---------------------------------------------------------------------------
# Operator and target constants
# ---------------------------------------------------------------------------

_OPERATOR_TENANT_ID: uuid.UUID = uuid.UUID("00000000-0000-0000-0000-00000000c3c3")

_OPERATOR = Operator(
    sub="pfsense-e2e-test",
    name="PfSense E2E Test Operator",
    email=None,
    raw_jwt="<pfsense-e2e-raw-jwt>",
    tenant_id=_OPERATOR_TENANT_ID,
    tenant_role=TenantRole.TENANT_ADMIN,
)

_TARGET_NAME = "pfsense-e2e"

# ---------------------------------------------------------------------------
# Canary op IDs — pinned so a registration regression surfaces explicitly
# ---------------------------------------------------------------------------

EXPECTED_OP_IDS: tuple[str, ...] = (
    "pfsense.about",
    "pfsense.version",
    "pfsense.firewall.rules",
    "pfsense.firewall.state",
    "pfsense.nat.rules",
    "pfsense.interface.list",
    "pfsense.gateway.list",
    "pfsense.config.show",
    "pfsense.dhcp.leases",
    "pfsense.user.list",
    "pfsense.route.static.list",
)

#: The mutating ops (#3090). Held separate from ``EXPECTED_OP_IDS`` because
#: the empty-params dispatch/audit sweep below only exercises the read
#: surface -- the write ops require real params + a mocked config.xml guard
#: (covered by ``test_connectors_pfsense_write_ops.py``).
_WRITE_OP_IDS: frozenset[str] = frozenset({"pfsense.gateway.add", "pfsense.route.static.add"})

#: The governed destructive deletes (#3232 nat/alias; #3313 the three
#: teardown-inverse ops). Also held separate from the dispatch/audit sweep:
#: they are ``safety_level='destructive'`` / ``requires_approval=True`` and
#: take real params, so they park rather than execute inline (covered by
#: ``test_connectors_pfsense_delete_ops.py`` /
#: ``test_connectors_pfsense_teardown_ops.py``).
_DELETE_OP_IDS: frozenset[str] = frozenset(
    {
        "pfsense.nat.delete",
        "pfsense.alias.delete",
        "pfsense.route.static.delete",
        "pfsense.gateway.delete",
        "pfsense.alias.member.remove",
        "pfsense.filter.rule.delete",
    }
)

#: The approval-gated firewall rule add (#3850): ``dangerous`` +
#: ``requires_approval``, covered by ``test_connectors_pfsense_filter_rule_ops.py``.
_DANGEROUS_OP_IDS: frozenset[str] = frozenset(
    {
        "pfsense.filter.rule.add",
        "pfsense.openvpn.user.create",
        "pfsense.openvpn.user.delete",
        "pfsense.openvpn.rule.sync",
    }
)

#: The parameterized read op. ``safe`` like the rest of
#: the read surface, but it takes real params (``sanctioned_src`` /
#: ``mgmt_nets`` are required), so it is held separate from the empty-params
#: dispatch/audit sweep (covered by ``test_connectors_pfsense_ops.py``).
_PARAM_READ_OP_IDS: frozenset[str] = frozenset(
    {
        "pfsense.mgmt_flow.summary",
        "pfsense.config.history",
        "pfsense.diag.ping",
        "pfsense.openvpn.csc.sync",
        "pfsense.openvpn.clients",
        "pfsense.openvpn.log",
    }
)

# The governed user writes (#3937): ``dangerous`` + requires_approval.
_USER_WRITE_OP_IDS: frozenset[str] = frozenset({"pfsense.user.disable", "pfsense.user.enable"})

# ---------------------------------------------------------------------------
# Target + connector seeding helpers
# ---------------------------------------------------------------------------


async def _seed_pfsense_target(host: str, port: int) -> TargetORM:
    """Insert the E2E target row and return it (expunged from the session)."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        target = TargetORM(
            tenant_id=_OPERATOR_TENANT_ID,
            name=_TARGET_NAME,
            aliases=[],
            product="pfsense",
            host=host,
            port=port,
            fqdn=None,
            secret_ref="kv/dev/pfsense/e2e",
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={"version": "2.7.2"},
            notes="seeded by test_connectors_pfsense_e2e",
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        session.expunge(target)
        return target


@dataclass
class _PfsenseE2EBundle:
    """All wired-up state for an E2E pfSense test."""

    target: TargetORM
    connector: PfSenseConnector


def _wire_seeded_connector(host: str, port: int) -> PfSenseConnector:
    """Return a :class:`PfSenseConnector` instance with SSH creds seeded.

    The fake-shell server uses key auth.  We inject a
    ``_SeededPfSenseConnector`` subclass that short-circuits
    :meth:`_auth_config` to return the test client key — the same
    single-seam swap the K8s E2E harness uses for its
    ``kubeconfig_loader``.
    """
    registry = all_connectors_v2()
    connector_cls = registry.get(("pfsense", "2.7", "pfsense-ssh"))
    assert connector_cls is PfSenseConnector, (
        f"PfSenseConnector not registered for (pfsense, 2.7, pfsense-ssh); got {connector_cls!r}"
    )

    class _SeededPfSenseConnector(PfSenseConnector):  # type: ignore[misc]
        """Subclass that injects the test client key into _auth_config."""

        async def _auth_config(self, target: Any, operator: Any = None) -> dict[str, Any]:
            return {
                "username": "admin",
                "client_keys": [_CLIENT_KEY],
                "known_hosts": None,
            }

    instance = _SeededPfSenseConnector()
    # Inject the seeded instance so the dispatcher uses it instead of a
    # plain PfSenseConnector() which would try to load creds from Vault.
    from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE

    _CONNECTOR_INSTANCE_CACHE[PfSenseConnector] = instance  # type: ignore[assignment]
    return instance


@pytest.fixture
async def pfsense_e2e(
    fake_shell_server: types.SimpleNamespace,
) -> AsyncIterator[_PfsenseE2EBundle]:
    """Set up end-to-end pfSense test state.

    Seeds the fake-shell server on the ephemeral port, registers the
    connector ops, and pre-wires the connector instance with injected
    SSH credentials.  Caller gets a :class:`_PfsenseE2EBundle` with
    target + connector.

    Teardown: closes the connector's SSH connection pool so asyncssh
    background reader tasks do not leak into subsequent tests and block
    the fake-shell server teardown (``srv.wait_closed``).
    """
    set_default_reducer(PassThroughReducer())
    await PfSenseConnector.register_operations()

    target = await _seed_pfsense_target(
        host=fake_shell_server.host,
        port=fake_shell_server.port,
    )
    connector = _wire_seeded_connector(
        host=fake_shell_server.host,
        port=fake_shell_server.port,
    )
    yield _PfsenseE2EBundle(target=target, connector=connector)
    await connector.aclose()


# ---------------------------------------------------------------------------
# Tests — Op registration
# ---------------------------------------------------------------------------


def test_pfsense_ops_registration_count() -> None:
    """All 29 pfSense ops registered (11 read/identity + 2 write + 6 delete +
    1 approval-gated rule add + 1 parameterized mgmt-flow read + 2 user writes,
    #3937)."""
    op_ids = {op.op_id for op in PFSENSE_OPS}
    missing = (
        set(EXPECTED_OP_IDS)
        | _WRITE_OP_IDS
        | _DELETE_OP_IDS
        | _DANGEROUS_OP_IDS
        | _PARAM_READ_OP_IDS
        | _USER_WRITE_OP_IDS
    ) - op_ids
    assert not missing, f"Missing ops: {missing}"
    assert len(PFSENSE_OPS) == 32, f"Expected 32 ops, got {len(PFSENSE_OPS)}"


#: The two reads of config text: their answer can hold a secret value.
_CONFIG_TEXT_READS = frozenset({"pfsense.config.show", "pfsense.config.history"})

_WAIT_AT_DANGEROUS = (
    frozenset({"pfsense.diag.ping", "pfsense.openvpn.csc.sync", "pfsense.route.static.add"})
    | _CONFIG_TEXT_READS
)


def test_pfsense_ops_safety_levels_and_approval() -> None:
    """Read ops 'safe', write ops (#3090) 'caution', delete ops (#3232)
    'destructive' + requires_approval, user writes (#3937) 'dangerous' +
    requires_approval; nothing else requires approval."""
    for op in PFSENSE_OPS:
        if op.op_id in _DANGEROUS_OP_IDS:
            assert op.safety_level == "dangerous", f"{op.op_id} should be dangerous"
            assert op.requires_approval, f"{op.op_id} must require approval"
            continue
        if op.op_id in _DELETE_OP_IDS:
            assert op.safety_level == "destructive", f"{op.op_id} should be destructive"
            assert op.requires_approval, f"{op.op_id} destructive delete must require approval"
            continue
        if op.op_id in _USER_WRITE_OP_IDS:
            assert op.safety_level == "dangerous", f"{op.op_id} should be dangerous"
            assert op.requires_approval, f"{op.op_id} user write must require approval"
            continue
        if op.op_id in _WAIT_AT_DANGEROUS:
            # Their declared facts give ``dangerous``: the ping goes to an
            # address the caller gives, the VPN override sync changes rights,
            # a static route add cannot be undone, and the answer of the two
            # config text reads can hold a secret value.
            assert (op.safety_level, op.requires_approval) == ("dangerous", True)
            continue
        expected = "caution" if op.op_id in _WRITE_OP_IDS else "safe"
        assert op.safety_level == expected, f"{op.op_id} should be safety_level={expected!r}"
        assert not op.requires_approval, f"{op.op_id} should not require approval"


#: The optional parameters of a read that runs with no params too.
_OPTIONAL_READ_PARAMS: dict[str, set[str]] = {"pfsense.config.show": {"section"}}


def test_pfsense_read_ops_parameter_schemas_are_empty() -> None:
    """Read ops need no parameters; every op keeps additionalProperties=False.

    ``pfsense.config.show`` takes one optional parameter, ``section``.
    """
    for op in PFSENSE_OPS:
        schema = op.parameter_schema
        assert schema.get("additionalProperties") is False, (
            f"{op.op_id}: parameter_schema must have additionalProperties=False"
        )
        if (
            op.op_id not in _WRITE_OP_IDS
            and op.op_id not in _DELETE_OP_IDS
            and op.op_id not in _DANGEROUS_OP_IDS
            and op.op_id not in _PARAM_READ_OP_IDS
            and op.op_id not in _USER_WRITE_OP_IDS
        ):
            assert set(schema.get("properties", {})) == _OPTIONAL_READ_PARAMS.get(
                op.op_id, set()
            ), f"{op.op_id}: read-op parameter_schema must have empty properties"
            assert not schema.get("required"), f"{op.op_id}: a read needs no parameter"


def test_pfsense_ops_all_have_llm_instructions() -> None:
    """All ops carry non-empty llm_instructions for agent discoverability."""
    for op in PFSENSE_OPS:
        assert op.llm_instructions, f"{op.op_id}: llm_instructions must not be empty"
        instr = op.llm_instructions
        assert "when_to_use" in instr, f"{op.op_id}: llm_instructions missing when_to_use"
        assert "output_shape" in instr, f"{op.op_id}: llm_instructions missing output_shape"
        assert instr["when_to_use"], f"{op.op_id}: when_to_use must not be empty"


def test_pfsense_ops_correct_group_keys() -> None:
    """Op group_keys match the expected firewall/nat/network/config/identity grouping."""
    expected_groups: dict[str, str] = {
        "pfsense.about": "identity",
        "pfsense.version": "config",
        "pfsense.firewall.rules": "firewall",
        "pfsense.firewall.state": "firewall",
        "pfsense.nat.rules": "nat",
        "pfsense.interface.list": "network",
        "pfsense.gateway.list": "network",
        "pfsense.config.show": "config",
        "pfsense.dhcp.leases": "dhcp",
    }
    op_by_id = {op.op_id: op for op in PFSENSE_OPS}
    for op_id, expected_group in expected_groups.items():
        assert op_id in op_by_id, f"Op {op_id} not found in PFSENSE_OPS"
        actual = op_by_id[op_id].group_key
        assert actual == expected_group, (
            f"{op_id}: expected group_key={expected_group!r}, got {actual!r}"
        )


# ---------------------------------------------------------------------------
# Tests — Full dispatch path (acceptance criteria a, b, d)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_e2e_about_dispatches_ok(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """pfsense.about returns vendor/product/version via fake-shell."""
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": "pfsense.about",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"pfsense.about failed: {result.get('error')}"
    assert result.get("result") is not None
    assert result["result"].get("vendor") == "netgate"
    assert result["result"].get("version") is not None


@pytest.mark.asyncio
async def test_pfsense_e2e_version_dispatches_ok(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """pfsense.version returns version/build/kernel via fake-shell."""
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": "pfsense.version",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"pfsense.version failed: {result.get('error')}"
    assert result.get("result") is not None
    assert result["result"].get("version") == "2.7.2-RELEASE"
    assert "FreeBSD" in (result["result"].get("kernel") or "")


@pytest.mark.asyncio
async def test_pfsense_e2e_firewall_rules_dispatches_ok(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """pfsense.firewall.rules returns parsed rule rows via fake-shell."""
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": "pfsense.firewall.rules",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"pfsense.firewall.rules failed: {result.get('error')}"
    assert result.get("result") is not None
    rows = result["result"].get("rows", [])
    assert len(rows) == 2
    actions = {row["action"] for row in rows}
    assert "pass" in actions
    assert "block" in actions


@pytest.mark.asyncio
async def test_pfsense_e2e_firewall_state_dispatches_ok(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """pfsense.firewall.state returns state-table rows via fake-shell."""
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": "pfsense.firewall.state",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"pfsense.firewall.state failed: {result.get('error')}"
    assert result.get("result") is not None
    rows = result["result"].get("rows", [])
    assert len(rows) == 3
    protos = {row.get("proto") for row in rows}
    assert "tcp" in protos
    assert "udp" in protos


@pytest.mark.asyncio
async def test_pfsense_e2e_nat_rules_dispatches_ok(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """pfsense.nat.rules returns parsed NAT rule rows via fake-shell."""
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": "pfsense.nat.rules",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"pfsense.nat.rules failed: {result.get('error')}"
    assert result.get("result") is not None
    rows = result["result"].get("rows", [])
    assert len(rows) == 1
    assert rows[0]["action"] == "nat"


@pytest.mark.asyncio
async def test_pfsense_e2e_interface_list_dispatches_ok(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """pfsense.interface.list returns parsed interface rows via fake-shell."""
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": "pfsense.interface.list",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"pfsense.interface.list failed: {result.get('error')}"
    assert result.get("result") is not None
    rows = result["result"].get("rows", [])
    # Two interfaces in fixture: em0 + lo0
    assert len(rows) >= 2
    names = {row.get("name") for row in rows}
    assert "em0" in names


@pytest.mark.asyncio
async def test_pfsense_e2e_gateway_list_dispatches_ok(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """pfsense.gateway.list returns parsed gateway rows via fake-shell."""
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": "pfsense.gateway.list",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"pfsense.gateway.list failed: {result.get('error')}"
    assert result.get("result") is not None
    rows = result["result"].get("rows", [])
    assert len(rows) == 1
    assert rows[0]["name"] == "WAN_DHCP"
    assert rows[0]["defaultgw"] is True
    # Live dpinger health merged from the second command.
    assert rows[0]["status"] == "online"
    assert rows[0]["delay_ms"] == 0.651
    assert rows[0]["loss_pct"] == 0.0
    assert rows[0]["substatus"] == "none"


@pytest.mark.asyncio
async def test_pfsense_e2e_config_show_dispatches_ok(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """pfsense.config.show returns config_xml and length via fake-shell."""
    result = await call_operation_with_approval(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": "pfsense.config.show",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"pfsense.config.show failed: {result.get('error')}"
    assert result.get("result") is not None
    config_xml = result["result"].get("config_xml", "")
    assert "pfsense" in config_xml.lower() or "WAN_DHCP" in config_xml
    assert result["result"].get("length", 0) > 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("op_id", "params"),
    [
        ("pfsense.config.show", {}),
        ("pfsense.config.history", {}),
        ("pfsense.config.history", {"revision": 1763200000}),
    ],
)
async def test_pfsense_e2e_config_text_read_waits_for_a_person(
    pfsense_e2e: _PfsenseE2EBundle,
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
    params: dict[str, Any],
) -> None:
    """A call of a config text read waits for approval, and no command runs."""
    ran = AsyncMock(side_effect=AssertionError("no command may run while the call waits"))
    monkeypatch.setattr(PfSenseConnector, "_run_command", ran)
    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": op_id,
            "target": {"name": _TARGET_NAME},
            "params": params,
        },
    )
    assert result["status"] == "awaiting_approval", result
    assert result.get("extras", {}).get("approval_request_id")
    assert result.get("result") is None
    ran.assert_not_called()


@pytest.mark.asyncio
async def test_pfsense_e2e_config_show_keeps_secrets_out_of_result_and_audit_row(
    pfsense_e2e: _PfsenseE2EBundle,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The handler removes secrets before the result leaves it, so neither the
    caller nor the audit row (``raw_payload`` included) ever holds them.
    Synthetic values only.
    """
    fake_hash = "$2y$10$" + "e" * 53
    fake_psk = "fake-e2e-pre-shared-key"
    config = _FIXTURE_CONFIG_XML.replace(
        "</pfsense>",
        f"  <system><user><name>u1</name><bcrypt-hash>{fake_hash}</bcrypt-hash></user></system>\n"
        f"  <ipsec><phase1><pre-shared-key>{fake_psk}</pre-shared-key></phase1></ipsec>\n"
        "</pfsense>",
    )
    monkeypatch.setitem(_FIXTURE_RESPONSES, "cat /cf/conf/config.xml", config)

    result = await call_operation_with_approval(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": "pfsense.config.show",
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"pfsense.config.show failed: {result.get('error')}"
    body = result["result"]
    assert body["redacted_count"] == 2
    assert "WAN_DHCP" in body["config_xml"]  # normal content still there
    secrets = (fake_hash, fake_psk)
    assert not any(secret in json.dumps(result, default=str) for secret in secrets)

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        db_result = await session.execute(
            select(AuditLog)
            .where(AuditLog.method == "DISPATCH", AuditLog.path == "pfsense.config.show")
            .order_by(AuditLog.occurred_at.desc())
            .limit(1)
        )
        row = db_result.scalar_one()
    stored = json.dumps([row.payload, row.raw_payload, row.redaction_manifest], default=str)
    assert not any(secret in stored for secret in secrets)
    assert "***REDACTED***" in json.dumps(row.raw_payload, default=str)


async def _latest_dispatch_row(op_id: str) -> AuditLog:
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        db_result = await session.execute(
            select(AuditLog)
            .where(AuditLog.method == "DISPATCH", AuditLog.path == op_id)
            .order_by(AuditLog.occurred_at.desc())
            .limit(1)
        )
        return db_result.scalar_one()


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", ["pfsense.user.list", "pfsense.route.static.list"])
async def test_pfsense_e2e_safe_reads_keep_secrets_out_of_result_and_audit_row(
    pfsense_e2e: _PfsenseE2EBundle,
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
) -> None:
    """``pfsense.user.list`` / ``pfsense.route.static.list`` (#3954) return only
    allow-listed fields through the full dispatch path: neither the caller
    nor the audit row holds a secret. Synthetic values only.
    """
    fake_hash = "$2y$10$" + "f" * 53
    fake_psk = "fake-e2e-user-pre-shared-key"
    fake_route_secret = "fake-e2e-route-secret-value"
    config = _FIXTURE_CONFIG_XML.replace(
        "</pfsense>",
        "  <system>\n"
        "    <group><name>vpn-users</name><member>2000</member></group>\n"
        "    <user><name>user-a</name><descr>Example User A</descr><scope>user</scope>"
        f"<uid>2000</uid><bcrypt-hash>{fake_hash}</bcrypt-hash>"
        f"<ipsecpsk>{fake_psk}</ipsecpsk><disabled/></user>\n"
        "  </system>\n"
        "  <staticroutes><route><network>192.0.2.0/24</network>"
        "<gateway>WAN_DHCP</gateway><descr>example route</descr>"
        f"<auth_secret>{fake_route_secret}</auth_secret></route></staticroutes>\n"
        "</pfsense>",
    )
    monkeypatch.setitem(_FIXTURE_RESPONSES, "cat /cf/conf/config.xml", config)

    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": op_id,
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"{op_id} failed: {result.get('error')}"
    rows = result["result"]["rows"]
    if op_id == "pfsense.user.list":
        assert rows == [
            {
                "name": "user-a",
                "descr": "Example User A",
                "scope": "user",
                "disabled": True,
                "expires": None,
                "uid": "2000",
                "groups": ["vpn-users"],
            }
        ]
    else:
        assert rows == [
            {
                "network": "192.0.2.0/24",
                "gateway": "WAN_DHCP",
                "descr": "example route",
                "disabled": False,
            }
        ]
    secrets = (fake_hash, fake_psk, fake_route_secret)
    assert not any(secret in json.dumps(result, default=str) for secret in secrets)

    row = await _latest_dispatch_row(op_id)
    stored = json.dumps([row.payload, row.raw_payload, row.redaction_manifest], default=str)
    assert not any(secret in stored for secret in secrets)


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", ["pfsense.user.list", "pfsense.route.static.list"])
async def test_pfsense_e2e_safe_reads_redact_secret_shapes_in_text_fields(
    pfsense_e2e: _PfsenseE2EBundle,
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
) -> None:
    """A private key in a user ``descr`` and a password in a URL in a route
    ``descr`` come back as ``***REDACTED***`` through the full dispatch path,
    and reach neither the result nor the audit row (``raw_payload`` included).
    Synthetic values only.
    """
    pem_body_line = FAKE_PEM_KEY.splitlines()[1]
    url_password = "fake-e2e-url-pass-0042"
    # Built from pieces, so the source never holds a literal URL with a password.
    url = "".join(("https://", "admin", ":", url_password, "@", "198.51.100.7/api"))
    config = _FIXTURE_CONFIG_XML.replace(
        "</pfsense>",
        "  <system><user><name>user-a</name>"
        f"<descr>{FAKE_PEM_KEY}</descr><uid>2000</uid></user></system>\n"
        "  <staticroutes><route><network>192.0.2.0/24</network>"
        f"<gateway>WAN_DHCP</gateway><descr>{url}</descr></route></staticroutes>\n"
        "</pfsense>",
    )
    monkeypatch.setitem(_FIXTURE_RESPONSES, "cat /cf/conf/config.xml", config)

    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": op_id,
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "ok", f"{op_id} failed: {result.get('error')}"
    (row_out,) = result["result"]["rows"]
    assert row_out["descr"] == "***REDACTED***"
    secrets = (pem_body_line, url_password)
    assert not any(secret in json.dumps(result, default=str) for secret in secrets)

    row = await _latest_dispatch_row(op_id)
    stored = json.dumps([row.payload, row.raw_payload, row.redaction_manifest], default=str)
    assert not any(secret in stored for secret in secrets)


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", ["pfsense.user.list", "pfsense.route.static.list"])
async def test_pfsense_e2e_safe_reads_parse_failure_is_an_error_without_file_content(
    pfsense_e2e: _PfsenseE2EBundle,
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
) -> None:
    """A ``config.xml`` that cannot be parsed fails the call (never an empty
    list), and no part of the file reaches the result or the audit row."""
    fake_hash = "$2y$10$" + "g" * 53
    broken = f"<pfsense><system><user><name>u1</name><bcrypt-hash>{fake_hash}</bcrypt-hash>"
    monkeypatch.setitem(_FIXTURE_RESPONSES, "cat /cf/conf/config.xml", broken)

    result = await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": op_id,
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )
    assert result["status"] == "error"
    assert "PfSenseConfigParseError" in json.dumps(result, default=str)
    assert fake_hash not in json.dumps(result, default=str)

    row = await _latest_dispatch_row(op_id)
    stored = json.dumps([row.payload, row.raw_payload, row.redaction_manifest], default=str)
    assert fake_hash not in stored


# ---------------------------------------------------------------------------
# Acceptance criterion (c) — firewall.state JSONFlux handle path
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_e2e_firewall_state_jsonflux_handle(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """pfsense.firewall.state with the real JsonFluxReducer produces a ResultHandle.

    Exercises acceptance criterion (c): the firewall state table supports
    the JSONFlux handle path.  The test installs the real
    :class:`~meho_backplane.operations.jsonflux_reducer.JsonFluxReducer`
    in force mode (``row_threshold=0``) so the seeded 3-row state table
    materializes into a handle, then asserts:

    * The ``OperationResult.handle`` (top-level ``result["handle"]``) is
      present and non-None.
    * The handle's ``total_rows`` equals the fixture row count (3).
    * The handle's ``sample_rows`` contains up to 5 rows.
    * ``result.result["row_count"]`` is the summary payload the reducer
      returns alongside the handle.

    Teardown restores :class:`PassThroughReducer` so a follow-on test in
    the same session sees the v0.2 default.
    """
    set_default_reducer(JsonFluxReducer(row_threshold=0))
    try:
        result = await call_operation(
            _OPERATOR,
            {
                "connector_id": "pfsense-ssh-2.7",
                "op_id": "pfsense.firewall.state",
                "target": {"name": _TARGET_NAME},
                "params": {},
            },
        )
        assert result["status"] == "ok", (
            f"pfsense.firewall.state (force-handle) failed: {result.get('error')}"
        )

        # The result payload is the reducer's summary (not the raw rows).
        assert result.get("result") is not None
        assert "row_count" in result["result"]
        assert result["result"]["row_count"] == 3

        # The top-level "handle" key must carry the ResultHandle
        # (OperationResult serialises handle as a top-level field, not inside extras).
        handle = result.get("handle")
        assert handle is not None, (
            f"Expected result['handle'] from JsonFluxReducer; got result={result!r}"
        )
        assert handle["total_rows"] == 3
        assert handle["sample_rows"] is not None
    finally:
        set_default_reducer(PassThroughReducer())
        reset_dispatcher_caches()


# ---------------------------------------------------------------------------
# Acceptance criterion (d) — audit row written for every op
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_e2e_dispatch_writes_audit_row(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """Each dispatch inserts an AuditLog row with op_id + target_id + params_hash.

    Dispatches ``pfsense.about`` and asserts:
    * Exactly one new ``AuditLog`` row with ``method='DISPATCH'``
      and ``path == 'pfsense.about'``.
    * ``row.target_id`` is not None (the Target row was resolved).
    * ``row.payload["op_id"]`` equals ``pfsense.about``.
    * ``row.payload["params_hash"]`` is a non-empty string.
    """
    op_id = "pfsense.about"
    sessionmaker = get_sessionmaker()

    async def _count_rows() -> int:
        async with sessionmaker() as session:
            result = await session.execute(
                select(AuditLog).where(
                    AuditLog.method == "DISPATCH",
                    AuditLog.path == op_id,
                )
            )
            return len(list(result.scalars().all()))

    baseline = await _count_rows()

    await call_operation(
        _OPERATOR,
        {
            "connector_id": "pfsense-ssh-2.7",
            "op_id": op_id,
            "target": {"name": _TARGET_NAME},
            "params": {},
        },
    )

    after = await _count_rows()
    assert after == baseline + 1, (
        f"Expected exactly 1 new DISPATCH audit row for {op_id}; baseline={baseline} after={after}"
    )

    # Verify row content.
    async with sessionmaker() as session:
        result = await session.execute(
            select(AuditLog)
            .where(
                AuditLog.method == "DISPATCH",
                AuditLog.path == op_id,
            )
            .order_by(AuditLog.occurred_at.desc())
            .limit(1)
        )
        row = result.scalar_one()

    assert row.target_id is not None, "AuditLog.target_id must not be NULL for a dispatched op"
    assert row.payload.get("op_id") == op_id, (
        f"AuditLog.payload['op_id'] should be {op_id!r}; got {row.payload.get('op_id')!r}"
    )
    params_hash = row.payload.get("params_hash")
    assert params_hash and isinstance(params_hash, str), (
        "AuditLog.payload['params_hash'] must be a non-empty string"
    )


@pytest.mark.asyncio
async def test_pfsense_e2e_all_ops_write_audit_rows(
    pfsense_e2e: _PfsenseE2EBundle,
) -> None:
    """All 11 empty-params pfSense ops each produce an audit row after dispatch.

    Dispatches every op in EXPECTED_OP_IDS and asserts that each one
    inserted at least one ``DISPATCH`` AuditLog row.
    """
    sessionmaker = get_sessionmaker()

    for op_id in EXPECTED_OP_IDS:
        # A config text read waits for a person, so it runs here as approved.
        run = call_operation_with_approval if op_id in _CONFIG_TEXT_READS else call_operation
        result = await run(
            _OPERATOR,
            {
                "connector_id": "pfsense-ssh-2.7",
                "op_id": op_id,
                "target": {"name": _TARGET_NAME},
                "params": {},
            },
        )
        assert result["status"] == "ok", f"Op {op_id} failed: {result.get('error')}"

        async with sessionmaker() as session:
            db_result = await session.execute(
                select(AuditLog).where(
                    AuditLog.method == "DISPATCH",
                    AuditLog.path == op_id,
                )
            )
            rows = list(db_result.scalars().all())
        assert rows, f"No DISPATCH audit row found for op {op_id!r}"
        assert rows[-1].payload.get("op_id") == op_id, f"Audit payload op_id mismatch for {op_id}"
