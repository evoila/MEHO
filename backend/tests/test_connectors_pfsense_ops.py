# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the pfSense read op group (G3.7-T2 #847).

Coverage matrix (per Task #847 acceptance criteria):

* ``parse_pfctl_rules`` -- parses ``pfctl -sr`` output into rule rows;
  action/direction extracted; blank lines and comments skipped;
  empty input returns empty list; malformed lines included with
  ``action=None``.
* ``parse_pfctl_states`` -- parses ``pfctl -ss`` output; proto/iface/
  src/direction/dst extracted; malformed lines included with None fields;
  empty input returns empty list.
* ``parse_pfctl_nat`` -- parses ``pfctl -sn`` output; action extracted
  (``nat``/``rdr``/``binat``/``no_nat``/``no_rdr``); empty returns [].
* ``parse_ifconfig`` -- parses ``ifconfig -a`` output; name/mtu/inet/
  inet6/ether/status/media extracted; hex netmask converted to CIDR;
  multiple interfaces.
* ``_netmask_to_cidr`` -- hex and dotted-decimal forms; invalid returns
  None.
* ``parse_gateways_xml`` -- parses ``<gateways>`` block from full
  config.xml or snippet; ``defaultgw`` bool; empty/malformed XML returns [].
* Bound-method shims on :class:`PfSenseConnector` -- ``version``,
  ``firewall_rules``, ``firewall_state``, ``nat_rules``,
  ``interface_list``, ``gateway_list``, ``config_show``,
  ``dhcp_leases`` -- each runs the correct SSH command, passes stdout
  through the parser, and returns the expected envelope shape.
* ``parse_dhcp_leases`` -- parses an ISC ``dhcpd.leases`` DB; active /
  expired-by-time / free / ``ends never`` states; ``client-hostname``
  nullable; log-structured de-dup to the last block per IP.
* Malformed command output → structured result (no crash); error field
  set on non-zero exit with empty stdout.
* ``PFSENSE_OPS`` registration shape -- every op carries
  ``additionalProperties=False`` on the parameter schema, non-empty
  ``llm_instructions``, and a pfsense-namespace op_id; the read /
  identity ops are ``safety_level='safe'``, the two write ops (#3090)
  are ``safety_level='caution'``, and the two delete ops (#3232) are
  ``safety_level='destructive'`` / ``requires_approval=True``;
  ``firewall``, ``nat``, ``network``, ``config``, ``dhcp``, ``routing``,
  ``alias`` groups are present.
* Registration count -- the ``PFSENSE_OPS`` tuple length matches 13
  (T2 read ops + ``pfsense.dhcp.leases`` #2849 + the two write ops #3090
  + the two governed deletes #3232); the ``pfsense.about`` canary remains
  at index 0.

The ``pfsense.gateway.add`` / ``pfsense.route.static.add`` write-op
behaviour (validation, idempotency guards, config-write failure
propagation, playback-fragment construction) is covered in
``test_connectors_pfsense_write_ops.py``.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import meho_backplane.connectors.pfsense  # noqa: F401 -- import for registry side-effects
from meho_backplane.connectors.pfsense import PFSENSE_OPS, PfSenseConnector
from meho_backplane.connectors.pfsense.ops_mgmt_flow import classify_mgmt_flows
from meho_backplane.connectors.pfsense.ops_read import (
    _netmask_to_cidr,
    parse_dhcp_leases,
    parse_gateway_status,
    parse_gateways_xml,
    parse_ifconfig,
    parse_pfctl_nat,
    parse_pfctl_rules,
    parse_pfctl_states,
)
from meho_backplane.settings import get_settings

# ---------------------------------------------------------------------------
# Environment fixture
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Stub helpers
# ---------------------------------------------------------------------------


@dataclass
class _StubTarget:
    name: str
    host: str
    port: int | None
    # A Vault KV-v2 path STRING (#2155). ``_run_command`` is mocked in
    # this suite, so the path is never resolved.
    secret_ref: str


_TARGET = _StubTarget(
    name="pfsense-test",
    host="pfsense.test.invalid",
    port=22,
    secret_ref="meho/testing/pfsense/pfsense-test",
)


def _proc(stdout: str = "", exit_status: int = 0) -> Any:
    """Stub mimicking asyncssh's SSHCompletedProcess."""
    proc = MagicMock()
    proc.stdout = stdout
    proc.exit_status = exit_status
    return proc


# ---------------------------------------------------------------------------
# parse_pfctl_rules
# ---------------------------------------------------------------------------


def test_parse_pfctl_rules_extracts_pass_in() -> None:
    output = "pass in quick on em0 all\n"
    rows = parse_pfctl_rules(output)
    assert len(rows) == 1
    assert rows[0]["action"] == "pass"
    assert rows[0]["direction"] == "in"
    assert rows[0]["rule"] == "pass in quick on em0 all"


def test_parse_pfctl_rules_extracts_block_out() -> None:
    output = "block drop out log quick on em0 all\n"
    rows = parse_pfctl_rules(output)
    assert rows[0]["action"] == "block"
    assert rows[0]["direction"] == "out"


def test_parse_pfctl_rules_handles_match_no_direction() -> None:
    output = "match inet from any to any scrub (no-df)\n"
    rows = parse_pfctl_rules(output)
    assert rows[0]["action"] == "match"
    assert rows[0]["direction"] is None


def test_parse_pfctl_rules_skips_blank_and_comment_lines() -> None:
    output = "\n# comment\npass out all\n\n"
    rows = parse_pfctl_rules(output)
    assert len(rows) == 1
    assert rows[0]["action"] == "pass"


def test_parse_pfctl_rules_empty_input_returns_empty_list() -> None:
    assert parse_pfctl_rules("") == []
    assert parse_pfctl_rules("\n\n") == []


def test_parse_pfctl_rules_unrecognised_line_included_with_none_action() -> None:
    output = "unknown_token foo bar\n"
    rows = parse_pfctl_rules(output)
    assert len(rows) == 1
    assert rows[0]["action"] is None
    assert rows[0]["rule"] == "unknown_token foo bar"


def test_parse_pfctl_rules_multiple_rules() -> None:
    output = (
        "pass in quick on em0 proto tcp from any to any port = 80\n"
        "block drop in log quick on em0 proto tcp from <bruteforce> to any port = 22\n"
        "pass out all keep state\n"
    )
    rows = parse_pfctl_rules(output)
    assert len(rows) == 3
    assert rows[0]["action"] == "pass"
    assert rows[1]["action"] == "block"
    assert rows[2]["action"] == "pass"


# ---------------------------------------------------------------------------
# parse_pfctl_states
# ---------------------------------------------------------------------------


def test_parse_pfctl_states_extracts_tcp_state() -> None:
    # Real pfctl -ss format is INTERFACE first, protocol second (pfSense 2.7;
    # pf state format, redmine #2121). ``em0 tcp <ep1> <- <ep2>  <state>``.
    output = "em0 tcp 93.184.216.34:443 <- 10.0.0.1:50234  ESTABLISHED:ESTABLISHED\n"
    rows = parse_pfctl_states(output)
    assert len(rows) == 1
    assert rows[0]["proto"] == "tcp"
    assert rows[0]["iface"] == "em0"
    assert rows[0]["src"] == "93.184.216.34:443"
    assert rows[0]["direction"] == "<-"
    assert rows[0]["dst"] == "10.0.0.1:50234"


def test_parse_pfctl_states_extracts_bidirectional_arrow() -> None:
    output = "em0 udp 10.0.0.5:1234 <-> 8.8.8.8:53\n"
    rows = parse_pfctl_states(output)
    assert rows[0]["proto"] == "udp"
    assert rows[0]["iface"] == "em0"
    assert rows[0]["direction"] == "<->"


def test_parse_pfctl_states_skips_blank_and_comment_lines() -> None:
    output = "\n# header\nem0 tcp 1.1.1.1:1 -> 2.2.2.2:2\n"
    rows = parse_pfctl_states(output)
    assert len(rows) == 1


def test_parse_pfctl_states_empty_input_returns_empty_list() -> None:
    assert parse_pfctl_states("") == []


def test_parse_pfctl_states_malformed_line_included_with_none_fields() -> None:
    output = "this is not a state line\n"
    rows = parse_pfctl_states(output)
    assert len(rows) == 1
    assert rows[0]["proto"] is None
    assert rows[0]["state"] == "this is not a state line"


def test_parse_pfctl_states_nat_translated_first_endpoint_is_unparsed() -> None:
    # pfSense renders a NAT-translated endpoint as ``addr:port (xlate:port)``.
    # On the FIRST (server) endpoint the parenthetical breaks the pattern, so
    # the row is returned unparsed (proto=None) rather than misparsed. The
    # mgmt_flow classifier counts these via ``unparsed_lines`` (see below), so
    # such a state is never silently dropped into a clean summary.
    output = (
        "em0 tcp 203.0.113.5:443 (10.0.0.5:443) <- 198.51.100.2:51234  ESTABLISHED:ESTABLISHED\n"
    )
    rows = parse_pfctl_states(output)
    assert len(rows) == 1
    assert rows[0]["proto"] is None
    assert rows[0]["state"] == output.strip()


def test_parse_pfctl_states_returns_total_matching_row_count() -> None:
    output = (
        "em0 tcp 10.0.0.2:80 <- 10.0.0.1:1  ESTABLISHED:ESTABLISHED\n"
        "em0 tcp 10.0.0.2:443 <- 10.0.0.1:2  ESTABLISHED:ESTABLISHED\n"
        "em0 udp 10.0.0.1:53 -> 8.8.8.8:53\n"
    )
    rows = parse_pfctl_states(output)
    assert len(rows) == 3


# ---------------------------------------------------------------------------
# parse_pfctl_nat
# ---------------------------------------------------------------------------


def test_parse_pfctl_nat_extracts_nat_rule() -> None:
    output = "nat on em0 inet from 192.168.1.0/24 to any -> (em0)\n"
    rows = parse_pfctl_nat(output)
    assert len(rows) == 1
    assert rows[0]["action"] == "nat"


def test_parse_pfctl_nat_extracts_rdr_rule() -> None:
    output = "rdr on em0 proto tcp from any to any port = 80 -> 10.0.0.100 port 8080\n"
    rows = parse_pfctl_nat(output)
    assert rows[0]["action"] == "rdr"


def test_parse_pfctl_nat_normalises_no_nat_to_underscore() -> None:
    output = "no nat on em0 from 10.0.0.0/8 to 10.0.0.0/8\n"
    rows = parse_pfctl_nat(output)
    assert rows[0]["action"] == "no_nat"


def test_parse_pfctl_nat_empty_input_returns_empty_list() -> None:
    assert parse_pfctl_nat("") == []


# ---------------------------------------------------------------------------
# _netmask_to_cidr
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "netmask, expected",
    [
        ("0xffffff00", 24),
        ("0xffff0000", 16),
        ("0xffffffff", 32),
        ("0x00000000", 0),
        ("255.255.255.0", 24),
        ("255.255.0.0", 16),
        ("255.0.0.0", 8),
        ("garbage", None),
        ("0xinvalid", None),
    ],
)
def test_netmask_to_cidr(netmask: str, expected: int | None) -> None:
    assert _netmask_to_cidr(netmask) == expected


# ---------------------------------------------------------------------------
# parse_ifconfig
# ---------------------------------------------------------------------------

_IFCONFIG_SAMPLE = """\
em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 08:00:27:1a:2b:3c
\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1
\tstatus: active
"""


def test_parse_ifconfig_extracts_two_interfaces() -> None:
    ifaces = parse_ifconfig(_IFCONFIG_SAMPLE)
    names = [i["name"] for i in ifaces]
    assert "em0" in names
    assert "lo0" in names


def test_parse_ifconfig_extracts_inet_with_cidr() -> None:
    ifaces = parse_ifconfig(_IFCONFIG_SAMPLE)
    em0 = next(i for i in ifaces if i["name"] == "em0")
    assert "192.168.1.1/24" in em0["inet"]


def test_parse_ifconfig_extracts_ether() -> None:
    ifaces = parse_ifconfig(_IFCONFIG_SAMPLE)
    em0 = next(i for i in ifaces if i["name"] == "em0")
    assert em0["ether"] == "08:00:27:1a:2b:3c"


def test_parse_ifconfig_extracts_ether_uppercase() -> None:
    """Regex must match uppercase MAC hex digits (e.g. VMware/Hyper-V vNICs)."""
    output = (
        "vmx0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n"
        "\tether 00:0C:29:AB:CD:EF\n"
        "\tinet 10.0.0.2 netmask 0xffffff00\n"
        "\tstatus: active\n"
    )
    ifaces = parse_ifconfig(output)
    assert len(ifaces) == 1
    assert ifaces[0]["ether"] == "00:0C:29:AB:CD:EF"


def test_parse_ifconfig_extracts_status() -> None:
    ifaces = parse_ifconfig(_IFCONFIG_SAMPLE)
    em0 = next(i for i in ifaces if i["name"] == "em0")
    assert em0["status"] == "active"


def test_parse_ifconfig_extracts_media() -> None:
    ifaces = parse_ifconfig(_IFCONFIG_SAMPLE)
    em0 = next(i for i in ifaces if i["name"] == "em0")
    assert "Ethernet" in em0["media"]


def test_parse_ifconfig_extracts_inet6() -> None:
    ifaces = parse_ifconfig(_IFCONFIG_SAMPLE)
    lo0 = next(i for i in ifaces if i["name"] == "lo0")
    assert "::1" in lo0["inet6"]


def test_parse_ifconfig_loopback_has_no_ether() -> None:
    ifaces = parse_ifconfig(_IFCONFIG_SAMPLE)
    lo0 = next(i for i in ifaces if i["name"] == "lo0")
    assert lo0["ether"] is None


def test_parse_ifconfig_empty_input_returns_empty_list() -> None:
    assert parse_ifconfig("") == []


def test_parse_ifconfig_interface_without_inet_has_empty_list() -> None:
    output = (
        "tun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> metric 0 mtu 1500\n"
        "\tstatus: no carrier\n"
    )
    ifaces = parse_ifconfig(output)
    assert ifaces[0]["inet"] == []
    assert ifaces[0]["inet6"] == []


# ---------------------------------------------------------------------------
# parse_gateways_xml
# ---------------------------------------------------------------------------

_GATEWAY_XML_SNIPPET = """<gateways>
  <gateway_item>
    <name>WAN_DHCP</name>
    <interface>wan</interface>
    <gateway>192.168.0.1</gateway>
    <monitor>192.168.0.1</monitor>
    <descr>Interface WAN Gateway</descr>
    <defaultgw/>
  </gateway_item>
  <gateway_item>
    <name>LAN_GW</name>
    <interface>lan</interface>
    <gateway>10.0.0.254</gateway>
    <descr>LAN Gateway</descr>
  </gateway_item>
</gateways>"""

_CONFIG_XML_WITH_GATEWAYS = f"""<?xml version="1.0"?>
<pfsense>
  <version>22.8</version>
  {_GATEWAY_XML_SNIPPET}
</pfsense>"""


def test_parse_gateways_xml_extracts_gateway_name() -> None:
    rows = parse_gateways_xml(_GATEWAY_XML_SNIPPET)
    names = [r["name"] for r in rows]
    assert "WAN_DHCP" in names
    assert "LAN_GW" in names


def test_parse_gateways_xml_defaultgw_is_true_when_element_present() -> None:
    rows = parse_gateways_xml(_GATEWAY_XML_SNIPPET)
    wan = next(r for r in rows if r["name"] == "WAN_DHCP")
    assert wan["defaultgw"] is True


def test_parse_gateways_xml_defaultgw_is_false_when_element_absent() -> None:
    rows = parse_gateways_xml(_GATEWAY_XML_SNIPPET)
    lan = next(r for r in rows if r["name"] == "LAN_GW")
    assert lan["defaultgw"] is False


def test_parse_gateways_xml_extracts_gateway_ip() -> None:
    rows = parse_gateways_xml(_GATEWAY_XML_SNIPPET)
    wan = next(r for r in rows if r["name"] == "WAN_DHCP")
    assert wan["gateway"] == "192.168.0.1"
    assert wan["interface"] == "wan"


def test_parse_gateways_xml_missing_optional_tag_returns_none() -> None:
    rows = parse_gateways_xml(_GATEWAY_XML_SNIPPET)
    lan = next(r for r in rows if r["name"] == "LAN_GW")
    assert lan["monitor"] is None


def test_parse_gateways_xml_parses_full_config_xml() -> None:
    rows = parse_gateways_xml(_CONFIG_XML_WITH_GATEWAYS)
    assert len(rows) == 2


def test_parse_gateways_xml_empty_input_returns_empty_list() -> None:
    assert parse_gateways_xml("") == []


def test_parse_gateways_xml_malformed_xml_returns_empty_list() -> None:
    assert parse_gateways_xml("<not closed xml") == []


def test_parse_gateways_xml_no_gateways_block_returns_empty_list() -> None:
    assert parse_gateways_xml("<pfsense><version>22.8</version></pfsense>") == []


# ---------------------------------------------------------------------------
# parse_gateway_status
# ---------------------------------------------------------------------------

# Captured ``pfSsh.php playback gatewaystatus`` output (whitespace-padded
# table from pfSense's ``return_gateways_status_text``). One healthy
# gateway, one online-with-warning gateway, one down gateway.
_GATEWAY_STATUS_SAMPLE = """\
Name          Monitor         Source          Delay      StdDev     Loss     Status    Substatus
WAN_DHCP      192.168.0.1     192.168.0.100   0.651ms    0.112ms    0.0%     online    none
VPN_GW        10.8.0.1        10.8.0.2        54.926ms   11.309ms   0.0%     online    delay
WANGW_LTE     1.1.1.1         10.0.5.1        0ms        0ms        100%     down      highloss
"""


def test_parse_gateway_status_keys_by_gateway_name() -> None:
    status = parse_gateway_status(_GATEWAY_STATUS_SAMPLE)
    assert set(status) == {"WAN_DHCP", "VPN_GW", "WANGW_LTE"}


def test_parse_gateway_status_online_gateway_fields() -> None:
    status = parse_gateway_status(_GATEWAY_STATUS_SAMPLE)
    wan = status["WAN_DHCP"]
    assert wan["status"] == "online"
    assert wan["delay_ms"] == 0.651
    assert wan["stddev_ms"] == 0.112
    assert wan["loss_pct"] == 0.0
    assert wan["substatus"] == "none"


def test_parse_gateway_status_down_gateway_fields() -> None:
    status = parse_gateway_status(_GATEWAY_STATUS_SAMPLE)
    lte = status["WANGW_LTE"]
    assert lte["status"] == "down"
    assert lte["loss_pct"] == 100.0
    assert lte["delay_ms"] == 0.0
    assert lte["substatus"] == "highloss"


def test_parse_gateway_status_metric_fields_are_float() -> None:
    vpn = parse_gateway_status(_GATEWAY_STATUS_SAMPLE)["VPN_GW"]
    assert isinstance(vpn["delay_ms"], float)
    assert isinstance(vpn["stddev_ms"], float)
    assert isinstance(vpn["loss_pct"], float)
    assert vpn["delay_ms"] == 54.926


def test_parse_gateway_status_skips_header_row() -> None:
    status = parse_gateway_status(_GATEWAY_STATUS_SAMPLE)
    assert "Name" not in status


def test_parse_gateway_status_empty_input_returns_empty_dict() -> None:
    assert parse_gateway_status("") == {}
    assert parse_gateway_status("\n\n") == {}


def test_parse_gateway_status_short_line_skipped_without_crash() -> None:
    # A line that does not split into the expected 8 columns is ignored.
    output = (
        "Name Monitor Source Delay StdDev Loss Status Substatus\n"
        "PARTIAL 10.0.0.1 online\n"
        "WAN_DHCP 1.1.1.1 10.0.0.2 0.6ms 0.1ms 0.0% online none\n"
    )
    status = parse_gateway_status(output)
    assert set(status) == {"WAN_DHCP"}


def test_parse_gateway_status_unparseable_metric_becomes_none() -> None:
    output = (
        "Name Monitor Source Delay StdDev Loss Status Substatus\n"
        "PENDING_GW 1.1.1.1 10.0.0.2 ~ms ~ms ~% pending none\n"
    )
    row = parse_gateway_status(output)["PENDING_GW"]
    assert row["delay_ms"] is None
    assert row["loss_pct"] is None
    assert row["status"] == "pending"


# ---------------------------------------------------------------------------
# Bound-method shims -- pfsense_version
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_version_returns_structured_version() -> None:
    connector = PfSenseConnector()
    version_content = (
        "2.7.2-RELEASE (amd64)\nbuilt on Fri Jan 12 18:00:00 UTC 2024\nFreeBSD 14.1-RELEASE-p5 #1\n"
    )
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(version_content)
        result = await connector.get_version(_TARGET, {})
    mock_cmd.assert_awaited_once_with(_TARGET, "cat /etc/version", operator=None)
    assert result["version"] == "2.7.2-RELEASE"
    assert result["kernel"] == "FreeBSD 14.1-RELEASE-p5"
    assert "error" not in result or result.get("error") is None


@pytest.mark.asyncio
async def test_pfsense_version_returns_error_on_empty_stdout() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc("", exit_status=1)
        result = await connector.get_version(_TARGET, {})
    assert result["version"] is None
    assert "error" in result


# ---------------------------------------------------------------------------
# Bound-method shims -- pfsense_firewall_rules
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_firewall_rules_runs_pfctl_sr() -> None:
    connector = PfSenseConnector()
    pfctl_output = "pass out all keep state\nblock drop in quick on em0 from any to any port = 22\n"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(pfctl_output)
        result = await connector.firewall_rules(_TARGET, {})
    mock_cmd.assert_awaited_once_with(_TARGET, "pfctl -sr", operator=None)
    assert result["total"] == 2
    assert result["rows"][0]["action"] == "pass"
    assert result["rows"][1]["action"] == "block"


@pytest.mark.asyncio
async def test_pfsense_firewall_rules_returns_error_on_failure() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc("", exit_status=1)
        result = await connector.firewall_rules(_TARGET, {})
    assert result["rows"] == []
    assert result["total"] == 0
    assert "error" in result


# ---------------------------------------------------------------------------
# Bound-method shims -- pfsense_firewall_state
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_firewall_state_runs_pfctl_ss() -> None:
    connector = PfSenseConnector()
    # Real captured pfctl -ss format: interface first, protocol second.
    state_output = (
        "em0 tcp 1.2.3.4:443 <- 10.0.0.1:5000  ESTABLISHED:ESTABLISHED\n"
        "em0 udp 10.0.0.2:1234 -> 8.8.8.8:53\n"
    )
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(state_output)
        result = await connector.firewall_state(_TARGET, {})
    mock_cmd.assert_awaited_once_with(_TARGET, "pfctl -ss", operator=None)
    assert result["total"] == 2
    assert result["rows"][0]["proto"] == "tcp"
    assert result["rows"][0]["iface"] == "em0"
    assert result["rows"][1]["proto"] == "udp"


@pytest.mark.asyncio
async def test_pfsense_firewall_state_returns_rows_and_total() -> None:
    """The state handler always returns both ``rows`` and ``total`` keys."""
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc("")
        result = await connector.firewall_state(_TARGET, {})
    assert "rows" in result
    assert "total" in result


# ---------------------------------------------------------------------------
# Bound-method shims -- pfsense_nat_rules
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_nat_rules_runs_pfctl_sn() -> None:
    connector = PfSenseConnector()
    nat_output = "nat on em0 inet from 192.168.0.0/24 to any -> (em0)\n"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(nat_output)
        result = await connector.nat_rules(_TARGET, {})
    mock_cmd.assert_awaited_once_with(_TARGET, "pfctl -sn", operator=None)
    assert result["total"] == 1
    assert result["rows"][0]["action"] == "nat"


# ---------------------------------------------------------------------------
# Bound-method shims -- pfsense_interface_list
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_interface_list_runs_ifconfig_a() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(_IFCONFIG_SAMPLE)
        result = await connector.interface_list(_TARGET, {})
    mock_cmd.assert_awaited_once_with(_TARGET, "ifconfig -a", operator=None)
    assert result["total"] == 2
    names = [r["name"] for r in result["rows"]]
    assert "em0" in names
    assert "lo0" in names


@pytest.mark.asyncio
async def test_pfsense_interface_list_empty_output_returns_empty_rows() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc("")
        result = await connector.interface_list(_TARGET, {})
    assert result["rows"] == []
    assert result["total"] == 0


# ---------------------------------------------------------------------------
# Bound-method shims -- pfsense_gateway_list
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_gateway_list_runs_both_commands() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [
            _proc(_CONFIG_XML_WITH_GATEWAYS),
            _proc(_GATEWAY_STATUS_SAMPLE),
        ]
        result = await connector.gateway_list(_TARGET, {})
    commands = [call.args[1] for call in mock_cmd.await_args_list]
    assert commands == ["cat /cf/conf/config.xml", "pfSsh.php playback gatewaystatus"]
    assert result["total"] == 2
    names = [r["name"] for r in result["rows"]]
    assert "WAN_DHCP" in names


@pytest.mark.asyncio
async def test_pfsense_gateway_list_merges_live_dpinger_status() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [
            _proc(_CONFIG_XML_WITH_GATEWAYS),
            _proc(_GATEWAY_STATUS_SAMPLE),
        ]
        result = await connector.gateway_list(_TARGET, {})
    wan = next(r for r in result["rows"] if r["name"] == "WAN_DHCP")
    assert wan["status"] == "online"
    assert wan["delay_ms"] == 0.651
    assert wan["stddev_ms"] == 0.112
    assert wan["loss_pct"] == 0.0
    assert wan["substatus"] == "none"
    # Static config fields are preserved alongside the live overlay.
    assert wan["interface"] == "wan"
    assert wan["defaultgw"] is True


@pytest.mark.asyncio
async def test_pfsense_gateway_list_unmonitored_gateway_has_null_health() -> None:
    # LAN_GW is in config.xml but absent from the gatewaystatus sample.
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [
            _proc(_CONFIG_XML_WITH_GATEWAYS),
            _proc(_GATEWAY_STATUS_SAMPLE),
        ]
        result = await connector.gateway_list(_TARGET, {})
    lan = next(r for r in result["rows"] if r["name"] == "LAN_GW")
    assert lan["status"] is None
    assert lan["delay_ms"] is None
    assert lan["stddev_ms"] is None
    assert lan["loss_pct"] is None
    assert lan["substatus"] is None
    # The unmonitored gateway is never dropped.
    assert lan["gateway"] == "10.0.0.254"


@pytest.mark.asyncio
async def test_pfsense_gateway_list_status_command_failure_degrades_to_null() -> None:
    # A failed gatewaystatus command must not lose the config listing.
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [
            _proc(_CONFIG_XML_WITH_GATEWAYS),
            _proc("", exit_status=127),
        ]
        result = await connector.gateway_list(_TARGET, {})
    assert result["total"] == 2
    assert all(row["status"] is None for row in result["rows"])
    assert "error" not in result


@pytest.mark.asyncio
async def test_pfsense_gateway_list_malformed_xml_returns_empty_rows() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.side_effect = [_proc("<broken xml"), _proc(_GATEWAY_STATUS_SAMPLE)]
        result = await connector.gateway_list(_TARGET, {})
    assert result["rows"] == []
    assert result["total"] == 0


def test_pfsense_gateway_list_response_schema_accepts_merged_rows() -> None:
    """The updated response_schema declares the merged live-health fields."""
    from jsonschema import Draft202012Validator

    op = next(o for o in PFSENSE_OPS if o.op_id == "pfsense.gateway.list")
    assert op.response_schema is not None
    payload = {
        "rows": [
            {
                "name": "WAN_DHCP",
                "interface": "wan",
                "gateway": "192.168.0.1",
                "monitor": "192.168.0.1",
                "descr": "WAN gateway",
                "defaultgw": True,
                "status": "online",
                "delay_ms": 0.651,
                "stddev_ms": 0.112,
                "loss_pct": 0.0,
                "substatus": "none",
            },
            {
                "name": "LAN_GW",
                "interface": "lan",
                "gateway": "10.0.0.254",
                "monitor": None,
                "descr": None,
                "defaultgw": False,
                "status": None,
                "delay_ms": None,
                "stddev_ms": None,
                "loss_pct": None,
                "substatus": None,
            },
        ],
        "total": 2,
    }
    # Raises jsonschema.ValidationError if the declared types reject the row.
    Draft202012Validator(op.response_schema).validate(payload)
    # The numeric health fields are genuinely constrained (not just waved
    # through by additionalProperties) -- a string delay_ms is rejected.
    bad = {"rows": [{"name": "X", "delay_ms": "not-a-number"}], "total": 1}
    assert not Draft202012Validator(op.response_schema).is_valid(bad)


# ---------------------------------------------------------------------------
# Bound-method shims -- pfsense_config_show
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_config_show_returns_xml_and_length() -> None:
    connector = PfSenseConnector()
    xml_content = "<pfsense><version>22.8</version></pfsense>"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(xml_content)
        result = await connector.config_show(_TARGET, {})
    mock_cmd.assert_awaited_once_with(_TARGET, "cat /cf/conf/config.xml", operator=None)
    assert result["config_xml"] == xml_content
    assert result["length"] == len(xml_content)


@pytest.mark.asyncio
async def test_pfsense_config_show_returns_error_on_failure() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc("", exit_status=2)
        result = await connector.config_show(_TARGET, {})
    assert result["config_xml"] is None
    assert "error" in result


# ---------------------------------------------------------------------------
# parse_dhcp_leases
# ---------------------------------------------------------------------------

# A captured-shape ISC dhcpd.leases fixture: an active lease (ends in the
# far future), an active lease whose ends is in the past (→ expired), a
# free lease, an active lease with no client-hostname, an ``ends never``
# lease, and a duplicate IP whose second (last) block must win. Bracketed
# by a comment and a non-lease block that must both be ignored.
_DHCP_LEASES_SAMPLE = """\
# The format of this file is documented in the dhcpd.leases(5) manual page.
server-duid "\\000\\001\\000\\001-abc";

lease 192.168.1.100 {
  starts 3 2026/08/12 10:00:00;
  ends 5 2099/01/01 00:00:00;
  cltt 3 2026/08/12 10:00:00;
  binding state active;
  next binding state free;
  hardware ethernet 08:00:27:aa:bb:cc;
  client-hostname "laptop";
}
lease 192.168.1.101 {
  starts 3 2000/01/01 08:00:00;
  ends 3 2000/01/01 09:00:00;
  binding state active;
  hardware ethernet 08:00:27:11:22:33;
  client-hostname "old-host";
}
lease 192.168.1.102 {
  starts 3 2026/08/12 07:00:00;
  ends 3 2026/08/12 08:00:00;
  binding state free;
  hardware ethernet 08:00:27:44:55:66;
}
lease 192.168.1.103 {
  starts 3 2026/08/12 07:00:00;
  ends never;
  binding state active;
  hardware ethernet 08:00:27:77:88:99;
  client-hostname "gateway";
}
lease 192.168.1.100 {
  starts 4 2026/08/13 10:00:00;
  ends 6 2099/06/01 22:00:00;
  binding state active;
  hardware ethernet 08:00:27:aa:bb:cc;
  client-hostname "laptop-renewed";
}
"""

# A now between the 2000 (expired) and 2099 (active) fixture timestamps,
# so the active/expired split is deterministic regardless of wall-clock.
_DHCP_NOW = datetime(2026, 8, 12, 12, 0, 0, tzinfo=UTC)


def _lease_by_ip(rows: list[dict[str, Any]], ip: str) -> dict[str, Any]:
    return next(r for r in rows if r["ip"] == ip)


def test_parse_dhcp_leases_extracts_all_fields() -> None:
    rows = parse_dhcp_leases(_DHCP_LEASES_SAMPLE, now=_DHCP_NOW)
    lease = _lease_by_ip(rows, "192.168.1.101")
    assert lease["mac"] == "08:00:27:11:22:33"
    assert lease["hostname"] == "old-host"
    assert lease["starts"] == "2000/01/01 08:00:00"
    assert lease["ends"] == "2000/01/01 09:00:00"


def test_parse_dhcp_leases_active_lease_stays_active() -> None:
    rows = parse_dhcp_leases(_DHCP_LEASES_SAMPLE, now=_DHCP_NOW)
    assert _lease_by_ip(rows, "192.168.1.100")["binding_state"] == "active"


def test_parse_dhcp_leases_past_ends_active_is_expired() -> None:
    """An ``active`` lease whose ``ends`` is in the past reads as expired."""
    rows = parse_dhcp_leases(_DHCP_LEASES_SAMPLE, now=_DHCP_NOW)
    assert _lease_by_ip(rows, "192.168.1.101")["binding_state"] == "expired"


def test_parse_dhcp_leases_free_state_passes_through() -> None:
    rows = parse_dhcp_leases(_DHCP_LEASES_SAMPLE, now=_DHCP_NOW)
    assert _lease_by_ip(rows, "192.168.1.102")["binding_state"] == "free"


def test_parse_dhcp_leases_missing_client_hostname_is_none() -> None:
    rows = parse_dhcp_leases(_DHCP_LEASES_SAMPLE, now=_DHCP_NOW)
    assert _lease_by_ip(rows, "192.168.1.102")["hostname"] is None


def test_parse_dhcp_leases_ends_never_stays_active() -> None:
    rows = parse_dhcp_leases(_DHCP_LEASES_SAMPLE, now=_DHCP_NOW)
    lease = _lease_by_ip(rows, "192.168.1.103")
    assert lease["ends"] == "never"
    assert lease["binding_state"] == "active"


def test_parse_dhcp_leases_dedupes_to_last_block_per_ip() -> None:
    """The lease DB is log-structured; the last block for an IP wins."""
    rows = parse_dhcp_leases(_DHCP_LEASES_SAMPLE, now=_DHCP_NOW)
    matches = [r for r in rows if r["ip"] == "192.168.1.100"]
    assert len(matches) == 1
    assert matches[0]["hostname"] == "laptop-renewed"
    assert matches[0]["starts"] == "2026/08/13 10:00:00"


def test_parse_dhcp_leases_strips_weekday_index_from_timestamps() -> None:
    rows = parse_dhcp_leases(_DHCP_LEASES_SAMPLE, now=_DHCP_NOW)
    # .103's winning line is ``starts 3 2026/08/12 07:00:00;`` — the leading
    # weekday ``3`` is dropped, leaving the bare UTC timestamp.
    assert _lease_by_ip(rows, "192.168.1.103")["starts"] == "2026/08/12 07:00:00"


def test_parse_dhcp_leases_ignores_non_lease_blocks() -> None:
    rows = parse_dhcp_leases(_DHCP_LEASES_SAMPLE, now=_DHCP_NOW)
    # server-duid + the comment line contribute no rows; 4 distinct IPs.
    assert {r["ip"] for r in rows} == {
        "192.168.1.100",
        "192.168.1.101",
        "192.168.1.102",
        "192.168.1.103",
    }


def test_parse_dhcp_leases_empty_input_returns_empty_list() -> None:
    assert parse_dhcp_leases("") == []
    assert parse_dhcp_leases("\n\n# just a comment\n") == []


def test_parse_dhcp_leases_drops_unterminated_trailing_block() -> None:
    """A block dhcpd was mid-write on (no closing brace) is not emitted."""
    text = "lease 10.0.0.1 {\n  binding state active;\n  hardware ethernet 00:11:22:33:44:55;\n"
    assert parse_dhcp_leases(text, now=_DHCP_NOW) == []


def test_parse_dhcp_leases_now_defaults_to_current_utc() -> None:
    """Without an injected ``now`` a far-past active lease reads expired."""
    text = (
        "lease 10.0.0.9 {\n"
        "  starts 3 2000/01/01 00:00:00;\n"
        "  ends 3 2000/01/01 01:00:00;\n"
        "  binding state active;\n"
        "  hardware ethernet 00:11:22:33:44:55;\n"
        "}\n"
    )
    rows = parse_dhcp_leases(text)
    assert rows[0]["binding_state"] == "expired"


# ---------------------------------------------------------------------------
# Bound-method shim -- pfsense_dhcp_leases
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pfsense_dhcp_leases_reads_lease_db() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(_DHCP_LEASES_SAMPLE)
        result = await connector.dhcp_leases(_TARGET, {})
    mock_cmd.assert_awaited_once_with(_TARGET, "cat /var/dhcpd/var/db/dhcpd.leases", operator=None)
    assert result["total"] == 4
    ips = {row["ip"] for row in result["rows"]}
    assert "192.168.1.103" in ips


@pytest.mark.asyncio
async def test_pfsense_dhcp_leases_returns_error_on_failure() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc("", exit_status=1)
        result = await connector.dhcp_leases(_TARGET, {})
    assert result["rows"] == []
    assert result["total"] == 0
    assert "error" in result


@pytest.mark.asyncio
async def test_pfsense_dhcp_leases_empty_file_returns_empty_rows() -> None:
    """An empty (exit 0) lease DB — DHCP enabled, no leases yet — is not an error."""
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc("")
        result = await connector.dhcp_leases(_TARGET, {})
    assert result["rows"] == []
    assert result["total"] == 0
    assert "error" not in result


@pytest.mark.asyncio
async def test_pfsense_dhcp_leases_response_schema_matches_handler_rows() -> None:
    """The registered op's response_schema row keys match the handler output."""
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(_DHCP_LEASES_SAMPLE)
        result = await connector.dhcp_leases(_TARGET, {})
    handler_row_keys = set(result["rows"][0].keys())

    op = next(o for o in PFSENSE_OPS if o.op_id == "pfsense.dhcp.leases")
    assert op.response_schema is not None
    schema_row_keys = set(op.response_schema["properties"]["rows"]["items"]["properties"].keys())
    assert (
        schema_row_keys
        == handler_row_keys
        == {
            "ip",
            "mac",
            "hostname",
            "starts",
            "ends",
            "binding_state",
        }
    )


# ---------------------------------------------------------------------------
# PFSENSE_OPS registration shape
# ---------------------------------------------------------------------------


def test_pfsense_ops_has_thirty_two_entries() -> None:
    """canary + 7 reads + dhcp.leases (#2849) + 2 writes (#3090) + 2 deletes (#3232)
    + 3 teardown-inverse deletes (#3313) + mgmt_flow.summary
    + user.list / route.static.list (#3954) + filter.rule.add / .delete (#3850)
    + user.disable / user.enable (#3937) + diag.ping (#3965)
    + openvpn.clients / openvpn.log (#4093)
    + address.next_free / csc.sync / user.create / user.delete / rule.sync (#3993)
    + config.history (#4989) = 32."""
    assert len(PFSENSE_OPS) == 32


def test_pfsense_ops_about_is_first() -> None:
    assert PFSENSE_OPS[0].op_id == "pfsense.about"


def test_pfsense_ops_all_have_pfsense_namespace() -> None:
    for op in PFSENSE_OPS:
        assert op.op_id.startswith("pfsense."), f"{op.op_id!r} lacks pfsense. prefix"


#: The mutating ops (#3090) -- classified ``caution`` (additive config
#: write), unlike the read/identity surface which is ``safe``.
_WRITE_OP_IDS = {"pfsense.gateway.add", "pfsense.route.static.add"}

#: The governed destructive deletes (#3232 nat/alias; #3313 the three
#: teardown-inverse ops) -- classified ``destructive`` and the only ops that
#: require approval.
_DELETE_OP_IDS = {
    "pfsense.nat.delete",
    "pfsense.alias.delete",
    "pfsense.route.static.delete",
    "pfsense.gateway.delete",
    "pfsense.alias.member.remove",
    "pfsense.filter.rule.delete",
}

#: The governed user writes (#3937) -- ``dangerous`` + requires approval.
_USER_WRITE_OP_IDS = {"pfsense.user.disable", "pfsense.user.enable"}

#: The approval-gated firewall rule add (#3850) -- ``dangerous``.
_DANGEROUS_OP_IDS = {
    "pfsense.filter.rule.add",
    "pfsense.openvpn.user.create",
    "pfsense.openvpn.user.delete",
    "pfsense.openvpn.rule.sync",
}

# Ops whose declared facts give ``dangerous``: the ping (an address the
# firewall connects to), the VPN override sync (it changes rights) and the
# static route add (it cannot be undone). Each waits for approval.
_CALLER_ADDRESS_OP_IDS = {
    "pfsense.diag.ping",
    "pfsense.openvpn.csc.sync",
    "pfsense.route.static.add",
}


# The reads of config text: free text in the answer can hold a secret value,
# so the declared credential fact gives ``dangerous``.
_CONFIG_TEXT_READ_OP_IDS = {"pfsense.config.show", "pfsense.config.history"}


def test_pfsense_read_ops_safe_write_ops_caution_delete_ops_destructive() -> None:
    for op in PFSENSE_OPS:
        if op.op_id in _DANGEROUS_OP_IDS or op.op_id in _CONFIG_TEXT_READ_OP_IDS:
            assert op.safety_level == "dangerous", op.op_id
        elif op.op_id in _DELETE_OP_IDS:
            assert op.safety_level == "destructive", (
                f"{op.op_id!r} delete op should be safety_level='destructive'"
            )
        elif op.op_id in _CALLER_ADDRESS_OP_IDS:
            assert op.safety_level == "dangerous", op.op_id
        elif op.op_id in _WRITE_OP_IDS:
            assert op.safety_level == "caution", f"{op.op_id!r} should be safety_level='caution'"
        elif op.op_id in _USER_WRITE_OP_IDS:
            assert op.safety_level == "dangerous", (
                f"{op.op_id!r} user write should be safety_level='dangerous'"
            )
        else:
            assert op.safety_level == "safe", f"{op.op_id!r} has safety_level != 'safe'"


def test_pfsense_ops_all_parameter_schemas_have_additional_properties_false() -> None:
    for op in PFSENSE_OPS:
        assert op.parameter_schema.get("additionalProperties") is False, (
            f"{op.op_id!r} parameter_schema missing additionalProperties=False"
        )


def test_pfsense_ops_all_have_llm_instructions() -> None:
    for op in PFSENSE_OPS:
        assert op.llm_instructions, f"{op.op_id!r} missing llm_instructions"
        assert op.llm_instructions.get("when_to_use"), (
            f"{op.op_id!r} missing llm_instructions.when_to_use"
        )


def test_pfsense_ops_covers_expected_op_ids() -> None:
    op_ids = {op.op_id for op in PFSENSE_OPS}
    expected = {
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
        "pfsense.config.history",
        "pfsense.gateway.add",
        "pfsense.route.static.add",
        "pfsense.nat.delete",
        "pfsense.alias.delete",
        "pfsense.route.static.delete",
        "pfsense.gateway.delete",
        "pfsense.alias.member.remove",
        "pfsense.filter.rule.add",
        "pfsense.filter.rule.delete",
        "pfsense.mgmt_flow.summary",
        "pfsense.user.disable",
        "pfsense.user.enable",
        "pfsense.diag.ping",
        "pfsense.openvpn.clients",
        "pfsense.openvpn.log",
        "pfsense.openvpn.address.next_free",
        "pfsense.openvpn.csc.sync",
        "pfsense.openvpn.user.create",
        "pfsense.openvpn.user.delete",
        "pfsense.openvpn.rule.sync",
    }
    assert op_ids == expected


def test_pfsense_ops_group_keys_include_new_groups() -> None:
    group_keys = {op.group_key for op in PFSENSE_OPS if op.group_key}
    assert "identity" in group_keys
    assert "firewall" in group_keys
    assert "nat" in group_keys
    assert "network" in group_keys
    assert "config" in group_keys
    assert "dhcp" in group_keys
    assert "routing" in group_keys
    assert "alias" in group_keys
    assert "users" in group_keys
    assert "diagnostics" in group_keys


def test_pfsense_ops_handler_attrs_exist_on_connector() -> None:
    """Every ``handler_attr`` in PFSENSE_OPS resolves to a method on PfSenseConnector."""
    for op in PFSENSE_OPS:
        assert hasattr(PfSenseConnector, op.handler_attr), (
            f"{op.op_id!r}: PfSenseConnector has no attr {op.handler_attr!r}"
        )


def test_pfsense_ops_requires_approval_only_for_governed_ops() -> None:
    """Only the governed deletes, the filter rule add, the user writes, the
    reads of a caller address and the reads of config text require approval."""
    for op in PFSENSE_OPS:
        if op.op_id in (
            _DANGEROUS_OP_IDS
            | _USER_WRITE_OP_IDS
            | _CALLER_ADDRESS_OP_IDS
            | _CONFIG_TEXT_READ_OP_IDS
        ):
            assert op.requires_approval, f"{op.op_id!r} must require approval"
        elif op.op_id in _DELETE_OP_IDS:
            assert op.requires_approval, f"{op.op_id!r} destructive delete must require approval"
        else:
            assert not op.requires_approval, f"{op.op_id!r} has requires_approval=True"


# ---------------------------------------------------------------------------
# classify_mgmt_flows + pfsense.mgmt_flow.summary
# ---------------------------------------------------------------------------

# A two-leg pfctl -ss fixture in the REAL captured pfSense 2.7 format: field
# order is <iface> <proto> <ep1>:<p1> <-|-> <ep2>:<p2>  <state>:<state> (pf
# state format, redmine #2121; matches the lab's own live classifier
# script -- `$2=="tcp"`,
# `<if> tcp <ep1> <-|-> <ep2>`). Inbound management connections render as
# `<if> tcp <server:mgmtport> <- <client:highport>`; the classifier resolves
# the server from the direction arrow (`->` server = dst, `<-` server = src),
# so line 7 is an outbound `->` whose server is the dst endpoint. opt5
# CIDR 10.20.16.0/20, opt2 CIDR 10.30.50.0/24. Sanctioned: 10.20.16.40 +
# 10.30.50.153. Baseline (expected non-sanctioned): 10.20.255.0/24. Management
# ports default 443/22/902/5480. All ten lines parse (unparsed_lines == 0).
_MGMT_FLOW_STATES = (
    # 1) sanctioned client -> opt5 mgmt (443); server on ep1, inbound `<-`
    "vmx6 tcp 10.20.16.9:443 <- 10.20.16.40:50001  ESTABLISHED:ESTABLISHED\n"
    # 2) baseline (expected) non-sanctioned client -> opt5 mgmt (443): NOT unexpected
    "vmx6 tcp 10.20.16.9:443 <- 10.20.255.7:50002  ESTABLISHED:ESTABLISHED\n"
    # 3) unexpected non-sanctioned client -> opt5 mgmt (902)
    "vmx6 tcp 10.20.16.9:902 <- 192.168.99.5:50003  ESTABLISHED:ESTABLISHED\n"
    # 4) same unexpected source, different mgmt port (443) -> port aggregation
    "vmx6 tcp 10.20.16.9:443 <- 192.168.99.5:50004  ESTABLISHED:ESTABLISHED\n"
    # 5) sanctioned client -> opt2 mgmt (22)
    "vmx3 tcp 10.30.50.20:22 <- 10.30.50.153:50005  ESTABLISHED:ESTABLISHED\n"
    # 6) unexpected non-sanctioned client -> opt2 mgmt (5480)
    "vmx3 tcp 10.30.50.20:5480 <- 172.16.0.9:50006  ESTABLISHED:ESTABLISHED\n"
    # 7) mgmt port on the DST endpoint (outbound `->`): server is the dst, client the src
    "vmx6 tcp 203.0.113.5:40000 -> 10.20.16.9:443  ESTABLISHED:ESTABLISHED\n"
    # 8) non-management port -> ignored
    "vmx6 tcp 8.8.8.8:53 <- 10.0.0.1:12345  ESTABLISHED:ESTABLISHED\n"
    # 9) mgmt port but server dst outside every mgmt_net -> ignored
    "vmx6 tcp 9.9.9.9:443 <- 1.2.3.4:5000  ESTABLISHED:ESTABLISHED\n"
    # 10) UDP to a mgmt port -> ignored (proto != tcp)
    "vmx6 udp 10.20.16.9:443 <- 10.0.0.1:5000\n"
)

_MGMT_NETS = [
    {"cidr": "10.20.16.0/20", "leg": "opt5"},
    {"cidr": "10.30.50.0/24", "leg": "opt2"},
]
_SANCTIONED = ["10.20.16.40", "10.30.50.153"]
_BASELINE = ["10.20.255.0/24"]


def _classify_fixture() -> dict[str, Any]:
    rows = parse_pfctl_states(_MGMT_FLOW_STATES)
    return classify_mgmt_flows(
        rows,
        sanctioned_src=_SANCTIONED,
        mgmt_nets=_MGMT_NETS,
        baseline_src=_BASELINE,
    )


def test_classify_mgmt_flows_counts_by_class() -> None:
    result = _classify_fixture()
    assert result["total_states_classified"] == 7
    assert result["sanctioned_state_count"] == 2
    assert result["non_sanctioned_state_count"] == 5
    assert result["sanctioned_source_count"] == 2
    # distinct non-sanctioned sources: 3 on opt5 + 1 on opt2 (see fixture)
    assert result["non_sanctioned_source_count"] == 4
    # Every fixture line is real-format and parses; nothing unparsed.
    assert result["unparsed_lines"] == 0


def test_classify_mgmt_flows_unexpected_excludes_sanctioned_and_baseline() -> None:
    result = _classify_fixture()
    # unexpected = non-sanctioned AND not in baseline: drops 10.20.255.7 (baseline)
    # and never includes the sanctioned sources.
    assert result["unexpected_source_count"] == 3
    unexpected_srcs = {r["src"] for r in result["unexpected_sources"]}
    assert unexpected_srcs == {"192.168.99.5", "203.0.113.5", "172.16.0.9"}
    assert "10.20.255.7" not in unexpected_srcs  # baseline is exempt
    assert "10.20.16.40" not in unexpected_srcs  # sanctioned never counted


def test_classify_mgmt_flows_aggregates_ports_per_source() -> None:
    result = _classify_fixture()
    row = next(r for r in result["unexpected_sources"] if r["src"] == "192.168.99.5")
    assert row["leg"] == "opt5"
    assert row["ports"] == [443, 902]  # sorted union across the two states
    assert row["states"] == 2


def test_classify_mgmt_flows_per_leg_coverage() -> None:
    result = _classify_fixture()
    assert result["legs"]["opt5"]["sanctioned_states"] == 1
    assert result["legs"]["opt5"]["non_sanctioned_states"] == 4
    assert result["legs"]["opt5"]["coverage_pct"] == 20.0
    assert result["legs"]["opt2"]["sanctioned_states"] == 1
    assert result["legs"]["opt2"]["non_sanctioned_states"] == 1
    assert result["legs"]["opt2"]["coverage_pct"] == 50.0


def test_classify_mgmt_flows_server_side_detected_on_either_endpoint() -> None:
    """State 7 is an outbound `->` state whose server is the DST endpoint
    (lines 1-6 are inbound `<-` with the server on the src). The classifier
    resolves the server from the direction arrow, not the src/dst position,
    so the dst-side management port is still classified with the client on
    the src."""
    result = _classify_fixture()
    row = next(r for r in result["unexpected_sources"] if r["src"] == "203.0.113.5")
    assert row["leg"] == "opt5"
    assert row["ports"] == [443]


# ---------------------------------------------------------------------------
# #3471: honour the pfctl -ss direction arrow when splitting server/client.
# An OUTBOUND connection whose local client ephemeral SOURCE port happens to
# equal a management-class port must not be inverted into a false inbound hit
# on a local management port. RFC 5737 documentation addresses only: local
# management net 192.0.2.0/24, remote vendor endpoint 203.0.113.10.
# ---------------------------------------------------------------------------
_DOC_MGMT_NETS = [{"cidr": "192.0.2.0/24", "leg": "mgmt"}]


def _classify_doc(line: str) -> dict[str, Any]:
    return classify_mgmt_flows(
        parse_pfctl_states(line), sanctioned_src=[], mgmt_nets=_DOC_MGMT_NETS
    )


def test_classify_mgmt_flows_ordinary_outbound_is_ignored() -> None:
    """Local 192.0.2.5 dials out to a vendor 203.0.113.10:443 from an ordinary
    ephemeral source port. The arrow-resolved server (the :443 endpoint) is
    outside every mgmt_net, so nothing is classified (repro case 1)."""
    result = _classify_doc("all tcp 203.0.113.10:443 <- 192.0.2.5:40000  ESTABLISHED:ESTABLISHED\n")
    assert result["total_states_classified"] == 0
    assert result["unexpected_source_count"] == 0


def test_classify_mgmt_flows_outbound_coincidental_mgmt_source_port_not_flagged() -> None:
    """Same outbound connection, but the local client's ephemeral source port
    coincidentally equals a management port (5480). Before #3471 the dst-first
    port tie-break inverted the roles and reported the remote server as an
    unexpected inbound source hitting 192.0.2.5:5480. The direction arrow
    (`<-`, so the server is the :443 src endpoint, outside every mgmt_net) now
    resolves it correctly: not a management-plane hit (repro case 2)."""
    result = _classify_doc("all tcp 203.0.113.10:443 <- 192.0.2.5:5480  ESTABLISHED:ESTABLISHED\n")
    assert result["total_states_classified"] == 0
    assert result["unexpected_source_count"] == 0
    assert result["unexpected_sources"] == []


def test_classify_mgmt_flows_genuine_inbound_to_mgmt_port_still_flagged() -> None:
    """A real inbound hit on a local management port must still be flagged:
    192.0.2.5:5480 (in the mgmt_net) is the server, reached inbound from
    203.0.113.10. The byte-shape is identical to the false positive above
    except for which endpoint is local -- the arrow is what distinguishes
    them (repro case 3, must stay)."""
    result = _classify_doc(
        "all tcp 192.0.2.5:5480 <- 203.0.113.10:41022  ESTABLISHED:ESTABLISHED\n"
    )
    assert result["total_states_classified"] == 1
    assert result["unexpected_source_count"] == 1
    assert result["unexpected_sources"] == [
        {"src": "203.0.113.10", "leg": "mgmt", "ports": [5480], "states": 1}
    ]


@pytest.mark.parametrize("mgmt_port", [22, 443, 902, 5480])
def test_classify_mgmt_flows_double_mgmt_port_client_side_not_flagged(mgmt_port: int) -> None:
    """For every default management port, an outbound connection to a vendor
    management port (:443) whose local client source port ALSO equals a
    management port must not be inverted into a false inbound hit (#3471); the
    mgmt_port == 443 case exercises a both-endpoints-:443 state. The
    mirror-image genuine inbound hit on that same port is still flagged."""
    outbound = f"all tcp 203.0.113.10:443 <- 192.0.2.5:{mgmt_port}  ESTABLISHED:ESTABLISHED\n"
    result = _classify_doc(outbound)
    assert result["total_states_classified"] == 0
    assert result["unexpected_source_count"] == 0

    inbound = f"all tcp 192.0.2.5:{mgmt_port} <- 203.0.113.10:41022  ESTABLISHED:ESTABLISHED\n"
    hit = _classify_doc(inbound)
    assert hit["unexpected_source_count"] == 1
    assert hit["unexpected_sources"][0]["src"] == "203.0.113.10"
    assert hit["unexpected_sources"][0]["ports"] == [mgmt_port]


def test_classify_mgmt_flows_bidirectional_arrow_falls_back_to_port_heuristic() -> None:
    """`<->` carries no initiator information, so the classifier falls back to
    the port heuristic (server = the endpoint carrying a mgmt port). The
    in-mgmt_net endpoint 192.0.2.5:5480 is the server and 203.0.113.10 the
    client, so the flow is still classified."""
    result = _classify_doc(
        "all tcp 192.0.2.5:5480 <-> 203.0.113.10:41022  ESTABLISHED:ESTABLISHED\n"
    )
    assert result["total_states_classified"] == 1
    assert result["unexpected_source_count"] == 1
    assert result["unexpected_sources"][0]["src"] == "203.0.113.10"


def test_classify_mgmt_flows_default_ports_applied_when_omitted() -> None:
    rows = parse_pfctl_states(_MGMT_FLOW_STATES)
    with_default = classify_mgmt_flows(rows, sanctioned_src=_SANCTIONED, mgmt_nets=_MGMT_NETS)
    # 443/22/902/5480 are the default class, so classification is unchanged
    # (only difference from the fixture run is no baseline exemption).
    assert with_default["total_states_classified"] == 7


def test_classify_mgmt_flows_no_baseline_makes_all_non_sanctioned_unexpected() -> None:
    rows = parse_pfctl_states(_MGMT_FLOW_STATES)
    result = classify_mgmt_flows(rows, sanctioned_src=_SANCTIONED, mgmt_nets=_MGMT_NETS)
    # Without a baseline, the previously-exempt 10.20.255.7 becomes unexpected too.
    assert result["unexpected_source_count"] == 4


def test_classify_mgmt_flows_empty_input_is_all_zero() -> None:
    result = classify_mgmt_flows([], sanctioned_src=_SANCTIONED, mgmt_nets=_MGMT_NETS)
    assert result["total_states_classified"] == 0
    assert result["unexpected_source_count"] == 0
    assert result["unparsed_lines"] == 0
    assert result["non_sanctioned_sources"] == []
    assert result["unexpected_sources"] == []
    assert result["coverage_pct"] is None
    assert result["caveat"]


def test_classify_mgmt_flows_unexpected_sources_is_a_countable_list() -> None:
    """The Sensor asserts an aggregate ``count`` over ``$.unexpected_sources``;
    the value must be a plain list of dicts the bounded select can walk."""
    result = _classify_fixture()
    assert isinstance(result["unexpected_sources"], list)
    assert all(isinstance(r, dict) and "src" in r for r in result["unexpected_sources"])
    assert result["unexpected_source_count"] == len(result["unexpected_sources"])


def test_classify_mgmt_flows_caps_non_sanctioned_sources() -> None:
    from meho_backplane.connectors.pfsense.ops_mgmt_flow import _MAX_NON_SANCTIONED_SOURCES

    # One state per unique source, all non-sanctioned, all to an opt5 mgmt port.
    # Real interface-first format (server on ep1, inbound `<-`).
    n = _MAX_NON_SANCTIONED_SOURCES + 25
    lines = "".join(
        f"vmx6 tcp 10.20.16.9:443 <- 172.20.{i // 256}.{i % 256}:5000  ESTABLISHED:ESTABLISHED\n"
        for i in range(n)
    )
    result = classify_mgmt_flows(
        parse_pfctl_states(lines), sanctioned_src=_SANCTIONED, mgmt_nets=_MGMT_NETS
    )
    # Count stays exact; the enumerated list is capped and flagged.
    assert result["non_sanctioned_source_count"] == n
    assert len(result["non_sanctioned_sources"]) == _MAX_NON_SANCTIONED_SOURCES
    assert result["non_sanctioned_sources_truncated"] is True
    assert result["unparsed_lines"] == 0


def test_classify_mgmt_flows_real_format_one_non_sanctioned_source_is_flagged() -> None:
    """Regression for the B1 field-order bug: against REAL interface-first
    ``pfctl -ss`` output, one non-sanctioned source reaching a management port
    must surface as exactly one unexpected source. Before the fix the parser
    mislabelled the protocol, the ``proto != "tcp"`` guard dropped every row,
    and this returned 0 -- a permanent false all-clear."""
    lines = (
        # sanctioned client -> opt5 mgmt (443)
        "vmx6 tcp 10.20.16.9:443 <- 10.20.16.40:50001  ESTABLISHED:ESTABLISHED\n"
        # one non-sanctioned client (not in baseline) -> opt5 mgmt (902)
        "vmx6 tcp 10.20.16.9:902 <- 198.51.100.23:41022  ESTABLISHED:ESTABLISHED\n"
    )
    result = classify_mgmt_flows(
        parse_pfctl_states(lines),
        sanctioned_src=_SANCTIONED,
        mgmt_nets=_MGMT_NETS,
        baseline_src=_BASELINE,
    )
    assert result["total_states_classified"] == 2
    assert result["unexpected_source_count"] == 1
    assert {r["src"] for r in result["unexpected_sources"]} == {"198.51.100.23"}
    assert result["unparsed_lines"] == 0


def test_classify_mgmt_flows_nat_translated_line_counted_unparsed_not_all_clear() -> None:
    """A NAT-translated first (server) endpoint ``addr:port (xlate:port)`` does
    not parse; it must be counted in ``unparsed_lines`` -- never silently
    dropped so that a real breach reads as an all-clear. The real-format lines
    around it still classify, so the summary is truthful, not zeroed."""
    lines = (
        # sanctioned client -> opt5 mgmt (443): classified
        "vmx6 tcp 10.20.16.9:443 <- 10.20.16.40:50001  ESTABLISHED:ESTABLISHED\n"
        # unexpected non-sanctioned client -> opt5 mgmt (902): classified
        "vmx6 tcp 10.20.16.9:902 <- 192.168.99.5:50003  ESTABLISHED:ESTABLISHED\n"
        # NAT-translated server endpoint: parser returns proto=None -> unparsed
        "vmx6 tcp 10.20.16.9:443 (10.99.0.9:443) <- 198.51.100.7:44321  ESTABLISHED:ESTABLISHED\n"
    )
    result = classify_mgmt_flows(
        parse_pfctl_states(lines),
        sanctioned_src=_SANCTIONED,
        mgmt_nets=_MGMT_NETS,
        baseline_src=_BASELINE,
    )
    assert result["unparsed_lines"] == 1
    assert result["total_states_classified"] == 2
    # The real lines are still classified -> not a false all-clear.
    assert result["unexpected_source_count"] == 1
    unexpected_srcs = {r["src"] for r in result["unexpected_sources"]}
    assert unexpected_srcs == {"192.168.99.5"}
    # The NAT line's client is neither classified nor silently ignored.
    assert "198.51.100.7" not in unexpected_srcs


_PAIR_STATES = (
    "vmx6 tcp 10.20.16.9:443 <- 192.0.2.10:50001  ESTABLISHED:ESTABLISHED\n"
    "vmx6 tcp 10.20.16.9:22 <- 192.0.2.10:50002  ESTABLISHED:ESTABLISHED\n"
    "vmx6 tcp 10.20.16.10:443 <- 192.0.2.10:50003  ESTABLISHED:ESTABLISHED\n"
)


def _classify_pairs(baseline: list[Any]) -> dict[str, Any]:
    return classify_mgmt_flows(
        parse_pfctl_states(_PAIR_STATES),
        sanctioned_src=_SANCTIONED,
        mgmt_nets=_MGMT_NETS,
        baseline_src=baseline,
    )


def test_baseline_pair_entry_hides_only_the_named_destination_and_port() -> None:
    entry = {"src": "192.0.2.10/32", "dst": "10.20.16.9/32", "ports": [443]}
    result = _classify_pairs(["203.0.113.0/24", entry])
    rows = {(r["src"], tuple(r["ports"])) for r in result["unexpected_sources"]}
    # 443 to .9 is known; 22 to .9 and 443 to .10 stay unexpected (one row, ports 22 and 443).
    assert result["unexpected_source_count"] == 1
    assert rows == {("192.0.2.10", (22, 443))}
    assert result["unexpected_sources"][0]["states"] == 2
    # The source stays non-sanctioned: all three states are counted.
    assert result["non_sanctioned_state_count"] == 3
    assert result["non_sanctioned_source_count"] == 1


def test_baseline_pair_entry_without_ports_hides_every_port_on_dst() -> None:
    result = _classify_pairs([{"src": "192.0.2.10", "dst": "10.20.16.9"}])
    assert [r["ports"] for r in result["unexpected_sources"]] == [[443]]


def test_baseline_pair_entry_hiding_everything_keeps_non_sanctioned_count() -> None:
    baseline = [{"src": "192.0.2.10", "dst": "10.20.16.0/24"}]
    result = _classify_pairs(baseline)
    assert result["unexpected_source_count"] == 0
    assert result["non_sanctioned_source_count"] == 1
    assert result["non_sanctioned_state_count"] == 3


@pytest.mark.parametrize(
    "entry",
    [
        {"src": "192.0.2.10", "dst": "not-an-address", "ports": [443]},
        {"src": "not-an-address", "dst": "10.20.16.9"},
        {"src": "192.0.2.10", "dst": "10.20.16.9", "ports": ["443"]},
        {"src": "192.0.2.10", "dst": "10.20.16.9", "ports": []},
        {"src": "192.0.2.10"},
    ],
)
def test_baseline_pair_entry_that_cannot_be_read_hides_nothing(entry: dict[str, Any]) -> None:
    result = _classify_pairs([entry])
    assert result["unexpected_source_count"] == 1
    assert result["unexpected_sources"][0]["ports"] == [22, 443]
    assert result["unexpected_sources"][0]["states"] == 3


def test_baseline_strings_only_behave_as_before() -> None:
    result = _classify_pairs(["192.0.2.0/24"])
    assert result["unexpected_source_count"] == 0


@pytest.mark.asyncio
async def test_mgmt_flow_summary_handler_classifies_state_table() -> None:
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc(_MGMT_FLOW_STATES)
        result = await connector.mgmt_flow_summary(
            _TARGET,
            {"sanctioned_src": _SANCTIONED, "mgmt_nets": _MGMT_NETS, "baseline_src": _BASELINE},
        )
    mock_cmd.assert_awaited_once()
    assert mock_cmd.await_args.args[1] == "pfctl -ss"
    assert result["unexpected_source_count"] == 3
    assert result["legs"]["opt2"]["coverage_pct"] == 50.0


@pytest.mark.asyncio
async def test_mgmt_flow_summary_handler_raises_on_failed_read() -> None:
    """A failed pfctl read raises so a pinned Sensor evaluates unknown, not a
    false all-clear."""
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc("", exit_status=1)
        with pytest.raises(RuntimeError, match="pfctl -ss failed"):
            await connector.mgmt_flow_summary(
                _TARGET, {"sanctioned_src": _SANCTIONED, "mgmt_nets": _MGMT_NETS}
            )


@pytest.mark.asyncio
async def test_mgmt_flow_summary_handler_empty_state_table_is_healthy() -> None:
    """An empty (exit 0) state table classifies to zeros, not an error/raise."""
    connector = PfSenseConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as mock_cmd:
        mock_cmd.return_value = _proc("")
        result = await connector.mgmt_flow_summary(
            _TARGET, {"sanctioned_src": _SANCTIONED, "mgmt_nets": _MGMT_NETS}
        )
    assert result["unexpected_source_count"] == 0
    assert result["total_states_classified"] == 0


def test_mgmt_flow_summary_op_registered_safe_and_required_params() -> None:
    op = next(o for o in PFSENSE_OPS if o.op_id == "pfsense.mgmt_flow.summary")
    assert op.safety_level == "safe"
    assert op.requires_approval is False
    assert op.group_key == "firewall"
    assert op.parameter_schema["additionalProperties"] is False
    assert set(op.parameter_schema["required"]) == {"sanctioned_src", "mgmt_nets"}
