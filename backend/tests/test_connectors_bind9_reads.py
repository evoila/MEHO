# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Tests for the Bind9 read op group (G3.4-T2 #588).

Coverage matrix (per Task #588 acceptance criteria):

* ``parse_named_checkconf_zones`` -- one row per zone, including zones
  nested inside ``view`` blocks; ``file`` / ``type`` extracted from
  inner directives; ``view`` attributed from the enclosing ``view``
  block (null outside any view, disambiguating split-horizon).
* ``parse_zonefile`` -- one row per rrset member; absolute names,
  integer TTLs, canonical class / type / rdata strings; SOA, NS, MX,
  TXT, A, AAAA, CNAME all round-trip.
* ``parse_dig_answer`` -- accepts both ``+noall +answer +nocomments``
  bare-lines shape and the default ``;; ANSWER SECTION:`` shape;
  empty answer is empty list; multi-record rrsets yield multiple rows.
* ``ensure_path_under_root`` -- accepts absolute paths under the root,
  relative paths resolved under the root, and rejects every traversal
  / control-char / absolute-outside variant.
* ``ensure_config_file_name`` -- lets ``named.conf``, ``named.conf.*``
  and ``*.conf`` through; refuses key files and zone files (#5132).
* ``Bind9Connector.bind9_zone_list`` / ``.bind9_zone_read`` /
  ``.bind9_record_get`` / ``.bind9_config_show`` -- bound-method shim
  invariants against mocked ``_run_command``: correct command,
  correct argument plumbing, structured-error envelopes from the
  dispatcher seam (path rejection, missing zone, symlinks).
* ``BIND9_OPS`` registration shape -- all four reads carry
  ``safety_level='safe'`` without approval; ``bind9.config.show`` reads
  only config files and hides key secrets (#4617, #5132). All four
  carry ``additionalProperties=False`` on the parameter schema,
  non-empty ``llm_instructions``, and bind9-namespace op_ids.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import dns.exception
import pytest

import meho_backplane.connectors.bind9  # noqa: F401 -- registers connector at import
from meho_backplane.connectors.bind9 import BIND9_OPS, Bind9Connector
from meho_backplane.connectors.bind9.ops_config import (
    ConfigPathRejectedError,
    bind9_config_backup,
    bind9_config_show,
    ensure_config_file_name,
    ensure_path_under_root,
)
from meho_backplane.connectors.bind9.ops_record import (
    RemoteCommandError,
    bind9_record_get,
    dig_status,
    parse_dig_answer,
)
from meho_backplane.connectors.bind9.ops_zone import (
    ZonefileReadError,
    bind9_zone_list,
    bind9_zone_read,
    parse_named_checkconf_zones,
    parse_zonefile,
)
from meho_backplane.connectors.schemas import FingerprintResult
from meho_backplane.settings import get_settings

# ---------------------------------------------------------------------------
# Env fixture -- mirrors test_connectors_bind9.py (KEYCLOAK / VAULT pins)
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires.

    The DB fixture in :mod:`conftest` pins ``DATABASE_URL`` autouse;
    Keycloak + Vault settings are per-file (per the conftest's design
    note). Mirrors the fixture in :mod:`tests.test_connectors_bind9`.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Stub target + completed-process helper -- mirrors test_connectors_bind9.py
# ---------------------------------------------------------------------------


@dataclass
class _StubTarget:
    name: str
    host: str
    port: int | None
    # A Vault KV-v2 path STRING (#2155) — resolved through the stubbed
    # ``_resolve_secret`` seam against the module registry.
    secret_ref: str


_TARGET = _StubTarget(
    name="bind9-test",
    host="bind9.test.invalid",
    port=22,
    secret_ref="meho/testing/bind9/bind9-reads",
)


def _completed_process(stdout: str = "", exit_status: int | None = 0) -> Any:
    """Stub mimicking asyncssh's :class:`SSHCompletedProcess`."""
    proc = MagicMock()
    proc.stdout = stdout
    proc.exit_status = exit_status
    return proc


# ---------------------------------------------------------------------------
# parse_named_checkconf_zones
# ---------------------------------------------------------------------------


def test_parse_zones_master_zone_extracts_name_file_type() -> None:
    output = 'zone "example.test" {\n\ttype master;\n\tfile "/etc/bind/db.example.test";\n};\n'
    assert parse_named_checkconf_zones(output) == [
        {
            "name": "example.test",
            "file": "/etc/bind/db.example.test",
            "type": "master",
            "view": None,
        }
    ]


def test_parse_zones_supports_multiple_zones_and_class_clause() -> None:
    output = (
        'zone "example.test" IN {\n'
        "\ttype master;\n"
        '\tfile "/etc/bind/db.example.test";\n'
        "};\n"
        'zone "100.51.198.in-addr.arpa" {\n'
        "\ttype master;\n"
        '\tfile "/etc/bind/db.198.51.100";\n'
        "};\n"
    )
    rows = parse_named_checkconf_zones(output)
    assert {row["name"] for row in rows} == {"example.test", "100.51.198.in-addr.arpa"}
    assert all(row["type"] == "master" for row in rows)


def test_parse_zones_walks_through_options_and_view_blocks() -> None:
    """Zones nested in ``view`` blocks are still emitted; outer ``options`` is ignored."""
    output = (
        "options {\n"
        '\tdirectory "/var/cache/bind";\n'
        "};\n"
        'zone "example.test" {\n'
        "\ttype master;\n"
        '\tfile "/etc/bind/db.example.test";\n'
        "};\n"
        'view "external" {\n'
        '\tzone "ext.example.com" {\n'
        "\t\ttype slave;\n"
        '\t\tfile "/etc/bind/views/ext.example.com";\n'
        "\t\tmasters { 10.0.0.1; };\n"
        "\t};\n"
        "};\n"
    )
    rows = parse_named_checkconf_zones(output)
    names = {row["name"] for row in rows}
    assert "example.test" in names
    assert "ext.example.com" in names
    ext_row = next(r for r in rows if r["name"] == "ext.example.com")
    assert ext_row["type"] == "slave"
    assert ext_row["file"] == "/etc/bind/views/ext.example.com"
    # The bare top-level zone carries no view; the view-wrapped zone is
    # attributed to its enclosing ``view`` block. The nested
    # ``masters { ... };`` inside the view must not close it early.
    assert next(r for r in rows if r["name"] == "example.test")["view"] is None
    assert ext_row["view"] == "external"


def test_parse_zones_handles_hint_zone_without_file_gracefully() -> None:
    """``type hint`` zones lacking a ``file`` directive surface ``file=None``."""
    output = 'zone "." {\n\ttype hint;\n};\n'
    rows = parse_named_checkconf_zones(output)
    assert rows == [{"name": ".", "file": None, "type": "hint", "view": None}]


def test_parse_zones_empty_input_returns_empty_list() -> None:
    assert parse_named_checkconf_zones("") == []
    assert parse_named_checkconf_zones("options { };\n") == []


def test_parse_zones_split_horizon_attributes_view_per_block() -> None:
    """Same zone name under two views yields two rows differing by ``view``.

    Mirrors the consumer's per-user split-horizon topology: a ``default``
    view plus one per-operator view, each serving the same lab zone name.
    The rows must be distinguishable by ``view`` even though ``name`` and
    ``type`` are identical. The ``match-clients { ... };`` block inside
    the second view is a single-line balanced brace pair -- the view must
    stay open across it so its zone is still attributed correctly.
    """
    output = (
        'view "default" {\n'
        '\tzone "site-a.vcf.lab" {\n'
        "\t\ttype master;\n"
        '\t\tfile "/etc/bind/db.site-a";\n'
        "\t};\n"
        "};\n"
        'view "operator-alice" {\n'
        "\tmatch-clients { 10.9.0.7; };\n"
        '\tzone "site-a.vcf.lab" {\n'
        "\t\ttype master;\n"
        '\t\tfile "/etc/bind/views/alice/db.site-a";\n'
        "\t};\n"
        "};\n"
    )
    rows = parse_named_checkconf_zones(output)
    assert rows == [
        {
            "name": "site-a.vcf.lab",
            "file": "/etc/bind/db.site-a",
            "type": "master",
            "view": "default",
        },
        {
            "name": "site-a.vcf.lab",
            "file": "/etc/bind/views/alice/db.site-a",
            "type": "master",
            "view": "operator-alice",
        },
    ]
    # Same name + type across both rows; only ``view`` (and file) differ.
    assert rows[0]["name"] == rows[1]["name"]
    assert rows[0]["type"] == rows[1]["type"]
    assert rows[0]["view"] != rows[1]["view"]


def test_parse_zones_no_views_attributes_null_view() -> None:
    """No ``view`` blocks: bare top-level zones carry ``view=None``.

    ``named-checkconf -p`` prints zones bare at the top level when the
    config declares no views (it does not synthesise the internal
    ``_default`` view), so ``view`` must be null -- not ``"_default"``.
    """
    output = (
        "options {\n"
        '\tdirectory "/var/cache/bind";\n'
        "};\n"
        'zone "example.test" {\n'
        "\ttype master;\n"
        '\tfile "/etc/bind/db.example.test";\n'
        "};\n"
        'zone "100.51.198.in-addr.arpa" {\n'
        "\ttype master;\n"
        '\tfile "/etc/bind/db.198.51.100";\n'
        "};\n"
    )
    rows = parse_named_checkconf_zones(output)
    assert {row["name"] for row in rows} == {"example.test", "100.51.198.in-addr.arpa"}
    assert all(row["view"] is None for row in rows)


# ---------------------------------------------------------------------------
# parse_zonefile
# ---------------------------------------------------------------------------


_SAMPLE_ZONEFILE = """$TTL 3600
@ IN SOA ns1.example.test. admin.example.test. (
    2026051801 3600 600 604800 86400 )
@   IN NS ns1.example.test.
ns1 IN A 198.51.100.1
www IN A 198.51.100.2
mail IN A 198.51.100.3
mail IN AAAA 2001:db8::1
alias IN CNAME ns1.example.test.
@   IN MX 10 mail.example.test.
@   IN TXT "v=spf1 a -all"
"""


def test_parse_zonefile_emits_one_row_per_rrset_member() -> None:
    rows = parse_zonefile(_SAMPLE_ZONEFILE, origin="example.test.")
    types = sorted(row["type"] for row in rows)
    # SOA + NS + MX + TXT at apex; 3 A + 1 AAAA + 1 CNAME for hosts
    assert types.count("A") == 3
    assert types.count("AAAA") == 1
    assert types.count("CNAME") == 1
    assert types.count("MX") == 1
    assert types.count("TXT") == 1
    assert types.count("SOA") == 1
    assert types.count("NS") == 1


def test_parse_zonefile_normalises_names_to_fqdn_with_trailing_dot() -> None:
    rows = parse_zonefile(_SAMPLE_ZONEFILE, origin="example.test.")
    www_row = next(r for r in rows if r["type"] == "A" and r["rdata"] == "198.51.100.2")
    assert www_row["name"] == "www.example.test."
    assert www_row["ttl"] == 3600
    assert www_row["class"] == "IN"


def test_parse_zonefile_preserves_txt_quoting() -> None:
    rows = parse_zonefile(_SAMPLE_ZONEFILE, origin="example.test.")
    txt_row = next(r for r in rows if r["type"] == "TXT")
    assert txt_row["rdata"] == '"v=spf1 a -all"'


def test_parse_zonefile_emits_mx_priority_and_target_in_rdata() -> None:
    rows = parse_zonefile(_SAMPLE_ZONEFILE, origin="example.test.")
    mx_row = next(r for r in rows if r["type"] == "MX")
    assert mx_row["rdata"] == "10 mail.example.test."


def test_parse_zonefile_raises_on_invalid_syntax() -> None:
    """A malformed zonefile surfaces a :class:`dns.exception.DNSException`."""
    with pytest.raises(dns.exception.DNSException):
        parse_zonefile("this is not a zonefile\nblargh blargh\n", origin="example.test.")


# ---------------------------------------------------------------------------
# parse_dig_answer
# ---------------------------------------------------------------------------


def test_parse_dig_answer_handles_noall_answer_bare_lines() -> None:
    """``dig +noall +answer +nocomments`` shape -- bare per-record lines."""
    output = "www.example.test.\t\t3600\tIN\tA\t198.51.100.2\n"
    assert parse_dig_answer(output) == [
        {
            "name": "www.example.test.",
            "ttl": 3600,
            "class": "IN",
            "type": "A",
            "rdata": "198.51.100.2",
        }
    ]


def test_parse_dig_answer_handles_default_section_marker_shape() -> None:
    """Default-flags ``dig`` output with ``;; ANSWER SECTION:`` marker still parses."""
    output = (
        "; <<>> DiG 9.18.24 <<>> @localhost example.test TXT\n"
        ";; ANSWER SECTION:\n"
        'example.test.\t\t3600\tIN\tTXT\t"v=spf1 a -all"\n'
        "\n"
        ";; Query time: 0 msec\n"
    )
    rows = parse_dig_answer(output)
    assert len(rows) == 1
    assert rows[0]["type"] == "TXT"
    assert rows[0]["rdata"] == '"v=spf1 a -all"'


def test_parse_dig_answer_returns_empty_on_nxdomain_or_nodata() -> None:
    """No answer rows -> empty list; the handler treats empty as legitimate."""
    # NXDOMAIN -- dig prints only the comment header
    output = "; <<>> DiG 9.18.24 <<>> @localhost missing.example.test A\n;; Query time: 0 msec\n"
    assert parse_dig_answer(output) == []


@pytest.mark.parametrize(
    "line, expected_type, expected_rdata",
    [
        ("mail.example.test.\t3600\tIN\tAAAA\t2001:db8::1", "AAAA", "2001:db8::1"),
        ("alias.example.test.\t3600\tIN\tCNAME\tns1.example.test.", "CNAME", "ns1.example.test."),
        ("example.test.\t3600\tIN\tMX\t10 mail.example.test.", "MX", "10 mail.example.test."),
    ],
)
def test_parse_dig_answer_handles_each_supported_record_type(
    line: str, expected_type: str, expected_rdata: str
) -> None:
    rows = parse_dig_answer(line + "\n")
    assert len(rows) == 1
    assert rows[0]["type"] == expected_type
    assert rows[0]["rdata"] == expected_rdata


def test_parse_dig_answer_yields_multiple_rows_for_multi_member_rrset() -> None:
    """An MX rrset with two priorities -> two rows."""
    output = (
        "example.test.\t3600\tIN\tMX\t10 mail.example.test.\n"
        "example.test.\t3600\tIN\tMX\t20 mail2.example.test.\n"
    )
    rows = parse_dig_answer(output)
    assert len(rows) == 2
    assert {row["rdata"] for row in rows} == {
        "10 mail.example.test.",
        "20 mail2.example.test.",
    }


def test_parse_dig_answer_skips_blank_and_comment_lines() -> None:
    output = "\n; comment\n;; ANSWER SECTION:\nwww.example.test.\t3600\tIN\tA\t198.51.100.2\n\n"
    rows = parse_dig_answer(output)
    assert len(rows) == 1
    assert rows[0]["name"] == "www.example.test."


# ---------------------------------------------------------------------------
# ensure_path_under_root
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "requested, expected",
    [
        ("named.conf", "/etc/bind/named.conf"),
        ("views/external.conf", "/etc/bind/views/external.conf"),
        ("/etc/bind/named.conf.local", "/etc/bind/named.conf.local"),
        ("./named.conf", "/etc/bind/named.conf"),
        # Path equal to root itself is accepted (operator can list it
        # via a future op; the current handler just cats the file).
        ("/etc/bind", "/etc/bind"),
    ],
)
def test_ensure_path_accepts_paths_under_root(requested: str, expected: str) -> None:
    assert ensure_path_under_root(requested, "/etc/bind") == expected


@pytest.mark.parametrize(
    "requested",
    [
        "../../etc/passwd",
        "/etc/passwd",
        "../etc/shadow",
        "/etc/bindroot/named.conf",  # sibling directory; trailing-slash sentinel test
        "/etc/named/named.conf",  # absolute but outside the root
    ],
)
def test_ensure_path_rejects_paths_outside_root(requested: str) -> None:
    with pytest.raises(ConfigPathRejectedError):
        ensure_path_under_root(requested, "/etc/bind")


@pytest.mark.parametrize(
    "requested",
    [
        "named.conf\nrm -rf /",
        "named.conf\rsmuggled",
        "named.conf\x00",
    ],
)
def test_ensure_path_rejects_control_characters(requested: str) -> None:
    with pytest.raises(ConfigPathRejectedError, match="control character"):
        ensure_path_under_root(requested, "/etc/bind")


def test_ensure_path_rejects_empty_request() -> None:
    with pytest.raises(ConfigPathRejectedError, match="empty"):
        ensure_path_under_root("", "/etc/bind")


def test_ensure_path_rejects_non_absolute_allowed_root() -> None:
    with pytest.raises(ConfigPathRejectedError, match="absolute"):
        ensure_path_under_root("named.conf", "etc/bind")


# ---------------------------------------------------------------------------
# ensure_config_file_name (#5132)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/etc/bind/named.conf",
        "/etc/bind/named.conf.local",
        "/etc/bind/named.conf.options",
        "/etc/bind/named.conf.default-zones",
        "/etc/bind/views/external.conf",
        "/etc/bind/rndc.conf",
    ],
)
def test_config_file_name_accepts_config_files(path: str) -> None:
    assert ensure_config_file_name(path) == path


@pytest.mark.parametrize(
    "path",
    [
        "/etc/bind/rndc.key",
        "/etc/bind/ddns.key",
        "/etc/bind/named.conf.local.key",
        "/etc/bind/keys/Kexample.com.+013+12345.key",
        "/etc/bind/keys/Kexample.com.+013+12345.private",
        "/etc/bind/bind.keys",
        "/etc/bind/db.example.com",
        "/etc/bind/db.local",
        "/etc/bind/zones.rfc1918",
        "/etc/bind/named.confx",
        "/etc/bind",
    ],
)
def test_config_file_name_refuses_other_files(path: str) -> None:
    with pytest.raises(ConfigPathRejectedError, match="not a BIND config file"):
        ensure_config_file_name(path)


@pytest.mark.parametrize(
    "requested",
    [
        "rndc.key",
        "named.conf.local/../rndc.key",
        "./rndc.key/.",
        "views/../db.example.com",
    ],
)
def test_config_file_name_runs_on_the_normalised_path(requested: str) -> None:
    """A ``..`` or ``.`` segment cannot hide a key file or a zone file."""
    resolved = ensure_path_under_root(requested, "/etc/bind")
    with pytest.raises(ConfigPathRejectedError, match="not a BIND config file"):
        ensure_config_file_name(resolved)


# ---------------------------------------------------------------------------
# Handler shims -- bind9_zone_list / bind9_zone_read
# ---------------------------------------------------------------------------


_CHECKCONF_OUTPUT = (
    'zone "example.test" {\n'
    "\ttype master;\n"
    '\tfile "/etc/bind/db.example.test";\n'
    "};\n"
    'zone "100.51.198.in-addr.arpa" {\n'
    "\ttype master;\n"
    '\tfile "/etc/bind/db.198.51.100";\n'
    "};\n"
)


async def test_zone_list_runs_named_checkconf_and_returns_rows() -> None:
    connector = Bind9Connector()
    run_mock = AsyncMock(return_value=_completed_process(stdout=_CHECKCONF_OUTPUT))
    with patch.object(connector, "_run_command", run_mock):
        result = await bind9_zone_list(connector, _TARGET, {})
    assert run_mock.await_args.args[1] == "named-checkconf -p"
    assert result["total"] == 2
    assert {row["name"] for row in result["rows"]} == {
        "example.test",
        "100.51.198.in-addr.arpa",
    }


async def test_zone_read_resolves_zonefile_path_via_checkconf_and_cats_file() -> None:
    connector = Bind9Connector()
    run_mock = AsyncMock(
        side_effect=[
            _completed_process(stdout=_CHECKCONF_OUTPUT),  # named-checkconf -p
            _completed_process(stdout=_SAMPLE_ZONEFILE),  # cat /etc/bind/db.example.test
        ]
    )
    with patch.object(connector, "_run_command", run_mock):
        result = await bind9_zone_read(connector, _TARGET, {"zone": "example.test"})
    # First call: checkconf parse. Second call: cat with quoted path.
    first_cmd = run_mock.await_args_list[0].args[1]
    second_cmd = run_mock.await_args_list[1].args[1]
    assert first_cmd == "named-checkconf -p"
    assert second_cmd == "cat -- '/etc/bind/db.example.test'"
    assert result["zone"] == "example.test"
    assert result["file"] == "/etc/bind/db.example.test"
    assert result["total"] >= 7  # 1 SOA + 1 NS + 3 A + 1 AAAA + 1 CNAME + 1 MX + 1 TXT
    assert any(row["type"] == "A" and row["rdata"] == "198.51.100.2" for row in result["rows"])


async def test_zone_read_accepts_trailing_dot_on_zone_argument() -> None:
    connector = Bind9Connector()
    run_mock = AsyncMock(
        side_effect=[
            _completed_process(stdout=_CHECKCONF_OUTPUT),
            _completed_process(stdout=_SAMPLE_ZONEFILE),
        ]
    )
    with patch.object(connector, "_run_command", run_mock):
        result = await bind9_zone_read(connector, _TARGET, {"zone": "example.test."})
    assert result["zone"] == "example.test."
    assert result["file"] == "/etc/bind/db.example.test"


async def test_zone_read_raises_zonefile_read_error_for_missing_zone() -> None:
    connector = Bind9Connector()
    run_mock = AsyncMock(return_value=_completed_process(stdout=_CHECKCONF_OUTPUT))
    with (
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(ZonefileReadError, match="not configured"),
    ):
        await bind9_zone_read(connector, _TARGET, {"zone": "missing.example.com"})


@pytest.mark.parametrize("exit_status", [1, 127, None])
async def test_zone_list_fails_when_named_checkconf_fails(exit_status: int | None) -> None:
    # A failed read must not look like a nameserver with no zones.
    connector = Bind9Connector()
    run_mock = AsyncMock(return_value=_completed_process(stdout="", exit_status=exit_status))
    with (
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(RemoteCommandError),
    ):
        await bind9_zone_list(connector, _TARGET, {})


async def test_zone_read_fails_when_named_checkconf_fails() -> None:
    connector = Bind9Connector()
    run_mock = AsyncMock(return_value=_completed_process(stdout=_CHECKCONF_OUTPUT, exit_status=1))
    with (
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(RemoteCommandError),
    ):
        await bind9_zone_read(connector, _TARGET, {"zone": "example.test"})
    assert run_mock.await_count == 1


@pytest.mark.parametrize("exit_status", [1, None])
async def test_zone_read_fails_when_the_zone_file_cannot_be_read(
    exit_status: int | None,
) -> None:
    # Missing file or no read right: not an empty zone.
    connector = Bind9Connector()
    run_mock = AsyncMock(
        side_effect=[
            _completed_process(stdout=_CHECKCONF_OUTPUT),
            _completed_process(stdout="", exit_status=exit_status),
        ]
    )
    with (
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(RemoteCommandError),
    ):
        await bind9_zone_read(connector, _TARGET, {"zone": "example.test"})


# ---------------------------------------------------------------------------
# Handler shim -- bind9_record_get
# ---------------------------------------------------------------------------


def _dig_header(status: str) -> str:
    return f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 4242\n"


async def test_record_get_runs_dig_with_quoted_fqdn_and_default_type_a() -> None:
    connector = Bind9Connector()
    run_mock = AsyncMock(
        return_value=_completed_process(
            stdout=_dig_header("NOERROR") + "www.example.test.\t3600\tIN\tA\t198.51.100.2\n"
        )
    )
    with patch.object(connector, "_run_command", run_mock):
        result = await bind9_record_get(connector, _TARGET, {"fqdn": "www.example.test"})
    cmd = run_mock.await_args.args[1]
    assert "dig @localhost" in cmd
    # ``shlex.quote`` only wraps in quotes when the input contains shell
    # metacharacters; a plain ``www.example.test`` round-trips unwrapped (and
    # that is the safe shape -- nothing to escape). The contract under
    # test is "the fqdn shows up in the command exactly once and is
    # bracketed only by whitespace or the quote shlex.quote chose".
    assert " www.example.test " in cmd
    assert " A " in cmd
    assert "+noall +answer +comments" in cmd
    assert result["type"] == "A"
    assert result["total"] == 1
    assert result["rows"][0]["rdata"] == "198.51.100.2"


async def test_record_get_refuses_fqdn_with_shell_metacharacters() -> None:
    """A name with ``;`` is not a DNS name: refused before any command runs."""
    connector = Bind9Connector()
    run_mock = AsyncMock(return_value=_completed_process(stdout=""))
    with (
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(ValueError, match="must be a DNS name"),
    ):
        await bind9_record_get(connector, _TARGET, {"fqdn": "weird;name.example.test"})
    assert run_mock.await_count == 0


async def test_record_get_respects_explicit_type_argument() -> None:
    connector = Bind9Connector()
    run_mock = AsyncMock(
        return_value=_completed_process(
            stdout=_dig_header("NOERROR") + 'example.test.\t3600\tIN\tTXT\t"v=spf1 a -all"\n'
        )
    )
    with patch.object(connector, "_run_command", run_mock):
        result = await bind9_record_get(connector, _TARGET, {"fqdn": "example.test", "type": "TXT"})
    assert result["type"] == "TXT"
    assert result["rows"][0]["type"] == "TXT"


async def test_record_get_returns_empty_rows_for_nxdomain() -> None:
    connector = Bind9Connector()
    # An NXDOMAIN header with no answer rows -> an empty, legitimate result.
    run_mock = AsyncMock(return_value=_completed_process(stdout=_dig_header("NXDOMAIN")))
    with patch.object(connector, "_run_command", run_mock):
        result = await bind9_record_get(connector, _TARGET, {"fqdn": "missing.example.test"})
    assert result["rows"] == []
    assert result["total"] == 0


async def test_record_get_returns_empty_rows_for_nodata() -> None:
    connector = Bind9Connector()
    run_mock = AsyncMock(return_value=_completed_process(stdout=_dig_header("NOERROR")))
    with patch.object(connector, "_run_command", run_mock):
        result = await bind9_record_get(
            connector, _TARGET, {"fqdn": "www.example.test", "type": "MX"}
        )
    assert result["rows"] == []


@pytest.mark.parametrize(
    ("stdout", "exit_status"),
    [
        # named is down: dig exits 9 with only comments.
        (";; communications error to 127.0.0.1#53: connection refused\n", 9),
        # dig is missing.
        ("", 127),
        # The server failed or refused: dig exits 0 but this is no verdict.
        (_dig_header("SERVFAIL"), 0),
        (_dig_header("REFUSED"), 0),
        # No header at all: nothing says the name is missing.
        ("", 0),
        ("garbage\n", 0),
    ],
)
async def test_record_get_fails_when_the_lookup_did_not_answer(
    stdout: str, exit_status: int
) -> None:
    # An empty result here would read as "the record does not exist".
    connector = Bind9Connector()
    run_mock = AsyncMock(return_value=_completed_process(stdout=stdout, exit_status=exit_status))
    with (
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(RemoteCommandError),
    ):
        await bind9_record_get(connector, _TARGET, {"fqdn": "www.example.test"})


@pytest.mark.parametrize(
    ("output", "status"),
    [
        (_dig_header("NOERROR"), "NOERROR"),
        (";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 7\n", "SERVFAIL"),
        ("", None),
        ("; status: NOERROR\n", None),
        # Record data that holds the header text is not the header line.
        ('www.example.test. 300 IN TXT "->>HEADER<<- status: NOERROR"\n', None),
        ('x. 300 IN TXT ";; ->>HEADER<<- status: NOERROR"\n', None),
    ],
)
def test_dig_status_reads_only_the_header_line(output: str, status: str | None) -> None:
    assert dig_status(output) == status


async def test_record_get_rejects_unsupported_record_type_with_value_error() -> None:
    connector = Bind9Connector()
    # The schema layer should catch this at dispatch time; the handler's
    # defence-in-depth check runs when an internal caller bypasses the
    # dispatcher.
    with pytest.raises(ValueError, match="unsupported record type"):
        await bind9_record_get(connector, _TARGET, {"fqdn": "example.test", "type": "DNAME"})


# ---------------------------------------------------------------------------
# Handler shim -- bind9_config_show
# ---------------------------------------------------------------------------


async def test_config_show_reads_file_under_named_conf_path_directory() -> None:
    connector = Bind9Connector()
    fp = FingerprintResult(
        vendor="isc",
        product="bind9",
        version="9.18.24",
        build="BIND 9.18.24 (Test)",
        reachable=True,
        probed_at=datetime.now(UTC),
        probe_method="ssh: named -v",
        extras={"os": "debian 12", "named_conf_path": "/etc/bind/named.conf"},
    )
    run_mock = AsyncMock(
        side_effect=[
            _completed_process(stdout="/etc/bind\n/etc/bind/named.conf.options\n"),
            _completed_process(stdout="options { };"),
        ]
    )
    with (
        patch.object(connector, "fingerprint", AsyncMock(return_value=fp)),
        patch.object(connector, "_run_command", run_mock),
    ):
        result = await bind9_config_show(connector, _TARGET, {"path": "named.conf.options"})
    assert run_mock.await_args_list[0].args[1] == (
        "realpath -- /etc/bind /etc/bind/named.conf.options"
    )
    cmd = run_mock.await_args.args[1]
    # ``shlex.quote`` skips quoting when the input has no shell
    # metacharacters; ``/etc/bind/named.conf.options`` is safe as-is.
    # The contract is "the resolved path appears in the command and
    # the dispatch shape is ``cat <path>``" -- the quote shape is an
    # implementation detail of shlex.quote.
    assert cmd in {
        "cat /etc/bind/named.conf.options",
        "cat '/etc/bind/named.conf.options'",
    }
    assert result["file"] == "/etc/bind/named.conf.options"
    assert result["content"] == "options { };"


def _config_show_fingerprint() -> FingerprintResult:
    return FingerprintResult(
        vendor="isc",
        product="bind9",
        version="9.18.24",
        build="BIND 9.18.24 (Test)",
        reachable=True,
        probed_at=datetime.now(UTC),
        probe_method="ssh: named -v",
        extras={"os": "debian 12", "named_conf_path": "/etc/bind/named.conf"},
    )


@pytest.mark.parametrize("exit_status", [1, None])
async def test_config_show_fails_when_cat_fails(exit_status: int | None) -> None:
    # A missing or unreadable file must not come back as empty content.
    connector = Bind9Connector()
    run_mock = AsyncMock(
        side_effect=[
            _completed_process(stdout="/etc/bind\n/etc/bind/missing.conf\n"),
            _completed_process(stdout="", exit_status=exit_status),
        ]
    )
    with (
        patch.object(connector, "fingerprint", AsyncMock(return_value=_config_show_fingerprint())),
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(RemoteCommandError),
    ):
        await bind9_config_show(connector, _TARGET, {"path": "missing.conf"})


@pytest.mark.parametrize("tag", ["x\n", "x/../y", "", "a" * 65, 7, "a b"])
async def test_config_backup_refuses_a_bad_tag_before_any_command(tag: object) -> None:
    # The schema's '$' lets 'x\n' through; the handler checks the whole value.
    connector = Bind9Connector()
    run_mock = AsyncMock()
    with (
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(ValueError, match="tag"),
    ):
        await bind9_config_backup(connector, _TARGET, {"tag": tag})
    run_mock.assert_not_called()


@pytest.mark.parametrize("requested", ["rndc.key", "/etc/bind/db.example.com", "keys/K.private"])
async def test_config_show_refuses_non_config_file_before_wire_io(requested: str) -> None:
    """A key file or a zone file is refused before any SSH command runs."""
    connector = Bind9Connector()
    run_mock = AsyncMock()
    with (
        patch.object(connector, "fingerprint", AsyncMock(return_value=_config_show_fingerprint())),
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(ConfigPathRejectedError, match="not a BIND config file"),
    ):
        await bind9_config_show(connector, _TARGET, {"path": requested})
    assert run_mock.await_count == 0


@pytest.mark.parametrize(
    "requested", ["named.conf.local ", "named.conf.local\t", "named.conf.local /"]
)
async def test_config_show_refuses_a_path_that_ends_in_a_space_or_tab(requested: str) -> None:
    """A path that ends in a space or a tab is refused before any SSH command runs."""
    connector = Bind9Connector()
    run_mock = AsyncMock()
    with (
        patch.object(connector, "fingerprint", AsyncMock(return_value=_config_show_fingerprint())),
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(ConfigPathRejectedError, match="ends in a space or a tab"),
    ):
        await bind9_config_show(connector, _TARGET, {"path": requested})
    assert run_mock.await_count == 0


@pytest.mark.parametrize(
    "realpath_stdout, match",
    [
        # named.conf.extra is a symlink to the rndc key file.
        ("/etc/bind\n/etc/bind/rndc.key\n", "not a BIND config file"),
        # views/x.conf is a symlink to a file outside the root.
        ("/etc/bind\n/etc/passwd\n", "outside the bind config root"),
        # a symlink to a *.conf file outside the root.
        ("/etc/bind\n/etc/other/secret.conf\n", "outside the bind config root"),
    ],
)
async def test_config_show_refuses_symlink_to_forbidden_file(
    realpath_stdout: str, match: str
) -> None:
    """The checks run again on the real path, so a symlink cannot get around them."""
    connector = Bind9Connector()
    run_mock = AsyncMock(
        side_effect=[
            _completed_process(stdout=realpath_stdout),
            _completed_process(stdout="WOULD-LEAK"),
        ]
    )
    with (
        patch.object(connector, "fingerprint", AsyncMock(return_value=_config_show_fingerprint())),
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(ConfigPathRejectedError, match=match),
    ):
        await bind9_config_show(connector, _TARGET, {"path": "named.conf.extra"})
    # Only the realpath call ran; the file itself was never read.
    assert run_mock.await_count == 1


@pytest.mark.parametrize(
    "proc",
    [
        _completed_process(stdout="", exit_status=1),
        _completed_process(stdout="/etc/bind\n", exit_status=0),
    ],
)
async def test_config_show_refuses_when_realpath_fails(proc: Any) -> None:
    connector = Bind9Connector()
    run_mock = AsyncMock(return_value=proc)
    with (
        patch.object(connector, "fingerprint", AsyncMock(return_value=_config_show_fingerprint())),
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(ConfigPathRejectedError, match="real path"),
    ):
        await bind9_config_show(connector, _TARGET, {"path": "named.conf.local"})
    assert run_mock.await_count == 1


async def test_config_show_follows_symlinked_root() -> None:
    """A root that is itself a symlink is fine: both real paths are compared."""
    connector = Bind9Connector()
    run_mock = AsyncMock(
        side_effect=[
            _completed_process(stdout="/srv/bind\n/srv/bind/named.conf.local\n"),
            _completed_process(stdout="zone x {};"),
        ]
    )
    with (
        patch.object(connector, "fingerprint", AsyncMock(return_value=_config_show_fingerprint())),
        patch.object(connector, "_run_command", run_mock),
    ):
        result = await bind9_config_show(connector, _TARGET, {"path": "named.conf.local"})
    assert run_mock.await_args.args[1] == "cat /srv/bind/named.conf.local"
    assert result == {"file": "/etc/bind/named.conf.local", "content": "zone x {};"}


async def test_config_show_rejects_traversal_with_no_content_in_envelope() -> None:
    """A traversal path raises ``ConfigPathRejectedError`` before any wire IO."""
    connector = Bind9Connector()
    fp = FingerprintResult(
        vendor="isc",
        product="bind9",
        version="9.18.24",
        build="BIND 9.18.24 (Test)",
        reachable=True,
        probed_at=datetime.now(UTC),
        probe_method="ssh: named -v",
        extras={"os": "debian 12", "named_conf_path": "/etc/bind/named.conf"},
    )
    run_mock = AsyncMock()
    with (
        patch.object(connector, "fingerprint", AsyncMock(return_value=fp)),
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(ConfigPathRejectedError),
    ):
        await bind9_config_show(connector, _TARGET, {"path": "../../etc/passwd"})
    # Defence-in-depth: rejection happens before any ``cat`` call so the
    # remote shell never sees the path and the envelope cannot accidentally
    # surface file content. The handler raises; the dispatcher's
    # connector_error branch wraps it. No ``_run_command`` invocation
    # touches the wire.
    assert run_mock.await_count == 0


async def test_config_show_via_dispatcher_returns_no_content_on_rejection() -> None:
    """End-to-end through ``Bind9Connector.execute`` -- envelope carries no content."""
    from meho_backplane.operations import typed_register as tr_module
    from meho_backplane.operations._handler_resolve import reset_handler_cache

    reset_handler_cache()
    with patch.object(tr_module, "encode_endpoint_text", AsyncMock(return_value=[0.1] * 384)):
        await Bind9Connector.register_operations()

    connector = Bind9Connector()
    fp = FingerprintResult(
        vendor="isc",
        product="bind9",
        version="9.18.24",
        build="BIND 9.18.24 (Test)",
        reachable=True,
        probed_at=datetime.now(UTC),
        probe_method="ssh: named -v",
        extras={"os": "debian 12", "named_conf_path": "/etc/bind/named.conf"},
    )
    run_mock = AsyncMock(return_value=_completed_process(stdout="WOULD-LEAK"))
    with (
        patch.object(connector, "fingerprint", AsyncMock(return_value=fp)),
        patch.object(connector, "_run_command", run_mock),
    ):
        envelope = await connector.execute(
            _TARGET, "bind9.config.show", {"path": "../../etc/passwd"}
        )
    assert envelope.status == "error"
    # Acceptance criterion: no file content leaked on rejection. Assert
    # the canary string never appears on any envelope field.
    assert envelope.result is None or "WOULD-LEAK" not in str(envelope.result)
    assert envelope.error is not None and "WOULD-LEAK" not in envelope.error
    # ``ensure_path_under_root`` raises before ``_run_command`` fires.
    assert run_mock.await_count == 0


# ---------------------------------------------------------------------------
# BIND9_OPS registration shape -- spec table invariants
# ---------------------------------------------------------------------------


def test_bind9_ops_table_includes_all_t2_read_ops() -> None:
    op_ids = {op.op_id for op in BIND9_OPS}
    assert "bind9.zone.list" in op_ids
    assert "bind9.zone.read" in op_ids
    assert "bind9.record.get" in op_ids
    assert "bind9.config.show" in op_ids
    # T1 canary still there
    assert "bind9.about" in op_ids


@pytest.mark.parametrize(
    "op_id",
    ["bind9.zone.list", "bind9.zone.read", "bind9.record.get", "bind9.config.show"],
)
def test_each_read_op_is_safe_and_no_approval(op_id: str) -> None:
    """#5132: ``bind9.config.show`` reads only config files and hides key
    secrets, so it no longer waits for approval."""
    op = next(o for o in BIND9_OPS if o.op_id == op_id)
    assert op.safety_level == "safe"
    assert op.requires_approval is False


@pytest.mark.parametrize(
    "op_id",
    ["bind9.zone.list", "bind9.zone.read", "bind9.record.get", "bind9.config.show"],
)
def test_each_read_op_parameter_schema_disallows_additional_properties(op_id: str) -> None:
    op = next(o for o in BIND9_OPS if o.op_id == op_id)
    assert op.parameter_schema.get("additionalProperties") is False


@pytest.mark.parametrize(
    "op_id",
    ["bind9.zone.list", "bind9.zone.read", "bind9.record.get", "bind9.config.show"],
)
def test_each_read_op_has_llm_instructions_with_when_to_use(op_id: str) -> None:
    op = next(o for o in BIND9_OPS if o.op_id == op_id)
    assert op.llm_instructions is not None
    assert op.llm_instructions.get("when_to_use", "").strip() != ""
    assert "output_shape" in op.llm_instructions


def test_zone_read_llm_instructions_mention_future_handle_wrapping() -> None:
    """AC: zone.read llm_instructions must note the result is handle-wrapped when large."""
    op = next(o for o in BIND9_OPS if o.op_id == "bind9.zone.read")
    assert op.llm_instructions is not None
    text = (
        op.llm_instructions.get("when_to_use", "")
        + " "
        + str(op.llm_instructions.get("output_shape", ""))
    )
    # The marker phrase "result handle" / "ResultHandle" / "handle-wrapped"
    # / "JSONFlux" is the load-bearing signal an agent picks up so it
    # knows to expect a handle-shaped response for large zones.
    assert any(token in text for token in ("ResultHandle", "result handle", "handle")), (
        "bind9.zone.read llm_instructions must mention the handle-wrapping behaviour"
    )


def test_record_get_default_type_is_a() -> None:
    op = next(o for o in BIND9_OPS if o.op_id == "bind9.record.get")
    type_schema = op.parameter_schema["properties"]["type"]
    assert type_schema["default"] == "A"
    assert "A" in type_schema["enum"]
    assert set(type_schema["enum"]) == {"A", "AAAA", "CNAME", "MX", "TXT"}
