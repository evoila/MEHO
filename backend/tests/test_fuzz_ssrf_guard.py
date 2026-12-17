# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Fuzz the target address guard with generated addresses and host text.

The guard (:mod:`meho_backplane.targets.ssrf_guard`) stops a target from
pointing MEHO, with a credential attached, at its own machine, a private
network or a cloud metadata address. The tests generate addresses inside
every range the guard refuses and write them the many ways a host field can
spell them: with brackets, a port, a path, spaces around them, as one number,
in hex, in short dotted form, or as an IPv6 address that carries an IPv4 one.
They check that:

* every such address is refused, and the refusal never names it;
* a host name is refused when any of its addresses is in such a range;
* a host name on the allowlist is still refused when it points to a
  protected range (loopback, "this host", link-local);
* any other text either is refused with the guard's own error, or passes
  with only public addresses -- never a crash, never a private address.

No test uses real DNS: the guard's lookup is replaced for each example.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Iterator
from contextlib import contextmanager

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from meho_backplane.targets import ssrf_guard
from meho_backplane.targets.ssrf_guard import (
    TARGET_SSRF_ALLOWLIST_ENV,
    TARGET_SSRF_PROTECTED_RANGES_ENV,
    TargetDestinationBlockedError,
    screen_and_resolve,
)

from ._fuzz_settings import FUZZ

type _Addr = ipaddress.IPv4Address | ipaddress.IPv6Address

_BLOCKED_V4 = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
]
_BLOCKED_V6 = ["::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8"]
_PROTECTED_V4 = ["127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16"]
_PROTECTED_V6 = ["::1/128", "fe80::/10"]

_blocked_v4 = st.one_of(*(st.ip_addresses(network=net) for net in _BLOCKED_V4))
_blocked_v6 = st.one_of(*(st.ip_addresses(network=net) for net in _BLOCKED_V6))
_protected = st.one_of(*(st.ip_addresses(network=net) for net in _PROTECTED_V4 + _PROTECTED_V6))
_ports = st.integers(min_value=1, max_value=65535)
_paths = st.text(alphabet="abcdefgh/-_.", max_size=12)
_names = st.from_regex(r"[a-z][a-z0-9-]{0,20}(\.[a-z][a-z0-9-]{0,10}){0,3}", fullmatch=True)


def _v4_forms(addr: ipaddress.IPv4Address) -> list[str]:
    """Ways to write *addr* that the operating system reads as *addr*."""
    number = int(addr)
    a, b, c, d = addr.packed
    return [
        str(addr),
        str(number),
        hex(number),
        f"{hex(a)}.{b}.{c}.{d}",
        f"{a}.{(b << 16) | (c << 8) | d}",
        f"{a}.{b}.{(c << 8) | d}",
        f"[::ffff:{addr}]",
        f"[{ipaddress.IPv6Address(f'::ffff:{addr}')}]",
    ]


def _os_reads_number(host: str) -> list[_Addr]:
    """Read *host* the way the system lookup reads an address, without DNS."""
    try:
        return [ipaddress.IPv4Address(socket.inet_aton(host))]
    except OSError:
        return []


@contextmanager
def _guard(resolve: Callable[[str], list[_Addr]], allowlist: str = "") -> Iterator[None]:
    """Run the guard with *allowlist* and the lookup *resolve*, for one example."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv(TARGET_SSRF_ALLOWLIST_ENV, allowlist)
        mp.delenv(TARGET_SSRF_PROTECTED_RANGES_ENV, raising=False)
        mp.setattr(ssrf_guard, "_resolve_addrs", resolve)
        yield


def _names_address(message: str, addr: _Addr) -> bool:
    """True when *message* holds *addr* as an address of its own.

    A refusal may name a protected range (``127.0.0.0/8``); the first address
    of that range followed by ``/`` is the range, not the address.
    """
    for text in {str(addr), addr.exploded}:
        if re.search(rf"(?<![\w.:]){re.escape(text)}(?![\w.:/])", message, re.IGNORECASE):
            return True
    return False


def _assert_refused_without_naming(host: str, *hidden: _Addr) -> None:
    with pytest.raises(TargetDestinationBlockedError) as caught:
        screen_and_resolve(host)
    for addr in hidden:
        assert not _names_address(str(caught.value), addr)


@FUZZ
@given(addr=_blocked_v4, form=st.integers(min_value=0, max_value=7), port=_ports, path=_paths)
def test_a_private_ipv4_address_is_refused_however_it_is_written(
    addr: ipaddress.IPv4Address, form: int, port: int, path: str
) -> None:
    written = _v4_forms(addr)[form]
    with _guard(_os_reads_number):
        _assert_refused_without_naming(written, addr)
        _assert_refused_without_naming(f"  {written}\t", addr)
        _assert_refused_without_naming(f"{written}:{port}", addr)
        _assert_refused_without_naming(f"{written}/{path}", addr)


@FUZZ
@given(addr=_blocked_v6, port=_ports, path=_paths, upper=st.booleans())
def test_a_private_ipv6_address_is_refused_however_it_is_written(
    addr: ipaddress.IPv6Address, port: int, path: str, upper: bool
) -> None:
    for text in (str(addr), addr.exploded):
        written = text.upper() if upper else text
        with _guard(_os_reads_number):
            _assert_refused_without_naming(written, addr)
            _assert_refused_without_naming(f"[{written}]", addr)
            _assert_refused_without_naming(f"[{written}]:{port}", addr)
            _assert_refused_without_naming(f"[{written}]/{path}", addr)


@FUZZ
@given(
    name=_names,
    blocked=st.one_of(_blocked_v4, _blocked_v6),
    public=st.lists(st.sampled_from(["93.184.216.34", "2606:2800:220:1::1"]), max_size=2),
    position=st.integers(min_value=0, max_value=2),
)
def test_a_host_name_with_any_private_address_is_refused(
    name: str, blocked: _Addr, public: list[str], position: int
) -> None:
    addrs: list[_Addr] = [ipaddress.ip_address(ip) for ip in public]
    addrs.insert(min(position, len(addrs)), blocked)
    with _guard(lambda host: addrs):
        _assert_refused_without_naming(name, blocked)


@FUZZ
@given(name=_names, protected=_protected, mapped=st.booleans(), port=_ports)
def test_a_listed_host_name_that_points_to_a_protected_range_is_refused(
    name: str, protected: _Addr, mapped: bool, port: int
) -> None:
    answer: _Addr = protected
    if mapped and isinstance(protected, ipaddress.IPv4Address):
        answer = ipaddress.IPv6Address(f"::ffff:{protected}")
    # The list names the host and also opens every range, so only the
    # protected-range check of a listed name can refuse it.
    allowlist = f"{name},{name}:{port},0.0.0.0/0,::/0"
    with _guard(lambda host: [answer], allowlist=allowlist):
        _assert_refused_without_naming(name, protected, answer)
        _assert_refused_without_naming(f"{name}:{port}", protected, answer)


_HOST_PIECES = st.sampled_from(
    [
        "@",
        ":",
        "/",
        "?",
        "#",
        "[",
        "]",
        "%",
        "%40",
        "%2f",
        ".",
        "..",
        "\\",
        " ",
        "\x00",
        "user:pass@",
        "127.0.0.1",
        "10.0.0.1",
        "::1",
        "localhost",
        "metadata",
        "\u24db",
        "\u3002",
        "\uff0e",
    ]
)
_HOST_TEXT = st.lists(st.one_of(_HOST_PIECES, st.text(max_size=6)), max_size=12).map("".join)


@FUZZ
@given(host=_HOST_TEXT, answer=st.one_of(_blocked_v4, _blocked_v6))
def test_any_host_text_is_refused_or_reaches_only_public_addresses(
    host: str, answer: _Addr
) -> None:
    def resolve(name: str) -> list[_Addr]:
        return _os_reads_number(name) or [answer]

    with _guard(resolve):
        try:
            addrs = screen_and_resolve(host)
        except TargetDestinationBlockedError as exc:
            assert not _names_address(str(exc), answer)
            return
    assert addrs is None or all(ipaddress.ip_address(ip).is_global for ip in addrs)
    assert addrs is not None or not host.strip()


@FUZZ
@given(
    addr=st.ip_addresses(v=4).filter(lambda a: a.is_global and not a.is_multicast),
    port=_ports,
)
def test_a_public_address_passes_and_is_the_address_used(
    addr: ipaddress.IPv4Address, port: int
) -> None:
    with _guard(_os_reads_number):
        assert screen_and_resolve(str(addr)) == [str(addr)]
        assert screen_and_resolve(f"{addr}:{port}") == [str(addr)]


@FUZZ
@given(name=_names, blocked=_blocked_v4, port=_ports, other=_ports)
def test_a_name_listed_with_a_port_is_refused_on_another_port(
    name: str, blocked: ipaddress.IPv4Address, port: int, other: int
) -> None:
    assume(port != other)
    with _guard(lambda host: [blocked], allowlist=f"{blocked}:{port}"):
        _assert_refused_without_naming(f"{name}:{other}", blocked)
        assert screen_and_resolve(f"{name}:{port}") == [str(blocked)]
