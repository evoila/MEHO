# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A DNS zone that MEHO cannot read keeps its known records on the map.

Each test makes two real refreshes of a bind9 target with stand-in SSH
answers (no host). The first reads both zones, so the name
``vault.secret.example.com`` of the second zone is on the map. In the
second refresh the read of the second zone file:

* fails with a plain error text: the refresh fails and stores nothing;
* is refused (``Permission denied``): the zone is skipped as
  ``not_allowed``;
* gives an answer that is not UTF-8 text and the ``cat`` failed: the zone
  is skipped as ``read_failed``;
* gives an answer that is not UTF-8 text and the ``cat`` worked: the zone
  is skipped as ``not_text``.

In every case the known name stays on the map with its edge, and the
target node names the skipped zone and why. A zone that was read and has
lost a name, and a zone that is gone from the server's configuration,
lose their names. A name that is in two views keeps the records
of the view that could not be read.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.connectors.bind9.connector import Bind9Connector
from meho_backplane.connectors.bind9.topology import Bind9TopologyReadError
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import GraphEdge, GraphNode
from meho_backplane.settings import get_settings
from meho_backplane.topology.refresh import refresh_target_topology
from tests.test_connectors_dns_topology import _CHECKCONF, _ZONEFILE, _bind9_runner, _proc
from tests.test_topology_refresh_incomplete_lists import (
    _live_nodes,
    _op,
    _refresh_with,
    _seed_target,
)

_KNOWN = "vault.secret.example.com"
_SECRET_ZONE = (
    "$TTL 300\n@ IN SOA ns1 hostmaster 1 3600 600 86400 300\n@ IN NS ns1\nvault IN A 192.0.2.20\n"
)
_SECRET_CAT = "cat '/etc/bind/db.secret'"
_SECRET_STATUS = "cat '/etc/bind/db.secret' > /dev/null"
_NOT_UTF8 = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")


@pytest.fixture(autouse=True)
def _settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://auth.example.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-api")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.test")
    monkeypatch.setenv("TOPOLOGY_ESTATE_GRAPH", "true")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _runner(secret: dict[str, Any], checkconf: str = _CHECKCONF) -> Any:
    """The SSH stand-in: the zone list, the first zone, and *secret* for the second zone."""
    return _bind9_runner(
        {
            "named-checkconf -p": _proc(checkconf),
            "cat '/etc/bind/db.example.com'": _proc(_ZONEFILE),
            **secret,
        }
    )


async def _target_node(tenant_id: uuid.UUID) -> GraphNode:
    async with get_sessionmaker()() as session:
        return (
            await session.execute(
                select(GraphNode).where(
                    GraphNode.tenant_id == tenant_id,
                    GraphNode.kind == "target",
                    GraphNode.name == "dns-test",
                )
            )
        ).scalar_one()


async def _live_edges_of(tenant_id: uuid.UUID, name: str) -> int:
    async with get_sessionmaker()() as session:
        node_id = (
            await session.execute(
                select(GraphNode.id).where(GraphNode.tenant_id == tenant_id, GraphNode.name == name)
            )
        ).scalar_one()
        rows = await session.execute(
            select(GraphEdge.id).where(
                GraphEdge.from_node_id == node_id, GraphEdge.last_seen.is_not(None)
            )
        )
        return len(rows.all())


async def _two_refreshes(monkeypatch: pytest.MonkeyPatch, second: Any) -> tuple[uuid.UUID, Any]:
    """Refresh with both zones read, then with *second*; return the tenant and the 2nd result."""
    tenant_id = uuid.uuid4()
    target = await _seed_target(tenant_id, name="dns-test", product="bind9", host="192.0.2.53")
    connector = Bind9Connector()
    with _refresh_with(Bind9Connector, connector):
        monkeypatch.setattr(connector, "_run_command", _runner({_SECRET_CAT: _proc(_SECRET_ZONE)}))
        await refresh_target_topology(target, _op(tenant_id))
        assert ("dns-record", _KNOWN) in await _live_nodes(tenant_id)
        assert await _live_edges_of(tenant_id, _KNOWN) == 1
        monkeypatch.setattr(connector, "_run_command", second)
        try:
            result: Any = await refresh_target_topology(target, _op(tenant_id))
        except Bind9TopologyReadError as exc:
            result = exc
    return tenant_id, result


@pytest.mark.parametrize(
    ("secret", "reason"),
    [
        ({_SECRET_CAT: _proc("", "cat: /etc/bind/db.secret: Permission denied", 1)}, "not_allowed"),
        ({_SECRET_STATUS: _proc("1\n"), _SECRET_CAT: _NOT_UTF8}, "read_failed"),
        ({_SECRET_STATUS: _proc("0\n"), _SECRET_CAT: _NOT_UTF8}, "not_text"),
    ],
    ids=["permission-denied", "not-utf8-failed-read", "not-utf8-file"],
)
async def test_a_skipped_zone_keeps_its_known_records_and_says_why(
    monkeypatch: pytest.MonkeyPatch, secret: dict[str, Any], reason: str
) -> None:
    tenant_id, result = await _two_refreshes(monkeypatch, _runner(secret))

    assert result.removed_nodes == 0, result
    assert result.removed_edges == 0, result
    assert ("dns-record", _KNOWN) in await _live_nodes(tenant_id)
    assert await _live_edges_of(tenant_id, _KNOWN) == 1
    target = await _target_node(tenant_id)
    assert target.properties["zones_skipped"] == [{"zone": "secret.example.com", "reason": reason}]


async def test_a_plain_failed_read_fails_the_refresh_and_keeps_the_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error = {_SECRET_CAT: _proc("", "cat: /etc/bind/db.secret: Input/output error", 1)}

    tenant_id, result = await _two_refreshes(monkeypatch, _runner(error))

    assert isinstance(result, Bind9TopologyReadError)
    assert ("dns-record", _KNOWN) in await _live_nodes(tenant_id)
    assert await _live_edges_of(tenant_id, _KNOWN) == 1


async def test_a_name_that_a_read_zone_lost_is_removed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    empty_zone = _SECRET_ZONE.replace("vault IN A 192.0.2.20\n", "")

    tenant_id, result = await _two_refreshes(monkeypatch, _runner({_SECRET_CAT: _proc(empty_zone)}))

    assert result.removed_nodes == 1, result
    assert ("dns-record", _KNOWN) not in await _live_nodes(tenant_id)


async def test_the_names_of_a_zone_gone_from_the_configuration_are_removed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    checkconf = _CHECKCONF.replace(
        'zone "secret.example.com" {\n\ttype master;\n\tfile "/etc/bind/db.secret";\n};\n', ""
    )

    tenant_id, result = await _two_refreshes(monkeypatch, _runner({}, checkconf))

    assert result.removed_nodes == 1, result
    assert ("dns-record", _KNOWN) not in await _live_nodes(tenant_id)


_VIEWS = (
    'view "internal" {\n\tzone "example.com" {\n\t\ttype master;\n'
    '\t\tfile "/etc/bind/internal/db.example.com";\n\t};\n};\n'
    'view "external" {\n\tzone "example.com" {\n\t\ttype master;\n'
    '\t\tfile "/etc/bind/external/db.example.com";\n\t};\n};\n'
)
_INTERNAL = "$TTL 300\n@ IN SOA ns1 hostmaster 1 3600 600 86400 300\nweb01 IN A 10.0.0.10\n"
_EXTERNAL = "$TTL 300\n@ IN SOA ns1 hostmaster 1 3600 600 86400 300\nweb01 IN A 192.0.2.10\n"


async def test_a_name_in_two_views_keeps_the_records_of_the_view_that_was_not_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = uuid.uuid4()
    target = await _seed_target(tenant_id, name="dns-test", product="bind9", host="192.0.2.53")
    connector = Bind9Connector()
    both = {
        "named-checkconf -p": _proc(_VIEWS),
        "cat '/etc/bind/internal/db.example.com'": _proc(_INTERNAL),
        "cat '/etc/bind/external/db.example.com'": _proc(_EXTERNAL),
    }
    refused = {
        **both,
        "cat '/etc/bind/internal/db.example.com'": _proc(
            "", "cat: /etc/bind/internal/db.example.com: Permission denied", 1
        ),
    }
    with _refresh_with(Bind9Connector, connector):
        monkeypatch.setattr(connector, "_run_command", _bind9_runner(both))
        await refresh_target_topology(target, _op(tenant_id))
        monkeypatch.setattr(connector, "_run_command", _bind9_runner(refused))
        await refresh_target_topology(target, _op(tenant_id))

    async with get_sessionmaker()() as session:
        node = (
            await session.execute(
                select(GraphNode).where(
                    GraphNode.tenant_id == tenant_id, GraphNode.name == "web01.example.com"
                )
            )
        ).scalar_one()
    assert node.last_seen is not None
    assert node.properties["records"] == [
        {"type": "A", "value": "10.0.0.10", "zone": "example.com", "view": "internal"},
        {"type": "A", "value": "192.0.2.10", "zone": "example.com", "view": "external"},
    ]
