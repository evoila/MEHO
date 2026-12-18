# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approval request and the agent preview of the 16 newly marked writes say what the call does.

The 16 operations got the approval mark in their code with their level move. Each
registers a sentence next to its handler
(:mod:`meho_backplane.operations.effect_sentence`). This file checks, for
each of them:

* the approval request (the card the park stores) holds the sentence, and the
  sentence names the effect;
* the agent preview (``preview_operation``, ``PREVIEW_TYPED_WRITES`` on)
  holds the same sentence, sends zero calls, makes no connector (so it reads
  no stored credential) and shows no secret value;
* the sentence of a call that MEHO sends ends with "MEHO cannot undo this
  change." exactly when the operation declares ``cannot_be_undone``, and has
  no other undo sentence;
* a default the call uses is in the request, with its value, also when a
  tenant rule hides the param it is built from;
* with ``PREVIEW_TYPED_WRITES`` off, an agent that reads the approval request
  (REST and MCP) gets the answer of an op with no text, and a person reads
  the text.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
import respx
from sqlalchemy import select

from meho_backplane.api.v1.approvals import _proposed_effect_for
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.targets.ops import TARGETS_REGISTER_OP_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    ApprovalRequest,
    EndpointDescriptor,
    GraphEdge,
    GraphNode,
    Tenant,
)
from meho_backplane.mcp.tools.approvals import _effect_for
from meho_backplane.op_classes import CREDENTIAL_OP_CLASSES
from meho_backplane.operations import _preview, dispatch, effect_sentence, reset_dispatcher_caches
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.dispatcher import _build_proposed_effect
from meho_backplane.operations.effect_sentence import SENTENCE_KEY
from meho_backplane.operations.op_class_of import descriptor_op_class
from meho_backplane.operations.platform_admin_card import card_for_reader
from meho_backplane.operations.typed_register import clear_typed_op_snapshot
from meho_backplane.policy.store import connector_id_of
from meho_backplane.redaction import middleware, parse_policy
from meho_backplane.redaction.resolver import clear_overrides, register_policy
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests.approval_table import register_all_descriptors
from tests.cross.test_op_texts_match_declared_attributes import CAN_BE_UNDONE
from tests.test_operations_request_preview import _FakeTarget

_TENANT = uuid.UUID("00000000-0000-0000-0000-000000007834")

#: The caller's token. It must show nowhere.
_RAW_JWT = "<test-raw-jwt-7834>"

#: For each operation: the params of the call, and words the sentence must
#: hold because they name what the call does.
_CASES: dict[str, tuple[dict[str, Any], tuple[str, ...]]] = {
    "bind9.config.reload": ({}, ("rndc reload",)),
    "gh.composite.sub_issue_move": (
        {
            "owner": "example-org",
            "repo": "example-repo",
            "issue_number": 80,
            "sub_issue_number": 88,
        },
        (
            "POST /repos/example-org/example-repo/issues/80/sub_issues",
            "sub_issue_id set to the database id that GitHub gave for #88, and replace_parent=true",
            "When #88 is a pull request",
        ),
    ),
    "hyperv.power.stop": ({"vm_name": "vm-a"}, ("runs Stop-VM -Name 'vm-a' -Force",)),
    "k8s.secret.read_to_ref": (
        {"name": "c1-kubeconfig", "namespace": "ns-a", "register_as": "c1"},
        (
            "reads the key 'value' of the Secret 'c1-kubeconfig' in the namespace 'ns-a'",
            "for the target name 'c1', in the field 'kubeconfig'",
            "never the value",
        ),
    ),
    "linux.service.control": (
        {"action": "stop", "unit": "nginx.service"},
        ("runs systemctl stop nginx.service", "MEHO checks the action and the unit name"),
    ),
    "msad.computer.unjoin": ({"identity": "PC-01"}, ("Runs Disable-ADAccount -Identity 'PC-01'",)),
    "msad.user.disable": ({"identity": "jdoe"}, ("Runs Disable-ADAccount -Identity 'jdoe'",)),
    "mssql.backup.database": (
        {"database": "sales", "path": "D:\\backup\\sales.bak"},
        ("BACKUP DATABASE [sales]", "WITH INIT"),
    ),
    "pfsense.config.history": (
        {"revision": 1763200000, "section": "filter"},
        ("reads what the configuration revision 1763200000 changed in the section 'filter'",),
    ),
    "pfsense.config.show": (
        {"section": "filter"},
        ("reads the section 'filter' of the firewall configuration file",),
    ),
    "pfsense.route.static.add": (
        {"network": "10.9.0.0/24", "gateway": "WAN_GW"},
        ("adds the route to 10.9.0.0/24 through the gateway WAN_GW", "MEHO refuses the call"),
    ),
    "rke2.node.config.get": (
        {},
        ("reads the RKE2 config file /etc/rancher/rke2/config.yaml", "join tokens"),
    ),
    "topology.annotate": (
        {"from_name": "svc-a", "kind": "depends-on", "to_name": "db-a"},
        (
            "adds the link 'svc-a depends-on db-a'",
            "MEHO replaces its note and its evidence link",
            "becomes one that a person owns",
            "It sends nothing to any target",
        ),
    ),
    "topology.bulk_import": (
        {
            "rows": [
                {"from_name": "a", "kind": "depends-on", "to_name": "b"},
                {"from_name": "c", "kind": "depends-on", "to_name": "d"},
            ]
        },
        ("writes the 2 rows", "Each row adds a link, or changes the link that is there"),
    ),
    "topology.create_node": (
        {"kind": "dns-record", "name": "www"},
        (
            "MEHO checks that dns-record is a valid kind name",
            "adds the node 'www' of kind dns-record",
            "It sends nothing to any target",
        ),
    ),
    "topology.delete_node": (
        {"node_id": "8d0b8a5e-8a4e-4c55-9d1f-0b8e0c1d7834"},
        (
            "MEHO checks that the node 8d0b8a5e-8a4e-4c55-9d1f-0b8e0c1d7834",
            "no live link still uses it",
            "deletes the node from the graph, with its stale links and their notes",
        ),
    ),
    "topology.unannotate": (
        {"edge_id": "3f2d0f1e-4b8a-4c1e-9a55-0e2b7c9d7834"},
        ("MEHO checks that the link 3f2d0f1e-4b8a-4c1e-9a55-0e2b7c9d7834",),
    ),
    "vault.kv.read": (
        {"path": "team/db"},
        ("reads the KV secret 'team/db' on the Vault mount 'secret'", "changes nothing"),
    ),
    "winsrv.localuser.set": (
        {"name": "svc-backup", "enabled": False},
        ("runs Disable-LocalUser -Name 'svc-backup'",),
    ),
    "winsrv.service.stop": ({"name": "Spooler"}, ("Runs Stop-Service -Name 'Spooler'",)),
    "winsrv.storage.disk.format": (
        {"disk_number": 2},
        (
            "for disk 2",
            "stops when the disk is not RAW",
            "Initialize-Disk -PartitionStyle GPT",
            "New-Partition -UseMaximumSize -AssignDriveLetter",
            "Format-Volume -FileSystem 'NTFS'",
        ),
    ),
}

#: The node ``topology.delete_node`` deletes, and the link ``topology.unannotate``
#: removes, in :data:`_CASES`.
_DELETE_NODE_ID = uuid.UUID("8d0b8a5e-8a4e-4c55-9d1f-0b8e0c1d7834")
_UNANNOTATE_EDGE_ID = uuid.UUID("3f2d0f1e-4b8a-4c1e-9a55-0e2b7c9d7834")


async def seed_topology_cases(tenant_id: uuid.UUID) -> None:
    """Store, in *tenant_id*, every node and link the ``topology.*`` cases name.

    A topology write is checked against the stored graph before it waits for
    approval, so a call on a node or link that is not there is refused at once.
    The node to delete is one a person made, with no target and no link; the
    link to remove is one a person made too.
    """
    now = datetime.now(UTC)

    def node(name: str, **extra: Any) -> GraphNode:
        fields: dict[str, Any] = {"id": uuid.uuid4(), "kind": "service", "name": name} | extra
        return GraphNode(
            tenant_id=tenant_id,
            target_id=None,
            properties={},
            discovered_by="test",
            first_seen=now,
            **fields,
        )

    names = ("svc-a", "db-a", "a", "b", "c", "d", "app-x", "db-x")
    nodes = {name: node(name) for name in names}
    async with get_sessionmaker()() as session:
        session.add_all(nodes.values())
        session.add(node("old-node", id=_DELETE_NODE_ID, source="curated"))
        await session.flush()
        session.add(
            GraphEdge(
                id=_UNANNOTATE_EDGE_ID,
                tenant_id=tenant_id,
                from_node_id=nodes["app-x"].id,
                to_node_id=nodes["db-x"].id,
                kind="depends-on",
                source="curated",
                properties={},
                discovered_by="test",
                first_seen=now,
            )
        )
        await session.commit()


#: The one undo sentence a text may hold.
_NO_UNDO = "MEHO cannot undo this change."


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_typed_op_snapshot()
    reset_dispatcher_caches()
    yield
    clear_typed_op_snapshot()
    get_settings.cache_clear()
    reset_dispatcher_caches()


def _operator(kind: PrincipalKind) -> Operator:
    return Operator(
        sub=f"{kind.value}:sentence",
        name=None,
        email=None,
        raw_jwt=_RAW_JWT,
        tenant_id=_TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=kind,
        client_id="agent:sentence" if kind is PrincipalKind.AGENT else None,
    )


async def _rows() -> dict[str, EndpointDescriptor]:
    rows = {
        d.op_id: d
        for d in await register_all_descriptors()
        if d.tenant_id is None and effect_sentence.has_effect_sentence(d.op_id)
    }
    assert set(rows) == set(_CASES)
    return rows


def _target(row: EndpointDescriptor) -> _FakeTarget:
    return _FakeTarget(product=row.product, version=row.version, name="t1", host="t1.test")


def _check_sentence(row: EndpointDescriptor, sentence: Any, words: tuple[str, ...]) -> None:
    assert isinstance(sentence, str), row.op_id
    for word in words:
        assert word in sentence, (row.op_id, word, sentence)
    if row.cannot_be_undone:
        assert sentence.endswith(_NO_UNDO), (row.op_id, sentence)
        assert sentence.count("undo") == 1, (row.op_id, sentence)
    else:
        assert "undo" not in sentence, (row.op_id, sentence)
    assert not CAN_BE_UNDONE.search(sentence), (row.op_id, sentence)


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(_CASES))
async def test_the_approval_request_says_what_the_call_does(op_id: str) -> None:
    row = (await _rows())[op_id]
    params, words = _CASES[op_id]
    with respx.mock(assert_all_called=False) as router:
        effect = await _build_proposed_effect(
            op_id=op_id,
            connector_id=connector_id_of(row),
            descriptor=row,
            operator=_operator(PrincipalKind.USER),
            target=_target(row),
            params=dict(params),
        )
    assert router.calls.call_count == 0
    assert effect is not None
    _check_sentence(row, effect["preview"][SENTENCE_KEY], words)


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(_CASES))
async def test_the_agent_preview_says_it_sends_nothing_and_shows_no_secret(
    monkeypatch: pytest.MonkeyPatch, op_id: str
) -> None:
    row = (await _rows())[op_id]
    params, words = _CASES[op_id]
    if descriptor_op_class(row) in CREDENTIAL_OP_CLASSES:
        # An agent with no grant is refused a credential call before any preview.
        await give_read_everything(_TENANT, "agent:sentence")
    monkeypatch.setenv("PREVIEW_TYPED_WRITES", "true")
    get_settings.cache_clear()
    reset_dispatcher_caches()
    # No connector is made, so no stored credential of the target is read.
    no_connector = patch(
        "meho_backplane.operations.dispatcher._resolve_connector_instance",
        side_effect=AssertionError("the preview made a connector"),
    )
    with respx.mock(assert_all_called=False) as router, no_connector:
        answer = await preview_dispatch(
            operator=_operator(PrincipalKind.AGENT),
            connector_id=connector_id_of(row),
            op_id=op_id,
            target=_target(row),
            params=dict(params),
        )
    assert router.calls.call_count == 0
    assert answer["status"] == "ok", (answer.get("error"), answer.get("extras"))
    assert answer["plan_shown"] is True
    _check_sentence(row, answer["proposed_effect"]["preview"][SENTENCE_KEY], words)
    assert _RAW_JWT not in json.dumps(answer, default=str)


@pytest.mark.asyncio
async def test_a_secret_shaped_value_is_hidden_in_the_sentence_and_the_echo() -> None:
    row = (await _rows())["winsrv.localuser.set"]
    # A made-up token, put together here so a secret scan of the file sees no token.
    token = "Bearer " + ".".join(("eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiI3ODM0In0", "c2lnLTc4MzQ"))
    effect = await _build_proposed_effect(
        op_id=row.op_id,
        connector_id=connector_id_of(row),
        descriptor=row,
        operator=_operator(PrincipalKind.USER),
        target=_target(row),
        params={"name": "svc-backup", "description": token},
    )
    assert effect is not None
    assert "eyJzdWIiOiI3ODM0In0" not in json.dumps(effect)
    assert "Set-LocalUser -Name 'svc-backup' -Description" in effect["preview"][SENTENCE_KEY]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("op_id", "params", "default", "words"),
    [
        ("hyperv.power.stop", {"vm_name": "vm-a"}, {"mode": "shutdown"}, "(mode shutdown)"),
        (
            "pfsense.route.static.add",
            {"network": "10.9.0.5/24", "gateway": "WAN_GW"},
            {"descr": "meho: static route 10.9.0.0/24"},
            "'meho: static route 10.9.0.0/24'",
        ),
        (
            "winsrv.storage.disk.format",
            {"disk_number": 2},
            {"filesystem": "NTFS", "force": False},
            "Format-Volume -FileSystem 'NTFS'",
        ),
        (
            "linux.service.control",
            {"action": "restart", "unit": "nginx.service"},
            {"daemon_reload": False},
            "runs systemctl restart",
        ),
    ],
)
async def test_a_default_the_call_uses_is_in_the_request(
    op_id: str, params: dict[str, Any], default: dict[str, Any], words: str
) -> None:
    row = (await _rows())[op_id]
    effect = await _build_proposed_effect(
        op_id=op_id,
        connector_id=connector_id_of(row),
        descriptor=row,
        operator=_operator(PrincipalKind.USER),
        target=_target(row),
        params=dict(params),
    )
    assert effect is not None
    card = effect["preview"]
    for key, value in default.items():
        assert card["params_echo"][key] == value, (op_id, key)
    assert words in card[SENTENCE_KEY]


@pytest.mark.asyncio
async def test_a_sent_value_wins_over_the_default() -> None:
    row = (await _rows())["hyperv.power.stop"]
    effect = await _build_proposed_effect(
        op_id=row.op_id,
        connector_id=connector_id_of(row),
        descriptor=row,
        operator=_operator(PrincipalKind.USER),
        target=_target(row),
        params={"vm_name": "vm-a", "mode": "turnoff"},
    )
    assert effect is not None
    assert effect["preview"]["params_echo"]["mode"] == "turnoff"
    assert "Stop-VM -Name 'vm-a' -TurnOff -Force" in effect["preview"][SENTENCE_KEY]


@pytest.mark.asyncio
async def test_a_parked_call_stores_the_sentence_on_its_approval_request() -> None:
    """The whole call: an agent's ``topology.delete_node`` waits; its request holds the sentence."""
    await _rows()
    await seed_topology_cases(_TENANT)
    # An agent needs a grant. With it, the call waits for a person.
    await give_read_everything(_TENANT, "agent:sentence")
    params = {"node_id": "8d0b8a5e-8a4e-4c55-9d1f-0b8e0c1d7834"}
    result = await dispatch(
        operator=_operator(PrincipalKind.AGENT),
        connector_id="topology-graph-1.x",
        op_id="topology.delete_node",
        target=None,
        params=params,
    )
    assert result.status == "awaiting_approval", result.error
    async with get_sessionmaker()() as session:
        row = (await session.execute(select(ApprovalRequest))).scalars().one()
    sentence = row.proposed_effect["preview"][SENTENCE_KEY]
    assert "MEHO checks that the node 8d0b8a5e-8a4e-4c55-9d1f-0b8e0c1d7834" in sentence
    assert "no live link still uses it" in sentence


@pytest.mark.asyncio
async def test_a_node_of_another_tenant_is_refused_and_nothing_waits() -> None:
    """The same node id stored only in a second tenant: the call is refused at once."""
    await _rows()
    other = uuid.uuid4()
    async with get_sessionmaker()() as session:
        session.add(Tenant(id=other, slug="t-other-7834", name="Other"))
        await session.commit()
    await seed_topology_cases(other)
    await give_read_everything(_TENANT, "agent:sentence")
    result = await dispatch(
        operator=_operator(PrincipalKind.AGENT),
        connector_id="topology-graph-1.x",
        op_id="topology.delete_node",
        target=None,
        params={"node_id": str(_DELETE_NODE_ID)},
    )
    assert result.status == "error"
    assert "NodeNotFoundForDeleteError" in (result.error or "")
    async with get_sessionmaker()() as session:
        assert (await session.execute(select(ApprovalRequest))).scalars().all() == []


async def _card(op_id: str, params: dict[str, Any]) -> dict[str, Any]:
    row = (await _rows())[op_id]
    effect = await _build_proposed_effect(
        op_id=op_id,
        connector_id=connector_id_of(row),
        descriptor=row,
        operator=_operator(PrincipalKind.USER),
        target=_target(row),
        params=params,
    )
    assert effect is not None
    card: dict[str, Any] = effect["preview"]
    return card


@pytest.mark.asyncio
async def test_a_call_with_no_params_gets_the_whole_card() -> None:
    assert await _card("bind9.config.reload", {}) == {
        SENTENCE_KEY: (
            "Runs rndc status, rndc reload and rndc status again on the BIND server, "
            "over SSH with sudo."
        ),
        "params_echo": {},
    }


@pytest.mark.asyncio
async def test_a_local_user_call_with_only_a_name_says_meho_refuses_it() -> None:
    card = await _card("winsrv.localuser.set", {"name": "svc-backup"})
    assert card[SENTENCE_KEY] == (
        "MEHO refuses this call and sends nothing: it needs at least one of full_name, "
        "description, password_never_expires or enabled."
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("op_id", "params", "shown"),
    [
        (
            "hyperv.power.stop",
            {"vm_name": "Build -TurnOff"},
            "Stop-VM -Name 'Build -TurnOff' -Force",
        ),
        (
            "linux.service.control",
            {"action": "stop", "unit": "web -x.service"},
            "systemctl stop 'web -x.service' on",
        ),
        ("msad.computer.unjoin", {"identity": "PC -01"}, "-Identity 'PC -01' on"),
        ("msad.user.disable", {"identity": "j doe -x"}, "-Identity 'j doe -x' on"),
        (
            "mssql.backup.database",
            {"database": "sales -x]y", "path": "D:\\b k\\it's.bak"},
            "BACKUP DATABASE [sales -x]]y] TO DISK = @P1 WITH INIT",
        ),
        (
            "winsrv.localuser.set",
            {"name": "svc -x", "description": "it's -Enabled"},
            "Set-LocalUser -Name 'svc -x' -Description 'it''s -Enabled'",
        ),
        ("winsrv.service.stop", {"name": "My -Svc"}, "Stop-Service -Name 'My -Svc' on"),
        (
            "winsrv.storage.disk.format",
            {"disk_number": 2, "drive_letter": "e", "label": "Data -Force"},
            "-DriveLetter E; and runs Format-Volume -FileSystem 'NTFS' "
            "-NewFileSystemLabel 'Data -Force'.",
        ),
    ],
)
async def test_a_value_in_a_shown_command_looks_the_way_meho_sends_it(
    op_id: str, params: dict[str, Any], shown: str
) -> None:
    assert shown in (await _card(op_id, params))[SENTENCE_KEY]


#: The texts that name a check of MEHO, and the words that say what a failed check does.
_CHECKED: dict[str, str] = {
    "gh.composite.sub_issue_move": "MEHO refuses the call and sends nothing.",
    "hyperv.power.stop": "MEHO refuses the call and sends nothing.",
    "linux.service.control": "MEHO refuses the call and sends nothing.",
    "mssql.backup.database": "MEHO refuses the call and sends nothing.",
    "pfsense.route.static.add": "MEHO refuses the call and sends nothing.",
    "winsrv.localuser.set": "MEHO refuses the call and sends nothing.",
    "winsrv.storage.disk.format": "MEHO refuses the call and sends nothing.",
    "topology.annotate": "MEHO refuses the call and changes nothing.",
    "topology.bulk_import": "MEHO refuses the call and changes nothing.",
    "topology.create_node": "MEHO refuses the call and changes nothing.",
    "topology.delete_node": "MEHO refuses the call and changes nothing.",
    "topology.unannotate": "MEHO refuses the call and changes nothing.",
}


@pytest.mark.asyncio
@pytest.mark.parametrize("op_id", sorted(_CASES))
async def test_a_text_says_what_a_failed_check_does_before_what_the_call_sends(
    op_id: str,
) -> None:
    sentence = (await _card(op_id, dict(_CASES[op_id][0])))[SENTENCE_KEY]
    if op_id not in _CHECKED:
        assert "Otherwise" not in sentence, (op_id, sentence)
        return
    refused = f"When a check fails, {_CHECKED[op_id]} Otherwise it "
    assert refused in sentence, (op_id, sentence)
    assert sentence.index(refused) < sentence.index("Otherwise"), (op_id, sentence)


@pytest.mark.asyncio
async def test_a_route_with_a_wrong_network_is_refused_before_the_firewall_is_read() -> None:
    sentence = (
        await _card("pfsense.route.static.add", {"network": "invalid", "gateway": "WAN_GW"})
    )[SENTENCE_KEY]
    refused = sentence.index("When a check fails, MEHO refuses the call and sends nothing.")
    assert refused < sentence.index("reads config.xml")
    assert "Otherwise it reads config.xml" in sentence
    assert "It reads config.xml" not in sentence


_NETWORK_RULE = """
id: hide-network-7834
version: 1
rules:
  - name: strip-bearer
    pattern: bearer_token
    action: redact
    reason: tier1
tier2:
  - name: hide-network
    fields:
      - network
    entities:
      - IP_ADDRESS
    action: redact
    reason: the tenant hides its networks
"""


def _hide_flagged_fields(payload: Any, policy: Any, **_labels: Any) -> SimpleNamespace:
    """The field rule of the tenant, without a language model: each flagged value is hidden."""
    fields = {field for rule in policy.tier2 for field in rule.fields}
    return SimpleNamespace(
        redacted={k: "<IP_ADDRESS>" if k in fields else v for k, v in payload.items()},
        manifest=(),
    )


@pytest.mark.asyncio
async def test_a_default_is_built_from_the_params_after_the_tenant_rule() -> None:
    register_policy(parse_policy(_NETWORK_RULE), tenant=str(_TENANT))
    try:
        with patch.object(middleware, "apply_tier2", _hide_flagged_fields):
            card = await _card(
                "pfsense.route.static.add", {"network": "10.9.0.0/24", "gateway": "WAN_GW"}
            )
    finally:
        clear_overrides()
    assert "10.9.0" not in json.dumps(card)
    assert card["params_echo"]["network"] == "<IP_ADDRESS>"
    assert card["params_echo"]["descr"] == "meho: static route <IP_ADDRESS>"
    assert "'meho: static route <IP_ADDRESS>'" in card[SENTENCE_KEY]


@pytest.mark.asyncio
async def test_the_unjoin_summary_and_description_promise_no_undo() -> None:
    """The released texts, without "(re-enable to restore trust)"."""
    row = (await _rows())["msad.computer.unjoin"]
    assert row.cannot_be_undone is True
    assert row.summary == "Disable an AD computer account via ``Disable-ADAccount``."
    assert row.description == (
        "Runs ``Disable-ADAccount -Identity <computer>`` — the machine can "
        "no longer authenticate to the domain, but the account object is "
        "retained. The object removal is ``msad.computer.delete``."
    )


_DELETE_PARAMS = {"node_id": str(_DELETE_NODE_ID)}


async def _park_delete_node() -> ApprovalRequest:
    await give_read_everything(_TENANT, "agent:sentence")
    result = await dispatch(
        operator=_operator(PrincipalKind.AGENT),
        connector_id="topology-graph-1.x",
        op_id="topology.delete_node",
        target=None,
        params=dict(_DELETE_PARAMS),
    )
    assert result.status == "awaiting_approval", result.error
    async with get_sessionmaker()() as session:
        row = (await session.execute(select(ApprovalRequest))).scalars().one()
        await session.delete(row)
        await session.commit()
    return row


def _agent_reads(row: ApprovalRequest) -> tuple[Any, Any]:
    """The card as an agent reads it: over REST (list and single read) and over MCP."""
    agent = _operator(PrincipalKind.AGENT)
    return _proposed_effect_for(agent, row), _effect_for(row, agent)


@pytest.mark.asyncio
async def test_with_the_switch_off_an_agent_reads_the_request_as_without_the_text() -> None:
    await _rows()
    await seed_topology_cases(_TENANT)
    op_id = "topology.delete_node"
    without_text = {
        "builders": patch.dict(_preview._PREVIEW_BUILDERS),
        "switches": patch.dict(_preview._PREVIEW_BUILDER_SWITCHES),
        "ops": patch.object(effect_sentence, "_OPS", set()),
    }
    with without_text["builders"], without_text["switches"], without_text["ops"]:
        del _preview._PREVIEW_BUILDERS[op_id]
        del _preview._PREVIEW_BUILDER_SWITCHES[op_id]
        released = await _park_delete_node()
        released_reads = _agent_reads(released)
    with_text = await _park_delete_node()

    assert SENTENCE_KEY not in json.dumps(released.proposed_effect)
    assert _agent_reads(with_text) == released_reads
    assert SENTENCE_KEY not in json.dumps(released_reads)
    person = _proposed_effect_for(_operator(PrincipalKind.USER), with_text)
    assert "no live link still uses it" in person["preview"][SENTENCE_KEY]


def test_an_op_without_a_text_reads_as_before() -> None:
    effect = {"op_id": TARGETS_REGISTER_OP_ID, "preview": {"name": "t1"}, "op_class": "write"}
    row = ApprovalRequest(
        op_id=TARGETS_REGISTER_OP_ID,
        connector_id="targets-1.x",
        tenant_id=_TENANT,
        params={"name": "t1"},
        proposed_effect=effect,
    )
    agent = _operator(PrincipalKind.AGENT)
    assert _proposed_effect_for(agent, row) == card_for_reader(
        TARGETS_REGISTER_OP_ID, effect, reader=agent, whole=False
    )
