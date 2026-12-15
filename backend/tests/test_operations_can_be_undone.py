# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Five operations declare that their change can be undone.

An operation "cannot be undone" only when what it loses cannot be put back
with MEHO calls: stored data, a key or a secret value, or a state that
cannot be made again. A plain setting that a later call can write back is
not "cannot be undone", also when MEHO keeps the earlier value nowhere.

So these five operations declare ``cannot_be_undone`` as no, and the rule
table gives them a lower level. Twenty other operations keep yes: a wrong
call can cut MEHO's own way in, MEHO cannot write back all that is lost, or
a call can add something that no MEHO call takes off again. The stored risk
level and the approval need of the fourteen checked operations do not
change: no decision of MEHO reads the rule table yet.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations.attribute_rules import facts_of, lowest_level
from meho_backplane.operations.typed_register import clear_typed_op_snapshot
from meho_backplane.settings import get_settings
from tests.approval_table import register_all_descriptors


@pytest.fixture(autouse=True)
def _built_in_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    from tests.cross.test_approval_table_snapshot import _use_built_in_settings

    _use_built_in_settings(monkeypatch)
    get_settings.cache_clear()
    clear_typed_op_snapshot()
    yield
    clear_typed_op_snapshot()
    get_settings.cache_clear()


#: op id -> level by the rule table.
_CAN_BE_UNDONE: dict[str, str] = {
    "policy.op_edit": "dangerous",
    "vault.auth.approle.write": "dangerous",
    "azure.tag.update": "dangerous",
    "keycloak.user.update": "dangerous",
    "keycloak.group.update_attributes": "dangerous",
}

#: op id -> (stored risk level, needs approval).
_STORED: dict[str, tuple[str, bool]] = {
    "targets.update": ("dangerous", True),
    "topology.annotate": ("dangerous", True),
    "topology.bulk_import": ("dangerous", True),
    "policy.classify": ("dangerous", True),
    "policy.op_edit": ("dangerous", True),
    "policy.apply": ("dangerous", True),
    "vault.auth.approle.write": ("dangerous", True),
    "vault.token.role.write": ("dangerous", True),
    "vault.identity.entity_alias.write": ("dangerous", True),
    "azure.tag.update": ("dangerous", True),
    "keycloak.user.update": ("dangerous", True),
    "keycloak.group.update_attributes": ("dangerous", True),
    "keycloak.client_scope.protocol_mapper.update": ("dangerous", True),
    "bind9.record.remove": ("destructive", True),
}

#: These keep "cannot be undone": a wrong call can cut MEHO's own way in,
#: MEHO cannot write back everything that is lost, or a call adds something
#: that no MEHO call takes off.
_CANNOT_BE_UNDONE = (
    "vault.auth.jwt.role.write",
    "vault.sys.policy.write",
    "vault.sys.policy.delete",
    "vault.identity.group.write",
    "vault.identity.entity.write",
    "bind9.record.delete",
    "pfsense.gateway.delete",
    "pfsense.route.static.delete",
    "pfsense.filter.rule.delete",
    "phpipam.address.release",
    "linux.sysctl.write",
    # A change MEHO cannot fully take back: a mark no call takes off, a new
    # owner of a connection, a deleted stored revision, a new config key, a
    # new alias or role with no delete, a lost record lifetime, or a new
    # classification entry that the same operation cannot take off.
    "targets.update",
    "topology.annotate",
    "topology.bulk_import",
    "policy.apply",
    "vault.token.role.write",
    "vault.identity.entity_alias.write",
    "keycloak.client_scope.protocol_mapper.update",
    "bind9.record.remove",
    "policy.classify",
)


async def _built_in(op_ids: tuple[str, ...]) -> dict[str, EndpointDescriptor]:
    found = {
        d.op_id: d
        for d in await register_all_descriptors()
        if d.tenant_id is None and d.op_id in op_ids
    }
    assert sorted(found) == sorted(op_ids)
    return found


@pytest.mark.asyncio
async def test_the_operation_declares_it_can_be_undone_and_gets_the_rule_level() -> None:
    found = await _built_in(tuple(_CAN_BE_UNDONE))
    wrong = {
        op_id: (descriptor.cannot_be_undone, lowest_level(facts_of(descriptor)).level)
        for op_id, descriptor in found.items()
        if (descriptor.cannot_be_undone, lowest_level(facts_of(descriptor)).level)
        != (False, _CAN_BE_UNDONE[op_id])
    }
    assert wrong == {}


@pytest.mark.asyncio
async def test_the_operation_still_declares_it_cannot_be_undone() -> None:
    found = await _built_in(_CANNOT_BE_UNDONE)
    assert {op_id: d.cannot_be_undone for op_id, d in found.items()} == dict.fromkeys(
        _CANNOT_BE_UNDONE, True
    )


@pytest.mark.asyncio
async def test_the_stored_risk_level_and_approval_need() -> None:
    found = await _built_in(tuple(_STORED))
    assert {op_id: (d.safety_level, d.requires_approval) for op_id, d in found.items()} == _STORED
