# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The closed list of MEHO's own connectors (``policy/meho_itself.py``).

A built-in connector whose handlers live in one of MEHO's own connector
packages must be on the list, and every connector on the list must have
built-in operations. An inventory source of a vendor's connector (for
example the host list of ``linux-ssh-1.x``) lives in the inventory package
but reads the vendor's system, so it does not count.
"""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from meho_backplane.operations.typed_register import clear_typed_op_snapshot
from meho_backplane.policy.meho_itself import MEHO_OWN_CONNECTORS
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests.approval_table import register_all_descriptors

#: The packages under ``meho_backplane.connectors`` that work on MEHO itself.
_MEHO_PACKAGES = (
    "audit",
    "inventory",
    "policy",
    "secret",
    "spaces",
    "targets",
    "tools",
    "topology",
)
#: Modules of those packages whose operations belong to a vendor's connector:
#: an inventory source reads a vendor system (a host, a cluster, a hypervisor).
_VENDOR_MODULES = "meho_backplane.connectors.inventory.source_"


@pytest.fixture(autouse=True)
def _every_operation_registers(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_typed_op_snapshot()
    yield
    clear_typed_op_snapshot()
    get_settings.cache_clear()


def _package(handler_ref: str | None) -> str | None:
    if not handler_ref or handler_ref.startswith(_VENDOR_MODULES):
        return None
    parts = handler_ref.split(".")
    if parts[:2] != ["meho_backplane", "connectors"] or len(parts) < 3:
        return None
    return parts[2]


@pytest.mark.asyncio
async def test_every_connector_of_meho_itself_is_on_the_list() -> None:
    built_in = [row for row in await register_all_descriptors() if row.tenant_id is None]
    own = {connector_id_of(row) for row in built_in if _package(row.handler_ref) in _MEHO_PACKAGES}
    missing = own - MEHO_OWN_CONNECTORS
    assert not missing, f"add these connectors of MEHO itself to MEHO_OWN_CONNECTORS: {missing}"
    stale = MEHO_OWN_CONNECTORS - {connector_id_of(row) for row in built_in}
    assert not stale, f"MEHO_OWN_CONNECTORS lists connectors with no built-in operation: {stale}"
