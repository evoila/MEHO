# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Eight built-in operations declare the credential kind or the address their handlers show.

* Five store a credential they get from the caller (``credential="write"``):
  the Proxmox API write (a password-setting request), the Keycloak client
  create and update (``representation.secret``), and the two bind9 config
  writes (a ``key`` block with its ``secret``).
* Three send the target to an address from the caller
  (``caller_address=True``, with the address mark on that input): the DNS
  forwarders, the time servers, and the issuer URL of a Google identity
  provider. No standing grant covers a call of them, and an override that
  turns approval off has no effect. The same holds for the SQL Server backup
  and restore (their ``path``).

Each registered row keeps its risk level and its approval mark.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    EndpointDescriptor,
    OperationPolicyOverride,
)
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._lookup import lookup_descriptor
from meho_backplane.operations.caller_address import has_caller_address
from meho_backplane.operations.service_grants import (
    never_covered_reason,
)
from meho_backplane.operations.typed_register import clear_typed_op_snapshot
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests.approval_table import register_all_descriptors

_TENANT_ID = uuid.UUID("00000000-0000-0000-0000-000000007337")
_SERVICE_SUB = "svc:declared-facts"

#: (connector id, op id, never covered kind of the row).
_CREDENTIAL_WRITES = [
    ("proxmox-api-8.x", "proxmox.api.write", "credential"),
    ("keycloak-admin-26.x", "keycloak.client.create", "per_call_approval"),
    ("keycloak-admin-26.x", "keycloak.client.update", "per_call_approval"),
    ("bind9-ssh-9.x", "bind9.config.apply_file", None),
    ("bind9-ssh-9.x", "bind9.config.apply_views", None),
]

#: (connector id, op id, the input that holds the address).
_ADDRESSES = [
    ("windns-ssh-2016.x", "windns.forwarder.set", "ip_addresses"),
    ("winsrv-ssh-2022.x", "winsrv.time.set", "peers"),
    (
        "gcloud-rest-1.0",
        "gcloud.iam.workload_identity_pools.providers.create",
        "issuer_uri",
    ),
]


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    clear_typed_op_snapshot()
    yield
    clear_typed_op_snapshot()
    get_settings.cache_clear()


async def _row(connector_id: str, op_id: str) -> EndpointDescriptor:
    rows = [d for d in await register_all_descriptors() if d.tenant_id is None]
    return next(r for r in rows if connector_id_of(r) == connector_id and r.op_id == op_id)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("connector_id", "op_id", "never_kind"),
    _CREDENTIAL_WRITES,
    ids=[c[1] for c in _CREDENTIAL_WRITES],
)
async def test_the_registered_row_declares_a_credential_write(
    connector_id: str, op_id: str, never_kind: str | None
) -> None:
    row = await _row(connector_id, op_id)
    assert row.credential == "write"
    assert (row.safety_level, row.requires_approval) == ("dangerous", True)
    never = never_covered_reason(row)
    assert (never[0] if never else None) == never_kind


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("connector_id", "op_id", "field"), _ADDRESSES, ids=[c[1] for c in _ADDRESSES]
)
async def test_the_registered_row_declares_the_address_from_the_caller(
    connector_id: str, op_id: str, field: str
) -> None:
    row = await _row(connector_id, op_id)
    assert row.caller_address is True
    assert has_caller_address(row.parameter_schema["properties"][field])
    assert (row.safety_level, row.requires_approval) == ("dangerous", True)
    never = never_covered_reason(row)
    assert never is not None
    assert never[0] == "caller_address"


#: The five operations with an address from the caller: the three above and
#: the SQL Server backup and restore (their ``path``).
_ADDRESS_OPS = [
    *[(connector_id, op_id) for connector_id, op_id, _ in _ADDRESSES],
    ("mssql-tds-2022.x", "mssql.backup.database"),
    ("mssql-tds-2022.x", "mssql.backup.restore"),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("tenant", [False, True], ids=["install", "tenant"])
@pytest.mark.parametrize(("connector_id", "op_id"), _ADDRESS_OPS, ids=[c[1] for c in _ADDRESS_OPS])
async def test_an_override_that_turns_approval_off_has_no_effect(
    connector_id: str, op_id: str, tenant: bool
) -> None:
    row = await _row(connector_id, op_id)
    async with get_sessionmaker()() as session:
        session.add(
            OperationPolicyOverride(
                tenant_id=_TENANT_ID if tenant else None,
                product=row.product,
                version=row.version,
                impl_id=row.impl_id,
                op_id=op_id,
                requires_approval=False,
                reason="test: approval off",
                set_by_sub="test-admin",
                set_at=datetime.now(UTC),
            )
        )
        await session.commit()
    reset_dispatcher_caches()

    seen = await lookup_descriptor(
        tenant_id=_TENANT_ID,
        product=row.product,
        version=row.version,
        impl_id=row.impl_id,
        op_id=op_id,
    )

    assert seen is not None
    assert (seen.safety_level, seen.requires_approval) == ("dangerous", True)
