# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Shared set-up for the tests of the reads that return config text.

Registers the pfSense and the RKE2 connector, seeds one target for each and
replaces the SSH command of both with a stand-in that answers from
:data:`FILES`. A test changes a file with ``monkeypatch.setitem(FILES, ...)``.
The calls go through ``call_operation``, so the real gate decides.
"""

from __future__ import annotations

import uuid
from typing import Any
from unittest.mock import AsyncMock

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.pfsense import PfSenseConnector
from meho_backplane.connectors.rke2.connector import Rke2SshConnector
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.settings import get_settings

TENANT = uuid.UUID("00000000-0000-0000-0000-00000000c7c7")
SERVICE = "svc:config-reader"
AGENT = "agent:config-reader"

#: Connector id, product, version and target name of each connector.
PFSENSE = ("pfsense-ssh-2.7", "pfsense", "2.7.2", "fw-config-text")
RKE2 = ("rke2-ssh-1.x", "rke2", "1.x", "rke2-config-text")

#: The connector of each read.
READS: dict[str, tuple[str, str, str, str]] = {
    "pfsense.config.show": PFSENSE,
    "pfsense.config.history": PFSENSE,
    "rke2.node.config.get": RKE2,
}

#: What the stand-in command returns: the pfSense config, the listing of the
#: pfSense revisions, and the RKE2 config.
FILES: dict[str, str] = {
    "pfsense_config": (
        '<?xml version="1.0"?>\n<pfsense><version>21.7</version>'
        "<system><hostname>fw</hostname></system></pfsense>\n"
    ),
    "pfsense_history": (
        "@@FILE config.xml 0 96\n"
        "<revision>\n<time>1763200000</time>\n<description>edited</description>\n"
        "<username>admin@192.0.2.10 (Local Database)</username>\n</revision>\n"
        "@@BACKUPCOUNT 0 \n"
    ),
    "rke2_config": "tls-san:\n  - node.example.test\n",
}


class _Proc:
    def __init__(self, stdout: str) -> None:
        self.stdout = stdout
        self.exit_status = 0


async def _run(target: Any, command: str, **_kwargs: Any) -> _Proc:
    """Answer the one command each read runs."""
    del target
    if command == "cat /cf/conf/config.xml":
        return _Proc(FILES["pfsense_config"])
    if command.startswith("cd /cf/conf"):
        return _Proc(FILES["pfsense_history"])
    return _Proc(FILES["rke2_config"])


def start(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the settings a call needs and clear the caches."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    finish()


def finish() -> None:
    get_settings.cache_clear()
    reset_dispatcher_caches()


async def seed(monkeypatch: pytest.MonkeyPatch) -> AsyncMock:
    """Register both connectors and seed their targets; return the command stand-in."""
    await PfSenseConnector.register_operations()
    await Rke2SshConnector.register_operations()
    async with get_sessionmaker()() as session:
        for _connector_id, product, version, name in (PFSENSE, RKE2):
            session.add(
                TargetORM(
                    tenant_id=TENANT,
                    name=name,
                    aliases=[],
                    product=product,
                    host="config-text.example.test",
                    port=22,
                    fqdn=None,
                    secret_ref="kv/dev/config-text",
                    auth_model="shared_service_account",
                    vpn_required=False,
                    extras={},
                    fingerprint={"version": version},
                    notes="seeded by a test of the config text reads",
                )
            )
        await session.commit()
    # A mock on the class is not bound, so it gets no ``self``.
    ran = AsyncMock(side_effect=_run)
    monkeypatch.setattr(PfSenseConnector, "_run_command", ran)
    monkeypatch.setattr(Rke2SshConnector, "_run_command", ran)
    return ran


def person() -> Operator:
    """A person who calls with a token."""
    return Operator(
        sub="person-config-reader",
        raw_jwt="header.payload.signature",
        tenant_id=TENANT,
        tenant_role=TenantRole.TENANT_ADMIN,
        token_checked=True,
    )


def service_login() -> Operator:
    return Operator(
        sub=SERVICE,
        raw_jwt="header.payload.signature",
        tenant_id=TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.SERVICE,
        client_id=f"{SERVICE}-client",
        token_checked=True,
    )


def agent_login() -> Operator:
    return Operator(
        sub="99999999-9999-9999-9999-99999999c7c7",
        raw_jwt="header.payload.signature",
        tenant_id=TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.AGENT,
        client_id=AGENT,
        token_checked=True,
    )


def arguments(op_id: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """The ``call_operation`` arguments of a call of *op_id* on its target."""
    connector_id, _product, _version, target = READS[op_id]
    return {
        "connector_id": connector_id,
        "op_id": op_id,
        "target": {"name": target},
        "params": params or {},
    }
