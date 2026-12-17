# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""No built-in operation is below the rule table, except the named lists.

The lists are in :mod:`meho_backplane.operations.level_exceptions`. Each
entry is one operation of one connector. An entry that stays above or at
the table fails here. ``tests/snapshots/level_exceptions.json`` lists every
member; the CI step "Judge the level exception lists against the base
branch" fails on a member that the base branch does not have
(``scripts/ci/level_exceptions_judge.py``).

Write the file again, from ``backend/``::

    MEHO_WRITE_LEVEL_EXCEPTIONS=1 uv run pytest -o tmp_path_retention_policy=failed \\
        tests/test_level_fit_exceptions.py::test_the_member_file_matches_the_lists
"""

from __future__ import annotations

import os
import sys
import types
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from sqlalchemy import delete, select
from structlog.testing import capture_logs

from meho_backplane import connector_packages
from meho_backplane.auth.operator import PrincipalKind
from meho_backplane.connector_packages import record_installed_connector_packages
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationPolicyOverride
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.attribute_rules import LEVELS, Decision, facts_of, lowest_level
from meho_backplane.operations.level_exceptions import (
    AS_ON_MAIN,
    MOVES_WITH_SWITCH,
    NO_BLAST_RADIUS_PREVIEW_YET,
    ExceptionKey,
    member_rows,
    render_members,
)
from meho_backplane.operations.level_fit import Fit, below_table_allowed, is_built_in
from meho_backplane.operations.typed_register import (
    clear_typed_op_snapshot,
    register_typed_operation,
)
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests.approval_table import register_all_descriptors
from tests.test_operations_request_preview import _FakeTarget, _make_operator

#: The size of each list when it was made. Lower these numbers when an
#: operation leaves a list; never raise them.
_MOST_AS_ON_MAIN = 0
_MOST_NO_PREVIEW = 110
_MOST_MOVES_WITH_SWITCH = 0

_MEMBER_FILE = Path(__file__).parent / "snapshots" / "level_exceptions.json"
_WRITE_ENV = "MEHO_WRITE_LEVEL_EXCEPTIONS"

_PACKAGE_FOLDER = "zt_level_widgets"
_PACKAGE_MODULE = f"meho_backplane.connectors.{_PACKAGE_FOLDER}"


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    # The suite keeps the rows of its first registration pass; run a fresh one.
    clear_typed_op_snapshot()
    yield
    clear_typed_op_snapshot()
    get_settings.cache_clear()


def _built_in(descriptors: list[EndpointDescriptor]) -> dict[ExceptionKey, EndpointDescriptor]:
    """The built-in rows by connector and op id: owned by MEHO's own code, not by a package."""
    return {
        (connector_id_of(d), d.op_id): d
        for d in descriptors
        if d.tenant_id is None and is_built_in(d.handler_ref or "")
    }


def _below(rows: dict[ExceptionKey, EndpointDescriptor]) -> dict[ExceptionKey, tuple[str, bool]]:
    """The rows whose level is below the table, with their level and approval mark."""
    return {
        key: (row.safety_level, bool(row.requires_approval))
        for key, row in rows.items()
        if LEVELS.index(row.safety_level) < LEVELS.index(lowest_level(facts_of(row)).level)
    }


def test_the_lists_never_grow() -> None:
    assert len(AS_ON_MAIN) <= _MOST_AS_ON_MAIN
    assert len(NO_BLAST_RADIUS_PREVIEW_YET) <= _MOST_NO_PREVIEW
    assert len(MOVES_WITH_SWITCH) <= _MOST_MOVES_WITH_SWITCH


def test_the_lists_do_not_overlap_and_every_move_with_the_switch_is_pinned() -> None:
    assert not NO_BLAST_RADIUS_PREVIEW_YET & MOVES_WITH_SWITCH
    assert set(AS_ON_MAIN) >= MOVES_WITH_SWITCH


def test_each_pin_is_a_level_and_an_approval_mark() -> None:
    for key, (level, approval) in AS_ON_MAIN.items():
        assert level in LEVELS, key
        assert isinstance(approval, bool), key


def test_the_member_file_matches_the_lists() -> None:
    text = render_members()
    if os.environ.get(_WRITE_ENV) == "1":
        _MEMBER_FILE.write_text(text, encoding="utf-8")
    assert _MEMBER_FILE.read_text(encoding="utf-8") == text, (
        f"{_MEMBER_FILE.name} differs from operations/level_exceptions.py; write it again "
        f"with {_WRITE_ENV}=1 (see this module's text)"
    )
    assert len(member_rows()) == (
        len(AS_ON_MAIN) + len(NO_BLAST_RADIUS_PREVIEW_YET) + len(MOVES_WITH_SWITCH)
    )


#: The operations whose pin was taken out. Each stays on
#: ``NO_BLAST_RADIUS_PREVIEW_YET`` until it has a blast-radius preview.
_UNPINNED: list[ExceptionKey] = [
    ("argocd-api-3.x", "argocd.app.delete"),
    ("argocd-api-3.x", "argocd.app.rollback"),
    ("argocd-api-3.x", "argocd.app.set"),
    ("argocd-api-3.x", "argocd.app.sync"),
    ("argocd-api-3.x", "argocd.appproject.create"),
    ("argocd-api-3.x", "argocd.appproject.update"),
    ("azure-arm-2026.10", "azure.network.dns.recordset.upsert"),
    ("azure-arm-2026.10", "azure.role.assignment.delete"),
    ("azure-arm-2026.10", "azure.storage.blob.link.create"),
    ("bind9-ssh-9.x", "bind9.config.apply_file"),
    ("bind9-ssh-9.x", "bind9.config.apply_views"),
    ("freeipa-jsonrpc-4.x", "freeipa.host.delete"),
    ("freeipa-jsonrpc-4.x", "freeipa.hostgroup.delete"),
    ("freeipa-jsonrpc-4.x", "freeipa.role.delete"),
    ("freeipa-jsonrpc-4.x", "freeipa.user.delete"),
    ("gcloud-rest-1.0", "gcloud.iam.service_accounts.binding.remove"),
    ("gcloud-rest-1.0", "gcloud.iam.workload_identity_pools.delete"),
    ("gcloud-rest-1.0", "gcloud.iam.workload_identity_pools.providers.update_keys"),
    ("hyperv-ssh-2022.x", "hyperv.checkpoints.delete"),
    ("hyperv-ssh-2022.x", "hyperv.checkpoints.revert"),
    ("k8s-1.x", "k8s.apply"),
    ("k8s-1.x", "k8s.delete"),
    ("k8s-1.x", "k8s.exec"),
    ("k8s-1.x", "k8s.job.create"),
    ("k8s-1.x", "k8s.secret.update"),
    ("keycloak-admin-26.x", "keycloak.client.update"),
    ("keycloak-admin-26.x", "keycloak.client_scope.protocol_mapper.update"),
    ("keycloak-admin-26.x", "keycloak.user.credential.delete"),
    ("keycloak-admin-26.x", "keycloak.user.required_actions.update"),
    ("keycloak-admin-26.x", "keycloak.user.reset_password"),
    ("linux-ssh-1.x", "linux.file.write"),
    ("linux-ssh-1.x", "linux.firewall.load"),
    ("linux-ssh-1.x", "linux.script.run"),
    ("linux-ssh-1.x", "linux.sysctl.write"),
    ("msad-ssh-2022.x", "msad.computer.delete"),
    ("msad-ssh-2022.x", "msad.group.delete"),
    ("msad-ssh-2022.x", "msad.user.delete"),
    ("mssql-tds-2022.x", "mssql.backup.restore"),
    ("mssql-tds-2022.x", "mssql.databases.drop"),
    ("pfsense-ssh-2.7", "pfsense.openvpn.user.delete"),
    ("pfsense-ssh-2.7", "pfsense.user.disable"),
    ("phpipam-rest-1.x", "phpipam.address.release"),
    ("policy-registry-1.x", "policy.apply"),
    ("policy-registry-1.x", "policy.classify"),
    ("proxmox-api-8.x", "proxmox.api.write"),
    ("rke2-ssh-1.x", "rke2.node.config.update"),
    ("rke2-ssh-1.x", "rke2.token.rotate"),
    ("secret-broker-1.x", "secret.handoff.import"),
    ("secret-broker-1.x", "secret.move"),
    ("targets-registry-1.x", "targets.remove"),
    ("winsrv-ssh-2022.x", "winsrv.feature.remove"),
    ("winsrv-ssh-2022.x", "winsrv.localuser.delete"),
    ("winsrv-ssh-2022.x", "winsrv.power.shutdown"),
    ("wsfc-ssh-2022.x", "wsfc.nodes.evict"),
    ("vault-1.x", "vault.auth.approle.delete"),
    ("vault-1.x", "vault.auth.jwt.role.write"),
    ("vault-1.x", "vault.auth.userpass.delete"),
    ("vault-1.x", "vault.auth.userpass.disable"),
    ("vault-1.x", "vault.auth.userpass.update_password"),
    ("vault-1.x", "vault.auth.userpass.write"),
    ("vault-1.x", "vault.identity.entity.write"),
    ("vault-1.x", "vault.identity.entity_alias.write"),
    ("vault-1.x", "vault.identity.group.delete"),
    ("vault-1.x", "vault.identity.group.write"),
    ("vault-1.x", "vault.identity.oidc.key.delete"),
    ("vault-1.x", "vault.identity.oidc.role.delete"),
    ("vault-1.x", "vault.kv.delete"),
    ("vault-1.x", "vault.kv.folder.delete"),
    ("vault-1.x", "vault.sys.policy.delete"),
    ("vault-1.x", "vault.sys.policy.write"),
    ("vault-1.x", "vault.token.create_and_store"),
    ("vault-1.x", "vault.token.revoke_accessor"),
    ("vault-1.x", "vault.token.role.write"),
]


def _fit(key: ExceptionKey, level: str, approval: bool, table: str) -> Fit:
    return Fit(key[0], key[1], level, approval, Decision(table, "made-up rule"), built_in=True)


@pytest.mark.parametrize("key", _UNPINNED, ids=[key[1] for key in _UNPINNED])
def test_an_unpinned_operation_may_only_be_dangerous_with_approval_below_destructive(
    key: ExceptionKey,
) -> None:
    assert key not in AS_ON_MAIN
    assert key in NO_BLAST_RADIUS_PREVIEW_YET
    assert below_table_allowed(_fit(key, "dangerous", True, "destructive"))
    # A lower level, or no approval mark, is left out.
    for level, approval in [("dangerous", False), ("caution", True), ("safe", False)]:
        assert not below_table_allowed(_fit(key, level, approval, "destructive")), level
    # Without the pin, nothing holds the level below a table that is not destructive.
    assert not below_table_allowed(_fit(key, "caution", True, "dangerous"))
    # Another connector, or another version, with the same op id gets no exception.
    other = (f"{key[0]}-other", key[1])
    assert not below_table_allowed(_fit(other, "dangerous", True, "destructive"))


@pytest.mark.asyncio
async def test_no_built_in_operation_is_below_the_table_but_the_listed_ones() -> None:
    rows = _built_in(await register_all_descriptors())
    below = _below(rows)
    no_preview = {
        key
        for key in NO_BLAST_RADIUS_PREVIEW_YET - set(AS_ON_MAIN)
        if below.get(key) == ("dangerous", True)
        and lowest_level(facts_of(rows[key])).level == "destructive"
    }
    assert set(below) - set(AS_ON_MAIN) <= no_preview
    for key, pinned in AS_ON_MAIN.items():
        assert below.get(key) == pinned, key
    assert set(below) >= NO_BLAST_RADIUS_PREVIEW_YET


async def _package_handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    return {"ok": True}


@pytest.mark.asyncio
async def test_a_package_operation_with_a_missing_fact_is_not_counted_as_built_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An installed package operation at ``safe`` with one missing fact registers with a warning."""
    module = types.ModuleType(_PACKAGE_MODULE)
    monkeypatch.setattr(_package_handler, "__module__", _PACKAGE_MODULE)
    setattr(module, _package_handler.__name__, _package_handler)
    monkeypatch.setitem(sys.modules, _PACKAGE_MODULE, module)
    monkeypatch.setattr(connector_packages, "_installed_folders", {})
    record_installed_connector_packages({_PACKAGE_FOLDER: "zt-level-widgets"})
    await register_all_descriptors()
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    with capture_logs() as logs:
        async with get_sessionmaker()() as session:
            await register_typed_operation(
                product="ztlevel",
                version="1.x",
                impl_id="ztlevel-api",
                op_id="ztlevel.widget.list",
                handler=_package_handler,
                summary="List the widgets.",
                description="Lists the widgets of a made-up product.",
                parameter_schema={"type": "object", "properties": {}},
                when_to_use=None,
                safety_level="safe",
                requires_approval=False,
                embedding_service=embedding,
                effect="read",
                deletes=False,
                cannot_be_undone=False,
                runs_caller_code=False,
                turns_off_safeguard=False,
                credential="none",
                changes_rights=False,
                caller_address=False,
                session=session,
            )
            await session.commit()
    warnings = [entry for entry in logs if entry.get("event") == "operation_facts_warning"]
    assert [(w["op_id"], w["reason"]) for w in warnings] == [
        ("ztlevel.widget.list", "leaves out interrupts_service")
    ]
    async with get_sessionmaker()() as session:
        descriptors = list((await session.execute(select(EndpointDescriptor))).scalars())
    rows = [d for d in descriptors if d.op_id == "ztlevel.widget.list"]
    assert len(rows) == 1
    assert rows[0].tenant_id is None
    assert (rows[0].safety_level, rows[0].requires_approval) == ("safe", False)
    built_in = _built_in(descriptors)
    assert ("ztlevel-api-1.x", "ztlevel.widget.list") not in built_in
    assert ("ztlevel-api-1.x", "ztlevel.widget.list") not in _below(built_in)


_TENANT = uuid.UUID("00000000-0000-0000-0000-000000007749")

#: The operation that previews with ``PREVIEW_TYPED_WRITES`` on and did
#: not on main: it was a ``safe`` operation there and waits after the move.
_NEW_PREVIEW_WITH_SWITCH_ON = [
    (
        "gh-rest-3",
        "gh.composite.sub_issue_move",
        _FakeTarget(product="gh", version="3"),
        {
            "owner": "example-org",
            "repo": "example-repo",
            "issue_number": 80,
            "sub_issue_number": 88,
        },
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("connector_id", "op_id", "target", "params"),
    _NEW_PREVIEW_WITH_SWITCH_ON,
    ids=[case[1] for case in _NEW_PREVIEW_WITH_SWITCH_ON],
)
async def test_the_new_preview_with_the_switch_on_sends_nothing_to_the_target(
    monkeypatch: pytest.MonkeyPatch,
    connector_id: str,
    op_id: str,
    target: Any,
    params: dict[str, Any],
) -> None:
    await register_all_descriptors()
    monkeypatch.setenv("PREVIEW_TYPED_WRITES", "true")
    get_settings.cache_clear()
    agent = _make_operator(
        sub="agent:preview", principal_kind=PrincipalKind.AGENT, client_id="agent:preview"
    )
    with respx.mock(assert_all_called=False) as router:
        answer = await preview_dispatch(
            operator=agent, connector_id=connector_id, op_id=op_id, target=target, params=params
        )
    assert answer["status"] == "ok", (answer.get("error"), answer.get("extras"))
    assert answer["preview_hash"]
    assert router.calls.call_count == 0


async def _store_overrides(
    rows: list[EndpointDescriptor], value: bool | None, tenant: bool
) -> None:
    """Replace every stored override with one per row (none when *value* is ``None``)."""
    async with get_sessionmaker()() as session, session.begin():
        await session.execute(delete(OperationPolicyOverride))
        if value is None:
            return
        for row in rows:
            session.add(
                OperationPolicyOverride(
                    tenant_id=_TENANT if tenant else None,
                    product=row.product,
                    version=row.version,
                    impl_id=row.impl_id,
                    op_id=row.op_id,
                    requires_approval=value,
                    reason="compare with main",
                    set_by_sub="test",
                    set_at=datetime.now(UTC),
                )
            )


#: The agent preview of ``msad.ou.move``, called with its params, for each
#: value of ``PREVIEW_TYPED_WRITES`` and no stored override. With
#: ``PREVIEW_TYPED_WRITES`` on, it opens. With it off, it is ``unavailable``.
_AD_MOVE_PREVIEW_OPENS = [
    ("false", False),
    ("true", True),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(("switch", "opens"), _AD_MOVE_PREVIEW_OPENS)
async def test_the_ad_move_preview_opens_with_the_switch_on(
    monkeypatch: pytest.MonkeyPatch, switch: str, opens: bool
) -> None:
    await register_all_descriptors()
    monkeypatch.setenv("PREVIEW_TYPED_WRITES", switch)
    get_settings.cache_clear()
    reset_dispatcher_caches()
    agent = _make_operator(
        sub="agent:preview", principal_kind=PrincipalKind.AGENT, client_id="agent:preview"
    )
    params = {"identity": "OU=Web,DC=example,DC=test", "target_path": "OU=Apps,DC=example,DC=test"}
    with respx.mock(assert_all_called=False) as router:
        answer = await preview_dispatch(
            operator=agent,
            connector_id="msad-ssh-2022.x",
            op_id="msad.ou.move",
            target=_FakeTarget(product="msad", version="2022.x"),
            params=params,
        )
    assert router.calls.call_count == 0
    if opens:
        assert answer["status"] == "ok", (answer.get("error"), answer.get("extras"))
        assert answer["preview_hash"]
        return
    assert answer["status"] == "unavailable", answer
    assert answer["extras"]["error_code"] == "preview_unavailable"
