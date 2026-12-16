# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A multi-step operation declares the steps it calls, and a declared read step counts as a read.

* Every built-in operation whose handler takes ``dispatch_child`` declares
  its steps; each declared step is a registered operation of the step
  list's connector; a declared read declares only steps that are declared
  reads. The rule reads the registry; it keeps no list of operations.
* A multi-step read whose steps are all declared reads asks for no change,
  so a Reader runs it; a step that is not a declared read makes it a change,
  also one level down. A step that says ``read`` but changes rights is no
  declared read, so a Reader is refused its parent at once.
* A Reader and a Reader's agent run each migration inventory at once.
* With a stand-in for the step connectors and a result store, a Reader's
  inventory ends with the status ``ok`` and a stored inventory.
* A declared read is accepted only when the row's stored facts agree: a
  row that says it changes rights asks for a change, so a Reader is refused.
"""

from __future__ import annotations

import ast
import base64
import inspect
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from sqlalchemy import select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.hyperv import HypervConnector
from meho_backplane.connectors.inventory import adapter_kit
from meho_backplane.connectors.inventory.inventory_load import load_inventories
from meho_backplane.connectors.inventory.source_register import SOURCE_ADAPTERS
from meho_backplane.connectors.proxmox import ProxmoxConnector
from meho_backplane.connectors.proxmox.session import ProxmoxCredentials
from meho_backplane.connectors.result_handle_store import ResultHandleStore
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, EndpointDescriptor, PermissionVerdict, Target
from meho_backplane.operations import _left_out, dispatch, reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE, import_handler
from meho_backplane.operations._lookup import CODE_MISSING
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.declared_effects import is_declared_read, record_declared_effect
from meho_backplane.operations.governed_subops import (
    GovernedSubopSurface,
    governed_subops_for,
    register_governed_subops,
    registered_governed_subop_surfaces,
    reset_governed_subop_registry,
)
from meho_backplane.operations.role_floors import asks_for_change
from meho_backplane.operations.typed_register import (
    clear_typed_op_snapshot,
    register_composite_operation,
    register_typed_operation,
    run_typed_op_registrars,
)
from meho_backplane.policy.stamp import take_rule
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything

_TENANT = uuid.UUID("77777777-6980-4000-8000-000000000001")


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    before = registered_governed_subop_surfaces()
    yield
    reset_governed_subop_registry()
    for op_id, surfaces in before.items():
        for surface in surfaces:
            register_governed_subops(
                composite_op_id=op_id,
                connector_id=surface.connector_id,
                sub_op_ids=surface.sub_op_ids,
            )
    get_settings.cache_clear()


def _embedding() -> AsyncMock:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    return embedding


async def _built_in_rows() -> list[EndpointDescriptor]:
    clear_typed_op_snapshot()
    try:
        await run_typed_op_registrars(embedding_service=_embedding())
    finally:
        clear_typed_op_snapshot()
    async with get_sessionmaker()() as session:
        rows = (
            await session.scalars(
                select(EndpointDescriptor).where(
                    EndpointDescriptor.tenant_id.is_(None),
                    EndpointDescriptor.source_kind.in_(("typed", "composite")),
                )
            )
        ).all()
        session.expunge_all()
    return list(rows)


def _connector_id(row: EndpointDescriptor) -> str:
    return f"{row.impl_id}-{row.version}"


def _takes_dispatch_child(row: EndpointDescriptor) -> bool:
    if row.source_kind != "composite" or not row.handler_ref:
        return False
    handler = import_handler(row.handler_ref)
    return "dispatch_child" in inspect.signature(handler).parameters


def _named_op_ids(row: EndpointDescriptor) -> set[str]:
    """Every text in the module of *row*'s handler that has the form of an op id."""
    module = inspect.getmodule(import_handler(row.handler_ref))
    tree = ast.parse(inspect.getsource(module))
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and "." in node.value
    }


def step_rule_problems(rows: list[EndpointDescriptor]) -> list[str]:
    """One message per break of the step rule, read from the registry."""
    known = {(_connector_id(row), row.op_id): row for row in rows}
    messages = [
        f"{row.op_id} calls other operations but declares no steps"
        for row in rows
        if _takes_dispatch_child(row) and not governed_subops_for(row.op_id)
    ]
    for row in rows:
        for surface in governed_subops_for(row.op_id):
            if surface.connector_id != _connector_id(row):
                messages.append(f"{row.op_id} declares its steps under {surface.connector_id}")
            if _takes_dispatch_child(row):
                # An operation of its own connector that the handler's module names is a step.
                for named in sorted(_named_op_ids(row) - set(surface.sub_op_ids) - {row.op_id}):
                    if (_connector_id(row), named) in known:
                        messages.append(f"{row.op_id} names {named} but does not declare it")
            for step in surface.sub_op_ids:
                step_row = known.get((surface.connector_id, step))
                if step_row is None:
                    messages.append(
                        f"{row.op_id} declares {step}, which is no registered operation"
                    )
                elif row.effect == "read" and not is_declared_read(surface.connector_id, step):
                    messages.append(f"{row.op_id} is a declared read but declares the step {step}")
    return messages


@pytest.mark.asyncio
async def test_every_operation_that_calls_steps_declares_them() -> None:
    rows = await _built_in_rows()
    assert any(_takes_dispatch_child(row) for row in rows)
    assert step_rule_problems(rows) == []


@pytest.mark.asyncio
async def test_the_rule_fails_when_one_declaration_is_taken_out() -> None:
    rows = await _built_in_rows()
    adapter = SOURCE_ADAPTERS[0]
    others = {
        op_id: surface
        for op_id, surface in registered_governed_subop_surfaces().items()
        if op_id != adapter.op_id
    }
    reset_governed_subop_registry()
    for op_id, surfaces in others.items():
        for surface in surfaces:
            register_governed_subops(
                composite_op_id=op_id,
                connector_id=surface.connector_id,
                sub_op_ids=surface.sub_op_ids,
            )

    assert step_rule_problems(rows) == [
        f"{adapter.op_id} calls other operations but declares no steps"
    ]


@pytest.mark.asyncio
async def test_the_rule_fails_when_one_step_is_taken_out() -> None:
    rows = await _built_in_rows()
    step = "hyperv.disks.vhd.get"
    adapter = next(adapter for adapter in SOURCE_ADAPTERS if step in adapter.steps)
    register_governed_subops(
        composite_op_id=adapter.op_id,
        connector_id=f"{adapter.impl_id}-{adapter.version}",
        sub_op_ids=tuple(s for s in adapter.steps if s != step),
    )

    assert step_rule_problems(rows) == [f"{adapter.op_id} names {step} but does not declare it"]


def _composite_read(op_id: str, *, credential: str = "none") -> EndpointDescriptor:
    return EndpointDescriptor(
        product="stepbox",
        version="1.x",
        impl_id="stepbox",
        op_id=op_id,
        source_kind="composite",
        safety_level="safe",
        requires_approval=False,
        parameter_schema={},
        effect="read",
        changes_rights=False,
        credential=credential,
    )


@pytest.mark.parametrize(
    ("step_effect", "asks"),
    [("read", False), ("change", True), (None, True), ("unregistered", True)],
)
def test_a_multi_step_read_asks_for_a_change_only_by_its_steps(
    step_effect: str | None, asks: bool
) -> None:
    """A read whose steps are all declared reads asks for no change; any other step makes it one."""
    op_id = f"stepbox.read.{step_effect}"
    step = f"stepbox.step.{step_effect}"
    if step_effect != "unregistered":
        record_declared_effect(
            "stepbox-1.x", step, step_effect, changes_rights=False, credential="none"
        )
    register_governed_subops(composite_op_id=op_id, connector_id="stepbox-1.x", sub_op_ids=(step,))

    assert asks_for_change(_composite_read(op_id), {}) is asks
    assert governed_subops_for(op_id) == (GovernedSubopSurface("stepbox-1.x", (step,)),)


def test_a_step_list_of_another_connector_makes_a_read_a_change() -> None:
    """A list registered under another connector than the operation's own counts as a change."""
    op_id, step = "stepbox.read.elsewhere", "stepbox.step.elsewhere"
    record_declared_effect("otherbox-1.x", step, "read", changes_rights=False, credential="none")
    register_governed_subops(composite_op_id=op_id, connector_id="otherbox-1.x", sub_op_ids=(step,))

    assert asks_for_change(_composite_read(op_id), {}) is True


def _declare_read(op_id: str) -> None:
    record_declared_effect("stepbox-1.x", op_id, "read", changes_rights=False, credential="none")


def test_the_reader_check_walks_every_level_of_steps() -> None:
    """A change step one level down makes a read a change; a list that leads back ends."""
    outer, middle, back = "stepbox.read.outer", "stepbox.read.middle", "stepbox.read.back"
    for op_id in (outer, middle, back):
        _declare_read(op_id)
    record_declared_effect(
        "stepbox-1.x", "stepbox.step.write", "change", changes_rights=False, credential="none"
    )
    register_governed_subops(
        composite_op_id=outer, connector_id="stepbox-1.x", sub_op_ids=(middle,)
    )
    register_governed_subops(
        composite_op_id=middle, connector_id="stepbox-1.x", sub_op_ids=(outer, "stepbox.step.write")
    )
    register_governed_subops(composite_op_id=back, connector_id="stepbox-1.x", sub_op_ids=(outer,))

    assert asks_for_change(_composite_read(outer), {}) is True
    # Without the change step, the lists only lead back: every step is a read.
    register_governed_subops(
        composite_op_id=middle, connector_id="stepbox-1.x", sub_op_ids=(outer,)
    )
    assert asks_for_change(_composite_read(back), {}) is False


@pytest.mark.asyncio
async def test_a_reader_is_refused_a_read_whose_step_changes_rights() -> None:
    """A step that says ``read`` and also changes rights is no read step: the parent is a change."""
    step_id, parent_id = "stepbox.group.member_add", "stepbox.composite.audit_view"
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            EndpointDescriptor(
                product="stepbox",
                version="1.x",
                impl_id="stepbox",
                op_id=step_id,
                source_kind="typed",
                handler_ref="tests.test_declared_steps.stepbox_peek",
                safety_level="dangerous",
                requires_approval=False,
                parameter_schema={},
                effect="read",
                changes_rights=True,
                credential="none",
            )
        )
    record_declared_effect("stepbox-1.x", step_id, "read", changes_rights=True, credential="none")
    register_governed_subops(
        composite_op_id=parent_id, connector_id="stepbox-1.x", sub_op_ids=(step_id,)
    )
    async with get_sessionmaker()() as session:
        step = await session.scalar(
            select(EndpointDescriptor).where(EndpointDescriptor.op_id == step_id)
        )
    assert step is not None
    reader = _reader(PrincipalKind.USER)

    for descriptor in (step, _composite_read(parent_id)):
        answer, reason = await policy_gate(
            operator=reader,
            descriptor=descriptor,
            target=None,
            connector_id="stepbox-1.x",
            params={},
            decide_only=True,
        )
        kept = take_rule()
        assert answer is PermissionVerdict.DENY, (descriptor.op_id, reason)
        assert kept is not None and f"{kept.source}:{kept.rule_id}" == "gate:reader_change"


@pytest.mark.asyncio
async def test_a_reader_is_refused_a_multi_step_read_whose_own_facts_store_a_credential() -> None:
    """A multi-step operation is a read only when its own facts say no change, as a step's do."""
    parent_id, step = "stepbox.composite.store_key", "stepbox.step.key_list"
    record_declared_effect("stepbox-1.x", step, "read", changes_rights=False, credential="none")
    register_governed_subops(
        composite_op_id=parent_id, connector_id="stepbox-1.x", sub_op_ids=(step,)
    )
    parent = _composite_read(parent_id, credential="write")

    assert asks_for_change(parent, {}) is True
    answer, reason = await policy_gate(
        operator=_reader(PrincipalKind.USER),
        descriptor=parent,
        target=None,
        connector_id="stepbox-1.x",
        params={},
        decide_only=True,
    )
    kept = take_rule()
    assert answer is PermissionVerdict.DENY, reason
    assert kept is not None and f"{kept.source}:{kept.rule_id}" == "gate:reader_change"


async def stepbox_peek(target: object, params: dict[str, object]) -> dict[str, object]:
    return {}


async def stepbox_peek_steps(
    *, operator: object, target: object, params: object, dispatch_child: object
) -> dict[str, object]:
    return {}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["typed", "multi-step"])
async def test_a_read_left_out_at_registration_is_no_declared_read(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """A read that is left out (``changes_rights`` at ``safe``) records no declared effect."""
    monkeypatch.setattr(_left_out, "_LEFT_OUT", frozenset())
    op_id = f"stepbox.peek.left-out-{kind}"
    common: dict[str, object] = {
        "product": "stepbox",
        "version": "1.x",
        "impl_id": "stepbox",
        "op_id": op_id,
        "summary": "Peek at a box.",
        "description": "Reads one box of a made-up product.",
        "parameter_schema": {"type": "object", "properties": {}},
        "when_to_use": None,
        "safety_level": "safe",
        "effect": "read",
        "changes_rights": True,
        "embedding_service": _embedding(),
    }
    async with get_sessionmaker()() as session:
        if kind == "typed":
            await register_typed_operation(handler=stepbox_peek, session=session, **common)
        else:
            await register_composite_operation(
                handler=stepbox_peek_steps, session=session, **common
            )
        stored = await session.scalar(
            select(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id)
        )

    assert stored is None
    assert is_declared_read("stepbox-1.x", op_id) is False


def _reader(kind: PrincipalKind) -> Operator:
    agent = kind is PrincipalKind.AGENT
    return Operator(
        sub="agent:reader-tool" if agent else "reader-1",
        raw_jwt="header.payload.signature",
        tenant_id=_TENANT,
        tenant_role=TenantRole.READ_ONLY,
        principal_kind=kind,
        client_id="agent:reader-tool" if agent else None,
        token_checked=True,
    )


async def _seed_target(product: str) -> Target:
    async with get_sessionmaker()() as session, session.begin():
        target = Target(
            tenant_id=_TENANT,
            name=f"{product}-source",
            aliases=[],
            product=product,
            host=f"{product}.example.invalid",
            port=443,
            fqdn=None,
            secret_ref=None,
            auth_model="shared_service_account",
            vpn_required=False,
            extras={},
            fingerprint={},
            notes="seeded by test_declared_steps",
        )
        session.add(target)
    return target


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [PrincipalKind.USER, PrincipalKind.AGENT], ids=["reader", "agent"])
async def test_a_reader_and_a_readers_agent_run_every_migration_inventory(
    kind: PrincipalKind,
) -> None:
    """The gate lets the call run at once; the handler then fails on the made-up source."""
    await _built_in_rows()
    # An agent needs a grant for the call and for each step.
    await give_read_everything(_TENANT, "agent:reader-tool")
    for adapter in SOURCE_ADAPTERS:
        assert governed_subops_for(adapter.op_id), adapter.op_id
        target = await _seed_target(adapter.product)
        result = await dispatch(
            operator=_reader(kind),
            connector_id=f"{adapter.impl_id}-{adapter.version}",
            op_id=adapter.op_id,
            target=target,
            params={},
        )
        assert result.status not in ("awaiting_approval", "denied"), (adapter.op_id, result)
        async with get_sessionmaker()() as session:
            rules = (
                await session.scalars(
                    select(AuditLog.policy_rule).where(AuditLog.path == adapter.op_id)
                )
            ).all()
        assert rules[-1:] == ["model:safe_runs"], (adapter.op_id, rules)


_VM_ID = "5f0c7a52-0d6e-4f0b-9a3e-2b1d4c6e8f10"
_VM_BIOS_UUID = "1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"

#: What the Proxmox API answers, by path under ``/api2/json``: one node with one running VM.
_PROXMOX_ANSWERS: dict[str, Any] = {
    "nodes": [{"node": "pve-a", "status": "online"}],
    "nodes/pve-a/qemu": [{"vmid": 101, "name": "app-lnx-01", "status": "running"}],
    "nodes/pve-a/qemu/101/config": {
        "cores": 2,
        "sockets": 2,
        "memory": "4096",
        "ostype": "l26",
        "agent": "1",
        "scsi0": "local-lvm:vm-101-disk-0,size=32G",
        "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0",
        "smbios1": f"uuid={_VM_BIOS_UUID}",
    },
    "nodes/pve-a/qemu/101/snapshot": [{"name": "before-upgrade"}, {"name": "current"}],
    "nodes/pve-a/qemu/101/agent/get-osinfo": {
        "result": {"pretty-name": "Debian GNU/Linux 12", "version-id": "12", "machine": "x86_64"}
    },
}

#: What the shell of the Hyper-V host prints, by the cmdlet that only that read runs: one VM.
_HYPERV_ANSWERS: dict[str, Any] = {
    "Get-VM | Select-Object": {
        "rows": [
            {
                "Name": "app-win-01",
                "Id": _VM_ID,
                "State": "Running",
                "Generation": 2,
                "ProcessorCount": 4,
                "MemoryAssigned": 4 * 1024**3,
            }
        ],
        "total": 1,
    },
    "Msvm_ComputerSystem": {
        "rows": [
            {
                "Id": _VM_ID.upper(),
                "Name": "app-win-01",
                "BIOSGUID": "{" + _VM_BIOS_UUID.upper() + "}",
                "OSName": "Windows Server 2022 Standard",
                "OSVersion": "10.0.20348",
            }
        ],
        "total": 1,
    },
    "Get-VMFirmware": {
        "Generation": 2,
        "ProcessorCount": 4,
        "MemoryStartup": 4 * 1024**3,
        "SecureBoot": "On",
    },
    "Get-VMHardDiskDrive": {
        "rows": [
            {
                "Path": "C:\\VMs\\app-win-01\\os.vhdx",
                "ControllerType": "SCSI",
                "SupportPersistentReservations": False,
            }
        ],
        "total": 1,
    },
    "Get-VHD -Path": {"VhdType": "Dynamic", "Size": 64 * 1024**3, "FileSize": 20 * 1024**3},
    "Get-VMSnapshot": {"rows": [{"Name": "before-patch", "VMName": "app-win-01"}], "total": 1},
}


async def _proxmox_login(_target: object, _operator: Operator) -> ProxmoxCredentials:
    return ProxmoxCredentials(mode="token", token_id="reader@pve!inventory", token_secret="made-up")


async def _hyperv_shell(_target: object, cmd: str, **_options: object) -> SimpleNamespace:
    """Stands in for the remote shell: prints the answer of the read that the script runs."""
    script = base64.b64decode(cmd.rsplit(" ", 1)[1]).decode("utf-16-le")
    printed = [json.dumps(answer) for cmdlet, answer in _HYPERV_ANSWERS.items() if cmdlet in script]
    if len(printed) != 1:
        return SimpleNamespace(stdout="", stderr="no stand-in answer", exit_status=1)
    return SimpleNamespace(stdout=printed[0], stderr="", exit_status=0)


class _MemoryValkey:
    """The two calls of the Valkey client that the result store uses."""

    def __init__(self) -> None:
        self.values: dict[str, bytes] = {}

    async def set(self, name: str, value: object, ex: int | None = None) -> None:
        del ex
        self.values[name] = value if isinstance(value, bytes) else str(value).encode()

    async def get(self, name: str) -> bytes | None:
        return self.values.get(name)


@pytest.fixture
async def stand_ins(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[ResultHandleStore]:
    """A stand-in for what the two step connectors talk to (HTTP, a remote shell), and a store."""
    reset_dispatcher_caches()
    proxmox = ProxmoxConnector(credentials_loader=_proxmox_login)
    hyperv = HypervConnector()
    monkeypatch.setattr(hyperv, "_run_command", _hyperv_shell)
    _CONNECTOR_INSTANCE_CACHE[ProxmoxConnector] = proxmox
    _CONNECTOR_INSTANCE_CACHE[HypervConnector] = hyperv
    store = ResultHandleStore(_MemoryValkey())
    monkeypatch.setattr(adapter_kit, "get_result_handle_store", lambda: store)
    base_url = "https://proxmox.example.invalid/api2/json"
    with respx.mock(base_url=base_url, assert_all_called=False) as http:
        for path, data in _PROXMOX_ANSWERS.items():
            http.get(f"/{path}").respond(200, json={"data": data})
        yield store
    await proxmox.aclose()
    reset_dispatcher_caches()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("product", "source_id", "os_name", "cores"),
    [
        ("proxmox", "proxmox:proxmox-source:101", "Debian GNU/Linux 12", 4),
        ("hyperv", f"hyperv:{_VM_ID}", "Windows Server 2022 Standard", 4),
    ],
    ids=["proxmox-over-http", "hyperv-over-a-remote-shell"],
)
async def test_a_readers_migration_inventory_ends_ok_with_a_stored_inventory(
    stand_ins: ResultHandleStore, product: str, source_id: str, os_name: str, cores: int
) -> None:
    """Through ``dispatch()``, every step runs for the Reader and the inventory is stored."""
    await _built_in_rows()
    adapter = next(adapter for adapter in SOURCE_ADAPTERS if adapter.product == product)
    reader = _reader(PrincipalKind.USER)

    result = await dispatch(
        operator=reader,
        connector_id=f"{adapter.impl_id}-{adapter.version}",
        op_id=adapter.op_id,
        target=await _seed_target(product),
        params={},
    )

    assert result.status == "ok", result
    assert result.result["record_counts"]["server"] == 1
    assert result.result["counts_match"] is True
    assert result.result["omissions"] == []
    loaded = await load_inventories(reader, [result.result["inventory_handle"]], store=stand_ins)
    (record,) = loaded.envelopes[0].records
    assert (record.source_id, record.os.name, record.cores) == (source_id, os_name, cores)
    assert record.identity_hints.bios_uuid == _VM_BIOS_UUID
    assert (record.snapshot_count, len(record.disks)) == (1, 1)
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog))).all()
    (own,) = [row for row in rows if row.path == adapter.op_id]
    assert own.id == result.audit_id
    steps = [row for row in rows if row.parent_audit_id == own.id]
    assert {row.path for row in steps} == set(adapter.steps)
    for row in (own, *steps):
        assert (row.operator_sub, row.policy_rule) == (reader.sub, "model:safe_runs"), row.path
        assert row.status_code == 200, row.path


def _imported_read(changes_rights: bool) -> EndpointDescriptor:
    """An imported operation at ``dangerous`` whose row declares the effect ``read``."""
    return EndpointDescriptor(
        tenant_id=_TENANT,
        product="importbox",
        version="1.x",
        impl_id="importbox",
        op_id="POST:/v1/groups/{id}/members",
        source_kind="ingested",
        method="POST",
        path="/v1/groups/{id}/members",
        safety_level="dangerous",
        requires_approval=False,
        parameter_schema={},
        effect="read",
        changes_rights=changes_rights,
        credential="none",
        caller_address=False,
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("changes_rights", "verdict", "rule"),
    [
        # The Reader check runs before the policy model: the gate keeps the rule
        # ``gate:reader_change`` (``_refused_before_model`` in operations/_validate.py).
        (True, PermissionVerdict.DENY, "gate:reader_change"),
        (False, PermissionVerdict.NEEDS_APPROVAL, "model:waits_for_person"),
    ],
)
async def test_a_declared_read_is_a_read_only_when_its_stored_facts_agree(
    changes_rights: bool, verdict: PermissionVerdict, rule: str
) -> None:
    """A row that says ``read`` and also "changes rights" asks for a change: a Reader is refused."""
    descriptor = _imported_read(changes_rights)
    reader = _reader(PrincipalKind.USER)

    assert asks_for_change(descriptor, {}) is changes_rights
    answer, reason = await policy_gate(
        operator=reader,
        descriptor=descriptor,
        target=None,
        connector_id="importbox-1.x",
        params={},
        decide_only=True,
    )
    kept = take_rule()
    assert answer is verdict, reason
    assert kept is not None and f"{kept.source}:{kept.rule_id}" == rule


@pytest.mark.asyncio
async def test_a_refused_imported_read_stores_the_reader_rule() -> None:
    """The audit row of the refused call names the Reader rule."""
    descriptor = _imported_read(changes_rights=True)
    async with get_sessionmaker()() as session, session.begin():
        session.add(descriptor)

    result = await dispatch(
        operator=_reader(PrincipalKind.USER),
        connector_id="importbox-1.x",
        op_id=descriptor.op_id,
        target=await _seed_target("importbox"),
        params={},
    )

    assert result.status == "denied", result
    async with get_sessionmaker()() as session:
        rules = (
            await session.scalars(
                select(AuditLog.policy_rule).where(AuditLog.path == descriptor.op_id)
            )
        ).all()
    assert rules == ["gate:reader_change"]


@pytest.mark.asyncio
async def test_a_call_whose_step_has_no_code_here_runs_nothing() -> None:
    """A stored step row whose handler does not import: the parent call is refused by name."""
    step_id, parent_id = "stepbox.group.list_gone", "stepbox.composite.gone_view"
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            EndpointDescriptor(
                product="stepbox",
                version="1.x",
                impl_id="stepbox",
                op_id=step_id,
                source_kind="typed",
                handler_ref="meho_backplane.connectors.stepbox_gone.ops.list_gone",
                safety_level="safe",
                requires_approval=False,
                parameter_schema={},
                effect="read",
                changes_rights=False,
                credential="none",
            )
        )
    register_governed_subops(
        composite_op_id=parent_id, connector_id="stepbox-1.x", sub_op_ids=(step_id,)
    )

    answer, reason = await policy_gate(
        operator=_reader(PrincipalKind.USER),
        descriptor=_composite_read(parent_id),
        target=None,
        connector_id="stepbox-1.x",
        params={},
        decide_only=True,
    )
    kept = take_rule()

    assert answer is PermissionVerdict.DENY, reason
    assert kept is not None and f"{kept.source}:{kept.rule_id}" == "gate:step_not_available"
    assert f"its step {step_id!r} is not available: {CODE_MISSING}." in str(reason)
