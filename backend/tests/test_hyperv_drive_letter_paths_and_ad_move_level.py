# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Hyper-V paths start with a drive letter; ``msad.ou.move`` is ``dangerous``.

* ``hyperv.disks.vhd.get``, ``hyperv.disks.vhd.chain`` and
  ``hyperv.export.vm``: the ``path`` input starts with a drive letter, a
  colon and a slash. The input form refuses every other form, and each
  handler refuses it again before anything goes to the host. Each
  registered row keeps its risk level and its approval mark, and declares
  no address from the caller.
* ``hyperv.disks.vhd.chain`` reads a parent only when its path starts with
  a drive letter. At any other parent the call is refused; a chain of drive
  letter paths gives the fields of release 0.49.
* ``msad.ou.move``: the moved object takes the inherited rights of its new
  parent. The row declares ``changes_rights=True`` and registers at
  ``dangerous`` with no approval mark, the level the rule table gives. A
  standing grant covers a call of it.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable, Iterator
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.hyperv import HypervConnector
from meho_backplane.connectors.hyperv.ops import DRIVE_LETTER_PATH_PATTERN
from meho_backplane.connectors.hyperv.ops_disks import (
    hyperv_disks_vhd_chain,
    hyperv_disks_vhd_get,
)
from meho_backplane.connectors.hyperv.ops_export import hyperv_export_vm
from meho_backplane.connectors.msad import MsadConnector
from meho_backplane.connectors.msad import ops_ou as msad_ops_ou
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations._handler_resolve import reset_handler_cache
from meho_backplane.operations._validate import policy_gate, validate_params
from meho_backplane.operations.attribute_rules import facts_of, lowest_level
from meho_backplane.operations.caller_address import has_caller_address
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.typed_register import clear_typed_op_snapshot
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests.approval_table import register_all_descriptors
from tests.test_connectors_hyperv import _run, _script_from_call
from tests.test_rights_marks_of_login_and_firewall_writes import (
    _caller,
    _seed_grant,
    _seed_target,
    _waiting_ops,
)

_HYPERV = "hyperv-ssh-2022.x"
_MSAD = "msad-ssh-2022.x"

#: (op id, params besides ``path``, risk level, approval mark) of each Hyper-V row.
_HYPERV_ROWS = [
    ("hyperv.disks.vhd.get", {}, "safe", False),
    ("hyperv.disks.vhd.chain", {}, "safe", False),
    ("hyperv.export.vm", {"vm_name": "sql-01"}, "caution", False),
]

_DRIVE_LETTER_PATHS = ["C:\\VMs\\sql-01\\disk0.vhdx", "d:/Exports", "E:\\"]
_REFUSED_PATHS = [
    "\\\\fileserver\\share\\disk0.vhdx",
    "//fileserver/share/disk0.vhdx",
    "\\\\?\\C:\\VMs\\disk0.vhdx",
    "\\\\?\\UNC\\fileserver\\share\\disk0.vhdx",
    "\\\\.\\PhysicalDrive0",
    "disk0.vhdx",
    "C:disk0.vhdx",
    " C:\\VMs\\disk0.vhdx",
]

Handler = Callable[..., Awaitable[dict[str, Any]]]
_HANDLERS: list[tuple[Handler, dict[str, Any]]] = [
    (hyperv_disks_vhd_get, {}),
    (hyperv_disks_vhd_chain, {}),
    (hyperv_export_vm, {"vm_name": "sql-01"}),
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
@pytest.mark.parametrize(("op_id", "other_params", "level", "approval"), _HYPERV_ROWS)
async def test_the_registered_hyperv_row_takes_a_drive_letter_path_and_keeps_its_level(
    op_id: str, other_params: dict[str, Any], level: str, approval: bool
) -> None:
    row = await _row(_HYPERV, op_id)
    schema = row.parameter_schema
    assert schema["properties"]["path"]["pattern"] == DRIVE_LETTER_PATH_PATTERN
    assert row.caller_address is False
    assert not has_caller_address(schema)
    assert (row.safety_level, row.requires_approval) == (level, approval)
    assert lowest_level(facts_of(row)).level == level
    for path in _DRIVE_LETTER_PATHS:
        assert validate_params(schema, {**other_params, "path": path}) == [], path
    for path in _REFUSED_PATHS:
        errors = validate_params(schema, {**other_params, "path": path})
        assert [e["validator"] for e in errors] == ["pattern"], path


@pytest.mark.parametrize(("handler", "other_params"), _HANDLERS)
@pytest.mark.parametrize("path", _REFUSED_PATHS)
async def test_the_hyperv_handler_refuses_a_path_without_a_drive_letter(
    handler: Handler, other_params: dict[str, Any], path: str
) -> None:
    connector = HypervConnector()
    run_mock = AsyncMock()
    with (
        patch.object(connector, "_run_command", run_mock),
        pytest.raises(ValueError, match="drive letter"),
    ):
        await handler(connector, object(), {**other_params, "path": path})
    run_mock.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_registered_msad_move_row_changes_rights_and_is_dangerous() -> None:
    row = await _row(_MSAD, "msad.ou.move")
    assert row.changes_rights is True
    assert (row.safety_level, row.requires_approval) == ("dangerous", False)
    assert lowest_level(facts_of(row)) == ("dangerous", "changes_rights")


@pytest.mark.asyncio
async def test_a_person_s_msad_move_in_the_web_interface_waits() -> None:
    row = await _row(_MSAD, "msad.ou.move")
    person = Operator(
        sub="person:web",
        name="Web Person",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=uuid.UUID("00000000-0000-0000-0000-00000000c0de"),
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
        web_session=True,
    )
    verdict, reason = await policy_gate(
        operator=person,
        descriptor=row,
        target=None,
        connector_id=_MSAD,
        params={},
        decide_only=True,
    )
    assert verdict is PermissionVerdict.NEEDS_APPROVAL
    assert reason is not None and "level in force: dangerous" in reason


async def test_the_chain_script_checks_each_parent_ahead_of_its_read() -> None:
    connector = HypervConnector()
    run_mock = _run('{"rows":{"Path":"C:\\\\vm\\\\base.vhdx","ParentPath":null},"total":1}')
    with patch.object(connector, "_run_command", run_mock):
        await hyperv_disks_vhd_chain(connector, object(), {"path": "C:\\vm\\base.vhdx"})
    script = _script_from_call(run_mock)
    check = f"if ($p -notmatch '{DRIVE_LETTER_PATH_PATTERN}') {{ break }}; "
    assert check in script
    assert script.index(check) < script.index("$v = Get-VHD -Path $p; ")


#: The fields of a successful ``hyperv.disks.vhd.chain`` answer and of each of
#: its rows, as in release 0.49.
_CHAIN_FIELDS = {"path", "rows", "total"}
_CHAIN_ROW = (
    "$chain += @{ Path = $v.Path; "
    'VhdFormat = "$($v.VhdFormat)"; '
    'VhdType = "$($v.VhdType)"; '
    "Size = $v.Size; FileSize = $v.FileSize; ParentPath = $v.ParentPath }; "
)


async def test_a_chain_of_drive_letter_paths_gives_the_released_fields() -> None:
    connector = HypervConnector()
    payload = (
        '{"rows":['
        '{"Path":"C:\\\\vm\\\\leaf.avhdx","VhdFormat":"VHDX","VhdType":"Differencing",'
        '"Size":10,"FileSize":1,"ParentPath":"D:\\\\vm\\\\base.vhdx"},'
        '{"Path":"D:\\\\vm\\\\base.vhdx","VhdFormat":"VHDX","VhdType":"Dynamic",'
        '"Size":10,"FileSize":5,"ParentPath":null}'
        '],"total":2}'
    )
    run_mock = _run(payload)
    with patch.object(connector, "_run_command", run_mock):
        result = await hyperv_disks_vhd_chain(connector, object(), {"path": "C:\\vm\\leaf.avhdx"})
    script = _script_from_call(run_mock)
    assert _CHAIN_ROW in script
    assert script.count("$chain += ") == 1
    assert set(result) == _CHAIN_FIELDS
    assert result["total"] == 2
    assert [set(row) for row in result["rows"]] == [
        {"Path", "VhdFormat", "VhdType", "Size", "FileSize", "ParentPath"}
    ] * 2


async def test_the_chain_is_refused_at_a_parent_without_a_drive_letter() -> None:
    connector = HypervConnector()
    payload = (
        '{"rows":['
        '{"Path":"C:\\\\vm\\\\leaf.avhdx","VhdType":"Differencing",'
        '"ParentPath":"C:\\\\vm\\\\mid.avhdx"},'
        '{"Path":"C:\\\\vm\\\\mid.avhdx","VhdType":"Differencing",'
        '"ParentPath":"\\\\\\\\fileserver\\\\vms\\\\base.vhdx"}'
        '],"total":2}'
    )
    with (
        patch.object(connector, "_run_command", _run(payload)),
        pytest.raises(ValueError, match="drive letter, a colon and a slash") as refused,
    ):
        await hyperv_disks_vhd_chain(connector, object(), {"path": "C:\\vm\\leaf.avhdx"})
    assert "fileserver" in str(refused.value)


#: A stand-in host answer of three rows: the parent of the middle row has no
#: drive letter, and the last row has no parent.
_MIDDLE_PARENT_PAYLOAD = (
    '{"rows":['
    '{"Path":"C:\\\\vm\\\\leaf.avhdx","VhdType":"Differencing",'
    '"ParentPath":"C:\\\\vm\\\\mid.avhdx"},'
    '{"Path":"C:\\\\vm\\\\mid.avhdx","VhdType":"Differencing",'
    '"ParentPath":"\\\\\\\\fileserver\\\\vms\\\\base.vhdx"},'
    '{"Path":"C:\\\\vm\\\\base.vhdx","VhdType":"Dynamic","ParentPath":null}'
    '],"total":3}'
)


async def test_the_chain_is_refused_at_a_middle_row_parent_without_a_drive_letter() -> None:
    connector = HypervConnector()
    with (
        patch.object(connector, "_run_command", _run(_MIDDLE_PARENT_PAYLOAD)),
        pytest.raises(ValueError, match="drive letter, a colon and a slash") as refused,
    ):
        await hyperv_disks_vhd_chain(connector, object(), {"path": "C:\\vm\\leaf.avhdx"})
    assert "fileserver" in str(refused.value)


@pytest.mark.asyncio
async def test_a_chain_call_is_refused_at_a_parent_without_a_drive_letter() -> None:
    """A whole ``call_operation`` of ``hyperv.disks.vhd.chain`` with a stand-in host.

    The host is asked once, for the chain read, and the answer is the refusal.
    """
    reset_dispatcher_caches()
    reset_handler_cache()
    clear_registry()
    register_connector_v2(
        product="hyperv", version="2022.x", impl_id="hyperv-ssh", cls=HypervConnector
    )
    run_mock = _run(_MIDDLE_PARENT_PAYLOAD)
    try:
        await _row(_HYPERV, "hyperv.disks.vhd.chain")
        target, _ = await _seed_target("hyperv", "hyperv-ssh")
        with patch.object(HypervConnector, "_run_command", run_mock):
            answer = await call_operation(
                _caller(PrincipalKind.USER),
                {
                    "connector_id": _HYPERV,
                    "op_id": "hyperv.disks.vhd.chain",
                    "target": target,
                    "params": {"path": "C:\\vm\\leaf.avhdx"},
                },
            )
    finally:
        reset_dispatcher_caches()
        reset_handler_cache()
        clear_registry()
    assert answer["status"] == "error", answer
    assert answer["result"] is None
    assert answer["error"] == "connector_error: ValueError"
    assert "drive letter, a colon and a slash" in answer["extras"]["exception_message"]
    assert run_mock.await_count == 1


#: Each call of the stand-in move handler.
_MOVES: list[str] = []


async def _msad_ou_move(
    connector: Any, target: Any, params: dict[str, Any], operator: Operator | None = None
) -> dict[str, Any]:
    _MOVES.append(params["identity"])
    return {"identity": params["identity"], "target_path": params["target_path"], "moved": True}


@pytest.fixture
def moves(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """The move handler swapped for a stand-in, and the AD connector registered."""
    _MOVES.clear()
    reset_dispatcher_caches()
    reset_handler_cache()
    clear_registry()
    register_connector_v2(product="msad", version="2022.x", impl_id="msad-ssh", cls=MsadConnector)
    monkeypatch.setattr(msad_ops_ou, "msad_ou_move", _msad_ou_move)
    yield _MOVES
    _MOVES.clear()
    reset_dispatcher_caches()
    reset_handler_cache()
    clear_registry()


@pytest.mark.asyncio
async def test_a_standing_grant_covers_the_move(moves: list[str]) -> None:
    """The move is ``dangerous`` on a target that is not high risk: a standing grant covers it.

    The policy model covers by level only.
    """
    row = await _row(_MSAD, "msad.ou.move")
    assert (row.safety_level, row.changes_rights, row.requires_approval) == (
        "dangerous",
        True,
        False,
    )
    target, target_id = await _seed_target("msad", "msad-ssh")
    await _seed_grant(_MSAD, "msad.ou.move", target_id)

    answer = await call_operation(
        _caller(PrincipalKind.SERVICE),
        {
            "connector_id": _MSAD,
            "op_id": "msad.ou.move",
            "target": target,
            "params": {
                "identity": "OU=Web,DC=example,DC=test",
                "target_path": "OU=Apps,DC=example,DC=test",
            },
        },
    )

    assert answer["status"] == "ok", answer
    assert moves == ["OU=Web,DC=example,DC=test"]
    assert await _waiting_ops() == []
