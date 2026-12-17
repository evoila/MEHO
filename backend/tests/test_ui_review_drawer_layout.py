# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The layout of the connector review drawer (B-016).

* A group of the "not confirmed" table that cannot be confirmed in one step
  shows a short badge, with the full reason as its tooltip; one banner above
  the table says once what the badge means.
* With no row to tick, the table shows no confirm button at all.
* The group's own "Confirm as suggested" is turned off, with the same reason,
  when MEHO would refuse it -- so the table and the group never disagree.
* The group body splits its count into imported and typed operations; the
  drawer header names the operations in no group apart.
* The "holds for every copy" sentence shows once per group, not per row.
* "enabled" / "disabled" is a switch a screen reader reads as on or off; the
  custom description field opens on demand.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from sqlalchemy import select, update

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from tests.test_ui_connectors_registry_review import (
    _OP_ID,
    _TENANT_A,
    _THREE_GROUPS,
    _bff_env,
    _forget_import_decision,
    _get_review,
    _seed_connector,
    _seed_tenant,
    _set_owner_package,
    _waiting_table,
)

#: The autouse fixture of the drawer tests, used here too.
__all__ = ["_bff_env"]

_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_NODES_OP = "GET:/api/v1/nodes/item"
_NEW_IMPORT_REASON = (
    "Needs a new import of the API file, or your own answers: "
    "MEHO does not know whether 1 operation delete."
)


def _admin(path: str) -> Any:
    return _get_review(path, role=TenantRole.TENANT_ADMIN, platform_admin=None)


def _flat(text: str) -> str:
    return " ".join(text.split())


def _row(table: str, group_key: str) -> str:
    return _flat(table).partition(f'data-waiting-group="{group_key}"')[2].partition("</tr>")[0]


def _set_rows(op_ids: tuple[str, ...], **values: Any) -> None:
    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(EndpointDescriptor)
                .where(EndpointDescriptor.op_id.in_(op_ids))
                .values(**values)
            )

    asyncio.run(_do())


def test_a_blocked_group_shows_a_short_badge_and_one_banner() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    _forget_import_decision(_NODES_OP)

    table = _flat(_waiting_table().text)
    row = _row(table, "nodes")

    assert "1 needs a new import" in row
    assert f'title="{_NEW_IMPORT_REASON}"' in row
    assert table.count("data-bulk-unconfirmable") == 1
    assert table.count("data-bulk-why-new-import") == 1
    assert "data-bulk-why-missing-package" not in table
    assert "data-not-confirmable" not in _row(table, "resources")
    assert "data-bulk-confirm-button" in table


def test_a_group_of_a_missing_package_names_that_reason_in_the_badge_and_banner() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        groups=_THREE_GROUPS,
        op_ids=(_OP_ID, "GET:/api/v1/resource/hidden"),
    )
    _set_owner_package("GET:/api/v1/resource/hidden", "meho-connector-not-installed")

    table = _flat(_waiting_table().text)

    assert "1 from a missing package" in _row(table, "resources")
    assert "data-bulk-why-missing-package" in table
    assert "data-bulk-why-new-import" not in table


def test_no_confirm_button_when_no_row_can_be_ticked() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    _set_rows((_OP_ID, "GET:/api/v1/clusters/item", _NODES_OP), deletes_at_import=None)

    table = _flat(_waiting_table().text)

    assert "3 groups cannot be confirmed in one step" in table
    assert 'name="group"' not in table
    assert "data-bulk-confirm-button" not in table
    assert "Confirm 0 groups" not in table


def test_the_group_button_is_off_with_the_same_reason_as_the_table() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    _forget_import_decision(_NODES_OP)

    blocked = _flat(_admin("/groups/nodes").text)
    open_ = _flat(_admin("/groups/resources").text)

    assert 'data-action="confirm-attributes-blocked"' in blocked
    assert 'data-action="confirm-attributes"' not in blocked
    assert (
        "hx-post" not in blocked.partition("confirm-attributes-blocked")[0].rpartition("<button")[2]
    )
    assert _NEW_IMPORT_REASON in blocked
    assert 'data-action="confirm-attributes"' in open_
    assert "confirm-attributes-blocked" not in open_


def test_the_group_button_is_off_for_a_missing_package() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        groups=_THREE_GROUPS,
        op_ids=(_OP_ID, "GET:/api/v1/resource/hidden"),
    )
    _forget_import_decision(_OP_ID)
    _set_owner_package("GET:/api/v1/resource/hidden", "meho-connector-not-installed")

    body = _flat(_admin("/groups/resources").text)

    assert "confirm-attributes-blocked" in body
    assert "belongs to a connector package that is not installed" in body
    assert "your own answers" not in body


def test_a_reader_sees_no_confirm_button_on_a_blocked_group() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    _forget_import_decision(_NODES_OP)

    body = _get_review("/groups/nodes", role=TenantRole.READ_ONLY, platform_admin=None).text

    assert "confirm-attributes" not in body


def test_another_tenants_blocked_rows_do_not_turn_off_this_tenants_button() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _seed_connector(tenant_id=_TENANT_A, groups=_THREE_GROUPS)
    _seed_connector(tenant_id=_TENANT_B, groups=_THREE_GROUPS)

    async def _forget_for_b() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(EndpointDescriptor)
                .where(EndpointDescriptor.tenant_id == _TENANT_B)
                .values(deletes_at_import=None)
            )

    asyncio.run(_forget_for_b())

    body = _flat(_admin("/groups/nodes").text)
    table = _flat(_waiting_table().text)

    assert 'data-action="confirm-attributes"' in body
    assert "confirm-attributes-blocked" not in body
    assert "data-bulk-unconfirmable" not in table


def test_the_group_body_splits_imported_and_typed_operations() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        op_ids=(_OP_ID, "GET:/api/v1/resource/typed"),
    )
    _set_rows(("GET:/api/v1/resource/typed",), source_kind="typed")

    mixed = _flat(_admin("/groups/resources").text)
    imported_only = _flat(_admin("/groups/clusters").text)

    assert "2 operations: 1 imported + 1 typed." in mixed
    assert "1 operation, all imported." in imported_only


def test_the_drawer_header_names_the_operations_in_no_group() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, op_ids=(_OP_ID, "GET:/api/v1/loose"))
    _set_rows(("GET:/api/v1/loose",), group_id=None)

    drawer = _flat(_admin("").text)

    assert "w-11/12 max-w-6xl" in drawer
    assert "2 operations in 2 groups" in drawer
    assert "1 more in no group" in drawer


def test_the_drawer_header_has_no_no_group_count_when_there_is_none() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    assert "data-ungrouped-op-count" not in _admin("").text


def test_the_enabled_control_is_a_switch_and_the_description_opens_on_demand() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(
        tenant_id=_TENANT_A,
        op_ids=(_OP_ID, "GET:/api/v1/resource/noted"),
        enabled=True,
    )
    _set_rows(("GET:/api/v1/resource/noted",), custom_description="Lists the resources.")

    body = _flat(_admin("/groups/resources").text)
    plain = body.partition(f'data-op-id="{_OP_ID}"')[2].partition("</li>")[0]
    noted = body.partition('data-op-id="GET:/api/v1/resource/noted"')[2].partition("</li>")[0]

    assert 'role="switch" aria-checked="true"' in plain
    assert "Add description" in plain
    assert "data-op-custom-description" not in plain
    assert "Edit description" in noted
    assert "data-has-custom-description" in noted
    assert "Lists the resources." in noted


def test_a_disabled_operation_reads_as_a_switch_that_is_off() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A, enabled=False)

    body = _flat(_admin("/groups/resources").text)

    assert 'role="switch" aria-checked="false"' in body
    assert "toggle toggle-xs" in body


def test_an_empty_group_shows_no_count_split() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_connector(tenant_id=_TENANT_A)

    async def _empty_resources() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = (
                await session.execute(
                    select(EndpointDescriptor).where(EndpointDescriptor.op_id == _OP_ID)
                )
            ).scalar_one()
            await session.delete(row)

    asyncio.run(_empty_resources())

    response = _admin("/groups/resources")

    assert response.status_code == 200, response.text
    assert "data-group-op-split" not in response.text
    assert "data-group-empty" in response.text
