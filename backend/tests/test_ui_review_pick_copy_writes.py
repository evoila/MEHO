# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The writes of the connector review drawer when a connector id has several copies.

* A console write that names no copy is refused when the id has more than
  one copy, at the moment of the write and before anything is stored. A
  platform admin opens the drawer of the only, install-wide copy; a tenant
  copy with the same group is imported; the click from the open form then
  answers ``409`` with the dialog that lists the copies, and both copies
  are unchanged. This holds for the confirm of a group, the confirm of the
  line "Operations in no group" and the edit of one operation.
* A platform admin with the Reader role in the tenant gets the dialog with
  the install-wide copy for such a refused confirm, and confirms that copy
  after the pick.
* The risk level and the approval setting are stored for the operation in
  the tenant, so they hold for the tenant copy and the install-wide copy
  alike. With both copies the drawer shows no control for them, and a
  request made by hand to change them is refused and stores nothing. With
  one copy the controls work. A copy under a former product name has a
  rule of its own: with a current tenant copy and such a copy, and no
  install-wide copy, the controls of the tenant copy work.

The copies are made by importing an API file through the importer. Only a
copy under a former product name is written as rows (``_seed_former_copy``):
the importer refuses a product name that does not match the connector id.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any

import pytest
from sqlalchemy import func, select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import OperationPolicyOverride
from tests.test_ui_connectors_registry_review import (
    _CONNECTOR_ID,
    _OP_ID,
    _TENANT_A,
    _bff_env,
    _seed_tenant,
)
from tests.test_ui_review_pick_copy import (
    _REVIEW,
    _import_copy,
    _Person,
    _picks,
    _seed_former_copy,
    _seed_two_copies,
    _state,
)

#: The autouse fixture of the drawer tests, used here too.
__all__ = ["_bff_env"]

_UNCHANGED = (None, None)


def _overrides() -> int:
    async def _do() -> int:
        async with get_sessionmaker()() as session:
            return int(
                (
                    await session.execute(select(func.count()).select_from(OperationPolicyOverride))
                ).scalar_one()
            )

    return asyncio.run(_do())


def _assert_refused_with_the_copies(response: Any) -> None:
    assert response.status_code == 409, response.text
    assert "data-review-pick-copy" in response.text
    assert "data-pick-copy-refused" in response.text
    assert response.headers["Meho-Review-Pick-Copy"] == "1"
    assert response.headers["HX-Retarget"] == "#connectors-modal-container"


def _open_the_only_install_copy(
    monkeypatch: pytest.MonkeyPatch, role: TenantRole = TenantRole.TENANT_ADMIN
) -> tuple[_Person, str, str]:
    """A platform admin with *role* in the tenant opens the drawer of the only copy.

    Then a tenant copy is imported.

    Returns the person, the group body and the "not confirmed" table, as the
    open drawer shows them.
    """
    _seed_tenant(_TENANT_A, "tenant-a")
    _import_copy(None)
    person = _Person(monkeypatch, role, platform_admin=True)
    drawer = person.get(_REVIEW)
    assert drawer.status_code == 200, drawer.text
    assert "?prefer=" not in drawer.text
    body = person.get(f"{_REVIEW}/groups/resources").text
    table = person.get(f"{_REVIEW}/waiting-groups").text
    _import_copy(_TENANT_A)
    return person, body, table


def test_a_group_confirm_that_names_no_copy_is_refused_after_a_second_copy_comes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    person, body, _table = _open_the_only_install_copy(monkeypatch)
    try:
        url = re.search(r'hx-post="([^"]+/confirm-attributes)"', body)
        assert url is not None, body
        response = person.post(url.group(1))
    finally:
        person.stop()

    _assert_refused_with_the_copies(response)
    assert _state(None) == _UNCHANGED
    assert _state(_TENANT_A) == _UNCHANGED


def test_a_line_confirm_that_names_no_copy_is_refused_after_a_second_copy_comes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    person, _body, table = _open_the_only_install_copy(monkeypatch)
    try:
        url = re.search(r'hx-post="([^"]+/confirm-groups)"', table)
        check = re.search(r'name="ungrouped"\s+value="([^"]+)"', table)
        assert url is not None and check is not None, table
        response = person.post(url.group(1), {"ungrouped": check.group(1)})
    finally:
        person.stop()

    _assert_refused_with_the_copies(response)
    assert _state(None) == _UNCHANGED
    assert _state(_TENANT_A) == _UNCHANGED


def test_an_operation_edit_that_names_no_copy_is_refused_after_a_second_copy_comes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    person, body, _table = _open_the_only_install_copy(monkeypatch)
    try:
        url = re.search(r'hx-patch="([^"]+/review/operation)"', body)
        assert url is not None, body
        response = person.client.patch(
            url.group(1),
            data={"op_id": _OP_ID, "requires_approval": "true"},
            headers=person.headers(),
        )
    finally:
        person.stop()

    _assert_refused_with_the_copies(response)
    assert _overrides() == 0


@pytest.mark.parametrize("picked_copy", ["builtin", "tenant"])
def test_a_platform_admin_reader_gets_both_copies_in_the_picker_of_a_group_confirm(
    monkeypatch: pytest.MonkeyPatch, picked_copy: str
) -> None:
    """A platform admin counts as an Admin of the tenant, so the dialog lists its copy too."""
    person, body, _table = _open_the_only_install_copy(monkeypatch, TenantRole.READ_ONLY)
    try:
        url = re.search(r'hx-post="([^"]+/confirm-attributes)"', body)
        assert url is not None, body
        refused = person.post(url.group(1))
        nothing_stored = (_state(None), _state(_TENANT_A))
        picked = person.post(f"{url.group(1)}?prefer={picked_copy}")
    finally:
        person.stop()

    _assert_refused_with_the_copies(refused)
    assert _picks(refused.text) == ["tenant", "builtin"]
    assert nothing_stored == (_UNCHANGED, _UNCHANGED)
    assert picked.status_code == 200, picked.text
    stored, other = (None, _TENANT_A) if picked_copy == "builtin" else (_TENANT_A, None)
    assert _state(stored)[0] is not None
    assert _state(other) == _UNCHANGED


@pytest.mark.parametrize("picked_copy", ["builtin", "tenant"])
def test_a_platform_admin_reader_gets_both_copies_in_the_picker_of_a_bulk_confirm(
    monkeypatch: pytest.MonkeyPatch, picked_copy: str
) -> None:
    person, _body, table = _open_the_only_install_copy(monkeypatch, TenantRole.READ_ONLY)
    try:
        url = re.search(r'hx-post="([^"]+/confirm-groups)"', table)
        check = re.search(r'name="ungrouped"\s+value="([^"]+)"', table)
        assert url is not None and check is not None, table
        refused = person.post(url.group(1), {"ungrouped": check.group(1)})
        nothing_stored = (_state(None), _state(_TENANT_A))
        picked_table = person.get(f"{_REVIEW}/waiting-groups?prefer={picked_copy}").text
        picked_check = re.search(r'name="ungrouped"\s+value="([^"]+)"', picked_table)
        assert picked_check is not None, picked_table
        picked = person.post(
            f"{url.group(1)}?prefer={picked_copy}", {"ungrouped": picked_check.group(1)}
        )
    finally:
        person.stop()

    _assert_refused_with_the_copies(refused)
    assert _picks(refused.text) == ["tenant", "builtin"]
    assert nothing_stored == (_UNCHANGED, _UNCHANGED)
    assert picked.status_code == 200, picked.text
    assert "Not confirmed" not in picked.text
    stored, other = (None, _TENANT_A) if picked_copy == "builtin" else (_TENANT_A, None)
    assert _state(stored)[1] is not None
    assert _state(other) == _UNCHANGED


def _policy_of(text: str) -> tuple[str, str]:
    """The risk level and approval the op row shows read-only: ``(safety, approval)``."""
    row = text[text.index(f'data-op-id="{_OP_ID}"') :]
    safety = re.search(r'data-current-safety="([a-z]+)"', row)
    approval = re.search(r'data-current-approval="(true|false)"', row)
    assert safety is not None and approval is not None, row
    return safety.group(1), approval.group(1)


def test_with_two_copies_the_drawer_offers_no_risk_or_approval_edit_and_refuses_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_two_copies()
    person = _Person(monkeypatch, TenantRole.TENANT_ADMIN, platform_admin=True)
    try:
        bodies = {
            copy: person.get(f"{_REVIEW}/groups/resources?prefer={copy}").text
            for copy in ("tenant", "builtin")
        }
        edits = [
            person.client.patch(
                f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation?prefer={copy}",
                data={"op_id": _OP_ID, **data},
                headers=person.headers(),
            )
            for copy in ("tenant", "builtin")
            for data in ({"requires_approval": "true"}, {"safety_level": "dangerous"})
        ]
        after = {
            copy: person.get(f"{_REVIEW}/groups/resources?prefer={copy}").text
            for copy in ("tenant", "builtin")
        }
    finally:
        person.stop()

    for text in bodies.values():
        assert "data-op-policy-every-copy" in text
        assert 'name="safety_level"' not in text
        assert 'name="requires_approval"' not in text
        assert 'name="is_enabled"' in text
    for edit in edits:
        assert edit.status_code == 400, edit.text
        assert "policy_holds_for_every_copy" in edit.text
    assert _overrides() == 0
    assert {copy: _policy_of(text) for copy, text in after.items()} == {
        "tenant": ("safe", "false"),
        "builtin": ("safe", "false"),
    }


def test_with_one_copy_the_risk_and_approval_controls_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import_copy(_TENANT_A)
    person = _Person(monkeypatch, TenantRole.TENANT_ADMIN)
    try:
        body = person.get(f"{_REVIEW}/groups/resources").text
        edit = person.client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation",
            data={"op_id": _OP_ID, "requires_approval": "true"},
            headers=person.headers(),
        )
    finally:
        person.stop()

    assert "data-op-policy-every-copy" not in body
    assert 'name="safety_level"' in body
    assert 'name="requires_approval"' in body
    assert edit.status_code == 200, edit.text
    assert 'data-control="requires_approval"' in edit.text
    assert 'data-current="true"' in edit.text
    assert _overrides() == 1


def test_a_former_copy_does_not_block_the_risk_and_approval_edit_of_the_tenant_copy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import_copy(_TENANT_A)
    _seed_former_copy()
    person = _Person(monkeypatch, TenantRole.TENANT_ADMIN)
    try:
        pick = person.get(_REVIEW)
        body = person.get(f"{_REVIEW}/groups/resources?prefer=tenant").text
        edit = person.client.patch(
            f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation?prefer=tenant",
            data={"op_id": _OP_ID, "requires_approval": "true"},
            headers=person.headers(),
        )
    finally:
        person.stop()

    assert pick.status_code == 409, pick.text
    assert _picks(pick.text) == ["tenant", "legacy"]
    assert "data-op-policy-every-copy" not in body
    assert 'name="safety_level"' in body
    assert 'name="requires_approval"' in body
    assert edit.status_code == 200, edit.text
    assert "data-op-policy-every-copy" not in edit.text
    assert 'data-control="requires_approval"' in edit.text
    assert 'data-current="true"' in edit.text
    assert _overrides() == 1
