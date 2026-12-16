# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The switches of the review drawer next to the per-op edit.

* An Admin of the tenant switches one operation of an install-wide
  connector off and on for the tenant, and back to the install default;
  the same for a whole group, and for an operation in no group. Another
  tenant's setting stays as it was.
* A person switches one imported operation in no group on and off; the row
  shows the new state and the warnings of the edit. The answer is the whole
  "not confirmed" table with the list open: the line has its new count and
  check value, and its tick box is not ticked. A confirm with the new value
  works, and a confirm with an old value stores nothing, also when an
  import added an operation in between.
* After every operation in no group is confirmed, the drawer still opens
  their list, and a person switches one of them.
* Every switch works on the picked copy. A switch that names no copy of an
  id with two copies stores nothing and answers with the dialog "Pick a
  copy". A switch of a row that is not as the page showed it (an import
  moved the operation into a group, or the list leaves the operation out)
  is refused, and stores no setting and no audit row.
* No address holds an op id: every control of one operation sends it as
  the form field ``op_id``. So an op id with a ``?``, a ``./``, a ``//`` or
  a ``%2F`` in it reaches that operation and the picked copy, and a click
  on one row changes no other operation.
* The tenant switches do not show on an install-wide copy while the tenant
  holds its own copy; a hand-made request stays refused.
* The tenant switches, the REST routes of the tenant settings and a call
  find one connector for one id. A setting the drawer stored is read back
  over REST and obeyed by a call. For an id that no call reaches, the
  drawer shows no tenant switch, and the drawer and the REST routes find
  no connector. An id that two stored connectors have is refused by both,
  and the answer names each connector.
* The audit row of the request of each control of one operation names the
  connector and the op id, for a stored edit and for a refused one.
* A tenant switch of one operation sends the install default and the tenant
  setting its row showed. When the stored state is another one, nothing is
  stored, and the row comes back with the stored state and one line that
  says so. A switch without the two values is refused.
* A tenant whose own copy has a group and no operation gets no tenant
  switch in the drawer. A call runs the install-wide operation for that
  tenant, so the REST route turns it off.
* A switch on a row of a group keeps the suggestion of the row.
* A person who may not write sees no switch, and a hand-made request from
  that person is refused and stores nothing.
* Each write leaves the audit row of the write it calls.

The operations are made by importing a small API file through the importer
(:func:`_import`), as in the tests of the copy picker.
"""

from __future__ import annotations

import asyncio
import html
import json
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, tuple_, update
from sqlalchemy import inspect as sa_inspect

from meho_backplane.api.v1.connector_tenant_settings import router as tenant_settings_router
from meho_backplane.audit import AuditMiddleware
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import (
    AuditLog,
    EndpointDescriptor,
    OperationGroup,
    OperationPolicyOverride,
    TenantOperationSetting,
)
from meho_backplane.middleware import RequestContextMiddleware
from meho_backplane.operations._lookup import lookup_descriptor, parse_connector_id
from meho_backplane.operations.ingest._internals import OP_EDIT_OP
from meho_backplane.operations.ingest.api_schemas import SpecSource
from meho_backplane.operations.ingest.parser import parse_connector_id as read_as_the_drawer
from meho_backplane.operations.ingest.pipeline import IngestionPipelineService
from meho_backplane.operations.ingest.service import ReviewService
from meho_backplane.operations.ingest.ungrouped_confirm import OP_CONFIRM_UNGROUPED_ATTRIBUTES
from meho_backplane.operations.tenant_operation_settings import OP_TENANT_OPERATION_SETTING
from meho_backplane.ui.auth import UISessionMiddleware
from meho_backplane.ui.auth import build_router as build_ui_auth_router
from meho_backplane.ui.csrf import CSRFMiddleware
from meho_backplane.ui.routes import build_router as build_ui_router
from tests import test_ui_connectors_registry_review as registry_review_tests
from tests._oidc_jwt_helpers import (
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests.test_tenant_operation_settings import (
    connector_pairs,
    expected_answer,
    id_text,
    stored_triple,
)
from tests.test_ui_connectors_registry_review import (
    _CONNECTOR_ID,
    _IMPL_ID,
    _OP_ID,
    _PRODUCT,
    _TENANT_A,
    _VERSION,
    _bff_env,
    _client_with_role,
    _edit_headers,
    _seed_tenant,
)
from tests.test_ui_review_pick_copy import _NO_GROUP_OP, _SPEC, _Person

#: The autouse fixture of the drawer tests, used here too.
__all__ = ["_bff_env"]

_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_REVIEW = f"/ui/connectors/registry/{_CONNECTOR_ID}/review"


#: The address of each control of one operation. The op id travels in the form.
_SETTING = f"{_REVIEW}/tenant-setting/operation"
_GROUP_SETTING = f"{_REVIEW}/tenant-setting/groups/resources"
_SWITCH = f"{_REVIEW}/ungrouped/operation"
_EDIT = f"/ui/connectors/registry/{_CONNECTOR_ID}/review/operation"

#: The op id of a row, as each of its controls sends it.
_GROUPED = {"op_id": _OP_ID}
_LOOSE = {"op_id": _NO_GROUP_OP}

#: What the tenant switch of a row sends next to ``enabled``: where the page showed the row.
_IN_GROUP = {"group": "resources"}
_IN_NO_GROUP = {"row": "ungrouped"}


def _shown(*, default: bool = False, tenant: str = "default") -> dict[str, str]:
    """The stored state a row showed, as its tenant switch sends it with ``enabled``."""
    return {"shown_default": "on" if default else "off", "shown_setting": tenant}


#: What a row shows after an import: the install default is off, the tenant has no setting.
_AS_IMPORTED = _shown()

#: One more operation that a later import of the API file adds, in no group.
_MORE_OP = "GET:/api/v1/loose/more"
_MORE_SPEC = (
    _SPEC
    + """  /api/v1/loose/more:
    get:
      operationId: listMore
      summary: List more loose items
      responses: {"200": {description: More loose items.}}
"""
)

#: Two operations whose op id has a ``?`` in it, next to the two without.
_QUERY_GROUPED = f"{_OP_ID}?action=start"
_QUERY_LOOSE = f"{_NO_GROUP_OP}?action=start"
_QUERY_SPEC = (
    _SPEC
    + """  /api/v1/resource?action=start:
    get:
      operationId: startResources
      summary: Start the resources
      responses: {"200": {description: Started.}}
  /api/v1/loose/list?action=start:
    get:
      operationId: startLoose
      summary: Start the loose items
      responses: {"200": {description: Started.}}
"""
)
_QUERY_ASSIGN = {_QUERY_GROUPED: "resources", _QUERY_LOOSE: "none"}

#: A connector whose version has a hyphen in it, as a date-based version has.
_DATED = ("acme", "2026-04", "acme-robot")
_DATED_ID = "acme-robot-2026-04"

_GROUP = {
    "group_key": "resources",
    "name": "Resources",
    "when_to_use": (
        "Use when the operator lists the resources of the service. "
        "Covers every read of the resource list."
    ),
}


class _GroupingModel:
    """The grouping model of an import: the group, then the assignment, then no new group.

    A new import of a connector that has the group asks for the assignment
    first (*regroup*).
    """

    def __init__(self, assign: dict[str, str], *, regroup: bool) -> None:
        self._answers = [json.dumps(assign)]
        if not regroup:
            self._answers.insert(0, json.dumps([_GROUP]))

    async def generate_json(
        self, *, system_prompt: str, user_prompt: str, max_output_tokens: int
    ) -> str:
        return self._answers.pop(0) if self._answers else "[]"


def _import(
    tenant_id: uuid.UUID | None,
    *,
    connector: tuple[str, str, str] = (_PRODUCT, _VERSION, _IMPL_ID),
    loose_in_group: bool = False,
    spec: str = _SPEC,
    more: dict[str, str] | None = None,
    again: bool = False,
) -> None:
    """Import the API file as the tenant's copy, or as the install-wide copy for ``None``.

    The grouping puts ``_OP_ID`` into the group ``resources``, and
    ``_NO_GROUP_OP`` into no group, or into the group with *loose_in_group*:
    a new import of a copy that has the group. *spec* is the API file and
    *more* the place of each operation it adds. *again* is a new import of
    a copy that has the group.
    """
    importer = Operator(
        sub="importer",
        name="Importing Admin",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id or _TENANT_A,
        tenant_role=TenantRole.TENANT_ADMIN,
        platform_admin=tenant_id is None,
    )
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.25] * 384
    embedding.encode.side_effect = lambda *a, **k: [
        [0.25] * 384 for _ in (a[0] if a else next(iter(k.values())))
    ]
    embedding.dimension = 384
    assign = {_OP_ID: "resources", _NO_GROUP_OP: "resources" if loose_in_group else "none"}
    assign.update(more or {})
    product, version, impl_id = connector

    async def _do() -> None:
        model = _GroupingModel(assign, regroup=loose_in_group or again)
        await IngestionPipelineService(
            importer,
            sessionmaker=get_sessionmaker(),
            embedding_service=embedding,
            llm_client_factory=lambda: model,
        ).ingest(
            product=product,
            version=version,
            impl_id=impl_id,
            specs=[
                SpecSource(
                    uri="harbor.yaml",
                    content=spec.replace(f'version: "{_VERSION}"', f'version: "{version}"'),
                )
            ],
            tenant_id=tenant_id,
        )

    asyncio.run(_do())


def _install_import(connector: tuple[str, str, str] = (_PRODUCT, _VERSION, _IMPL_ID)) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")
    _import(None, connector=connector)


def _settings(tenant_id: uuid.UUID) -> dict[str, bool]:
    """The stored tenant settings of *tenant_id*: ``{op_id: enabled}``."""

    async def _do() -> dict[str, bool]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(TenantOperationSetting.op_id, TenantOperationSetting.enabled).where(
                    TenantOperationSetting.tenant_id == tenant_id
                )
            )
            return dict(rows.tuples().all())

    return asyncio.run(_do())


def _audit(op_id: str) -> list[dict[str, Any]]:
    """The payloads of the audit rows of *op_id*, oldest first."""

    async def _do() -> list[dict[str, Any]]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(AuditLog).where(AuditLog.path == op_id).order_by(AuditLog.occurred_at)
            )
            return [dict(row.payload or {}) for row in rows.scalars()]

    return asyncio.run(_do())


def _enabled(tenant_id: uuid.UUID | None, op_id: str = _NO_GROUP_OP) -> bool:
    async def _do() -> bool:
        clause = (
            EndpointDescriptor.tenant_id.is_(None)
            if tenant_id is None
            else EndpointDescriptor.tenant_id == tenant_id
        )
        async with get_sessionmaker()() as session:
            value = (
                await session.execute(
                    select(EndpointDescriptor.is_enabled).where(
                        clause, EndpointDescriptor.op_id == op_id
                    )
                )
            ).scalar_one()
            return bool(value)

    return asyncio.run(_do())


def _person(
    monkeypatch: pytest.MonkeyPatch,
    role: TenantRole = TenantRole.TENANT_ADMIN,
    *,
    platform_admin: bool | None = None,
) -> _Person:
    return _Person(monkeypatch, role, platform_admin=platform_admin)


def _send(person: _Person, method: str, url: str, data: dict[str, str]) -> Any:
    return person.client.request(method, url, data=data, headers=person.headers())


def _hx(text: str, verb: str, path: str) -> str:
    """The URL of the ``hx-<verb>`` attribute that starts with *path*, as the page has it."""
    found = re.search(rf'hx-{verb}="({re.escape(path)}[^"]*)"', text)
    assert found is not None, text
    return found.group(1)


def _check(text: str) -> str:
    found = re.search(r'name="ungrouped"\s+value="([^"]+)"', text)
    assert found is not None, text
    return found.group(1)


# ---------------------------------------------------------------------------
# A tenant's own setting for one operation and for a group
# ---------------------------------------------------------------------------


def test_admin_switches_an_operation_on_and_off_for_the_tenant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    client_b, mock_b, csrf_b = _client_with_role(
        tenant_id=_TENANT_B, operator_sub="admin-b", role=TenantRole.TENANT_ADMIN
    )
    try:
        set_b = client_b.put(
            _SETTING,
            data={**_GROUPED, "enabled": "on", **_IN_GROUP, **_AS_IMPORTED},
            headers=_edit_headers(csrf_b),
        )
    finally:
        mock_b.stop()
    assert set_b.status_code == 200, set_b.text
    person = _person(monkeypatch)
    try:
        on = _send(
            person, "PUT", _SETTING, {**_GROUPED, "enabled": "on", **_IN_GROUP, **_AS_IMPORTED}
        )
        off = _send(
            person,
            "PUT",
            _SETTING,
            {**_GROUPED, "enabled": "off", **_IN_GROUP, **_shown(tenant="on")},
        )
    finally:
        person.stop()

    assert on.status_code == 200, on.text
    assert f'data-op-id="{_OP_ID}"' in on.text
    assert 'data-op-tenant-setting="on"' in on.text
    assert off.status_code == 200, off.text
    assert 'data-op-tenant-setting="off"' in off.text
    assert "This tenant: off." in off.text
    assert _settings(_TENANT_A) == {_OP_ID: False}
    assert _settings(_TENANT_B) == {_OP_ID: True}
    audit = [
        r for r in _audit(OP_TENANT_OPERATION_SETTING) if r["target_tenant_id"] == str(_TENANT_A)
    ]
    assert [row["tenant_enabled"] for row in audit] == [True, False]
    assert {row["op_id"] for row in audit} == {_OP_ID}


def test_use_the_install_default_removes_the_tenant_setting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    person = _person(monkeypatch)
    try:
        _send(person, "PUT", _SETTING, {**_GROUPED, "enabled": "on", **_IN_GROUP, **_AS_IMPORTED})
        back = _send(
            person,
            "PUT",
            _SETTING,
            {**_GROUPED, "enabled": "default", **_IN_GROUP, **_shown(tenant="on")},
        )
    finally:
        person.stop()

    assert back.status_code == 200, back.text
    assert 'data-op-tenant-setting="default"' in back.text
    assert "Install default: off." in back.text
    assert "This tenant: uses the install default." in back.text
    assert _settings(_TENANT_A) == {}
    assert [row["tenant_enabled"] for row in _audit(OP_TENANT_OPERATION_SETTING)] == [True, None]


def test_the_row_shows_three_switches_and_asks_before_it_turns_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    person = _person(monkeypatch)
    try:
        body = person.get(f"{_REVIEW}/groups/resources").text
    finally:
        person.stop()

    row = body[body.index(f'data-op-id="{_OP_ID}"') :]
    assert "data-op-tenant-controls" in row
    assert row.count('data-control="tenant_setting"') == 3
    assert row.count('name="group" value="resources"') == 3
    # The install default is off, so "on" asks first; "default" keeps it off.
    assert row.count(f'hx-confirm="Enable {_OP_ID} for dispatch in this tenant?') == 1
    assert 'data-value="default"' in row


def test_admin_switches_a_group_on_off_and_back_to_the_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    person = _person(monkeypatch)
    try:
        on = _send(person, "PUT", _GROUP_SETTING, {"enabled": "on"})
        on_settings = _settings(_TENANT_A)
        off = _send(person, "PUT", _GROUP_SETTING, {"enabled": "off"})
        off_settings = _settings(_TENANT_A)
        back = _send(person, "PUT", _GROUP_SETTING, {"enabled": "default"})
        group_body = person.get(f"{_REVIEW}/groups/resources").text
    finally:
        person.stop()

    assert on.status_code == 200, on.text
    assert 'data-op-tenant-setting="on"' in on.text
    assert 'data-group-tenant-controls="resources"' in on.text
    assert on_settings == {_OP_ID: True}
    assert 'data-op-tenant-setting="off"' in off.text
    assert off_settings == {_OP_ID: False}
    assert 'data-op-tenant-setting="default"' in back.text
    assert _settings(_TENANT_A) == {}
    assert _settings(_TENANT_B) == {}
    controls = group_body[group_body.index("data-group-tenant-controls") :]
    controls = controls[: controls.index("data-group-tenant-setting-result")]
    assert controls.count('data-control="group_tenant_setting"') == 3
    assert controls.count("hx-confirm=") == 2
    audit = _audit(OP_TENANT_OPERATION_SETTING)
    assert [row["tenant_enabled"] for row in audit] == [True, False, None]
    assert {row["group_key"] for row in audit} == {"resources"}


def test_an_operator_sees_no_switch_and_a_hand_made_request_stores_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    person = _person(monkeypatch, TenantRole.OPERATOR)
    try:
        body = person.get(f"{_REVIEW}/groups/resources")
        listed = person.get(f"{_REVIEW}/ungrouped")
        refused = [
            _send(
                person, "PUT", _SETTING, {**_GROUPED, "enabled": "on", **_IN_GROUP, **_AS_IMPORTED}
            ),
            _send(person, "PUT", _GROUP_SETTING, {"enabled": "on"}),
            _send(
                person, "PUT", _SETTING, {**_LOOSE, "enabled": "on", **_IN_NO_GROUP, **_AS_IMPORTED}
            ),
            _send(person, "PATCH", _SWITCH, {**_LOOSE, "is_enabled": "true"}),
        ]
    finally:
        person.stop()

    assert body.status_code == 200, body.text
    assert "data-op-tenant-controls" not in body.text
    assert "data-group-tenant-controls" not in body.text
    assert listed.status_code == 200, listed.text
    assert "data-op-tenant-controls" not in listed.text
    assert 'data-control="ungrouped_is_enabled"' not in listed.text
    assert [response.status_code for response in refused] == [403] * 4
    assert _settings(_TENANT_A) == {}
    assert not _enabled(None)
    assert _audit(OP_TENANT_OPERATION_SETTING) == []
    assert _audit(OP_EDIT_OP) == []


def test_a_tenant_import_has_no_tenant_switch_and_a_hand_made_one_stores_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(_TENANT_A)
    person = _person(monkeypatch)
    try:
        body = person.get(f"{_REVIEW}/groups/resources").text
        listed = person.get(f"{_REVIEW}/ungrouped").text
        refused_op = _send(
            person, "PUT", _SETTING, {**_GROUPED, "enabled": "off", **_IN_GROUP, **_AS_IMPORTED}
        )
        refused_group = _send(person, "PUT", _GROUP_SETTING, {"enabled": "off"})
    finally:
        person.stop()

    assert "data-op-tenant-controls" not in body
    assert "data-group-tenant-controls" not in body
    assert "data-op-tenant-controls" not in listed
    assert refused_op.status_code == 400
    assert "Edit rejected" in refused_op.text
    assert "its own copy" in refused_op.text
    assert refused_group.headers["HX-Retarget"] == "next [data-group-tenant-setting-result]"
    assert "Not switched" in refused_group.text
    assert _audit(OP_TENANT_OPERATION_SETTING) == []


@pytest.mark.parametrize(
    ("method", "url", "data"),
    [
        ("PUT", _SETTING, {**_GROUPED, "enabled": "true", **_IN_GROUP, **_AS_IMPORTED}),
        ("PUT", _SETTING, {**_GROUPED, "enabled": "", **_IN_GROUP, **_AS_IMPORTED}),
        ("PUT", _SETTING, {**_GROUPED, "enabled": "on", **_AS_IMPORTED}),
        (
            "PUT",
            _SETTING,
            {**_GROUPED, "enabled": "on", **_IN_GROUP, **_IN_NO_GROUP, **_AS_IMPORTED},
        ),
        ("PUT", _SETTING, {**_LOOSE, "enabled": "on", "row": "group", **_AS_IMPORTED}),
        ("PATCH", _SWITCH, {**_LOOSE, "is_enabled": "on"}),
        ("PATCH", _SWITCH, {**_LOOSE, "is_enabled": ""}),
        ("PUT", _SETTING, {"enabled": "on", **_IN_GROUP, **_AS_IMPORTED}),
        ("PATCH", _SWITCH, {"is_enabled": "true"}),
        ("PATCH", _EDIT, {"is_enabled": "true"}),
    ],
)
def test_a_switch_with_another_value_is_refused(
    monkeypatch: pytest.MonkeyPatch, method: str, url: str, data: dict[str, str]
) -> None:
    _install_import()
    person = _person(monkeypatch, platform_admin=True)
    try:
        refused = _send(person, method, url, data)
    finally:
        person.stop()

    assert refused.status_code == 422
    assert _settings(_TENANT_A) == {}
    assert not _enabled(None)
    assert _audit(OP_TENANT_OPERATION_SETTING) == []


# ---------------------------------------------------------------------------
# A tenant's own setting for an operation in no group
# ---------------------------------------------------------------------------


def test_a_tenant_admin_sets_and_clears_the_tenant_setting_of_an_operation_in_no_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    person = _person(monkeypatch)
    try:
        listed = person.get(f"{_REVIEW}/ungrouped").text
        url = _hx(listed, "put", _SETTING)
        on = _send(person, "PUT", url, {**_LOOSE, "enabled": "on", **_IN_NO_GROUP, **_AS_IMPORTED})
        on_settings = _settings(_TENANT_A)
        off = _send(
            person, "PUT", url, {**_LOOSE, "enabled": "off", **_IN_NO_GROUP, **_shown(tenant="on")}
        )
        off_settings = _settings(_TENANT_A)
        back = _send(
            person,
            "PUT",
            url,
            {**_LOOSE, "enabled": "default", **_IN_NO_GROUP, **_shown(tenant="off")},
        )
    finally:
        person.stop()

    # A tenant Admin may not switch the install-wide row, but sets the tenant's own choice.
    assert 'data-control="ungrouped_is_enabled"' not in listed
    assert listed.count('data-control="tenant_setting"') == 3
    assert 'hx-params="op_id,enabled,row,shown_default,shown_setting"' in listed
    for response, state in ((on, "on"), (off, "off"), (back, "default")):
        assert response.status_code == 200, response.text
        assert f'data-op-tenant-setting="{state}"' in response.text
        assert 'data-ungrouped-op-switch="off"' in response.text
    assert on_settings == {_NO_GROUP_OP: True}
    assert off_settings == {_NO_GROUP_OP: False}
    assert _settings(_TENANT_A) == {}
    assert _settings(_TENANT_B) == {}
    assert not _enabled(None)
    audit = _audit(OP_TENANT_OPERATION_SETTING)
    assert [row["tenant_enabled"] for row in audit] == [True, False, None]
    assert {row["op_id"] for row in audit} == {_NO_GROUP_OP}


# ---------------------------------------------------------------------------
# One operation in no group: the install switch
# ---------------------------------------------------------------------------


def test_admin_switches_an_operation_in_no_group_on_and_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(_TENANT_A)
    person = _person(monkeypatch)
    try:
        listed = person.get(f"{_REVIEW}/ungrouped").text
        url = _hx(listed, "patch", _SWITCH)
        on = _send(person, "PATCH", url, {**_LOOSE, "is_enabled": "true"})
        on_state = _enabled(_TENANT_A)
        off = _send(person, "PATCH", url, {**_LOOSE, "is_enabled": "false"})
    finally:
        person.stop()

    assert 'hx-params="op_id,is_enabled"' in listed
    assert 'hx-target="closest [data-bulk-confirm-section]"' in listed
    assert f'hx-confirm="Enable {_NO_GROUP_OP} for dispatch?' in listed
    assert on.status_code == 200, on.text
    assert 'data-ungrouped-op-switch="on"' in on.text
    assert on_state
    assert off.status_code == 200, off.text
    assert 'data-ungrouped-op-switch="off"' in off.text
    assert not _enabled(_TENANT_A)
    audit = [row for row in _audit(OP_EDIT_OP) if row.get("op_id") == _NO_GROUP_OP]
    assert [row["is_enabled_set_to"] for row in audit] == [True, False]


def test_the_switch_in_no_group_shows_the_warnings_of_the_edit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(_TENANT_A, connector=_DATED)
    base = f"/ui/connectors/registry/{_DATED_ID}"
    person = _person(monkeypatch)
    try:
        on = _send(
            person, "PATCH", f"{base}/review/ungrouped/operation", {**_LOOSE, "is_enabled": "true"}
        )
        grouped = _send(
            person, "PATCH", f"{base}/review/operation", {**_GROUPED, "is_enabled": "true"}
        )
    finally:
        person.stop()

    assert on.status_code == 200, on.text
    assert grouped.status_code == 200, grouped.text
    warnings = re.findall(r'data-op-warning="([a-z_]+)"', grouped.text)
    assert warnings, grouped.text
    assert re.findall(r'data-op-warning="([a-z_]+)"', on.text) == warnings
    assert 'data-ungrouped-op-switch="on"' in on.text


def test_an_install_import_in_no_group_needs_a_platform_admin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    admin = _person(monkeypatch)
    try:
        refused = _send(admin, "PATCH", _SWITCH, {**_LOOSE, "is_enabled": "true"})
    finally:
        admin.stop()
    platform = _person(monkeypatch, platform_admin=True)
    try:
        listed = platform.get(f"{_REVIEW}/ungrouped").text
        stored = _send(
            platform, "PATCH", _hx(listed, "patch", _SWITCH), {**_LOOSE, "is_enabled": "true"}
        )
    finally:
        platform.stop()

    assert refused.status_code == 403
    assert stored.status_code == 200, stored.text
    assert 'data-ungrouped-op-switch="on"' in stored.text
    assert _enabled(None)
    assert len(_audit(OP_EDIT_OP)) == 1


@pytest.mark.parametrize("role", [TenantRole.READ_ONLY, TenantRole.OPERATOR])
def test_a_platform_admin_below_admin_gets_both_switches_of_a_row_in_no_group(
    monkeypatch: pytest.MonkeyPatch, role: TenantRole
) -> None:
    """A platform admin counts as an Admin of the tenant, whatever their role group is."""
    _install_import()
    person = _person(monkeypatch, role, platform_admin=True)
    try:
        listed = person.get(f"{_REVIEW}/ungrouped").text
        setting = _send(
            person,
            "PUT",
            _hx(listed, "put", _SETTING),
            {**_LOOSE, "enabled": "on", **_IN_NO_GROUP, **_AS_IMPORTED},
        )
        switched = _send(
            person, "PATCH", _hx(listed, "patch", _SWITCH), {**_LOOSE, "is_enabled": "true"}
        )
    finally:
        person.stop()

    assert 'data-control="ungrouped_is_enabled"' in listed
    assert listed.count('data-control="tenant_setting"') == 3
    assert setting.status_code == 200, setting.text
    assert _settings(_TENANT_A) == {_NO_GROUP_OP: True}
    assert switched.status_code == 200, switched.text
    assert _enabled(None)


def test_a_switch_answers_with_the_table_and_a_line_that_is_not_ticked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(_TENANT_A)
    person = _person(monkeypatch)
    try:
        table = person.get(f"{_REVIEW}/waiting-groups").text
        old = _check(table)
        switched = _send(person, "PATCH", _SWITCH, {**_LOOSE, "is_enabled": "true"})
        new = _check(switched.text)
        confirmed = person.post(f"{_REVIEW}/confirm-groups", {"ungrouped": new})
    finally:
        person.stop()

    assert switched.status_code == 200, switched.text
    assert "data-bulk-confirm-section" in switched.text
    line = switched.text[switched.text.index("data-waiting-ungrouped") :]
    # The list is open and in the page, so it does not load again.
    assert re.search(r"<details\s+data-ungrouped-details\s+open\s*>", line), line
    assert f'data-ungrouped-op="{_NO_GROUP_OP}"' in line
    assert 'data-ungrouped-op-switch="on"' in line
    assert re.findall(r'<td class="text-right">(\d+)</td>', line)[:2] == ["1", "1"]
    box = re.search(r'<input type="checkbox"[^>]*name="ungrouped"[^>]*>', switched.text)
    assert box is not None and "checked" not in box.group(0)
    assert "hx-swap-oob" not in switched.text
    assert new != old
    assert confirmed.status_code == 200, confirmed.text
    assert "data-bulk-confirmed-ungrouped" in confirmed.text


def test_an_import_between_the_list_and_a_switch_gives_the_new_list_and_no_tick(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(_TENANT_A)
    person = _person(monkeypatch)
    try:
        old = _check(person.get(f"{_REVIEW}/waiting-groups").text)
        listed = person.get(f"{_REVIEW}/ungrouped").text
        _import(_TENANT_A, spec=_MORE_SPEC, more={_MORE_OP: "none"}, again=True)
        switched = _send(
            person, "PATCH", _hx(listed, "patch", _SWITCH), {**_LOOSE, "is_enabled": "true"}
        )
        refused = person.post(f"{_REVIEW}/confirm-groups", {"ungrouped": old})
        nothing_stored = _audit(OP_CONFIRM_UNGROUPED_ATTRIBUTES)
        confirmed = person.post(f"{_REVIEW}/confirm-groups", {"ungrouped": _check(switched.text)})
    finally:
        person.stop()

    assert f'data-ungrouped-op="{_MORE_OP}"' not in listed
    assert switched.status_code == 200, switched.text
    # The answer shows both operations the new check value covers, and no tick.
    assert f'data-ungrouped-op="{_NO_GROUP_OP}"' in switched.text
    assert f'data-ungrouped-op="{_MORE_OP}"' in switched.text
    box = re.search(r'<input type="checkbox"[^>]*name="ungrouped"[^>]*>', switched.text)
    assert box is not None and "checked" not in box.group(0)
    assert 'data-ops="2"' in box.group(0)
    assert "changed since this page was built" in refused.text
    assert nothing_stored == []
    assert confirmed.status_code == 200, confirmed.text
    assert [row["operations_confirmed"] for row in _audit(OP_CONFIRM_UNGROUPED_ATTRIBUTES)] == [2]


def test_a_confirm_from_an_old_page_is_refused_after_a_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(_TENANT_A)
    person = _person(monkeypatch)
    try:
        old = _check(person.get(f"{_REVIEW}/waiting-groups").text)
        switched = _send(person, "PATCH", _SWITCH, {**_LOOSE, "is_enabled": "true"})
        refused = person.post(f"{_REVIEW}/confirm-groups", {"ungrouped": old})
        table = person.get(f"{_REVIEW}/waiting-groups").text
    finally:
        person.stop()

    assert switched.status_code == 200, switched.text
    assert "Not confirmed" in refused.text
    assert "changed since this page was built" in refused.text
    assert "data-waiting-ungrouped" in table


def test_after_every_operation_in_no_group_is_confirmed_the_list_still_opens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(_TENANT_A)
    person = _person(monkeypatch)
    try:
        table = person.get(f"{_REVIEW}/waiting-groups").text
        confirmed = person.post(f"{_REVIEW}/confirm-groups", {"ungrouped": _check(table)})
        listed = person.get(_hx(confirmed.text, "get", f"{_REVIEW}/ungrouped")).text
        on = _send(person, "PATCH", _hx(listed, "patch", _SWITCH), {**_LOOSE, "is_enabled": "true"})
        off = _send(
            person, "PATCH", _hx(on.text, "patch", _SWITCH), {**_LOOSE, "is_enabled": "false"}
        )
    finally:
        person.stop()

    assert confirmed.status_code == 200, confirmed.text
    assert "data-waiting-ungrouped" not in confirmed.text
    assert "Operations in no group (1)" in confirmed.text
    assert f'data-ungrouped-op="{_NO_GROUP_OP}"' in listed
    assert 'data-ungrouped-op-switch="on"' in on.text
    assert 'data-ungrouped-op-switch="off"' in off.text
    # No operation waits, so the answer has the link with the list open, and no line.
    assert "data-waiting-ungrouped" not in off.text
    assert "Operations in no group (1)" in off.text
    assert not _enabled(_TENANT_A)


def test_a_switch_of_an_operation_an_import_moved_into_a_group_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(_TENANT_A)
    person = _person(monkeypatch)
    try:
        url = _hx(person.get(f"{_REVIEW}/ungrouped").text, "patch", _SWITCH)
        _import(_TENANT_A, loose_in_group=True)
        refused = _send(person, "PATCH", url, {**_LOOSE, "is_enabled": "true"})
    finally:
        person.stop()

    assert refused.status_code == 200, refused.text
    assert refused.headers["HX-Retarget"] == "next [data-ungrouped-op-result]"
    assert "Not switched" in refused.text
    assert "is in a group now" in refused.text
    assert not _enabled(_TENANT_A)
    assert _audit(OP_EDIT_OP) == []


def test_a_tenant_switch_of_an_operation_an_import_moved_into_a_group_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    person = _person(monkeypatch)
    try:
        url = _hx(person.get(f"{_REVIEW}/ungrouped").text, "put", _SETTING)
        _import(None, loose_in_group=True)
        refused = _send(
            person, "PUT", url, {**_LOOSE, "enabled": "on", **_IN_NO_GROUP, **_AS_IMPORTED}
        )
    finally:
        person.stop()

    assert refused.status_code == 200, refused.text
    assert refused.headers["HX-Retarget"] == "next [data-ungrouped-op-result]"
    assert "Not switched" in refused.text
    assert "is in a group now" in refused.text
    assert "Nothing was stored." in refused.text
    assert _settings(_TENANT_A) == {}
    assert _audit(OP_TENANT_OPERATION_SETTING) == []


def test_a_tenant_switch_that_names_another_group_than_the_row_has_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    person = _person(monkeypatch)
    try:
        refused = [
            _send(
                person, "PUT", _SETTING, {**_LOOSE, "enabled": "on", **_IN_GROUP, **_AS_IMPORTED}
            ),
            _send(
                person,
                "PUT",
                _SETTING,
                {**_GROUPED, "enabled": "on", "group": "other", **_AS_IMPORTED},
            ),
            _send(
                person,
                "PUT",
                _SETTING,
                {**_GROUPED, "enabled": "on", **_IN_NO_GROUP, **_AS_IMPORTED},
            ),
        ]
    finally:
        person.stop()

    assert [response.status_code for response in refused] == [400, 400, 200]
    assert "is not in the group &#39;resources&#39; now" in refused[0].text
    assert "is not in the group &#39;other&#39; now" in refused[1].text
    assert "is in a group now" in refused[2].text
    assert _settings(_TENANT_A) == {}
    assert _audit(OP_TENANT_OPERATION_SETTING) == []


def _package_is_gone(op_id: str) -> None:
    """The connector package that owns the imported operation is not installed here."""

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            await session.execute(
                update(EndpointDescriptor)
                .where(EndpointDescriptor.op_id == op_id)
                .values(owner_package="meho-connector-that-is-gone")
            )

    asyncio.run(_do())


def test_a_switch_of_an_operation_the_list_leaves_out_stores_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    _package_is_gone(_NO_GROUP_OP)
    person = _person(monkeypatch, platform_admin=True)
    try:
        listed = person.get(f"{_REVIEW}/ungrouped").text
        switch = _send(person, "PATCH", _SWITCH, {**_LOOSE, "is_enabled": "true"})
        setting = _send(
            person, "PUT", _SETTING, {**_LOOSE, "enabled": "on", **_IN_NO_GROUP, **_AS_IMPORTED}
        )
    finally:
        person.stop()

    assert f'data-ungrouped-op="{_NO_GROUP_OP}"' not in listed
    for refused in (switch, setting):
        assert refused.status_code == 200, refused.text
        assert refused.headers["HX-Retarget"] == "next [data-ungrouped-op-result]"
        assert "Not switched" in refused.text
        assert "is not in the list of operations in no group" in refused.text
        assert "Nothing was stored." in refused.text
    assert not _enabled(None)
    assert _settings(_TENANT_A) == {}
    assert _audit(OP_EDIT_OP) == []
    assert _audit(OP_TENANT_OPERATION_SETTING) == []


# ---------------------------------------------------------------------------
# The picked copy
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("page", "verb", "path", "data"),
    [
        (
            "/groups/resources",
            "put",
            _SETTING,
            {**_GROUPED, "enabled": "on", **_IN_GROUP, **_AS_IMPORTED},
        ),
        ("/groups/resources", "put", _GROUP_SETTING, {"enabled": "on"}),
        (
            "/ungrouped",
            "put",
            _SETTING,
            {**_LOOSE, "enabled": "on", **_IN_NO_GROUP, **_AS_IMPORTED},
        ),
        ("/ungrouped", "patch", _SWITCH, {**_LOOSE, "is_enabled": "true"}),
    ],
)
def test_a_switch_that_names_no_copy_is_refused_after_a_second_copy_comes(
    monkeypatch: pytest.MonkeyPatch, page: str, verb: str, path: str, data: dict[str, str]
) -> None:
    _install_import()
    person = _person(monkeypatch, platform_admin=True)
    try:
        url = _hx(person.get(f"{_REVIEW}{page}").text, verb, path)
        _import(_TENANT_A)
        refused = _send(person, verb.upper(), url, data)
    finally:
        person.stop()

    assert "?prefer=" not in url
    assert refused.status_code == 409, refused.text
    assert "data-pick-copy-refused" in refused.text
    assert refused.headers["Meho-Review-Pick-Copy"] == "1"
    assert _settings(_TENANT_A) == {}
    assert not _enabled(None)
    assert not _enabled(_TENANT_A)
    assert _audit(OP_TENANT_OPERATION_SETTING) == []
    assert _audit(OP_EDIT_OP) == []


@pytest.mark.parametrize(("prefer", "tenant_id"), [("tenant", _TENANT_A), ("builtin", None)])
def test_the_switch_in_no_group_changes_only_the_picked_copy(
    monkeypatch: pytest.MonkeyPatch, prefer: str, tenant_id: uuid.UUID | None
) -> None:
    _install_import()
    _import(_TENANT_A)
    person = _person(monkeypatch, platform_admin=True)
    try:
        listed = person.get(f"{_REVIEW}/ungrouped?prefer={prefer}").text
        url = _hx(listed, "patch", _SWITCH)
        on = _send(person, "PATCH", url, {**_LOOSE, "is_enabled": "true"})
    finally:
        person.stop()

    other = None if tenant_id is not None else _TENANT_A
    assert url.endswith(f"?prefer={prefer}")
    assert on.status_code == 200, on.text
    assert 'data-ungrouped-op-switch="on"' in on.text
    assert f"?prefer={prefer}" in _hx(on.text, "patch", _SWITCH)
    assert _enabled(tenant_id)
    assert not _enabled(other)


def test_a_picked_install_copy_shows_no_tenant_switch_while_the_tenant_has_its_own_copy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    _import(_TENANT_A)
    person = _person(monkeypatch)
    try:
        body = person.get(f"{_REVIEW}/groups/resources?prefer=builtin").text
        listed = person.get(f"{_REVIEW}/ungrouped?prefer=builtin").text
        refused = [
            _send(
                person,
                "PUT",
                f"{_SETTING}?prefer=builtin",
                {**_GROUPED, "enabled": "on", **_IN_GROUP, **_AS_IMPORTED},
            ),
            _send(person, "PUT", f"{_GROUP_SETTING}?prefer=builtin", {"enabled": "on"}),
            _send(
                person,
                "PUT",
                f"{_SETTING}?prefer=builtin",
                {**_LOOSE, "enabled": "on", **_IN_NO_GROUP, **_AS_IMPORTED},
            ),
        ]
    finally:
        person.stop()

    # The tenant's own copy is the one MEHO calls, so a tenant setting would have no effect.
    assert f'data-op-id="{_OP_ID}"' in body
    assert f'data-ungrouped-op="{_NO_GROUP_OP}"' in listed
    for page in (body, listed):
        assert "data-op-tenant-controls" not in page
        assert "data-group-tenant-controls" not in page
        assert "/review/tenant-setting/" not in page
    assert [response.status_code for response in refused] == [400, 200, 200]
    for response in refused:
        assert "its own copy" in response.text
    assert _settings(_TENANT_A) == {}
    assert _audit(OP_TENANT_OPERATION_SETTING) == []


def test_the_tenant_switches_of_a_picked_install_copy_name_the_copy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    person = _person(monkeypatch)
    try:
        body = person.get(f"{_REVIEW}/groups/resources?prefer=builtin").text
        listed = person.get(f"{_REVIEW}/ungrouped?prefer=builtin").text
        urls = [
            _hx(body, "put", _SETTING),
            _hx(body, "put", _GROUP_SETTING),
            _hx(listed, "put", _SETTING),
        ]
        row = _send(
            person, "PUT", urls[0], {**_GROUPED, "enabled": "on", **_IN_GROUP, **_AS_IMPORTED}
        )
    finally:
        person.stop()

    assert all(url.endswith("?prefer=builtin") for url in urls)
    assert row.status_code == 200, row.text
    assert _hx(row.text, "put", _SETTING).endswith("?prefer=builtin")
    assert _settings(_TENANT_A) == {_OP_ID: True}


# ---------------------------------------------------------------------------
# The op id in an address
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("prefer", "tenant_id"), [("tenant", _TENANT_A), ("builtin", None)])
def test_a_switch_of_an_op_id_with_a_question_mark_reaches_that_operation_and_copy(
    monkeypatch: pytest.MonkeyPatch, prefer: str, tenant_id: uuid.UUID | None
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    for copy in (None, _TENANT_A):
        _import(copy, spec=_QUERY_SPEC, more=_QUERY_ASSIGN)
    person = _person(monkeypatch, platform_admin=True)
    try:
        listed = person.get(f"{_REVIEW}/ungrouped?prefer={prefer}").text
        row = _loose_row(listed, _QUERY_LOOSE)
        url = _hx(row, "patch", _SWITCH)
        on = _click(person, row, 'data-control="ungrouped_is_enabled"')
    finally:
        person.stop()

    other = None if tenant_id is not None else _TENANT_A
    assert url == f"{_SWITCH}?prefer={prefer}"
    assert on.status_code == 200, on.text
    assert _enabled(tenant_id, _QUERY_LOOSE)
    assert not _enabled(tenant_id, _NO_GROUP_OP)
    assert not _enabled(other, _QUERY_LOOSE)
    assert not _enabled(other, _NO_GROUP_OP)
    assert [row["op_id"] for row in _audit(OP_EDIT_OP)] == [_QUERY_LOOSE]


def test_a_tenant_switch_of_an_op_id_with_a_question_mark_reaches_that_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(None, spec=_QUERY_SPEC, more=_QUERY_ASSIGN)
    person = _person(monkeypatch)
    try:
        body = _row(person.get(f"{_REVIEW}/groups/resources?prefer=builtin").text, _QUERY_GROUPED)
        listed = _loose_row(person.get(f"{_REVIEW}/ungrouped?prefer=builtin").text, _QUERY_LOOSE)
        grouped_url = _hx(body, "put", _SETTING)
        loose_url = _hx(listed, "put", _SETTING)
        grouped = _click(person, body, 'name="enabled" value="on"')
        after_grouped = _settings(_TENANT_A)
        loose = _click(person, listed, '"enabled": "off"')
    finally:
        person.stop()

    assert grouped_url == loose_url == f"{_SETTING}?prefer=builtin"
    assert grouped.status_code == 200, grouped.text
    assert f'data-op-id="{_QUERY_GROUPED}"' in grouped.text
    assert after_grouped == {_QUERY_GROUPED: True}
    assert loose.status_code == 200, loose.text
    assert _settings(_TENANT_A) == {_QUERY_GROUPED: True, _QUERY_LOOSE: False}
    assert [row["op_id"] for row in _audit(OP_TENANT_OPERATION_SETTING)] == [
        _QUERY_GROUPED,
        _QUERY_LOOSE,
    ]


# ---------------------------------------------------------------------------
# The exact operation, the shown state, the tenant's own copy, the REST routes
# ---------------------------------------------------------------------------

_STATE_CHANGED = "The setting changed after you opened this page."


def _row(body: str, op_id: str) -> str:
    """The HTML of the row of *op_id* in a group, up to the next row."""
    start = body.index(f'data-op-id="{op_id}"')
    end = body.find('data-op-id="', start + 1)
    return body[start : end if end != -1 else len(body)]


def _loose_row(body: str, op_id: str) -> str:
    """The HTML of the row of *op_id* in the list "Operations in no group"."""
    start = body.index(f'data-ungrouped-op="{op_id}"')
    end = body.find('data-ungrouped-op="', start + 1)
    return body[start : end if end != -1 else len(body)]


def _tenant_switch(row: str, value: str) -> tuple[dict[str, str], bool]:
    """What a click on the tenant switch *value* of *row* sends, and whether the page asks first."""
    hidden = f'name="enabled" value="{value}"'
    if hidden in row:
        start = row.rindex("<form", 0, row.index(hidden))
        form = row[start : row.index("</form>", start)]
        return dict(re.findall(r'name="(\w+)" value="([^"]*)"', form)), "hx-confirm=" in form
    button = next(part for part in row.split("<button") if f'"enabled": "{value}"' in part)
    button = button[: button.index(">")]
    sent = re.search(r"hx-vals='([^']+)'", button)
    assert sent is not None, button
    return json.loads(sent.group(1)), "hx-confirm=" in button


def _set_install_default(op_id: str, enabled: bool) -> None:
    """Another session changes the install default of *op_id*."""

    async def _do() -> None:
        async with get_sessionmaker()() as session:
            await session.execute(
                update(EndpointDescriptor)
                .where(EndpointDescriptor.tenant_id.is_(None), EndpointDescriptor.op_id == op_id)
                .values(is_enabled=enabled)
            )
            await session.commit()

    asyncio.run(_do())


def _set_tenant_setting(op_id: str, state: str) -> None:
    """Another session sets the setting of ``_TENANT_A`` for *op_id*: on, off or default."""

    async def _do() -> None:
        async with get_sessionmaker()() as session:
            await session.execute(
                delete(TenantOperationSetting).where(
                    TenantOperationSetting.tenant_id == _TENANT_A,
                    TenantOperationSetting.op_id == op_id,
                )
            )
            if state != "default":
                session.add(
                    TenantOperationSetting(
                        tenant_id=_TENANT_A,
                        product=_PRODUCT,
                        version=_VERSION,
                        impl_id=_IMPL_ID,
                        op_id=op_id,
                        enabled=state == "on",
                        set_by_sub="another-session",
                        set_at=datetime.now(UTC),
                    )
                )
            await session.commit()

    asyncio.run(_do())


def _a_call_finds(op_id: str, connector_id: str = _CONNECTOR_ID) -> bool:
    """Whether a call of ``_TENANT_A`` finds *op_id* of *connector_id* switched on."""
    product, version, impl_id = parse_connector_id(connector_id)
    found = asyncio.run(
        lookup_descriptor(
            tenant_id=_TENANT_A, product=product, version=version, impl_id=impl_id, op_id=op_id
        )
    )
    return found is not None


def _api(method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    """Call a REST route of the tenant settings over HTTP, as an Admin of ``_TENANT_A``."""
    app = FastAPI()
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(tenant_settings_router)
    key = make_rsa_keypair("kid-tenant-settings-api")
    token = mint_token(key, sub="api-admin", tenant_id=str(_TENANT_A), tenant_role="tenant_admin")
    clear_jwks_cache()
    with respx.mock as mock_router:
        mock_discovery_and_jwks(mock_router, public_jwks(key))
        return TestClient(app).request(
            method, path, headers={"Authorization": f"Bearer {token}"}, json=body
        )


def test_the_install_switch_of_a_grouped_op_id_with_a_question_mark_changes_only_that_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(None, spec=_QUERY_SPEC, more=_QUERY_ASSIGN)
    person = _person(monkeypatch, platform_admin=True)
    try:
        body = person.get(f"{_REVIEW}/groups/resources?prefer=builtin").text
        row = _row(body, _QUERY_GROUPED)
        on = _click(person, row, 'data-control-form="is_enabled"')
    finally:
        person.stop()

    assert on.status_code == 200, on.text
    assert (_enabled(None, _QUERY_GROUPED), _enabled(None, _OP_ID)) == (True, False)
    assert [entry["op_id"] for entry in _audit(OP_EDIT_OP)] == [_QUERY_GROUPED]
    # Every address of the row: four edit forms and three tenant switches. None
    # holds the op id; each form sends it as the field ``op_id``.
    urls = re.findall(r'hx-(?:patch|put|post)="([^"]+)"', row)
    assert sorted(urls) == sorted(
        [f"{_EDIT}?prefer=builtin"] * 4 + [f"{_SETTING}?prefer=builtin"] * 3
    )
    assert row.count(f'name="op_id" value="{_QUERY_GROUPED}"') == 7


@pytest.mark.parametrize(
    ("op_id", "page"),
    [
        pytest.param(_OP_ID, "/groups/resources", id="row-of-a-group"),
        pytest.param(_NO_GROUP_OP, "/ungrouped", id="row-in-no-group"),
    ],
)
@pytest.mark.parametrize(
    ("value", "shown", "stored"),
    [
        pytest.param(
            "default", (False, "off"), (True, "off"), id="default-after-the-install-default-went-on"
        ),
        pytest.param(
            "on", (True, "default"), (False, "default"), id="on-after-the-install-default-went-off"
        ),
        pytest.param(
            "default", (True, "on"), (True, "off"), id="default-after-the-tenant-setting-went-off"
        ),
    ],
)
def test_a_tenant_switch_of_a_row_that_shows_an_older_state_stores_nothing(
    monkeypatch: pytest.MonkeyPatch,
    op_id: str,
    page: str,
    value: str,
    shown: tuple[bool, str],
    stored: tuple[bool, str],
) -> None:
    _install_import()
    _set_install_default(op_id, shown[0])
    _set_tenant_setting(op_id, shown[1])
    find_row = _row if op_id == _OP_ID else _loose_row
    person = _person(monkeypatch)
    try:
        row = find_row(person.get(f"{_REVIEW}{page}").text, op_id)
        url = _hx(row, "put", _SETTING)
        form, asked = _tenant_switch(row, value)
        # Another session changes the stored state after the page was shown.
        _set_install_default(op_id, stored[0])
        _set_tenant_setting(op_id, stored[1])
        before = (_settings(_TENANT_A), _enabled(None, op_id))
        old_click = _send(person, "PUT", url, form)
        after_old_click = (_settings(_TENANT_A), _enabled(None, op_id))
        audit_after_old_click = len(_audit(OP_TENANT_OPERATION_SETTING))
        new_form, new_asked = _tenant_switch(old_click.text, value)
        new_click = _send(person, "PUT", url, new_form)
    finally:
        person.stop()

    # The old click stores nothing and writes no audit row.
    assert old_click.status_code == 200, old_click.text
    assert after_old_click == before
    assert audit_after_old_click == 0
    # The row as shown did not ask before this click, and sent the state it showed.
    assert not asked
    assert form["shown_default"] == ("on" if shown[0] else "off")
    assert form["shown_setting"] == shown[1]
    # The answer is the row with the stored state, one line, and a switch that asks first.
    assert _STATE_CHANGED in old_click.text
    assert "data-op-state-changed" in old_click.text
    assert f'data-op-tenant-setting="{stored[1]}"' in old_click.text
    assert new_form["shown_default"] == ("on" if stored[0] else "off")
    assert new_form["shown_setting"] == stored[1]
    assert new_asked
    # The click on the new row is stored.
    assert new_click.status_code == 200, new_click.text
    assert _STATE_CHANGED not in new_click.text
    assert _settings(_TENANT_A) == ({op_id: True} if value == "on" else {})
    assert len(_audit(OP_TENANT_OPERATION_SETTING)) == 1


@pytest.mark.parametrize(
    "place",
    [
        pytest.param({**_GROUPED, **_IN_GROUP}, id="row-of-a-group"),
        pytest.param({**_LOOSE, **_IN_NO_GROUP}, id="row-in-no-group"),
    ],
)
@pytest.mark.parametrize(
    "shown",
    [
        pytest.param({}, id="no-shown-value"),
        pytest.param({"shown_default": "off"}, id="no-shown-setting"),
        pytest.param({"shown_setting": "default"}, id="no-shown-default"),
        pytest.param({"shown_default": "false", "shown_setting": "default"}, id="another-default"),
        pytest.param({"shown_default": "off", "shown_setting": "none"}, id="another-setting"),
    ],
)
def test_a_tenant_switch_without_the_two_shown_values_is_refused(
    monkeypatch: pytest.MonkeyPatch, place: dict[str, str], shown: dict[str, str]
) -> None:
    _install_import()
    person = _person(monkeypatch)
    try:
        refused = _send(person, "PUT", _SETTING, {"enabled": "on", **place, **shown})
    finally:
        person.stop()

    assert refused.status_code == 422, refused.text
    assert _settings(_TENANT_A) == {}
    assert _audit(OP_TENANT_OPERATION_SETTING) == []


#: The line of an id that no call reaches, and the line of an id of two stored connectors.
_NOT_FOUND = "finds no connector"
_TWO_CONNECTORS = "is the id of 2 stored connectors"
_CANNOT_SHOW = "The review drawer cannot show this connector, so nothing was changed."


def _hand_made(
    person: _Person,
    connector_id: str,
    place: str,
    *,
    enabled: str = "on",
    shown: dict[str, str] | None = None,
) -> Any:
    """Send a tenant switch of the drawer for *connector_id* that no page drew.

    *place* is ``group`` (the row of ``_OP_ID``), ``no group`` (the row of
    ``_NO_GROUP_OP``) or ``whole group`` (the switch of the group).
    """
    review = f"/ui/connectors/registry/{connector_id}/review"
    if place == "whole group":
        address = f"{review}/tenant-setting/groups/resources"
        return _send(person, "PUT", address, {"enabled": enabled})
    row = {**_GROUPED, **_IN_GROUP} if place == "group" else {**_LOOSE, **_IN_NO_GROUP}
    return _send(
        person,
        "PUT",
        f"{review}/tenant-setting/operation",
        {**row, "enabled": enabled, **(shown or _AS_IMPORTED)},
    )


def _stored() -> set[tuple[str, str, str, bool]]:
    """Every stored tenant setting: ``(implementation, version, op id, enabled)``."""

    async def _do() -> set[tuple[str, str, str, bool]]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(
                    TenantOperationSetting.impl_id,
                    TenantOperationSetting.version,
                    TenantOperationSetting.op_id,
                    TenantOperationSetting.enabled,
                )
            )
            return set(rows.tuples().all())

    return asyncio.run(_do())


def _store_as(connector: tuple[str, str, str]) -> None:
    """Store the imported install-wide connector again under *connector*.

    The importer takes no name where a dash is followed by a digit, so such
    a connector is stored the way a connector that MEHO ships is: its rows
    are written, here as a copy of the groups and operations of the import.
    """
    asyncio.run(_copy_import(connector, tenant_id=None))


async def _copy_import(connector: tuple[str, str, str], *, tenant_id: uuid.UUID | None) -> None:
    """Write a copy of the groups and operations of the install-wide import.

    The copy is stored under *connector*, for *tenant_id* (``None``: install-wide).
    """
    product, version, impl_id = connector
    imported = (_PRODUCT, _VERSION, _IMPL_ID)

    def _copy(row: Any, **changed: Any) -> Any:
        model = type(row)
        values = {attr.key: getattr(row, attr.key) for attr in sa_inspect(model).column_attrs}
        values.update(
            id=uuid.uuid4(), product=product, version=version, impl_id=impl_id, tenant_id=tenant_id
        )
        if model is EndpointDescriptor and product != _PRODUCT:
            values["rules_version"] = None
        return model(**{**values, **changed})

    async with get_sessionmaker()() as session:
        groups: dict[uuid.UUID, Any] = {}
        for model in (OperationGroup, EndpointDescriptor):
            rows = await session.execute(
                select(model).where(
                    model.tenant_id.is_(None),
                    tuple_(model.product, model.version, model.impl_id) == imported,
                )
            )
            for row in rows.scalars().all():
                if model is OperationGroup:
                    groups[row.id] = _copy(row)
                    session.add(groups[row.id])
                else:
                    group = groups.get(row.group_id)
                    session.add(_copy(row, group_id=group.id if group else None))
            await session.flush()
        await session.commit()


def test_a_setting_the_drawer_stored_is_read_back_over_rest_and_obeyed_by_a_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    _set_install_default(_OP_ID, True)
    api = f"/api/v1/connectors/{_CONNECTOR_ID}/tenant-settings"
    callable_before = _a_call_finds(_OP_ID)
    person = _person(monkeypatch)
    try:
        row = _row(person.get(f"{_REVIEW}/groups/resources").text, _OP_ID)
        off = _click(person, row, 'name="enabled" value="off"')
    finally:
        person.stop()
    listed = _api("GET", api)
    callable_after = _a_call_finds(_OP_ID)
    back = _api("PUT", f"{api}/operations/{_OP_ID}", {"enabled": None})

    assert callable_before
    assert off.status_code == 200, off.text
    assert listed.status_code == 200, listed.text
    assert [(item["op_id"], item["enabled"]) for item in listed.json()["items"]] == [
        (_OP_ID, False)
    ]
    assert not callable_after
    assert back.status_code == 200, back.text
    assert _a_call_finds(_OP_ID)


def test_the_drawer_and_the_rest_routes_find_no_connector_for_an_id_no_call_reaches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The connector is stored as "acme-robot" with version "2026-04". A call
    # reads the id "acme-robot-2026-04" as "acme-robot-2026" with version
    # "04", and no such connector is stored.
    _install_import(_DATED)
    _set_install_default(_OP_ID, True)
    review = f"/ui/connectors/registry/{_DATED_ID}/review"
    api = f"/api/v1/connectors/{_DATED_ID}/tenant-settings"
    shown = _shown(default=True)
    person = _person(monkeypatch)
    try:
        pages = [person.get(f"{review}/groups/resources"), person.get(f"{review}/ungrouped")]
        drawer = [
            _hand_made(person, _DATED_ID, "group", shown=shown),
            _hand_made(person, _DATED_ID, "whole group"),
            _hand_made(person, _DATED_ID, "no group"),
        ]
    finally:
        person.stop()
    rest = [
        _api("GET", api),
        _api("PUT", f"{api}/operations/{_OP_ID}", {"enabled": True}),
        _api("PUT", f"{api}/groups/resources", {"enabled": True}),
    ]

    assert not _a_call_finds(_OP_ID, _DATED_ID)
    # The drawer shows the operations of the connector, and no tenant switch.
    for page in pages:
        assert page.status_code == 200, page.text
        assert "data-op-tenant-controls" not in page.text
        assert "data-group-tenant-controls" not in page.text
    assert f'data-op-id="{_OP_ID}"' in pages[0].text
    assert f'data-ungrouped-op="{_NO_GROUP_OP}"' in pages[1].text
    # A hand-made switch of the drawer and each REST route find no connector.
    for answer in drawer:
        assert _NOT_FOUND in answer.text, answer.text
    for answer in rest:
        assert answer.status_code == 404, answer.text
    assert _stored() == set()
    assert _audit(OP_TENANT_OPERATION_SETTING) == []


@pytest.mark.parametrize(
    ("first", "second"),
    [
        # The drawer opens the first one; a call reads the id as the second one.
        (("acme-robot", "2026-04"), ("acme-robot-2026", "04")),
        # A call reads the id as the second one; the drawer opens neither.
        (("acme-2", "2026-04"), ("acme-2-2026", "04")),
    ],
)
def test_a_tenant_setting_for_an_id_of_two_stored_connectors_is_refused_everywhere(
    monkeypatch: pytest.MonkeyPatch, first: tuple[str, str], second: tuple[str, str]
) -> None:
    _install_import()
    for connector in (first, second):
        _store_as(stored_triple(connector))
    connector_id = id_text(first)
    review = f"/ui/connectors/registry/{connector_id}/review"
    api = f"/api/v1/connectors/{connector_id}/tenant-settings"
    person = _person(monkeypatch)
    try:
        page = person.get(f"{review}/groups/resources").text
        refused = [
            _hand_made(person, connector_id, place, enabled="off")
            for place in ("group", "whole group", "no group")
        ]
    finally:
        person.stop()
    api_refused = [
        _api("PUT", f"{api}/operations/{_OP_ID}", {"enabled": False}),
        _api("PUT", f"{api}/groups/resources", {"enabled": False}),
        _api("GET", api),
    ]

    assert id_text(second) == connector_id
    assert "data-op-tenant-controls" not in page
    for answer in refused:
        assert _TWO_CONNECTORS in html.unescape(answer.text), answer.text
    for answer in api_refused:
        assert answer.status_code == 409, answer.text
        assert answer.json()["detail"]["detail"] == "connector_id_ambiguous"
    for text in [html.unescape(answer.text) for answer in refused] + [
        answer.json()["detail"]["message"] for answer in api_refused
    ]:
        for name, version in (first, second):
            assert f"{name!r} with version {version!r}" in text
    # Neither connector changed.
    assert _stored() == set()
    assert _audit(OP_TENANT_OPERATION_SETTING) == []


def _drawer_reads(connector_id: str) -> tuple[str, str, str] | None:
    """The connector the drawer reads *connector_id* as; ``None`` when it cannot read the id."""
    try:
        return read_as_the_drawer(connector_id)
    except ValueError:
        return None


def test_the_drawer_says_it_cannot_show_a_connector_with_no_version_and_stores_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The connector "acme" is stored with no version. A call of the id
    # "acme" runs it; the drawer cannot read that id.
    _install_import()
    _store_as(("acme", "", ""))
    _set_install_default(_OP_ID, True)
    person = _person(monkeypatch)
    try:
        answers = [
            _hand_made(person, "acme", place, enabled="off")
            for place in ("group", "whole group", "no group")
        ]
    finally:
        person.stop()
    listed = _api("GET", "/api/v1/connectors/acme/tenant-settings")

    for answer in answers:
        assert answer.status_code < 500, answer.text
        assert _CANNOT_SHOW in html.unescape(answer.text), answer.text
    assert _stored() == set()
    assert _audit(OP_TENANT_OPERATION_SETTING) == []
    # The REST route finds the connector that a call of the id runs, and the call runs as before.
    assert listed.status_code == 200, listed.text
    assert _a_call_finds(_OP_ID, "acme")


def _drawer_answer(answer: Any) -> str:
    """What a tenant switch of the drawer answered.

    ``refused``, ``not found``, ``cannot show``, or ``this one``: the drawer
    answers ``200`` with the row of the operation.
    """
    text = html.unescape(answer.text)
    if _TWO_CONNECTORS in text:
        return "refused"
    if _NOT_FOUND in text:
        return "not found"
    if _CANNOT_SHOW in text:
        return "cannot show"
    assert answer.status_code == 200, answer.text
    assert f'data-op-id="{_OP_ID}"' in text, text
    return "this one"


def _rest_answer(answer: Any) -> str:
    """What a REST route of the tenant settings answered, in the same three words."""
    if answer.status_code == 409:
        assert answer.json()["detail"]["detail"] == "connector_id_ambiguous", answer.text
        return "refused"
    assert answer.status_code in (200, 404), answer.text
    return "not found" if answer.status_code == 404 else "this one"


def _pair_id(pair: tuple[tuple[str, str], tuple[str, str]]) -> str:
    return " + ".join(f"{name}@{version}" for name, version in pair)


@pytest.mark.parametrize("pair", connector_pairs(), ids=_pair_id)
def test_the_drawer_the_rest_routes_and_a_call_agree_on_every_generated_connector_id(
    monkeypatch: pytest.MonkeyPatch, pair: tuple[tuple[str, str], tuple[str, str]]
) -> None:
    _install_import()
    for connector in pair:
        _store_as(stored_triple(connector))

    for connector_id in dict.fromkeys(id_text(connector) for connector in pair):
        expected, called = expected_answer(connector_id, pair)
        # The drawer stores a setting only for the connector it shows for the id.
        shows = called is not None and _drawer_reads(connector_id) == called
        drawer = "cannot show" if called is not None and not shows else expected
        api = f"/api/v1/connectors/{connector_id}/tenant-settings"
        callable_before = _a_call_finds(_OP_ID, connector_id)
        # The drawer: the group off, then the operation on. The row then shows "off".
        person = _person(monkeypatch)
        try:
            group = _hand_made(person, connector_id, "whole group", enabled="off")
            after_group = _stored()
            one = _hand_made(person, connector_id, "group", shown=_shown(tenant="off"))
        finally:
            person.stop()
        after_one = _stored()
        callable_after_on = _a_call_finds(_OP_ID, connector_id)
        # The REST routes: read, the operation off, the group back to the default.
        listed = _api("GET", api)
        off = _api("PUT", f"{api}/operations/{_OP_ID}", {"enabled": False})
        after_off = _stored()
        callable_after_off = _a_call_finds(_OP_ID, connector_id)
        back = _api("PUT", f"{api}/groups/resources", {"enabled": None})

        answers = [_drawer_answer(group), _drawer_answer(one)]
        assert answers == [drawer] * 2, (connector_id, answers)
        answers = [_rest_answer(listed), _rest_answer(off), _rest_answer(back)]
        assert answers == [expected] * 3, (connector_id, answers)
        if called is None:
            # Not found, or refused: nothing is stored, and a call finds what it found.
            assert (after_group, after_one, after_off) == (set(), set(), set()), connector_id
            assert not callable_after_on and not callable_after_off, connector_id
        else:
            # Each write changed the connector a call of the id runs, and only that one.
            stored = (called[2], called[1], _OP_ID)
            if shows:
                assert after_group == {(*stored, False)}, connector_id
                assert after_one == {(*stored, True)}, connector_id
                assert callable_after_on, connector_id
                assert [item["enabled"] for item in listed.json()["items"]] == [True]
            else:
                # The drawer refused both switches: it stored no row.
                assert (after_group, after_one) == (set(), set()), connector_id
                assert callable_after_on == callable_before, connector_id
                assert listed.json()["items"] == [], connector_id
            assert after_off == {(*stored, False)}, connector_id
            assert not callable_after_off, connector_id
        assert _stored() == set(), connector_id


async def _move_the_import_away() -> None:
    """Store the install-wide import under another version, so the drawer finds no connector."""
    imported = (_PRODUCT, _VERSION, _IMPL_ID)
    async with get_sessionmaker()() as session:
        for model in (OperationGroup, EndpointDescriptor):
            await session.execute(
                update(model)
                .where(tuple_(model.product, model.version, model.impl_id) == imported)
                .values(version="9.9")
            )
        await session.commit()


@pytest.mark.parametrize("change", ["connector gone", "second copy"])
@pytest.mark.parametrize("place", ["whole group", "group", "no group"])
def test_a_stored_switch_says_it_is_stored_when_the_drawer_cannot_show_it(
    monkeypatch: pytest.MonkeyPatch, place: str, change: str
) -> None:
    # Right after the switch is stored, the connector is gone, or the tenant
    # gets a second copy of it (the drawer then asks "Pick a copy").
    _install_import()
    write = ReviewService.set_shown_tenant_setting

    async def _write_then_change(self: ReviewService, *args: Any, **kwargs: Any) -> None:
        await write(self, *args, **kwargs)
        if change == "connector gone":
            await _move_the_import_away()
        else:
            await _copy_import((_PRODUCT, _VERSION, _IMPL_ID), tenant_id=_TENANT_A)

    monkeypatch.setattr(ReviewService, "set_shown_tenant_setting", _write_then_change)
    person = _person(monkeypatch)
    try:
        answer = _hand_made(person, _CONNECTOR_ID, place, enabled="off")
    finally:
        person.stop()

    assert answer.status_code == 200, answer.text
    assert "is stored" in html.unescape(answer.text), answer.text
    op_id = _NO_GROUP_OP if place == "no group" else _OP_ID
    assert _stored() == {(_IMPL_ID, _VERSION, op_id, False)}


def test_the_drawer_gives_no_tenant_switch_to_a_tenant_whose_own_copy_has_only_a_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    _import(_TENANT_A)
    _set_install_default(_OP_ID, True)

    async def _drop_the_operations_of_the_tenant_copy() -> None:
        async with get_sessionmaker()() as session:
            await session.execute(
                delete(EndpointDescriptor).where(EndpointDescriptor.tenant_id == _TENANT_A)
            )
            await session.commit()

    asyncio.run(_drop_the_operations_of_the_tenant_copy())
    api = f"/api/v1/connectors/{_CONNECTOR_ID}/tenant-settings"
    person = _person(monkeypatch)
    try:
        body = person.get(f"{_REVIEW}/groups/resources?prefer=builtin").text
        group = _send(person, "PUT", f"{_GROUP_SETTING}?prefer=builtin", {"enabled": "on"})
        one = _send(
            person,
            "PUT",
            f"{_SETTING}?prefer=builtin",
            {**_GROUPED, "enabled": "on", **_IN_GROUP, **_shown(default=True)},
        )
    finally:
        person.stop()
    after_the_drawer = (_settings(_TENANT_A), _audit(OP_TENANT_OPERATION_SETTING))
    callable_before = _a_call_finds(_OP_ID)
    api_off = _api("PUT", f"{api}/operations/{_OP_ID}", {"enabled": False})

    # The drawer shows no tenant switch: the tenant holds its own copy. A
    # hand-made request of the drawer is refused and stores nothing.
    assert "data-group-tenant-controls" not in body
    assert "data-op-tenant-controls" not in body
    for refused in (group, one):
        assert "its own copy" in refused.text
    assert after_the_drawer == ({}, [])
    # The tenant has no operation of its own, so a call runs the install-wide
    # operation, and the REST route turns it off for the tenant.
    assert callable_before
    assert api_off.status_code == 200, api_off.text
    assert _settings(_TENANT_A) == {_OP_ID: False}
    assert not _a_call_finds(_OP_ID)


@pytest.mark.parametrize(
    ("method", "url", "data"),
    [
        pytest.param(
            "PUT",
            _SETTING,
            {**_GROUPED, "enabled": "off", **_IN_GROUP, **_AS_IMPORTED},
            id="tenant-switch",
        ),
        pytest.param(
            "PATCH",
            _EDIT,
            {**_GROUPED, "is_enabled": "true"},
            id="install-switch",
        ),
    ],
)
def test_a_switch_on_a_row_of_a_group_keeps_the_suggestion_of_the_row(
    monkeypatch: pytest.MonkeyPatch, method: str, url: str, data: dict[str, str]
) -> None:
    _install_import()
    person = _person(monkeypatch, platform_admin=True)
    try:
        before = _row(person.get(f"{_REVIEW}/groups/resources").text, _OP_ID)
        after = _send(person, method, url, data)
    finally:
        person.stop()

    suggested = re.search(r"<p[^>]*data-op-suggested>([^<]+)</p>", before)
    assert suggested is not None, before
    assert after.status_code == 200, after.text
    assert f'data-op-id="{_OP_ID}"' in after.text
    assert re.findall(r"<p[^>]*data-op-suggested>([^<]+)</p>", after.text) == [suggested.group(1)]


# ---------------------------------------------------------------------------
# Op ids with signs that a browser or a proxy changes in an address
# ---------------------------------------------------------------------------

#: The two operations of one API file that differ only by a ``./`` in the path.
_DOT_OP = "GET:/items/./list"
_PLAIN_OP = "GET:/items/list"

#: Signs that a browser or a proxy drops, folds, decodes or cuts at in a path.
_PATH_SIGNS = ("./", "../", "//", "%2F", "%2f", "?", "#", " ", ".")


def _paths_with_signs() -> list[str]:
    """The plain path, then one path per sign in the middle and one per sign at the end."""
    paths = ["/items/list"]
    for sign in _PATH_SIGNS:
        paths += [f"/items/{sign}list", f"/items/list{sign}x", f"/items/list{sign}"]
    return [path for path in dict.fromkeys(paths) if path == path.strip()]


_SIGN_OPS = [f"GET:{path}" for path in _paths_with_signs()]


def _sign_spec() -> str:
    """The API file of the tests, plus one read per path of :func:`_paths_with_signs`."""
    return _SPEC + "".join(
        f"  {json.dumps(path)}:\n"
        "    get:\n"
        f"      operationId: listItems{index}\n"
        f"      summary: List the items {index}\n"
        '      responses: {"200": {description: The items.}}\n'
        for index, path in enumerate(_paths_with_signs())
    )


def _install_state() -> dict[str, tuple[bool, bool, bool | None]]:
    """Per install-wide operation: switched on, approval asked for, the setting of ``_TENANT_A``.

    "Approval asked for" is an install-wide override that raises the
    operation to ``destructive``: an "approval on" edit stores that raise,
    and every call of a ``destructive`` operation waits for a person.
    """

    async def _do() -> dict[str, tuple[bool, bool, bool | None]]:
        async with get_sessionmaker()() as session:
            switched = await session.execute(
                select(EndpointDescriptor.op_id, EndpointDescriptor.is_enabled).where(
                    EndpointDescriptor.tenant_id.is_(None)
                )
            )
            approval = await session.execute(
                select(OperationPolicyOverride.op_id).where(
                    OperationPolicyOverride.tenant_id.is_(None),
                    OperationPolicyOverride.safety_level == "destructive",
                )
            )
            asked = set(approval.scalars())
            settings = await session.execute(
                select(TenantOperationSetting.op_id, TenantOperationSetting.enabled).where(
                    TenantOperationSetting.tenant_id == _TENANT_A
                )
            )
            stored = dict(settings.tuples().all())
            return {
                op_id: (bool(is_enabled), op_id in asked, stored.get(op_id))
                for op_id, is_enabled in switched.tuples()
            }

    return asyncio.run(_do())


def _click(person: _Person, part: str, marker: str) -> Any:
    """Send what a click on the control with *marker* in *part* of a page sends, as the page has it.

    The control is a form with hidden fields (a row of a group) or a button
    with ``hx-vals`` (a row in no group).
    """
    at = part.index(marker)
    form_start = part.rfind("<form", 0, at)
    if form_start != -1 and "</form>" not in part[form_start:at]:
        control = part[form_start : part.index("</form>", at)]
        fields = dict(re.findall(r'name="(\w+)" value="([^"]*)"', control))
    else:
        control = part[part.rindex("<button", 0, at) :]
        control = control[: control.index("</button>")]
        sent = re.search(r"hx-vals='([^']+)'", control)
        assert sent is not None, control
        fields = json.loads(sent.group(1))
    address = re.search(r'hx-(patch|put)="([^"]+)"', control)
    assert address is not None, control
    return _send(
        person,
        address.group(1).upper(),
        html.unescape(address.group(2)),
        {name: html.unescape(value) for name, value in fields.items()},
    )


def test_a_click_on_the_row_with_a_dot_part_changes_only_that_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(None, spec=_sign_spec(), more=dict.fromkeys(_SIGN_OPS, "resources"))
    person = _person(monkeypatch, platform_admin=True)
    try:
        row = _row(person.get(f"{_REVIEW}/groups/resources?prefer=builtin").text, _DOT_OP)
        switched = _click(person, row, 'data-control-form="is_enabled"')
        approval = _click(person, switched.text, 'data-control-form="requires_approval"')
        setting = _click(person, approval.text, 'name="enabled" value="off"')
    finally:
        person.stop()

    for answer in (switched, approval, setting):
        assert answer.status_code == 200, answer.text
        assert f'data-op-id="{_DOT_OP}"' in answer.text
    # The row the approval click draws shows the approval on, and it names the
    # level the click stored: ``destructive``.
    control = approval.text[approval.text.index('data-control-form="requires_approval"') :]
    assert 'data-current="true"' in control[: control.index("</form>")]
    assert re.findall(r'<option value="(\w+)"\s*selected', approval.text) == ["destructive"]
    state = _install_state()
    assert state[_DOT_OP] == (True, True, False)
    assert state[_PLAIN_OP] == (False, False, None)
    assert [entry["op_id"] for entry in _audit(OP_EDIT_OP)] == [_DOT_OP, _DOT_OP]
    assert [entry["op_id"] for entry in _audit(OP_TENANT_OPERATION_SETTING)] == [_DOT_OP]


@pytest.mark.parametrize("place", ["resources", "none"])
def test_a_click_on_a_row_whose_op_id_has_a_path_sign_changes_only_that_operation(
    monkeypatch: pytest.MonkeyPatch, place: str
) -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _import(None, spec=_sign_spec(), more=dict.fromkeys(_SIGN_OPS, place))
    page = "/ungrouped" if place == "none" else "/groups/resources"
    find_row = _loose_row if place == "none" else _row
    install_switch = (
        'data-control="ungrouped_is_enabled"'
        if place == "none"
        else 'data-control-form="is_enabled"'
    )
    tenant_off = '"enabled": "off"' if place == "none" else 'name="enabled" value="off"'
    person = _person(monkeypatch, platform_admin=True)
    changed: dict[str, dict[str, tuple[bool, bool, bool | None]]] = {}
    try:
        shown = person.get(f"{_REVIEW}{page}?prefer=builtin").text
        rows = {op_id: find_row(shown, html.escape(op_id)) for op_id in _SIGN_OPS}
        addresses = set(re.findall(r'hx-(?:patch|put|post)="([^"]+)"', "".join(rows.values())))
        for op_id, row in rows.items():
            before = _install_state()
            # Each click is on the row as the answer before it drew it.
            answers = [_click(person, row, install_switch)]
            row = find_row(answers[-1].text, html.escape(op_id))
            if place != "none":
                answers.append(_click(person, row, 'data-control-form="requires_approval"'))
                row = answers[-1].text
                # The row names the level the approval click stored.
                shown_levels = re.findall(r'<option value="(\w+)"\s*selected', row)
                assert shown_levels == ["destructive"], (op_id, shown_levels)
            answers.append(_click(person, row, tenant_off))
            assert [answer.status_code for answer in answers] == [200] * len(answers), op_id
            after = _install_state()
            changed[op_id] = {key: value for key, value in after.items() if before[key] != value}
    finally:
        person.stop()

    # The API file kept every path as an operation of its own.
    assert len(set(_SIGN_OPS)) == len(_SIGN_OPS) == len(rows)
    # Each click changed its own operation, and no other one.
    expected = (True, place != "none", False)
    assert changed == {op_id: {op_id: expected} for op_id in _SIGN_OPS}
    # No address of a row holds a part of an op id: the op id travels in the form.
    assert addresses
    assert not [address for address in addresses if "items" in address or "list" in address]


# ---------------------------------------------------------------------------
# The audit row of the request of a control of one operation
# ---------------------------------------------------------------------------


def _app_with_request_audit() -> FastAPI:
    """The console app of the drawer tests, with the audit row of each request."""
    app = FastAPI()
    app.add_middleware(AuditMiddleware)
    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(UISessionMiddleware)
    app.include_router(build_ui_auth_router())
    app.include_router(build_ui_router())
    return app


def _request_rows() -> list[tuple[str, str, int, object, object]]:
    """Per request to a control of one operation: method, path, status, connector, op id."""
    paths = {_EDIT, _SETTING, _SWITCH}

    async def _do() -> list[tuple[str, str, int, object, object]]:
        async with get_sessionmaker()() as session:
            rows = await session.execute(
                select(AuditLog).where(AuditLog.path.in_(paths)).order_by(AuditLog.occurred_at)
            )
            return [
                (
                    row.method,
                    row.path,
                    row.status_code,
                    row.payload.get("review_connector_id"),
                    row.payload.get("review_op_id"),
                )
                for row in rows.scalars()
            ]

    return asyncio.run(_do())


def test_the_audit_row_of_a_drawer_edit_names_the_connector_and_the_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_import()
    monkeypatch.setattr(registry_review_tests, "_build_app", _app_with_request_audit)
    admin = _person(monkeypatch, platform_admin=True)
    try:
        stored = _send(admin, "PATCH", _EDIT, {**_GROUPED, "is_enabled": "true"})
        # A risk level that is no risk level: the edit is refused.
        refused = _send(admin, "PATCH", _EDIT, {**_LOOSE, "safety_level": "no-such-level"})
        setting = _send(
            admin,
            "PUT",
            _SETTING,
            {**_GROUPED, "enabled": "off", **_IN_GROUP, **_shown(default=True)},
        )
        switch = _send(admin, "PATCH", _SWITCH, {**_LOOSE, "is_enabled": "true"})
    finally:
        admin.stop()
    operator = _person(monkeypatch, TenantRole.OPERATOR)
    try:
        no_role = _send(operator, "PATCH", _EDIT, {**_LOOSE, "is_enabled": "false"})
    finally:
        operator.stop()

    statuses = [answer.status_code for answer in (stored, refused, setting, switch, no_role)]
    assert statuses == [200, 400, 200, 200, 403]
    assert "Edit rejected" in refused.text
    assert _request_rows() == [
        ("PATCH", _EDIT, 200, _CONNECTOR_ID, _OP_ID),
        ("PATCH", _EDIT, 400, _CONNECTOR_ID, _NO_GROUP_OP),
        ("PUT", _SETTING, 200, _CONNECTOR_ID, _OP_ID),
        ("PATCH", _SWITCH, 200, _CONNECTOR_ID, _NO_GROUP_OP),
        ("PATCH", _EDIT, 403, _CONNECTOR_ID, _NO_GROUP_OP),
    ]
    # The refused edits changed nothing.
    assert _enabled(None, _NO_GROUP_OP)
    assert [entry["op_id"] for entry in _audit(OP_EDIT_OP)] == [_OP_ID, _NO_GROUP_OP]
