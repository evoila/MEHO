# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An imported operation runs only under one of its connector class's own names.

MEHO's code holds a safety floor for the Hetzner Robot vSwitch writes under
the connector's own name (``hetzner`` / ``hetzner-rest``). The same API file
imported under another name gets no floor. The call picks the connector
class from the target. Another name, with no floor in code: MEHO refuses it
with ``imported_under_another_name``. The rule compares no rule sets: an
import runs only under a name the class registers, in the view of the
target's tenant.

* the call under another name is refused, nothing is sent, and the refusal
  has its audit row;
* the call under the connector's own name waits for approval;
* another version label of the own name passes the name check (the
  Robot floor of this file does not read the version, so the call waits);
* a name with the same floor is refused;
* ``preview_dispatch`` gives the same refusal as the call;
* a class registered for one tenant: its own name runs, another name is
  refused, also when the class holds a per-call mark;
* a class with only catalog facts, or a safety overlay in another order:
  only its own name runs.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from importlib.resources import files

import pytest
import respx
from sqlalchemy import func, select, update

from meho_backplane import op_classes
from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.adapters.http import HttpConnector
from meho_backplane.connectors.hetzner_robot import (
    ROBOT_CONNECTOR_ID,
    ROBOT_IMPL_ID,
    ROBOT_PRODUCT,
    ROBOT_VERSION,
)
from meho_backplane.connectors.hetzner_robot.ingest_safety import hetzner_robot_safety_floor
from meho_backplane.connectors.registry import register_connector_v2, set_tenant_connector
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor, Target
from meho_backplane.op_classes import declare_per_call_approval
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._ingested_owner import (
    IMPORTED_UNDER_ANOTHER_NAME,
    import_name_refusal,
)
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.ingest import catalog as catalog_module
from meho_backplane.operations.ingest import parse_openapi, register_ingested_operations
from meho_backplane.operations.ingest.catalog import parse_catalog
from meho_backplane.operations.ingest.safety_floors import register_ingest_safety_floor
from meho_backplane.settings import get_settings

from ._confirmed_facts import confirm_imported_rows
from ._robot_vswitch_fixtures import (
    ADD_OP,
    BASE_URL,
    SPEC_RESOURCE,
    VSWITCH_ID,
    install_connector,
    make_embedding_service,
    make_operator,
    membership_params,
    register_robot_connector,
    seed_target,
)

#: Another name, with no floor in code, with the version label of the API file.
_OTHER = ("hzx", ROBOT_VERSION, "hzx-rest")
_OTHER_CONNECTOR_ID = f"hzx-rest-{ROBOT_VERSION}"
_MEMBERSHIP_PATH = f"/vswitch/{VSWITCH_ID}/server"


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    register_robot_connector()
    yield
    reset_dispatcher_caches()
    get_settings.cache_clear()


def _console_operator() -> Operator:
    """An Operator in the web console: a ``caution`` write of theirs runs at once."""
    return make_operator("web-operator").model_copy(
        update={"web_session": True, "token_checked": True}
    )


async def _import(product: str, version: str, impl_id: str) -> None:
    """Import the shipped Robot file under this name, switch on the add, confirm its facts."""
    content = files("meho_backplane.operations.ingest.specs").joinpath(SPEC_RESOURCE)
    operations = parse_openapi(
        f"https://specs.example.test/{SPEC_RESOURCE}",
        spec_source=f"spec:{SPEC_RESOURCE}",
        content=content.read_text(encoding="utf-8"),
    )
    await register_ingested_operations(
        product=product,
        version=version,
        impl_id=impl_id,
        spec_source=SPEC_RESOURCE,
        operations=operations,
        embedding_service=make_embedding_service(),
    )
    async with get_sessionmaker()() as session:
        await session.execute(
            update(EndpointDescriptor)
            .where(
                EndpointDescriptor.product == product,
                EndpointDescriptor.impl_id == impl_id,
                EndpointDescriptor.op_id == ADD_OP,
            )
            .values(is_enabled=True)
        )
        await session.commit()
    await confirm_imported_rows()


async def _approval_count() -> int:
    async with get_sessionmaker()() as session:
        count = await session.execute(select(func.count()).select_from(ApprovalRequest))
        return int(count.scalar_one())


async def _call(target: Target, connector_id: str) -> tuple[str, object, int]:
    """Call the add as a console Operator; return status, error code and sends to Robot."""
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        route = mock.route(method="POST", path=_MEMBERSHIP_PATH).respond(200, json={})
        result = await dispatch(
            operator=_console_operator(),
            connector_id=connector_id,
            op_id=ADD_OP,
            target=target,
            params=membership_params(1),
        )
    return result.status, (result.extras or {}).get("error_code"), route.call_count


async def _setup(*names: tuple[str, str, str]) -> Target:
    for name in names:
        await _import(*name)
    target = await seed_target()
    install_connector()
    return target


@pytest.mark.asyncio
async def test_an_import_under_another_name_is_refused_and_sends_nothing() -> None:
    target = await _setup((ROBOT_PRODUCT, ROBOT_VERSION, ROBOT_IMPL_ID), _OTHER)

    status, code, sent = await _call(target, _OTHER_CONNECTOR_ID)

    assert (status, code, sent) == ("error", IMPORTED_UNDER_ANOTHER_NAME, 0)
    assert await _approval_count() == 0
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(select(AuditLog).where(AuditLog.path == ADD_OP))).all()
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "denied"
    assert rows[0].payload["error"]["error_code"] == IMPORTED_UNDER_ANOTHER_NAME


@pytest.mark.asyncio
async def test_the_refusal_names_the_import_and_the_connectors_own_name() -> None:
    target = await _setup(_OTHER)

    async with respx.mock(base_url=BASE_URL, assert_all_called=False):
        result = await dispatch(
            operator=_console_operator(),
            connector_id=_OTHER_CONNECTOR_ID,
            op_id=ADD_OP,
            target=target,
            params=membership_params(1),
        )

    assert result.error is not None
    assert result.error.startswith(f"{IMPORTED_UNDER_ANOTHER_NAME}: ")
    assert "imported under the name hzx/hzx-rest" in result.error
    assert f"{ROBOT_PRODUCT}/{ROBOT_IMPL_ID}" in result.error
    assert "Import the description under a name the connector registers" in result.error


@pytest.mark.asyncio
async def test_the_connectors_own_name_waits_for_approval() -> None:
    target = await _setup((ROBOT_PRODUCT, ROBOT_VERSION, ROBOT_IMPL_ID), _OTHER)

    status, _code, sent = await _call(target, ROBOT_CONNECTOR_ID)

    assert (status, sent) == ("awaiting_approval", 0)
    assert await _approval_count() == 1


@pytest.mark.asyncio
async def test_another_version_label_of_the_own_name_passes_the_name_check() -> None:
    """The name check passes for a version label in the own name's line.

    The Robot floor does not read the version, so the call waits for approval.
    """
    other_version = (ROBOT_PRODUCT, "2026.04.1", ROBOT_IMPL_ID)
    target = await _setup(other_version)

    status, _code, sent = await _call(target, f"{ROBOT_IMPL_ID}-2026.04.1")

    assert (status, sent) == ("awaiting_approval", 0)
    assert await _approval_count() == 1


@pytest.mark.asyncio
async def test_a_name_with_the_same_floor_is_refused() -> None:
    register_ingest_safety_floor(
        product="hzx", impl_id="hzx-rest", floor=hetzner_robot_safety_floor
    )
    target = await _setup(_OTHER)

    status, code, sent = await _call(target, _OTHER_CONNECTOR_ID)

    assert (status, code, sent) == ("error", IMPORTED_UNDER_ANOTHER_NAME, 0)


@pytest.mark.asyncio
async def test_the_preview_gives_the_same_refusal_as_the_call() -> None:
    target = await _setup((ROBOT_PRODUCT, ROBOT_VERSION, ROBOT_IMPL_ID), _OTHER)

    refused = await preview_dispatch(
        operator=_console_operator(),
        connector_id=_OTHER_CONNECTOR_ID,
        op_id=ADD_OP,
        target=target,
        params=membership_params(1),
    )
    own = await preview_dispatch(
        operator=_console_operator(),
        connector_id=ROBOT_CONNECTOR_ID,
        op_id=ADD_OP,
        target=target,
        params=membership_params(1),
    )

    assert refused["status"] == "error", refused
    assert refused["extras"]["error_code"] == IMPORTED_UNDER_ANOTHER_NAME
    assert own.get("extras", {}).get("error_code") != IMPORTED_UNDER_ANOTHER_NAME, own


class _SampleConnector(HttpConnector):
    """A connector class that runs imported operations."""

    product = "sample"
    version = "1.0"
    impl_id = "sample-rest"
    supported_version_range = ">=1.0,<2.0"
    accepts_ingested_operations = True


def test_a_tenants_own_class_runs_only_under_its_own_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A class registered for one tenant, with a per-call mark on its own name."""
    tenant = uuid.uuid4()
    # The mark lives only for this test: the set of marks is put back after it.
    monkeypatch.setattr(op_classes, "_CONNECTOR_PER_CALL", set())
    declare_per_call_approval(("POST:/items",), product="sample", impl_id="sample-rest")
    set_tenant_connector(
        tenant_id=tenant,
        product="sample",
        version="1.0",
        impl_id="sample-rest",
        cls=_SampleConnector,
    )

    own = import_name_refusal(
        _SampleConnector, product="sample", impl_id="sample-rest", tenant_id=tenant
    )
    other = import_name_refusal(
        _SampleConnector, product="other", impl_id="other-rest", tenant_id=tenant
    )
    another_tenant = import_name_refusal(
        _SampleConnector,
        product="sample",
        impl_id="sample-rest",
        tenant_id=uuid.uuid4(),
    )

    assert own is None
    assert other is not None
    assert "other/other-rest" in other
    assert "sample/sample-rest" in other
    assert another_tenant is not None


def _catalog_entry(product: str, impl_id: str, block: str) -> str:
    return (
        f'  - product: {product}\n    version: "1.0"\n    impl_id: {impl_id}\n'
        f"    requires_connector_class: _SampleConnector\n{block}"
    )


_RULE_POST = (
    "      - method: POST\n        path: /items\n"
    "        safety_level: dangerous\n        requires_approval: true\n"
)
_RULE_DELETE = (
    "      - method: DELETE\n        path: /items/*\n"
    "        safety_level: destructive\n        requires_approval: true\n"
)
_FACTS = (
    "    attributes_overlay:\n      - method: POST\n        path: /items\n"
    "        effect: change\n        credential: null\n        changes_rights: false\n"
    "        caller_address: false\n        cannot_be_undone: false\n"
    "        runs_caller_code: true\n        turns_off_safeguard: false\n"
    "        interrupts_service: false\n        deletes: false\n"
)


def _serve(monkeypatch: pytest.MonkeyPatch, *entries: str) -> None:
    catalog = parse_catalog("entries:\n" + "".join(entries))
    monkeypatch.setattr(catalog_module, "load_catalog", lambda: catalog)


@pytest.mark.parametrize(
    "block",
    [
        pytest.param(_FACTS, id="catalog-facts-only"),
        pytest.param("    safety_overlay:\n" + _RULE_POST + _RULE_DELETE, id="safety-overlay"),
    ],
)
def test_a_class_with_catalog_rules_runs_only_its_own_name(
    monkeypatch: pytest.MonkeyPatch, block: str
) -> None:
    """The twin has the same rules in another order: only the own name runs."""
    twin_block = block.replace(_RULE_POST + _RULE_DELETE, _RULE_DELETE + _RULE_POST)
    _serve(
        monkeypatch,
        _catalog_entry("sample", "sample-rest", block),
        _catalog_entry("twin", "twin-rest", twin_block),
    )
    register_connector_v2(
        product="sample", version="1.0", impl_id="sample-rest", cls=_SampleConnector
    )

    own = import_name_refusal(
        _SampleConnector, product="sample", impl_id="sample-rest", tenant_id=None
    )
    twin = import_name_refusal(
        _SampleConnector, product="twin", impl_id="twin-rest", tenant_id=None
    )

    assert own is None
    assert twin is not None
    assert "twin/twin-rest" in twin


def test_a_class_owns_only_the_names_it_registers() -> None:
    """A declared name counts only through a product wildcard row of the same product."""
    register_connector_v2(
        product="sample", version="1.0", impl_id="sample-alt", cls=_SampleConnector
    )

    declared = import_name_refusal(
        _SampleConnector, product="sample", impl_id="sample-rest", tenant_id=None
    )
    registered = import_name_refusal(
        _SampleConnector, product="sample", impl_id="sample-alt", tenant_id=None
    )
    register_connector_v2(product="sample", version="", impl_id="", cls=_SampleConnector)
    through_the_wildcard = import_name_refusal(
        _SampleConnector, product="sample", impl_id="sample-rest", tenant_id=None
    )

    assert declared is not None
    assert "sample/sample-rest" in declared
    assert "sample/sample-alt" in declared
    assert registered is None
    assert through_the_wildcard is None
