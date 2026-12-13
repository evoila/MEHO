# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An imported operation runs only under a name that holds the safety rules of its class.

MEHO's code holds a safety floor for the Hetzner Robot vSwitch writes under
the connector's own name (``hetzner`` / ``hetzner-rest``). The same API file
imported under another name gets no floor. The call picks the connector
class from the target, so such a row would run on the Robot connector with
the target's login. MEHO refuses it with ``imported_under_another_name``:

* the call under the other name is refused, and nothing is sent;
* the call under the connector's own name waits for approval;
* a name that holds the same floor is not refused;
* a class with no rule in code runs an import under any name;
* ``preview_dispatch`` gives the same refusal as the call.
"""

from __future__ import annotations

from collections.abc import Iterator
from importlib.resources import files

import pytest
import respx
from sqlalchemy import func, select, update

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.hetzner_robot import (
    ROBOT_CONNECTOR_ID,
    ROBOT_IMPL_ID,
    ROBOT_PRODUCT,
    ROBOT_VERSION,
)
from meho_backplane.connectors.hetzner_robot.ingest_safety import hetzner_robot_safety_floor
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, EndpointDescriptor, Target
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._ingested_owner import IMPORTED_UNDER_ANOTHER_NAME
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.ingest import (
    parse_openapi,
    register_ingested_operations,
    safety_floors,
)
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

#: The other name of the run of the finding: the version label of the API file.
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
    assert f"imported under the name hzx/{ROBOT_VERSION}/hzx-rest" in result.error
    assert f"{ROBOT_PRODUCT}/{ROBOT_VERSION}/{ROBOT_IMPL_ID}" in result.error
    assert "Import the description under the connector's own name" in result.error


@pytest.mark.asyncio
async def test_the_connectors_own_name_waits_for_approval() -> None:
    target = await _setup((ROBOT_PRODUCT, ROBOT_VERSION, ROBOT_IMPL_ID), _OTHER)

    status, _code, sent = await _call(target, ROBOT_CONNECTOR_ID)

    assert (status, sent) == ("awaiting_approval", 0)
    assert await _approval_count() == 1


@pytest.mark.asyncio
async def test_a_name_that_holds_the_same_floor_is_not_refused() -> None:
    """A second name with the same floor (like the two names of one product) waits too."""
    register_ingest_safety_floor(
        product="hzx", impl_id="hzx-rest", floor=hetzner_robot_safety_floor
    )
    target = await _setup(_OTHER)

    status, _code, sent = await _call(target, _OTHER_CONNECTOR_ID)

    assert (status, sent) == ("awaiting_approval", 0)


@pytest.mark.asyncio
async def test_a_class_with_no_rule_in_code_runs_an_import_under_any_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delitem(safety_floors._FLOORS, (ROBOT_PRODUCT, ROBOT_IMPL_ID))
    target = await _setup(_OTHER)

    status, code, sent = await _call(target, _OTHER_CONNECTOR_ID)

    assert (status, code, sent) == ("ok", None, 1)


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
