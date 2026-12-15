# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The console's probes store a result only for a target that did not change during the probe.

Adversary tests of the two console entrances that end in ``finish_probe``:
the re-probe (``POST /ui/connectors/{name}/probe``) and the connection check
(``POST /ui/connectors/{name}/test-connection``). A signed-in console page
sees the whole tenant. While the made-up connector detects the target, ONE
fact of the target changes:

* a soft delete: the answer is the one of the same request made right after,
  when the target is gone; nothing is stored;
* a host, a port, a TLS setting, the preferred connector or the version:
  the page says to probe again; nothing is stored;
* nothing: the result is stored (the control).
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime
from typing import Any

import pytest

from meho_backplane.auth.operator import TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import deregister_connector_v2, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target as TargetORM
from tests._targets_helpers import _insert_target
from tests.test_ui_operations import (
    _OP_ADMIN,
    _TENANT_A,
    _bff_env,
    _client_with_role_and_csrf,
    _csrf_headers,
    _seed_tenant,
    _wait_for_the_answer,
)

# The fixtures this module takes from the console test module (autouse ones).
__all__ = ["_bff_env", "_wait_for_the_answer"]

_PRODUCT = "consolebox"
#: What happens while the connector detects a target, as another login would do it.
_WHILE: list[Callable[[], Awaitable[None]]] = []
_ASKED: list[str] = []


class _ConsoleBox(Connector):
    """A made-up connector whose detection runs the changes of :data:`_WHILE`."""

    product = _PRODUCT
    version = "1.0"
    #: The connector needs no credential, so the connection check goes on to the probe.
    credential_ways = ()

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:
        _ASKED.append(str(target.name))
        for change in _WHILE:
            await change()
        return FingerprintResult(
            vendor="example-vendor",
            product=_PRODUCT,
            version="2.4.1",
            build=None,
            reachable=True,
            probed_at=datetime.now(UTC),
            probe_method="fake",
        )

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:
        raise NotImplementedError


class _ConsoleBoxRest(_ConsoleBox):
    impl_id = "consolebox-rest"


class _ConsoleBoxSoap(_ConsoleBox):
    impl_id = "consolebox-soap"


@pytest.fixture(autouse=True)
def _connectors() -> Iterator[None]:
    _WHILE.clear()
    _ASKED.clear()
    for cls in (_ConsoleBoxRest, _ConsoleBoxSoap):
        register_connector_v2(product=_PRODUCT, version="1.0", impl_id=cls.impl_id, cls=cls)
    _seed_tenant(_TENANT_A, "tenant-a")
    yield
    for cls in (_ConsoleBoxRest, _ConsoleBoxSoap):
        deregister_connector_v2(product=_PRODUCT, version="1.0", impl_id=cls.impl_id)


def _target(name: str) -> Any:
    return asyncio.run(
        _insert_target(
            tenant_id=_TENANT_A,
            name=name,
            product=_PRODUCT,
            host=f"{name}.example.test",
            preferred_impl_id="consolebox-rest",
        )
    )


def _while_probing(target_id: uuid.UUID, field: str, value: Any) -> None:
    async def _change() -> None:
        async with get_sessionmaker()() as session, session.begin():
            row = await session.get(TargetORM, target_id)
            assert row is not None
            setattr(row, field, datetime.now(UTC) if value == "now" else value)

    _WHILE.append(_change)


def _stored(target_id: uuid.UUID) -> Any:
    async def _do() -> Any:
        async with get_sessionmaker()() as session:
            row = await session.get(TargetORM, target_id)
        assert row is not None
        return row.fingerprint

    return asyncio.run(_do())


def _post(name: str, entrance: str) -> Any:
    client, mock, csrf = _client_with_role_and_csrf(
        tenant_id=_TENANT_A, operator_sub=_OP_ADMIN, role=TenantRole.TENANT_ADMIN
    )
    path = "probe" if entrance == "re-probe" else "test-connection"
    with mock:
        return client.post(f"/ui/connectors/{name}/{path}", headers=_csrf_headers(csrf), data={})


_ENTRANCES = pytest.mark.parametrize("entrance", ["re-probe", "connection-check"])
_CHANGES = {
    "host": ("host", "moved.example.test"),
    "port": ("port", 61999),
    "tls-setting": ("verify_tls", False),
    "preferred-connector": ("preferred_impl_id", "consolebox-soap"),
    "version": ("version", "9.9"),
}


@_ENTRANCES
@pytest.mark.parametrize("change", sorted(_CHANGES))
def test_a_console_probe_of_a_target_that_changed_stores_nothing(
    entrance: str, change: str
) -> None:
    row = _target(f"console-{change}-{entrance}")
    _while_probing(row.id, *_CHANGES[change])

    response = _post(row.name, entrance)

    assert [row.name] == _ASKED
    assert _stored(row.id) is None, response.text
    assert "moved.example.test" not in response.text


def test_a_console_re_probe_of_a_target_deleted_during_it_answers_like_right_after() -> None:
    row = _target("console-gone-re-probe")
    _while_probing(row.id, "deleted_at", "now")

    gone = _post(row.name, "re-probe")
    _WHILE.clear()
    after = _post(row.name, "re-probe")

    assert (gone.status_code, gone.text) == (after.status_code, after.text)
    assert _stored(row.id) is None


def test_a_check_on_a_target_removed_during_it_shows_a_failed_step_and_stores_nothing() -> None:
    """A console connection check on a target removed during the check shows the step as failed."""
    row = _target("console-gone-check")
    _while_probing(row.id, "deleted_at", "now")

    response = _post(row.name, "connection-check")

    assert response.status_code == 200, response.text
    assert 'data-step-state="failed"' in response.text
    assert "2. Product and version" in response.text
    assert _stored(row.id) is None


@_ENTRANCES
def test_a_newer_probe_result_stored_during_a_console_probe_stays(entrance: str) -> None:
    """Another probe stores a newer detected version while this one runs: the newer one stays."""
    row = _target(f"console-newer-{entrance}")
    newer = {"vendor": "example-vendor", "product": _PRODUCT, "version": "3.0", "reachable": True}
    _while_probing(row.id, "fingerprint", newer)

    response = _post(row.name, entrance)

    assert (_stored(row.id) or {}).get("version") == "3.0", response.text


@_ENTRANCES
@pytest.mark.parametrize(("field", "stores"), [("connection_changed_at", False), ("notes", True)])
def test_a_new_credential_during_a_console_probe_stores_nothing(
    entrance: str, field: str, stores: bool
) -> None:
    """A new credential under the same secret path moves the change time; a new note does not."""
    row = _target(f"console-{field}-{entrance}")
    _while_probing(row.id, field, "now" if field == "connection_changed_at" else "a new note")

    response = _post(row.name, entrance)

    assert (_stored(row.id) is not None) is stores, response.text


def test_a_re_probe_whose_name_then_fits_two_targets_answers_like_right_after() -> None:
    """The probed target goes away; its name is the alias of two other targets."""
    row = _target("console-two-alias")
    for twin in ("console-alias-one", "console-alias-two"):
        asyncio.run(
            _insert_target(
                tenant_id=_TENANT_A,
                name=twin,
                aliases=[row.name],
                product=_PRODUCT,
                host=f"{twin}.example.test",
            )
        )
    _while_probing(row.id, "deleted_at", "now")

    gone = _post(row.name, "re-probe")
    _WHILE.clear()
    after = _post(row.name, "re-probe")

    assert (gone.status_code, gone.text) == (after.status_code, after.text)
    assert "The target changed" not in gone.text
    assert _stored(row.id) is None


@_ENTRANCES
def test_a_console_probe_of_an_unchanged_target_stores_the_result(entrance: str) -> None:
    """The control: no over-blocking."""
    row = _target(f"console-kept-{entrance}")

    response = _post(row.name, entrance)

    assert (_stored(row.id) or {}).get("version") == "2.4.1", response.text


def test_a_first_connection_check_of_a_name_no_target_has_is_a_json_404() -> None:
    """The record of a first call: the route's own lookup answers before any probe."""
    response = _post("console-no-such-target", "connection-check")

    assert response.status_code == 404, response.text
    assert response.headers["content-type"].startswith("application/json"), response.headers
    assert response.json()["detail"]["error"] == "no_target", response.text
    assert _ASKED == []
