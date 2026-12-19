# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A stored imported operation runs only when its import ran the catalog's rules.

Since #8172 an import runs the catalog's safety rules under the catalog
version its label belongs to, stores that version on each row
(``rules_version``), and refuses a label that belongs to no catalog
version. Rows that an older release stored are still in the database:

* a row under a label that belongs to no catalog version (an older release
  took ``0.2.0`` when the catalog knows ``0.1.0`` only) is refused with
  ``unknown_version_label``;
* a row stored under a more exact label before MEHO kept the rules version
  (``9.0.2`` for ``9.0``, ``rules_version`` empty) is refused with
  ``rules_not_applied``, until the API file is imported again.

Both are refused before any approval request and any vendor call, by the
call and by the preview, and the row stays stored.

The tests use the Hetzner Robot connector and a catalog row ``2026.04``
for it, served by the test. Importing before the catalog row is served
stands for the older release.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from importlib.resources import files

import pytest
import respx
from sqlalchemy import func, select, update

from meho_backplane.auth.operator import Operator
from meho_backplane.connectors.hetzner_robot import ROBOT_IMPL_ID, ROBOT_PRODUCT
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest, AuditLog, EndpointDescriptor, Target
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._ingested_owner import (
    RULES_NOT_APPLIED,
    UNKNOWN_VERSION_LABEL,
    stored_rules_refusal,
)
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations.ingest import catalog as catalog_module
from meho_backplane.operations.ingest import parse_openapi, register_ingested_operations
from meho_backplane.operations.ingest.catalog import parse_catalog
from meho_backplane.settings import get_settings

from ._confirmed_facts import confirm_imported_rows
from ._robot_vswitch_fixtures import (
    ADD_OP,
    BASE_URL,
    ROBOT_HOST,
    SPEC_RESOURCE,
    TENANT,
    VSWITCH_ID,
    install_connector,
    make_embedding_service,
    make_operator,
    membership_params,
    register_robot_connector,
    seed_target,
)

_CATALOG_VERSION = "2026.04"
_UNKNOWN = "2099.01"
_PATCH = "2026.04.1"
_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-0000000b0023")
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


def _serve_catalog(monkeypatch: pytest.MonkeyPatch, *versions: str) -> None:
    """From now on the catalog has one Robot row per version (``2026.04`` by default)."""
    catalog = parse_catalog(
        "entries:\n"
        + "".join(
            f"  - product: {ROBOT_PRODUCT}\n"
            f'    version: "{version}"\n'
            f"    impl_id: {ROBOT_IMPL_ID}\n"
            "    requires_connector_class: HetznerRobotConnector\n"
            for version in versions or (_CATALOG_VERSION,)
        )
    )
    monkeypatch.setattr(catalog_module, "load_catalog", lambda: catalog)


def _console_operator(tenant_id: uuid.UUID = TENANT) -> Operator:
    """An Operator in the web console: a ``caution`` write of theirs runs at once."""
    return make_operator("web-operator").model_copy(
        update={"web_session": True, "token_checked": True, "tenant_id": tenant_id}
    )


async def _import(
    version: str,
    *,
    tenant_id: uuid.UUID | None = None,
    level: tuple[str, bool] | None = ("caution", False),
) -> None:
    """Import the Robot file under *version* and switch on the add, stored too weak.

    The add is set to *level* (risk level, waits for approval): by default
    ``caution`` with no approval, as the import of an older release stored
    it under a label with no rules. With ``None`` the add keeps the level
    the import gave it.
    """
    content = files("meho_backplane.operations.ingest.specs").joinpath(SPEC_RESOURCE)
    operations = parse_openapi(
        f"https://specs.example.test/{SPEC_RESOURCE}",
        spec_source=f"spec:{SPEC_RESOURCE}",
        content=content.read_text(encoding="utf-8"),
    )
    await register_ingested_operations(
        product=ROBOT_PRODUCT,
        version=version,
        impl_id=ROBOT_IMPL_ID,
        spec_source=SPEC_RESOURCE,
        operations=operations,
        embedding_service=make_embedding_service(),
        tenant_id=tenant_id,
    )
    async with get_sessionmaker()() as session:
        await session.execute(
            update(EndpointDescriptor)
            .where(
                EndpointDescriptor.version == version,
                EndpointDescriptor.impl_id == ROBOT_IMPL_ID,
                EndpointDescriptor.op_id == ADD_OP,
            )
            .values(
                is_enabled=True,
                **(
                    {"safety_level": level[0], "requires_approval": level[1]}
                    if level is not None
                    else {}
                ),
            )
        )
        await session.commit()
    await confirm_imported_rows()


async def _seed_other_tenant_target() -> Target:
    target = Target(
        tenant_id=_OTHER_TENANT,
        name="robot-other-tenant",
        aliases=[],
        product="hetzner",
        host=ROBOT_HOST,
        port=443,
        fqdn=None,
        secret_ref="hetzner/robot-other-tenant",
        auth_model="shared_service_account",
        vpn_required=False,
        extras={},
        fingerprint={"vendor": "hetzner", "product": "robot-webservice", "reachable": True},
        notes="seeded by test_ingested_stored_label_rules",
    )
    async with get_sessionmaker()() as session:
        session.add(target)
        await session.commit()
        await session.refresh(target)
    return target


async def _call(
    target: Target, version: str, operator: Operator | None = None, *, approved: bool = False
) -> tuple[str, object, int, str | None]:
    """Call the add; return status, error code, sends to Robot and the error text."""
    async with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        route = mock.route(method="POST", path=_MEMBERSHIP_PATH).respond(200, json={})
        result = await dispatch(
            operator=operator or _console_operator(),
            connector_id=f"{ROBOT_IMPL_ID}-{version}",
            op_id=ADD_OP,
            target=target,
            params=membership_params(1),
            _approved=approved,
        )
    code = (result.extras or {}).get("error_code")
    return result.status, code, route.call_count, result.error


async def _count(model: type[ApprovalRequest] | type[EndpointDescriptor]) -> int:
    async with get_sessionmaker()() as session:
        return int((await session.execute(select(func.count()).select_from(model))).scalar_one())


async def _audit_rows() -> list[AuditLog]:
    async with get_sessionmaker()() as session:
        return list((await session.scalars(select(AuditLog).where(AuditLog.path == ADD_OP))).all())


# ---------------------------------------------------------------------------
# The rule
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "rules_version", "code"),
    [
        pytest.param(_CATALOG_VERSION, None, None, id="catalog-label-stored-before"),
        pytest.param(_CATALOG_VERSION, _CATALOG_VERSION, None, id="catalog-label"),
        pytest.param(_PATCH, _CATALOG_VERSION, None, id="patch-label-with-rules"),
        pytest.param(_PATCH, None, RULES_NOT_APPLIED, id="patch-label-stored-before"),
        pytest.param(_UNKNOWN, None, UNKNOWN_VERSION_LABEL, id="unknown-label"),
        pytest.param(_PATCH, "2025.01", UNKNOWN_VERSION_LABEL, id="rules-version-gone"),
        pytest.param("2026.4", None, UNKNOWN_VERSION_LABEL, id="other-spelling"),
        pytest.param("latest", None, UNKNOWN_VERSION_LABEL, id="word-label"),
        pytest.param("", None, UNKNOWN_VERSION_LABEL, id="empty-label"),
    ],
)
def test_a_stored_row_runs_only_when_its_import_ran_the_catalog_rules(
    monkeypatch: pytest.MonkeyPatch, version: str, rules_version: str | None, code: str | None
) -> None:
    _serve_catalog(monkeypatch)

    refusal = stored_rules_refusal(
        product=ROBOT_PRODUCT, version=version, impl_id=ROBOT_IMPL_ID, rules_version=rules_version
    )

    assert (refusal[0] if refusal else None) == code


@pytest.mark.parametrize(
    ("version", "rules_version", "code"),
    [
        pytest.param(_PATCH, _CATALOG_VERSION, RULES_NOT_APPLIED, id="catalog-took-the-patch-row"),
        pytest.param(_PATCH, _PATCH, None, id="patch-rules"),
        pytest.param(_CATALOG_VERSION, _CATALOG_VERSION, None, id="catalog-label"),
        pytest.param(_CATALOG_VERSION, _PATCH, RULES_NOT_APPLIED, id="rules-of-another-label"),
    ],
)
def test_a_stored_rules_version_must_be_the_one_of_todays_catalog(
    monkeypatch: pytest.MonkeyPatch, version: str, rules_version: str, code: str | None
) -> None:
    """The catalog took a more exact row after the import: its rules did not run."""
    _serve_catalog(monkeypatch, _CATALOG_VERSION, _PATCH)

    refusal = stored_rules_refusal(
        product=ROBOT_PRODUCT, version=version, impl_id=ROBOT_IMPL_ID, rules_version=rules_version
    )

    assert (refusal[0] if refusal else None) == code
    if refusal is not None:
        assert "Those rules did not run on it" in refusal[1]
        assert "imported again under the same label" in refusal[1]


def test_a_stored_rules_version_is_refused_when_the_catalog_has_no_row_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The catalog dropped every row of the product: MEHO cannot tell which rules hold."""
    other_product_only = parse_catalog(
        "entries:\n"
        "  - product: other-product\n"
        '    version: "1.0"\n'
        "    impl_id: other-rest\n"
        "    requires_connector_class: OtherConnector\n"
    )
    monkeypatch.setattr(catalog_module, "load_catalog", lambda: other_product_only)

    refusal = stored_rules_refusal(
        product=ROBOT_PRODUCT,
        version=_PATCH,
        impl_id=ROBOT_IMPL_ID,
        rules_version=_CATALOG_VERSION,
    )

    assert refusal is not None
    assert refusal[0] == UNKNOWN_VERSION_LABEL
    assert "under no version any more" in refusal[1]


@pytest.mark.parametrize(
    ("version", "rules_version", "code"),
    [
        pytest.param("0.2.0", None, UNKNOWN_VERSION_LABEL, id="other-label"),
        pytest.param("0.1.0", None, None, id="catalog-label-stored-before"),
        pytest.param("0.1.0", "0.1.0", None, id="catalog-label"),
    ],
)
def test_the_shipped_catalog_refuses_the_automation_add_on_under_another_label(
    version: str, rules_version: str | None, code: str | None
) -> None:
    """The reported case: the add-on's allow list and floor hold for ``0.1.0`` only."""
    refusal = stored_rules_refusal(
        product="mehoauto", version=version, impl_id="mehoauto-rest", rules_version=rules_version
    )

    assert (refusal[0] if refusal else None) == code
    if refusal is not None:
        assert "under the versions 0.1.0 only" in refusal[1]


def test_a_product_with_no_catalog_row_is_not_checked() -> None:
    assert (
        stored_rules_refusal(
            product="no-catalog-product", version="0.7", impl_id="nc-rest", rules_version=None
        )
        is None
    )


# ---------------------------------------------------------------------------
# A row under a label of no catalog version
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_call_of_a_row_under_an_unknown_label_is_refused_and_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _import(_UNKNOWN)
    target = await seed_target()
    install_connector()
    rows_before = await _count(EndpointDescriptor)
    _serve_catalog(monkeypatch)

    status, code, sent, error = await _call(target, _UNKNOWN)

    assert (status, code, sent) == ("error", UNKNOWN_VERSION_LABEL, 0)
    assert error is not None
    assert f"under the versions {_CATALOG_VERSION} only" in error
    assert "Import the API file under a label that starts with one of these versions" in error
    assert await _count(ApprovalRequest) == 0
    (row,) = await _audit_rows()
    assert row.payload["result_status"] == "denied"
    assert row.payload["error"]["error_code"] == UNKNOWN_VERSION_LABEL
    # Nothing is deleted: the rows stay stored.
    assert await _count(EndpointDescriptor) == rows_before


@pytest.mark.asyncio
async def test_the_preview_gives_the_same_refusal_and_writes_no_audit_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _import(_UNKNOWN)
    target = await seed_target()
    install_connector()
    _serve_catalog(monkeypatch)

    with respx.mock(base_url=BASE_URL, assert_all_called=False) as mock:
        route = mock.route(method="POST", path=_MEMBERSHIP_PATH).respond(200, json={})
        envelope = await preview_dispatch(
            operator=_console_operator(),
            connector_id=f"{ROBOT_IMPL_ID}-{_UNKNOWN}",
            op_id=ADD_OP,
            target=target,
            params=membership_params(1),
        )

    assert envelope["status"] == "error", envelope
    assert envelope["extras"]["error_code"] == UNKNOWN_VERSION_LABEL
    assert route.call_count == 0
    assert await _audit_rows() == []


# ---------------------------------------------------------------------------
# A row under a more exact label, stored before MEHO kept the rules version
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_row_stored_before_the_rules_version_is_refused_until_imported_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await _import(_PATCH)
    target = await seed_target()
    install_connector()
    _serve_catalog(monkeypatch)

    status, code, sent, error = await _call(target, _PATCH)

    assert (status, code, sent) == ("error", RULES_NOT_APPLIED, 0)
    assert error is not None
    assert f"the safety rules of version '{_CATALOG_VERSION}' did not run on it" in error
    assert "imported again under the same label" in error
    assert await _count(ApprovalRequest) == 0

    # The fix: one new import under the same label, nothing set by hand.
    # The import stores the rules version, and the Robot floor makes the add
    # wait for approval again.
    await _import(_PATCH, level=None)
    async with get_sessionmaker()() as session:
        row = (
            await session.execute(
                select(
                    EndpointDescriptor.rules_version,
                    EndpointDescriptor.safety_level,
                    EndpointDescriptor.requires_approval,
                ).where(EndpointDescriptor.op_id == ADD_OP)
            )
        ).one()
    assert tuple(row) == (_CATALOG_VERSION, "dangerous", True)

    status, code, sent, _error = await _call(target, _PATCH)

    assert (status, sent) == ("awaiting_approval", 0), code
    assert await _count(ApprovalRequest) == 1


@pytest.mark.asyncio
async def test_a_row_under_the_catalog_label_is_not_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The control: a row stored under the catalog's own label keeps working."""
    await _import(_CATALOG_VERSION)
    target = await seed_target()
    install_connector()
    _serve_catalog(monkeypatch)

    status, code, sent, _error = await _call(target, _CATALOG_VERSION)

    assert code not in {UNKNOWN_VERSION_LABEL, RULES_NOT_APPLIED}
    assert (status, sent) == ("ok", 1)


# ---------------------------------------------------------------------------
# A row that waits for approval, and an approved run
# ---------------------------------------------------------------------------


async def _store_refused_row(case: str, monkeypatch: pytest.MonkeyPatch) -> str:
    """Store the add as an older release did for *case*, waiting for approval; return its label."""
    version = _UNKNOWN if case == UNKNOWN_VERSION_LABEL else _PATCH
    await _import(version, level=("dangerous", True))
    _serve_catalog(monkeypatch)
    return version


@pytest.mark.parametrize("case", [UNKNOWN_VERSION_LABEL, RULES_NOT_APPLIED])
@pytest.mark.asyncio
async def test_a_row_that_waits_for_approval_is_refused_before_an_approval_request(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """A row stored as ``dangerous`` with approval: no approval request is made for it."""
    version = await _store_refused_row(case, monkeypatch)
    target = await seed_target()
    install_connector()

    status, code, sent, _error = await _call(target, version)

    assert (status, code, sent) == ("error", case, 0)
    assert await _count(ApprovalRequest) == 0
    (row,) = await _audit_rows()
    assert row.payload["result_status"] == "denied"
    assert row.payload["error"]["error_code"] == case


@pytest.mark.parametrize("case", [UNKNOWN_VERSION_LABEL, RULES_NOT_APPLIED])
@pytest.mark.asyncio
async def test_an_approved_run_of_a_refused_row_sends_nothing(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """A person approved the call before the upgrade: the run is refused all the same."""
    version = await _store_refused_row(case, monkeypatch)
    target = await seed_target()
    install_connector()

    status, code, sent, _error = await _call(target, version, approved=True)

    assert (status, code, sent) == ("error", case, 0)
    (row,) = await _audit_rows()
    assert row.payload["result_status"] == "denied"
    assert row.payload["error"]["error_code"] == case


# ---------------------------------------------------------------------------
# Two tenants
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_each_tenant_is_judged_by_its_own_row(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both tenants imported under the same patch label; only one imported again.

    The tenant that imported again runs; the other one's older row is still
    refused. Neither tenant's row decides for the other.
    """
    await _import(_PATCH, tenant_id=TENANT)
    await _import(_PATCH, tenant_id=_OTHER_TENANT)
    target = await seed_target()
    other_target = await _seed_other_tenant_target()
    install_connector()
    _serve_catalog(monkeypatch)
    # Only the other tenant imports again, so only its row gets the rules version.
    await _import(_PATCH, tenant_id=_OTHER_TENANT)
    async with get_sessionmaker()() as session:
        stored = dict(
            (
                await session.execute(
                    select(EndpointDescriptor.tenant_id, EndpointDescriptor.rules_version).where(
                        EndpointDescriptor.op_id == ADD_OP
                    )
                )
            ).all()
        )
    assert stored == {TENANT: None, _OTHER_TENANT: _CATALOG_VERSION}

    _status, code, sent, _error = await _call(target, _PATCH)
    other_status, other_code, other_sent, _other_error = await _call(
        other_target, _PATCH, _console_operator(_OTHER_TENANT)
    )

    assert (code, sent) == (RULES_NOT_APPLIED, 0)
    assert other_code not in {UNKNOWN_VERSION_LABEL, RULES_NOT_APPLIED}
    assert (other_status, other_sent) == ("ok", 1)
