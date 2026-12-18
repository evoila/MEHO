# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Search scores, the connector review and the target operations: a Platform Admin is an Admin.

These role checks read the role every role check reads
(:attr:`~meho_backplane.auth.operator.Operator.effective_tenant_role`):

* ``include_scores`` of the search for operations, for an Admin;
* the connector review: who reads a built-in connector;
* ``targets.remove`` and ``targets.probe``, when the operation runs.

Each request goes through a real door of the app with a signed token: a
REST route, or ``tools/call`` on ``POST /mcp``.

* A Platform Admin whose group in the tenant is Readers gets the answer
  that an Admin of the tenant gets.
* Controls: a person who is no Platform Admin keeps their answer. An agent
  login and a service login keep the answer of their own role, also with
  the platform admin claim.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest

from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.connectors.targets.ops import (
    TARGETS_REGISTRY_CONNECTOR_ID,
    TARGETS_REMOVE_OP_ID,
)
from meho_backplane.connectors.targets.probe import TARGETS_PROBE_OP_ID
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import Target
from tests._hard_to_undo_helpers import add_connector, register_op, seed_target
from tests._oidc_jwt_helpers import mint_token
from tests._policy_doors_helpers import doors_env, seed_tenant
from tests._probe_waits import make_the_probe_wait
from tests._shared_role_check_logins import Login, rest
from tests.approval_table import register_all_descriptors
from tests.test_api_v1_connectors_group_attributes import (
    _CONNECTOR_ID as _IMPORTED,
)
from tests.test_api_v1_connectors_group_attributes import _GROUP, _seed_rows
from tests.test_mcp_door_platform_admin import _refusal, _result


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with doors_env(monkeypatch):
        seed_tenant()
        yield


# -- search_operations with include_scores --------------------------------------

_SEARCHED = "undo-api-1.0"
_SCORES = {"fused_score", "bm25_score", "cosine_score"}


@pytest.fixture
def searched(monkeypatch: pytest.MonkeyPatch) -> None:
    """One operation to find, and a stand-in for the embedding of the query."""
    add_connector("undo", "1.0", "undo-api")
    asyncio.run(register_op("undo.widget.change", None))
    from tests._kb_embedding_stub import fake_embedding_service

    monkeypatch.setattr(
        "meho_backplane.operations._search.get_embedding_service", fake_embedding_service
    )


def _hit_by_rest(login: Login) -> dict[str, Any]:
    query = {"connector_id": _SEARCHED, "q": "change a widget", "include_scores": "true"}
    response = rest(login, "GET", "/api/v1/operations/search", params=query)
    assert response.status_code == 200, response.text
    return dict(response.json()["hits"][0])


def _hit_by_mcp(login: Login) -> dict[str, Any]:
    arguments = {"connector_id": _SEARCHED, "query": "change a widget", "include_scores": True}
    return dict(_result(login.call("search_operations", arguments))["hits"][0])


_SEARCH_DOORS = [pytest.param(_hit_by_rest, id="rest"), pytest.param(_hit_by_mcp, id="mcp")]


@pytest.mark.usefixtures("searched")
@pytest.mark.parametrize("hit_of", _SEARCH_DOORS)
def test_a_platform_admin_in_the_readers_group_gets_the_scores_of_an_admin(hit_of: Any) -> None:
    of_the_admin = hit_of(Login("Admins"))

    got = hit_of(Login("Readers", platform_admin=True))

    assert set(of_the_admin) >= _SCORES
    assert set(got) == set(of_the_admin)


@pytest.mark.usefixtures("searched")
@pytest.mark.parametrize("hit_of", _SEARCH_DOORS)
@pytest.mark.parametrize(
    ("group", "column", "platform_admin"),
    [
        ("Operators", "personal_agent", False),
        ("Operators", "agent_login", True),
        ("Operators", "service_login", True),
    ],
)
def test_a_login_with_the_operator_role_gets_no_scores(
    hit_of: Any, group: str, column: str, platform_admin: bool
) -> None:
    hit = hit_of(Login(group, column=column, platform_admin=platform_admin))

    assert hit["op_id"] == "undo.widget.change"
    assert not _SCORES & set(hit)


@pytest.mark.usefixtures("searched")
def test_a_reader_who_is_no_platform_admin_searches_no_operation() -> None:
    login = Login("Readers")
    query = {"connector_id": _SEARCHED, "q": "change a widget", "include_scores": "true"}
    arguments = {"connector_id": _SEARCHED, "query": "change a widget", "include_scores": True}

    by_rest = rest(login, "GET", "/api/v1/operations/search", params=query)
    by_mcp = _refusal(login.call("search_operations", arguments))

    assert (by_rest.status_code, by_rest.json()["detail"]) == (403, "insufficient_role")
    assert by_mcp == "forbidden: 'search_operations' requires a higher role"


# -- the connector review ---------------------------------------------------------


def _review(login: Login) -> dict[str, Any]:
    return login.call("meho_connector_review", {"connector_id": _IMPORTED})


def test_a_platform_admin_in_the_readers_group_reads_the_review_of_a_built_in_connector() -> None:
    asyncio.run(_seed_rows(tenant_id=None))
    of_the_admin = _result(_review(Login("Admins")))

    got = _result(_review(Login("Readers", platform_admin=True)))

    assert got == of_the_admin
    assert [group["group_key"] for group in got["groups"]] == [_GROUP]


@pytest.mark.parametrize(
    ("column", "platform_admin"),
    [("personal_agent", False), ("agent_login", True), ("service_login", True)],
)
def test_a_login_with_the_operator_role_finds_no_built_in_connector(
    column: str, platform_admin: bool
) -> None:
    asyncio.run(_seed_rows(tenant_id=None))
    login = Login("Operators", column=column, platform_admin=platform_admin)

    answer = _review(login)

    assert "connector_not_found" in str(answer["error"]), answer


def test_a_reader_who_is_no_platform_admin_calls_no_review_tool() -> None:
    asyncio.run(_seed_rows(tenant_id=None))

    refusal = _refusal(_review(Login("Readers")))

    assert refusal == "forbidden: 'meho_connector_review' requires a higher role"


# -- targets.remove and targets.probe ---------------------------------------------

_PROBED_PRODUCT = "probed"
_FOUND_VERSION = "2.4.1"


class _ProbedConnector(Connector):
    """A stand-in connector whose system answers a probe with its version."""

    product = _PROBED_PRODUCT

    async def probe(self, target: Any) -> ProbeResult:
        raise NotImplementedError

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        return FingerprintResult(
            vendor="example-vendor",
            product=_PROBED_PRODUCT,
            version=_FOUND_VERSION,
            build="b77",
            reachable=True,
            probed_at=datetime(2026, 11, 2, 12, 0, tzinfo=UTC),
            probe_method="version-endpoint",
            extras={},
        )

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
        raise NotImplementedError


@pytest.fixture
def system() -> uuid.UUID:
    """Every built-in operation, and one target of a product with a stand-in connector."""
    rows = asyncio.run(register_all_descriptors())
    (row,) = [row for row in rows if row.op_id == TARGETS_REMOVE_OP_ID and row.tenant_id is None]
    add_connector(row.product, row.version, row.impl_id)
    register_connector_v2(
        product=_PROBED_PRODUCT, version="2.0", impl_id="probed-rest", cls=_ProbedConnector
    )
    # The approve checks below need a probe that waits, as an admin can make it.
    asyncio.run(make_the_probe_wait())
    return asyncio.run(seed_target("the-system", product=_PROBED_PRODUCT, version=""))


def _target(target_id: uuid.UUID) -> Target:
    async def _read() -> Target:
        async with get_sessionmaker()() as session:
            row = await session.get(Target, target_id)
            assert row is not None
            return row

    return asyncio.run(_read())


def _approve(login: Login, request_id: str, params: dict[str, Any]) -> tuple[int, Any]:
    """*login* approves the stored request over REST, after a fresh sign-in."""
    token = mint_token(login.key, sub=login.sub, fresh_sign_in=True, **login._claims(mcp=False))
    with login.signed_in():
        response = login.client.post(
            f"/api/v1/approvals/{request_id}/approve",
            json={"params": params},
            headers={"Authorization": f"Bearer {token}"},
        )
    return int(response.status_code), response.json()


def _asked(op_id: str, params: dict[str, Any]) -> str:
    """An Operator asks for the operation; gives the id of the request that waits."""
    body = {"connector_id": TARGETS_REGISTRY_CONNECTOR_ID, "op_id": op_id, "params": params}
    got = Login("Operators").ask("rest_call", body)
    assert got.answer == "wait", got
    return got.approval_request_id


_APPROVERS = [
    pytest.param("Admins", False, id="admin"),
    pytest.param("Readers", True, id="platform_admin_in_readers"),
]


@pytest.mark.parametrize(("group", "platform_admin"), _APPROVERS)
def test_a_removal_that_a_platform_admin_in_the_readers_group_approves_runs(
    system: uuid.UUID, group: str, platform_admin: bool
) -> None:
    params = {"target_id": str(system)}
    request_id = _asked(TARGETS_REMOVE_OP_ID, params)

    code, answer = _approve(Login(group, platform_admin=platform_admin), request_id, params)

    assert (code, answer["decision"]) == (200, "approved"), answer
    assert (answer["dispatch_status"], answer["dispatch_error"]) == ("ok", None), answer
    assert _target(system).deleted_at is not None


@pytest.mark.parametrize(("group", "platform_admin"), _APPROVERS)
def test_a_probe_that_a_platform_admin_in_the_readers_group_approves_runs(
    system: uuid.UUID, group: str, platform_admin: bool
) -> None:
    params = {"name": "the-system"}
    request_id = _asked(TARGETS_PROBE_OP_ID, params)

    code, answer = _approve(Login(group, platform_admin=platform_admin), request_id, params)

    assert (code, answer["decision"]) == (200, "approved"), answer
    assert (answer["dispatch_status"], answer["dispatch_error"]) == ("ok", None), answer
    assert _target(system).fingerprint["version"] == _FOUND_VERSION


@pytest.mark.parametrize(
    ("op_id", "params"),
    [(TARGETS_REMOVE_OP_ID, {"target_id": ""}), (TARGETS_PROBE_OP_ID, {"name": "the-system"})],
    ids=["remove", "probe"],
)
@pytest.mark.parametrize(
    ("group", "column", "platform_admin"),
    [
        ("Readers", "personal_agent", False),
        ("Readers", "agent_login", True),
        ("Readers", "service_login", True),
    ],
)
def test_a_login_with_the_role_of_a_reader_approves_no_target_operation(
    system: uuid.UUID,
    op_id: str,
    params: dict[str, Any],
    group: str,
    column: str,
    platform_admin: bool,
) -> None:
    # The role check inside targets.remove and targets.probe is not reached
    # here: no door that asks for an operation brings a login with the Reader
    # role to it. POST /api/v1/operations/call refuses the Reader first
    # (require_call_role), call_operation over MCP refuses it by the
    # tool's role, the console call answers operator_required, and the
    # approve step refuses it (this test). So this test checks the approve
    # step, and the target stays as it is.
    params = {key: value or str(system) for key, value in params.items()}
    request_id = _asked(op_id, params)
    login = Login(group, column=column, platform_admin=platform_admin)

    code, answer = _approve(login, request_id, params)

    assert code == 403, answer
    assert _target(system).deleted_at is None
    assert not _target(system).fingerprint
