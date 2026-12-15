# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every REST route of the app, called as a paired add-on, matches the short list.

Two add-ons are paired (their pairing records are in the database): one
without operations access (a Reader login) and one with it (an Operator
login). The test calls every signed-in ``/api`` route of the app as each of
them, with a real signed token, and compares the answer with the lists:

* :data:`~meho_backplane.auth.addon_routes.ADDON_ROUTES`: neither add-on is
  refused by the add-on check;
* :data:`~meho_backplane.auth.addon_routes.ADDON_OPERATIONS_ROUTES`: the add-on
  without operations gets ``insufficient_role`` with the plain message; the
  other one is not refused by the add-on check;
* ``addon_closed_routes.txt``: both get ``403 addon_route_closed``.

A signed-in route on none of the three lists fails the test, until someone
decides whether an add-on may reach it. A route that answers without a
token, or with its own sign-in (the events ingest checks a signature),
is on no list.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
import respx
from fastapi.routing import APIRoute
from httpx import ASGITransport

from meho_backplane.auth.addon_routes import (
    ADDON_OPERATIONS_ROUTES,
    ADDON_ROUTES,
    CLOSED_CODE,
    CLOSED_MESSAGE,
    NO_OPERATIONS_CODE,
    NO_OPERATIONS_MESSAGE,
)
from meho_backplane.auth.jwt import clear_jwks_cache
from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AddonPairing, Tenant
from meho_backplane.main import app
from meho_backplane.settings import get_settings
from tests._oidc_jwt_helpers import (
    AUDIENCE,
    ISSUER,
    make_rsa_keypair,
    mint_token,
    mock_discovery_and_jwks,
    public_jwks,
)
from tests._route_tree_helpers import iter_routes
from tests._vault_fakes import install_fake_vault

Route = tuple[str, str]

_TENANT = uuid.UUID("0000000a-dd00-4000-8000-000000003106")
_CLOSED_FILE = Path(__file__).with_name("addon_closed_routes.txt")
_PATH_PARAM = re.compile(r"\{[^}]+\}")
_CLOSED = {"detail": CLOSED_CODE, "message": CLOSED_MESSAGE}
_NO_OPERATIONS = {"detail": NO_OPERATIONS_CODE, "message": NO_OPERATIONS_MESSAGE}
_SIGN_IN = {"detail": "missing_token"}
#: The body of a route whose own check reads it. An add-on asks the policy
#: explain route only for itself (``me``); any other question is closed to it.
_BODIES: dict[Route, dict[str, object]] = {("POST", "/api/v1/policy/explain"): {"me": True}}


def _closed_routes() -> set[Route]:
    found: set[Route] = set()
    for line in _CLOSED_FILE.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            method, path = line.split(" ", 1)
            found.add((method, path))
    return found


def _app_routes() -> set[Route]:
    found: set[Route] = set()
    for route in iter_routes(app.routes):
        if isinstance(route, APIRoute) and route.path.startswith("/api/"):
            methods = (route.methods or set()) - {"HEAD", "OPTIONS"}
            found.update((method, route.path) for method in methods)
    return found


def _asks_for_sign_in(response: httpx.Response) -> bool:
    """The 401 of MEHO's sign-in check, which every signed-in route gives with no token."""
    return response.status_code == 401 and response.json() == _SIGN_IN


def _refused_by_the_addon_check(response: httpx.Response) -> bool:
    if response.status_code != 403:
        return False
    body = response.json()
    return body in (_CLOSED, _NO_OPERATIONS)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", ISSUER)
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", AUDIENCE)
    get_settings.cache_clear()
    clear_jwks_cache()
    install_fake_vault(monkeypatch)
    yield
    get_settings.cache_clear()
    clear_jwks_cache()


@pytest.fixture
async def addons() -> AsyncIterator[tuple[httpx.AsyncClient, dict[str, dict[str, str]]]]:
    """A client, and the headers of the two paired add-ons."""
    async with get_sessionmaker()() as session:
        session.add(Tenant(id=_TENANT, slug="guard", name="Guard"))
        await session.flush()
        for name, operations in (("plain", False), ("ops", True)):
            session.add(
                AddonPairing(
                    tenant_id=_TENANT,
                    name=name,
                    keycloak_client_id=f"addon:{name}",
                    keycloak_internal_id=f"kc-{name}",
                    service_account_sub=f"sa-{name}",
                    owner_sub="person-admin",
                    contract_version=1,
                    addon_contract_version=1,
                    addon_min_backplane_version=1,
                    created_by_sub="person-admin",
                    operations_access=operations,
                )
            )
        await session.commit()
    key = make_rsa_keypair("kid-addon-guard")
    headers: dict[str, dict[str, str]] = {}
    for name, role in (("plain", TenantRole.READ_ONLY), ("ops", TenantRole.OPERATOR)):
        token = mint_token(
            key,
            sub=f"sa-{name}",
            tenant_role=role.value,
            tenant_id=str(_TENANT),
            principal_kind="service",
        )
        headers[name] = {"Authorization": f"Bearer {token}"}
    with respx.mock(assert_all_called=False) as router:
        mock_discovery_and_jwks(router, public_jwks(key))
        router.route(host="testserver").pass_through()
        async with httpx.AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver", timeout=30
        ) as client:
            yield client, headers


def test_the_lists_name_only_routes_of_the_app_and_do_not_overlap() -> None:
    routes = _app_routes()
    closed = _closed_routes()
    assert not (ADDON_ROUTES | ADDON_OPERATIONS_ROUTES | closed) - routes
    assert ADDON_ROUTES.isdisjoint(ADDON_OPERATIONS_ROUTES)
    assert closed.isdisjoint(ADDON_ROUTES | ADDON_OPERATIONS_ROUTES)


async def test_every_route_answers_a_paired_addon_as_its_list_says(
    addons: tuple[httpx.AsyncClient, dict[str, dict[str, str]]],
) -> None:
    client, headers = addons
    closed = _closed_routes()
    problems: list[str] = []
    for method, path in sorted(_app_routes()):
        url = _PATH_PARAM.sub(str(uuid.uuid4()), path)
        if not _asks_for_sign_in(await client.request(method, url, json={})):
            if (method, path) in ADDON_ROUTES | ADDON_OPERATIONS_ROUTES | closed:
                problems.append(f"{method} {path}: no sign-in, so it belongs on no list")
            continue
        body = _BODIES.get((method, path), {})
        plain = await client.request(method, url, json=body, headers=headers["plain"])
        ops = await client.request(method, url, json=body, headers=headers["ops"])
        if (method, path) in ADDON_ROUTES:
            refused = [r for r in (plain, ops) if _refused_by_the_addon_check(r)]
        elif (method, path) in ADDON_OPERATIONS_ROUTES:
            refused = [ops] if _refused_by_the_addon_check(ops) else []
            if plain.status_code != 403 or plain.json() != _NO_OPERATIONS:
                refused.append(plain)
        elif (method, path) in closed:
            refused = [r for r in (plain, ops) if r.status_code != 403 or r.json() != _CLOSED]
        else:
            problems.append(f"{method} {path}: on no list. Decide whether an add-on reaches it.")
            continue
        problems.extend(f"{method} {path}: {r.status_code} {r.text[:120]}" for r in refused)
    assert problems == [], "\n".join(problems)
