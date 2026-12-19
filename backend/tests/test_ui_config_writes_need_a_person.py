# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Console convention, event-source and broadcast-override writes are for people.

These console pages call the REST handlers (or their implementation
functions) as plain functions, so the person check of the REST routes does
not run there. The console gate runs it itself:

* **Machine logins** -- a console session whose token is a service, agent
  or runner login with ``tenant_admin`` gets 403
  ``human_principal_required`` on every write page and every write form,
  and nothing is written. The person check comes before the role check, so
  the agent (MEHO caps its role at ``operator``) also learns the real
  reason.
* **Before the form** -- an empty form and an override id that is not a
  UUID still get 403, not 422, so the refusal comes before the form and
  path checks.
* **Second tenant** -- a machine login of tenant B gets the same 403 on
  tenant A's rows. A ``tenant_admin`` person of tenant B passes the gate
  but finds none of tenant A's rows, and tenant A's rows and secrets stay
  as they were.
* **People** -- a ``tenant_admin`` person still opens every write page.
  The full write paths of a person are covered by
  ``test_ui_conventions_write.py``, ``test_ui_event_source.py`` and
  ``test_ui_broadcast_overrides.py``.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import BroadcastOverride, EventSource, TenantConvention
from tests._oidc_jwt_helpers import mint_token
from tests.test_ui_agent_grants import (
    _TENANT_A,
    _admin_token,
    _authenticated_client,
    _bff_env,  # noqa: F401  (autouse fixture)
    _csrf_headers,
    _make_keypair_and_jwks,
    _seed_session_sync,
    _seed_tenant,
)

_TENANT_B = uuid.UUID("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
_CONVENTION = "naming"
_SOURCE = "alerts"
_RULE_ID = uuid.UUID("00000000-0000-0000-0000-0000000000a1")
_MADE_UP_SECRET = "made-up-webhook-secret-7f3a"

#: Each write page: (method, path, form data).
_WRITES: dict[str, tuple[str, str, dict[str, str] | None]] = {
    "convention-create-modal": ("GET", "/ui/conventions/create", None),
    "convention-create": (
        "POST",
        "/ui/conventions/create",
        {"slug": "other", "title": "Other", "body": "x", "kind": "reference"},
    ),
    "convention-preview": ("POST", "/ui/conventions/preview", {"body": "x"}),
    "convention-edit-modal": ("GET", f"/ui/conventions/{_CONVENTION}/edit", None),
    "convention-edit": (
        "PATCH",
        f"/ui/conventions/{_CONVENTION}",
        {"title": "Changed", "body": "Changed.", "priority": "1"},
    ),
    "convention-delete-modal": ("GET", f"/ui/conventions/{_CONVENTION}/delete", None),
    "convention-delete": ("DELETE", f"/ui/conventions/{_CONVENTION}", None),
    "source-new-form": ("GET", "/ui/event-sources/new", None),
    "source-create": (
        "POST",
        "/ui/event-sources",
        {
            "name": "Alerts 2",
            "slug": "alerts-2",
            "kind": "alertmanager",
            "auth_strategy": "hmac-sha256",
            "secret": _MADE_UP_SECRET,
        },
    ),
    "source-edit-form": ("GET", f"/ui/event-sources/{_SOURCE}/edit", None),
    "source-edit": (
        "POST",
        f"/ui/event-sources/{_SOURCE}/edit",
        {
            "kind": "alertmanager",
            "auth_strategy": "hmac-sha256",
            "status": "active",
            "secret": _MADE_UP_SECRET,
        },
    ),
    "source-delete": ("POST", f"/ui/event-sources/{_SOURCE}/delete", {}),
    "override-create": (
        "POST",
        "/ui/broadcast/overrides",
        {"op_id_pattern": "k8s.*", "detail": "full"},
    ),
    "override-delete": ("DELETE", f"/ui/broadcast/overrides/{_RULE_ID}", None),
}

#: Writes with an empty form or a bad id: still 403, not 422.
_MALFORMED: dict[str, tuple[str, str, dict[str, str] | None]] = {
    "convention-create-empty": ("POST", "/ui/conventions/create", {}),
    "convention-edit-empty": ("PATCH", f"/ui/conventions/{_CONVENTION}", {}),
    "convention-edit-bad-priority": (
        "PATCH",
        f"/ui/conventions/{_CONVENTION}",
        {"title": "t", "body": "b", "priority": "not-a-number"},
    ),
    "source-create-empty": ("POST", "/ui/event-sources", {}),
    "source-edit-empty": ("POST", f"/ui/event-sources/{_SOURCE}/edit", {}),
    "source-edit-missing": ("POST", "/ui/event-sources/no-such-slug/edit", {}),
    "override-create-empty": ("POST", "/ui/broadcast/overrides", {}),
    "override-delete-bad-id": ("DELETE", "/ui/broadcast/overrides/not-a-uuid", None),
}

#: The gated pages a person opens without writing anything.
_PERSON_PAGES = (
    "convention-create-modal",
    "convention-preview",
    "convention-edit-modal",
    "convention-delete-modal",
    "source-new-form",
    "source-edit-form",
)


@pytest.fixture(autouse=True)
def stored_secrets(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record every webhook secret the event-source handlers send to Vault."""
    calls: list[str] = []

    async def _record(operator: object, secret_ref: str, secret: Any) -> None:
        calls.append(secret.get_secret_value())

    async def _renew(secret_ref: str) -> None:
        return None

    monkeypatch.setattr("meho_backplane.api.v1.event_source.store_event_source_secret", _record)
    monkeypatch.setattr("meho_backplane.api.v1.event_source.bump_secret_version", _renew)
    return calls


def _seed() -> None:
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_tenant(_TENANT_B, "tenant-b")

    async def _do() -> None:
        async with get_sessionmaker()() as session, session.begin():
            session.add(
                TenantConvention(
                    tenant_id=_TENANT_A,
                    slug=_CONVENTION,
                    title="Naming",
                    body="Use short names.",
                    kind="reference",
                    created_by_sub="person-1",
                )
            )
            session.add(
                EventSource(
                    tenant_id=_TENANT_A,
                    name="Alerts",
                    slug=_SOURCE,
                    kind="alertmanager",
                    auth_strategy="hmac-sha256",
                    created_by_sub="person-1",
                )
            )
            session.add(
                BroadcastOverride(
                    id=_RULE_ID,
                    tenant_id=_TENANT_A,
                    op_id_pattern="vault.kv.*",
                    detail="aggregate",
                    created_by_sub="person-1",
                )
            )

    asyncio.run(_do())


def _state() -> tuple[Any, ...]:
    """Every convention, live event source and override rule, in all tenants."""

    async def _do() -> tuple[Any, ...]:
        async with get_sessionmaker()() as session:
            conventions = (await session.execute(select(TenantConvention))).scalars().all()
            sources = (await session.execute(select(EventSource))).scalars().all()
            rules = (await session.execute(select(BroadcastOverride))).scalars().all()
        return (
            sorted((str(c.tenant_id), c.slug, c.title, c.body, c.priority) for c in conventions),
            sorted(
                (str(s.tenant_id), s.slug, s.status, s.secret_ref, s.deleted_at is None)
                for s in sources
            ),
            sorted((str(r.tenant_id), r.op_id_pattern, r.detail) for r in rules),
        )

    return asyncio.run(_do())


def _machine_client(kind: str, tenant_id: uuid.UUID = _TENANT_A) -> Any:
    keypair, jwks = _make_keypair_and_jwks()
    sub = f"{kind}:deploy-bot"
    extra: dict[str, Any] = {"runner_id": str(uuid.uuid4())} if kind == "runner" else {}
    token = mint_token(
        keypair,
        sub=sub,
        tenant_id=str(tenant_id),
        tenant_role=TenantRole.TENANT_ADMIN.value,
        principal_kind=kind,
        **extra,
    )
    session_id = _seed_session_sync(tenant_id=tenant_id, access_token=token, operator_sub=sub)
    return _authenticated_client(session_id=session_id, jwks=jwks, with_csrf=True)


def _person_client(tenant_id: uuid.UUID = _TENANT_A) -> Any:
    keypair, jwks = _make_keypair_and_jwks()
    token = _admin_token(keypair, tenant_id=tenant_id)
    session_id = _seed_session_sync(
        tenant_id=tenant_id, access_token=token, operator_sub="op-alice"
    )
    return _authenticated_client(session_id=session_id, jwks=jwks, with_csrf=True)


def _send(client: Any, csrf: str, request: tuple[str, str, dict[str, str] | None]) -> Any:
    method, path, data = request
    headers = _csrf_headers(csrf)
    if method == "GET":
        return client.get(path, headers=headers)
    return client.request(method, path, data=data, headers=headers)


@pytest.mark.parametrize("name", sorted(_WRITES))
@pytest.mark.parametrize("kind", ["service", "agent", "runner"])
def test_a_machine_console_session_is_refused(
    kind: str, name: str, stored_secrets: list[str]
) -> None:
    _seed()
    before = _state()
    client, mock, csrf = _machine_client(kind)
    try:
        response = _send(client, csrf, _WRITES[name])
    finally:
        mock.stop()

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "human_principal_required"}
    assert _MADE_UP_SECRET not in response.text
    assert _state() == before
    assert stored_secrets == []


@pytest.mark.parametrize("name", sorted(_MALFORMED))
@pytest.mark.parametrize("kind", ["service", "agent", "runner"])
def test_a_machine_is_refused_before_the_form_and_path_checks(kind: str, name: str) -> None:
    _seed()
    before = _state()
    client, mock, csrf = _machine_client(kind)
    try:
        response = _send(client, csrf, _MALFORMED[name])
    finally:
        mock.stop()

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "human_principal_required"}
    assert _state() == before


@pytest.mark.parametrize("name", sorted(_WRITES))
def test_a_machine_of_tenant_b_gets_the_same_403_on_tenant_a_rows(name: str) -> None:
    _seed()
    before = _state()
    client, mock, csrf = _machine_client("service", tenant_id=_TENANT_B)
    try:
        response = _send(client, csrf, _WRITES[name])
    finally:
        mock.stop()

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "human_principal_required"}
    assert _state() == before


@pytest.mark.parametrize(
    ("name", "status_code"),
    [
        ("convention-edit-modal", 404),
        ("convention-delete", 200),
        ("source-edit-form", 404),
        ("source-edit", 200),
        ("source-delete", 303),
        ("override-delete", 404),
    ],
)
def test_a_person_admin_of_tenant_b_finds_none_of_tenant_a_rows(
    name: str, status_code: int, stored_secrets: list[str]
) -> None:
    """The gate lets the person in; the tenant scope still hides tenant A's rows.

    The convention delete answers the "already deleted" note, the
    event-source edit form shows "not found", and the event-source delete
    goes back to the list: each is how the page answers a missing row.
    """
    _seed()
    before = _state()
    client, mock, csrf = _person_client(tenant_id=_TENANT_B)
    try:
        response = _send(client, csrf, _WRITES[name])
    finally:
        mock.stop()

    assert response.status_code == status_code, response.text
    assert _MADE_UP_SECRET not in response.text
    assert _state() == before
    assert stored_secrets == []


@pytest.mark.parametrize("name", _PERSON_PAGES)
def test_a_person_with_tenant_admin_opens_the_page(name: str) -> None:
    _seed()
    client, mock, csrf = _person_client()
    try:
        response = _send(client, csrf, _WRITES[name])
    finally:
        mock.stop()

    assert response.status_code == 200, response.text


def _person_session_body() -> dict[str, Any]:
    """The fields of a real tenant A person session, as a request body."""
    keypair, _jwks = _make_keypair_and_jwks()
    session_id = _seed_session_sync(
        tenant_id=_TENANT_A,
        access_token=_admin_token(keypair, tenant_id=_TENANT_A),
        operator_sub="op-alice",
    )
    return {"session_id": str(session_id), "operator_sub": "op-alice", "tenant_id": str(_TENANT_A)}


@pytest.mark.parametrize("body", ["empty", "person-session"])
@pytest.mark.parametrize("kind", ["service", "agent", "runner"])
def test_a_json_body_does_not_replace_the_console_session(kind: str, body: str) -> None:
    """The convention write gate takes the session from the cookie, never from the body.

    A machine session that sends ``{}`` or the fields of a person's session
    as a JSON body still gets 403 ``human_principal_required`` (not 422),
    and the convention stays.
    """
    _seed()
    before = _state()
    payload = {} if body == "empty" else _person_session_body()
    client, mock, csrf = _machine_client(kind)
    try:
        response = client.request(
            "DELETE",
            f"/ui/conventions/{_CONVENTION}",
            json=payload,
            headers=_csrf_headers(csrf),
        )
    finally:
        mock.stop()

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "human_principal_required"}
    assert _state() == before


def test_a_person_delete_with_an_empty_json_body_still_works() -> None:
    _seed()
    client, mock, csrf = _person_client()
    try:
        response = client.request(
            "DELETE", f"/ui/conventions/{_CONVENTION}", json={}, headers=_csrf_headers(csrf)
        )
    finally:
        mock.stop()

    assert response.status_code == 204, response.text
    assert _CONVENTION not in [row[1] for row in _state()[0] if row[0] == str(_TENANT_A)]
