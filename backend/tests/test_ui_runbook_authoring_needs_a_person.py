# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Console runbook authoring and run reassign are for people.

A console session whose access token is a machine login (a service, an
agent or a runner) with the ``tenant_admin`` role gets 403
``human_principal_required`` on every runbook editor page, the preview,
publish, deprecate and discard, and the run reassign. The person check
runs before the role check, and nothing is written. A person with the
``operator`` role still gets ``tenant_admin_required``, and a person with
``tenant_admin`` still opens the editor and publishes.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import timedelta
from typing import Any

import pytest
import respx
from sqlalchemy import select

from meho_backplane.auth.operator import TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import RunbookRun, RunbookTemplate
from meho_backplane.ui.auth.session_store import create_session
from tests._oidc_jwt_helpers import mint_token
from tests.test_ui_runbooks_lifecycle import (
    _TENANT_A,
    _authenticated_client,
    _bff_env,  # noqa: F401  (autouse fixture)
    _csrf_kwargs,
    _csrf_token,
    _make_keypair_and_jwks,
    _mock_discovery_and_jwks,
    _seed_run,
    _seed_template,
    _seed_tenant,
    _status,
    _ui_operator_role,  # noqa: F401  (autouse fixture)
)

_DRAFT = "drain-node"
_PUBLISHED = "rotate-cert"
_STEPS = (
    '[{"id": "s1", "title": "Step", "body": "Do it.", "type": "manual",'
    ' "verify": {"type": "confirm", "prompt": "Done?"}}]'
)


def _pages(run_id: uuid.UUID) -> dict[str, tuple[str, str, dict[str, str] | None]]:
    """Every gated page: (method, path, form data)."""
    return {
        "editor-new": ("GET", "/ui/runbooks/new", None),
        "draft": (
            "POST",
            "/ui/runbooks/new",
            {"slug": "new-procedure", "title": "New", "target_kind": "host", "steps": _STEPS},
        ),
        "preview": ("POST", "/ui/runbooks/preview", {"body": "**hello**"}),
        "editor-edit": ("GET", f"/ui/runbooks/{_DRAFT}/edit", None),
        "edit": (
            "POST",
            f"/ui/runbooks/{_DRAFT}/edit",
            {"title": "Changed", "target_kind": "host", "steps": _STEPS},
        ),
        "publish": ("POST", f"/ui/runbooks/{_DRAFT}/publish", {"version": "1"}),
        "deprecate": ("POST", f"/ui/runbooks/{_PUBLISHED}/deprecate", {"version": "1"}),
        "discard": ("POST", f"/ui/runbooks/{_DRAFT}/discard", {"version": "1"}),
        "reassign": (
            "POST",
            f"/ui/runbooks/runs/{run_id}/reassign",
            {"new_assignee": "service:deploy-bot"},
        ),
    }


_PAGE_NAMES = sorted(_pages(uuid.uuid4()))


def _seed() -> uuid.UUID:
    """A draft and a published template in tenant A, and one run of the published one."""
    _seed_tenant(_TENANT_A, "tenant-a")
    _seed_template(tenant_id=_TENANT_A, slug=_DRAFT)
    version = _seed_template(tenant_id=_TENANT_A, slug=_PUBLISHED, publish=True)
    _seed_run(tenant_id=_TENANT_A, slug=_PUBLISHED, version=version)

    async def _run_id() -> uuid.UUID:
        async with get_sessionmaker()() as session:
            return (await session.execute(select(RunbookRun.run_id))).scalar_one()

    return asyncio.run(_run_id())


async def _state() -> dict[str, Any]:
    """What a refused write must leave as it was."""
    async with get_sessionmaker()() as session:
        templates = (await session.execute(select(RunbookTemplate))).scalars().all()
        runs = (await session.execute(select(RunbookRun))).scalars().all()
    return {
        "templates": sorted((t.slug, t.version, t.status, t.title) for t in templates),
        "runs": sorted((str(r.run_id), r.assigned_to, r.state) for r in runs),
    }


def _session(
    *, kind: str | None = None, role: TenantRole = TenantRole.TENANT_ADMIN
) -> tuple[uuid.UUID, dict[str, Any]]:
    """Seed a console session whose token is a person or a machine login of *kind*."""
    keypair, jwks = _make_keypair_and_jwks()
    sub = "op-alice" if kind is None else f"{kind}:deploy-bot"
    extra: dict[str, Any] = {}
    if kind is not None:
        extra["principal_kind"] = kind
    if kind == "runner":
        extra["runner_id"] = str(uuid.uuid4())
    token = mint_token(keypair, sub=sub, tenant_id=str(_TENANT_A), tenant_role=role.value, **extra)

    async def _do() -> uuid.UUID:
        async with get_sessionmaker()() as session, session.begin():
            row = await create_session(
                session,
                operator_sub=sub,
                tenant_id=_TENANT_A,
                access_token=token,
                refresh_token="refresh-token-plaintext",
                lifetime=timedelta(hours=1),
            )
            return row.id

    return asyncio.run(_do()), jwks


def _send(session_id: uuid.UUID, jwks: dict[str, Any], page: tuple[Any, ...]) -> Any:
    method, path, data = page
    mock = respx.mock(assert_all_called=False)
    mock.start()
    try:
        _mock_discovery_and_jwks(mock, jwks)
        client = _authenticated_client(session_id)
        kwargs = _csrf_kwargs(_csrf_token(session_id))
        if method == "GET":
            return client.get(path, **kwargs)
        return client.request(method, path, data=data, **kwargs)
    finally:
        mock.stop()


@pytest.mark.parametrize("name", _PAGE_NAMES)
@pytest.mark.parametrize("kind", ["service", "agent", "runner"])
def test_a_machine_console_session_is_refused(kind: str, name: str) -> None:
    run_id = _seed()
    before = asyncio.run(_state())
    session_id, jwks = _session(kind=kind)

    response = _send(session_id, jwks, _pages(run_id)[name])

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "human_principal_required"}
    assert asyncio.run(_state()) == before


@pytest.mark.parametrize("name", ["draft", "edit", "publish", "reassign"])
def test_a_machine_console_session_with_an_empty_form_is_refused(name: str) -> None:
    run_id = _seed()
    before = asyncio.run(_state())
    session_id, jwks = _session(kind="service")
    method, path, _ = _pages(run_id)[name]

    response = _send(session_id, jwks, (method, path, {}))

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "human_principal_required"}
    assert asyncio.run(_state()) == before


@pytest.mark.parametrize("name", _PAGE_NAMES)
def test_a_person_with_the_operator_role_is_refused(name: str) -> None:
    run_id = _seed()
    before = asyncio.run(_state())
    session_id, jwks = _session(role=TenantRole.OPERATOR)

    response = _send(session_id, jwks, _pages(run_id)[name])

    assert response.status_code == 403, response.text
    assert response.json() == {"detail": "tenant_admin_required"}
    assert asyncio.run(_state()) == before


def test_a_person_with_tenant_admin_opens_the_editor_and_publishes() -> None:
    run_id = _seed()
    session_id, jwks = _session()
    pages = _pages(run_id)

    editor = _send(session_id, jwks, pages["editor-new"])
    published = _send(session_id, jwks, pages["publish"])

    assert editor.status_code == 200, editor.text
    assert published.status_code == 200, published.text
    assert _status(_TENANT_A, _DRAFT, 1) == "published"
