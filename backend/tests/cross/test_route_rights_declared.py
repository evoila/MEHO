# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every route of the app says who may call it.

The test walks every route of the app and reads its dependencies. Each route
must do one of these:

* sign the caller in (:data:`SIGN_IN_CHECKS`, or the console session
  middleware for a ``/ui/`` page outside the sign-in and static paths) and
  run a rights check
  (:data:`RIGHTS_CHECKS`) before the handler;
* sign the caller in and be on :data:`RIGHTS_IN_HANDLER`: the handler checks
  the caller's rights itself, or every signed-in person may use the route;
* be on :data:`OPEN_ROUTES`, with the reason it answers without a sign-in.

A REST route that approves, rejects, decides or raises rights
(:data:`HUMAN_ONLY_WORDS`) must also run a check that refuses an agent or
another machine login (:data:`HUMAN_CHECKS`). Console routes are signed in
with a person's browser session, so the rule reads only ``/api`` routes.

A new route that does none of this fails the test until someone adds the
check or puts the route on a list. The lists also fail when they hold a
route or a check that is gone, so they stay short.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from functools import cache
from typing import Any, Final

import pytest
from fastapi import APIRouter, Depends, FastAPI, WebSocket
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute, APIWebSocketRoute
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles

from meho_backplane.auth.jwt import verify_jwt
from meho_backplane.auth.operator import TenantRole
from meho_backplane.auth.rbac import require_human_principal, require_role
from meho_backplane.main import app
from meho_backplane.ui.auth.middleware import AUTH_PREFIX, STATIC_PREFIX, UISessionMiddleware
from tests._route_tree_helpers import iter_routes

#: The dependencies that sign the caller in, by ``module:qualname``.
SIGN_IN_CHECKS: Final[frozenset[str]] = frozenset(
    {
        "meho_backplane.auth.jwt:verify_jwt",
        "meho_backplane.auth.jwt:verify_jwt_allow_unchosen",
        "meho_backplane.auth.jwt:verify_jwt_platform_admin_way_back",
        "meho_backplane.mcp.auth:verify_mcp_jwt",
        "meho_backplane.metrics_access:verify_metrics_access",
        "meho_backplane.ui.auth.middleware:require_ui_session",
    }
)

#: The dependencies that refuse a caller without the rights, by ``module:qualname``.
#: A soft check that only changes what a page shows is not on the list. A
#: check that only refuses an agent login (:data:`HUMAN_CHECKS`) is not on it
#: either: a person with the read-only role passes it.
RIGHTS_CHECKS: Final[frozenset[str]] = frozenset(
    {
        "meho_backplane.api.v1._person_writes:require_admin_person.<locals>._require_admin_person",
        "meho_backplane.api.v1.health:_status_operator",
        "meho_backplane.api.v1.instance_settings:_require_drift_checker",
        "meho_backplane.api.v1.instance_settings:_require_human_settings_admin",
        "meho_backplane.api.v1.instance_settings:_require_settings_admin",
        "meho_backplane.api.v1.kb:_require_exporter",
        "meho_backplane.api.v1.kb:_require_importer",
        "meho_backplane.api.v1.policy:_require_human_policy_admin",
        "meho_backplane.api.v1.policy:_require_policy_admin",
        "meho_backplane.api.v1.principal_blocks:_require_person_admin",
        "meho_backplane.api.v1.principal_blocks:_require_unblock_caller",
        "meho_backplane.api.v1.sessions:_require.<locals>.check",
        "meho_backplane.api.v1.targets:_require_admin_person",
        "meho_backplane.api.v1.tenants:_require_admin_or_platform_admin",
        "meho_backplane.api.v1.topology:_require_admin_person",
        "meho_backplane.auth.rbac:require_approvals_access",
        "meho_backplane.auth.rbac:require_call_role",
        "meho_backplane.auth.rbac:require_role.<locals>._checker",
        "meho_backplane.auth.runner_guard:require_runner.<locals>._checker",
        "meho_backplane.first_start:_require_admin_person",
        "meho_backplane.metrics_access:verify_metrics_access",
        "meho_backplane.ui.auth.middleware:require_ui_admin",
        "meho_backplane.ui.auth.middleware:require_ui_admin_person",
        "meho_backplane.ui.auth.middleware:require_ui_any_role",
        "meho_backplane.ui.auth.middleware:require_ui_call_role",
        "meho_backplane.ui.auth.middleware:require_ui_operator",
        "meho_backplane.ui.auth.middleware:require_ui_operator_read",
        "meho_backplane.ui.routes.agents.grants.operator:resolve_grants_admin_or_403",
        "meho_backplane.ui.routes.agents.grants.operator:resolve_grants_human_admin_or_403",
        "meho_backplane.ui.routes.agents.operator:resolve_operator_or_403",
        "meho_backplane.ui.routes.agents.operator:resolve_run_operator_or_403",
        "meho_backplane.ui.routes.approvals.access:require_ui_approvals_access",
        "meho_backplane.ui.routes.connectors.classify_view:_classify_admin_or_403",
        "meho_backplane.ui.routes.connectors.high_risk:_admin_or_platform_admin",
        "meho_backplane.ui.routes.connectors.operator:resolve_human_admin_or_403",
        "meho_backplane.ui.routes.connectors.operator:resolve_operator_or_403",
        "meho_backplane.ui.routes.conventions.operator:resolve_read_context",
        "meho_backplane.ui.routes.conventions.operator:resolve_write_context",
        "meho_backplane.ui.routes.grants:_admin",
        "meho_backplane.ui.routes.grants:_human_admin",
        "meho_backplane.ui.routes.grants:_operator",
        "meho_backplane.ui.routes.keycloak.routes:_resolve_admin_or_403",
        "meho_backplane.ui.routes.keycloak.write:_resolve_keycloak_admin_or_403",
        "meho_backplane.ui.routes.operator_read:require_ui_read_operator",
        "meho_backplane.ui.routes.principal_blocks:_human_admin",
        "meho_backplane.ui.routes.settings:require_ui_settings_admin",
        "meho_backplane.ui.routes.topology.batch:_require_topology_operator",
        "meho_backplane.ui.routes.topology.edges:_require_topology_admin",
    }
)

#: The checks that refuse an agent or another machine login, by ``module:qualname``.
HUMAN_CHECKS: Final[frozenset[str]] = frozenset(
    {
        "meho_backplane.api.v1.agent_principals:_require_person_to_revoke",
        "meho_backplane.api.v1._person_writes:require_admin_person.<locals>._require_admin_person",
        "meho_backplane.api.v1.approvals:_require_human_approver",
        "meho_backplane.api.v1.runner_principals:_require_person",
        "meho_backplane.api.v1.runner_principals:_require_person_for_change",
        "meho_backplane.auth.rbac:require_human_principal",
    }
)

#: The HTTP methods the console session middleware checks. It lets a
#: websocket through with no session.
_SESSION_METHODS: Final[frozenset[str]] = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
)

#: The last word of a REST path that only a person may call.
HUMAN_ONLY_WORDS: Final[frozenset[str]] = frozenset({"approve", "reject", "decide", "elevate"})

#: Routes that answer without a sign-in, and why.
OPEN_ROUTES: Final[dict[str, str]] = {
    "GET /": "Sends the browser to the console or to the sign-in page.",
    "GET /healthz": "Liveness probe of the container; says only that the process runs.",
    "GET /ready": "Readiness probe of the container; says only whether MEHO can serve.",
    "GET /version": "The MEHO version, for the CLI and the console footer.",
    "GET /first-start": "The first-start page before any admin exists.",
    "GET /first-start/destination": "Where the first-start page sends the browser next.",
    "GET /api/v1/auth-config": "The sign-in settings a client needs before it can sign in.",
    "POST /api/v1/events/ingest/{source_slug}": "The sender signs each event; the handler checks.",
    "GET /.well-known/oauth-protected-resource": "OAuth metadata that MCP clients read to sign in.",
    "POST /api/v1/runner-principals/enroll": "A runner enrolls with a one-time code it was given.",
    "GET /ui/auth/login": "Starts the console sign-in.",
    "GET /ui/auth/callback": "The sign-in return from the identity provider.",
    "GET /ui/auth/logout": "Shows the sign-out page; it changes nothing.",
    "POST /ui/auth/logout": "Ends the console session; the CSRF check runs first.",
    "GET /ui/auth/approval-sign-in": "Starts the fresh sign-in an approve asks for.",
    "GET /ui/auth/approval-callback": "The return of the fresh approval sign-in.",
    "MOUNT /ui/static": "Static console files: styles, scripts, images.",
    "MOUNT /ui/static/brand": "Static console files: logos.",
    "MOUNT /ui/static/fonts": "Static console files: fonts.",
    "MOUNT /ui/static/shell": "Static console files: the console shell.",
    "MOUNT /ui/static/shell/js": "Static console files: the console shell scripts.",
}

#: Signed-in routes with no rights check before the handler. The handler
#: checks the caller's role, or that the caller owns the row, or every
#: signed-in person may use the route (their own account page, the tenant
#: switch, the policy explain of their own call).
RIGHTS_IN_HANDLER: Final[frozenset[str]] = frozenset(
    {
        # Health of the caller's own sign-in.
        "GET /api/v1/health/live",
        # Each MCP tool checks the caller's scope and role itself.
        "POST /mcp",
        # Explains the policy answer for the caller's own call.
        "POST /api/v1/policy/explain",
        # The person who asked reads, withdraws or runs again their own request.
        "GET /api/v1/approvals/{request_id}/result",
        "POST /api/v1/approvals/{request_id}/withdraw",
        "POST /api/v1/approvals/{request_id}/rerun",
        # The add-on of the pairing calls; the handler checks the pairing.
        "POST /api/v1/addons/pairings/{name}/heartbeat",
        "GET /api/v1/addons/pairings/{name}/events",
        "PUT /api/v1/addons/pairings/{name}/capabilities",
        # The caller's own tenants and account.
        "GET /ui/tenant",
        "POST /ui/tenant/switch",
        "GET /ui/account",
        "POST /ui/account/sessions/revoke-others",
        "POST /ui/account/sessions/revoke",
        "GET /ui/account/push/subscriptions",
        "POST /ui/account/push/subscribe",
        "POST /ui/account/push/unsubscribe",
        "POST /ui/account/push/status",
        "POST /ui/account/push/remove",
        "GET /ui/account/passkeys",
        "POST /ui/account/passkeys/register/options",
        "POST /ui/account/passkeys/register",
        "DELETE /ui/account/passkeys/{passkey_id}",
        "POST /ui/account/tools/sign-out",
        # The handler asks for the operator or tenant admin role.
        "GET /ui/broadcast/overrides",
        "POST /ui/broadcast/overrides",
        "DELETE /ui/broadcast/overrides/{override_id}",
        "GET /ui/memory/tags",
        "POST /ui/memory/preview",
        "GET /ui/memory",
        "GET /ui/memory/create",
        "POST /ui/memory/create",
        "POST /ui/memory/bulk",
        "GET /ui/memory/{scope}/{slug}",
        "PATCH /ui/memory/{scope}/{slug}",
        "DELETE /ui/memory/{scope}/{slug}",
        "GET /ui/memory/{scope}/{slug}/edit",
        "GET /ui/memory/{scope}/{slug}/promote",
        "POST /ui/memory/{scope}/{slug}/promote",
        "GET /ui/connectors/registry/{connector_id}/review",
        "GET /ui/connectors/registry/{connector_id}/review/groups/{group_key}",
        "POST /ui/connectors/registry/{connector_id}/review/groups/{group_key}/confirm-attributes",
        "GET /ui/connectors/registry/{connector_id}/review/waiting-groups",
        "GET /ui/connectors/registry/{connector_id}/review/ungrouped",
        "POST /ui/connectors/registry/{connector_id}/review/confirm-groups",
        "GET /ui/event-sources/new",
        "POST /ui/event-sources",
        "GET /ui/event-sources/{slug}/edit",
        "POST /ui/event-sources/{slug}/edit",
        "POST /ui/event-sources/{slug}/delete",
        "GET /ui/audit/sessions/{session_id}/replay",
        "GET /ui/settings",
        # Pages and counts the handler cuts to what the caller may see.
        "GET /ui/",
        "GET /ui/dashboard/recent-operations",
        "GET /ui/approvals/badge",
        "GET /ui/runs/notices",
        "GET /ui/automation",
        "GET /ui/first-start",
    }
)


def _name(call: Any) -> str:
    return f"{getattr(call, '__module__', '?')}:{getattr(call, '__qualname__', repr(call))}"


def _checks_of(dependant: Dependant) -> set[str]:
    """Every dependency of *dependant*, at any depth, by ``module:qualname``."""
    found: set[str] = set()
    for sub in dependant.dependencies:
        found.add(_name(sub.call))
        found |= _checks_of(sub)
    return found


def _route_keys(route: Any) -> Iterator[tuple[str, set[str] | None]]:
    """``(key, checks)`` per method of *route*; ``checks`` is ``None`` for a route with none."""
    if isinstance(route, APIRoute):
        checks = _checks_of(route.dependant)
        for method in sorted(route.methods or ()):
            yield f"{method} {route.path}", checks
    elif isinstance(route, APIWebSocketRoute):
        yield f"WEBSOCKET {route.path}", _checks_of(route.dependant)
    elif isinstance(route, Mount):
        yield f"MOUNT {route.path}", None
    else:
        yield f"{type(route).__name__} {getattr(route, 'path', '?')}", None


def _session_middleware_signs_in(key: str) -> bool:
    """True for a console page the session middleware lets through only with a session."""
    method, _, path = key.partition(" ")
    return (
        method in _SESSION_METHODS
        and path.startswith("/ui/")
        and not path.startswith((AUTH_PREFIX, STATIC_PREFIX))
    )


def _signed_in(key: str, checks: set[str] | None) -> bool:
    return bool(checks and checks & SIGN_IN_CHECKS) or _session_middleware_signs_in(key)


def route_problems(
    routes: Iterable[Any],
    *,
    open_routes: Mapping[str, str] = OPEN_ROUTES,
    rights_in_handler: frozenset[str] = RIGHTS_IN_HANDLER,
) -> list[str]:
    """One plain sentence per route that does not say who may call it."""
    problems: list[str] = []
    for route in iter_routes(routes):
        for key, checks in _route_keys(route):
            if key in open_routes:
                continue
            if not _signed_in(key, checks):
                problems.append(
                    f"{key}: no sign-in check. Add one, or put the route on "
                    "OPEN_ROUTES with the reason it needs none."
                )
                continue
            checks = checks or set()
            if not checks & RIGHTS_CHECKS and key not in rights_in_handler:
                problems.append(
                    f"{key}: no rights check. Add one (see RIGHTS_CHECKS), or put the "
                    "route on RIGHTS_IN_HANDLER when the handler checks the rights."
                )
            method, _, path = key.partition(" ")
            last_word = path.rstrip("/").rsplit("/", 1)[-1]
            if (
                path.startswith("/api/")
                and last_word in HUMAN_ONLY_WORDS
                and method != "GET"
                and not checks & HUMAN_CHECKS
            ):
                problems.append(
                    f"{key}: only a person may call this route, but no check refuses "
                    "an agent login. Add require_human_principal."
                )
    return problems


@cache
def _app_checks() -> dict[str, set[str] | None]:
    return {key: checks for route in iter_routes(app.routes) for key, checks in _route_keys(route)}


# --- The app ---------------------------------------------------------------


def test_every_route_of_the_app_says_who_may_call_it() -> None:
    assert route_problems(app.routes) == []


def test_the_walk_sees_the_routes_of_the_app() -> None:
    """Not empty: the walk reaches the REST, console and approve routes."""
    keys = _app_checks()
    assert len(keys) > 400
    assert "POST /api/v1/approvals/{request_id}/approve" in keys
    assert "GET /ui/approvals" in keys


def test_the_human_only_rest_routes_refuse_an_agent() -> None:
    """These REST routes run a human check before the handler.

    The approve, reject and raise-rights routes, the runner and agent
    revoke, the runner write grant, and the check assignment write.
    """
    keys = _app_checks()
    for key in (
        "POST /api/v1/approvals/{request_id}/approve",
        "POST /api/v1/approvals/{request_id}/reject",
        "POST /api/v1/approvals/{request_id}/decide",
        "POST /api/v1/agents/grants/elevate",
        "POST /api/v1/service-principals/run-approvals/{run_approval_id}/approve",
        "DELETE /api/v1/runner-principals/{name}/revoke",
        "POST /api/v1/runner-principals/{name}/write-allowlist",
        "DELETE /api/v1/agent-principals/{name}/revoke",
        "PUT /api/v1/checks/assignment/{runner}",
    ):
        checks = keys[key]
        assert checks is not None and checks & HUMAN_CHECKS, key


def test_each_open_route_is_still_open() -> None:
    """A listed open route exists and still has no sign-in; else take it off the list."""
    keys = _app_checks()
    stale = [key for key in OPEN_ROUTES if key not in keys or _signed_in(key, keys[key])]
    assert stale == []


def test_the_console_session_middleware_is_on_the_app() -> None:
    """The ``/ui/`` sign-in rule of this test holds only while the middleware runs."""
    assert UISessionMiddleware in {middleware.cls for middleware in app.user_middleware}


def test_each_route_with_rights_in_the_handler_still_needs_the_entry() -> None:
    """A listed route exists, signs in, and has no rights check before the handler."""
    keys = _app_checks()
    stale = [
        key
        for key in sorted(RIGHTS_IN_HANDLER)
        if key not in keys or not _signed_in(key, keys[key]) or (keys[key] or set()) & RIGHTS_CHECKS
    ]
    assert stale == []


def test_each_rights_check_is_used_by_a_route() -> None:
    """A check on the list that no route uses is gone; take it off the list."""
    used = set().union(*(checks for checks in _app_checks().values() if checks))
    assert sorted((RIGHTS_CHECKS | HUMAN_CHECKS | SIGN_IN_CHECKS) - used) == []


# --- The test fails on a route that does not say who may call it -----------


def _dummy_app() -> FastAPI:
    """A small app with one guarded route and one route per kind of gap."""
    dummy = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    router = APIRouter(prefix="/api/v1/dummy")

    @router.get("/guarded", dependencies=[Depends(require_role(TenantRole.OPERATOR))])
    def guarded() -> None:
        pass

    @router.get("/open")
    def unguarded() -> None:
        pass

    @router.post("/signed-in", dependencies=[Depends(verify_jwt)])
    def signed_in_only() -> None:
        pass

    @router.post("/{request_id}/approve", dependencies=[Depends(require_role(TenantRole.OPERATOR))])
    def approve_without_human_check() -> None:
        pass

    @router.post(
        "/grants/elevate",
        dependencies=[
            Depends(require_human_principal),
            Depends(require_role(TenantRole.TENANT_ADMIN)),
        ],
    )
    def elevate_with_human_check() -> None:
        pass

    @router.post("/human-only", dependencies=[Depends(require_human_principal)])
    def human_check_without_role() -> None:
        pass

    dummy.include_router(router)

    @dummy.post("/ui/dummy/delete")
    def console_page_without_rights() -> None:
        pass

    @dummy.websocket("/ui/dummy/ws")
    async def console_websocket_without_sign_in(websocket: WebSocket) -> None:
        pass

    dummy.mount("/files", StaticFiles(directory="."), name="files")
    return dummy


def test_a_route_without_any_check_fails() -> None:
    problems = route_problems(_dummy_app().routes, open_routes={}, rights_in_handler=frozenset())
    assert any(p.startswith("GET /api/v1/dummy/open: no sign-in check") for p in problems)


def test_a_signed_in_route_without_a_rights_check_fails() -> None:
    problems = route_problems(_dummy_app().routes, open_routes={}, rights_in_handler=frozenset())
    assert any(p.startswith("POST /api/v1/dummy/signed-in: no rights check") for p in problems)


def test_a_console_page_without_a_rights_check_fails() -> None:
    """The session middleware signs the page in; the rights check is still needed."""
    problems = route_problems(_dummy_app().routes, open_routes={}, rights_in_handler=frozenset())
    assert any(p.startswith("POST /ui/dummy/delete: no rights check") for p in problems)


def test_a_human_check_alone_is_no_rights_check() -> None:
    """``require_human_principal`` refuses an agent, but a read-only person passes it."""
    problems = route_problems(_dummy_app().routes, open_routes={}, rights_in_handler=frozenset())
    assert any(p.startswith("POST /api/v1/dummy/human-only: no rights check") for p in problems)


def test_a_console_websocket_without_a_sign_in_check_fails() -> None:
    """The console session middleware lets a websocket through, so it signs nothing in."""
    problems = route_problems(_dummy_app().routes, open_routes={}, rights_in_handler=frozenset())
    assert any(p.startswith("WEBSOCKET /ui/dummy/ws: no sign-in check") for p in problems)


def test_an_approve_route_without_a_human_check_fails() -> None:
    problems = route_problems(_dummy_app().routes, open_routes={}, rights_in_handler=frozenset())
    assert any(
        p.startswith("POST /api/v1/dummy/{request_id}/approve: only a person") for p in problems
    )
    assert not any("/grants/elevate" in p for p in problems)


def test_a_mount_without_an_entry_fails() -> None:
    problems = route_problems(_dummy_app().routes, open_routes={}, rights_in_handler=frozenset())
    assert any(p.startswith("MOUNT /files: no sign-in check") for p in problems)


def test_the_guarded_dummy_route_passes() -> None:
    problems = route_problems(_dummy_app().routes, open_routes={}, rights_in_handler=frozenset())
    assert not any("/guarded" in p for p in problems)


def test_the_lists_let_a_dummy_route_through() -> None:
    """An entry on a list is what lets a route without a check pass."""
    problems = route_problems(
        _dummy_app().routes,
        open_routes={
            "GET /api/v1/dummy/open": "test",
            "MOUNT /files": "test",
            "WEBSOCKET /ui/dummy/ws": "test",
        },
        rights_in_handler=frozenset(
            {
                "POST /api/v1/dummy/signed-in",
                "POST /api/v1/dummy/human-only",
                "POST /ui/dummy/delete",
            }
        ),
    )
    assert [p.split(":")[0] for p in problems] == ["POST /api/v1/dummy/{request_id}/approve"]


@pytest.mark.parametrize("routes", [[], ()])
def test_an_app_with_no_routes_has_no_problems(routes: list[Any]) -> None:
    assert route_problems(routes) == []
