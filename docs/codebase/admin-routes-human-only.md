# Admin changes are made by people (`require_human_admin`)

## Overview

An admin REST route that changes data is for people by default. A machine
login (agent, service or runner) is refused, also when its token holds the
`tenant_admin` role. A route that machine logins must reach is an opt-out
that a reviewer accepts, with a written reason.

Three parts:

- **The check:** `require_human_admin` in
  `backend/src/meho_backplane/auth/rbac.py`. It is a FastAPI dependency.
- **The opt-out list:** `backend/tests/cross/machine_admin_routes.txt`.
  One `METHOD path` per line, under a `## reason` line.
- **The guard:** `backend/tests/cross/test_admin_routes_human_only.py`.
  It reads the dependencies of every route of the app and fails for an
  admin route that changes data and has neither a person check nor a line
  in the list.

## The check

```python
@router.post("/things")
async def create_thing(operator: Operator = Depends(require_human_admin)) -> ...: ...
```

`require_human_admin` checks two things, in this order:

1. The login is a person. A machine login gets `403` with
   `detail: "human_principal_required: <text>"`. The text
   (`HUMAN_ADMIN_REMEDIATION`) says to sign in as a person in the operator
   console or the meho CLI.
2. The person has `tenant_admin` (a platform admin counts as one). Anyone
   lower gets `403 insufficient_role`.

The person check comes first, so a machine login learns the real reason.
A runner token never reaches it on most routes: the runner path check in
the middleware answers `403 runner_scope_violation` before.

It returns the `Operator`, so the route scopes its work to
`operator.tenant_id` as usual.

## What counts as a person check for the guard

The guard looks at an admin route that changes data: a method other than
`GET`, `HEAD` or `OPTIONS`, and a `require_role(TenantRole.TENANT_ADMIN)`
dependency. It counts a route as person-only when one of its dependencies
is:

- `require_human_admin` or `require_human_principal`; or
- a route's own check function that calls `ensure_human_principal` (for
  example `_require_admin_person` in `api/v1/targets.py`, which uses its
  own refusal text).

A call to `ensure_human_principal` inside the endpoint does not count:
an endpoint may refuse machines for some requests only (an agent grant
revoke refuses them only for a `deny` grant). Such a route stays on the
list.

The guard also fails for a stale line: a listed route that is gone, no
longer needs `tenant_admin`, or refuses machine logins already. So moving
a route to `require_human_admin` removes its line in the same change.

## Adding an admin route

- The default: `Depends(require_human_admin)`.
- When agents or services must call it (for example an MCP operator tool
  shares the route's service code and a CLI script calls the route), use
  `require_role(TenantRole.TENANT_ADMIN)` and add the route to the list
  under a `## reason` line that says why. The review of the pull request
  accepts or refuses that reason.

## Known issues

- The list holds the routes that were open to machine logins before this
  default came in (December 2026). Each one keeps its behavior. Moving one
  to `require_human_admin` is its own reviewed change, because MCP tools
  and scripts may call it.
- The guard reads the REST routes only. The MCP tools have their own
  person-only list (`mcp/human_only.py`) and the console routes check
  people with `resolve_human_admin_or_403`.

## References

- `docs/codebase/agent-permission-grants.md` (the routes that were
  person-only before).
- Tests: `backend/tests/test_rbac_require_human_admin.py`,
  `backend/tests/cross/test_admin_routes_human_only.py`.
