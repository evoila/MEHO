# Bindings: which login group is which team

The `bindings` section of a tenant's policy file
([policy.md](policy.md)) says which login group is which team. A binding
gives a group one of three group kinds (`Readers`, `Operators`,
`Admins`) and a set of categories. The old kinds `SA-Operators` and
`Approvers` are still accepted: MEHO reads them as `Operators` and
`Readers` (`read_kind` in `policy/document.py`). There are no new roles.

**The present state.** The bindings are stored and checked at import, but
the login path applies none. A login keeps the kind MEHO works out from
its token: `Operator.bound_kind` stays `None`, and no login is refused
with `401 multiple_bound_kinds`. The functions `bind`, `shipped_bindings`,
`bindings_from_document` and `token_groups` still exist as plain
functions; no login calls them. MEHO does not read the install variable
`POLICY_APPROVER_ROUTING` ([policy.md](policy.md), "Install variables
that MEHO no longer reads").

Code: `backend/src/meho_backplane/policy/bindings.py`.

## Overview

```yaml
bindings:
  - match: {group: /MEHO-Operators/Network}   # the group's full path
    kind: SA-Operators
    categories: [network]
  - match: {attribute: tenant-a-storage}         # a value of the group attribute
    kind: Operators
    categories: [storage]
  - match: {group: /MEHO-Bots}
    kind: Readers
    categories: ["*"]                         # every category
    principal: agent                          # default: person
```

A binding matches one group exactly, never by its short name. A short name
can match more than one group: a group with the same name in another
branch, a group synced from a company directory, or the same name in
another case.

- `group` is the full path. It must start with `/`. It matches an entry of
  the token's `groups` claim with exactly the same text, upper and lower
  case included. The Keycloak group-membership mapper must send full paths
  (`Full group path` on). A short name in the token never matches.
- `attribute` is a value of the Keycloak group attribute `meho_group`. A
  User Attribute mapper (Multivalued and Aggregate on) copies the values of
  all the person's groups into the token claim `meho_groups`. The match is
  exact.
- The `groups` claim must be a list of texts. A `groups` claim of another
  shape (one text, a map, a list with a number in it), or a `meho_groups`
  claim that is not a text or a list of texts, matches no binding at all,
  the same rule as for self-approval today: anything unclear gives no
  kind. MEHO logs `policy_bindings_malformed_groups_claim`.
- `kind` is one of the five group kinds.
- `categories` is a list of categories of the taxonomy, or `["*"]` for
  every category.
- `principal` is `person` (the default), `agent`, `service` or `runner`.
  A binding matches only a login of that kind.

## Key types

- `BindingEntry`: one binding, with `ref` (for example
  `tenant:bindings[2]` or `shipped:bindings[0]`), `kind`, `categories`,
  `group` or `attribute`, and `principal`.
- `BoundKindConflictError`: the bindings that match a login give two kinds.
- `Operator.bound_kind` and `Operator.bound_categories`
  (`auth/operator.py`): what the bindings gave the login in the current
  tenant. The login path sets neither, so they stay `None` and empty.

## What MEHO does with stored bindings

- The import checks them ("The import checks" below) and stores them as
  data. The import diff (and `meho policy diff`) has a `bindings` section
  with `added`, `changed` and `removed`, compared with the **stored**
  bindings. A file without `bindings` removes every stored binding.
- A binding stored with an old kind (`SA-Operators`, `Approvers`) keeps
  it. `canonical_sha256` and the bindings diff compare a binding by the
  kind MEHO reads it as (`binding_meaning` in `policy/document.py`).
- `meho policy export` of a tenant writes the stored `bindings` part, as
  stored, and the file imports again with "No change.". A tenant with no
  stored bindings gets no `bindings` part.
- No login path calls `bind`, and the shipped bindings
  (`shipped_binding_documents`, made from the login settings
  `JWT_ROLE_GROUPS` and `JWT_SELF_APPROVER_GROUP`) count nowhere. A
  login's kind, role and approve flags come from its token.

## The import checks

`binding_mistakes`, called from `check_document` (`policy/validate.py`):

- `bindings` in the install's file: "`bindings` belongs to a tenant's
  policy file. Each tenant binds its own login groups."
- An agent or a service with a kind that may approve (every kind but
  `Readers`): "`bindings[N]` gives an agent or a service a group kind that
  may approve. Only a person approves, with a click in the web interface or
  a fresh sign-in."
- A runner: "`bindings[N]`: a runner cannot get a role. A runner only runs
  what MEHO has already decided."
- A category that is not in the taxonomy.

The parser (`policy/document.py`) refuses a short name in `group`, a match
with both or neither of `group` and `attribute`, an unknown kind or login
kind, `"*"` next to other categories, and the same match twice.

A binding edit is a change of rights: bindings change only through the
policy import, and the import carries the rights-change mark
([policy.md](policy.md)). An import with a token waits until an admin
approves it in the web console; that admin may be the one who asked. An
admin's import through the Run window of the web console waits in the
same way. The
import diff has a `bindings` section with `added`, `changed` and
`removed`.

A stored binding matches a group path or attribute value of the whole
Keycloak realm, not only the groups of its tenant. Who is in a group is
decided in Keycloak, by whoever manages that group. When a binding names a
group of another tenant (for example `/MEHO-lab-b-Operators/Network`),
the people in that group get the kind in this tenant too, if they work in
this tenant at all and have the base level of the kind here. The other
tenant's admins then decide, with their group changes, who gets the kind
here. So bind only groups that your tenant manages, and use paths and
attribute values with the tenant's name in them.

## Other places that read the kind

- A delegated agent run (`delegated_operator` in `auth/delegation.py`)
  clears `bound_kind` and `bound_categories`, next to the `approver` and
  self-approval flags.
- The audit rows of an approval (`_write_audit_row` in
  `operations/approval_queue.py`) carry `bound_kind` in their payload only
  when the person who acted on the row has one. The login path sets none,
  so the key is left out.

## Dependencies

- `auth/operator.py`: `RoleGroup`, `group_grant`, `is_human_principal`.
- `policy/document.py`: the file models, `GROUP_KINDS`, `ALL_CATEGORIES`.
- `db/models/policy.py`: `TenantPolicy`.

## Known issues

- No code reads `bound_categories`.
- The shipped realm sends short group names (`Full group path` off). Then
  only `attribute` bindings match until a site turns full paths on.

## References

- `docs/decisions/2026-11-09-configurable-policy.md`, decision 2.
- `docs/decisions/login-role-groups.md`: the five groups and the mappers.
- Login setup: `docs-site/install/keycloak-realm.md` and
  `docs/cross-repo/keycloak-tenant-claims.md`.
- Tests: `backend/tests/test_policy_bindings.py`,
  `backend/tests/test_policy_bindings_parity.py`,
  `backend/tests/test_api_v1_policy_export_bindings.py` (export, then
  import of the same tenant file through REST is "No change.", with and
  without stored bindings) and
  `backend/tests/integration/test_keycloak_role_groups_e2e.py` (the
  claims of a real Keycloak with full paths and the `meho-groups` mapper).
