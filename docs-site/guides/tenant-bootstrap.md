# Add a tenant

A tenant is a separate space in MEHO, with its own systems and
passwords. This guide adds a new tenant to a running MEHO and lets its
first people log in.

!!! warning "Each step waits for approval"

    Every step that changes a Keycloak group or user is registered at
    the **dangerous** risk level, so each one waits for approval.

    A Keycloak target and a Vault target are **high risk** in MEHO: they
    are, or can be, MEHO's own login system and secret store. On a
    high-risk target MEHO raises a change of rights and a credential
    write to the **destructive** risk level. So the Keycloak steps and the
    Vault steps of this guide wait for a person, and only an **Admin**
    (`tenant_admin`) or a **Platform Admin** approves them. An Operator
    cannot approve them. The approval request says why:
    "Raised: the target is high risk".

    Two kinds of step get different approvers:

    - **Create a group** (Step 2): a MEHO-Admin
      may approve their own. Anyone else needs a second person: an
      admin.
    - **Create a user** (Step 4) and **add a person to a group**
      (Step 5): these are changes of rights. An admin approves them with
      a click in the web console. In MEHO's own login realm only a
      platform admin approves them, and that may be the platform admin
      who asked, whatever way they asked. Outside it a tenant
      admin or a platform admin approves them, and may be the person who
      asked. An Operator cannot approve them.
      See [Changes of rights](approvals-and-break-glass.md#changes-of-rights).

    For Steps 4 and 5, an admin approves each change in the web console
    (in MEHO's own login realm, a platform admin).
    No setup below changes that.

    For the group step, pick one of these before you start:

    - **You are a MEHO-Admin** in your current
      tenant, and you approve it yourself, on purpose, in the web
      interface.
    - **A second person** in your current tenant (an admin) approves it.

    The group operations stay registered at the dangerous risk level
    (decision record:
    [tenant groups stay at the dangerous risk level](https://github.com/evoila/meho/blob/main/docs/decisions/2026-10-28-tenant-groups-stay-dangerous.md)).
    The raise comes from the target, not from the operation.

## How a person gets a tenant

MEHO has no "create tenant" command. A tenant is only a UUID in the
login token (the `tenant_id` value). The person's **role group** in
Keycloak puts it there:

- A role group carries two attributes: `tenant_id` (the tenant's UUID)
  and `tenant_role` (`read_only`, `operator` or `tenant_admin`).
- The `tenant-id` and `tenant-role` mappers copy these values from the
  person's group into the token.
- A person in **no** role group gets no tenant. MEHO refuses the login
  with `401 missing_tenant_claim`.
- A person in **two** role groups is refused with
  `401 multiple_role_groups`.

So adding a tenant means: make role groups that carry the new UUID, and
put people in them.

!!! note "Do not put the tenant on the user"

    Do not set `tenant_id` or `tenant_role` as attributes of the user
    when you create the user. With Keycloak's default user profile,
    Keycloak drops these values, and the person still gets
    `missing_tenant_claim`. Always use a role group.

The first tenant of a site is made at install time by
`meho admin keycloak bootstrap-clients` (see
[Keycloak realm setup](../install/keycloak-realm.md#step-5-create-the-three-groups)).
This guide adds the next tenant through MEHO's Keycloak operations, so
each change is approved and stored in the audit log.

## Before you start

- A Keycloak target registered in MEHO (here called `keycloak-main`).
- A Vault target registered in MEHO (here called `vault-main`), and the
  right to write Vault identities and groups.
- An `operator` or `tenant_admin` login in your current tenant.
- For the group step: a second person who can approve, unless you
  approve it yourself as in the box above. For the user and group
  member steps: an admin who is not the person who asked (in MEHO's own
  login realm, a platform admin). For the Vault steps (Step 6): an
  admin. Step 8 needs
  a `tenant_admin` approver in the new tenant too, because an approval
  belongs to one tenant. Step 8 explains the choices.
- This guide gives each person one tenant. For a person who works in
  two or more tenants with one login, follow
  [One person in several tenants](several-tenants.md).

!!! note "On a Linux server (install form 2)"

    This guide works through a Keycloak target: MEHO's own Keycloak,
    registered in MEHO with a Keycloak admin login. The install of this
    form registers no such target. To add people to your tenant, open the
    Keycloak admin console with `sudo meho-host keycloak-console on`, and
    follow
    [Add more people](../install/form-2-linux-server.md#add-more-people).

## Step 1: Make the tenant UUID

```bash
uuidgen | tr 'A-Z' 'a-z'
```

Write the UUID down. The steps below call it `<tenant-uuid>`. Pick a
short name for the tenant too, for example `acme`.

## Step 2: Create the role groups

Create one group per role the tenant needs. Name them
`MEHO-<tenant>-<Role>`, like the groups that ship today. Each group
carries the new UUID:

```bash
meho keycloak group create --target keycloak-main --name MEHO-acme-Readers \
  --attribute tenant_id=<tenant-uuid> --attribute tenant_role=read_only
meho keycloak group create --target keycloak-main --name MEHO-acme-Operators \
  --attribute tenant_id=<tenant-uuid> --attribute tenant_role=operator
meho keycloak group create --target keycloak-main --name MEHO-acme-Admins \
  --attribute tenant_id=<tenant-uuid> --attribute tenant_role=tenant_admin
```

Each command waits for approval and prints an approval id. The second
person approves it:

```bash
meho approvals list
meho approvals approve <approval-id>
```

Check the groups and their attributes. The plain table shows only the
name, the path and the id, so ask for JSON:

```bash
meho keycloak group list --target keycloak-main --search MEHO-acme --attributes --json \
  | jq '.result.rows[] | {name, attributes}'
```

Each group must show the new UUID under `tenant_id` and its role under
`tenant_role`. `tenant_role` uses an underscore (`read_only`), never a
hyphen.

## Step 3: Tell MEHO the new group names

MEHO checks that a person is in only one role group. It knows the role
groups by name, from the `JWT_ROLE_GROUPS` setting. The default is the
five `MEHO-*` groups that ship with MEHO. Upper and lower case do not
count: `meho-acme-readers` is the same group as `MEHO-acme-Readers`.

Add the new names to the setting, through `extraEnv` in your Helm
values. The value replaces the default, so list the five default groups
too:

```yaml
extraEnv:
  - name: JWT_ROLE_GROUPS
    value: >-
      MEHO-Readers,MEHO-Operators,MEHO-SA-Operators,MEHO-Admins,MEHO-Approvers,
      MEHO-acme-Readers,MEHO-acme-Operators,MEHO-acme-Admins
```

Without this step, logins still work, but MEHO does not notice a person
who is in a default group and in a new group at the same time.

This check runs only for a login whose token has no `meho_tenants`
list. A realm with the `meho-tenants` mapper (the standard setup from
v0.39.0 on) sends that list, and MEHO then takes the tenant from the
`meho_tenant` attribute of the groups instead. See
[One person in several tenants](several-tenants.md).

## Step 4: Create the users

Create each person with a password that is stored in Vault. Do not put
`tenant_id` or `tenant_role` in the user file.

```bash
cat > alice.json <<'EOF'
{"username": "alice@acme.example", "email": "alice@acme.example", "enabled": true}
EOF
meho keycloak user create --target keycloak-main -f alice.json \
  --password-secret-ref <vault-path-of-the-password> --temporary
```

This step waits for approval too (registered at `dangerous`, raised to
`destructive` on the Keycloak target). Creating a
user is a change of rights, so an admin (a tenant admin or a platform
admin) approves it with a click in the web console. In MEHO's own login
realm only a platform admin approves it. See
[Changes of rights](approvals-and-break-glass.md#changes-of-rights).

## Step 5: Put each person in exactly one group

```bash
meho keycloak group member add --target keycloak-main \
  --username alice@acme.example --group-name MEHO-acme-Admins
```

Adding a person to a group is a change of rights. An admin approves it
with a click in the web console (in MEHO's own login realm, a platform
admin). Check the members:

```bash
meho keycloak group member list --target keycloak-main --id <group-id>
```

## Step 6: Give each person access to the tenant's secrets in Vault

MEHO keeps a tenant's passwords in Vault under
`secret/tenants/<tenant-uuid>/<target>`. Vault lets a person read that
path only when the person's **Vault identity** has two things:

- the metadata `tenant_id=<tenant-uuid>`, and
- membership in a Vault group that carries the policy for the person's
  role.

Keycloak groups do not create either. Without this step, the person
can log in, but every operation that needs a password fails with a
Vault permission error.

The policy bodies and the full recipe are in the runbook
[per-tenant Vault policies](https://github.com/evoila/meho/blob/main/docs/cross-repo/connector-vault-tenant-policy.md).
The steps below run that recipe through MEHO's Vault operations, so each
write is approved and stored in the audit log. `vault-main` is your
Vault target. Every identity write and every policy write is registered
at the **dangerous** risk level. A Vault target is MEHO's own secret
store, so it is high risk, and MEHO raises each of these writes to
**destructive**: an Admin or a Platform Admin approves each one. An
Operator cannot.

1. **Check that the three shared policies exist.** They are written
   once per site and shared by every tenant:

   ```bash
   meho operation call vault-1.x vault.sys.policy.list --target vault-main
   ```

   The list must contain `meho-tenant-read-only`,
   `meho-tenant-operator` and `meho-tenant-admin`. If one is missing,
   write it from section 2 of the runbook with `vault.sys.policy.write`.

2. **Create the person's Vault identity with the tenant metadata.** The
   identity name is the person's Keycloak user id (the `sub` claim).
   Keycloak's `--username` filter is a partial match, so `alice` also
   finds `alice2`. The `jq` filter below keeps only the exact username
   and stops when it does not find exactly one user:

   ```bash
   meho keycloak user list --target keycloak-main --username alice@acme.example --json \
     | jq -r '[.result.rows[] | select(.username == "alice@acme.example")]
              | if length == 1 then .[0].id else error("expected one user, found \(length)") end'
   meho operation call vault-1.x vault.identity.entity.write --target vault-main \
     --params '{"name": "<keycloak-user-id>", "metadata": {"tenant_id": "<tenant-uuid>"}}'
   ```

   Write down the `entity_id` from the result.

3. **Link the person's login to that identity.** Vault needs an alias
   on the JWT auth mount that MEHO logs in with (`jwt` by default; the
   setting is `VAULT_OIDC_MOUNT_PATH`). Without the alias, Vault makes a
   second, empty identity on the first login, and the metadata from
   step 2 is not used.

   ```bash
   meho vault sys auth-list --target vault-main --json \
     | jq -r '.result.auth_methods["jwt/"].accessor'
   meho operation call vault-1.x vault.identity.entity_alias.write --target vault-main \
     --params '{"name": "<keycloak-user-id>", "canonical_id": "<entity-id>", "mount_accessor": "<accessor>"}'
   ```

4. **Put the identity in the tenant's role group.** One group per
   tenant and role, named `meho-tenant-<tenant-uuid>-<role>`. The group
   carries the policy for that role:

   | Keycloak `tenant_role` | Vault group | Policy |
   |---|---|---|
   | `read_only` | `meho-tenant-<tenant-uuid>-read_only` | `meho-tenant-read-only` |
   | `operator` | `meho-tenant-<tenant-uuid>-operator` | `meho-tenant-operator` |
   | `tenant_admin` | `meho-tenant-<tenant-uuid>-tenant_admin` | `meho-tenant-admin` |

   ```bash
   meho operation call vault-1.x vault.identity.group.write --target vault-main \
     --params '{"name": "meho-tenant-<tenant-uuid>-tenant_admin", "policies": ["meho-tenant-admin"], "member_entity_ids": ["<entity-id>"]}'
   ```

   The member list replaces the old one. When you add a second person
   to a group that exists, list every member again.

Repeat steps 2 to 4 for each person. The Vault group must match the
`tenant_role` of the person's Keycloak group from Step 5.

## Step 7 (optional): Give the tenant its own Vault login role

By default every tenant logs in to Vault with the same role
(`VAULT_OIDC_ROLE`, usually `meho-mcp`). Step 6 already keeps each
tenant's passwords apart. A separate login role adds a second fence,
for example a different token lifetime per tenant:

1. In Vault, create a JWT login role for the tenant. Bind it to the
   tenant with `bound_claims` on `tenant_id`, and give it the same
   policies as the shared role.
2. Add `<tenant-uuid>=<vault-role>` to `VAULT_OIDC_ROLE_BY_TENANT`
   (comma-separated, through `extraEnv`), then restart MEHO.

A wrong entry stops MEHO from starting, so check the value before you
roll it out. The login-role recipe is in the
[connector Vault policy runbook](https://github.com/evoila/meho/blob/main/docs/cross-repo/connector-vault-policy.md).

## Step 8: Check the first login and the secret access

The new person logs in and checks the tenant:

```bash
meho login https://meho.example.com
meho status --json | jq .operator
```

The output must show the new `tenant_id` and the expected
`tenant_role`.

Then the new `tenant_admin` checks that Vault accepts the tenant. The
test write below waits for approval, and so does its cleanup. An
approval belongs to one tenant: the second person from your current
tenant cannot see or approve a request made in the new tenant. So the
new tenant needs its own approver first.

The approver must be a `tenant_admin` of the new tenant. An approved
operation runs as the **approver**, not as the person who asked for it.
The test write and its cleanup therefore use the approver's Vault
policy. The `operator` policy writes only under `rotation/*` and cannot
delete anything, so an `operator` approver fails with
`permission denied`. The `tenant_admin` policy covers both: the write
under `tenants/<tenant-uuid>/*` and the cleanup, which needs `update`
on `secret/delete/tenants/<tenant-uuid>/*`. Check that your
`meho-tenant-admin` policy has that `secret/delete/...` grant from
section 2.3 of the
[per-tenant Vault policies runbook](https://github.com/evoila/meho/blob/main/docs/cross-repo/connector-vault-tenant-policy.md).
A policy written before that grant was added fails the cleanup.

Pick one of these two ways to get an approver:

- **The new `tenant_admin` approves their own requests.** A person with
  the `tenant_admin` role is in MEHO-Admins, and MEHO-Admins may approve
  their own changes, also `dangerous` ones. The new `tenant_admin`
  approves the test write and the cleanup in the web interface.
- **A second person in the new tenant.** Run Steps 4 to 6 again for a
  second person with the `tenant_admin` role. You make these requests
  in your current tenant, so your current approver approves them as
  before: an admin who is not you approves Steps 4 and 5.

Both sides need Vault access. The approver needs the Vault identity
from Step 6, with the `tenant_admin` Vault group. The approved write
and the cleanup run under the approver's Vault policy. The requester
needs a Vault identity too, because MEHO checks the requester's access
before it stores the request. The read checks the reader's.

The new tenant has no targets yet, so register the Vault target in the
new tenant first. It needs no password, because MEHO logs in to Vault
with the person's own token. `meho targets add` waits for approval and
prints an approval id, so approve it before you use the target:

```bash
meho targets add vault-main --product vault --host vault.example.com --no-secret-ref
meho approvals approve <approval-id-from-targets-add>
```

Then write one test secret, let the approver approve it, and read its
key names back:

```bash
meho vault kv put --target vault-main secret tenants/<tenant-uuid>/smoke-test --data '{"ok": "yes"}'
# The approver, logged in to the new tenant:
meho approvals list
meho approvals approve <approval-id>
# Back as the first person:
meho operation call vault-1.x vault.kv.read_hidden --target vault-main \
  --params '{"mount": "secret", "path": "tenants/<tenant-uuid>/smoke-test"}'
```

The read must return the key name `ok`. It never returns the value:
MEHO shows a secret value only in the web console
([Secret values stay hidden](../can-do/hidden-secrets.md#where-meho-shows-a-secret-value)).
A `permission denied` from Vault
on the write means the identity metadata or the group from Step 6 is
missing for the approver, or the approver is not a `tenant_admin`. The
same error on the read means the identity or group is missing for the
reader.

The test write stores a value in MEHO's own secret store, so MEHO
raises it to `destructive` and only an Admin approves it.

Delete the test secret afterwards. The delete runs at the `dangerous`
risk level, so the same `tenant_admin` approver is needed again:

```bash
meho vault kv delete --target vault-main secret tenants/<tenant-uuid>/smoke-test --versions 1
# The approver, logged in to the new tenant:
meho approvals approve <approval-id>
```

## If the login fails

| What you see | Cause | Fix |
|---|---|---|
| `missing_tenant_claim` | The person is in no role group. Or the role group has no `tenant_id` attribute, or the client has no `tenant-id` mapper. | Step 5 (add the person to one group), Step 2 (check the attributes), or [Keycloak realm setup, Step 3](../install/keycloak-realm.md#step-3-add-the-protocol-mappers). Then log in again. |
| `multiple_role_groups` | The person is in two role groups. | Remove the person from one group (`meho keycloak group member remove`). |
| `malformed_tenant_claim` | `tenant_id` on the group is not a UUID. | Fix it with `meho keycloak group update-attributes`. |
| `unknown_tenant_role` | `tenant_role` on the group is not `read_only`, `operator` or `tenant_admin`. | Fix it with `meho keycloak group update-attributes`. |
| Login works, but an operation fails with `permission denied` from Vault | The person's Vault identity has no `tenant_id` metadata, or is not in the tenant's Vault group. An approved write runs as the approver, so this can be the approver's identity. | Step 6 for that person. Check with section 5 of the [per-tenant Vault policies runbook](https://github.com/evoila/meho/blob/main/docs/cross-repo/connector-vault-tenant-policy.md). |
| The approved test write or its cleanup fails with `permission denied` from Vault | The approver is an `operator`, not a `tenant_admin`. Or the `meho-tenant-admin` policy lacks the `secret/delete/...` grant for the cleanup. | Let a `tenant_admin` approve. Add the grant from section 2.3 of the [per-tenant Vault policies runbook](https://github.com/evoila/meho/blob/main/docs/cross-repo/connector-vault-tenant-policy.md). |
| The test write or the cleanup answers `write_capability_denied`, and no approval request appears | The requester's Vault identity has no `tenant_id` metadata, or is not in the tenant's `tenant_admin` Vault group. MEHO checks the requester's access before it stores the request. | Step 6 for the requester. |
| `approve` answers `self_approval_forbidden` | You asked for the group step and tried to approve it yourself, and you are not a MEHO-Admin. | Ask a person in one of the groups the refusal names to approve it on the Approvals page of the web interface. |
| `approve` answers `rights_change_required` ("This is a change of rights. Approve this change of rights in the web console." or "Only an admin may approve it.") | Steps 4 and 5 are changes of rights. You approved on the command line, or you are not an admin in this tenant. | An admin approves it on the Approvals page of the web console. |
| `meho approvals list` in the new tenant shows nothing, but a request is waiting | The request was made in another tenant. Approvals belong to one tenant. | Log in to the tenant where the request was made, or set up an approver in the new tenant (Step 8). |
