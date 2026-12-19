# Core bootstrap Job — the realm stage finishes the built-in Keycloak (#4043, #4592)

## Overview

When the built-in Keycloak is on (`coreKeycloak.enabled`), the Helm chart
runs a `bootstrap` Job after every install and every upgrade. Its one stage
today, the realm stage, finishes the Keycloak realm `meho`:

- It sets the secrets of the confidential clients `meho-admin`, `meho-web`
  and `meho-check-runner` from the `<release>-core-…` Secrets the
  [secrets Job](core-secrets.md) made. Keycloak and the backplane then always
  use the same value.
- It adds what a newer realm file brings: client scopes, groups, clients,
  the mappers on a client and the scopes assigned to a client. Keycloak
  reads the realm file only at its first start, so this is the only way an
  upgrade reaches a running realm.
- It makes one person with a temporary password: the first admin, who is
  also the platform admin. The password goes into the Secret
  `<release>-core-first-login`. It makes no `approver` login. A login
  and a Secret key of an older install stay as they are.
- On the first run it makes the console admin: a user of realm `master`
  who administers realm `meho` in the Keycloak admin console (every role
  of the `master` client `meho-realm` except `impersonation`). Its name and
  temporary password go into the Secret `<release>-core-console-admin`. At
  its first login it sets a new password and an authenticator code.
- On the first run it logs in with Keycloak's temporary first-start account,
  checks that `meho-admin` can log in, and then removes the first-start
  account. Every later run logs in as `meho-admin`.
- It makes the three role groups of every extra tenant in
  `coreKeycloak.tenants` (see [Several tenants](#several-tenants)).
- When `coreKeycloak.ci.enabled` is on, it also makes a login for automated
  install proofs.
- When `coreKeycloak.companyLogin.enabled` is on, it puts the company login
  system in front of Keycloak (see "The company login" below).

What is true after the Job ran:

- The first admin can log in with `meho login https://<host>` or in the
  browser. Keycloak asks for a new password first. The token then carries
  the first tenant's id, the role `tenant_admin` and `platform_admin`.
- The first admin may approve their own changes: members of
  `MEHO-Admins` may (`Operator.may_self_approve`).
- The console admin can log in to the admin console at
  `https://<host>/auth/admin/master/console/#/meho` (with
  `coreKeycloak.ingress.exposeAdmin: true`), pick realm `meho` and manage
  people and user directories (LDAP user federation). MEHO
  refuses its token: it does not come from realm `meho`. On install form
  2, `sudo meho-host keycloak-console on` sets `exposeAdmin` and copies
  this Secret to a file for root only
  ([linux-server-meho-host.md](linux-server-meho-host.md#keycloak-console-on-and-keycloak-console-off)).
- A second run with the same values changes nothing.
- The Job's output names objects and says `created`, `kept` or `removed`. It
  never holds a password or a secret.

## The people

| Person | Values key (user name) | Groups | What the login carries |
|---|---|---|---|
| First admin | `coreKeycloak.firstLogin.adminUsername` (default `admin`) | `MEHO-Admins`, `MEHO-Platform-Admins` | `tenant_role: tenant_admin`, `platform_admin: true` |

The first admin gets a 32-character password from the one alphabet `[A-Za-z0-9]`, stored
as a temporary credential with the required actions `UPDATE_PASSWORD` and
`CONFIGURE_TOTP`, so Keycloak forces a change at the first login and then
asks the person to set up an authenticator app. The realm's user profile
also wants a first name, a last name and an email, so the first browser
login asks for those too. After the code app, the login shows twelve
recovery codes once (see "Recovery codes" below). A later login asks for
the code, or for one recovery code instead. Until both are done, a login
without a browser (for
example the password grant) is refused with "Account is not fully set up".

**Recovery codes.** Keycloak reads the realm file only at its first start,
so every run sets two realm settings through the Admin API
(`core/keycloak_recovery.py`): the "Configure OTP" required action gets the
option "Add recovery codes" (config key `add-recovery-codes`), and the step
"Recovery Authentication Code Form" of the `browser` flow goes from Disabled
to Alternative. Reading and changing both need `manage-realm`: the
first-start account has it, and the realm file gives it to `meho-admin`
(#6280). An older install may lack it on `meho-admin`; then the stage
already stops at the login flows (step 3 below), before this step. The
code of this step still prints one line ("recovery codes: not checked
...") when it cannot read the settings, and goes on. A run that finds
both set changes nothing. An account that exists already keeps its required
actions, so the code app is asked of new installs only. A test that logs in
as one of these accounts without a browser must send the code too (the
password grant takes it as `totp`). The real-Keycloak test sets up a code
app for each account with a secret it makes up, makes the code from it,
and checks that a login without the code or with a wrong one fails.

The Secret `<release>-core-first-login` holds `admin_username` and
`admin_password`. The person may make it before the install, with a
password they choose (#7759). Before it makes the user, the Job refuses a
password shorter than 16 characters or with a space or a line break at an
end, and never says the value. It does not check once the user exists, so
an upgrade never fails on a password that was changed already. An older install keeps its
`approver_username` and `approver_password` keys; the Job ignores them.
The values key `coreKeycloak.firstLogin.approverUsername` is accepted and
ignored, and the install notes say so when it is set. The install
notes show the `kubectl get secret … -o jsonpath | base64 -d` command with
a pipe into the clipboard (`pbcopy`, `xclip -selection clipboard` or
`wl-copy`) for each password, and warn that the command without the pipe
shows the password on screen. They never print a value. The OpenBao unseal
key line works the same way. The Secret is the source on later runs: if a person is missing but
the Secret exists, the Job makes the person again with the stored password.
Changing a user name in values after the first install has no effect.

## The console admin

| User | Values key (user name) | Realm | Rights |
|---|---|---|---|
| Console admin | `coreKeycloak.firstLogin.consoleAdminUsername` (default `console-admin`) | `master` | every role of the `master` client `meho-realm` except `impersonation` |

Without it nobody could administer realm `meho`: the first-start account
is removed on the first run, `meho-admin` has only `manage-clients`,
`manage-realm` and `manage-users`, and the Admin login has no Keycloak
admin rights. The
AD / LDAP recipe (docs-site/install/login/ad-ldap.md) needs a user
federation, which only a realm admin can add. A company login through
OpenID Connect is set from Helm values instead ("The company login"
below).

`meho-realm` is the client Keycloak makes in realm `master` to administer
realm `meho`. Its roles give the same powers over realm `meho` as
`realm-management` → `realm-admin`.

Two limits on the console admin:

- **No `impersonation`.** With it, the console admin could log in as any
  person of realm `meho` with no password and no code. It could then
  approve in the web console in an approver's name, and the audit would
  name the approver. The Job never grants it. A role granted by hand
  stays: the Job only adds roles. This closes only the direct way in:
  `manage-users` still lets the console admin reset a person's password
  and log in as them. Treat it as a full admin of realm `meho`.
- **An authenticator code.** Realm `master` asks for no code by default.
  The user is made with the required actions `UPDATE_PASSWORD` and
  `CONFIGURE_TOTP`, so the first login sets both a new password and a
  code.

It lives in realm `master` on purpose. `manage-users` lets `meho-admin`
reset the password of any user of realm `meho`, so a realm admin there
could be taken over by anyone holding `meho-admin`'s secret. `meho-admin`
cannot see users of realm `master`. MEHO refuses the console admin's
tokens: they do not come from realm `meho`. Its password is made like the
first admin's (temporary, `UPDATE_PASSWORD`). The Secret
`<release>-core-console-admin` holds `username` and `password`. The
Secret keeps the name of the first run: read the name from the Secret,
not from the values. It is a Secret of its own, not two more keys in
`<release>-core-first-login`: the Job refuses an existing Secret that
lacks a key, so new keys there would break every upgrade.

Only a `master` admin can make users in realm `master`. So:

- **Fresh install** (the run logs in with the first-start account, a
  `master` admin): the Job makes the Secret and the user and grants the
  `meho-realm` roles it lacks (all but `impersonation`), before it removes
  the first-start account.
- **Upgrade** (the first-start account is gone, the run logs in as
  `meho-admin`): the Job makes nothing. With the Secret it prints
  `console admin: kept`. Without it it prints one line that points to
  docs-site/install/keycloak-realm.md, "Console admin on an older
  install", and does not fail. `meho-admin` gets no more rights for it.
- A user of realm `master` with the chosen name that exists before the
  Secret was not made by this install. The Job stops and asks for another
  name in `coreKeycloak.firstLogin.consoleAdminUsername`.
- No user name may start with `service-account-` (Keycloak's prefix for
  service accounts). The Job refuses it for both users: the first admin
  and the console admin.

**One role group per person.** A person is in exactly one of the role
groups (`docs/decisions/login-role-groups.md`). `MEHO-Platform-Admins` is
not a role group: it carries only `platform_admin: true` and no tenant or
role, so it does not change which group gives the tenant. The realm file
puts the `platform-admin` User Attribute mapper on the clients people
log in with (`meho-cli`, `meho-mcp`, `meho-mcp-code`, `meho-mcp-desktop`,
`meho-web`), the same way as the `approver` mapper. `meho-mcp-code` and
`meho-mcp-desktop` (#6210) are copies of `meho-mcp` for the Claude Code
plugin and the Claude Desktop extension; the realm stage adds them to a
running realm like every other client of the realm file. The backplane reads the boolean claim `platform_admin`.

## Several tenants

Design: `docs/decisions/2026-10-28-several-tenants-per-person.md`. Admin
guide (add a tenant, put a person in two tenants, switch): `docs-site/guides/several-tenants.md`.

- The three role groups carry `meho_tenant` =
  `<tenant-uuid>:<tenant>:<Role>`, from the placeholders
  `${MEHO_REALM_TENANT_ID}` and `${MEHO_REALM_TENANT_NAME}`. The name comes
  from `coreKeycloak.tenantName` (default `main`).
- The `meho-tenants` mapper on `meho-cli`, the three MCP clients and `meho-web` lists
  the `meho_tenant` values of all the person's groups in the claim
  `meho_tenants` (Multivalued and Aggregate on).
- `coreKeycloak.tenants` is a list of `{name, id}`. For each entry the Job
  makes `MEHO-<name>-Readers`, `-Operators` and `-Admins`. They carry only `meho_tenant`, never `tenant_id` or
  `tenant_role`. When such a group exists already, the Job removes
  `tenant_id`, `tenant_role` and `approver` from it
  (`OLD_ACCESS_ATTRIBUTES`) and keeps every other attribute. The plan
  field is `Plan.tenants` (`TenantPlan`). A name
  must be lowercase letters, digits and dashes, and not `sa`, `platform`
  or `ci` (those would clash with shipped groups). Names and ids must
  differ from each other and from the first tenant; the Job stops before
  any call otherwise.
- No person is put into these groups by the Job. Doing it through MEHO's
  Keycloak operations still needs a second person's approval.
- A site with one tenant: the upgrade adds `meho_tenant` to the role groups
  and the mapper to the three clients. The token then lists one tenant, and
  every other claim is the same.

## The CI login (off by default)

`coreKeycloak.ci.enabled: true` with `coreKeycloak.ci.tenantId: <uuid>` makes:

- the confidential service client `meho-ci`, a `tenant_admin` of the first
  tenant through fixed claims (`client_credentials`, no browser). Its secret
  is made by the Job and stored in `<release>-core-ci-login` (keys
  `client_id`, `client_secret`);
- the group `MEHO-CI-Admins` with `tenant_id` = `ci.tenantId` and
  `tenant_role: tenant_admin`, a second tenant for cross-tenant proofs.

Turn it on only on a test install: it is a login with fixed admin claims.

It is a machine login (a service account), not a person. So it cannot do
what only a person may do: registering an agent and creating a grant both
answer 403 `human_principal_required` (`auth/rbac.py`,
`ensure_human_principal`). A proof that uses an agent also needs a
person's login, for example the first admin.

## The company login (off by default)

A site connects its company login system (an OpenID Connect server such as
authentik, Entra ID, Okta or ADFS) with the values in
`coreKeycloak.companyLogin`. People then log in on the company login page,
with its own second login step, and come back with a MEHO token from
Keycloak. MEHO still trusts only Keycloak, so the backplane needs no change.
Service accounts stay in Keycloak.

Keycloak's identity broker does the work. The company login sends people
back to `https://<host>/auth/realms/meho/broker/<alias>/endpoint`; the
install notes print this address. On every install and upgrade the realm
stage (`core/company_login.py`, `ensure_company_login`) does this, in order:

1. **Groups.** Every MEHO group named in `groupMap` must exist; otherwise
   the Job stops before it changes anything.
2. **Provider.** Keycloak reads the discovery document itself
   (`POST identity-provider/import-config` with `fromUrl`), so it uses its
   own trusted CAs, including `caBundle`. The stage refuses a company login
   that publishes no signing keys (`jwks_uri`). It then creates or updates
   one OpenID Connect provider: PKCE S256, signature check with the
   published keys, sync mode FORCE, "trust email" off, the first-login flow
   `first broker login` (Keycloak's default, so a company user is never
   linked to a local account without proof), the scopes from `scopes`, and
   the client secret in `client_secret_post` form. Keycloak never returns
   the secret, so the stage sends it on every run; a new value in the
   Secret reaches Keycloak at the next `helm upgrade`. If the discovery
   document cannot be read but the provider exists with the same discovery
   address, the saved addresses stay, so an upgrade that turns
   `autoRedirect` off works while the company login is down. "Cannot be
   read" covers an error reply from Keycloak and a request to Keycloak that
   times out while Keycloak waits for the company login.
3. **Group rules.** One "Advanced Claim to Group" mapper
   (`oidc-advanced-group-idp-mapper`, sync mode FORCE) per `groupMap` line,
   named `meho-group-<company group>`. It puts the person into the MEHO
   group when the `groupsClaim` field holds the company group. With FORCE,
   Keycloak checks again at every company login and takes the person out of
   a group that no longer matches. A changed line updates its mapper; a
   mapper with the `meho-group-` prefix that is no longer listed is
   removed. Other mappers stay. FORCE fixes a membership only through a
   mapper that still exists, so when a line goes away or points at another
   MEHO group, the Job takes the people who came in through the company
   login out of the old group. Local accounts and other memberships stay. A
   person whom another line still maps to that group gets it back at the
   next login. Before it changes any mapper, the Job writes the old groups
   onto the provider (config key `meho.groupCleanup`) and removes that
   note when the people are out. So a run that stops in the middle of the
   cleanup, for example on a timeout, finishes it at the next run and
   nobody keeps an old group.
4. **Auto-redirect.** With `autoRedirect: true`, the "Identity Provider
   Redirector" step of the realm's browser login flow gets the company
   login as its default (config alias `meho-company-login-redirect`), so
   Keycloak never shows its own login page. With `false`, that default is
   removed and the Keycloak login form shows again: the way in with the
   local accounts when the company login is down.
   The same is done on the console's own login flow `meho approval
   touch` (config alias `meho-company-login-redirect-touch`) when the
   realm has it (#6213), so the console still goes straight to the
   company login. Its output line is `auto-redirect (meho approval
   touch): ...`.

What is not done:

- Turning `companyLogin.enabled` off does not remove the provider. The
  stage then does not touch the company login at all.
- A removal from a company group takes effect at the person's next company
  login. A running login, and an offline login, keep working until they
  end or an admin signs the person out in Keycloak.
- A person in two role groups gets an unpredictable role; keep one company
  group per person.

The client secret comes into the Job as `MEHO_COMPANY_LOGIN_CLIENT_SECRET`
by `secretKeyRef` from `companyLogin.clientSecret`. It is never in the plan,
the chart or the output. `companyLogin.caBundle` mounts a ConfigMap into the
Keycloak pod and sets `KC_TRUSTSTORE_PATHS`; Keycloak keeps trusting the
usual public CAs too. `coreKeycloak.trustedCaBundle` does the same for a CA
that Keycloak must trust also with the company login off, for example an
AD or LDAP directory over LDAPS. When both are set, `KC_TRUSTSTORE_PATHS`
lists both files, comma-separated. The Keycloak NetworkPolicy limits only incoming
traffic, so Keycloak can call the company login.

**Rights.** Setting up the provider needs `manage-identity-providers`; the
redirect step needs `manage-realm`. The realm file gives `meho-admin`
`manage-realm` (#6280). With the company login on, the realm ConfigMap of
the Keycloak subchart adds `manage-identity-providers` to `meho-admin`'s
service account; with it off, the rendered realm is the realm file and
nothing else. Keycloak applies the realm at the first start only, and it
does not let an account give itself a role it does not have. So an install
whose first start had the company login off lacks
`manage-identity-providers` (and, before #6280, `manage-realm`); when the
company login is turned on later, its Job stops with a sentence that names
the two roles.
Add them once to the service account of `meho-admin` (realm-management
client roles), with a Keycloak admin login or a temporary one from
Keycloak's `bootstrap-admin` recovery command
(docs-site/install/keycloak-break-glass.md), then run `helm upgrade`
again. With the two roles, the backplane, which uses `meho-admin`, can
also change login settings of realm `meho`; it could already change people
and groups with `manage-users`.

## Key types and files

- `backend/src/meho_backplane/core/bootstrap.py` — the entry point,
  `python -m meho_backplane.core.bootstrap <stage>`. Exit code `0` on
  success, `1` on failure with one sentence on stderr as
  `core_bootstrap_failed: <sentence>`, `2` for a wrong command line.
- `backend/src/meho_backplane/core/keycloak.py` — the realm stage:
  - `Plan` — read from `MEHO_CORE_KEYCLOAK_PLAN`, rendered by the chart:
    the Keycloak Service URL, the realm file path, the Secret names, the
    user names and the extra tenants (`TenantPlan`). Never a value.
  - `tenant_groups(tenant)` — the three groups of an extra tenant.
  - `load_realm_file(path, environ)` — reads the realm file and fills its
    `${...}` placeholders from the Job's environment (the same variables
    the Keycloak pod gets).
  - `finish_realm(plan, environ, admin, store)` — the steps below.
- `backend/src/meho_backplane/core/keycloak_api.py` — `HttpAdmin`, the
  Keycloak Admin REST calls over `httpx` against the Service
  `http://<release>-keycloak:8080/auth`; `Admin`, the narrow interface the
  stage uses (tests run it against a fake); `RealmStageError`.
  - `KubernetesSecretStore.read_data` (in `core/secrets.py`) — reads the
    values of a `<release>-core-*` Secret.
- `backend/src/meho_backplane/core/company_login.py` — the company login:
  `CompanyLoginPlan` (the `company_login` part of the plan, only rendered
  when on) and `ensure_company_login`.
- `deploy/charts/meho/templates/core-bootstrap-job.yaml` — the Job.
- `backend/src/meho_backplane/core/keycloak_role_check.py` and
  `deploy/charts/meho/templates/core-keycloak-role-check.yaml` — the
  role check before an upgrade (see below).
- `deploy/charts/meho/templates/_core-bootstrap.tpl` — the plan.
- `deploy/charts/meho/charts/keycloak/files/meho-realm.json` — the realm
  file; mounted into the Job from the subchart's ConfigMap.

## Control flow

Helm order (the rest of the core's hooks are in
[core-secrets.md](core-secrets.md)):

| Weight | Object | Phases |
|---|---|---|
| -40 | ServiceAccount, Role, RoleBinding `<release>-core-bootstrap` | all four |
| -28 | Job `<release>-check-manage-realm` (`keycloak-role-check` stage) | pre-upgrade |
| 0 | the Keycloak StatefulSet imports the realm file at its first start | install, upgrade |
| 10 | Job `<release>-core-bootstrap` (`keycloak` stage) | post-install, post-upgrade |

Steps of the realm stage, in order:

1. **Wait** until Keycloak serves the realm's discovery document (up to 5
   minutes; the Job's `backoffLimit` retries after that).
2. **Log in.** First with the first-start account (`client_credentials` in
   realm `master`, from `<release>-core-keycloak-bootstrap`), else as
   `meho-admin` (`client_credentials` in realm `meho`, secret from
   `<release>-core-keycloak-admin`). Neither works: the Job stops.
3. **Client scopes, groups, clients** from the realm file, then the groups
   of the extra tenants: each is created when missing (by name). An
   existing group gets the attributes the file (or the tenant) names, when
   a value differs; its other attributes stay (output: `kept (attributes
   set)`). An existing client gets the mappers and the scope assignments
   it lacks, and its secret is set when the file names one. Its token
   settings (`use.refresh.tokens`, `access.token.lifespan`) are set to the
   values of the file when they differ (output: `kept (token settings
   set)`); today only `meho-cli-approve` names a lifespan, and it gets no
   refresh token. It also gets the client attributes of
   `ADDED_CLIENT_ATTRIBUTES` that it does not have yet (today only
   `client.offline.session.idle.timeout`, the 48-hour idle limit of the
   long login of `meho-cli` and `meho-mcp`, #5516); output `attribute
   <name> added`. An attribute the client has already keeps its value,
   because an admin may have set it. Nothing is deleted, and an existing
   mapper or scope is not changed. So an upgrade gives `meho-cli` of an
   older realm the scope `offline_access` and the idle limit, and `meho
   login` gets a long login.
   Before the clients come the **login flows** of the realm file
   (`core/keycloak_flows.py`). Today that is one flow, `meho
   approval sign-in level`: the level step (approval level 2, maximum age
   0), the password form, then the one-time code when the person has set
   one up. A missing flow is made with its steps. A step with settings in
   the file (`authenticatorConfig`) gets them; a step whose settings have
   other values makes the flow one with other steps. After the flows,
   `ensure_levels` adds the level names of the file's `acr.loa.map` that
   the flows of this stage use (`stage_levels`: `meho-approve`: 2, not
   `meho-touch`: 3) to the realm and keeps the names it has (output:
   `sign-in levels: set (...)` or `kept (...)`); it writes the whole
   attribute map back, because Keycloak drops realm attributes a write
   leaves out. It stops before it writes when another name already has
   level 2, or when a client whose flow this stage binds
   (`meho-cli-approve`; `bound_clients`, never `meho-web`) has its own
   `acr.loa.map`. The stage makes only
   the flows that the file binds to a client other than `meho-web`
   (`stage_flows`): it never makes or binds a flow of the console client,
   such as the passkey touch flow, which has its own explicit step. A run
   that stops half-way (a timeout, a restart) can leave a flow with
   missing steps or steps that are still off; the next run adds the
   missing steps and sets the requirements of the file (output:
   `completed (an earlier run had not finished it)`). The flow matches
   only when its whole list of steps, as Keycloak shows it, is the one of
   the file: the same steps in the same order, at the same level, with
   the same requirement. A step twice or a step in the wrong sub-flow does
   not match. A flow that then
   still has other steps than the file is kept as it is, and the step
   prints `kept, but its steps differ from the realm file; no client is
   bound to it`: such a flow is left out of the bindings, so a new
   `meho-cli-approve` is made without a flow of its own, and an existing
   binding is not changed. A client that names a flow in
   `authenticationFlowBindingOverrides` (only `meho-cli-approve`) is bound
   to it (output: `kept (login flow set)`). Reading and making login flows
   needs `manage-realm`. Without it the Job stops with
   `login flow meho approval sign-in level: meho-admin may not read or change
   login flows, ...`, which names the role and the fix in
   docs-site/install/upgrades.md, "The bootstrap Job needs manage-realm".
   It never goes on with an approval client that may lack its own flow. A
   fresh install gets the flow and the binding from the realm import and
   the role from the realm file.
   The console's flow with the passkey touch level, `meho approval touch`
   (#6213), is bound only by `meho-web`, so the stage does not make it,
   binds no client to it, and does not add its level name `meho-touch`;
   the step prints `not made here (no client of the realm file but
   meho-web binds it); no client is bound to it by this stage`. A
   running realm gets it through the operation
   `keycloak.authflow.ensure_approval_touch`. A flow with a step whose
   settings the realm file lacks is not made either (`not checked here
   (the realm file lacks the settings of its steps)`).
4. **CI login**, when on.
   Then the **company login**, when on (see "The company login").
5. **First login.** Read `<release>-core-first-login`; make it when missing
   (create only; "already exists" means another run won). Make each person
   that does not exist. The person and their group memberships are one
   request, so Keycloak makes both or neither; a run that fails here
   leaves no person without groups, and the next run makes the person
   again.
6. **Console admin.** Only with the first-start account: read
   `<release>-core-console-admin`; make it when missing. Make the user in
   realm `master` when missing (new password and authenticator code at the
   first login) and grant every `meho-realm` role it lacks, except
   `impersonation`. As `meho-admin`, make nothing; without the Secret, print how to
   add the console admin by hand.
7. **Swap.** Only when step 2 used the first-start account: check that
   `meho-admin` logs in with its secret, then delete the first-start
   account's client in realm `master`. If `meho-admin` cannot log in, the
   first-start account stays and the Job stops.

Rights: `meho-admin` has `manage-clients`, `manage-realm` and
`manage-users` on realm `meho` (from the realm file), which covers steps 3
to 5, the login flows too; with the company login on, the chart adds
`manage-identity-providers` (see "Rights" under the company login). An
install whose first start had an older realm file may lack `manage-realm`;
the check before an upgrade stops the upgrade, and an install without the
check stops at step 3, until an admin adds the role once. Only the
first-start account can do steps 6 and 7.

The backplane uses `meho-admin` too (`KEYCLOAK_ADMIN_CLIENT_ID`). It reads
the approval flow and the binding for `/api/v1/health`
(`auth/approval_sign_in_flow.py`, see docs/codebase/approvals.md), which
needs `view-realm` or `manage-realm`.

### The role check before an upgrade

The realm stage needs `manage-realm` and runs only after an upgrade, when
the new version already runs (#6336). So, with the built-in Keycloak, a
pre-upgrade Job runs `python -m meho_backplane.core.bootstrap
keycloak-role-check` first (`core/keycloak_role_check.py`). It logs in as
`meho-admin` and reads the effective roles of its service account in
`realm-management` (`GET .../users/<id>/role-mappings/clients/<id>/composite`,
which `manage-clients` and `manage-users` allow). It changes nothing.

- Role there: `role check: meho-admin has manage-realm`, exit 0.
- Role missing: exit 1 with `core_bootstrap_failed: meho-admin lacks the
  realm-management role manage-realm, ...`. Helm stops the upgrade before
  it changes anything. The Job name, `<release>-check-manage-realm`, is in
  Helm's error, so the error names the role.
- Cannot tell (no secret, Keycloak does not answer, login refused, a read
  fails or has an odd shape): `role check: unknown (<reason>)`, exit 0.
  The upgrade goes on, and the realm stage stops after it if the role is
  really missing. This keeps an upgrade possible when Keycloak is down,
  for example when the upgrade is the fix.

The Job runs after the secrets Job (-30) and before every other
pre-upgrade Job (the Keycloak database Job at -25, the migration Job at
-10). It has no Kubernetes token, no retry (`backoffLimit: 0`) and its pod
has the labels of the bootstrap Job's pod, which the Keycloak
NetworkPolicy admits. The output never holds the secret.

Neither this Job nor the bootstrap Job has `ttlSecondsAfterFinished`. A
successful one is removed at once (`hook-succeeded`); a failed one stays,
with its log, until the next install or upgrade replaces it
(`before-hook-creation`). Helm's own error says only that the Job failed,
so the log is where the reason is; docs-site/install/upgrades.md, "The
bootstrap Job needs manage-realm", says where to look.

### Network rules

The Job pod carries the labels `app.kubernetes.io/instance: <release>` and
`app.kubernetes.io/component: core-bootstrap`, not the backplane's selector
labels, because the backplane NetworkPolicy allows no egress to the
Kubernetes API. The Keycloak subchart's own NetworkPolicy
(`coreKeycloak.networkPolicy.enabled`) admits port 8080 from those labels,
so the Job reaches Keycloak with the policy on.

### GitOps and other deploy paths

Same rules as the secrets Job: no `argocd.argoproj.io` annotation; the Job
is a PostSync hook under Argo CD and runs on every sync; it changes nothing
when nothing is missing. The Secrets it makes carry only the label
`meho.evoila.com/managed-by: core-bootstrap`.

## Dependencies

- `httpx` for the Keycloak Admin REST API, `kubernetes_asyncio` for the two
  Secrets, `pydantic` for the plan. All are in the backplane image.
- The Keycloak subchart (#4040): the realm file, the ConfigMap and the
  Service name `<release>-keycloak`.
- The secrets Job (#4041): the client secrets and the first-start account.

## Known issues and limits

- The stage adds, it never removes or rewrites. Adding a missing client
  attribute from `ADDED_CLIENT_ATTRIBUTES` keeps this rule. A changed group attribute,
  a changed mapper setting or a renamed client in a newer realm file does
  not reach a running realm; an operator changes it in Keycloak.
- The `users` entry of the realm file (the roles of `meho-admin`'s service
  account) is applied at the first start only.
- Realm settings at the top of the realm file reach a new realm only.
  Today these are the remember-me login (`rememberMe`, and
  `ssoSessionIdleTimeoutRememberMe` and `ssoSessionMaxLifespanRememberMe`
  at 30 days) and the passkey policy
  (`webAuthnPolicyPasswordlessPasskeysEnabled`, user verification
  `required`, discoverable credential `required` through
  `webAuthnPolicyPasswordlessResidentKey`). The stage cannot set them:
  it changes no realm setting, also with `manage-realm`.
  A running realm gets them once with `keycloak.realm.update` or by hand;
  see `docs-site/install/keycloak-realm.md`, "Remember the browser, and
  passkeys".
- Safer settings of the realm file: `eventsEnabled`, `eventsExpiration`
  (180 days), `adminEventsEnabled`, `adminEventsDetailsEnabled` off,
  the realm attribute `adminEventsExpiration` (180 days), the lock after
  wrong passwords (`failureFactor` 5, `waitIncrementSeconds` 60,
  `maxFailureWaitSeconds` 600, `maxDeltaTimeSeconds` 43200,
  `permanentLockout` off) and `accessTokenLifespan` 300. Like the other
  realm settings they reach a new realm only; a running realm gets them
  by hand, see docs-site/install/keycloak-break-glass.md.
- A person who exists is never touched: not their groups, not their
  password. To start over for one person, delete the person in Keycloak;
  the Job makes them again from the Secret.
- Rotation of the secret of `meho-web` or `meho-check-runner`: write the
  new value into its `<release>-core-…` Secret and run `helm upgrade`; the
  Job sets it on the client. Then restart the pods that read it.
- Rotation of the secret of `meho-admin` is manual. The Job logs in as
  `meho-admin` with the value in `<release>-core-keycloak-admin`, so a new
  value in the Secret alone locks the Job out: it can no longer log in to
  set the new value on the client, and every later run fails. Instead:
  1. In Keycloak, set the new secret on the client `meho-admin` (realm
     `meho`, Clients, Credentials). Log in as the console admin (Secret
     `<release>-core-console-admin`) at
     `https://<host>/auth/admin/master/console/#/meho`. With no working
     admin login, make a temporary admin first by the steps of
     docs-site/install/keycloak-break-glass.md (Keycloak must be stopped).
  2. Write the same value into the Secret `<release>-core-keycloak-admin`
     (key `client_secret`).
  3. Restart the pods that read it, or run `helm upgrade`. The Job then
     logs in with the new value and reports `client meho-admin: kept`.
  Between steps 1 and 2 the backplane cannot use `meho-admin`.
- A fresh install on kind that proves `meho login` end to end is the CI
  job of #4051, which does not exist yet. The realm stage is tested
  against a real Keycloak in
  `backend/tests/integration/test_core_bootstrap_keycloak.py`. The company
  login is tested there too, in
  `backend/tests/integration/test_core_company_login_keycloak.py`: a second
  realm in the same Keycloak plays the company login, and a browser login
  through it gives the right token fields. The same file proves that a
  realm from before the approval sign-in flow gets the flow from the
  stage, and that with the company login as the default the approval
  sign-in of `meho-cli-approve` still asks for the password and the
  one-time code at Keycloak, and its token passes MEHO's approval check.

## References

- Core design, section 3 "Secrets at install" (internal design note):
  sub-decisions 3, 8 and 9.
- `docs/decisions/login-role-groups.md` — the role groups.
- [core-secrets.md](core-secrets.md) — the Secrets, the hook account and
  its rights.
- Keycloak bootstrap admin accounts:
  https://www.keycloak.org/server/bootstrap-admin-recovery
- Keycloak Admin REST API: https://www.keycloak.org/docs-api/latest/rest-api/index.html
- Keycloak identity brokering, sync mode, Identity Provider Redirector:
  https://www.keycloak.org/docs/latest/server_admin/index.html
- Keycloak trusted CAs (`truststore-paths`):
  https://www.keycloak.org/server/keycloak-truststore
