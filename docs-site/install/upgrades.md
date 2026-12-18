# Upgrades

MEHO upgrades are a standard `helm upgrade` with two things worth
understanding before your first one: when the database migrations run
(this depends on where your database is), and Helm 4's server-side apply
can surface field-ownership conflicts on clusters where someone once
hand-patched the Deployment.

## What `helm upgrade` does

```bash
helm upgrade meho oci://ghcr.io/evoila/meho-chart \
  --version <chart-version> -n meho -f values.yaml \
  --wait --timeout 20m
```

`--wait` makes Helm wait until the new MEHO Pod is ready. Without it,
Helm can say that the upgrade worked while the new Pod does not start
and MEHO is down. With it, the command fails when the new Pod is not
ready at the end of the time limit.

Helm does these steps in this order:

1. Helm runs the pre-upgrade setup Jobs of the chart. The old Pod keeps
   serving, with the settings it read when it started.
2. **Only with your own PostgreSQL:** the Job `meho-migrate` runs the
   database migrations. It reads the new settings from
   `meho-migrate-config`, a copy that Helm writes just before the Job.
   The old Pod keeps serving while it runs. When it fails, Helm stops
   here.
3. Helm changes the ConfigMap `meho-config` (the settings of MEHO), a
   normal object of the release, also with `--no-hooks`, and then the
   Deployment. The old Pod stops before the new Pod starts (update strategy
   `Recreate`). Old and new code never share the database. The old Pod
   keeps serving for 5 seconds, so no request runs into a closed Pod.
   Then it takes no new calls and lets running operations finish, for up
   to 60 seconds. An operation that still runs then is written to the
   audit log as `unfinished`: check its target before you run it again.
   Then the new Pod starts.
4. **Only with the built-in PostgreSQL:** the first container of the
   new Pod, `migrate`, runs the database migrations. Only then does
   MEHO start.
5. When the new Pod is ready, Helm runs the setup Jobs that come after
   an upgrade, for example the one of the built-in sign-in service
   (Keycloak). `helm upgrade --wait` ends when they are done.

### When a migration fails

**With the built-in PostgreSQL** (the default, `corePostgres.enabled:
true`), the old Pod has already stopped. The `migrate` container fails,
and Kubernetes starts it again and again. The new Pod does not get
ready, `helm upgrade --wait` fails at the end of the time limit, and
**MEHO is down until you roll back** ([Rollback](#rollback)). Read the
log of the migration while the new Pod is there:

```bash
kubectl -n meho logs deploy/meho -c migrate
```

The line that starts with `migration_failed:` names the error.

**With your own PostgreSQL** (`corePostgres.enabled: false`), Helm
stops before it changes the Deployment, and the old Pod keeps serving: a
database that is not migrated never meets a new MEHO version. When the
Job gives up, `helm upgrade` fails at once, not at the end of the time
limit:

```text
Error: UPGRADE FAILED: pre-upgrade hooks failed: resource Job/meho/meho-migrate not ready. status: Failed, message: Job Failed. failed: 1/1
```

The Job starts the migration again a few times
(`migrationJob.backoffLimit`, 3 by default). When it gives up,
Kubernetes deletes the Pod of the Job, and the log with it. After that,
`kubectl logs` finds no Pod. So keep the log while the upgrade runs.
In a second terminal, run this before you start `helm upgrade`:

```bash
kubectl -n meho delete job meho-migrate --ignore-not-found
kubectl -n meho wait --for=create job/meho-migrate --timeout=20m \
  && kubectl -n meho logs -f job/meho-migrate > meho-migrate.log
```

The first command deletes the failed Job of an earlier try. Without it,
`kubectl wait` finds the old Job, and the log of the new Job is lost.
The second command waits for the new Job and writes the log of its
first try to `meho-migrate.log`. The line that starts with
`migration_failed:` names the error.

To see why the Job stopped:

```bash
kubectl -n meho describe job meho-migrate
```

`BackoffLimitExceeded` under `Events` means that every try failed.
Kubernetes deletes the failed Job ten minutes after it stopped
(`migrationJob.ttlSecondsAfterFinished`). Fix the cause, then run the
same `helm upgrade` again.

The names above are for a release called `meho` in the namespace
`meho`. Change them when yours differ.

**What an update costs:** about one to two minutes without MEHO: the
drain of the old Pod plus the start of the new one. This is the price of
never running two versions against one database. Plan updates for a quiet
time, and tell the people who use MEHO. The values `shutdown.drainSeconds`
and `shutdown.preStopSleepSeconds` set the two limits.

An upgrade ends the approval requests that still wait, and the approved
requests that have not run yet. A person approves one exact release of
MEHO, so when the new version starts, each of these requests from the
older version expires and does not run. Its field `expired_reason` is
`release_changed`, and its field `expired_message` tells the requester:
"MEHO was updated while the request waited, and an approval covers one
exact release. Ask again." A request whose time had already run out expires with
`deadline_passed` instead. The requester asks again under the new
version. Tell the people who wait for an approval before you upgrade.

Keep the image tag pinned and immutable (`v<x.y.z>` or
`sha-<git-sha>`) — `:latest` is never published, and `:main` is a
moving dev alias, not a deploy target.

## Helm 4 field-ownership conflicts

Helm 4 applies upgrades via Kubernetes **server-side apply**, which
tracks who owns every field of every object. If an operator once
hand-patched the live Deployment (`kubectl patch` / `kubectl edit`)
with a field a newer chart now sets, the upgrade fails with:

```text
Apply failed with 1 conflict: conflict with "kubectl-patch"
```

Pre-flight check — look for foreign field managers before upgrading:

```bash
kubectl get deploy meho -n meho -o yaml --show-managed-fields \
  | grep 'manager:'
```

Any manager other than Helm's own, owning a field the chart renders,
will conflict. The remedy is to hand those fields to the chart:

```bash
helm upgrade meho oci://ghcr.io/evoila/meho-chart \
  --version <chart-version> -n meho -f values.yaml --force-conflicts
```

`--force-conflicts` overwrites the conflicting fields and transfers
ownership to Helm. (Observed in the field: `--take-ownership` is *not*
the right flag here — it adopts whole un-owned resources, not
individual fields, and does not clear a per-field conflict.)

## Upgrade fails with `spec.strategy.rollingUpdate: Forbidden`

From v0.46.0 the chart uses the `Recreate` update strategy: the old pod
stops before the new one starts. An install made with an older chart has
the strategy `RollingUpdate` on its live Deployment, with a
`rollingUpdate` block that Kubernetes filled in. Helm 4 with server-side
apply does not remove that block, and Kubernetes refuses it together with
`Recreate`:

```text
Deployment.apps "meho" is invalid: spec.strategy.rollingUpdate: Forbidden: may not be specified when strategy `type` is 'Recreate'
```

**The chart fixes this itself.** On such an upgrade it runs a short Job
before the upgrade (`<release>-…-update-strategy`). The Job removes the
block and sets `Recreate` on the live Deployment. No pod restarts for this.
Helm removes the Job once it has succeeded. Helm 3 needs no Job: it removes
the block on its own.

**If a revision already failed** with this message (an upgrade to a chart
built between v0.45.0 and this fix), the old pod still runs the old
version. Check with `helm history meho -n meho`. Then:

1. Run `helm upgrade` again with a chart that has the fix. The Job fixes
   the Deployment first, and the release ends `deployed`.
2. If you must stay on the chart that failed, fix the Deployment by hand
   and run the same `helm upgrade` again:

   ```bash
   kubectl patch deployment meho -n meho --type=merge \
     -p '{"spec":{"strategy":{"type":"Recreate","rollingUpdate":null}}}'
   ```

3. Check the result. The release is `deployed`, and the Deployment has
   `Recreate` and no `rollingUpdate` block:

   ```bash
   helm status meho -n meho
   kubectl get deploy meho -n meho -o jsonpath='{.spec.strategy}'
   ```

**Argo CD** renders the chart with `helm template`, so it never runs this
Job. With server-side apply on, run the `kubectl patch` above once, then
sync.

**Later, back to `RollingUpdate`:** the change above belongs to the field
manager `meho-update-strategy` (or `kubectl-patch`). If you later set
`updateStrategy.type: RollingUpdate`, Helm 4 reports a conflict with that
manager. Use `--force-conflicts`, as in the section above.

## Rollback

`helm rollback meho` is supported, with one asymmetry to know:
**migrations are forward-only**. A rollback reverts the application
version but not the schema — there is no automatic downgrade, so the
older application runs against the newer schema and relies on the
backend tolerating it. What "verified rollback" means precisely, and
the schema-check fallback when it cannot be, is specified in the
[rollback acceptance contract](https://github.com/evoila/meho/blob/main/docs/acceptance/rollback.md).

Every start writes the settings of the built-in operations into rows that
all pods share. A start that fails changes none of them. A pod that started
does change them, so during an update the old pod serves the new settings
until it stops. `GET /api/v1/health` shows which release wrote the rows
(`operation_catalog`). After a rollback, if it names another release,
restart the pods you keep. The rollback contract above has the steps.

**When the new version does not start**, MEHO is down, because the old
Pod has already stopped. A start that fails changes no operation row, so
roll back to the last good revision and wait for it:

```bash
helm history meho -n meho
helm rollback meho <revision> -n meho --wait --timeout 10m
```

Then check that `/healthz` answers and `/version` shows the previous
release. The rollback contract has the full checklist.

## The bootstrap Job needs `manage-realm`

This applies to the built-in Keycloak (`coreKeycloak.enabled`).

After every install and upgrade, the bootstrap Job keeps the approval
sign-in up to date: it makes the login flow `meho approval sign-in level`
with the steps of the realm file, names the approval level in the realm,
and binds the client `meho-cli-approve` to the flow. For this, its account `meho-admin` needs the realm-management role
`manage-realm`. A new install gets the role from the realm file.

An install whose first start was older, and had the company login off,
may lack the role. What you see depends on when MEHO finds out.

**Before the upgrade (the usual case).** Before an upgrade changes
anything, a short Job checks that `meho-admin` has the role. Without it,
the upgrade stops, and the version that runs now keeps running. Helm's
error names the Job, and so the role:

```text
Error: UPGRADE FAILED: pre-upgrade hooks failed: ... job <release>-check-manage-realm failed ...
```

The Job's log says what to do. The failed Job stays until the next
upgrade, so you can read it at any time:

```bash
kubectl -n <namespace> logs job/<release>-check-manage-realm
```

```text
core_bootstrap_failed: meho-admin lacks the realm-management role manage-realm, so the bootstrap Job would stop after the upgrade. The upgrade stops now and changes nothing. ...
```

When the check cannot reach Keycloak, or cannot read the roles, its log
says `role check: unknown (...)`, and the upgrade goes on. Then the
bootstrap Job checks again after the upgrade.

**After the upgrade.** When the bootstrap Job still stops, the new
version already runs. Without `helm upgrade --atomic` (for example with
the Helm job of RKE2 or k3s), the release then ends as `failed`, and
Helm says only:

```text
post-upgrade hooks failed: ... job <release>-core-bootstrap failed ...
```

The reason is in the Job's log. The failed Job stays until the next
install or upgrade:

```bash
kubectl -n <namespace> logs job/<release>-core-bootstrap
```

```text
core_bootstrap_failed: login flow meho approval sign-in level: meho-admin may not read or change login flows, ...
```

With `helm upgrade --atomic`, Helm rolls the release back when the Job
stops, so the old version keeps running until you add the role.

In both cases, give `meho-admin` the role once, then run the upgrade
again:

1. Log in to the Keycloak admin console as the console admin
   ([The console admin](keycloak-realm.md#the-console-admin)) and pick
   realm `meho`. Lost every admin login? See
   [Keycloak break-glass](keycloak-break-glass.md).
2. **Clients → meho-admin → Service account roles → Assign role →
   Filter by clients**, search for `realm-management`, select
   `manage-realm`, **Assign**.
3. Run `helm upgrade` again. The Job's log says `login flow meho approval
   sign-in: kept` (or `created`), and `client meho-cli-approve: kept`.

Then check it: `GET /api/v1/health` shows `approvals.sign_in.state: ok`,
and `meho doctor` shows `approval sign-in` as OK.

With this role the backplane, which also uses `meho-admin`, can change
the login settings of realm `meho`. It could already change people,
groups and clients.

## Version-specific notes

Read these when your upgrade crosses the version in question.
Rows of the next release are in this table at once.

| Crossing | What changes | Action |
|---|---|---|
| **v0.15.0** | Vault secret references became tenant-scoped by default: schemeless refs resolve under `secret/tenants/<tenant-id>/…`. | Migrate existing target `secret_ref`s to the tenant-scoped layout, or temporarily hold the old behaviour with the `VAULT_KV_TENANT_SCOPE_PREFIX=""` env override (via `extraEnv`) until migrated. Guide: [`docs/codebase/connectors-vault-tenant-scope.md`](https://github.com/evoila/meho/blob/main/docs/codebase/connectors-vault-tenant-scope.md). Google Secret Manager deployments are unaffected. |
| **v0.22.0** | First release to ship the backplane startup probe in the chart. | If you ever hand-patched a `startupProbe` onto the Deployment, this is the textbook field-ownership conflict above — pre-flight and use `--force-conflicts`. |
| **v0.31.0** | The MCP tool surface became claim-scoped: a default session lists and dispatches only the 25-tool working surface; the operator-plane tools require the `mcp:admin` OAuth scope, and the approval-decision verbs have no MCP path at all. | Agent sessions that used operator-plane tools break until they request elevation: add `mcp:admin` as an **optional** (request-only) client scope on the MCP client in your realm, then opt sessions in with `MEHO_MCP_SCOPES=mcp:admin` (Claude Code plugin) or the `.mcpb` `scopes` user config. Approval decisions move to the operator console or CLI. The migrations are additive-only; no schema action. |
| **v0.32.0** | A new, most-restrictive `destructive` safety tier lands (`safe < caution < dangerous < destructive`), excluded by default at every gate and reachable only through the governed-delete approval flow (a preview-hash-bound call plus a mandatory blast-radius statement). Several permanent-delete operations adopt it. | Automation, agents, or service principals that previously called those operations directly are now refused — a human must approve each governed delete on the console or CLI. No config change is needed to adopt the safer default; the migrations are additive-only, so no manual schema step. |
| **v0.39.0**, **v0.40.0** | One person can be in several tenants. From v0.39.0 the Keycloak setup adds the `meho_tenant` attribute to the role groups and the `meho-tenants` mapper, so the login token lists the person's tenants (`meho_tenants`). From v0.40.0 MEHO reads this list and works in one current tenant per request. | **A site with one tenant needs to do nothing.** Without the list, MEHO keeps the old path. To add the list, run the setup again: `meho admin keycloak bootstrap-clients` with the same `--tenant-id` as before (your own Keycloak), or `helm upgrade` (the built-in Keycloak). The token then lists one tenant, and MEHO answers exactly as before, with no `Meho-Tenant` header. To add a second tenant, follow [One person in several tenants](../guides/several-tenants.md). |
| **v0.42.0** | On the command line and REST, only a token of the approval client `meho-cli-approve` approves a request (chart `config.keycloakCliApproveClientId`). The `meho-web` client needs the `basic` and `acr` default scopes. | **Built-in Keycloak:** the upgrade adds the client and the scopes. Create the login flow `meho approval sign-in` by hand, unless the company login is on. **Your own Keycloak:** create `meho-cli-approve` by hand, give `meho-web` the `basic` and `acr` default scopes, and give `meho-cli` the optional `offline_access` scope ([The approval client](keycloak-realm.md#the-approval-client-meho-cli-approve)). Do not run `meho admin keycloak bootstrap-clients` for this on an existing realm. Install the v0.42.0 CLI. |
| **v0.44.0** | The public image has no VMware connectors. They come as a separate, signed connector package that runs on top of the public image. The chart turns on request limits per person, counted in the chart's Valkey store (`broadcast.enabled`, on by default). `/metrics` and the `features` block of `/ready` need the metrics token from the Secret `<release>-metrics-auth`. | **VMware users:** run an overlay image built on this release that adds the VMware connector package. Keep `broadcast.enabled` on, or set `config.dispatchRateLimitPerMinute`, `config.dispatchMaxConcurrentOps` and `config.mcpSessionStartLimitPerMinute` to `"0"`. Give any scraper other than the chart's ServiceMonitor the token from `<release>-metrics-auth`. |
| **v0.45.0** | The chart installs the built-in PostgreSQL, Keycloak and OpenBao by default: `corePostgres.enabled`, `coreKeycloak.enabled` and `coreVault.enabled` are `true`. The chart connects MEHO to them by itself: the database login, the OpenBao address and login role, and the key for credential writes that wait for approval. With the built-in OpenBao, each tenant reads and writes only `secret/tenants/<tenant id>/`. | **An install that brings its own PostgreSQL, Keycloak or Vault:** before the upgrade, set the matching key to `false` for each part you bring yourself, for example `--set corePostgres.enabled=false --set coreKeycloak.enabled=false --set coreVault.enabled=false`. Without these keys, Helm stops with an error that names the key. **An install that uses the built-in parts:** remove `vault.address` and `config.vaultAddr` from your values, because the chart sets the OpenBao address itself. Leave `postgres.credentialsSecret` empty, or set it to `<release>-core-postgres-meho`. |
| **v0.45.0** | Every call made with a token now runs only `safe` operations at once: MCP, the command line and REST, also with a person's own token, and every agent (#3980). `caution`, `dangerous` and `destructive` changes sent this way wait for an approval click. In the web interface, `caution` still runs at once, and `dangerous` changes now wait for an approval click too. An agent's `dangerous` or `destructive` request now waits for a person's approval instead of being refused. Service principals are unchanged: their standing grants keep working. Who may approve follows the login groups (since v0.44.0): only a MEHO-SA-Operator or a MEHO-Admin approves another person's `dangerous` or `destructive` change, and only a MEHO-SA-Operator approves their own. | **Before the upgrade**, put at least one person in `MEHO-SA-Operators` ([Keycloak realm setup](keycloak-realm.md#who-may-approve-their-own-changes)). Otherwise nobody can approve their own `dangerous` or `destructive` change, and on a site with a single admin these changes wait with nobody to approve them. Tell command-line, MCP and REST users that they will see more waiting requests. They approve them in the web interface, or with `meho approvals approve` after a fresh sign-in (with an authenticator code when your realm asks for one). A person, for example a MEHO-Operator, may approve their own `caution` change that waited only because it came with a token, with a click in the web interface. Scripts that run `caution` changes with a token now get a waiting request (`awaiting_approval`) instead of a result; give fixed automation a service principal with a standing grant. See [Approvals and break-glass](../guides/approvals-and-break-glass.md). |
| **v0.45.0** | When a connector states the target versions its operations work on, MEHO runs an operation only on a target inside that range. MEHO checks this each time the operation runs. Outside the range, the call is refused with `unqualified_target_version`, and the error names the range and the target's version. For an operation from an API file, MEHO first looks for the same operation on the connector version that matches the target, and runs it there when it exists and is turned on. MEHO checks the range for operations from an API file and for multi-step operations. From v0.45.0 the VMware connectors state the target versions their multi-step operations work on, so MEHO now applies the check to them. A Sensor on a connector whose range does not include the target's version can read `unknown`. A scheduled job or another saved call on such a connector is refused. | **Before the upgrade**, list your Sensors with `meho sensor list --json` and check that each one uses the connector that matches its target's version. For example, use `vmware-rest-8.0` for a vCenter 8.0.x target and `vmware-rest-9.0` for a vCenter 9.0.x target. A Sensor cannot be changed, so delete a wrong one and create it again on the right connector. Check scheduled jobs and other saved calls the same way. See [Pick the connector version that matches the target](../guides/sensors-quickstart.md#pick-the-connector-version-that-matches-the-target). |
| **v0.46.0** | The key of the hashes and fingerprints in audit rows and approval requests is a secret of its own (`paramsHashKey` in the chart). With a built-in part, the install makes it in the Secret `<release>-core-params-hash` and keeps it on every upgrade. A new database password then keeps every hash. New audit hashes do not match the ones made with the key from the database URL. | **Built-in core:** nothing to do. **No built-in part:** store at least 32 random characters in a Kubernetes Secret and set `paramsHashKey.secretName`. A request that waits for approval while you set the key still matches its own params. Without it, MEHO makes the key from the database URL, and a new database password changes it. To rotate the key, follow "Rotating `PARAMS_HASH_KEY`" in [`docs/codebase/approvals.md`](https://github.com/evoila/meho/blob/main/docs/codebase/approvals.md). |
| **v0.46.0** | The chart uses the `Recreate` update strategy: the old pod stops before the new one starts. An install made with an older chart has `RollingUpdate` and a `rollingUpdate` block on its live Deployment. | **Nothing to do.** Before a Helm 4 upgrade from such an install, the chart runs a short Job that removes the block. If an upgrade already failed with `spec.strategy.rollingUpdate: Forbidden`, see [Upgrade fails with `spec.strategy.rollingUpdate: Forbidden`](#upgrade-fails-with-specstrategyrollingupdate-forbidden). |
| **v0.46.0** | Fifteen database migrations (`0138` to `0152`). They only add, and change no existing row. The upgrade ends every approval request that still waits. With the built-in Keycloak, four chart values must be empty or equal the chart's value: `config.uiKeycloakClientId`, `checkRunner.clientId`, `keycloakAdmin.url` and `keycloakAdmin.clientId`. The retrieval quality check and the retire checklist are removed. Machine logins no longer write targets or topology over REST. An operation from an API file runs only on a connector class that accepts such operations (`accepts_ingested_operations`); otherwise MEHO answers `ingested_ops_not_accepted`. | Back up the database, and decide waiting approval requests first. If you use connector packages, update them before this version or together with it, to a version that sets `accepts_ingested_operations = True` where it runs operations from an API file. With the built-in Keycloak, remove the four values or set the value the error message names. Machine logins use the operations `targets.register`, `targets.update`, `targets.remove` and `topology.*` through `call_operation`. On OpenShift, set the UBI OpenBao image in `coreVault.image`. Details: [CHANGELOG](https://github.com/evoila/meho/blob/main/CHANGELOG.md). |
| **v0.47.0** | With the built-in Keycloak, the bootstrap Job keeps the approval sign-in flow and its binding to `meho-cli-approve` up to date on every upgrade. It needs the role `manage-realm` on `meho-admin`, and it stops when the role is missing. `/api/v1/health` shows the state of the approval sign-in (`approvals.sign_in`), and `meho doctor` shows it in one line. | **Built-in Keycloak, first started before v0.47.0 with the company login off:** give `meho-admin` the role `manage-realm` before the upgrade, as [The bootstrap Job needs `manage-realm`](#the-bootstrap-job-needs-manage-realm) says. Otherwise the upgrade stops at the Job. **Your own Keycloak:** give the backplane's Keycloak admin client the realm-management role `view-realm`, so MEHO can check the approval sign-in, and make sure the flow is set up ([The approval client](keycloak-realm.md#the-approval-client-meho-cli-approve)). |
| **v0.47.0** | An approval sign-in carries its own level. The approval client `meho-cli-approve` signs in through the new login flow `meho approval sign-in level`, which gives the level `meho-approve` (level 2 in the realm attribute `acr.loa.map`). The new setting `APPROVAL_SIGN_IN_LEVEL` (chart `config.approvalSignInLevel`: `auto`, `off`, `observe` or `required`) says whether an approve on the command line or REST needs this level. The default `auto` requires the level as soon as MEHO's check of the approval sign-in (`approvals.sign_in.state` in `/api/v1/health`) is `ok`. MEHO only logs an approve without the level while the check shows that the realm does not give the level yet (`flow_missing`, `flow_differs`, `not_bound`), or while MEHO cannot read the realm at all (no admin client, or no right to read); `approvals.sign_in_level_warning` then says so. When the read of the realm fails (a timeout, Keycloak not reachable, an odd answer), MEHO requires the level and refuses an approve without it: "MEHO could not check the approval sign-in of the realm. Try again in a moment." The audit row of an approval records the mode in force (`level_in_force`). A CLI of an earlier release keeps working: Keycloak gives the approval level also when the CLI does not ask for it. | **Built-in Keycloak:** nothing to do. The bootstrap Job makes the flow, names the level and binds the client, so MEHO requires the level right after the upgrade. It stops with a message when another name already has level 2, or when `meho-cli-approve` has its own sign-in levels. With the company login on: once MEHO requires the level, a person with only a company account approves in the web interface. **Your own Keycloak:** 1. Run `keycloak.authflow.ensure_approval_flow` on the Keycloak target, or add the level and the flow by hand ([The approval level](keycloak-realm.md#the-approval-level)). 2. Turn off direct grant and device grant on `meho-cli-approve`. 3. Give MEHO's Keycloak admin client `view-realm`, so MEHO can check the realm. 4. Check that `approvals.sign_in.state` is `ok` and `approvals.sign_in_level_warning` is empty (or run `meho doctor`). Until then MEHO only logs an approve without the level, except after a failed read of the realm. A person with only a company account approves in the web interface. |
| **v0.47.0** | A new switch `AGENT_GRANT_REQUIRED` (`off`, `observe` or `on`; default `off`) decides what an agent may do when none of its grants matches a call. With `off`, nothing changes. With `on`, such a call is refused on every risk level, also `safe`, with the code `agent_no_grant`. With `observe`, nothing changes, and MEHO logs `agent_no_grant_would_deny` for each call that `on` would refuse. People, service accounts and runners are not changed. Migration `0155` gives every agent that exists at the upgrade one grant for every operation on every target (`auto-execute`), marked `meho:upgrade-read-everything` in the `CREATED_BY` column of `meho agent grant list`. Two kinds of agents get no such grant: a revoked agent, and an agent that already has a grant for every operation on every target (it keeps the grant it has). A grant never lets an operation above `safe` run alone, so every agent that gets this grant behaves exactly as before, also with `on`. An agent that was skipped because its grant for every operation on every target has an end date has no grant once that date passes; with `on`, MEHO then refuses all its calls. Before you set `on`, give such an agent a grant with no end date. With `observe` or `on`, `meho agent-principal register` and `meho agent create` ask for the agent's first grants (`--grants none`, `read-everything` or `read-targets`); the console forms and the REST and MCP calls ask too. An edit asks too when it points an agent definition at another agent that has no live grant yet: without a pick it is refused with 422 `starting_grants_required` (REST, MCP, `meho agent edit` and the console). | **Nothing to do** while the switch stays `off`. To narrow an existing agent, add the grants it needs, then remove its marked grant with `meho agent grant revoke <grant-id>`. Before you set `on` (with `extraEnv` in the chart values): run with `observe` for a while and check the logs for `agent_no_grant_would_deny`. When the switch goes `on`, a multi-step call of an agent that started to wait for approval while the switch was `off` is refused when a person approves it; the agent asks again. Scripts that register agents or create definitions need `--grants`. Scripts that edit a definition and change its `identity_ref` to an agent with no grant need `--grants` too with `meho agent edit`, or `starting_grants` in the body of `PATCH /api/v1/agents/{name}` and in the `meho_agents_edit` call. An agent registered after the upgrade with the switch `off` and no `--grants` gets no grant. Unless an admin adds one, it runs nothing when the switch goes `on`. The `observe` step finds each agent registered after the upgrade with no grant, when it makes a call: give each such agent a grant before you set `on`. See [Hosted agents](../guides/hosted-agents.md#what-the-agent-may-do-with-no-grants). |
| **v0.47.0** | The convention text that an old migration stored is reworded: two texts named internal things (a private repository and the naming history of a lab). A new migration changes only a row that still holds an old text. | **Nothing to do.** A row that an admin edited is not touched. |
| **v0.47.0** | One rule for a ticket id (`work_ref`) everywhere it comes in: calls, the `Meho-Work-Ref` header, the CLI flag `--work-ref`, and every REST and MCP search filter. White space at both ends is removed. A blank value, a value with control or invisible characters (for example a line break, a tab or a zero-width space), and a value of more than 256 characters are refused. A blank search filter is refused on REST and in the `filter` of the broadcast tools. On the MCP tools `meho_approvals_list`, `meho_agents_list_runs`, `meho_scheduler_list` and `meho_runbook_list_runs`, a blank `work_ref` still means no filter. A refused value gets 400, 422 or invalid params, with a message that names the rule. A search finds the cleaned id and also the exact text stored before the upgrade, if that text follows the rule. An old id that breaks the rule (for example with a tab) can no longer be used as a filter; such rows still show in a list without a filter. Stored ticket ids are not changed. | **Clients and agents** that send such a ticket id must change it. Otherwise their calls and searches are refused. |
| **v0.47.0** | When a system says that the login session ended, MEHO signs in again once. A connector can now say this also for an answer other than 401, for example a 403 with a body of its own (`is_session_expired`). MEHO sends the operation again only when that cannot change the product twice: a `safe` operation, or an operation from an API file that sent one request. A write from a hand-written connector, a multi-step operation and a call that ran after an approval are not sent again. The caller then gets `connector_auth_failed` that says the change may or may not have been made. The audit row shows `session_relogin`, `session_resent` and `session_relogin_status`. | **Nothing to do.** A connector without `is_session_expired` behaves as before. After a `connector_auth_failed` with the cause `session_ended_<status>_not_resent`, check on the system whether the change was made before you call again. Connector package authors: see [`docs/codebase/connector-packages.md`](https://github.com/evoila/meho/blob/main/docs/codebase/connector-packages.md). |
| **v0.47.0** | In a tenant that has the announce gate on (`announce_gate_enabled`), a person is never asked for an announce claim. Agents, hosted agent runs, service logins and runner logins are asked as before: their `caution`-or-higher writes that would run at once need an active claim first, and a service login or a runner login, which cannot make a claim, is refused. A write that waits for approval is not asked. A claim counts only when it is trusted, not completed, and its TTL has not run out. The Broadcast page shows agent announcements only. The operation drawer `/ui/broadcast/event/{audit_id}` and the page filters `op_class`, `op_id` and `kind` are gone; operations are in the audit log. `active_only` keeps only trusted claims that are not completed and whose TTL has not run out. The target advisory lists only active agent claims, with `owner_sub` and `expires_at` (no `actor_sub`, no `op_id`). | **Nothing to do.** |
| **v0.47.0** | **Action needed (API clients).** Approving a request that asks for a secret value (`reveal_secret: true`) and waits for approval runs nothing. The approve answer says `dispatch_status: "waiting_for_requester"` and holds no value. MEHO stores no value. In `GET /api/v1/approvals/<id>/result`, `result` is `null` until the person who asked fetches the value. After the fetch, the stored result has `result: null`, `handle: null` and `extras.secret_value_withheld: true`. A client that reads the stored result gets no value. | After the approval, the person who asked fetches the value. This works once, and only within 15 minutes of the approval. In this release, a second or late fetch is refused with `409`; then send the request again. Change every client that reads the stored result. The fetch instructions of this release are in the [upgrade notes of the 0.47 docs](https://evoila.github.io/meho/0.47/install/upgrades/#version-specific-notes). The v0.50.0 rows say how the person who asked fetches the value from v0.50.0. See [Secret values stay hidden](../can-do/hidden-secrets.md). |
| **v0.47.0** | **Action needed.** A runbook check step (`verify.type: operation_call`) runs with the identity of the person, agent or service login who advances the run. The check follows the token rule on every path, also from the web console: for a person, only a `safe` check runs at once, and a `caution` or higher check waits for approval. A check that reads a secret value never runs at once. A step whose check waits or is refused fails, and the message says why. | An agent that advances runs needs a grant for the operation and the target of each check step. A service login needs its read scope for the target. A target that reads its login from a secret store per caller reads it as that caller. Check your runbook templates for check steps above `safe`: approve the waiting request, then retry the step with `meho runbook next --retry`. |
| **v0.47.0** | With `POLICY_CLASSIFICATION` on (Helm `config.policy.classification`, default off): when the install's policy file makes an operation always wait for approval, it now waits in every tenant. A tenant's entry can make more operations wait, but cannot set an install-wide "always wait" back. A tenant policy import or a single classification edit that tries it is refused, and the message names the install entry. A tenant entry stored before the upgrade that set such a wait back no longer has that effect (its category and labels still count). No database migration. | **Nothing to do** while `POLICY_CLASSIFICATION` is off. Otherwise run `meho policy export` for each tenant: an entry with a `# Has no effect:` comment above it no longer ends the wait. Remove it from the file before the next import, or the import is refused. See [Rules that no file can loosen](../guides/policy-file.md#rules-that-no-file-can-loosen). |
| **v0.47.0** | With `POLICY_CLASSIFICATION` on (Helm `config.policy.classification`, default off), the stricter of the install's and the tenant's policy counts. A risk level that the install's policy file sets is now a floor for every tenant: a tenant entry with a lower level no longer lowers it. A tenant's own "always wait" now holds also under a more specific install entry with `always_wait: false`. A tenant policy import with a lower risk level than a matching install entry is refused, and the message names the install entry. For a tenant entry stored before the upgrade with such a lower level, its level does not count for the operations that the install sets higher. A wide entry still counts for its other operations. No database migration. | **Nothing to do** while `POLICY_CLASSIFICATION` is off. Otherwise run `meho policy export` for each tenant: each `# Has no effect:` comment says that the level of the entry below it "does not count for `<op>`". A wide entry still counts for its other operations, so do not remove its level: add a tenant entry for `<op>` of the connector that the comment names (and with the group, when the comment names one), with the install's level or higher, or leave `<op>` out of the match. Fix it before the next import, or the import is refused. Check also the operations where a tenant made something wait and the install's file has `always_wait: false`: they now wait. See [Rules that no file can loosen](../guides/policy-file.md#rules-that-no-file-can-loosen). |
| **v0.47.0** | A new switch `POLICY_APPROVER_ROUTING` (Helm `config.policy.approverRouting`, default off) sends approvals to the login groups that the `routing` section of the policy file names. Migration `0167` adds two columns that may be empty to `approval_request`: `approver_roles` and `approver_rule`. No existing row changes; a request made before the upgrade keeps today's rule. With the switch on and `POLICY_CLASSIFICATION` off, a routing entry that matches on `category` fits nothing; `/ready` shows a note under `features.policy.notes`. | **Nothing to do** for the upgrade: the migration runs by itself. To use routing, add a `routing` section to the policy file, import it, and turn the switch on. Turn on `POLICY_CLASSIFICATION` too when an entry matches on `category`. See [Who approves: routing](../guides/policy-file.md#who-approves-routing). |
| **v0.47.0** | The switch `POLICY_APPROVER_ROUTING` turns on two things: the routing of approvals and the `bindings` section of a tenant's policy file. A binding gives a login group one of the five group kinds, and so the approve flags of that kind. A tenant without stored bindings uses the shipped bindings (from `JWT_ROLE_GROUPS` and `JWT_SELF_APPROVER_GROUP`) only for a login without a tenant list, and only where they agree with the token: a shipped group alone never gives or takes the approve right. A stored binding is the tenant's own choice: there the group alone gives the flags of its kind. | **Nothing to do** while the switch is off. Before you turn it on, read the `bindings` that `meho policy export` shows. With tenant lists (`meho_tenants`), remove the shipped bindings from an exported file before you import it: after the import they are stored bindings and count for every login. See [Which login group is which team](../guides/policy-file.md#which-login-group-is-which-team). |
| **v0.47.0** | Migration `0168` adds four columns that may be empty: `policy_rule` and `policy_version` on `audit_log` and on `approval_request`. They name the policy rule that matched a call and the version of the policy file. No existing row changes; rows made before the upgrade keep them empty. MEHO fills them only while `POLICY_ENGINE_SHADOW` (Helm `config.policy.engineShadow`, default off) is on. Then the rule is marked as one that did not decide the call: `(shadow)` on the audit row, `"decided": false` on the approval request. | **Nothing to do.** The migration runs by itself. |
| **v0.47.0** | Migration `0169` adds two columns that may be empty to `dispatch_trace`: `request_id` and `operator_sub`. No existing row changes. An older trace has neither and is found by time only. | **Nothing to do.** The migration runs by itself. |
| **v0.47.0** | Migration `0170` adds the column `targets.connection_changed_at`. Old rows get the value of `updated_at`. No other row changes. A probe no longer makes MEHO sign in to the target again. A secret that changed only in the secret store (Vault) is used after a failed login, or after a person sends the same `secret_ref` again. | **Nothing to do** for the upgrade: the migration runs by itself. After a secret changes in the store alone, send the `secret_ref` again: `meho targets update <name> --secret-ref <same path>`. |
| **v0.47.0** | **Action needed.** An entry in `MEHO_TARGET_SSRF_ALLOWLIST` (chart `config.targetSsrfAllowlist`) may end in a port: `host.name:8443`, `10.1.2.3:8443` or `[fd00::5]:8443`. It admits that host on that port only. An entry without a port admits every port. An entry whose port is not a number from 1 to 65535 (for example `name:abc` or `name:0`) stops target connections with an error that names the entry. For SSH, PostgreSQL, MSSQL and MongoDB targets MEHO dials the target's `port` field, or the default port when the field is empty. It does not dial a port written in the host. An entry with a port matches a target only when the target has its port set. | Check `MEHO_TARGET_SSRF_ALLOWLIST` before the upgrade: every port after a colon must be a number from 1 to 65535. A target of type SSH, PostgreSQL, MSSQL or MongoDB that has its port only in the host (for example `db-01:27018`) needs the port in its `port` field. |
| **v0.47.0** | The error text of a target secret MEHO cannot read changes. When Vault refuses to read a target's own `secret_ref`, the `connector_vault_forbidden` answer holds no `exception_message` and no "Vault said:" text, so it shows no Vault address. It says whether MEHO built the ref from the target name (`secret_ref_derived`), and for such a ref it advises a path MEHO may read plus `meho targets update <name> --secret-ref <path>`. A refused read of another Vault path on a target names that path (`refused_path`), not the target's ref. A refused read with no target (a `vault.*` operation) keeps `exception_message`. A probe (`POST /api/v1/targets/{name}/probe`, `meho targets probe`) of a target whose secret is missing or refused answers 422 with `target_secret_not_found` or `connector_vault_forbidden`; the `targets.probe` operation answers with the same `error_code` as a call. | **Nothing to do**, unless a script, a Sensor or an agent prompt reads `exception_message` or the "Vault said:" text of a target's Vault error: read `error_code`, `secret_ref`, `secret_ref_derived` and `refused_path` instead. A script that checks a probe for a 500 `fingerprint_failed` gets a 422 for these two cases. |
| **v0.47.0** | A secret path that a caller gives in a parameter (the Kubernetes secret writes, `secret_env` of the Linux script operation, `password_ref` of the AD password operation) and that Vault refuses to read now answers with the operation's own parameter error, not `connector_vault_forbidden`. For Kubernetes the answer is `vault_credentials_read_error`. A Vault answer for a second path now says "write" when Vault refused a write, and "read" otherwise. For a target whose `secret_ref` is the default path MEHO builds, the text no longer says the target has no `secret_ref`: it says the path is the default one. | **Nothing to do**, unless a script or an agent prompt waits for `connector_vault_forbidden` after a refused secret path in one of these parameters: read the operation's own error instead (for Kubernetes, `vault_credentials_read_error`). |
| **v0.47.0** | MEHO ships the "small team" policy file (`deploy/policy-profiles/small-team.yaml`). While no policy is imported for the whole install, MEHO uses this file as the install's policy. It changes no answer: every operation keeps its risk level, its approval rule and who may approve it. An install policy import (`--scope install`) that waits for a second admin during the upgrade, on an install without an imported install policy, stops at the approval with "The policy changed after this import was planned." No database migration. | Run that import again after the upgrade: `meho policy diff --scope install <file>`, then `meho policy import --scope install <file>`. A second admin approves it. Tenant imports are not affected. See [Start from the "small team" file](../guides/policy-file.md#start-from-the-small-team-file). |
| **v0.47.0** | With `MCP_CLIENT_PER_TOOL_KIND` on, the account page of the web console shows "Your tools": each tool kind, its last use and a "Sign out this tool" button. The button ends the signed-in person's logins of that one tool in Keycloak. For this, MEHO's Keycloak admin client needs the realm-management role `manage-users`. Migration `0172` adds one index on `audit_log` (person and time); it changes no row. While the index is built, calls that write an audit row wait: about 3 seconds for 3.3 million rows in a test, longer on a larger audit log. | **Built-in Keycloak:** nothing to do; `meho-admin` already has `manage-users`. **Your own Keycloak:** give MEHO's Keycloak admin client `manage-users` before you turn the switch on. Without the role, the button shows an error that names it. See [The MCP clients of the AI tools](keycloak-realm.md#the-mcp-clients-of-the-ai-tools). |
| **v0.47.0** | With approval notifications on (`webPush.enabled: true`), MEHO now sends them. A browser that a person switched on before the upgrade gets its first message only after that person's next sign-in to the web console, or the next time they open the account page. Until then MEHO does not know their login groups for it. After that, a person whose last sign-in is more than 7 days old gets no message until they sign in again. | Ask the people who use notifications to sign in to the web console once after the upgrade. Allow MEHO to reach the push services of the browser makers: see [Push services for approval notifications](index.md#push-services-for-approval-notifications). |

New rows come from one small file per row in
[`docs/upgrade-rows/`](https://github.com/evoila/meho/tree/main/docs/upgrade-rows).
Each release also adds the rows of that release to
[`docs/deploying.md`](https://github.com/evoila/meho/blob/main/docs/deploying.md#version-specific-upgrade-notes);
release notes for each version are on the
[releases page](https://github.com/evoila/meho/releases) with the full
narrative in the
[CHANGELOG](https://github.com/evoila/meho/blob/main/CHANGELOG.md).

## Day-2 operations beyond upgrades

Backup/restore and observability guides land on this site with MEHO's
disaster-recovery workstream. Until then: PostgreSQL is MEHO's durable
*application* store and the thing to back up first (see the
[reference architecture](../architecture.md#state-postgresql-pgvector));
the Valkey activity feed is ephemeral by design. For the knowledge store,
see [Back up and restore the knowledge store](#back-up-and-restore-the-knowledge-store).

A PostgreSQL restore alone does not rebuild a working deployment. The
target credentials themselves live in Vault or Google Secret Manager,
realm and client configuration lives in Keycloak, and your TLS Secrets
and Helm values live in the cluster and in whatever you keep them under
version control in. Each needs its own backup or reprovisioning path
until the full guide lands.

## Back up and restore the knowledge store

MEHO keeps its knowledge in the backplane database (PostgreSQL). One
database backup holds all of it. There is no other copy.

### What the database holds

| What | Where | What it is |
|---|---|---|
| Entries | table `documents`, rows with `source = 'kb'` | One row per entry. It holds the latest text and the metadata. |
| Revisions | table `kb_revision` | One row per stored text of an entry. Older texts stay readable here. |
| Passages and embeddings | table `documents`, rows with `source = 'kb-passage'` | The pieces of text that search ranks, with their embeddings. An embedding is a list of numbers for search by meaning. It is stored with the `pgvector` extension. |

The tenant settings file is **not** a backup of the knowledge store. It
holds policies, conventions and targets, and no knowledge. See
[Backup and the settings](ways-to-install.md#backup-and-the-settings).

### Take a backup

Run `pg_dump` against the backplane database, with the custom format.
Run it from a machine or pod that has the PostgreSQL client tools. Use
the same major version as the server, or a newer one:

```bash
pg_dump --format=custom --file=meho-backplane.dump \
  "postgresql://<user>@<host>:5432/<database>"
```

Store the file somewhere that survives the loss of the server. Take the
backup on a schedule, and take one before each upgrade.

### Restore into an empty database

1. Create an empty database on a PostgreSQL server where the `vector`
   extension is available (the database image of the MEHO chart has it).
2. Restore the dump into it:

   ```bash
   createdb -h <host> -U <user> <new-database>
   pg_restore --no-owner --exit-on-error \
     --dbname="postgresql://<user>@<host>:5432/<new-database>" \
     meho-backplane.dump
   ```

   The dump contains the line that creates the `vector` extension, so
   the restore creates it. If your database user may not create
   extensions, ask a database administrator to run
   `CREATE EXTENSION vector;` in the new database first, and leave out
   `--exit-on-error`. `pg_restore` then reports one "already exists"
   error for that line. It is safe to ignore.
3. Point MEHO at the new database (the `DATABASE_URL` setting) and start it.

A restore of the database alone does not bring back credentials,
Keycloak or the Helm values. See the notes above.

### Check after a restore

Pick one entry that you know:

1. **The entry:** `meho kb show <slug>` returns the latest text.
2. **Its revisions:** in the new database, this lists every stored text:

   ```sql
   SELECT r.revision_number, left(r.body, 60)
   FROM kb_revision r JOIN documents d ON d.id = r.entry_id
   WHERE d.source = 'kb' AND d.source_id = '<slug>'
   ORDER BY r.revision_number;
   ```

   An agent reads one older text through the MCP resource
   `meho://kb/id/<entry>/revision/<revision>`.
3. **A search hit:** `meho kb search "<words from that entry>"` lists
   the entry.

A test in the MEHO code (`test_kb_backup_restore_pg.py`) takes a dump
with `pg_dump`, restores it with `pg_restore`, and checks the same three
things.

### If the restored MEHO uses another embedding model

The dump keeps the embeddings that the old model made. Search compares
the question, which the new model embeds, with these stored numbers.
Numbers from two different models do not match well, so search results
get worse.

To fix it, write each entry again with the same text. MEHO sees that
the passages came from another model and builds them again. The
easiest way is `meho kb ingest` over the source files of your entries.
An entry that has no source file can be written again with
`meho kb add <slug> --body @<file>`.

A new model must give vectors of the same size (384 numbers). The
database column has that size fixed. A model with another size needs a
database migration first.
