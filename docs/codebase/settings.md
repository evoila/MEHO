# The settings file (`meho-settings.yaml`)

MEHO keeps some of its settings in its own database: per tenant, the
policies, the conventions and the targets. The settings file hands these out
as one file and takes such a file back in. Before it applies a file, MEHO
checks it, explains every mistake in one plain sentence, and shows exactly
what will change. Every applied import is kept as a revision: who, when, and
what changed.

The design is the internal note `core.md` §5. The code is in
`backend/src/meho_backplane/instance_settings/` (`schema.py`, `diff.py`,
`service.py`) and `backend/src/meho_backplane/api/v1/instance_settings.py`.
Operators use it through the [`meho settings` verbs](../../docs-site/reference/cli.md)
and the settings file page of the web console (`/ui/settings`); see
[Using the file](#using-the-file).

The policy file (categories and classifications) is a separate file with
its own import that waits for an admin's approval: see [policy.md](policy.md).

Do not confuse this with `backend/src/meho_backplane/settings.py`: those are
the environment variables, read once at start. They are never in the file.

## Where the file is used

- A rebuild, a restore (#3960), a move to another install form, a lab copy
  of a site, and a file prepared before install day all start from it.
- A full restore also needs the OpenBao backup, the generated Kubernetes
  Secrets and the PostgreSQL dump. The file alone is not a backup.
- The first day (#3972) reads the systems to add from it.

## Using the file

### Command line

The full reference is [`meho settings`](../../docs-site/reference/cli.md); the
code is `cli/internal/cmd/settings/`.

```bash
meho settings export --out meho-settings.yaml
meho settings import meho-settings.yaml --preview
meho settings import meho-settings.yaml
meho settings history
```

- `import` always shows the preview first: the mistakes as sentences, then the
  diff per section, with "not in file" as information only. It then asks for a
  yes; `--yes` skips the question, and closed stdin counts as no.
- `--preview --json` prints the answer of `POST /api/v1/settings/import` as it
  is, so a test can check it. An apply with `--json` needs `--yes`.
- Exit codes come from `cli/internal/output/format.go`: 2 for a dead login, 3 for
  an unreachable MEHO, 4 for a file with mistakes or an item that could not be
  written, 5 for a role that may not do this. Answering no exits 0.
- The CLI calls with a token. So a file that adds or changes a target, turns
  `run_approval_target_kinds` on or turns `announce_gate_enabled` off is refused
  on apply (403, with the sentence of the server). Apply such a file on the
  console page. The preview works for every file.
- When the apply finds a mistake that the preview did not (the settings changed
  in between), it prints the server's sentence for it and writes nothing.
- The preview's rows are the rows of the console page: `diffRows` in
  `cli/internal/cmd/settings/render.go` and `diff_rows` in
  `ui/routes/settings.py` are tested against the same files in
  `cli/internal/cmd/settings/testdata/`. The CLI reads the numbers of the
  answer exactly, so a large integer prints as the server sent it.
- `--out` writes a new file that only its owner may read, and renames it over
  the old one. A file at that path that others could read is replaced.
- `meho targets export` writes `targets: [...]` for one tenant. It cuts the list
  out of this file's export, so its entries are `spec.tenants[].targets` by
  construction, and `meho targets import` reads them back. A tenant with no
  targets gives `targets: []`; importing that writes nothing. It needs the same
  role as the export. A `platform_admin` with no tenant chosen passes `--tenant`;
  the command sends that tenant in `tenant_id` and in the `Meho-Tenant` header.

On a fresh install the certificate is still self-signed, so the first login
names the CA: `meho login <url> --ca-file <ca.crt>`, with `ca.crt` of
the ConfigMap `<release>-core-ca` or the customer's CA. The CLI records the path in
`config.json`, so later commands against this backplane trust it too; a command
against another backplane does not. On Linux `SSL_CERT_FILE` works as
well; on macOS and Windows use `--ca-file`.

### Console

`/ui/settings`, for a person with `tenant_admin` or `platform_admin`, has an
export button, the upload with the preview and the apply, and the history (the
newest 50 applied files). See
[The settings file page of the web console](#the-settings-file-page-of-the-web-console).

While the install has no settings revision and no target
(`is_first_run` in `service.py`), `GET /ui/` sends such a person to this page
(`lands_on_settings`). The page then offers two choices: fill in the target
form, or import a settings file. "Fill in the form" shows only for a person
with `tenant_admin` in the current tenant, or a platform admin, whatever their
role group there is, because only they may use that form.
Once a target or a revision exists, the dashboard is the landing page again.
This holds in every install form. There is no page before login.

The page is server-rendered in the existing page framework. It moves to the new
web interface (#4037) after December.

## The file

```yaml
apiVersion: meho.evoila.com/v1
kind: Settings
metadata:                      # written by export, ignored by import
  exportedAt: 2026-10-14T12:00:00Z
  exportedFrom: { mehoVersion: v0.45.0, migrationHead: "0137" }
spec:
  tenants:
    - id: 4f0c…                 # the tenant's Keycloak id (UUID)
      policies:
        announce_gate_enabled: false
        flight_recorder: { enabled: true, retention_days: 14, agent_readable: null }
        mail_recipient_allowlist: "@example.com"
        run_approval_target_kinds: false
        knowledge_wiki_collection: null
      conventions:
        - slug: change-window
          title: Change window
          body: Writes only between 20:00 and 06:00.
          kind: operational
          priority: 5
      targets:
        - name: vc-01
          product: vsphere
          version: "8.0"
          host: 10.1.0.1
          port: null
          fqdn: null
          aliases: []
          auth_model: shared_service_account
          verify_tls: true
          tls_ca_pin: null
          tls_server_name: null
          vpn_required: false
          preferred_impl_id: null
          flight_recorder_capture: null
          notes: null
          extras: {}
```

### The frame

- `apiVersion` is the file format. This release reads and writes
  `meho.evoila.com/v1`; any other value is refused with one sentence.
- `kind` is always `Settings`.
- `metadata` is written by export and ignored by import, with one exception:
  when `metadata.exportedFrom` names a newer MEHO version (from `GET
  /version`) or a newer migration than this install, the preview gives one
  warning sentence. The import still runs.
- `spec.tenants[]` holds one block per tenant. Export always writes `id`. In
  a file with one tenant, imported by that tenant's `tenant_admin`, `id` may
  be left out.

### Tenant block

- `policies` — the per-tenant policy columns on `tenant`:
  `announce_gate_enabled`, `flight_recorder.{enabled, retention_days,
  agent_readable}`, `mail_recipient_allowlist`,
  `run_approval_target_kinds` (a run approval may list a target kind; see
  [run-approvals.md](run-approvals.md)), `knowledge_wiki_collection`
  (the docs collection of the tenant's own wiki, at most 128 characters;
  an empty value is `null`; see [kb.md](kb.md#wiki-search-5976)).
  `null` means "use the instance default" (`false` for the switches,
  inherit or none for the others).

  `policies: null` resets all of them.

  Note: `KB_WIKI_FILTERED_SEARCH` is not a key of this file. It is an
  environment variable for the whole instance. It is on by default. When
  on, a knowledge search with only `product` and `version` filters also
  searches the tenant's wiki, but only if the collection's index applies
  exact filters (see [kb.md](kb.md#wiki-search-5976)).
- `conventions[]` — keyed by `slug`. `title` and `kind` are needed when the
  convention is new. `kind` cannot change on import, the same as on
  `PATCH /api/v1/conventions/{slug}`; delete the convention and import it
  again. The preamble budget check of the conventions routes applies.
- `targets[]` — keyed by `name`; the keys of `TargetCreate` (the same entry
  shape as `meho targets export`). `name`, `product` and `host` are
  required. `extras` is a mapping with named keys. `secret_ref` is a path,
  never a password: export leaves it out when MEHO can work it out from the
  name (`tenants/<tenant_id>/<name>`), and writes `secret_ref: null` for a
  target with no credential. An explicit `secret_ref` must sit under the
  tenant's own path (the same check as `POST /api/v1/targets`).
  `secret_field_map` (#3711) maps the field names a connector reads to the
  field names in the secret; names only, never values. The file holds the
  whole map: an import removes stored entries the file leaves out, and an
  empty map clears it. The checks of the target routes all apply. For a new
  target, the preview and the apply run the same checks, in one function
  (`_validate_create_body_fields` in `api/v1/targets.py`): the product,
  `preferred_impl_id`, the Keycloak realm, the Vault login mount, and the
  rule that only a platform admin may set the Vault login role
  (`vault_role`, `vault_mount`).

### What an import does with each key

- A key in the file sets the value.
- A key **not** in the file leaves the stored value unchanged. A section not
  in the file (`policies`, `conventions`, `targets`) leaves the whole section
  unchanged. For a new item, a key not in the file gets the same default the
  REST route gives it.
- An item in MEHO but not in the file is reported as "not in file" and left
  alone. **Nothing is ever deleted.** (A later `--prune` is its own Task.)

### Policies that change only in the web console

Two policies decide how far an approval reaches or whether a gate runs. A
file that loosens one of them applies only for a person in the web console
(`runs_at_once` in `api/v1/_wait_for_approval.py`). The rule and the list
are in `instance_settings/console_only.py`.

| Policy | Widens an approval, turns a gate off, or changes who approves? | With a token |
|---|---|---|
| `run_approval_target_kinds` | Yes: `true` lets one run approval cover a whole target kind ([run-approvals.md](run-approvals.md)) | `false` -> `true` refused; `true` -> `false` applies |
| `announce_gate_enabled` | Yes: `false` turns the announce gate off | `true` -> `false` refused; `false` -> `true` applies |
| `flight_recorder.*` | No. Its own route `PATCH /api/v1/tenants/flight-recorder-policy` writes at once for a token | applies |
| `mail_recipient_allowlist` | No. Its own route `PATCH /api/v1/tenants/mail-recipient-policy` writes at once for a token | applies |
| `knowledge_wiki_collection` | No. It names a docs collection that knowledge search also reads, and each read still checks the caller's own entitlement to that collection | applies |

The file has no install-level part, so an import writes no install setting.
Tenant rows and conventions change no approval or gate.

- A call with a token (the CLI, a script, an AI tool with a person's login)
  that applies a file with such a change gets 403. The reason names each
  path, for example `spec.tenants[0].policies.run_approval_target_kinds`.
  MEHO writes nothing from the file, also not its other parts, and makes no
  revision.
- `policies: null` resets every policy. When the gate is on, that turns it
  off, so the same rule applies.
- A file with mistakes answers 422 first.
- The preview with a token works. It shows the change in `diff` and names
  each such path in `warnings`. It writes nothing.
- A value equal to the stored one is no change and is not refused.
- A person makes these two changes on the settings file page of the web
  console (`/ui/settings`). They have no REST route of their own. The
  403 reason and the preview warning name that page.
- The person gives a reason (`loosening_refusal`), by the reason step of
  turning approval off for an operation (`ui/reason.py`). A reason that is
  empty or only blanks is no reason. Without one, the apply answers 403 with
  a sentence that names the Reason field, and writes nothing, also not the
  other parts of the file. The other direction needs no reason, and the page
  asks for no fresh sign-in. A tenant admin makes these changes in their own
  tenant, a platform admin in any tenant, both with a reason.
- A reason never holds a secret. `apply_import` checks the reason first, with
  the shared check `operations/change_reason.py` (`reason_refusal`, which
  uses `contains_secret`), before it reads the file. A reason that looks like
  a secret is refused with 403 and a plain sentence that never repeats it.
  MEHO writes nothing: no change, no revision, and no reason in the audit
  row. Every caller of `apply_import` gets this, not only the console page.

- The apply locks the rows of the tenants in the file before it reads
  their policies, and holds the lock until its commit. A second import of
  the same tenant waits, then reads what the first one wrote. So it checks
  and writes the stored policies, not an older copy. The preview takes no
  lock.
- A tenant that is new in the file has no row to lock when the plan is
  made, so the plan starts from the defaults. Right after the apply
  creates the row (or waits for another import that creates it), it locks
  the row, plans the file's policies again from what is stored, and runs
  the console-only check and the reason check again.

Tests: `tests/test_settings_import_console_policies.py`, and on PostgreSQL
`tests/integration/test_settings_import_overlap_pg.py`.

## Never in the file

The schema refuses unknown keys, so none of these can be added by hand; the
secret check and the CI check (below) catch secret-shaped values anywhere.

- The 18 settings that carry secrets: `DATABASE_URL`,
  `BROADCAST_REDIS_PASSWORD`, `RESULT_CACHE_REDIS_PASSWORD`,
  `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
  `KEYCLOAK_ADMIN_CLIENT_SECRET`, `UI_KEYCLOAK_CLIENT_SECRET`,
  `UI_SESSION_ENCRYPTION_KEY`, `APPROVAL_HANDOFF_ENCRYPTION_KEY`,
  `PARAMS_HASH_KEY`,
  `CHECK_RUNNER_CLIENT_SECRET`, `VAULT_SCHEDULER_TOKEN`,
  `SATELLITE_WRITE_SIGNING_KEY`, `VCF_PAIF_OIDC_CLIENT_SECRET`,
  `MAIL_SMTP_PASSWORD`, `METRICS_AUTH_TOKEN`, `CORPUS_SERVICE_TOKEN`,
  `WEB_PUSH_VAPID_PRIVATE_KEY`.
  `UI_KEYCLOAK_CLIENT_SECRET` and `UI_SESSION_ENCRYPTION_KEY` are also
  held as `SecretStr` in the running backplane, so they print as
  `**********` in a log line, an error or a dump of the settings; only the
  code that uses the value reads it with `.get_secret_value()`.
- Every generated `<release>-core-*` Kubernetes Secret (#4041, #4043, #4044).
- The OpenBao unseal key and root token.
- The TLS private key and the certificate chain. The certificate is a
  setting of the machine or cluster.
- Target passwords. Only `secret_ref` paths.
- The machine name, IP address, DNS and NTP servers; ingress class, storage
  class, host names, network ranges. These live in the install form.
- Who is in which Keycloak group, and the realm setup. Adding someone to an
  approving group is a privilege grant (#3325), so the file carries no
  approver list. These move with Keycloak's own tools (see
  [Moving the login setup](#moving-the-login-setup)).
- Fields the server manages: `id` (of a target or convention), `tenant_id`,
  `fingerprint`, `created_at`, `updated_at`, `deleted_at`.
- Settings that exist only as environment variables (the per-tenant maps,
  and test mode: `YOLO_MODE` and
  `YOLO_MODE_ROBOT_SUB`, see [test-mode.md](test-mode.md)). Test mode is an
  install variable on purpose: a file from a test install must never turn
  it on somewhere else.

## Moving the login setup

The login setup lives in Keycloak, not in MEHO's database: the identity
providers, the directory (LDAP) connection, the groups with their mappers,
and who is in which group. The settings file does not carry it, and MEHO
has no code to move it. The owner decided this on 12 November 2026
(#6400, replacing #4049): carrying it would need more Keycloak rights for
MEHO's own account in every install, and Keycloak's partial import drops
the LDAP connection.

Operators move it by hand. The public page
`docs-site/install/move-login-setup.md` has the full steps:

1. Export the realm `meho` from the old install with Keycloak's partial
   export (groups and roles, no clients).
2. Import it into the new install with Keycloak's partial import: only
   groups and identity providers, and **Skip** for what exists. The new
   install keeps its own clients, roles and the login its Helm values
   set up. Then add the mappers of each imported identity provider again
   by hand: partial import does not read `identityProviderMappers`, and
   without its group mapper an identity provider's people get no group.
3. Add the LDAP connection and its group mapper again by hand. Partial
   import does not read user federation. It does not bring login flows
   either: when the old install asks for an authenticator code, bind
   that flow again before the bind password goes in. People set up
   their authenticator app again at first login.
4. Type the secrets again: each imported identity provider's client
   secret, and the LDAP bind password. The export masks them with `*`.
5. Add the group members that no directory or identity provider brings,
   with `keycloak.group.member.add`. Each add waits for a person's
   approval. The export carries no users. Read the old members with
   `keycloak.group.member.list` and a `max` above the group size:
   without it Keycloak returns only the first 100. Check the list against
   the group's **Members** tab in the old admin console.

The new install needs the same `coreKeycloak.firstTenantId`,
`coreKeycloak.tenantName` and `coreKeycloak.tenants` Helm values, so its
role groups carry the same tenant ids as the settings file. A company login
set up with `coreKeycloak.companyLogin` moves with the Helm values and its
Secret, not with the export.

## Checks on the file

Every problem is one sentence that names the path, for example
``"`spec.tenants[0].targets[3].host` is required."``. A preview lists all of
them at once.

- The file must be UTF-8 YAML (JSON is valid YAML), at most 4 MiB. A
  bigger body gets 413 before any check of the file runs. The login and
  role checks run first.
- Every unknown key is a mistake, at every level. A key repeated in the same
  block is a mistake (plain YAML loading would silently keep the last one).
  Two tenants with one `id`, or two conventions / targets with one key in a
  tenant, are mistakes.
- `tenants[].id` must be a UUID. Booleans must be `true` / `false`, numbers
  must be whole numbers (no `"yes"`, no `"14"`).
- Every string, and every key under `extras`, is checked with the free-text
  check of the one list of secret shapes (`redaction/secret_shapes.py`). It
  refuses only a shape that is surely a secret: a vendor access token with a
  clear prefix, a link that holds a password, a full `PRIVATE KEY` block
  (begin and end line), a JWT whose first part decodes to JSON, the same
  after one base64 decode, and base64 that decodes to a raw or DER key. Every
  other shape of the list is hidden in results but not refused here. A
  `CERTIFICATE` block passes, so `tls_ca_pin` works.
- Under `extras`, a key named like a credential (`password`, `api_key`,
  `clientSecret`, `token`, ...) is refused whatever its value: an ordinary
  password has no shape to find. A key that only names something about a
  token or secret (`token_url`, `secret_path`) passes. The name rule is
  `is_secret_param_name` in `broadcast/events.py`, the same one the broadcast
  scrub and the approval echo use. So every name that the results hide is
  refused here too (`snmpAuthKey`, `pass_phrase`, `password_ref`).
- A mask such as `*`, `********` or `<keep>` is refused. It never means
  "keep the stored value".
- Once a secret is found, nothing else is checked: no later check, and not
  the import, ever handles the value. A key name that looks like a secret is
  shown as `<redacted>` in every sentence.
- A value YAML cannot convert, such as the date `2026-99-99`, is a mistake
  sentence with its line, never a server error.
- A YAML syntax error, or an unknown tag, gives only its line: PyYAML's own
  message can quote the input, and nothing has been checked for secrets yet.
- YAML anchors (`&name`) and aliases (`*name`), merge keys with an alias
  included, are refused with their line: "The file is not valid YAML on
  line N: anchors (`&`) and aliases (`*`) are not accepted; write each value
  out." The file is refused before any node is built, so no later check runs.
  The anchor name is never shown back.
- The file is parsed and checked in a worker thread, not on the event loop,
  so a large file does not hold up other requests.
- The secret check reads each string a fixed number of times, so its time
  grows in step with the file size. A string or key longer than 64,000
  characters (the longest field, a convention body) is refused with its
  path before the secret check runs. A long key is named by the path of its
  mapping, never by itself, also when it appears twice. Nothing else is
  checked, as with a secret.
- `!!binary`, `!!pairs`, `!!omap` and `!!set` values are refused and never
  built: each would hide its contents from the secret check and reach JSON
  as readable text. Nothing else is checked, as with a secret.
- A tagged value YAML cannot build (`!!bool maybe`, `!!timestamp abc`,
  `!!int abc`, or a known tag on the wrong kind of value such as
  `!!bool [true]`) is a mistake with its line: "Line N: the value cannot be
  read as `!!bool`; fix the value or drop the tag." A value with no tag that
  YAML takes for a number and cannot build (`0b_`, a number with thousands
  of digits) gets "Line N: the value cannot be read; fix the value or put it
  in quotes." The loader (`_DuplicateKeyLoader.construct_object`) catches
  these errors, builds nothing and never shows the value. A key that cannot
  be built is only this mistake, never a repeated key. Nothing else is
  checked, as with a refused type. The policy file uses the same loader and
  the same sentences.
- Stored data is checked too. When a tenant the file names already has a
  secret-shaped value stored (a target's `extras.password`, a JWT in
  `notes`, ...), the preview and the import stop with that path
  (`stored.<tenant>.targets.<name>.extras.password`, never the value): a
  diff shows "before" values and a revision keeps them for good. Fix the
  target or convention through its own route, then import.
- A refused value is never shown back: the models set
  `hide_input_in_errors=True`, and sentences are built from the path and the
  error type only.

## Who may call

All four endpoints need a login; without a token they answer 401. There is
no page before login. The first admin signs in and uses the settings file
page of the web console (see
[The settings file page of the web console](#the-settings-file-page-of-the-web-console))
or `meho settings import`.

| Caller | Export | Preview / import | History |
|---|---|---|---|
| `tenant_admin` | own tenant | a file with only their own tenant | revisions that touched only their tenant |
| `platform_admin`, a person | every tenant, or `?tenant_id=` | any file | every revision |
| any other role | 403 | 403 | 403 |

- The preview has the same rules as the apply.
- The import is a human-only verb: a machine principal (agent, service,
  runner) gets 403 `human_principal_required`. So a revision's `actor_sub`
  is always a real person.
- The platform admin fact counts for a person only. A machine login
  (agent, service, runner) is a `tenant_admin` row or an "any other role"
  row, with or without the platform admin claim or the realm role. So
  the all-tenant export and the all-tenant history belong to a
  `platform_admin` who is a person, and a machine login without the
  Admin role gets 403 `insufficient_role`. Tests:
  `tests/test_tenant_scope_person_only.py`,
  `tests/test_platform_admin_fact_counts_for_a_person_only.py`.
- A file that adds or changes a target applies only for a person in the
  web console (`runs_at_once` in `api/v1/_wait_for_approval.py`), the same
  rule as `POST` and `PATCH /api/v1/targets`. A call with a token (the CLI,
  a script, an AI tool with a person's login) that applies such a file gets
  403 with the reason "A settings file that adds or changes targets is
  applied on the settings file page of the web console (/ui/settings). A
  call with a token cannot write targets at once." Nothing is written, and no approval request is made. A person
  applies such a file on the settings file page of the web console
  (`/ui/settings`); with a token, add or change targets through the
  target routes (a call with a token waits for approval there), then
  import the file: its target entries then match and are no change. The preview
  works with a token, and so does a file that changes no target (a target
  entry equal to the stored one is no change). Two policies also change
  only in the web console: `run_approval_target_kinds` turned on and
  `announce_gate_enabled` turned off (see
  [Policies that change only in the web console](#policies-that-change-only-in-the-web-console)).
  The other parts of the file apply with a token, because their REST
  routes write at once for a token too: tenants, the other policies
  (`/api/v1/tenants/...`) and conventions (`/api/v1/conventions`). Tests:
  `tests/test_settings_import_target_writes.py`.

## Endpoints

### `GET /api/v1/settings/export`

Builds the file from the live state (`application/yaml`, sent as
`meho-settings.yaml`). Before the file is written, the same secret check runs
on it: stored data that would be refused on import (a JWT in a target's
`notes`, `extras.password`, a private key in a convention body) stops the
export with 409 `settings_export_refused` and a `mistakes` list naming each
path, never the value. Move the secret into OpenBao and export again. A
stored string or key longer than 64,000 characters (for example a long
target `notes`) stops the export the same way, since the import refuses it;
shorten it and export again. Tenants are sorted by id, conventions by slug, targets
by name, and keys come in a fixed order, so the same state always gives the
same `spec`. The export writes each value out each time it appears
and never writes a YAML anchor or alias, so an exported file always imports
again.

### `POST /api/v1/settings/import?preview=true`

Body: the file as sent. Reads the database and nothing else: it writes
nothing and calls no outside system. Always 200 (403 for a file the caller
may not import, 413 for a body over 4 MiB):

```json
{
  "preview": true,
  "ok": false,
  "mistakes": ["`spec.tenants[0].targets[3].host` is required."],
  "warnings": [],
  "diff": null,
  "applied": false,
  "revision_id": null,
  "failed": []
}
```

When there are no mistakes, `diff` holds one entry per section — `tenants`,
`policies`, `conventions`, `targets` — each with three lists:

- `added`: `{tenant, key, value}` (for `tenants`: `{tenant}`);
- `changed`: `{tenant, key, before, after}` — for conventions and targets,
  `before` and `after` hold only the keys that change; for policies `key` is
  the dotted name (`flight_recorder.retention_days`);
- `not_in_file`: `{tenant, key}` — information only; nothing is deleted.
  `tenants.not_in_file` is filled only for a `platform_admin`.

This is the answer `meho settings import --preview --json` prints.

### `POST /api/v1/settings/import`

Runs the same checks. With any mistake it answers 422 with the preview's
body and writes nothing. When the file adds or changes a target and the
caller is not a person in the web console, it answers 403 and writes
nothing (see "Who may call"). Otherwise it adds or updates, never deletes:

- One database transaction, in this order: tenants (`ensure_tenant`),
  policies, conventions, targets.
- A savepoint per item, so one failed item does not spoil the whole import.
  Items that could not be written are listed in `failed` (one sentence
  each), and `ok` is then `false`; everything else is written.
- The writes go through the same code as the REST routes:
  `tenancy/policies.py` for the tenant columns (`announce_gate_enabled` has
  no route of its own and is written there, audited), `ConventionsService`
  for conventions, and `create_target` / `update_target` for targets.
- One `audit_log` row covers the whole import (`op_id=settings.import`).
  `op_class` is `write` when the import starts to write; a refused or
  unchanged file leaves a `read` row. A failed or cancelled apply keeps
  `write`; its status says that nothing was saved. An import that stops
  keeps only the attempt keys of `ATTEMPT_AUDIT_KEYS`
  (`instance_settings/attempt_audit.py`), on the console and on REST. The
  revision row keeps its id. Every
  `tenant_convention_history` row the import writes keeps the import's
  `request_id` (convention history no longer points at `audit_log`, #3747).
- `diff` in the answer is what actually changed; `revision_id` is the new
  revision.
- An unchanged file gives an empty diff and writes no revision.

### The settings file page of the web console

`ui/routes/settings.py`, templates in `ui/templates/settings/`:

- `GET /ui/settings`: the page with the export button, the upload form and
  the history (`list_history`, newest first, at most 50).
- `GET /ui/settings/export`: calls the REST export route
  (`GET /api/v1/settings/export`, no `tenant_id`), so the download is the file
  of `meho settings export`. A refused export (409) shows the page again with
  each reason.
- `POST /ui/settings/preview`: runs `build_plan` and shows every mistake
  with its reason, the warnings (also next to the mistakes), a note for
  each change that only a person in the web console may make (the two
  policies, with the note that they need a reason, and each target the file
  adds or changes), and every row of the diff. The apply form has a Reason
  field when the file makes one of the two policy changes. Writes nothing. It calls `note_preview`, so it writes no
  execution audit row.
- `POST /ui/settings/apply`: runs `apply_import` and shows what really
  changed, the items in `failed`, and the revision id. The main message
  says whether MEHO wrote all of the file, part of it, or nothing. It shows
  the reason. A reason longer than 1024 characters answers 422.

The console operator has `web_session` true, so targets,
`run_approval_target_kinds` turned on and `announce_gate_enabled` turned
off apply here, the two policy changes with a reason. The gate (`require_ui_settings_admin`) asks for a person
first (403 `human_principal_required` for an agent, service or runner
login), then `tenant_admin` or `platform_admin` (403 `insufficient_role`
as JSON on the preview and apply; the page `GET /ui/settings` answers a
person without the role with a console error page, 403 HTML).
An apply refused for a missing reason keeps the preview and its Apply form
with the same file, and shows the refusal sentence above it.
`build_plan` refuses a file that names another tenant for a
`tenant_admin`. Such a refusal answers 403 with the reason as an HTML
fragment, so the audit log keeps a refusal row for the preview and the
apply. `static/src/app/settings-file.js` swaps every error answer of the
two forms into the page (htmx does not swap an error on its own); an
answer that is not HTML becomes a fixed error text. The CSRF check of the console
runs on both POST routes.

The upload is multipart (the CSRF middleware caps a url-encoded body at
256 KiB). The preview keeps no state: its apply form sends the same file
bytes as base64, and the apply checks the file again before it writes.
The apply binds `op_id=settings.import` and owns its transaction
(`get_raw_session`). `audit.commit_with_request_audit_row` adds the
request's one audit row, with the id that the revision keeps, to the same
transaction as the settings and the revision, and commits them together.
The row is the one the audit middleware would write: `legacy_request`, or
`operation_execution` with `AUDIT_WRAPPER_ROWS_RETIRED=true`, with the
`target_id` of a changed target, the `client` block of the login
(`AUDIT_CLIENT_IDENTITY`) and the time since the request started. The
middleware then writes no row of its own in either mode, and sends this
id in the `Meho-Audit-Id` header. The row holds the reason under `reason`.
When any step of the apply fails (a read, a write, the revision or the
commit; a database error or any other error), MEHO rolls back and answers
500 with an error text: nothing is saved. The middleware records the failed
request in one row. That row names only the attempt: `op_id`,
`settings_import`, `settings_file_sha256` and `settings_tenant_ids`, and no
change of the file. A refusal, a file
with mistakes and a file that changes nothing roll back. Tests: `tests/test_ui_settings_file.py`,
`tests/test_ui_settings_file_js.py`, and for the export, the history and the
first login `tests/test_ui_settings_export_history.py`.

### `POST /api/v1/settings/conventions-drift`

The drift check for the team rules. Body: a settings file with one tenant
block that holds only `conventions`, each of kind `operational`. The answer
says what differs from the tenant's operational conventions. It writes
nothing. The details, the login and the call the CI job makes are in
[tenant_conventions.md](tenant_conventions.md#drift-check-against-the-team-rules).

### `GET /api/v1/settings/history?limit=50`

The revisions the caller may see, newest first. `limit` is 1 to 500 (default
50). Each revision has `id`, `ts`, `actor_sub`,
`audit_id`, `file_sha256`, `api_version`, `exported_from`, `summary` and
`diff` (worked out from `spec_before` and `spec_after` when read, without
`not_in_file`).

## The table: `instance_settings_revision`

Migration `0136`. Append-only: on PostgreSQL a `BEFORE UPDATE OR DELETE`
trigger refuses any change (a copy of the `audit_log` trigger from `0100`);
on SQLite it is append-only by convention.

| Column | Type | Meaning |
|---|---|---|
| `id` | uuid | the revision |
| `ts` | timestamptz | when |
| `actor_sub` | text, not null | who; always the real person |
| `audit_id` | uuid | the import's `audit_log` row |
| `file_sha256` | text | digest of the file bytes |
| `api_version` | text | the file's `apiVersion` |
| `exported_from` | jsonb, null | the file's `metadata.exportedFrom` |
| `spec_before` | jsonb | `{"tenants": [...]}` for the touched tenants, before |
| `spec_after` | jsonb | the same, after |
| `summary` | jsonb | `{section: {added, changed}}` |

## CI check

`scripts/ci/check-settings-export-secrets.sh <file>` greps an export for JWT,
password-key and PEM private-key patterns and prints only line numbers.
`backend/tests/test_api_v1_settings.py` runs it on a live export of seeded
targets on every CI run. Run it by hand on any export:

```bash
scripts/ci/check-settings-export-secrets.sh meho-settings.yaml
```
