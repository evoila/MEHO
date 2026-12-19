# Connector: gcloud (GCP REST)

## Overview

The `gcloud` connector is the hand-rolled `HttpConnector` subclass that
dispatches GCP REST operations under the
`(product="gcloud", version="1.0", impl_id="gcloud-rest")` registry triple.
G3.7-T4 (#845) ships the skeleton — ADC+impersonation auth, SA-JSON-key
refusal, fingerprint, probe, and the G0.6 dispatch shim. G3.7-T5 (#848)
ships the 8 read-only typed ops (cloudresourcemanager, compute, iam,
serviceusage). G3.7-T6 (#851) adds the `meho gcloud ...` CLI verbs,
gated integration tests, and `docs/cross-repo/gcloud-onboarding.md`.

Source: `backend/src/meho_backplane/connectors/gcloud/`.

**Transport decision:** Option B — HttpConnector + `google-auth` ADC +
impersonated service-account credentials. Recorded as decision #12 in
`docs/decisions/locked-decisions.md`. Option A (SubprocessConnector wrapping
`gcloud` CLI) was rejected.

**Org-policy constraint:** `constraints/iam.disableServiceAccountKeyCreation`
is active on the consumer's GCP organization. The connector encodes this
constraint: SA JSON key material in any Vault `secret_ref` payload is
refused before any token is built. This is not a soft warning — it raises
`ValueError` and no token is returned.

## Typed ops (G3.7-T5 #848)

Nine read-only ops registered via `register_gcloud_typed_operations()`
at lifespan startup (eight from G3.7-T5 #848; the ninth,
`gcloud.iam.service_account_keys.list`, added by #2846). These nine have
`safety_level="safe"` and `requires_approval=False`. Nine more ops for
workload identity pools and service-account policies are described in
the next two sections. They land in the
`endpoint_descriptor` table under `connector_id="gcloud-rest-1.0"`.

| Op ID | API surface | HTTP verb | Notes |
|---|---|---|---|
| `gcloud.about` | CRM v1 `projects.get` | GET | Identity summary; fetches CRM directly with the real operator so the SA-key gate runs under the operator's identity (#985) |
| `gcloud.project.describe` | CRM v1 `projects.get` | GET | Full CRM resource dict |
| `gcloud.services.list` | Service Usage v1 | GET | Follows `nextPageToken`; `enabled_only` param |
| `gcloud.iam.service_accounts.list` | IAM v1 | GET | Follows `nextPageToken` |
| `gcloud.compute.instances.list` | Compute v1 `aggregatedList` | GET | JSONFlux-compatible `rows`+`total`; `zone` param |
| `gcloud.compute.networks.list` | Compute v1 global networks | GET | Follows `nextPageToken` |
| `gcloud.compute.subnetworks.list` | Compute v1 `aggregatedList` | GET | Follows `nextPageToken`; `region` param |
| `gcloud.iam.policy.read` | CRM v1 `getIamPolicy` | POST | Returns `version`, `etag`, `bindings` |
| `gcloud.iam.service_account_keys.list` | IAM v1 `serviceAccounts.keys.list` | GET | Per-SA key inventory; required `service_account_email`, optional `key_types` → `keyTypes[]` filter; row carries `key_type` (USER_MANAGED/SYSTEM_MANAGED) + `valid_before_time` expiry; never returns key material; single GET (no pagination) |

MEHO puts `zone`, `region` and `service_account_email` into the Google
address, so it accepts only a plain name there. A zone or region must match
`LOCATION_PATTERN` (lower-case letters, digits and `-`, starting with a
letter, at most 63 characters), and a service account must match
`SERVICE_ACCOUNT_PATTERN`, both in `workload_identity.py`. The parameter
schema refuses any other value with `invalid_params` before anything is sent
to Google, and the handler checks it again with `_checked`.

Groups and `when_to_use` blurbs are defined in `_WHEN_TO_USE_BY_GROUP`
in `connector.py`: `identity`, `project`, `services`, `iam`, `compute`,
`workload_identity`.

## Workload identity and service-account policy ops

Five more ops let an operator see and remove an old outside access path
through MEHO, with an approval and an audit row. A **workload identity pool**
lets an outside system (for example Vault) get Google access without a key
file. The pool trusts an outside issuer through a provider; a binding on a
service account (usually `roles/iam.workloadIdentityUser`) lets the pool's
identities act as that account.

| Op ID | Google call | Risk level |
|---|---|---|
| `gcloud.iam.workload_identity_pools.list` | `GET iam/v1/projects/<p>/locations/global/workloadIdentityPools` | safe |
| `gcloud.iam.workload_identity_pools.providers.list` | `GET .../workloadIdentityPools/<pool>/providers` | safe |
| `gcloud.iam.workload_identity_pools.delete` | `GET` then `DELETE .../workloadIdentityPools/<pool>` | dangerous (a person must approve) |
| `gcloud.iam.service_accounts.policy.read` | `POST iam/v1/projects/<p>/serviceAccounts/<sa>:getIamPolicy` (version 3) | safe |
| `gcloud.iam.service_accounts.binding.remove` | `getIamPolicy`, drop one member, `setIamPolicy` with the read `etag` | dangerous (a person must approve) |

Source: metadata in `ops_workload_identity.py` (`WORKLOAD_IDENTITY_OPS`,
appended to `GCLOUD_OPS`); handlers in `workload_identity.py`, as the
`WorkloadIdentityOps` mixin that `GcloudConnector` inherits; the checks
before approval in `workload_identity_preflight.py`.

How they behave:

- **Lists** follow `nextPageToken`; `show_deleted=true` also shows items
  that are marked deleted. Provider rows show `kind`, `issuer_uri`
  (`issuerUri`), `allowed_audiences`, `attribute_mapping` and
  `attribute_condition` (`attributeCondition`). Key material (`jwksJson`,
  SAML metadata, trust stores) is never returned.
- **Pool delete** reads the pool first. A missing pool gives `not_found`. A
  pool that is already marked deleted is not sent again (safe to run twice).
  The `DELETE` answers with a Google operation. MEHO polls it (up to 15
  times, one second apart) until it is done. A finished operation gives
  `state: DELETED`; an operation with an `error` fails the call
  (`ConnectorUpstreamError`, status 502); an operation still running after
  the wait gives `state: DELETE_PENDING`, `operation_done: false` and a
  `note` that says how to check (`gcloud.iam.workload_identity_pools.list`
  with `show_deleted=true`). MEHO never says `DELETED` before Google does.
  Google only marks a pool deleted: it stops working at once, Google keeps
  it for 30 days and it can be restored in that time, and its ID cannot be
  used again in those days. The result says so (`restorable_for_days: 30`,
  `note`).
- **Binding removal** reads the policy (version 3, asked for with the
  query parameter `options.requestedPolicyVersion=3`; the body is empty),
  drops only the named
  member from the named role, only in bindings without a condition, drops a
  binding left with no member, and writes the policy back with the `etag` it
  read. If the member holds the role only through a binding with a
  condition, MEHO refuses. If Google still answers in an older format (a
  role name contains `_withcond_`, which hides a condition), MEHO refuses
  too. If the member is not there, nothing is sent
  (`removed: false`). If someone changed the policy in between, Google
  answers `409` (MEHO treats `412` the same way); MEHO raises `GcloudPolicyChangedError` (a
  `ConnectorUpstreamError`), changes nothing and does **not** retry.
- **Strict values.** `pool_id`, `service_account_email`, `role` and `member`
  must fully match a pattern (in the parameter schema and again in the
  handler with `re.fullmatch`). A value with `/`, `..`, spaces or an unknown
  member prefix is refused before any call, so it cannot change the URL
  path.
- **Check before approval.** Both writes register a
  `register_permission_preflight` check. The binding removal calls Google's
  `testIamPermissions` on the service account. The pool delete reads the
  pool (`GET`) and then calls `testIamPermissions` on the **project**
  (`cloudresourcemanager.googleapis.com/v1/projects/<p>:testIamPermissions`)
  for `iam.workloadIdentityPools.delete`, because the IAM API does not
  answer `testIamPermissions` on every pool. A missing permission or a
  missing pool / service account (404) sets `will_be_denied`, so the
  dispatcher refuses at once (`write_capability_denied`) instead of asking a
  person to approve a call that cannot work. Any other failure skips the
  check; the call still waits for approval.
- The delete stays `dangerous`, not `destructive`: Google keeps the pool
  for 30 days and it can be restored. Both writes still match the
  delete-shaped op-id patterns (`*.delete`, `*.remove`), so a standing
  grant can never run them without a person's approval.

Tests: `backend/tests/test_connectors_gcloud_workload_identity.py` (respx
answers, no Google project needed).

## Setting up keyless access: create ops

Four more ops make the objects an outside workload needs for keyless Google
access, so a person does not have to make them by hand. Example: a pod in a
private Kubernetes cluster needs to read a Google resource. Google cannot
reach the cluster's token issuer, so the provider carries the cluster's
public keys, uploaded at creation.

| Op ID | Google call | Risk level |
|---|---|---|
| `gcloud.iam.workload_identity_pools.create` | `POST .../locations/global/workloadIdentityPools?workloadIdentityPoolId=<id>` | dangerous (a person must approve) |
| `gcloud.iam.workload_identity_pools.providers.create` | `POST .../workloadIdentityPools/<pool>/providers?workloadIdentityPoolProviderId=<id>` | dangerous (a person must approve) |
| `gcloud.iam.workload_identity_pools.providers.update_keys` | `GET`, then `PATCH .../providers/<id>?updateMask=oidc.jwksJson` | dangerous (a person must approve) |
| `gcloud.iam.service_accounts.binding.add` | `getIamPolicy`, add one member, `setIamPolicy` with the read `etag` | dangerous (a person must approve) |

Every op that is not `safe` must have `requires_approval: true` (the
operation contract check), so the pool create waits for approval too.

For `gcloud.iam.workload_identity_pools.providers.create`, `issuer_uri` is an
address from the caller: Google fetches the signing keys there when `jwks` is
left out. Since release 0.50, a standing grant or a run approval covers it by its risk level in force, up to `dangerous` ([policy.md](policy.md), "The decision of a call").

Source: metadata in `ops_workload_identity_write.py`
(`WORKLOAD_IDENTITY_WRITE_OPS`, appended to `GCLOUD_OPS`); handlers in
`workload_identity_write.py`, as the `WorkloadIdentityWriteOps` mixin that
`GcloudConnector` inherits. They reuse the value checks, the operation wait
and the policy read/write of `workload_identity.py`.

How they behave:

- **Create and wait.** Pool create and provider create send the create call
  and poll Google's operation (the same bounded wait as the pool delete).
  When it is done, MEHO reads the new object, so `state` is its real state
  (`ACTIVE`). When it is still running, `state` is `CREATE_PENDING` and
  the `note` says how to check. An operation with an `error` fails the call
  (`ConnectorUpstreamError`, status 502).
- **Safe to run twice.** When Google answers `409` (the ID is used), MEHO
  reads the object and returns it with `already_existed: true`; nothing is
  changed. When the ID belongs to a deleted object, MEHO refuses: Google
  keeps it 30 days and the ID cannot be used again in that time.
- **Uploaded public keys (`jwks`).** A key set `{keys: [...]}`, sent to
  Google as the string `oidc.jwksJson`. Only `RSA` and `EC` keys, and only
  the fields Google accepts (`kty`, `alg`, `use`, `kid`, `n`, `e`, `x`, `y`,
  `crv`). A key with private parts (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`,
  `k`) is refused. The parameter schema already refuses such keys, so a bad
  key never waits for approval; the handler checks again. Key values are
  never put in an error or a result: the result shows only `key_count`.
- **Provider create** sends `oidc.issuerUri` (must be `https://`), the
  optional keys and `allowedAudiences`, `attributeMapping` (must include
  `google.subject`; default `{"google.subject": "assertion.sub"}`) and the
  optional `attributeCondition`. The result shows `issuer_uri`,
  `key_count` and `attribute_condition`.
- **Key update** reads the provider first. A missing provider gives
  `not_found`; a provider that is not OIDC, or is deleted, is refused. When
  the uploaded keys are already the same, nothing is sent
  (`changed: false`). The new set replaces every uploaded key.
- **Binding add** is the opposite of the binding removal: it adds the member
  to the role's binding without a condition (or makes that binding), keeps
  every other binding as it is, and writes with the `etag` it read. A member
  that is already there is kept and nothing is sent (`added: false`). A stale
  etag raises `GcloudPolicyChangedError` without a retry. A policy with
  hidden conditions (`_withcond_`) is refused. `allUsers`,
  `allAuthenticatedUsers` and `deleted:` members are refused.
- **Check before approval.** Pool create asks the project for
  `iam.workloadIdentityPools.create`. Provider create reads the pool, then
  asks the project for `iam.workloadIdentityPoolProviders.create`. Key
  update reads the provider, then asks the project for
  `iam.workloadIdentityPoolProviders.update`. Binding add asks the service
  account for `getIamPolicy` and `setIamPolicy`, like the removal. A missing
  pool or provider gives `pool_not_found` / `provider_not_found`.

Tests: `backend/tests/test_connectors_gcloud_workload_identity_write.py`.

### JSONFlux handle note

`gcloud.compute.instances.list` returns a `rows`+`total` envelope. The
backplane runs the `JsonFluxReducer` (set in `main.py` with
`set_default_reducer(JsonFluxReducer())`). A list over the limits (50 rows
or 4,096 bytes) is stored and the call returns a result handle; the agent
reads the rows with `result_query`. The connector needs no code for this.
See `jsonflux.md` and `result-spill.md`.

## Setting up a backup bucket: storage and service account ops

Five ops set up a Cloud Storage bucket for backups and the service account
that writes to it. Before they existed, a person did these steps by hand
with `gcloud`, which left no MEHO approval and no audit row.

| Op ID | Google call | Risk level |
|---|---|---|
| `gcloud.storage.buckets.create` | `POST /storage/v1/b?project=<id>` | caution (a person must approve) |
| `gcloud.storage.buckets.update_settings` | `GET`, then `PATCH /storage/v1/b/<bucket>?ifMetagenerationMatch=<n>` | dangerous (a person must approve) |
| `gcloud.storage.buckets.read` | `GET /b/<bucket>` and `GET /b/<bucket>/iam` | safe |
| `gcloud.storage.buckets.access.add` | `GET /b/<bucket>`, `GET .../iam`, add one member, `PUT .../iam` with the read `etag` | dangerous (a person must approve) |
| `gcloud.iam.service_accounts.create` | `POST /v1/projects/<id>/serviceAccounts` | dangerous (a person must approve) |

Source: metadata in `ops_backup_bucket.py` (`BACKUP_BUCKET_OPS`, appended
to `GCLOUD_OPS`; the bucket ops are in the new `storage` group, the service
account create is in `iam`); handlers in `backup_bucket.py`, as the
`BackupBucketOps` mixin that `GcloudConnector` inherits. They reuse the
value checks, the HTTP helper and the policy-conflict error of
`workload_identity.py`.

How they behave:

- **Private by design.** A new bucket always has uniform bucket-level access
  and public access prevention `enforced`. Only the name, location and
  storage class are chosen. Bucket names with dots are not accepted.
- **Name already used.** Bucket names are global. On `409` the create fails
  with a clear message and changes nothing. A bucket in another project
  cannot be read, so MEHO does not guess who owns it.
- **Only buckets of the target's project.** Read, settings update and
  access add first read the bucket and the target's project
  (`GET cloudresourcemanager/v1/projects/<id>`). When the bucket's
  `projectNumber` is not the project's number, or either is missing, the
  call fails before it shows or changes anything. The account MEHO uses
  may reach buckets of other projects, and bucket names are global, so
  without this check a target could reach another project's bucket.
- **Settings update** changes only what is named: `versioning`,
  `retention_period_seconds` (0 removes it) and `lifecycle_rules` (the full
  list; it replaces all rules). It reads the bucket, sends only what differs
  and sets `ifMetagenerationMatch`, so a change made in between makes
  Google refuse it. The same settings send nothing (`changed: false`). A
  locked retention period cannot be changed. Locking is not an op here: it
  cannot be undone.
- **Read** shows the settings, `retention_locked` and each role with its
  members. If the bucket read or the policy read fails, the call fails;
  there is no partial answer.
- **Access add** reads the policy with version 3, adds the member to the
  binding without a condition, and writes back with the `etag` it read. A
  member already there sends nothing (`added: false`). A stale etag (`409`
  or `412`) raises `GcloudPolicyChangedError` without a retry. `allUsers`,
  `allAuthenticatedUsers` and `deleted:` members are refused.
- **Service account create** makes no key. An ID that exists (`409`) shows
  that account (`already_existed: true`).
- **No check before approval yet.** These ops have no permission check that
  runs before a person is asked to approve. The checks of the workload
  identity ops show the way to add one.

Tests: `backend/tests/test_connectors_gcloud_backup_bucket.py`. A live test
on a sandbox project follows in a separate Task.

## Key types

- **`GcloudConnector`** (`connector.py`) — `HttpConnector` subclass.
  Class attributes: `product="gcloud"`, `version="1.0"`,
  `impl_id="gcloud-rest"`, `priority=1`. Auth via Google ADC +
  `impersonated_credentials.Credentials`; per-target token cache;
  auto-refresh on 401 via `refresh_token()`.
- **`GcloudOp`** (`ops.py`) — frozen dataclass holding metadata for one
  typed op. Fields mirror `register_typed_operation()` kwargs:
  `op_id`, `handler_attr`, `summary`, `description`, `parameter_schema`,
  `response_schema`, `group_key`, `tags`, `safety_level`,
  `requires_approval`, `llm_instructions`.
- **`GCLOUD_OPS`** (`ops.py`) — tuple of all 18 `GcloudOp` entries (the
  nine in `ops.py` plus `WORKLOAD_IDENTITY_OPS` and
  `WORKLOAD_IDENTITY_WRITE_OPS`).
  `register_gcloud_typed_operations()` walks this tuple.
- **`GcloudTargetLike`** (`session.py`) — runtime-checkable Protocol
  capturing the minimum target shape the connector reads: `name`,
  `host`, `secret_ref`, `auth_model`, `id` and `tenant_id`. The
  registered `Target` row satisfies it unchanged. `target.host` is
  intentionally unused — GCP REST is reached via well-known public
  hostnames.
- **`gcp_project(target)` / `gcp_impersonate_sa(target)`**
  (`session.py`) — read the two Google settings a target needs. The
  `Target` row has no column for them: a registered target keeps them
  in `extras` (`meho targets import` puts the `gcp_project` and
  `gcp_impersonate_sa` lines of `targets.yaml` there). A test stub may
  carry them as attributes; the attribute wins when both exist. A
  missing setting raises a `ValueError` that names the `extras` key to
  set. Every handler, the probe and the fingerprint read the project
  through these functions, never through `target.gcp_project`.
- **`GcloudCredentialsLoader`** (`session.py`) — async callable type
  resolving a target to its Vault-stored credential record. Injectable
  on connector construction (`GcloudConnector(credentials_loader=...)`)
  so unit tests and integration tests override the default loader. The
  record is checked for SA-JSON-key fields before use — the loader does
  NOT validate; the connector validates.
- **`load_credentials_from_vault`** (`session.py`) — default loader. A
  target without a `secret_ref` has no record: the loader answers `{}`
  and calls no Vault. A target with a `secret_ref` is read with the
  shared operator-context reader
  `meho_backplane.connectors._shared.vault_creds.load_vault_secret_data`,
  like every other connector.
- **`_SA_KEY_FIELDS`** (`session.py`) — `frozenset` of field names that
  identify a service-account JSON key file. The connector's
  `_gate_sa_key_refusal()` intersects the Vault record's keys against
  this set on every `_ensure_token()` call — i.e. on every operation,
  `fingerprint()`, `probe()`, and `auth_headers()` call (#985).
- **`_contains_sa_key_fields(record)`** (`session.py`) — pure function
  returning `True` if `record` contains any SA key field names.

## What a target needs

Extra settings: `gcp_project` and `gcp_impersonate_sa`, both required. No secret is stored (`credential_ways` is empty): the login is the server's own Google identity plus the impersonated service account, and a secret with key file fields is refused. Test read: `gcloud.about`.

The service account must also be listed for the target's tenant in the
server setting `GCLOUD_IMPERSONATION_BY_TENANT` (see "Tenant check" below).
See [connector-target-form.md](connector-target-form.md).

## Control flow

### Registration

1. Lifespan calls `_eager_import_connectors()` which walks every
   `connectors/<product>/` subpackage in name-sorted order.
2. Importing `meho_backplane.connectors.gcloud` triggers the module-level
   `register_connector_v2(product="gcloud", version="1.0", impl_id="gcloud-rest", cls=GcloudConnector)` call.
   A second call registers the same class with `version=""` and
   `impl_id=""`: a target with no version yet still finds this connector.
   The versioned entry wins when both match.
3. The registry's v2 table resolves `("gcloud", "1.0", "gcloud-rest")` to
   `GcloudConnector`. The G0.7 auto-shim's idempotency check no-ops on
   subsequent ingests against the same triple.

### Auth flow per request

The single token-acquisition chokepoint is `_ensure_token(target, operator)`.
Every operation (`_get_json_abs` / `_post_json_abs`), `fingerprint()`,
`probe()`, and `auth_headers()` flow through it — so the SA-JSON-key refusal
gate lives there, not only in `auth_headers()`.

1. **auth_model gate** — `auth_headers()` checks `target.auth_model` is
   `IMPERSONATION` or `None`. Any other value → `NotImplementedError`.
   (Operations skip this gate; the dispatcher resolved the connector by
   product, and the impersonation model is the only one gcloud supports.)
2. **SA-JSON-key refusal gate** — `_ensure_token(target, operator)` calls
   `_gate_sa_key_refusal(target, operator)` **first, before the cache fast
   path**, so a Vault rotation that introduces key material is refused on
   the next request even with a still-valid cached token. The gate loads the
   Vault `secret_ref` payload via the injectable `credentials_loader` (under
   the operator's identity), checks for SA key field names; any present →
   `ValueError` naming the target + fields. No token is built.
3. **Tenant check** — `_ensure_token` then calls
   `allowed_impersonate_sa(target)` (in `session.py`), also before the
   cache fast path. All tenants share the pod's own Google identity, and a
   tenant sets `gcp_impersonate_sa` on its own target. So the account must
   be listed for `target.tenant_id` in `GCLOUD_IMPERSONATION_BY_TENANT`
   (comma-separated `<tenant-uuid>=<sa-email>` pairs; a tenant may have
   several; compared in lower case). Anything else raises
   `GcloudImpersonationNotAllowedError` (a `ValueError`), and no token is
   built. An empty setting refuses every gcloud call. A bad entry stops
   MEHO from starting. `_fetch_token_sync` builds the credentials from the
   same checked account.
4. **Token resolution** — `_ensure_token(target, operator)` continues:
   - Fast path: cached token + `creds.valid` + built for the same account
     (`_sa_cache`, lower case) → return cached. A target that now names
     another account gets a new token.
   - Slow path (under per-target lock): calls `_fetch_token(target, sa)` which:
     - Runs `_fetch_token_sync(sa)` in a thread pool executor.
     - `_fetch_token_sync` calls `google.auth.default()` for ADC source
       credentials, wraps with `impersonated_credentials.Credentials`,
       calls `creds.refresh(Request())`, returns `(token, creds)`.
     - Stores token, creds and account in `_token_cache` / `_creds_cache` /
       `_sa_cache`.
5. `auth_headers()` returns `{"Authorization": "Bearer <token>"}`; operations
   build the header inline from the same token.

**Operator threading.** Typed-op handlers have signature
`(self, operator, target, params)`; the dispatcher's `dispatch_typed`
threads `operator` to a handler only when the parameter name appears in the
signature (`meho_backplane.operations._branches.dispatch_typed`). Handlers
forward `operator` to `_get_json_abs` / `_post_json_abs` → `_ensure_token`.
`fingerprint()` and `probe()` are operator-less ABC entry points, so they
synthesise a frozen system operator (empty `raw_jwt`,
`synthesise_system_operator()`) for the gate's Vault read — the same stand-in
the other operator-less probe paths use. A target whose `secret_ref` carries
SA-JSON-key fields therefore surfaces `reachable=False` (fingerprint) /
`ok=False` (probe) rather than silently proceeding.

### 401 auto-refresh

GCP REST APIs return HTTP 401 when a bearer token has expired.
`_get_json_abs(target, abs_url, *, operator)`:
- Issues the GET with the current bearer token.
- On 401: calls `refresh_token(target)` and retries once. `refresh_token`
  runs the tenant check first, so an account removed from
  `GCLOUD_IMPERSONATION_BY_TENANT` gets no new token. Under the per-target
  lock it calls `creds.refresh()` in the executor, or builds new
  credentials when the cached ones were built for another account.
- Any subsequent non-2xx → `httpx.HTTPStatusError`.

### Bounded answers and paging

Every GET in `_get_json_abs` reads the answer with the shared byte cap
(`_read_capped_json_response`, `MEHO_CONNECTOR_MAX_RESPONSE_BYTES`, 100 MiB
by default). Changes go through `HttpConnector._send_traced`, which uses the
same capped read. An answer over the cap raises `ResponseTooLargeError`;
`probe()` and `fingerprint()` show it as not reachable. A body that is
valid JSON but not a JSON object (`[]`, `null`, a string, a number) raises
`ValueError` (`paging.json_object`), on reads and on changes.

Every list loop reads its pages through `paging.all_pages`. It follows
`nextPageToken` to the end, for at most `MAX_PAGES` (100) pages. More
pages, or a page token that repeats or is not text (`0`, `false`, `[]` and
`{}` too; only a missing or empty token ends the list), raise
`GcloudListIncompleteError`, so the caller never gets a part of a list
that looks complete. Each page's list field is read with `paging.page_items`
(or `paging.page_scopes` for the `items` object of an aggregated Compute
list): a missing field is an empty list, but a field of the wrong type
(`false`, a string, a list holding a non-object) raises `ValueError`.
The same check reads the `keys` list of a service account and the
`bindings` list of every IAM policy MEHO reads or changes, so an odd policy
is never read as "no bindings" and never written back without them.

### fingerprint()

`GET https://cloudresourcemanager.googleapis.com/v1/projects/<gcp_project>`
via `_get_json_abs`. `fingerprint()` takes an optional `operator`: when the
caller passes one, the gate's Vault read runs as that operator; otherwise
it uses a synthesised system operator.
Returns:
- `vendor="google"`, `product="gcp-project"`, `version=None`.
- `extras["project_number"]`, `extras["lifecycle_state"]`,
  `extras["organization"]` (from `parent.id` when `parent.type="organization"`),
  `extras["project_id"]`.
- On failure (including an SA-JSON-key refusal): `reachable=False`,
  `extras["error"]`.

### probe()

Same endpoint as `fingerprint()` (also via the synthesised system operator).
Verifies:
- ADC source credentials are present and valid.
- Impersonation chain succeeds (Token Creator role granted).
- Cloud Resource Manager API reachable.
- Response `projectId` matches `gcp_project(target)`.

Returns `ok=True` on success, `ok=False + reason` on failure (an SA-JSON-key
refusal surfaces as `ok=False`).

### execute()

G0.6 dispatch shim — delegates to `meho_backplane.operations.dispatch` with
`connector_id="gcloud-rest-1.0"`. Routes to the handler registered via
`register_gcloud_typed_operations()`.

### register_gcloud_typed_operations()

Classmethod called from the lifespan after `_eager_import_connectors()` has
run. Walks `GCLOUD_OPS`, resolves `handler_attr` to the bound method on the
class, and calls `register_typed_operation()` for each op. Idempotent across
pod restarts. Raises `AttributeError` if a `handler_attr` is missing (deploy
bug, not a runtime degradation). Raises `ValueError` if a `group_key` has no
entry in `_WHEN_TO_USE_BY_GROUP`.

### _post_json_abs(target, abs_url, *, operator, json_body)

POST variant of `_get_json_abs` for ops that call GCP APIs with POST
semantics (e.g. `getIamPolicy`). Same 401-refresh-retry pattern; `operator`
is required and threaded to `_ensure_token` for the SA-JSON-key gate.

## Dependencies

- **`google-auth>=2.38`** — `google.auth.default()`,
  `google.auth.impersonated_credentials.Credentials`,
  `google.auth.transport.requests.Request`.
  Installed in `backend/pyproject.toml` (added in #845).
- **`httpx>=0.27`** — GCP REST HTTP client (via `HttpConnector`).
- **`tenacity>=9.0`** — retry policy for idempotent verbs (via `HttpConnector`).

## CLI verbs (G3.7-T6 #851)

The eight G3.7-T5 ops are reachable via `meho gcloud …`. The other ten ops
(`gcloud.iam.service_account_keys.list` and the nine workload identity and
service-account policy ops) have no `meho gcloud` verb; run them with
`call_operation`. Source: `cli/internal/cmd/gcloud/`.

| File | Commands |
|---|---|
| `gcloud.go` | `NewRootCmd()`, `renderRequestError`, `resolveBackplane`, helpers |
| `dispatch.go` | Aliases `CallResult` / `callRequestBody` to `dispatch` package types + `var conn = dispatch.New(ConnectorID)` (shared transport); `dispatchOp` / `renderCallResult` thin wrappers; `decodeFlatResult` / `decodeRowsResult` decoders |
| `about.go` | `meho gcloud about` |
| `project.go` | `meho gcloud project describe` |
| `services.go` | `meho gcloud services list [--all]` |
| `iam.go` | `meho gcloud iam sa list`, `meho gcloud iam policy read` |
| `compute.go` | `meho gcloud compute instances list [--zone Z]`, `meho gcloud compute networks list`, `meho gcloud compute subnets list [--region R]` |

All verbs support `--target <slug>`, `--json`, `--backplane <url>`.
`meho gcloud compute instances list` and `meho gcloud compute subnets list`
additionally accept `--zone` / `--region` to restrict the aggregatedList
to a single zone/region.

## E2E tests (G3.7-T6 #851)

`backend/tests/test_connectors_gcloud_e2e.py` — httpx_mock (respx) unit-
level E2E tests covering the 9 read ops in `ops.py`. A `_StubTarget` dataclass satisfies
`GcloudTargetLike`; `google.auth` calls are patched so no live GCP
credentials are needed.

Key tests:

| Test | What it verifies |
|---|---|
| `test_gcloud_e2e_about_returns_identity_fields` | `gcloud.about` returns project ID, number, lifecycle state and organization |
| `test_gcloud_e2e_project_describe_returns_full_resource` | Full CRM v1 dict returned |
| `test_gcloud_e2e_services_list_returns_enabled_services` | Enabled services as `rows`+`total` |
| `test_gcloud_e2e_iam_service_accounts_list_returns_sa_rows` | SA inventory rows |
| `test_gcloud_e2e_compute_instances_list_jsonflux_envelope` | `rows`+`total` envelope shape |
| `test_gcloud_e2e_instances_list_zone_filter_uses_per_zone_api` | `--zone` sends per-zone URL |
| `test_gcloud_e2e_instances_list_empty_project_returns_empty_envelope` | Empty aggregated list → `{rows:[], total:0}` |
| `test_gcloud_e2e_compute_networks_list_returns_network_rows` | VPC network inventory |
| `test_gcloud_e2e_compute_subnetworks_list_returns_subnet_rows` | Subnet rows from the aggregated list |
| `test_gcloud_e2e_iam_policy_read_returns_bindings` | IAM policy bindings |
| `test_gcloud_e2e_iam_service_account_keys_list_returns_key_rows` | Per-SA key rows: `key_type` (USER_MANAGED/SYSTEM_MANAGED) + expiry, no key material |
| `test_gcloud_e2e_iam_service_account_keys_list_requires_email` | Missing/blank `service_account_email` raises before any HTTP call |
| `test_gcloud_e2e_iam_service_account_keys_list_forwards_key_types_filter` | `key_types` → repeated `keyTypes[]` query filter |
| `test_gcloud_e2e_audit_params_hash_field_present_in_all_ops` | All 9 handlers return non-None results |
| `test_gcloud_e2e_all_ops_have_op_id_registered` | All 18 op IDs in `GCLOUD_OPS`, handler methods exist |
| `test_gcloud_live_integration_about` _(gated)_ | Live GCP probe; skips unless `CI_GCLOUD_CREDENTIALS_PRESENT=1` |
| `test_gcloud_live_integration_all_9_ops_return_ok_status` _(gated)_ | Live 9-ops sweep |

**Design note:** The tests above call the handler methods directly.
`test_connectors_gcloud_call_operation.py` covers the normal path: it
seeds a registered `Target` row whose `extras` hold `gcp_project` and
`gcp_impersonate_sa`, registers the operations, and runs pool create and
binding add through `preview_operation` and `call_operation`. The call
waits for approval, a second person approves, the operation runs against
mocked Google for the project in `extras`, and the audit row names the
approver. The live `@_SKIP_LIVE` tests use `CI_GCLOUD_PROJECT` +
`CI_GCLOUD_IMPERSONATE_SA` env vars to construct a real `GcloudConnector`
against a live project.

## Known issues

- `probe()` runs the SA-JSON-key gate under a synthesised system operator
  (empty `raw_jwt`), because its ABC signature carries no operator.
  `fingerprint()` does the same when the caller passes no `operator`.
  A target without a `secret_ref` (the normal shape: all auth is
  ADC + impersonation) is not affected, because the loader reads nothing.
  A target with a `secret_ref` fails closed on that Vault read — the
  intended boundary for system-initiated credential reads — so its probe
  and fingerprint need a follow-up to thread a real operator (or an
  unauthenticated reachability variant).
- `_fetch_token_sync` and `refresh_token` run synchronous
  `google.auth.transport.requests.Request()` calls in a thread pool
  executor. The executor is the event loop's default (unbounded); a
  bounded executor is a future follow-up if token fetch latency becomes
  a concern.

## References

- Decision #12: `docs/decisions/locked-decisions.md` (gcloud transport = B).
- google-auth impersonated_credentials:
  https://google-auth.readthedocs.io/en/master/reference/google.auth.impersonated_credentials.html
- GCP Cloud Resource Manager REST:
  https://cloud.google.com/resource-manager/reference/rest
- Org policy `disableServiceAccountKeyCreation`:
  https://cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys
- Precedent: `backend/src/meho_backplane/connectors/harbor/` (HttpConnector
  skeleton pattern + per-target credential cache).
- Operator onboarding: `docs/cross-repo/gcloud-onboarding.md`.
- G3.7 Initiative: https://github.com/evoila/meho/issues/370
- G3.7-T4 (skeleton + auth): https://github.com/evoila/meho/issues/845
- G3.7-T5 (8 ops): https://github.com/evoila/meho/issues/848
- G3.7-T6 (CLI + E2E + onboarding): https://github.com/evoila/meho/issues/851
