# Connector: kubernetes (k8s-1.x / `kubernetes_asyncio`)

## Overview

The `kubernetes` connector is the typed `Connector` subclass that
dispatches operator-facing Kubernetes operations under the
`(product="k8s", version="1.x", impl_id="k8s")` registry triple. The
single-impl `impl_id == product` shape mirrors the Vault sibling; the
library name `kubernetes_asyncio` lives in the package layout +
`pyproject.toml` dependency, not the registry's natural-key triple. It builds on the G0.6 operation registry: handlers register at
lifespan startup via `register_typed_operation()`, the dispatcher routes
calls via the descriptor table, and the operator surface is the
meta-tools (`search_operations` / `call_operation`) plus the CLI
alias verbs that ship with G3.2-T6 (`meho k8s <verb> --target <name>
…`), implemented in [`cli/internal/cmd/k8s/`](../../cli/internal/cmd/k8s/)
and documented in
[`docs/cross-repo/kubernetes-onboarding.md`](../cross-repo/kubernetes-onboarding.md).

The connector covers the operator's daily `kubectl` work: reads
(inventory listing, workload inspection, log fetching), the single-call
**write** surface (scale / rollout-restart / namespace-create / annotate /
label / cordon / apply / delete / secret-create / secret-update /
secret-delete / job-create / cronjob-run) and a bounded `k8s.exec`. Every
op that is not `safe` has `requires_approval=True`, so the call waits for
approval (see `approvals.md`). There is no `k8s.drain` op.

Before release 0.50, six of these calls always waited for a person, and
no standing grant, no agent grant and no run approval covered them. Since
release 0.50, a standing grant or a run approval covers them by their
risk level, up to `dangerous`, like every operation that declares its
facts. The list as it was
([service-principal-grants.md](service-principal-grants.md#credential-calls)):

- every `k8s.exec` call: a command in a container can read or write any
  credential the container holds. Grant create, agent grant create and
  run approval create refuse `k8s.exec`.
- every `k8s.apply` call, for every kind of object, in every document of
  a manifest and every item of a list object, and also a manifest MEHO
  cannot read. What an apply does to an object depends on the object as
  it is on the cluster and on the fields other writers own, not only on
  the manifest. So there is no list of kinds that keep the rules of
  `k8s.apply`. Grant create, agent grant create and run approval create
  refuse `k8s.apply`. A person's own call waits for approval, as every
  `k8s.apply` call does.
- every `k8s.delete` call: it deletes a Pod, a Job or a ReplicaSet.
- every `k8s.label` call: on a Namespace it can set or remove the labels
  that decide how the cluster checks the pods in it. This holds for
  every kind of object.
- every `k8s.annotate` call, for the same reason as `k8s.label`.
- every `k8s.namespace.create` call: it makes a new namespace, and MEHO
  sets no labels on it.

Before release 0.50, grant create, agent grant create and run approval
create refused all six. MEHO makes no delete grant.
`k8s.scale`, `k8s.rollout.restart` and `k8s.cordon` (also with
`uncordon: true`) keep their rules: a standing grant and a run approval
still cover them.

All six are declared in `op_classes.py` of the connector. The approval card
says in one line why the call waits; only a person reads that line. The
card of a `k8s.apply` also names, for a person only, what each container
runs: the object, the container, the image, the `command` and `args`, and
the `exec` commands of its lifecycle hooks and probes, with secret values
hidden (`run_commands`, see `approvals.md`). A container here is also any
other object with a `command` or `args` list, under any field of a
custom kind, so every command line the manifest echo shows only by size
is named. It does so also when the dry
run fails. The list keeps at most 16 KB. It always keeps room for the
name of every later container: an entry that is too large keeps
the start of what it runs, and its `cut` field says so.
The card of a `k8s.apply` also has, for a person only, a short summary
of each object (`object_summary`, built by `ops_write_apply_summary.py`):
whether it is new or exists already, which other writers own fields of it,
and its risky fields after the apply, read only from the places that
Kubernetes defines. MEHO reads the live object only when the login that
asked has the role Operator or higher. A `k8s.apply` of a login with the
Reader role is refused before an approval card is made: the code
`insufficient_role` and the Reader sentence, and nothing is stored. It
changes no approval rule. When the dry run fails, the card
of a person still shows the manifest and the subject line, and names the
document the dry run stopped at. See `approvals.md`. A manifest that
is not valid YAML or JSON is refused before the wait, with the document
number, the line and the column, and one fixed phrase for the kind of
problem (see "`k8s.apply` manifest form" below). So no card is made for it.
The storage rule of a `k8s.apply` (`manifest_holds_credential` in
`op_classes.py`) decides when the stored request keeps the manifest only
in the encrypted one-time handoff of the run, as a credential write does.
The card hides a command line as the Job previews do, and it also hides
every command-line value the storage rule counts. So a command-line value
that makes MEHO keep a request only in the encrypted hand-off never shows
on the card. For each item of `command` and `args`, the card joins the two
answers (`_hide_command_line` with `apply_card=True` in
`ops_write_preview.py`): when they are equal, or only one of them changed
the item, the card shows that answer; when both changed the item in
different ways, the card shows the whole item as one hidden mark. The card
also hides every `env` and `httpHeaders` value, a whole map or list under
a secret name, and the `kubectl.kubernetes.io/last-applied-configuration`
annotation.
The run after approval applies the manifest the caller sent, unchanged.
The manifest is kept only in the handoff when:

- it holds a Secret object, at the top or at any depth, for example as a
  template: a map with the kind `Secret` and either its own `metadata` or
  a `data`, `stringData` or `binaryData` field. For this rule a
  reference to a Secret does not count: for example an entry of a
  ServiceAccount's `secrets`, with an `apiVersion`, a `kind` and a `name`;
- a key of a `data`, `stringData` or `binaryData` field has a secret name
  (the name rule of `scrub_secret_named_values` in `broadcast/events.py`),
  in any kind, for example a ConfigMap;
- a key with a secret name at any depth holds a text, a number, a yes/no
  value or a date (`password: x`, `spec.password: 123456` in a custom
  kind), and so does the `value` of a `{name, value}` pair whose name is
  a secret name. `automountServiceAccountToken` does not count: the card
  shows it;
- an `env` entry at any depth has a value of its own and a name that
  holds PASS, PWD, SECRET, TOKEN, KEY, CREDENTIAL or AUTH, or that the
  name rule marks (`PGPASSWORD`, `API_TOKEN`, also `SSH_AUTH_SOCK` and
  `PASSWORD_MIN_LENGTH`). An entry that reads its value from a Secret
  (`valueFrom`) does not count. The card hides every `env` value, with
  any name;
- the `command` and `args` of a map at any depth, read as one command
  line, hold one of these values (`hide_command_secrets` with
  `p_after_programs=True`). Inside one list item the rule reads words that
  a space or a line continuation separates, and a new line ends a command
  for it, as in a shell script:
  - the value after `NAME=` or `--name=` whose name holds one of the
    words above (`PGPASSWORD=x`, `--auth-mode=rbac`,
    `KEYCLOAK_URL=...`);
  - the value of a flag whose name holds one of these words
    (`--password x`, `--token-ttl 60`, `--secret-name x`,
    `--passthrough on`): when the flag is the last word of its list item
    and no new line follows it, the next list item, whatever it starts
    with and also when YAML reads it as a number; otherwise the next word
    after the flag in the same list item (also in the item after `sh -c`,
    `-ec` or `-lc`), when only white space without a new line, or a line
    continuation, stands between them and that word does not start with
    a dash;
  - the argument after `-p` only in a command of a program that takes a
    password there: `sshpass`, a word that starts with `mysql`,
    `mariadb` or `mongo`, or the word `login` (the rule of
    `hide_shell_script` in `redaction/command_line.py`). There a value
    glued to `-p` (`-pVALUE`) counts too. `mkdir -p /data`, `-p 8080`,
    `nc -l -p 8080`, `psql -p 5432` and `ssh -p 22` do not count: such a
    call waits for approval with its params on the row, also without the
    key. The card still hides the argument after `-p` there, as the Job
    previews do, so it shows `mkdir -p` and then the hidden mark;
  - the password of `user:password` after `-u` or `--user`, also glued
    to `-u` (`curl -uroot:x`);
- a text at any depth has a secret shape: a password in a URL, a token
  with a known vendor prefix (`hide_in_text` in
  `redaction/command_line.py`), or a value the shared redaction hides
  with its default rules (for example `Authorization: Bearer ...`);
- MEHO cannot read the manifest: it is not text, it is not valid YAML
  or JSON, a document has no kind, or it has more than
  `MAX_CHECKED_OBJECTS` objects.

This needs `APPROVAL_HANDOFF_ENCRYPTION_KEY`. On an install without it,
MEHO refuses such a `k8s.apply` at once with this text
(`HANDOFF_KEY_REFUSAL`): "MEHO cannot keep this request: MEHO keeps this
manifest only in the encrypted hand-off, because it holds a secret value
or MEHO cannot read it, and the hand-off needs a key. Set
APPROVAL_HANDOFF_ENCRYPTION_KEY on the MEHO server (in the Helm chart:
approvalHandoff), then send the call again." The rule for every
operation keeps a `k8s.apply` in the handoff too: when the text step of
the answers changes the manifest (`docs/codebase/approvals.md`). It hides
a name of a Secret under a secret-named key, so the `secrets` list of a
ServiceAccount, `imagePullSecrets`, a volume with
`secret: {secretName: ...}` and a Helm values text with `existingSecret`
are kept in the handoff, and refused with the same text on an install
without the key. A `k8s.apply` that no rule keeps in the handoff waits for
approval with its params on the row, also without the key. Other
operations keep their own refusal.

The check reads each value of the manifest once, and the names of each
`data`, `stringData`, `binaryData` and `env` value once, also when YAML aliases name
them many times, and the same object limit (`MAX_CHECKED_OBJECTS`)
holds. The regular expressions of `hide_in_text` stay fast on a long line.
The row of the request keeps no copy, also not when the request is
approved and never runs, and a step of a multi-step run keeps no copy of
the parent's params either. A row stored before this rule keeps its
manifest until the run starts or the request ends, or until the start-up
clean-up when it cannot run (see "Approval-TTL lifecycle" in
`approvals.md`); then MEHO replaces it with the same marker it writes for
a secret-named value. A new run of a failed apply needs the params sent
again.

`k8s.cronjob.run` keeps its rules: it starts the Job that the CronJob
defines, unchanged, so the caller does not choose what runs. Writing the
CronJob with `k8s.apply` waits for a person. The card shows the job
template of the CronJob.

An operator can also ingest a Kubernetes API file as a generic connector.
The operations it makes that read or write a Secret, run a command in a
pod, open a proxy or a port forward, or make a token get the same rule.
So does every write (`POST`, `PUT`, `PATCH`, `DELETE`) on the path of an
object or of a collection of objects, of every kind: `/api/v1/...` and
`/apis/<group>/<version>/...`, namespaced or cluster-wide (for the core
group: a namespace, a node, a persistent volume or a component status).
There is no list of kinds that keep their rules. Every write to a
sub-part of one object waits too: a path that goes on past the name of
the object, for example a pod's `eviction` or `binding`, a Namespace's
`finalize`, or the action of an add-on API. This includes the two
sub-parts that waited first: a pod's `ephemeralcontainers` and the
`approval` of a certificate signing request. Only `status` and `scale`,
right after the name of the object, keep the rules of the operation, for
every kind. A `status` write is where a controller reports what it sees;
it does not change what the object asks the cluster to run. A `scale`
write changes only the number of copies of a workload, the same change
as `k8s.scale`. A longer path, such as `.../status/<more>`, waits.
`status` and `scale` keep their rules only as a sub-part of one object:
a path that also reads as a write to a collection, such as
`/apis/<group>/<version>/namespaces/{namespace}/status`, waits, except
the `status` of a core Namespace. A
trailing `/` counts the same as none. A path can have any prefix in
front, for example the base path of a proxy. A read keeps the rules of
the operation
(`ingested_paths.py`, [service-principal-grants.md](service-principal-grants.md#credential-calls)).
The rule reads the path of every operation made from an ingested API
file, whatever the product. So an API file of another product whose
paths have the same form (`/api/v1/namespaces/...`,
`/api/v1/<cluster-wide core kind>/...` or `/apis/<group>/<version>/...`)
gets the same rule: its writes wait for a person on every call, and
grant create refuses them. The method is read without case: `post:`
counts the same as `POST:`.

MEHO refuses a whole API file when one of its paths looks like a
Kubernetes path without the usual start (`/api/v1` or
`/apis/<group>/<version>`), for example `/namespaces/{namespace}/secrets`
or `/apps/v1/namespaces/{namespace}/deployments`. Nothing from the file is
stored. The dry run, the ingest and the start check of the shipped files
all refuse it, because they use the same parser
([spec-ingestion.md](spec-ingestion.md)). The shapes live in one place,
`full_kubernetes_path` (`short_paths.py`). There is no setting that turns
the check off. The ways past: use the standard API file that the cluster
serves, which has full paths. Or, when the start is in the file's server
address, write it there as a relative path (for example `/api/v1`, or
`/k8s/clusters/<id>/api/v1` for a cluster behind a management product)
and put the host in the target address. MEHO then adds the start to each
path. A tool with its own API that only uses Kubernetes names can write
its real start as a relative server address (for example `/api`). A path
with `namespaces/{x}/secrets`, or a pod's `exec`, `attach`,
`portforward` or `proxy`, is refused from any `/` of the path, also with
a relative server address.

An operation that an older ingest stored from such a file stays as it
is. Each of its calls gets the answer of the same call on the full path:
`ingested_op_is_credential_call` reads the call with the full path that
`full_kubernetes_path` gives. So it waits for a person exactly where the
full path waits (a write of an object, a Secret, a pod's `exec`,
`attach`, `portforward` or `proxy`, a ServiceAccount token), and a plain
read keeps its rules. At start MEHO writes one warning log line,
`short_kubernetes_paths_stored`, for each connector with such operations
(`short_path_warning.py`). It names the connector id, the tenant and the
count.

Source: `backend/src/meho_backplane/connectors/kubernetes/`.

## Target form declarations

`KubernetesConnector` declares one credential way, `kubeconfig`, with the one
field `kubeconfig` on several lines. The test read is `k8s.namespace.list`.
The connector also accepts the vSphere Supervisor user name and password
pair (see the WCP section); that way is not declared. See
[connector-target-form.md](connector-target-form.md).

## Key types

- **`KubernetesConnector`** (`connector.py`) -- `Connector` subclass.
  Class attributes: `product="k8s"`, `version="1.x"`,
  `impl_id="k8s"`, `supported_version_range=">=1.32,<1.38"`. The range is
  the Kubernetes lines upstream still maintains (1.35 to 1.37) plus 1.32,
  the oldest line CI tests. CI boots k3s 1.32, 1.35 and 1.37 for
  `tests/integration/test_connectors_k8s_k3d.py` (list in
  `MEHO_TEST_K3S_TAGS`; the image name comes from `MEHO_TEST_K3S_IMAGE`;
  the full module runs on the first image, the other two run a smoke set).
  A target whose known version is outside the range does not run: the
  operation and its preview answer `no_connector`, and the error names the
  range (`operations/_target_version_range.py`). The fallback entry
  without a version still lets a target with no known version be probed.
  A Sensor on such a target gets the fit warning that names the range
  (`checks/connector_fit.py`). Caches one
  `kubernetes_asyncio.client.ApiClient` per target, keyed on the
  target's `(tenant_id, id)` and secret reference from
  `target_secret_cache_key` (see
  [`kubernetes-connector.md`](kubernetes-connector.md) for why). The
  credential loader is injectable for tests.
- **Op metadata** (`ops.py`) -- the `KubernetesOp` dataclass plus the
  `KUBERNETES_OPS` tuple the connector's `register_operations` walks
  at startup. `collect_ops` builds the tuple from the `OPS` of every
  `ops_*` module, sorted by op id (see "Module layout: where an op
  lives").
- **Core inventory helpers** (`ops_core.py`) -- pure mapping helpers
  (`namespace_row`, `node_row`, `taint_row`, `age_seconds`) plus the
  `CORE_OPS` registration rows for `k8s.ls` / `k8s.namespace.list` /
  `k8s.node.list`. Helpers stay pure-function so the unit suite can pin
  the wire shape against synthetic `V1Namespace` / `V1Node` model
  instances without booting an event loop.
- **Node size and reserved room** (`_node_resources.py`) -- `capacity` and
  `allocatable` of a node (cpu, memory, pods, as the API writes them) and
  the `requested` sum of the pods on it, added to each `k8s.node.list` row
  when the switch `K8S_NODE_LIST_RESOURCES` is on (off by default).
  It answers "how much more fits on this node?". Details in "Node capacity
  and reserved requests".
- **Workload helpers** (`ops_workload.py`) -- pure row mappers
  (`pod_row`, `pod_info`, `deployment_row`, `deployment_info`,
  `container_status_row`, `pod_ready_string`) plus the prefix
  resolvers (`resolve_pod_name`, `resolve_deployment_name`) and the
  `WORKLOAD_OPS` registration rows for `k8s.pod.{list,info}` and
  `k8s.deployment.{list,info}` (G3.2-T3 #323). Two structured errors
  (`WorkloadNotFoundError`, `AmbiguousPrefixError`) drive the
  prefix-resolution UX: ambiguous matches surface the candidate list
  through the dispatcher's `connector_error` envelope so callers can
  render a "did-you-mean" hint.
- **Network helpers** (`ops_network.py`) -- pure mapping helpers
  (`service_row`, `service_port_row`, `ingress_row`, `ingress_rule_row`,
  `ingress_path_row`) plus the `NETWORK_OPS` registration rows for
  `k8s.service.list` / `k8s.ingress.list` (G3.2-T4 #324).
- **Config helpers** (`ops_config.py`) -- pure mapping helpers
  (`configmap_list_row`, `configmap_info`) plus the `CONFIG_OPS`
  registration rows for `k8s.configmap.list` / `k8s.configmap.info`
  (G3.2-T4 #324).
- **Event helpers** (`ops_events.py`) -- pure mapping helpers
  (`event_row`, `sort_event_rows_recent_first`) plus the `EVENT_OPS`
  registration row for `k8s.event.list` (G3.2-T4 #324). Split out of
  `ops_config.py` to fit under the 600-line code-quality cap; the
  separation also aligns with the operator mental model (events are
  observability, configmaps are configuration).
- **Core-group object reads** (`ops_core_objects.py`, #3840) --
  `list_core_objects` / `get_core_object` send the `k8s.cr.*` GET to
  the core `/api/{version}` root when `group` is empty, and
  `list_items` copies the list kind onto items that lack one.
- **Access checks** (`ops_access.py`, #3840) -- `access_review_body`,
  `access_review_result`, `rules_review_result` plus the `ACCESS_OPS`
  rows for `k8s.auth.can_i` / `k8s.auth.rules`.
- **Admission webhooks** (`ops_admission.py`, #3840) --
  `admission_webhook_rows` plus the `ADMISSION_OPS` row for
  `k8s.admission_webhook.list`.
- **`KubernetesTargetLike`** (`kubeconfig.py`) -- runtime-checkable
  Protocol capturing the minimum target shape the connector reads:
  `id`, `tenant_id`, `name`, `host`, `port`, `secret_ref`. The `Target`
  model satisfies the Protocol structurally.
- **`load_kubeconfig_from_vault`** (`kubeconfig.py`) -- the default
  kubeconfig loader. Since #2397 it reads through the shared
  **credential-backend seam** rather than opening Vault directly: it
  calls `load_vault_secret_data(target, operator, mount=mount)`
  (`_shared/vault_creds.py`), which runs the fail-closed precondition
  guards, splits the `secret_ref` scheme via `split_credential_ref`
  (schemeless / `vault:` → the operator-context Vault KV-v2 read,
  `gsm:` → GCP Secret Manager, …), and returns the raw secret-field
  dict; the loader then extracts the `kubeconfig` field and parses the
  YAML into the dict shape
  `kubernetes_asyncio.config.new_client_from_config_dict` accepts.
  Routing through the seam is what lets a
  `gsm:<project>/<secret>#kubeconfig` ref authenticate on a
  `CREDENTIAL_BACKEND=gsm` / no-Vault deployment (the last-mile gap
  #2227 left for the k8s connector); it also inherits the Vault-kind
  KV-v2 API-path-shape guard, so a `secret/data/…`-shaped ref fails
  actionably instead of 404ing. For the default Vault backend the read
  still happens **under the operator's Vault Identity entity** —
  per-operator RBAC + per-operator audit. Tests still inject a custom
  loader for unit-scope determinism; the `(target, operator)` signature
  is shared by the default and every injected loader. Fail-closed
  guards (in the seam): unset `target.secret_ref` raises
  `VaultCredentialsReadError`, and an empty `operator.raw_jwt` (the
  system-call carve-out) raises its subclass `OperatorTokenRequiredError`
  on the Vault backend, both before any store is touched. This is the
  rubric **State 2** wiring (`shared_service_account` only). Decision:
  [`docs/architecture/connector-auth.md`](../architecture/connector-auth.md).

## vSphere Supervisor (WCP) SSO auth mode (#2905)

A **vSphere Supervisor** (the WCP "Supervisor cluster" fronting a
vSphere workload domain) is a real Kubernetes cluster people want to
observe, but it **issues no static/durable credential**: WCP owns the
cluster RBAC and even `administrator@vsphere.local` is not cluster-admin,
so the read-only-ServiceAccount + non-expiring-token recipe every normal
appliance/kubeadm cluster allows is unavailable. The only credential a
Supervisor hands out is the **short-lived vSphere-SSO token** from its
`POST /wcp/login` exchange (it expires with the SSO session). The static
`kubeconfig` path cannot use that token for long, so a Supervisor uses
the WCP mode below.

The WCP mode makes the connector hold the SSO credential and run the
login dance itself — the same shape `kubectl vsphere login` /
`kubelogin` implement — to **mint → cache → refresh** the Supervisor
token transparently.

### Credential-protocol discrimination (not `auth_model`)

`load_kubernetes_credential`
(`connectors/kubernetes/kubeconfig.py`) reads `target.secret_ref` **once**
through the same `load_vault_secret_data` seam the kubeconfig path uses,
then routes on the payload's **field shape** — the same pattern the
GitHub connector uses for its App-vs-PAT split, deliberately **not**
overloading the target's `auth_model` (that is the *identity* model —
`shared_service_account` etc. — not a credential protocol):

- a `kubeconfig` field → `KubeconfigCredential` (today's static path,
  checked **first** so an existing kubeconfig secret is never
  re-interpreted);
- else `username` + `password` fields → `WcpSsoCredential` (the WCP SSO
  path — the username is the fully-qualified SSO principal, e.g.
  `administrator@vsphere.local` or a scoped read-only namespace user, so
  no separate realm field is needed);
- neither → `VaultCredentialsReadError`.

A Supervisor target therefore differs from a normal k8s target **only**
in the shape of the credential its `secret_ref` holds. It still
registers as `product="k8s"`, still resolves through the single
`("k8s","1.x","k8s")` connector, and needs **no target-schema change** —
the fingerprint/resolver/target model are untouched (a whole sibling
connector class would be the wrong altitude for an auth-only difference).

### Mint → cache → refresh (`connectors/kubernetes/wcp.py`)

`build_wcp_api_configuration` performs the initial
`wcp_login` (`POST https://{host}:443/wcp/login`, HTTP Basic, **no body**
— which selects the top-level Supervisor context, not a
`guest_cluster_*` per-workload sub-session), takes the Supervisor CA from
the response's `kube_config`, and builds a
`kubernetes_asyncio.client.Configuration` whose bearer refreshes itself.
The **embedded `kube_config` is optional**: a Supervisor 9.x behind the
Foundation LB answers with `kube_config: null`, and `session_id` alone is
the bearer (what `kubectl vsphere login` uses). When it is absent, the
mapping is synthesised from the target — server `https://{host}:{port}`,
the target's pinned CA + `tls_server_name`, `session_id` as the token —
so the rest of the build path is identical (#3835). The target's
`verify_tls` / `tls_server_name` always win over anything an embedded
mapping carried.
The refresh rides `kubernetes_asyncio`'s async-capable
`refresh_api_key_hook`: `Configuration.get_api_key_with_prefix` awaits it
before reading `api_key["BearerToken"]` on **every** request, so the hook
re-mints once the cached token is inside `WCP_TOKEN_REFRESH_MARGIN_SECONDS`
of expiry (single-flight under a lock). Expiry is stamped from the
token's JWT `exp` claim (read unverified — it's our own token, used only
to schedule refresh) with a short `DEFAULT_WCP_TOKEN_TTL_SECONDS` fallback
for a non-JWT token. The cached `ApiClient` (keyed on the target's
`(tenant_id, id)` like the static path) stays put across the token's lifetime — only its bearer
rotates — so both the read `ApiClient` and the exec `WsApiClient` get the
self-refreshing client with no per-op login round-trip.

### Internal-VIP redirect avoidance + TLS bootstrap

The `/wcp/login` response's `kube_config` points its `server` at the
Supervisor's **raw internal VIP**, which is unreachable when the
Supervisor is dialed over a NAT'd alias (a lab / operator-VPN norm). The
connector keeps that CA but **overrides the host to the
operator-reachable `target.host`** (the top-level Supervisor kube-API
context) and never follows the internal-VIP workload-session redirects.
Because it deliberately dials the alias rather than the cert's VIP SAN,
the cert is verified against the target's **`tls_server_name`** (falling
back to the dial host) so the Supervisor **CA chain stays verified with
hostname checking on** — a NAT-fronted Supervisor whose cert SANs the
internal VIP works with verification enabled when `tls_server_name` names
that SAN.

`tls_server_name` is threaded onto **both legs** — the `/wcp/login` POST
(httpx `extensions={"sni_hostname": …}`) and the kube-API leg
(`Configuration.tls_server_name`, which `kubernetes_asyncio` maps onto the
aiohttp `server_hostname`) — via one shared TLS-policy builder, so both
legs check the cert against the same name. A hostname/CA mismatch on the
login leg surfaces as
`WcpLoginError: TLS verification failed for '<host>' (server_name
'<name>')…` rather than a bare `ConnectError`.

TLS for the login POST itself follows the target's knobs exactly like the
shared HTTP transport: a `tls_ca_pin` (the Supervisor CA, staged
out-of-band) is verified against; otherwise `verify_tls` toggles
system-CA verification. A self-signed Supervisor therefore needs either
the CA pinned on the target (recommended) or `verify_tls=false` (lab) —
the same trust bootstrap `kubectl vsphere login` needs a thumbprint or
`--insecure-skip-tls-verify` for. No SSO credential or minted token is
ever logged (structlog events carry host / port / mode only).

### Operator staging

Register the Supervisor as an ordinary k8s target (`product: k8s`,
`host:` the reachable Supervisor address, `port:` the kube-API port,
default 6443) and stage its `secret_ref` with **`username` + `password`**
fields (vSphere SSO) instead of a `kubeconfig` field. Pin the Supervisor
CA via the target's `tls_ca_pin` (recommended) or set `verify_tls=false`
for a lab. When the Supervisor is reached through a NAT alias whose
address is **not** in the cert's SAN, set `tls_server_name` to the address
the cert SANs (the internal VIP) so both the login and API legs verify the
cert against it with hostname checking on. **Smallest rights:** the SSO
super-admin works but the
recommended long-term credential is a scoped read-only vSphere SSO user
granted a read-only vSphere-Namespace role; the connector is
credential-agnostic and uses whatever SSO pair is staged. Sibling
issue #2902 (operator-CLI login-token longevity) is a different surface
(Keycloak OIDC) and shares no implementation with this WCP token dance.

## Passive-only kubeconfig schema (F03, #265)

A static kubeconfig is read from a per-target credential secret (Vault
KV-v2 / GSM). Target creation is tenant-admin gated, so the kubeconfig is
**tenant-controlled** — but a tenant's right to manage its own credential
must not translate into code execution or arbitrary file reads inside the
shared backplane process. `kubernetes_asyncio`'s kubeconfig loader
honours the full client-side feature set, three parts of which reach an
out-of-band sink the moment the document is loaded:

- an **`exec` credential provider** spawns a *subprocess* with the
  configured command/args (`KubeConfigLoader.load_from_exec_plugin`);
- a legacy **`auth-provider`** block (`gcp` / `oidc` / vendor plugins)
  performs a *network token fetch/refresh* (`load_gcp_token` /
  `_load_oid_token`);
- a **file-path reference** — cluster `certificate-authority`, user
  `client-certificate` / `client-key` / `tokenFile` — makes the loader
  *read that local path* off the backplane's own filesystem (`FileOrData`
  falls back to the `<key>` file whenever the inline `<key>-data` sibling
  is absent).

`connectors/kubernetes/kubeconfig_schema.py` (`enforce_passive_kubeconfig`)
enforces a minimal server-side schema **before** the parsed mapping can
reach that loader. It:

- **rejects** the three sink classes above with a specific, fail-closed
  `UnsupportedKubeconfigError` (a `ValueError` subclass, so it flows
  through the loaders' documented `ValueError` contract and the
  dispatcher's catch-all → `connector_error`). The message names only the
  offending section/field — never a credential value, endpoint, or
  certificate — so it is safe to log;
- **explicitly validates** the cluster `server` endpoint (must be an
  http(s) URL with a host), `proxy-url` (http/https/socks5 URL with a
  host), `insecure-skip-tls-verify` (boolean), `tls-server-name`, and the
  inline `certificate-authority-data`;
- **rebuilds a fresh mapping** from only the accepted fields — the
  untrusted input mapping is never returned or handed to the library.
  Only inline authentication survives: a bearer `token`, HTTP-basic
  `username`/`password`, and inline `client-certificate-data` /
  `client-key-data` / cluster `certificate-authority-data`.

The check runs at two points:

- **At the Vault/GSM read**, in both production loaders
  (`load_kubernetes_credential`, the default, and the legacy-injectable
  `load_kubeconfig_from_vault`), right after `parse_kubeconfig_yaml`. A bad
  secret fails at credential load. `parse_kubeconfig_yaml` itself stays a
  pure parse.
- **At every load into the library.** Two helpers in the same module are
  the only code in `backend/src` that hands a kubeconfig mapping to
  `kubernetes_asyncio`: `load_passive_kubeconfig(config, configuration)`
  (wraps `load_kube_config_from_dict`) and `new_passive_api_client(config)`
  (wraps `new_client_from_config_dict`). Each runs
  `enforce_passive_kubeconfig` first and loads only the rebuilt mapping.
  The connector's read client and exec client (static kubeconfig) and the
  vSphere Supervisor path (`build_wcp_api_configuration`) all use them. So
  the `kube_config` in a `/wcp/login` answer, which comes from the
  Supervisor and not from a tenant secret, passes the same check and fails
  with the same `UnsupportedKubeconfigError`. A normal Supervisor answer
  holds only a server, a CA (or the skip flag) and a token, so it passes;
  the mapping MEHO builds when the answer has no `kube_config` passes too.

The guard test `tests/cross/test_k8s_kubeconfig_loader_one_place.py` scans
`backend/src` and fails when any other code calls or imports a
`kubernetes_asyncio` kubeconfig loader. Tests that stub the library patch
`kubernetes_asyncio.config.<loader>`, which the helpers call through the
module, so the check still runs in those tests.

No executable-provider facility is retained: `exec` is rejected
unconditionally, with no parameter or elevation re-enabling it. A
deployment that genuinely needs exec-plugin credentials would run that
behind a separate platform-admin-managed, isolated facility (out of scope
here). This mirrors the Kubernetes upstream warning that untrusted
kubeconfig can cause code execution or file exposure
([kubeconfig guidance](https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/)).

## Where the client connects (`_kubeconfig_dialing_target`, `_dial_check.py`)

- **Static kubeconfig.** When the target has a `host`,
  `_kubeconfig_dialing_target` (`connector.py`) rewrites a copy of the
  active cluster before the client is built: `server` becomes
  `https://{host}:{port}` (port default 6443), `tls-server-name` becomes
  the target's `tls_server_name` when set, and `insecure-skip-tls-verify`
  becomes `not verify_tls`. The embedded CA stays. A target with no
  `host` keeps the kubeconfig's own `server`. The REST and the exec
  client both use this rewrite.
- **Address check.** `check_api_client_dials` (`_dial_check.py`) puts the
  shared connect-time address check (`_shared/dial_guard.py`) on both
  clients. It checks the API server when the client is built, and every
  host right before a new connection: the API server, a redirect host,
  and a proxy host. Through a proxy, MEHO sends only TLS requests; a
  plain HTTP request through a proxy is refused.

## The reachability check and TLS (`probe()`, `_probe_tls`)

`probe()` sends one `GET /readyz` (then `/healthz` on a 404) with no
token and no client certificate. A 401 counts as reachable.

- **A target with a pinned CA** (`tls_ca_pin`): the probe checks the
  server's certificate against that CA, by the same rule as the Supervisor
  login (`_wcp_tls` in `wcp.py`). It checks the host name against
  `tls_server_name`, else the target's host, and sends that name as SNI.
  A certificate that does not match makes the target read as not
  reachable.
- **A target without a pinned CA**: the probe does not check the
  certificate (`verify=False`). It runs before any kubeconfig is loaded,
  so the cluster's own CA, often a private one, is not known yet. The
  operation calls check the certificate with the kubeconfig's CA.

## Probe ↔ dispatch convergence on the route operator (G0.16-T4 #1306)

The `Connector.fingerprint(target, operator=None)` ABC signature takes
an optional `operator` parameter. This connector's fingerprint reads the
per-target credentials under the **same identity** the dispatch path
uses:

- **REST probe route** (`POST /api/v1/targets/{name}/probe`) — the
  `require_operator` dependency lifts the chassis-validated operator
  and the handler forwards it via
  `cls().fingerprint(target, operator=operator)`.
- **UI re-probe route** (`POST /ui/connectors/{name}/probe`) —
  `resolve_operator_or_403` lifts an operator gated on
  `TENANT_ADMIN`, and the handler forwards it identically.
- **Dispatch path** (`POST /api/v1/operations/call`) — the dispatcher
  passes the operator to the connector's credential loader.

The fallback `operator=None` synthesises a system operator (whose
non-empty placeholder JWT fails closed at the live Vault round-trip)
for callers that have no real operator in scope (the readiness probe
worker, the K8s topology refresh service). This preserves the
locked Option A decision's system-call carve-out — *system-initiated
calls cannot perform an operator-context Vault read*. So probe and
dispatch both pass the same real operator through the same loader.

A fingerprint that cannot reach the API server returns `reachable=False`
with a `reason`, like the other connector kinds (see
`docs/codebase/targets.md`, "Why a probe failed"). It covers the address
rule's errors, aiohttp and socket errors (a certificate MEHO does not trust
is `tls_failed`), an error answer of the API (`ApiException`; 401 is
`auth_failed`, 403 is `access_denied`), and a failed vSphere Supervisor
login (`WcpLoginError`; an answer 401 or 403 of `/wcp/login` is
`auth_failed`). A credential MEHO cannot read still raises. Such a failed
probe is stored only with the switch `TARGETS_PROBE_REASON` on; with it off
the probe answers the error of v0.49.0 and stores nothing (see
`docs/codebase/targets.md`, "The answer with the switch off").

## Module layout: where an op lives

This page does not list the ops. Get the list from `list_operation_groups`
and `search_operations` (connector `k8s-1.x`).

- **One feature, one module.** Each `ops_<feature>.py` module holds the
  rows of its ops (`KubernetesOp`: id, schemas, risk level, group,
  guidance) and exports them as `OPS`, a tuple. The module also holds the
  helpers and the handler code of the feature. Examples: `ops_core.py`,
  `ops_job.py`, `ops_secret_list.py`. A row can live in a small module of
  its own when the feature module is at the size cap (`ops_logs_meta.py`
  for `k8s.logs`, `ops_write_meta.py` for the write ops).
- **`ops.py` collects the modules.** `collect_ops` walks the package with
  `pkgutil`, imports every `ops_*` module, reads its `OPS` and sorts the
  rows by op id into `KUBERNETES_OPS`. A module without `OPS` is a helper.
  Two rows with one op id, or a row that is not a `KubernetesOp`, fail at
  import. `ops.py` keeps no list of ops or modules.
- **The handler** is a method on `KubernetesConnector` (`connector.py`),
  named by the row's `handler_attr`. Most methods only call the
  handler function in the feature module.
- **Group texts** stay hand-written in `_WHEN_TO_USE_BY_GROUP`
  (`connector.py`), one entry per group. A new op in an existing group
  changes nothing there. A new group adds its own entry.
- **Tests check rules, not copies.** `test_connectors_k8s_ops_collect.py`
  fails when a module holds rows that are not collected (for example rows
  that are not exported as `OPS`). The end-to-end test
  (`tests/integration/test_connectors_k8s_e2e.py`) checks that every row
  of `KUBERNETES_OPS` is registered with its group, risk level and
  approval flag. A feature's own test may pin its own ops.

To add an op: add a row to the `OPS` of its feature module (or a new
`ops_<feature>.py` with `OPS`), add the handler method on
`KubernetesConnector`, and add a test for the feature.

The multi-step read `k8s.migration.inventory` (group `migration`, `safe`)
collects the cluster's nodes and workloads in the common migration inventory
shape. It lives in `connectors/inventory/source_k8s.py`; see
`connectors-inventory.md`.

### `k8s.exec` -- websocket command-and-capture (`ops_exec.py`)

`k8s.exec` is the one op that cannot ride the cached read `ApiClient`.
Pod exec is an HTTP `Upgrade` to a websocket carrying the multiplexed
`v4.channel.k8s.io` sub-protocol, which `kubernetes_asyncio` only speaks
through its `kubernetes_asyncio.stream.WsApiClient` subclass. The
connector therefore keeps a **parallel** per-target cache
(`KubernetesConnector._ws_api_clients`, keyed on the target's
`(tenant_id, id)` and secret reference exactly like `_api_clients`), built lazily from the
same operator-identity kubeconfig via `_get_ws_api_client` and closed
alongside the read clients in `aclose` (no open sockets left behind).

The library's `WsApiClient.request` with `_preload_content=True` (the
default) concatenates stdout + stderr into one blob *and discards the
status frame* -- so the exit code is lost and the two streams cannot
be told apart. To meet the op's contract the handler passes
`_preload_content=False`, which returns the raw aiohttp websocket
context manager; it then `async with`-es the socket, demuxes the leading
channel byte itself (1 = stdout, 2 = stderr, 3 = error/status), and
parses the exit code from the channel-3 frame via
`WsApiClient.parse_error_data` (`status == "Success"` -> 0; otherwise the
code in `details.causes[0].message`).

A bounded `timeout_seconds` (default 30, capped 300) wraps the drain in
`asyncio.wait_for`. On expiry the socket is closed explicitly and partial
output is returned with `timed_out=true` and `exit_code=null`. The
partial-output guarantee is why the demux writes into a caller-owned
`_ExecCapture` accumulator rather than returning a tuple: a `wait_for`
cancellation discards a coroutine's return value but not the bytes
already written to the shared accumulator.

Each stream is capped at 1 MiB independently and front-truncated when
oversize (`*_truncated_byte_count` recorded), reusing the never-log
posture of `k8s.logs` -- the audit row hashes only the request params,
never the captured bytes. Pod / container resolution reuses
`resolve_pod_and_container` from `ops_logs`.

Interactive exec (`kubectl exec -it` -- a live PTY/shell) is
**deliberately out of scope**: the dispatcher returns a single
`OperationResult` with no incremental stdin/stdout envelope, the same
deferral `k8s.logs -f` took. `stdin` and `tty` are pinned `False` on the
wire and no code path flips them; both land once the MCP `tools/call`
envelope grows a streaming shape.

G3.2-T6 (CLI alias verbs + k3d E2E acceptance + operator-facing
onboarding doc) layers operator ergonomics on top of this surface
without adding new ops. The CLI verbs in
[`cli/internal/cmd/k8s/`](../../cli/internal/cmd/k8s/) pre-bake
`connector_id="k8s-1.x"` on the existing
`POST /api/v1/operations/call` route; the E2E harness in
[`backend/tests/integration/test_connectors_k8s_e2e.py`](../../backend/tests/integration/test_connectors_k8s_e2e.py)
proves dispatcher -> handler -> k3s round-trips through the
`search_operations` + `call_operation` meta-tools for every registered
op; the onboarding recipe in
[`docs/cross-repo/kubernetes-onboarding.md`](../cross-repo/kubernetes-onboarding.md)
is the operator cookbook for migrating off `kubectl-vcf.sh`.

### Write op surface (G3.14-T1, #1403)

The single-call write ops live in `ops_write.py` (the scale, restart,
namespace, annotate, label and cordon handlers + the annotate/label kind
dispatch table), `ops_write_dangerous.py` (dangerous-class handlers + the
delete dispatch table), and `ops_write_meta.py` (the JSON-Schema parameter shapes +
`KubernetesOp` registration rows for the write ops above, split out so each
handler file stays under the 600-line code-quality cap and the
operator-facing surface reads in one place). The two Secret change ops
(`k8s.secret.update` / `k8s.secret.delete`) keep their handlers, schemas
and rows together in `ops_secret_write.py`, with their previews in
`ops_secret_write_preview.py`. Handlers are bound-method
shims on `KubernetesConnector` forwarding to module-level functions --
the same pattern `ops_workload.py` / `ops_logs.py` use. Every op is
`safety_level` caution|dangerous (`k8s.secret.delete`: destructive) and
`requires_approval=True`.

| op_id                  | safety    | k8s call                                                          |
| ---------------------- | --------- | ---------------------------------------------------------------- |
| `k8s.scale`            | dangerous | `AppsV1Api.patch_namespaced_deployment_scale` -- before/after replicas in result. |
| `k8s.rollout.restart`  | dangerous | Stamp `kubectl.kubernetes.io/restartedAt` on the pod template (kubectl parity). |
| `k8s.namespace.create` | caution   | `CoreV1Api.create_namespace` -- create-or-ignore-409 (idempotent). |
| `k8s.annotate`         | dangerous | Strategic-merge patch of `metadata.annotations` over a kind table (deployment/pod/service/namespace/node); null value removes a key. |
| `k8s.label`            | dangerous | Same as annotate over `metadata.labels`; relabeling a Service-selected workload can re-route traffic. |
| `k8s.cordon`           | dangerous | `CoreV1Api.patch_node(spec.unschedulable)`; `uncordon=true` reverses. Eviction-free. |
| `k8s.apply`            | dangerous | Server-side apply over `DynamicClient.server_side_apply` (`field_manager="meho"`), GVK resolved per manifest doc from discovery. `dry_run="server"` -> API `?dryRun=All` (mutates nothing, returns the would-be object). `force_conflicts=true` takes over fields another tool owns. |
| `k8s.delete`           | dangerous | Kind dispatch **scoped to pod/job/replicaset in v1** (namespace/PVC/PV rejected); explicit `propagation_policy` / `grace_period_seconds`. |
| `k8s.secret.create`    | dangerous | `CoreV1Api.create_namespaced_secret`; values written but never echoed (response is key-names only). Values may be inline (`string_data` / `data`) or ref-sourced (`string_data_secret_ref` / `data_secret_ref`, resolved server-side through the credential-backend seam). Optional `labels` / `annotations` maps go on the Secret's metadata. |
| `k8s.job.create`       | dangerous | `BatchV1Api.create_namespaced_job` from a spec body; response is identity only. |
| `k8s.cronjob.list`     | safe      | `BatchV1Api.list_namespaced_cron_job` (or `list_cron_job_for_all_namespaces`): name, namespace, schedule, suspended, last schedule time (`ops_cronjob_list.py`). |
| `k8s.cronjob.run`      | dangerous | `BatchV1Api.read_namespaced_cron_job`, then `BatchV1Api.create_namespaced_job`: one Job from the CronJob's job template, now (`ops_cronjob.py`). |
| `k8s.secret.update`    | dangerous | `CoreV1Api.patch_namespaced_secret` (mode `patch`, keeps other keys) or `read_namespaced_secret` + `replace_namespaced_secret` (mode `replace`, keeps only the given keys). Same value inputs as `k8s.secret.create`; response is key names only. `ops_secret_write.py`. |
| `k8s.secret.delete`    | **destructive** | `CoreV1Api.delete_namespaced_secret`. Preview first, then call with the `preview_hash`; a second person must approve; an agent cannot run it. `ops_secret_write.py`. |
| `k8s.finalizer.remove` | **destructive** | `ApiClient.call_api` JSON Patch: tests the finalizer list, then writes it without the named finalizer, on one object that already has a deletion time. Preview first, then call with the `preview_hash`; a second person must approve; an agent cannot run it. `ops_finalizer.py`. |

**`k8s.cronjob.run` (`ops_cronjob.py`).** Starts a CronJob's job without
waiting for its schedule, the way `kubectl create job <name>
--from=cronjob/<cronjob>` does. The Job gets the annotation
`cronjob.kubernetes.io/instantiate: manual`, the job template's labels and
annotations, one owner reference to the CronJob (`controller: true`,
`blockOwnerDeletion` unset because that needs a right on
`cronjobs/finalizers`) and a copy of `spec.jobTemplate.spec`. Without
`job_name` the Job uses `generateName: <cronjob>-manual-` and the result
carries the name the API server chose. A missing CronJob raises
`WorkloadNotFoundError` before anything is created; a suspended CronJob
still runs. The params and the result hold only names, so the op is not
pinned `credential_write`. Its approval preview (`ops_write_preview.py`)
reads the CronJob and shows the schedule, `suspend`, `concurrencyPolicy`,
the names of its Jobs that still run and the job template spec
(`job_spec`). The spec is shown the same way as in the `k8s.job.create`
preview below.

**`k8s.job.create` and `k8s.cronjob.run` approval previews (#5259).** The
approver sees the Job spec as it will run, so they can judge what the pods
do and with which rights: `command`, `args`, image, pod and container
`securityContext`, `hostPID` / `hostNetwork` / `hostIPC`, node choice
(`nodeName`, `nodeSelector`, `tolerations`, `affinity`), service account,
`volumes` and `volumeMounts`. `ops_write_preview.py` hides every inline
`env` value and every probe `httpHeaders` value; the name stays, and
`valueFrom` / `envFrom` references stay. A container's `command` and
`args` are read as one command line, the way Kubernetes runs them. The
words stay, but these values are hidden: the value of a `NAME=VALUE` or
`--name=value` whose name holds a secret word (`PGPASSWORD=...`,
`AWS_SECRET_ACCESS_KEY=...`, `--password=...`, any length), the argument
after a secret flag (`--password x`, `--token x`, `-p x`; also when the
flag ends `command` and the value starts `args`), the password in
`user:password` after `-u` or `--user`, the password in a URL that carries
a user and password, and tokens with a known vendor prefix (`ghp_...`).
How far such a value runs depends on who reads the list item. A list item
is one argument of the program, no shell splits it: the value is the rest
of the item, spaces, quotes and shell operators included, so
`PGPASSWORD=x;tail` and `"PGPASSWORD=x"suffix` are hidden whole. Only the
item right after `-c`, or after a short option group that holds `c`
(`-ec`, `-lc`), is a shell command string (`sh -c "..."`, `bash -lc
"..."`): there the value is one shell word, quotes and backslash escapes
included, and an unquoted shell operator (`;` `&` `|` `<` `>` `(` `)`)
ends it, so `sh -ec "PGPASSWORD=x;id"` keeps `id` and the commands after
a secret stay visible. An option group without `c` (`sh -e`) does not
start a shell string: the next item is a direct argument.
The command-line hider lives in `redaction/command_line.py`; the
`linux.script.run` preview uses it too, for the script text.
The Job previews run the pass in a worker thread, so the backend keeps
answering other requests.
Then the same two-step redaction as the generic params echo
runs over the spec: it hides secret-shaped text anywhere (JWTs, bearer
tokens) and the value of a field with a secret-shaped name (a `secret`
volume, `imagePullSecrets`). A secret on a command line with no known
shape (for example `mytool hunter2`) is shown to the approver.

**Secret redaction reuses the shipped `credential_write` op-class
(#1401), not a new mechanism.** `k8s.secret.create` was already a
`credential_write` (today declared in `kubernetes/op_classes.py`); G3.14-T1 adds
`k8s.job.create` (a Job pod-template's inline `env` can carry secret
material in `params`). `classify_op` returns `credential_write`, so
`redact_payload` collapses the broadcast event to aggregate-only
`{op_class, result_status}` -- the secret never reaches the SSE stream or
a Slack mirror. The handlers also return value-free summaries, so the
`OperationResult` itself carries no secret.

**`k8s.secret.create` ref-valued params (#2860).** Redaction keeps a
secret off audit/broadcast once it is *in* `params`. An inline value
still passes through the caller's context (the model API) before MEHO
sees it. So `k8s.secret.create` also accepts ref-valued siblings that are
resolved **server-side, mid-dispatch**, so a Vault/GSM-resident value
materialises into the Secret without the value ever entering the caller's
context (the same pattern as keycloak's `password_secret_ref`, #2401):

- `string_data_secret_ref` / `data_secret_ref` -- a
  `{secret-key: "<scheme>:<vault-or-gsm-path>#<field>"}` map. Each ref is
  read under the operator's identity via
  [`load_vault_secret_data`](../../backend/src/meho_backplane/connectors/_shared/vault_creds.py)
  (the same credential-backend seam the kubeconfig loader rides -- no new
  connector dependency), and the resolved key/value is merged into
  `string_data` (plaintext) / `data` (base64) respectively.
- `string_data_secret_mount` / `data_secret_mount` -- the Vault KV-v2
  mount for the corresponding ref map (default `secret`; backends without
  a mount concept, e.g. GSM, ignore it).
- The `anyOf` widens so a call may supply inline maps, ref maps, or both
  (merged into one Secret; refs win a key collision). Multi-key Secrets
  (the ArgoCD spoke token + CA case) work natively -- one ref per key.
- The optional `#<field>` fragment on a ref names which field of the
  resolved payload to use (default: the Secret key). It is split off in
  the connector *before* the seam read -- a Vault KV-v2 path cannot carry
  a `#` (hvac would 404), so the caller owns fragment->field selection
  uniformly across the `vault:` and `gsm:` schemes. Backend-agnostic for
  free: the seam dispatches on scheme, so a `gsm:` ref resolves on a GSM
  deployment with no extra connector code.

The redaction above is unchanged and still applies: the op stays declared
`credential_write` in `kubernetes/op_classes.py`, and only the *ref* (never a value) is ever in
`params`, so the audit row hashes a path and the broadcast stays
aggregate-only. A resolved payload missing the requested field raises
`KubernetesSecretRefError` (never a bare `KeyError`, never echoing a
value).

**`k8s.secret.create` labels and annotations (#3680).** Some tools find a
Secret by its label. ArgoCD, for example, reads repository credentials
from Secrets labelled `argocd.argoproj.io/secret-type: repository`. So
`k8s.secret.create` takes two optional string maps:

- `labels` -- set as the new Secret's `metadata.labels`.
- `annotations` -- set as the new Secret's `metadata.annotations`.

With them, one call (and one approval) creates such a Secret, also when
its value comes from a `*_secret_ref`. Labels and annotations are not
secret: the approval preview shows all of them. Any other unknown key is
rejected (`additionalProperties: false`). `k8s.secret.update` keeps the
labels and annotations of an existing Secret as they are.

**`k8s.apply` manifest form.** One text, with the documents split by
`---`. Each document is a mapping with a `metadata` mapping, and its
`apiVersion`, `kind` and `metadata.name` are texts that are not empty.
Before the call waits for approval, a check (`_apply_park_check` in
`ops_write_preview.py`) runs `_parse_manifest` (in `_apply_manifest.py`),
the same function the run uses, on the text only. Any other form is
refused at once: nothing waits, no approval request is made and nothing
goes to the cluster. Examples are a JSON array, a YAML list of documents,
a document without `kind`, `apiVersion` or `metadata.name`, a `metadata`
that is plain text, a `kind` or `metadata.name` that is not a text, a
text with no documents, and text that is not valid YAML. A
`metadata.name` that YAML reads as a number, a date or true or false (for
example `2026-11-26` or `2024` without quotes) is refused, and the refusal
says to put the name in quotes. Before the wait, a document is refused
as a list object when its `apiVersion` is `v1` and its `kind` is `List`,
or when its top-level `items` field is a list. Any other document passes
this check to the wait.

A manifest that is not valid YAML or JSON is refused before the wait with
"document N is not valid YAML or JSON (KIND, line L, column C)". L and C
are the line and the column where the YAML reader stopped, counted from
the start of the whole text. KIND is one fixed phrase that MEHO picks by
the class of the error:

- "a token YAML refuses" (a scanner error, for example a tab before a key);
- "a structure YAML refuses" (a parser error, for example a flow mapping
  that is not closed);
- "an alias or anchor YAML refuses" (a composer error, for example an
  alias that is not defined);
- "a tag or value YAML cannot build" (a constructor error, for example an
  unknown tag);
- "a value YAML cannot build" (any other error, for example a date that
  is not in the calendar, or a `!!bool` tag with a text).

An error with no line and column gives "document N is not valid YAML or
JSON (KIND)". The refusal holds no text of the manifest and no text of the
YAML reader, and neither does the audit row or a log.

The refusal names the document by its number, counted from 1 (the first
document is document 1; an empty document between two `---` lines counts
too). Two refusals name no document: "the text has no documents", and
"the text has a character that YAML does not allow, for example a control
character". The second names no document because the YAML reader checks
the whole text for such a character (for example a vertical tab or a zero
byte) before it reads document 1. The refusal names the field that is
wrong, and shows the document's `apiVersion` and `kind` only when each
has the shape Kubernetes allows: a `kind` that is a DNS-1035 label of
at most 63 characters (any case), and an `apiVersion` that is a DNS-1035
version with an optional group that is a DNS-1123 subdomain of at most
253 characters. Any other value shows as `(not shown)`, in the refusal, the audit row and the logs. The refusal
shows no YAML error text and no other value of the manifest. It is at
most 256 characters. When it would be longer, the line and the column
are left out first, then a long `apiVersion` or `kind` gives way to
`(not shown)`, so the sentence about the form is never cut.
`preview_operation` gives the same refusal. The run's own parse error
uses the same numbers. When the cluster refuses one document of the text,
the documents before it stay applied.

All documents of one `k8s.apply` manifest text together are at most
3145728 characters (3 MiB, the default request size limit of the
Kubernetes API server) as JSON, with their YAML aliases and merge keys
written out. MEHO measures each document from its YAML structure before
YAML builds it (`_written_out_size` in `_apply_manifest.py`) and adds up
the sizes of the documents. Each part counts at least its length in the
JSON that the cluster client writes: a list or a mapping its two brackets
and the separator before each entry after the first, a key its own length
and the separator after it, a text its quotes and escapes, and null, a
yes/no value or a number its JSON text. A part that aliases name many
times is measured once and counted each time it is named. So the check
costs about as much as reading the text, also for a small text that
writes out very large. A text over the limit is refused with "document N
takes the manifest over 3145728 characters when its YAML aliases are
written out", where N is the document at which the sum goes over the
limit. A document with a list tagged other than `!!seq` or a mapping
tagged other than `!!map` is refused with "document N has a list or a
mapping with a tag other than !!seq or !!map". The check runs as the params check of `k8s.apply`
(`_apply_size_check` in
`ops_write_preview.py`): on every call and every preview, before the
policy gate, with `invalid_params`. So nothing waits, nothing is stored
and nothing goes to the cluster. `_parse_manifest` runs the same check
on each document before it builds it. It also keeps the documents of the
last text it parsed in the running task, so the preview, the check before
the wait and the approval card parse one manifest once. These callers only
read the documents. The run (`k8s_apply`) parses the text again and gets
its own documents.

**`k8s.apply` dry-run preview.** The op supports `dry_run="server"` (maps
to the API's `?dryRun=All`) so the would-be object is returned without
mutating -- the diff-preview an agent or reviewer runs before the real
apply. When the op waits for approval, the `k8s.apply` preview builder in
`operations/_preview.py` runs this dry-run and stores the result on the
approval row (see `approvals.md`). Next to the dry-run summary it stores
the manifest itself (`preview.manifest`, one dict per document) and a
`preview.subject` line such as `Deployment/prod/web` (#3877). Before the
manifest is stored, `apply_manifest_echo` in `ops_write_preview.py` hides
Secret `data` / `stringData` values (key names stay), every `env` value
(variable names stay), every `httpHeaders` value of a probe or lifecycle
hook (header names stay), the text of every `command` / `args` list (only
its size in bytes stays, as `{"hidden": true, "bytes": N}`) and the
last-applied annotation. All of this is done at any depth: a Secret nested
in a custom resource and a pod template's copy of the annotation are hidden
too. Hiding a value in an `env` or `httpHeaders` entry does not stop the
walk: the entry's other fields are checked as well. Then the shared
params redaction of the generic echo runs over the documents. It also
reads each `key: value` pair of a map entry with a text value as one
text, the way it reads that line in the manifest text, so a shape known
by the key and the value together (`Authorization: Basic ...`) is hidden.
The size limit comes last, after all redaction, because a redaction
marker can be longer than the value it replaces: the echo keeps at most
16 KB in total as stored, counting every entry. A document that does not
fit whole keeps only its identity; when not even that fits, one closing
entry counts the documents left out.

**`k8s.apply` dry run in the agent's own preview.** With the switch
`K8S_APPLY_PREVIEW_DRY_RUN` on (on by default), `preview_operation` for
`k8s.apply` asks the cluster too. With the switch off, the preview never
contacts the cluster. `ops_write_preview.py` registers the op with
`register_preview_target_read`, so `operations/_composite_preview.py`
gives the preview builder the target's connector. The builder then calls
`k8s_apply_agent_dry_run` in `ops_write_apply_dry_run.py`:

- It sends a server-side apply for every document, with the target's own
  cluster account (the same account as the real apply). Every request that
  can change something carries `dryRun=All`. The only other requests are
  `GET` reads of the cluster's API list (`/version`, `/api`, `/apis` and the
  group paths). No request carries the caller's token. Nothing is stored on
  the cluster.
- It does not stop at a refused document. Each entry of
  `preview.documents` has `document`, `kind`, `namespace`, `name` (hidden
  as on the approval request), `warnings`, and `change`. `document` is the
  place in the manifest, counted from 1; empty documents count too, as in
  the refusal of the manifest check. `change` is `create` (the API server
  answers 201 Created), `change` (200 OK), `refused` (the cluster decided
  against it: 400, 403, 404, 409, 422 or another 4xx answer; with `error`)
  or `not_checked` (the cluster did not decide: 401, 408, 429 or a 5xx
  answer, no answer, or a kind the cluster does not know; with `reason`).
- Each document of the manifest has exactly one entry, made for that
  document. A document whose name the preview cannot show safely is not
  sent and is `not_checked`.
- For a document that holds a value the echo of the manifest hides (Secret
  values, `env` and `httpHeaders` values, command lines, the last-applied
  annotation, or a value of a redaction setting), `warnings`, `error` and
  `reason` hold one fixed sentence in place of the cluster's text: "MEHO
  does not pass on the cluster's text for a document that holds hidden
  values."; other documents keep the cluster's text with secret-shaped text
  hidden.
- A refused object whose namespace is made by the same manifest gets a
  `note`: the dry run cannot see that namespace yet.
- `preview.not_checked` lists the documents that were not checked. Then
  `plan_shown` is false next to the `proposed_effect`, and `plan_note` says
  that the plan is not whole. The console and `meho operation preview`
  show the plan and the note.
- A list of more than 50 documents, or of more than 4 KB, is stored behind a
  result handle (`preview.documents.handle`); `result_query` reads every
  entry.
- `preview.manifest` and `preview.subject` are the same as on the approval
  request, with Secret values hidden. The object summary and what each
  container runs stay for a person only.

Only a caller with the role Operator or higher, whom the policy gate
(`decide_only`) does not refuse the apply, gets the dry run. Any other
caller gets `plan_shown: false` with a note that says why, and nothing is
sent. The dry run has 10 seconds (`TARGET_READ_TIMEOUT_SECONDS`). When the
cluster does not answer in time, the preview gives `plan_shown: false`, the
time-out note and the rest of its answer. When the cluster login fails,
`plan_note` says so in a plain sentence. Each preview that sends a dry run
writes one audit row of the class read (`operations/_preview_audit.py`),
in both audit modes, also on a time-out or a failed login. The preview
makes no approval request and no row of the apply. The apply itself waits
for approval, and its approval request is not changed. With the switch on,
the approval of an apply whose call carried a `preview_hash` builds the
preview again (`approval_resume_checks.preview_changed_since_request`), so
MEHO sends one more dry run to the cluster and waits up to 10 seconds for
it before the apply runs.

**The `k8s.apply` agent texts and the switch `K8S_APPLY_ONE_APPROVAL_HINT`.**
A call of `k8s.apply` with `dry_run="server"` waits for approval, like the
real call. With the switch on (`Settings.k8s_apply_one_approval_hint`, on
by default), `register_operations()` stores the op with the texts of
`with_apply_hint()` in `_apply_hint.py`:

- The summary line "Server-side apply one or more manifests in order, in one
  call; one approval covers the whole call." It shows in every
  `search_operations` answer.
- A `when_to_use` text, a `dry_run` hint and an `output_shape` text. The
  agent reads them in the `guidance` block of an exact-op
  `search_operations` call. That block is there only while
  `OPERATION_CONTRACT_GUIDANCE` is on too (off by default). So on a default
  install only the summary line reaches the agent.

It tells the agent:

- `preview_operation` asks nobody for approval. What the text says about the
  preview follows the switch `K8S_APPLY_PREVIEW_DRY_RUN` (on by default):
  - Off: the preview does not contact the cluster. It shows the manifest
    text that was sent, after the check of the parameter shape
    (`plan_shown` is false). It does not show what the apply will change on
    the cluster.
  - On: the preview sends a dry run to the cluster and shows for each
    document whether the apply creates it, changes it or is refused. A
    document with no decision of the cluster is marked `not_checked`; that is
    not a decision about the manifest. No text of `k8s.apply` then says that the preview does not contact the cluster.
- Send all manifests of one deploy in one `k8s.apply` call, as one manifest
  text with the documents split by `---`, in the order they must exist. The
  call applies them in that order.
- The approval request shows the result of a server dry run. A call with
  `dry_run='server'` waits for approval like the real call.

This operation is at risk level `dangerous`. It waits for a person on every
call, also when a platform admin has turned approval off for it.

An object in a namespace that the same call creates fails its dry run on the
approval request, because the namespace does not exist yet. The real apply
still works, because the namespace is applied first. The hint says this.
The risk level, the approval rule and the parameters are the same with the
switch on and off. With the switch off, the op keeps the texts written in
`ops_write_meta.py`, which say to run `dry_run='server'` and then
`dry_run='none'`.
`tests/test_k8s_write_hint_no_dry_run_first.py` reads the texts that
`register_operations()` stores with the switch on. It fails when the text of
any Kubernetes write operation tells the agent to call it with a dry run, or
to read a dry-run answer, before the real call.

**`k8s.apply` and `force_conflicts`.** Kubernetes records which tool owns
each field of an object. `k8s.apply` applies under the owner `meho`. When
an object was applied before by another tool (`kubectl apply`, Helm), a
change to a field that tool owns is a conflict (HTTP 409). A list such as a
NetworkPolicy's `spec.egress` is one field, so adding one entry to it
conflicts too. Two ways to handle it:

- **Default (`force_conflicts: false`).** The apply fails. The error names
  each other owner and its fields, and says that `force_conflicts: true`
  takes them over.
- **`force_conflicts: true`.** The apply sends the force switch and takes
  the conflicting fields over. Use it to change an object that another
  tool applied. It changes who owns those fields: a later server-side
  apply of the old file by that tool (`kubectl apply --server-side`) will
  then conflict with `meho`.

The approval request shows the switch. The dry-run of a forced apply first
asks the API server without force, then lists each field it takes over in
`preview.applied[].takes_over` (`{owner, field}` pairs), so the approver
sees which fields move from which owner. The real apply forces whatever
conflicts at that moment.

**`k8s.apply` API-server rejections (#3876).** `DynamicClient.request`
calls the API with `_preload_content=False`, and kubernetes_asyncio only
raises `ApiException` for a non-2xx answer when `_preload_content` is
true. So the library hands back a rejection (an admission webhook 403, a
422 invalid object, a 409 field conflict) as a normal response with a
`Status` failure body. `_apply_one` therefore calls `server_side_apply`
with `serialize=False`, checks the HTTP status itself, and raises
`ApplyRejectedError` (a `ConnectorUpstreamError`) for any non-2xx answer,
on the real apply and on the dry-run. The result is `error` with
`extras.http_status` and the API server's `message` in
`extras.upstream_message`. The approval preview shows the rejection
(`preview_unavailable` with the message in `preview_error`) instead of a
clean-looking summary with no `resourceVersion` and no `uid`. The preview
message is redacted before it is stored, like `extras.upstream_message`,
so a denial that quotes a credential does not put it into the approval
row.
`ApplyNotPersistedError` is now only raised for a 2xx real apply with no
`resourceVersion`. `k8s.apply` is the only op that uses `DynamicClient`.
The other ops use the generated API classes, which raise `ApiException`
on a non-2xx answer (`k8s.exec` opens a websocket; a refused upgrade
raises from aiohttp). The discovery reads that
`DynamicClient` makes before the apply go through the same unchecked
path, but a denied discovery read still ends in an error (usually
`ResourceNotFoundError`), not a false success.

**Error text of an `ApiException`.** `str()` of an `ApiException` puts
the whole `HTTP response headers` dump before the body, so the
256-character cap of `extras.exception_message` cut off the API server's
message, and the headers can hold a cookie or a token. The error builder
`result_connector_error` uses `kubernetes_api_error_text`
(`connectors/_shared/k8s_api_error.py`) instead: `HTTP <status> <reason>:
<message>`, where the message is the `message` of the JSON `Status` body,
else its `reason`, else the body text. The headers are never part of it.
For an answer with a status, the result also has `extras.http_status` and
the message in `extras.upstream_message`, like an httpx error. The
`k8s.ls` count row and the `k8s.apply` dry-run note use the same text,
and so does the reason of any preview builder that raises an
`ApiException` (`preview_failure_reason` in `operations/_preview.py`), which
a refused park shows as `the preview builder failed: ...`.

**`k8s.apply` API-server warnings (#3842).** The API server can accept
an apply and still send `Warning` response headers, for example when the
manifest uses a deprecated `apiVersion`. Each entry in `applied` has a
`warnings` list with the text of these headers for that document (an
empty list when there are none). This works on the real apply and on the
dry-run, so the approval preview shows the warnings too. The header form
is `299 - "text"`; several warnings can come as several header lines or
comma-separated in one line. A header in an unknown form is kept as it
is. Each text is redacted with the default policy before it is returned,
because an admission webhook can write any text into a warning. Other
write ops do not return warnings yet.

### Change or delete an existing Secret -- `k8s.secret.update` / `k8s.secret.delete`

`k8s.secret.create` only creates (a second create answers 409), and
`k8s.delete` accepts only pod / job / replicaset. A credential change
(a new token or password in a Secret a workload already reads) and the
removal of a Secret use the two ops in `ops_secret_write.py`, in the
`config` group, next to `k8s.secret.create`.

**`k8s.secret.update` (dangerous, `requires_approval=True`).**

- Takes `name`, `namespace`, `mode` and the same value inputs as
  `k8s.secret.create`: `string_data`, `data`, `string_data_secret_ref`,
  `data_secret_ref` and the two `*_secret_mount` fields. At least one value
  input is required. The ref maps are resolved through the same
  `_resolve_secret_refs` helper (its error message now names the calling
  op). The guidance tells the agent to prefer the `*_secret_ref` inputs, so
  the value never passes through the caller.
- It reads the Secret first. A missing Secret raises
  `KubernetesSecretNotFoundError` naming `k8s.secret.create`; an
  `immutable: true` Secret raises `KubernetesSecretImmutableError` ("delete
  it and create it again"). It never creates.
- `mode: patch` (default) sends only the given keys as a strategic merge
  patch (`patch_namespaced_secret` with a dict body), so every other key,
  the type, labels and annotations stay.
- `mode: replace` sends the read object back through
  `replace_namespaced_secret` with the new `data` / `stringData` maps. The
  type, labels, annotations and `resourceVersion` ride along, so the Secret
  ends with exactly the given keys, and a change by someone else between the
  read and the write makes the API server answer 409
  (`KubernetesSecretConflictError`, a `ConnectorUpstreamError`). Nothing is
  lost without notice.
- The op sends a secret, so the dispatcher withholds the message of a raised
  error from the result (#4854, `_vendor_text.py`). Each of the three error
  classes above also sets `remediation` to its own text (the Secret's name
  and what to do next, never a value). `result_connector_error` copies that
  attribute into `extras.remediation`, which the withholding keeps. So the
  caller, the audit row and the stored approval result still say "use
  `k8s.secret.create`", "delete it and create it again" or "nothing was
  written, run it again".
- Result: `{name, namespace, type, mode, data_keys, keys_set, keys_removed,
  updated}`. Key names only, never a value.
- The op is declared `credential_write` in `kubernetes/op_classes.py` like `k8s.secret.create`.
  While it waits for approval its params live in the approval hand-off
  store, not on the approval row, and the broadcast is aggregate-only.
- Its preview (`_secret_update_preview`) shows `name`, `namespace`, `mode`,
  the key names that are set, the `*_secret_ref` paths and mounts, the key
  names the Secret has now and, in `replace` mode, the key names that will
  be removed. It reads the Secret for the current key names, never a value.
  Without a connector it shows the params-derived part only.

**`k8s.secret.delete` (destructive, `requires_approval=True`).**

- Takes `name` and `namespace`. Result: `{name, namespace, deleted}`.
- Destructive means: the caller runs `preview_operation`, then
  `call_operation` with the returned `preview_hash`; a person's call waits
  until a second person approves; an agent's call is refused (see
  `approvals.md`).
- Its preview (`_secret_delete_preview`) reads the Secret and fills the
  `blast_radius` block: `object` is the Secret (namespace, name, type and
  key names); `children` lists what uses the Secret in the same namespace:
  Pods, and the pod templates of Deployments, StatefulSets, DaemonSets and
  CronJobs. A pod spec uses a Secret through a volume (also a projected
  volume), `env` with `secretKeyRef`, `envFrom` with `secretRef`, or
  `imagePullSecrets`, in containers and init containers
  (`secret_uses_in_pod_spec`). `irreversibility` is `permanent`: the values
  are gone and Kubernetes keeps no copy.
- A missing Secret makes the preview fail with a clear message, so the
  destructive gate refuses to park the call (`blast_radius_required`) and
  nothing waits for approval.

Tests: `tests/test_connectors_k8s_secret_write.py`.

### Free a stuck object -- `k8s.finalizer.remove`

A finalizer is a hold: Kubernetes keeps an object that has a deletion time
until every finalizer is gone. When the controller's clean-up can never
succeed, the object stays "being deleted". `k8s.finalizer.remove`
(`ops_finalizer.py`, destructive, `requires_approval=True`, group `config`)
removes exactly one named finalizer from exactly one named object, through
approval and the audit log.

- Takes `group` (empty for a core kind), `version`, `plural`, optional
  `namespace`, `name`, `finalizer`, and optional `expected_finalizers`.
  Result: `{group, version, plural, namespace, name, finalizer, removed,
  remaining_finalizers}`.
- It refuses, and writes nothing, when the object is missing, has no deletion
  time, does not have the named finalizer, or its finalizer list differs from
  the list on the approval card (or from `expected_finalizers`). A core `secrets` object is refused (the API answer
  carries the values); use `k8s.secret.delete`.
- The write is a JSON Patch (`application/json-patch+json`): a `test` step on
  the whole `/metadata/finalizers` list, then a `replace` without the named
  finalizer. If the list changes between the read and the write, the API
  server answers 422 and the op reports "changed while the call ran". Other
  finalizers stay. It goes through `ApiClient.call_api`, so one code path
  covers core kinds (`/api/...`) and custom resources (`/apis/...`).
- The preview builder runs the same read and checks, so a refusal fails the
  preview and nothing waits for approval. The `blast_radius.object` shows the
  kind, name, deletion time and finalizers, and the preview carries a warning
  that the controller's clean-up is skipped. `children` is empty and
  `irreversibility` is `permanent`.
- The preview hash covers the params only, so the handler checks the list
  itself. In the approved run it reads the card the approver saw
  (`approved_preview`) and refuses when the live list is different, so a
  change while the request waited never removes a finalizer. A card without
  a finalizer list is refused too. Outside an approved run, the optional
  `expected_finalizers` (the list the preview showed) does the same check.

Tests: `tests/test_connectors_k8s_finalizer_remove.py`.

### Governed guest-cluster kubeconfig read -- `k8s.secret.read_to_ref` (#3496)

The `ops_secret_read.py` op copies a value out of a Secret under audit,
policy and approval, so nobody needs `kubectl get secret … -o jsonpath`
by hand. The main case is
registering a **VKS guest cluster** as a second `product=k8s` target: the
shipped WCP SSO auth mode (#2905) reaches only the Supervisor, so a guest
cluster is registered from its Cluster-API-generated
`<cluster>-kubeconfig` Secret (the admin client-cert kubeconfig, stored
under the `value` data key) in the Supervisor namespace.

**No-transit shape.** The op does
**not** return the decoded kubeconfig to the caller. Borrowing the secret
broker's core invariant (`connectors/secret`, #1577), it reads the value
inside the backplane and writes it straight to a Vault `secret_ref`,
returning only `{secret_ref, field, registered_as, name, namespace,
data_key, value_fingerprint, length}`. So the kubeconfig never reaches the
`call_operation` result / the agent transcript at all -- not merely the
audit row. The op **is** the staging step of the round-trip below.

**Round-trip.** The destination path is derived with
`tenant_secret_ref(operator.tenant_id, register_as)`
(`connectors/vault/tenant_paths.py`) -- the same helper `POST
/api/v1/targets` uses to default an omitted `secret_ref` (#1723) -- and
the value is written under the `field` name the kubeconfig loader reads
(`kubeconfig` by default, see `load_kubeconfig_from_vault`). So the demo
flow is: `call_operation k8s.secret.read_to_ref … register_as=<guest>`
-> `meho targets create --name <guest> --product k8s --host <guest-VIP>
--port 6443` (secret_ref omitted; it defaults to the returned path) ->
`k8s.node.list` against the guest works.

**Governance.** Three layers: (1)
`safety_level="dangerous"` + `requires_approval=True` (the policy gate
parks an unapproved dispatch); (2) the op-id is declared `credential_read`
in `kubernetes/op_classes.py`, so `classify_op` returns
`credential_read` and audit + broadcast rows collapse to aggregate-only;
(3) the result is value-free **by construction** (only the ref + a
keyed fingerprint + byte length), so the connector-boundary `credential_read`
response scrub (#2467) and the defensive Tier-1 engine have no secret to
strip.

**Tenant scope, not duplicated.** The write rides the `vault.kv.put`
handler, which runs `enforce_tenant_scope`
(`connectors/vault/tenant_scope.py`) under the operator's own Vault
identity before any round-trip -- the same default-on guard the
`api/v1/targets.py` write-time `secret_ref` gate mirrors, enforced here
without re-implementing it (that gate raises `HTTPException` and is
FastAPI-coupled, so the connector-appropriate reuse is the shared guard
it wraps). The derived path is inside the operator's tenant subtree by
construction.

**Vault write check before approval (#3844).** The op is approval-gated
and its preview is hidden (it is a credential op), so on its own the
approver could not tell that Vault will refuse the write. The op
therefore registers a permission preflight
(`operations/_preview.py::_k8s_secret_read_to_ref_preflight`). At park
time it builds the same path the handler writes to
(`tenant_secret_ref(operator.tenant_id, register_as)` on the `secret`
mount) and runs the `vault.kv.put` capability check there
(`sys/capabilities-self`, capability names only, no secret value). It
uses `target=None`, like the handler's write, so the check uses the same
Vault role. If the identity lacks `create` + `update`, MEHO refuses the
park with `write_capability_denied` (#3542) and nobody approves a write
that would fail.

**Vault grant it needs (#3843).** The write path is fixed. It must stay
`tenants/<tenant_id>/<register_as>`: the tenant-scope guard refuses a
write outside the tenant subtree, and `targets create` without a
`secret_ref` reads this path. Of the per-tenant policies, only
`meho-tenant-admin` grants `create` + `update` there. The caller and the
approver both need it. The deploy steps are in
[`connector-vault-policy.md`](../cross-repo/connector-vault-policy.md)
§6.6.

**Supervisor case: no server rewrite (corpus-verified).** A VKS guest
kubeconfig's `clusters[].cluster.server` already points at the guest
cluster's own LoadBalancer API-server VIP and is used as-is, so **no**
server-address rewrite is performed -- the op stages the kubeconfig
verbatim (corpus:
`vsphere-supervisor-services-and-standalone-components.pdf`,
`VCFB1443LV-kubernetes-101-and-the-iaas-control-plane-on-vmware-cloud-fo.pdf`).

A missing `data_key`, or a value that is not valid base64 / UTF-8, raises
`KubernetesSecretDataError` naming the Secret + key (never the value);
the error surfaces through the dispatcher's `connector_error` envelope,
and nothing is written to Vault on failure.

### Check a Secret against its Vault copy -- `k8s.secret.compare_to_ref`

A Helm chart often reads a password from a Secret while the same password
is kept in Vault. After a change the operator must prove that both copies
match. `ops_secret_compare.py` answers that without showing the value.

- Params: `namespace`, `name`, `key` and the Vault copy
  `ref: {path, key, mount?}`.
- The Secret is read with the connector's normal Kubernetes access. Its
  value is base64-decoded, so it is compared with the plain text in Vault.
  A Vault value that is not a string (a number, `null`, a list) never
  matches the Secret.
- The Vault copy is read with the caller's own Vault login and tenant
  guard. Like `k8s.secret.read_to_ref`, it uses no Vault target
  (`target=None`), so the deployment's Vault and the default role apply.
  The read and the compare are the shared `read_kv_copy` /
  `compare_copies` of `vault.kv.compare` (`connectors/vault/kv_compare.py`).
- The two values are compared with `hmac.compare_digest` (constant time)
  and dropped.
- Answer: `{same, copies: [k8s copy, vault copy]}`. Each copy has
  `source`, its names, `key`, `found`, `matches_first`, `version` (the
  Secret's `resourceVersion` or the Vault version) and `reason`. Never a
  value or a hash.
- A copy that cannot be read answers `found: false` with `reason`
  `forbidden` (Kubernetes 403, Vault 403, or a Vault path outside the
  caller's tenant), `not_found` or `key_not_found`; the call does not
  fail. Other Kubernetes errors, a Vault login failure or an unreachable
  Vault fail the call.
- `safe`. The op id is declared `credential_read` in `kubernetes/op_classes.py`, so the
  flight recorder never stores the Secret body and the broadcast shows
  only the outcome.
- The `ref` input names the Vault secret MEHO reads, so it carries the
  schema mark `x-meho-secret-ref: true` (`operations/secret_ref.py`).
  Every call waits for a person: no standing grant, no agent rule and no
  run approval covers it, and the approval card reads nothing.

### Shared list-op request shape (`ops_listparams.py`)

Every namespaced list op on this connector
(`k8s.pod.list`, `k8s.deployment.list`, `k8s.workload.list`,
`k8s.job.list`, `k8s.cronjob.list`, `k8s.event.list`, `k8s.service.list`,
`k8s.ingress.list`, `k8s.configmap.list`, `k8s.secret.list`) shares
the same input-parameter shape via the building blocks in
[`ops_listparams.py`](../../backend/src/meho_backplane/connectors/kubernetes/ops_listparams.py):

- `namespace` XOR `all_namespaces` -- the `oneOf` clause
  (`NAMESPACE_XOR_ALL_NAMESPACES`) enforces exactly-one. The
  `all_namespaces=true` path routes through the
  `list_X_for_all_namespaces` variant; the per-namespace path uses
  the `_namespaced_` variant.
- `label_selector` -- forwarded server-side; same K8s selector syntax
  for every op.

Pod / deployment / workload / job list additionally use the full base via
`LIST_BASE_PROPERTIES`, which adds `field_selector` + `limit` +
`continue_token`. The operator passes `limit=N` plus optional
`continue_token=<cursor>` on each call; the response carries
`next_continue` whenever the server signals more pages. Tokens are
server-defined and expire after ~5-15 minutes; a stale token returns
410 ResourceExpired, and the handler propagates the API exception
verbatim so the caller can restart without the token.

The event / service / ingress / configmap / secret list ops deliberately
omit some knobs of the full base:

- `k8s.event.list` keeps `field_selector` + `limit` but omits
  `continue_token` -- the handler's client-side recency-sort +
  truncation contract supersedes server-side paging; the omission is
  documented in `K8S_EVENT_LIST_PAGINATION_HINT`.
- `k8s.service.list`, `k8s.ingress.list`, `k8s.configmap.list`,
  `k8s.secret.list` omit `field_selector` + `limit` + `continue_token` -- these resources
  are typically O(10) per namespace and the
  [G0.17-T1](https://github.com/evoila/meho/issues/1330) sweep
  deferred the paging widening as a mechanical follow-up.

`k8s.persistentvolumeclaim.list` takes only `namespace` XOR
`all_namespaces`: no `label_selector` and no paging.

See [`docs/codebase/api-shape-conventions.md`](api-shape-conventions.md)
§10 for the convention this shared shape anchors (intra-connector
list-op request-shape parity); the rule applies across connectors
once siblings adopt the pattern.

### Workload-op prefix resolution (`k8s.pod.info` / `k8s.deployment.info` / `k8s.job.info`)

All three `info` ops accept an exact name or a unique prefix within the
namespace. Resolution shape (`_resolve_from_items` in `ops_workload.py`,
reused by `resolve_job_name` in `ops_job.py`):

1. Exact match wins -- `foo-bar` resolves to the literal `foo-bar`
   pod even when `foo-bar-x` also exists.
2. Otherwise the prefix matches collect into a candidate list.
3. Zero candidates -> `WorkloadNotFoundError`.
4. Multiple candidates -> `AmbiguousPrefixError` with the sorted
   candidate list on `.candidates`. The dispatcher's
   `connector_error` envelope carries the exception class name and
   the args list, so the agent / CLI can render a "did-you-mean"
   hint without parsing the error string.

The resolver pages via `list_namespaced_pod` /
`list_namespaced_deployment` / `list_namespaced_job` without server-side pagination -- the
operator-facing namespaces are typically O(10..100) objects which
fits in one unpaginated response. Heavy-tenancy namespaces with
hundreds of workload objects are not the prefix-resolver's target
audience; the agent typically reaches them via the list path with
explicit pagination.

### Container status detail in `k8s.pod.info` (#4828)

Each entry of `container_statuses` and `init_container_statuses` is
built by `container_status_row()` in `ops_workload.py`:

| field | source | meaning |
| --- | --- | --- |
| `name`, `image`, `ready`, `restart_count` | top-level `V1ContainerStatus` | `image` is the image the pod asked for. |
| `image_id` | `imageID` | Digest of the image the container really runs (`repo@sha256:...`). Empty until the image is pulled. Compare it with the pinned digest after an upgrade. |
| `state`, `last_state` | populated branch of the `V1ContainerState` union | One word: `running`, `waiting` or `terminated`; `None` when absent. |
| `reason`, `message` | `state.waiting` or `state.terminated` | Why the container waits (`ImagePullBackOff`, `ErrImagePull`, `CrashLoopBackOff`, `CreateContainerConfigError`) or stopped (`OOMKilled`, `Error`), with the error text. `None` while running. |
| `exit_code` | `state.terminated.exitCode` | Set only when the current state is `terminated`. |
| `last_reason`, `last_exit_code` | `last_state` | Why the container stopped the last time. For a `CrashLoopBackOff` container this is the real cause (e.g. `OOMKilled` / 137). |

The reason fields matter because `k8s.event.list` is the only other
place the reason shows up, and Kubernetes drops events after one
hour by default. The container status keeps the reason for as long as
the pod exists. The change is additive: `state` and `last_state` keep
their one-word shape.

### Environment variable sources in `k8s.pod.info` and `k8s.deployment.info` (#4890)

A variable that takes its value from a Secret or a ConfigMap has no
literal value in the pod definition, so its `value` is `null`, the same
as an empty variable. So each `containers[].env` and `init_containers[].env` entry built by
`_env_var_row()` in `ops_workload.py` keeps `name` and `value`, and
adds `value_from` when the entry has a source:

| `value_from` key | source in the pod spec | fields shown |
| --- | --- | --- |
| `secret_key_ref` | `valueFrom.secretKeyRef` | `name` (the Secret), `key`, `optional` |
| `config_map_key_ref` | `valueFrom.configMapKeyRef` | `name` (the ConfigMap), `key`, `optional` |
| `field_ref` | `valueFrom.fieldRef` | `field_path` (for example `status.podIP`) |
| `resource_field_ref` | `valueFrom.resourceFieldRef` | `container_name`, `resource` (for example `limits.memory`) |
| `file_key_ref` | `valueFrom.fileKeyRef` | `volume_name`, `path`, `key`, `optional` |

A literal entry has no `value_from` key, so its shape is unchanged.

Each container also gets `env_from` (`_env_from_row()`): one row per
`envFrom` source with `kind` (`secret_ref` or `config_map_ref`), the
object `name`, `optional` and `prefix`. `envFrom` loads every key of
the object as a variable, so the row names the object only.

MEHO does not read the Secret or the ConfigMap for this. The ops still
make one `list_namespaced_pod` / `list_namespaced_deployment` call and
copy the names, keys and field paths already written in the pod
definition. No secret value can appear in the result. The main use is
a container waiting with `CreateContainerConfigError`: the status row
says the container cannot start, and `value_from` / `env_from` say
which Secret and key it asks for.

### Image pull secrets in `k8s.pod.info` and `k8s.deployment.info` (#3686)

Both ops return `image_pull_secrets`: the names of the Secrets in the pod
spec's `imagePullSecrets` (for a Deployment, from its pod template), in
spec order. The list is empty when the spec names none. It answers "is
the image pulled with the expected pull secret?" without `kubectl get -o
yaml`. `_image_pull_secret_names()` in `ops_workload.py` copies the names
only. MEHO does not read the Secrets, so no secret content can appear in
the result.

### Shared log read (`ops_logs_read.py`)

`k8s.logs.read` (group `logs`, risk level `safe`) takes the parameters
that every connector's log read shares (`connectors/log_read.py`):
`source`, `since`, `until`, `lines`, `filter`. It uses the pod lookup and
the window reader of `k8s.logs` (`logs_read_source.py`). `k8s.logs` keeps
its own parameters.

- `source` is `<namespace>/<pod>` or `<namespace>/<pod>/<container>`.
- Without `since`: the newest `lines` lines (default 200, at most 5000),
  no times. With `since` (a span like `15m`, or an RFC 3339 time) and
  optional `until`: the window is read with `since_time` / `until_time`,
  oldest first, each row with its time. Exact times go to the window
  reader as they are, with their nanoseconds.
- Without `since`, `truncated` is true only when an older line exists or
  the 1 MiB limit left lines out: the read asks for 256 lines more.
- `filter` is a plain text match, case counts. Without `since` it reads
  the newest 5000 lines and filters them.
- The answer: `rows` of `{time, line, line_truncated}`, `total`,
  `truncated`, `covered` and `continuation`. `covered` is the time span
  (`{from, to}`) of all lines the read looked at, also when none matches;
  it is `null` without times.
- In a window, `continuation` is the time to pass as `since` to read on:
  the `next_since_time` of `k8s.logs`, or the time of the first line that
  `lines` left out. A page ends only between two times, so nothing is
  repeated and nothing is skipped. When more lines than `lines` share one
  time, no page can be built and the read fails with an error.
- Secrets are hidden before the filter and the line limit run, see
  "Shared log read" in `docs/codebase/connectors-linux.md`. For a window,
  the 256 lines before it are read first (`read_before`). Kubernetes
  cannot read backwards, so the read starts five minutes before the
  window, then one day before it, then at the start of the log, and stops
  when it has enough lines or a `BEGIN` or `END` mark. One such read takes
  at most 64 MiB from the stream and keeps only the last 256 lines.
- A log line is never held whole in memory when it is over 1 MiB. Without
  `since`, a page ends behind such a line. When it is the newest line, the
  read fails with an error. In a window the error of `k8s.logs` names its
  time.
- No result handle is built here; the result reduction does it.

### Newest lines in `k8s.logs` are streamed

Without `since_time`, `k8s.logs` reads the log through the same streamed
call as the window read (`open_pod_log` in `ops_logs_window.py`), with the
query of `read_namespaced_pod_log` (`container`, `previous`, `tailLines`,
`sinceSeconds`). `collect_newest` holds only the last 1 MiB and two bytes
while the body comes in, so 5000 very long lines are never held at once.
It keeps the newest whole lines that fit in 1 MiB and reports
`truncated_byte_count` for the rest. A newest line that is larger than
1 MiB by itself cannot be returned: the call fails with
`NewestLogLineTooLargeError`, whose message holds no log text. A line
counts with its size after decoding (a byte that is not UTF-8 becomes the
3-byte replacement letter), so the answer stays under 1 MiB; the window
read counts the same way. The read stops once the cluster sent more than
32 MiB (`MAX_STREAM_BYTES`) and fails with `LogStreamTooLargeError`,
which asks for a smaller `tail` or `since`.

### Kubeconfig YAML is read with limits

`parse_kubeconfig_yaml` and the `/wcp/login` `kube_config` string are read
with `load_yaml_text` (`connectors/_shared/yaml_text.py`): text over 1 MiB
and YAML anchors or aliases are refused, and every error, also a value
YAML cannot convert such as `token: !!int ...`, names at most the line
number. The parser's own message is never used, since it can quote a token.

### Init container logs in `k8s.logs` (#3686)

`k8s.logs` passes `include_init_containers=True` to
`resolve_pod_and_container()` in `ops_logs.py`. So an init container
name (for example a `migrate` step) is a valid `container` value, and
the candidate list of `MultiContainerAmbiguityError` (no `container`
given) and `ContainerNotFoundError` (a wrong `container` name) shows the app
containers first, then the init containers. Auto-pick still looks only
at the app containers: a pod with one app container and some init
containers still resolves to the app container. `k8s.exec` uses the same
resolver with the default (`False`), so its valid set stays the app
containers.

### Job reads (`ops_job.py`)

`k8s.job.list` and `k8s.job.info` answer "did the Job finish, and did it
work?" for migration, backup and one-off batch Jobs. Both are safe reads
in the `workload` group over `BatchV1Api`.

- `state` is one word from the Job's conditions, in this order: `failed`
  when the `Failed` condition is true, `complete` when `Complete` is
  true, `suspended` when `Suspended` is true, else `running`. `failed`
  wins so a Job that failed after a partial success reads as failed.
- `pods_active` / `pods_succeeded` / `pods_failed` come from `status`;
  `completions` from `spec` (`null` = any one success completes the
  Job). `start_time` and `completion_time` are UTC ISO 8601 strings;
  `completion_time` is set only when the Job succeeded.
- `k8s.job.info` adds `conditions` (`type` / `status` / `reason` /
  `message` / `last_transition_time` -- a failed Job says
  `BackoffLimitExceeded` or `DeadlineExceeded` here), `backoff_limit`,
  `active_deadline_seconds`, the template `containers` (name + image),
  `pod_selector` and `pods`.
- `pod_selector` is the Job's own `spec.selector` rendered as a selector
  string (`label_selector_string`). The API server sets that field on
  every stored Job; when it is missing the Job-name label
  `batch.kubernetes.io/job-name=<name>` is the fallback, so `pods` is
  never silently empty.
- `pods` are found with one `CoreV1Api.list_namespaced_pod` call using
  that selector, projected through `pod_row` (the `k8s.pod.list` row
  shape), ordered newest first and cut at `JOB_INFO_MAX_PODS` (50).
  `pods_truncated: true` says the list was cut; `k8s.pod.list` with
  `label_selector=<pod_selector>` returns all of them.
- The op declares `llm_instructions.result_scalars` so the state and
  the counts stay inline if the JSONFlux reducer ever spills the pod
  list to a handle.

`k8s.cronjob.list` (`ops_cronjob_list.py`) lists CronJobs with the
same selectors and paging as `k8s.job.list`. A row has `name`,
`namespace`, `schedule`, `suspended` and `last_schedule_time`. Not
covered: `k8s.ls /<namespace>` does not count Jobs or CronJobs yet (`K8S_NAMESPACED_KIND_LISTERS` is unchanged).

### ConfigMap privacy split

`k8s.configmap.list` and `k8s.configmap.info` deliberately split the
read surface: the list op returns `keys` (the union of `data` +
`binary_data` keys) but **never** the values, so a routine "what's
configured here?" scan does not bulk-broadcast configmap content
through the SSE / audit feed. Operators wanting values call
`k8s.configmap.info` per configmap; the audit row records the
targeted read so a post-incident query can answer "who read which
configmap when?". v0.2 classifies `info` as `op_class=read`; G6.3 may
upgrade specific configmap-name patterns (managed-by
`secret-translator`, names matching `*-secret-config`) to
`sensitive-read`.

### Storage + custom-resource read tier (#2830, `ops_storage.py` / `ops_customresource.py`)

Six safe reads, so a storage sizing check and a custom-resource read
need no raw kubectl:

- **Storage** (`ops_storage.py`): `k8s.storageclass.list`,
  `k8s.persistentvolume.list`, `k8s.persistentvolumeclaim.list`. The two
  cluster-scoped list ops (StorageClass, PV) take no parameters (the
  `k8s.node.list` shape); PVC adopts the shared `namespace` XOR
  `all_namespaces` selector. `is_default` reads the GA
  `storageclass.kubernetes.io/is-default-class` annotation; PVC/PV
  capacity is the `storage` quantity plucked from `status.capacity` /
  `spec.capacity`; a PV's `claim_ref` renders as `namespace/name`.
- **Custom resources** (`ops_customresource.py`): `k8s.crd.list` is the
  discovery op (group / version / plural / scope / versions), and
  `k8s.cr.list` / `k8s.cr.info` read objects generically over
  `CustomObjectsApi` (namespaced call when a `namespace` is supplied,
  cluster call otherwise). CustomObjectsApi returns plain dicts, so the
  projection walks dict keys. Result size is bounded: the projection
  keeps metadata identifiers + `labels` and a JSON `spec_excerpt` capped
  at `CR_SPEC_EXCERPT_MAX_BYTES` (2048 B); over the cap, `spec_truncated`
  is `true` and the excerpt is a preview (not parseable JSON). The
  verbose `managedFields` metadata block is dropped.
- **Annotations, version and status on CR rows** (#3878): every
  `k8s.cr.list` row and the `k8s.cr.info` result also carry
  `resource_version`, `uid`, `annotations` and a `status_excerpt`. This
  lets a governed read confirm that an annotation-only change landed
  (for example a Cluster API pause annotation). `annotations` is an
  object column, so `result_query` cannot filter or sort on it. Return
  it with `select`, or read the raw rows by paging (`offset` /
  `limit`).
  - Each annotation value is cut at `CR_ANNOTATION_VALUE_MAX_BYTES`
    (256 B). `annotations_truncated` is `true` when any value was cut.
  - The `kubectl.kubernetes.io/last-applied-configuration` annotation
    is always left out. It is a copy of the whole last manifest, so it
    is large, and on a Secret it repeats every value.
  - On a `Secret`, every annotation value is the redacted placeholder
    (the same one `data` values get). The keys stay. Deploy tools can
    copy the whole manifest into an annotation, so no value is shown.
  - `status_excerpt` is the JSON `.status`, capped like `spec_excerpt`
    (2048 B), with its own `status_truncated` flag. It is `null` when
    the object has no `.status`.
- **Reading a large object.** `spec_excerpt` and `status_excerpt` are
  cut at 2048 B after the keys are sorted, so a long block hides the
  keys after it (a CronJob's `schedule` after `jobTemplate`, a node's
  `nodeInfo` after `images`). Two things make a cut safe:
  - When an excerpt is cut, the row also has `spec_omitted_keys` or
    `status_omitted_keys`: the top-level keys that are not whole in it.
    The key where the cut falls is in the list too.
  - Pass `fields` (up to 20 paths that start at `spec` or `status`, for
    example `spec.schedule` or `status.conditions`; a number picks a
    list item) to `k8s.cr.list` or `k8s.cr.info`. The row then has
    `fields`, a map from each path to its value, never cut. A path that
    is not in the object is in `fields_missing`, so a missing field does
    not look like a null one. The values come from the redacted object:
    a Secret's `data` is not readable this way, and HelmChart values
    stay placeholders. The helpers are in
    `ops_customresource_fields.py`.
- **Built-in kinds** (#3840): the same two ops read any kind no
  dedicated op covers. A built-in group with a name (for example
  `apiregistration.k8s.io` / `v1` / `apiservices`, or
  `admissionregistration.k8s.io` / `v1` /
  `validatingadmissionpolicies`) goes through `CustomObjectsApi` like a
  CRD. The core group has an empty name and a different root
  (`/api/v1`, not `/apis/...`), so `group: ""` is sent by
  `ops_core_objects.py` through the same `ApiClient.call_api` (same
  auth, TLS and wire span). The API server does not repeat `kind` /
  `apiVersion` on the items of a list of built-in objects, so
  `list_items` copies them from the list kind (`SecretList` ->
  `Secret`) before the row projection. That keeps the Secret
  redaction below working for list reads too.

### Access checks and admission webhooks (#3840, `ops_access.py` / `ops_admission.py`)

Three safe reads in the `access` group answer "why did this apply not
take effect?" without leaving MEHO:

- `k8s.auth.can_i` -- a `SelfSubjectAccessReview`. Takes `verb` and
  either a resource (`group`, `resource`, `subresource`, `name`,
  `namespace`, `version`) or a `non_resource_path`; the schema's
  `oneOf` allows exactly one of the two forms.
- `k8s.auth.rules` -- a `SelfSubjectRulesReview` for one `namespace`.
  `incomplete: true` means an authorizer could not list its rules, so
  confirm a single action with `k8s.auth.can_i`.
- `k8s.admission_webhook.list` -- one row per webhook of every
  validating and mutating webhook configuration.

Both reviews are HTTP `POST` calls, but the API server stores nothing,
so they are `safe`. They always check the identity in the target's
kubeconfig (the identity MEHO uses for that target), not the caller.

`k8s.ls /` lists `storageclasses` / `persistentvolumes` in its root
output (`K8S_CLUSTER_KINDS`), and the namespace walk counts
`persistentvolumeclaims`. Each has a storage op behind it. The op ids are
exactly
`k8s.storageclass.list` / `k8s.persistentvolume.list` /
`k8s.persistentvolumeclaim.list` so the `k8s.ls` singular-normalisation
map (`_PLURAL_TO_SINGULAR_KIND`, pre-wired) forwards
`k8s.ls /<ns>/persistentvolumeclaims` to the new op instead of the
`unknown_op` envelope.

### What a MEHO install runs -- `k8s.meho.release.info` (`ops_meho_release.py`)

The op shows what a MEHO install on a Kubernetes target runs today. It
changes nothing. It is the first step of a governed MEHO update: the update
must know what runs before it changes anything, and what to go back to.
Group `cluster`. Risk level `dangerous`, and it waits for approval: `host`
is an address the caller gives, so it carries `x-meho-caller-address: true`
and MEHO applies the floor for such an address
(`operations/caller_address.py`). The op still only reads.

| Parameter   | Meaning |
| ----------- | ------- |
| `namespace` | Required. The namespace of the install. |
| `release`   | Optional, default `meho`. The Helm release name: the value of the `app.kubernetes.io/instance` label the chart puts on every object, and the name of the `HelmChart` object. |
| `host`      | Optional. A host name or IP address, with an optional `:port`, of this MEHO install. MEHO calls `https://<host>/version` and `/ready` through the address-pinning transport, so the same address check as for a target applies. |

The result has one part for each source. Each part has a `state`:
`present`, `not present` or `unknown`.

| Part            | Source | Content |
| --------------- | ------ | ------- |
| `deployment`    | `AppsV1Api.list_namespaced_deployment` with `app.kubernetes.io/instance=<release>`; the one with a container named `backplane` | name, image, tag, digest, replicas. With a tag-only image the digest is the `imageID` of the `backplane` container of the running pods. |
| `helm_chart`    | `HelmChart` object `helm.cattle.io/v1` (RKE2 installs) named `<release>`: in the install namespace, else the cluster's chart whose `spec.targetNamespace` is the install namespace | `chart_namespace`, chart, chart version, `values_hash` (keyed HMAC-SHA256 of `valuesContent` and `set`, under the server key, so it cannot be computed again from guessed values). |
| `helm_releases` | `CoreV1Api.list_namespaced_secret`, labels `owner=helm,name=<release>` | revision, status, Secret name, `modified_at`; `incomplete` is true when the page cap (10 pages of 200) was reached. |
| `meho`          | only with `host` | `version`: the `/version` fields; `ready`: `ready`, `status`, `http_status`, `db_ahead`, and name and `ok` of each check. |

How it behaves:

- The Deployment is never read by name. The chart names it after the
  release (`meho.fullname` in `deploy/charts/meho/templates/_helpers.tpl`:
  `meho` for release `meho`, `demo-meho` for release `demo`, or
  `fullnameOverride`). The op lists the Deployments with the release's
  instance label and takes the one with a `backplane` container; the
  subcharts (Keycloak, PostgreSQL, ...) carry the same label but not that
  container. No match is `not present`. Two or more matches are `unknown`
  with the `candidates` names.
- The digest from the pods uses only the `backplane` container, never a
  sidecar, and only pods that run the same image as the Deployment (a pod
  of the previous rollout runs another tag and is skipped). When the pods
  run two builds of the same tag, `digest` stays null and `pod_digests`
  lists both. When the pods cannot be read, `digest` is null and
  `digest_error` says why.
- The `HelmChart` is looked up in the install namespace first. RKE2 can
  keep it in `kube-system` and install into another namespace through
  `spec.targetNamespace`; then the op lists the cluster's HelmCharts and
  takes the one named `<release>` that targets the install namespace.
  A list the target does not allow is `unknown`, not `not present`.
- A 404 is `not present`. Any other failed read (no right, server error,
  timeout, host not reachable or refused by the address check) is
  `unknown` with a short `error`, never `not present`. A 401 is raised, so
  the dispatcher can renew the login.
- `db_ahead` is true when `/ready` reports `db_ahead=true`: the database
  has a revision the running image does not know. The older image still
  starts and stays ready, so going back to the previous chart needs no
  database restore (`db/migrate.py`, `db/migrations.py`).
- Secrets: only the names and labels of the Helm release Secrets are read.
  Their `data` is never copied. The values text of the `HelmChart` is never
  returned, only the hash. A userinfo part in the chart URL is removed.
  The flight recorder masks Secret data, `HelmChart` values and `HelmChart`
  annotations (the last-applied annotation repeats the values) before it
  stores a trace (`redaction.py`, `_wire_span.py`), so the recorded API
  answers hold no values text either
  (`test_trace_capture_records_no_values_text_and_no_secret_data`).

### A node's disk and images -- `k8s.node.disk` / `k8s.node.images` (`ops_node_disk.py`)

Two read-only ops (group `inventory`, risk level `safe`). They answer
"has the node recovered, and is the big image still there?". Both take an
optional `node`. Without it they read every node, at most 50, and set
`incomplete` when more exist. A named node that does not exist gives an
empty `rows` and `node_state: "not present"`.

- `k8s.node.disk`: per node, the capacity, used, available bytes and the
  used percent of the node file system, the image store (`image_fs`) and, on
  newer kubelets, the container store (`container_fs`). The sizes come from
  the kubelet summary, read through the API server
  (`/api/v1/nodes/<node>/proxy/stats/summary`, needs the `nodes/proxy`
  right). The conditions `DiskPressure`, `MemoryPressure` and `PIDPressure`
  (status, reason, last change time) come from the node status. When the
  summary cannot be read, `summary.state` is `unknown` with a short error
  and the sizes are `null`. The conditions still show.
- `k8s.node.images`: per node, the images of the node status (`names`,
  `size_bytes`), biggest first, each with `used_by_running_pod`. The flag
  comes from the pods that run on the node (field selector
  `spec.nodeName`). A pod counts unless it is `Succeeded` or `Failed`. An
  image matches by name or by digest, also for init containers and debug
  (ephemeral) containers. `nodes[]` holds the totals: image count, total
  bytes, unused count and bytes. When the pods cannot be read, the flag and
  the unused totals are `null`, never `false`, and `nodes[].pods.state` says
  why. A byte total is `null` when one of its images has no size, so it
  never shows less disk use than there is.
- The kubelet lists at most 50 images in the node status by default. A node
  with 50 or more rows carries `list_may_be_cut: true`.
- A 401 is raised, so the dispatcher can renew the login. Long answers
  become a result handle like every list read.

Example question: "is the big image still on the node?" -- call
`k8s.node.images` with the node name, read the first row (the biggest), and
call `k8s.node.disk` for the free space.

### Read-side Secret redaction (#3501, `redaction.py`)

Response redaction is otherwise pattern-based (the Tier-1 named-pattern
engine + optional Presidio), which keys on **labelled** secret shapes in
string leaves. A Kubernetes `Secret`'s `data` map is the opposite shape:
arbitrary, operator-chosen keys whose base64 values carry no in-leaf
label, so they would pass through unless a value happened to match a
named pattern.
[`connectors/kubernetes/redaction.py`](../../backend/src/meho_backplane/connectors/kubernetes/redaction.py)
closes that read-side gap with a pure, **structural** redactor
(`redact_kubernetes_payload`): it recognises any `kind: Secret` object
and replaces every `data` / `stringData` value with a fixed placeholder
carrying a short keyed fingerprint — key names kept — regardless of whether
the value matches a pattern. The fingerprint is the string the redaction
engine's `hash` action writes: `hmac-sha256:` and 12 hex characters of
HMAC-SHA256 under the server key (`PARAMS_HASH_KEY`, see
[`redaction.md`](redaction.md)). Two reads of the same value inside one
install show the same marker, and the marker cannot be computed again from
a guessed value. It is the k8s sibling of the keycloak / rabbitmq
per-connector redactors (see [`redaction.md`](redaction.md)).

The same walk masks the Helm values of a `kind: HelmChart` object (the
k3s / RKE2 `helm.cattle.io/v1` resource) and of the kind-less items of a
`HelmChartList`: `spec.valuesContent` becomes one placeholder, and every
value of `spec.set` becomes one (keys kept). Chart values often hold
passwords. A chart made with `kubectl apply` also carries its whole
manifest, values included, in the last-applied annotation, so every
annotation value of a `HelmChart` becomes a placeholder too (keys kept),
as on a Secret. A `kind: HelmChartConfig` object (it overrides the values
of a packaged chart) and the kind-less items of a `HelmChartConfigList`
are masked the same way. `k8s.meho.release.info` reads such objects, and
the flight recorder (next paragraph) records the answer only in this
masked form.

The redactor is wired into `custom_resource_row`
(`ops_customresource.py`), the projection both `k8s.cr.list` and
`k8s.cr.info` share. It runs on every `kind: Secret` and every
`kind: HelmChart` object, so a dynamic read pointed at core Secrets
(`group=""` / `version="v1"` / `plural="secrets"`) or at the charts
(`group="helm.cattle.io"` / `version="v1"` / `plural="helmcharts"`) is
scrubbed before JSONFlux / audit / broadcast: a chart row's spec excerpt
and annotations carry placeholders, never the values text. For a list
read, each item first gets its `kind` from the list envelope
(`Secret` from a `SecretList`, `HelmChart` from a `HelmChartList`; see
"Built-in kinds" above), because the API server leaves `kind` off list
items. For every kind, `custom_resource_row` also hides the values under
secret-shaped key names in `spec` and `status` (numbers included) and the
secret-named fields inside their text values, before it builds
`spec_excerpt`, `status_excerpt` and `fields`. It hides a secret-named
field inside an annotation value before it cuts the value. On a
`reveal_secret: true` call by a person, an excerpt or an annotation value
that is not cut keeps the raw values: the dispatcher hides them in the
default view and the audit copy and gives them back on the reveal. In
`fields` a raw value stays only where the dispatcher hides it under its
path (`_revealed_fields`). A value cut out of its object loses the names
around it (the `name` of an env entry, the SNMP setting next to a
`community`), so the dispatcher cannot hide it there; such a value comes
from the hidden object. A cut excerpt stays hidden, also on a reveal. Both operations
build their rows in a worker thread, so a large text value does not hold
up other calls. The dedicated way
to look at core Secrets is `k8s.secret.list` / `k8s.secret.info` (next
section), which also run this redactor as a second net.

**Projection note.** `custom_resource_row` otherwise keeps only
`metadata` + bounded `.spec` / `.status` excerpts and drops every other
top-level field (a Secret's annotation keys show, but every annotation
value is replaced by the placeholder); a `Secret` has no `.spec`. The redactor lets
the projection surface a `data` / `string_data` **key inventory** (values
redacted, keyed fingerprints attached) for a `kind: Secret` object instead — safe
*and* useful. Non-Secret CR rows gain neither field. The op remains
`safe` / no-approval — the redaction, not a gate, is what keeps Secret
values out of the answer.

**Carve-out.** `k8s.secret.read_to_ref` (#3496) is untouched by this
pass: it reads the value inside the backplane and stages it to a Vault
`secret_ref`, returning only the ref + a keyed fingerprint + byte length — no
`data` map and no `kind: Secret` object, so the structural walk finds
nothing to redact and the op's no-transit contract is preserved.

### List and describe Secrets by name only -- `k8s.secret.list` / `k8s.secret.info` (`ops_secret_list.py`)

Before a Secret change an operator needs to know which keys the Secret
has, and whether it carries labels, annotations or owners (a full
replace would drop them). These two safe reads answer that through MEHO,
so nobody needs `kubectl get secret` by hand.

- `k8s.secret.list` -- same params as `k8s.configmap.list`
  (`namespace` XOR `all_namespaces`, `label_selector`). One row per
  Secret: `name`, `namespace`, `type`, `keys`, `key_count`, `labels`,
  `annotation_keys`, `owner_count`, `created`, `resource_version`. A
  long list comes back as a link to the stored result (JSONFlux).
- `k8s.secret.info` -- params `name`, `namespace`. The row fields plus
  `immutable`, `owners` (`kind` + `name` of each owner reference) and
  `key_sizes` (bytes per key; the decoded size of a `data` value).

**Never a value.** The answer is built from names only: key names from
`data` / `stringData`, annotation names only (the
`kubectl.kubernetes.io/last-applied-configuration` annotation can hold
the whole Secret, values included), owner kind and name. No value is
copied out of the `V1Secret`. The answer then passes through
`redact_kubernetes_payload` as a second net. So no value reaches the
result, the audit row, the stored result or the broadcast feed.

**Kubernetes rights.** The target's service account needs `list` on
`secrets` for `k8s.secret.list` (cluster-wide for `all_namespaces`) and
`get` on `secrets` for `k8s.secret.info`. The API server sends the values
to MEHO on both calls; MEHO drops them before the answer is built.

Reading a value stays with `k8s.secret.read_to_ref` (copied to the
credential store, never shown).

Tests: `tests/test_connectors_k8s_secret_list.py`.

## Control flow

### Connector init (lifespan)

1. The connector package's `__init__.py` calls
   `register_connector_v2(product="k8s", version="1.x",
   impl_id="k8s", cls=KubernetesConnector)` at import time. The v1
   entry under `"k8s"` is preserved so `get_connector("k8s")`-keyed
   callers (`/api/v1/targets/{name}/probe`) keep resolving the class
   without the dispatcher's v2 resolver path.
2. The same module appends
   `register_kubernetes_typed_operations` to the typed-op registrar
   list via `register_typed_op_registrar`.
3. The FastAPI lifespan calls `_eager_import_connectors()` followed by
   `run_typed_op_registrars()`. The registrar walks `KUBERNETES_OPS`
   and routes each row through `register_typed_operation()`, which
   upserts the descriptor row in `endpoint_descriptor`.

The walk is **idempotent**: a second registrar run hits the body-hash
skip-re-embed branch and avoids re-encoding the descriptions, so pod
restarts on unchanged code stay cheap.

### Resolver tie-break (wildcard vs. versioned)

K8s is the shipped case for the resolver's
**`versioned_over_wildcard`** demotion step (G0.14-T2 #1143): the
package registers under both `("k8s", "", "")` (v1 wildcard, for
`get_connector` callers) and `("k8s", "1.x", "k8s")` (v2 versioned,
for `connector_id="k8s-1.x"`-keyed dispatch). When a Target is
created with `product="k8s"` and no fingerprint version (the common
first-use case — the operator runs `POST /api/v1/targets` before
`POST /api/v1/targets/{name}/probe`), both registry entries match
the `(product=k8s, version=None)` filter step. The
`KubernetesConnector` class doesn't advertise a
`supported_version_range`, so both entries score
`(_SPECIFICITY_UNBOUNDED, 0.0)` on the specificity ladder.

The resolver's step 1 catches this: when ≥1 entry carries a
non-empty `(version, impl_id)` slot, the wildcard `(product, "", "")`
is demoted before the rest of the ladder runs. The versioned entry
wins; the operator never sees the
`AmbiguousConnectorResolution` bare-500. The rule generalizes to any future
connector that uses the same double-registration shape — only
wildcards lose to a co-registered versioned sibling, never the
reverse. When the wildcard is the *only* candidate (a connector
that registered v1-only), it still wins; the demotion step is
conditional on a versioned entry being present.

### Op dispatch (per request)

1. The operator's MCP / API call lands at
   `/api/v1/operations/call` with a `connector_id="k8s-1.x"` +
   `op_id="k8s.<verb>"` body.
2. The dispatcher resolves the descriptor row in `endpoint_descriptor`,
   runs JSON Schema validation against `parameter_schema`, and routes
   to the handler via `import_handler(descriptor.handler_ref)`. The
   bound-method form (`KubernetesConnector.k8s_namespace_list`) is
   rebound against the resolved connector instance.
3. The handler calls
   `kubernetes_asyncio.client.CoreV1Api(api_client).<list_xxx>()` and
   projects each model into the wire dict via the pure mapping
   helpers.
4. The dispatcher invokes the default
   [`JsonFluxReducer.reduce()`](../architecture/jsonflux.md) (G0.6.1,
   #750) — large row lists materialize into a `ResultHandle`, small
   ones pass through — writes the audit row, fires the broadcast event,
   and wraps the result in `OperationResult.status="ok"`.

### Path check per API request (`_path_parts.py`)

The client puts a value into the path with `/` encoded as `%2F`, but the API
server decodes the path before it routes it. So a name like
`node-a/proxy/configz` in a safe read (`k8s.cr.info`) would reach the node
proxy, and a `.` or `..` name would drop a part of the path. The wrapper
that `instrument_api_client()` puts on `RESTClientObject.request` first calls
`check_path_parts(url)`: a path with an encoded `/`, or with a `.` / `..` part
after one decode, raises `HiddenPathPartError` (a `ValueError`) and nothing is
sent. A Kubernetes name never holds these, so no real call is refused. The
check covers every typed call and `k8s.apply`; the `k8s.exec` websocket uses
the name of the pod it found, not a caller value.

### Flight-recorder span per API request (`_wire_span.py`, #3841)

When the flight recorder captures a dispatch, every Kubernetes API HTTP
request gets its own `vendor_call` span under the op's `typed` span, so
a "200 but nothing happened" apply can be explained from the trace.

- `instrument_api_client()` wraps `RESTClientObject.request` on each
  cached `ApiClient` once, when `_get_api_client` builds it. All typed
  `CoreV1Api` / `AppsV1Api` calls and the `DynamicClient` used by
  `k8s.apply` pass through that one method.
- The span holds: method, path (no query), the query with values kept
  only for safe switches (`dryRun`, `fieldManager`, `force`, selectors,
  ...; `continue` is masked), status, request and response headers
  through the header allowlist (`content-type`, `server`, `via`,
  `warning`, `audit-id` survive), bodies through the normal body
  redaction, and `response_object`: `kind`, `apiVersion`, `name`,
  `namespace`, `uid`, `resourceVersion`, `creationTimestamp`,
  `generation`, and a `managedFields` summary (manager, operation,
  apiVersion, time, subresource). Annotations, labels and `fieldsV1`
  are never copied into `response_object`.
- `response_object` is read from the response body **after** redaction,
  never from the raw response. So a field a body-path rule removed, or
  a credential shape the scrub replaced, shows the same marker in both
  places. When the body is not recorded (a secret-bearing op such as
  `k8s.secret.create`, a body over the 64 KiB cap, or a body that is
  not JSON) there is no `response_object`.
- A response body over the 64 KiB span cap is not recorded at all. The
  shared redactor cuts an oversized body at the cap, and a cut body can
  still parse as JSON (when only a trailing newline was cut), so Secret
  data in it would have been stored. The hook hands over no body; the
  span stores the omission marker plus a reason, and the trace is marked
  uncertain (operator-only). Request bodies are masked whole before
  the cap applies.
- Secret payloads are masked before capture. Every JSON request and
  response body first goes through the connector's structural Secret
  redactor (`redaction.py`, the same walk `k8s.cr.*` reads use). Every
  `data` / `stringData` value of a `kind: Secret` object, and every
  annotation value on it, is replaced by a placeholder plus a keyed
  fingerprint;
  key names stay. This covers a `k8s.apply` of a Secret
  manifest, a `k8s.cr.info` read of one, and the items of a
  `SecretList` (which carry no `kind` of their own). The normal body
  redaction then runs over the masked body. The same walk masks the
  values of a `kind: HelmChart` object and of the items of a
  `HelmChartList` (`spec.valuesContent`, every `spec.set` value).
- Non-2xx (`ApiException`) and transport errors are recorded
  (`status` = HTTP code or `error:<ExceptionClass>`) and re-raised
  unchanged. With `_preload_content=False` the wrapper reads the body
  first; `aiohttp` caches it, so the caller's later `json()` still
  works. A `watch` / `follow` stream is never read. When that read
  fails (a timeout, a connection dropped mid-body), the span is still
  recorded with the request, the HTTP status, and the response headers;
  only the body is missing. The caller's own read raises the same
  error.
- When capture is off the wrapper costs one contextvar read.
- Not covered: `k8s.exec` over `WsApiClient` (websocket transport).

What the span holds depends on who reads it. A person reads the stored
span: the whole object of the answer, with Secret data masked as above. An
agent reads a copy (`trace_agent_view.py`): an `env` value is hidden by
the same secret rules as in the direct answer of an operation (a
secret-named entry is hidden; plain values, the names and `valueFrom`
references stay), the secret values on each `command` / `args` line and in
`sh -c` scripts are hidden, and annotation values are cleaned (the
last-applied object is cleaned like the object). `managedFields` stays. A
service login reads the stored span of its own calls as it is. The rules and who reads which copy are in
[redaction.md](redaction.md#what-an-agent-reads-in-the-trace-of-a-kubernetes-call).

The shared recorder is
`flight_recorder/sdk_http.py::record_sdk_vendor_call`; it reuses the
generic-connector redaction path so both span sources look the same.

### Topology discovery (`discover_topology`)

G0.14-T12 (#1201) lands the first
[`Connector.discover_topology`](../../backend/src/meho_backplane/connectors/base.py)
override against a shipped connector. The populator emits the minimum
the v0.6.0 release-body amendment promised: cluster + namespaces +
nodes, with `belongs-to` edges from each namespace and each cluster
node to the target. The
[refresh service](../../backend/src/meho_backplane/topology/refresh.py)
calls the override on demand
(`POST /api/v1/topology/refresh/{target_name}`) and on the per-tenant
scheduled cadence, diffs the snapshot against `graph_node` +
`graph_edge` rows for `(tenant_id, target_id)`, and applies inserts /
updates / soft-deletes in one transaction.

**What lands on the graph (v0.7-shape)**

| `NodeHint.kind` | Count             | Properties carried                              |
| --------------- | ----------------- | ----------------------------------------------- |
| `target`        | exactly 1         | `git_version` / `major` / `minor` / `platform` from `VersionApi.get_code()` (same payload `k8s.about` returns) |
| `namespace`     | N (≥ 4 on k3s)    | Mirrors [`namespace_row`](../../backend/src/meho_backplane/connectors/kubernetes/ops_core.py): `status` / `age_seconds` / `labels` |
| `node`          | M (≥ 1)           | Mirrors [`node_row`](../../backend/src/meho_backplane/connectors/kubernetes/ops_core.py): `status` / `roles` / `version` (kubelet) / `kernel` / `os` / `internal_ip` / `taints` / `age_seconds` / `labels` |

`EdgeHint` rows: one `belongs-to` from every namespace to the target,
one `belongs-to` from every cluster node to the target. `cluster` is
**not** in the v0.2 [`NodeKind` enum](../../backend/src/meho_backplane/connectors/schemas.py)
(the enum is closed per the module docstring); the cluster manifests
as a `target`-kinded node so the refresh service's natural-key
contract holds without enum changes (which are a G9.2 concern).

**Explicit out-of-scope (sibling Tasks)**

- **Pods** — `CoreV1Api.list_pod_for_all_namespaces()` or N
  `list_namespaced_pod(namespace)` calls. A 100-namespace cluster
  would mean 100 list calls per refresh tick; the v0.7.x deploy
  hasn't surfaced refresh-cost data yet.
- **Services** — same scaling concern as pods.
- **Ingresses** — same.
- **Deployments** — same.
- **Volumes** (`PersistentVolume` cluster-scope + `PersistentVolumeClaim`
  namespaced) — same.

When the cost picture and operator demand justify them, file sibling
Tasks against [Initiative #1139](https://github.com/evoila/meho/issues/1139)
or a future G9.4 Initiative.

**Operator threading**

The [`Connector.discover_topology(self, target)`](../../backend/src/meho_backplane/connectors/base.py)
ABC signature stays unchanged at v0.7 (out of scope for T12). The K8s
override extends the signature with a keyword-only `operator: Operator
| None = None` parameter; the refresh service introspects the bound
method via [`inspect.signature`](https://docs.python.org/3/library/inspect.html#inspect.signature)
and forwards the per-tenant system operator the scheduler synthesises
([`_system_operator`](../../backend/src/meho_backplane/topology/scheduler.py))
when the keyword is declared. Connectors whose override doesn't
declare `operator` (the inherited no-op default, plus any future
override that doesn't need credentials) are invoked verbatim. The
forwarded operator flows through
[`_get_api_client(target, operator)`](../../backend/src/meho_backplane/connectors/kubernetes/connector.py)
so the operator-context Vault → kubeconfig chain reads under the
synthesised identity (the same chain `k8s.about` and every other
operator-aware op already use).

**Where the helpers live**

[`backend/src/meho_backplane/connectors/kubernetes/_topology.py`](../../backend/src/meho_backplane/connectors/kubernetes/_topology.py)
exposes pure functions (`build_target_node_hint`,
`namespace_node_hint`, `node_node_hint`,
`namespace_to_target_edge`, `node_to_target_edge`,
`build_topology_hints`) that re-use `namespace_row` / `node_row` so
the populator and the inventory ops share their wire shape. The
unit suite at
[`backend/tests/test_connectors_k8s_topology.py`](../../backend/tests/test_connectors_k8s_topology.py)
drives synthetic `V1Namespace` / `V1Node` / `VersionInfo` fixtures;
the k3s testcontainer slice in
[`backend/tests/integration/test_connectors_k8s_k3d.py`](../../backend/tests/integration/test_connectors_k8s_k3d.py)
covers the live API round-trip plus the
`(kind, name)` idempotency property the refresh service depends on.

### `k8s.ls` three-way dispatch

The `k8s.ls` handler is a thin path parser:

- `/` (or omitted) -- one `list_namespace()` call; returns sorted
  namespace names + the fixed `K8S_CLUSTER_KINDS` list.
- `/<namespace>` -- one `list_namespaced_<kind>(namespace=...,
  limit=1)` call per kind in `K8S_NAMESPACED_KIND_LISTERS`; the count
  is derived from `len(items) + remaining_item_count` so the operator
  pays one round-trip per probed kind, not one per row.
- `/<namespace>/<kind>` -- forwards through
  `KubernetesConnector.execute()` to `k8s.<kind>.list`. The shim is the
  same dispatcher path direct callers use. The forwarder passes the
  caller's operator (`execute(..., operator=operator)`), so the sub-op
  reads the target's credentials under the caller's identity; a system
  operator could not (the client cache refuses it and Vault rejects its
  placeholder token). `statefulsets` and
  `daemonsets` go to `k8s.workload.list` with the matching `kind`. A
  kind with no list op, and any sub-op that does not return `ok`, make
  `k8s.ls` raise, so the top-level answer is an error and not `ok` with
  an error inside. The `unknown_op` message names the kinds `k8s.ls` can
  list (`_LS_LISTABLE_KINDS`; a test checks each one has an op).

## Dependencies

- **`kubernetes_asyncio` >=36.1,<37** -- async fork of the official
  Python client. The integration tests run against a pinned k3s image
  (`rancher/k3s:v1.32.5-k3s1`).
- **G0.2 chassis** -- `Connector` ABC plus the connector registry
  (v1 + v2 entries).
- **G0.6 substrate** -- `register_typed_operation()` for descriptor
  upserts; the dispatcher's lookup + handler-resolve + reducer path
  for op execution; `OperationResult` envelope.
- **Credential-backend seam** -- the production kubeconfig loader
  resolves `target.secret_ref` to a kubeconfig dict via the shared
  `load_vault_secret_data` seam (`_shared/vault_creds.py`), which
  dispatches on the ref scheme to the Vault KV-v2 operator-context read
  (default) or GCP Secret Manager (`gsm:`, #2397). Tests and the
  integration suite inject a custom loader.

## JSONFlux handle pattern

Issue #322's "Handle threshold tested: against k3d populated with 50+
namespaces, sample of 20 + handle returned" acceptance criterion
assumed the shared `HandleStore` from G3.1-T4 (#304) would be in place.
#304 was **superseded** -- the Initiative-redraft note on the issue
spells this out -- and the substrate's default reducer is now the
threshold-aware [`JsonFluxReducer`](../architecture/jsonflux.md)
(G0.6.1, #750), which materializes large row lists into a
`ResultHandle` (in-memory DuckDB) and passes small ones through.

The handlers in this connector emit **raw row lists** (`{"rows": [...],
"total": N}`) -- the shape the JSONFlux reducer sees. The reducer, not
the connector, owns the threshold check, the row truncation, the
materialization, and the `ResultHandle` construction. Centralising that
logic in one reducer keeps every typed connector free of per-handler
threshold code; per the substrate split documented on
`meho_backplane.operations.reducer`, set-shaped reduction is the
reducer's job, not the connector's.

The `total` key in the response envelope is the full row count
(`len(rows)`); the reducer, not the handler, decides whether to spill.

## Known issues

- `k8s.ls /<namespace>` queries a **fixed** list of kinds, not the
  full `kubectl api-resources --namespaced=true` enumeration. The
  trade-off is documented on `K8S_NAMESPACED_KIND_LISTERS`: full
  discovery would cost N round-trips per `ls` and risk RBAC-shaped
  403 spam on operator sessions. T3 / T4 expand the list as new
  per-kind `list` ops register.

## References

- Topology populator: [#1201 G0.14-T12](https://github.com/evoila/meho/issues/1201)
  -- `KubernetesConnector.discover_topology` (cluster + namespaces +
  nodes).
- Parent Initiative: [#320 G3.2](https://github.com/evoila/meho/issues/320)
  -- `k8s-1.x` typed connector (library: `kubernetes_asyncio`).
- Predecessor Tasks:
  - [#321 G3.2-T1](https://github.com/evoila/meho/issues/321) -- skeleton.
  - [#322 G3.2-T2](https://github.com/evoila/meho/issues/322) -- core
    inventory ops.
  - [#323 G3.2-T3](https://github.com/evoila/meho/issues/323) -- workload
    ops (`k8s.pod.{list,info}` / `k8s.deployment.{list,info}`).
  - [#325 G3.2-T5](https://github.com/evoila/meho/issues/325) -- `k8s.logs`.
  - [#324 G3.2-T4](https://github.com/evoila/meho/issues/324) -- network +
    config + event ops (`k8s.service.list` / `k8s.ingress.list` /
    `k8s.configmap.list/info` / `k8s.event.list`).
- This Task: [#1404 G3.14-T2](https://github.com/evoila/meho/issues/1404)
  -- `k8s.exec` bounded command-and-capture over the `WsApiClient`
  websocket transport (interactive `-it` deferred). Parent Initiative:
  [#1398 G3.14](https://github.com/evoila/meho/issues/1398) -- kubernetes
  write/exec op surface.
- Substrate Initiative: [#388 G0.6](https://github.com/evoila/meho/issues/388)
  -- operation registry + dispatcher + JSONFlux substrate.
- `kubernetes_asyncio`: https://github.com/tomplus/kubernetes_asyncio
- Kubernetes API spec: https://kubernetes.io/docs/reference/kubernetes-api/
- Kubernetes Pod API:
  <https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/>
- Kubernetes Deployment API:
  <https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/deployment-v1/>


## Node capacity and reserved requests

These fields are behind the switch `K8S_NODE_LIST_RESOURCES`
(`Settings.k8s_node_list_resources`). It is off by default, because it
changes what the AI reads. With it off, `k8s.node.list` answers as before,
and its description, `llm_instructions` and response schema are as before.
With it on, `register_operations()` stores the op with the longer text and
schema (`with_node_resources()`), and the handler adds the fields below.
The topology rows of a node never get these fields. The switch goes on by
default only in a later pull request, after a measured run shows it helps.

With the switch on, `k8s.node.list` rows carry, besides status, roles and version:

- `capacity` and `allocatable`: `{cpu, memory, pods}` as the API writes
  them (for example `"4"`, `"16393216Ki"`, `"110"`). Other resources such as
  ephemeral storage are not listed. `null` when the node has no status yet.
- `requested`: `{cpu_millicores, memory_bytes, pods}`, the sum of the
  requests of the pods on the node. Free room is `allocatable` minus
  `requested`.
- `requests_error`: `null`, or the reason `requested` is `null`.

How `requested` is built (`_node_resources.py`):

1. The handler reads the pods of all namespaces, 500 per page, at most 40
   pages (the same bound as the migration reads), in addition to the node
   list.
2. Pods that ended (`Succeeded`, `Failed`) and pods with no node yet are not
   counted. Pending pods that are already on a node are counted, like the
   scheduler does.
3. Each pod counts as the scheduler counts it: the sum of its containers
   and sidecars (init containers with `restartPolicy: Always`), or the peak
   of the init containers when that is higher, plus the pod overhead. A
   pod-level request (`spec.resources.requests` of the pod, for cpu or
   memory) takes the place of that container sum for its resource; the
   overhead is still added.
4. A container without a request counts as zero. CPU is rounded up to whole
   millicores.

A failure is never an answer. When the pod read fails (any error but a 401,
which is raised so the login can be renewed), is cut at the page cap, or one
pod has a quantity that cannot be read, `requested` is `null` and
`requests_error` says why. A node with no pods has `requested` of zeros.
The node list itself still comes back.
