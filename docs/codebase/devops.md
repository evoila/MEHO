# `deploy/` — chart, manifests, and deployment glue

> Durable map of the deployment surface. Update in lock-step with chart
> changes; stale entries are bugs.

## Overview

Everything a consumer needs to install MEHO onto a Kubernetes cluster lives
under `deploy/`. The Helm chart at `deploy/charts/meho/` is the **single
contract** between MEHO and the deployment environment — `helm install` /
`helm upgrade --install` consumes it and produces the core Kubernetes
resources that make up a running backplane:

- Deployment — the backplane Pod (FastAPI app, `uvicorn` on port 8000
  with `--proxy-headers` so the cluster's TLS-terminating Ingress'
  `X-Forwarded-Proto: https` survives FastAPI's trailing-slash 307
  redirects; trusted-proxy CIDR is operator-configurable via
  `config.forwardedAllowIps`, see
  [`docs/cross-repo/reverse-proxy-contract.md`](../cross-repo/reverse-proxy-contract.md)).
- Service — ClusterIP front-door for the Deployment, target port `http`.
- Ingress — TLS-enabled external entry. The chart adds no cert-manager
  annotation itself; put one in `ingress.annotations` when you use it.
  With `ingress.className: traefik` and TLS on, the chart adds
  `traefik.ingress.kubernetes.io/router.entrypoints: websecure` (HTTPS
  entry point only). A value that is not empty, set for the same key in
  `ingress.annotations`, wins; an empty value counts as not set.
- ConfigMap — non-secret env (Keycloak URLs, Vault address, pool sizes,
  `FORWARDED_ALLOW_IPS` for the uvicorn proxy-header trust list, and
  `MEHO_TARGET_SSRF_ALLOWLIST` — the operator-scoped opt-out for the
  target-destination SSRF guard, set via `config.targetSsrfAllowlist`
  (v0.20.0; see `docs/codebase/target-ssrf-guard.md`), and
  `INGEST_JOB_TIMEOUT_SECONDS` — the async ingest-job watchdog budget
  override, set via `config.ingestJobTimeoutSeconds` (rendered only when
  non-empty so the default deploy inherits the backend's 30-min ceiling;
  #2318, see `docs/codebase/spec-ingestion.md`)).
- ServiceAccount — Pod identity, `automountServiceAccountToken: false`.
- NetworkPolicy — default-deny ingress + explicit egress allow-list to
  Postgres, Vault, Keycloak, the broadcast subchart, the result-cache
  subchart (when on), CoreDNS, and the operator's own
  `networkPolicy.extraEgress` rules.
- Database migration — `python -m meho_backplane.db.migrate`. With a
  bring-your-own PostgreSQL it is a `pre-install,pre-upgrade` Helm hook Job
  that runs before the Deployment rolls forward. With the built-in
  PostgreSQL (`corePostgres.enabled: true`) it is the `migrate` init
  container of the backplane Deployment instead, and the Job is not
  rendered (#5233; see
  [Migration Job](#migration-job-templatesmigration-jobyaml)).
- Broadcast subchart — in-tree Valkey 9.x Deployment + Service + ConfigMap
  per ADR 0005, plus its **own** ingress NetworkPolicy and a chart-managed
  `requirepass` Secret so the store is ingress-isolated and
  authenticated regardless of the umbrella policy.
- PostgreSQL subchart — the built-in PostgreSQL 17 with pgvector (#4039),
  on by default (`corePostgres.enabled: true`); see
  [PostgreSQL subchart](#postgresql-subchart-chartspostgres-4039).
- Keycloak and OpenBao subcharts — the built-in login server and password
  safe, also on by default (`coreKeycloak.enabled: true`,
  `coreVault.enabled: true`); see
  [Built-in Keycloak subchart](#built-in-keycloak-subchart-chartskeycloak)
  and [Built-in OpenBao subchart](#built-in-openbao-subchart-chartsopenbao-4044).

Since v0.45.0 (chart 0.2.0) the three built-in parts are on by default. An
install that brings its own PostgreSQL, Keycloak or Vault sets the
matching key to `false` (`corePostgres.enabled`, `coreKeycloak.enabled`,
`coreVault.enabled`). The steps are under "Breaking changes" of v0.45.0
in `CHANGELOG.md`.

## Log shipping (stdout → collector)

The backplane emits **structured JSON logs to stdout, one object per
line**. Application events (structlog), uvicorn runtime logs, and any
third-party library that logs through Python's standard `logging` module
are all routed through the same JSON pipeline
(`meho_backplane.logging.configure_logging`, #2887). Every record carries
an ISO 8601 UTC `timestamp`, a `level`, the event name, and — for
anything logged inside a request — the correlating `request_id`.

There is no log file and no log endpoint, and the chart ships nothing for
log delivery: the Kubernetes node's container-stdout pathway is the
contract. Wire the cluster's log collector (Fluent Bit / Vector /
Promtail → Loki, or the platform equivalent) to the pod's stdout — each
line is already collector-ready JSON, so no parser or multiline regex is
needed. uvicorn's per-request access lines are intentionally disabled:
the request middleware's `request_completed` / `request_failed` JSON line
already covers them (with `request_id`), so enabling uvicorn access
logging would only duplicate every request line. uvicorn's pre-startup
banner (a handful of lines before the app begins serving) is the one
exception that keeps uvicorn's own plain format.

## Chart layout

```
deploy/charts/meho/
├── Chart.yaml              # apiVersion v2, kubeVersion >=1.28, dependencies: broadcast, result-cache, postgres (alias corePostgres), keycloak (alias coreKeycloak), openbao (alias coreVault)
├── .helmignore             # standard exclusions
├── values.yaml             # safe-by-default; required fields are blank
├── values.schema.json      # draft-07 typed contract; rejects typos and empty required fields
├── images.txt              # every image of the chart but MEHO's own, pinned by digest (install with no internet)
├── files/openbao/policies/ # the OpenBao policies the vault-init Job writes
├── templates/
│   ├── _helpers.tpl        # name / fullname / labels / SA helpers
│   ├── deployment.yaml     # backplane Pod + probes (/healthz, /ready)
│   ├── service.yaml        # ClusterIP :8000
│   ├── ingress.yaml        # TLS + cert-manager
│   ├── configmap.yaml      # non-secret env
│   ├── serviceaccount.yaml # Pod identity
│   ├── networkpolicy.yaml  # default-deny + explicit egress (broadcast / result-cache egress conditional)
│   ├── migration-job.yaml  # pre-install/pre-upgrade Helm hook (alembic upgrade head)
│   ├── update-strategy-job.yaml # pre-upgrade hook: removes an old rollingUpdate block before Recreate (#5962)
│   ├── _core-secrets.tpl   # built-in core: hook account name, core Secret names, the secrets Job's plan
│   ├── core-secrets-rbac.yaml # built-in core: hook ServiceAccount + Role + RoleBinding (weight -40)
│   ├── core-secrets-job.yaml  # built-in core: makes missing <release>-core-* Secrets (weight -30)
│   ├── _core-bootstrap.tpl    # built-in core: the bootstrap Job's realm-stage plan
│   ├── core-bootstrap-job.yaml # built-in core: finishes the Keycloak realm after install/upgrade (weight 10)
│   ├── core-keycloak-role-check.yaml # built-in core: pre-upgrade check that meho-admin has manage-realm (weight -28)
│   ├── _core-postgres-helpers.tpl # shared core helpers: image triple, OpenShift-aware pod security context
│   ├── tests/test-pgvector.yaml   # helm test pod on the chart's PostgreSQL image
│   ├── _core-keycloak.tpl  # /auth paths for the Ingress + the hostname check (coreKeycloak.enabled only)
│   ├── core-keycloak-checks.yaml # renders nothing; runs those checks
│   ├── core-checks.yaml    # renders nothing; checks values for the built-in PostgreSQL and OpenBao
│   ├── _core-wiring.tpl    # points the backplane at the built-in parts
│   ├── _core-vault-init.tpl, core-vault-init.yaml # the OpenBao setup Job, its account and policies
│   ├── externalsecrets.yaml # ExternalSecrets when `eso.enabled: true`
│   ├── metrics-auth-secret.yaml # the `/metrics` bearer token Secret
│   ├── servicemonitor.yaml, prometheusrule.yaml # optional Prometheus Operator objects
│   ├── pvc-fastembed-cache.yaml # optional cache volume for the embedding model
│   ├── tests/test-agent-openai-config.yaml, test-agent-runtime-config.yaml, test-ui-console-config.yaml # more helm test pods
│   └── NOTES.txt           # post-install hints
└── charts/
    ├── broadcast/          # in-tree Valkey 9.x subchart (ADR 0005)
    │   ├── Chart.yaml
    │   ├── values.yaml
    │   └── templates/
    │       ├── _helpers.tpl
    │       ├── deployment.yaml    # single-replica Recreate; readonly rootfs + emptyDir /data
    │       ├── service.yaml       # ClusterIP :6379 (port name "redis")
    │       ├── configmap.yaml     # minimal valkey.conf (requirepass Secret-sourced, no persistence)
    │       ├── secret.yaml        # chart-managed requirepass Secret
    │       └── networkpolicy.yaml # own ingress policy: 6379 from backplane only
    ├── result-cache/       # dedicated Valkey for result handles (#3639), same file set
    ├── postgres/           # built-in PostgreSQL 17 + pgvector (#4039), on by default
    │   └── templates/      # statefulset (server + reconcile sidecar), service, configmap (SQL + scripts), networkpolicy
    ├── keycloak/           # built-in Keycloak, on by default (#4040)
    │   ├── Chart.yaml
    │   ├── values.yaml
    │   ├── values.schema.json     # checked only when coreKeycloak.enabled is true
    │   ├── files/meho-realm.json  # the MEHO realm, imported at the first start
    │   └── templates/             # statefulset, service, configmap-realm, networkpolicy
    └── openbao/            # built-in OpenBao, on by default (#4044)
```

## Chart contract

### `Chart.yaml`

- `apiVersion: v2` — required for Helm 3 / 4.
- `name: meho-chart` is the **OCI artefact basename**. `helm push` derives
  the published package path (`ghcr.io/evoila/meho-chart`) from this field.
  The chart is named `meho-chart` rather than `meho` so the GHCR package
  stays distinct from the backplane image package at `ghcr.io/evoila/meho`
  — visibility, retention, and signing identities are managed
  independently on each package. To preserve the existing resource-label
  invariant (`app.kubernetes.io/name: meho`) the chart sets
  `nameOverride: meho` in `values.yaml`; the rename is purely a publish-
  coordinate concern.
- `version` is the **chart** version (calver-bumped by
  `.github/workflows/chart.yml` to `0.1.YYYYMMDD-<short-sha>` on main
  pushes, plain semver on `v*` tag pushes); `appVersion` is the
  **application** version, overridden by the same workflow to the git sha
  being deployed. The values shipped in `Chart.yaml` are placeholders —
  they exist only so `helm lint` / `helm template` succeed on a fresh
  checkout.
- `kubeVersion: ">=1.28.0-0"` — matches the RKE2 target of the v0.1 deploy goal. The
  manifests use only API versions that have been stable since 1.19; the
  floor is set higher than strictly required to align with the test bed.
- `sources` + `maintainers` + `keywords` follow Artifact Hub norms for
  discoverability now that the OCI publish workflow has landed.

### Image reference

The Deployment renders `{{ .Values.image.repository }}:{{ .Values.image.tag }}`
with **no `.Chart.AppVersion` fallback**. `values.schema.json` rejects an
empty `image.tag` (`minLength: 1`), so every install pins the tag
operator-supplied at `helm install` / `helm upgrade` time. The v0.1
deploy rules forbid moving references (including a chart-`appVersion`
shadow), and the chart enforces that contract at the schema layer rather
than relying on consumers to remember to `--set image.tag`.

**Digest pinning (`image.digest`).** An optional
`image.digest` (`sha256:<64 hex>`, schema-validated) makes the Deployment —
and the migration Job, which the chart keeps byte-identical to the
Deployment — render `repository@digest` instead of `repository:tag`. This
pins the exact, content-addressed digest the image pipeline
(`.github/workflows/image.yml`) scanned, promoted and cosign-signed: unlike
a tag, a digest can never be re-pointed, and it is the reference a
`cosign verify` gate checks the signature against. `tag` stays required as
the human-readable release label; the digest wins in the rendered reference,
and an empty digest (the default) keeps the tag path unchanged. The
`image.yml` quarantine → scan → promote ordering guarantees any digest an
operator can pin from a release alias was scanned before it was advertised.

**Verifying provenance before deploy.** The install path SHOULD gate on a
`cosign verify` of the pinned digest against the trusted keyless identity
before `helm upgrade`, e.g.

```bash
cosign verify "ghcr.io/evoila/meho@${DIGEST}" \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/image\.yml@.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
```

(full recipes, including `cosign verify-attestation` for the SBOM, live in
[`backend/README.md`](../../backend/README.md)). **No live admission
policy enforces this** — the cluster has no Sigstore
policy-controller / Kyverno image-verification rule, and the lab installer
in another repo runs `helm upgrade` without a `cosign verify` step. Adding that gate to the
install path is the cross-repo follow-up; this chart supplies the digest pin
it verifies against.

`image.repository` accepts the lowercase OCI grammar including an optional
`:<port>` segment after the host, so private registries like
`registry.example.com:5000/team/meho` are valid. The pattern enforces the
shape; the operator picks the value.

`imagePullSecrets` is a values-configurable list, empty by default. The
backplane image is pushed to **public GHCR** (the locked artefact-
distribution rule of the v0.1 deploy goal), so no pull secret is required in the default
deployment path. Consumers mirroring through a private registry override
`image.repository` to point at their mirror and (if needed) populate
`imagePullSecrets`.

For an install with no internet, two global settings reach every pod of
the chart and its subcharts, the `helm test` pods too (#4100):
`global.imageRegistry` replaces the registry host of every image, and
`global.imagePullSecrets` is added to every pod (with the parent's own
`imagePullSecrets`). Every image line uses the helper `meho.core.image`
and every pod uses `meho.core.imagePullSecrets` (both in
`templates/_core-postgres-helpers.tpl`); a new pod must use both, or
`backend/tests/test_chart_image_registry.py` fails. The recipe is in
[`../deploying.md`](../deploying.md#install-with-no-internet).

`deploy/charts/meho/images.txt` is the list the customer copies: every
image of the chart except MEHO's own, one per line, as `<image@digest>
<path in your registry>:<tag>`. Every image must be pinned by digest. The
same test fails when the list and a render with every part on differ, and
prints the lines the chart now wants. A new image, or a new digest, means
a new line in `images.txt`.

### Probes

The Deployment renders `startupProbe`, `livenessProbe`, and
`readinessProbe` against the backplane chassis endpoints from G2.1-T2
(`backend/src/meho_backplane/health.py`):

| Probe | Endpoint | Failure semantics | Default timings (operator-tunable) |
| --- | --- | --- | --- |
| `startupProbe` | `/healthz` | Pod **restarts** once the budget is exhausted; disables liveness/readiness until it first passes | `periodSeconds: 10`, `timeoutSeconds: 1`, `failureThreshold: 90` (90 × 10s = 900s / 15-min first-boot budget) |
| `livenessProbe` | `/healthz` (always 200 if the process is up) | Pod **restarts** on failure | `initialDelaySeconds: 30`, `periodSeconds: 10`, `timeoutSeconds: 1`, `failureThreshold: 3` |
| `readinessProbe` | `/ready` (200 only when every registered probe in the readiness registry passes: `keycloak`, `vault`, `db`, `broadcast` and `docs_backends`, registered in `main.py`) | Pod **removed from Service endpoints**, no restart | `initialDelaySeconds: 5`, `periodSeconds: 5`, `timeoutSeconds: 2`, `failureThreshold: 3` |

The `startupProbe` (Issue #2393) exists because first boot registers the
full typed-op catalog and preloads the fastembed embedding model inside the
FastAPI lifespan **before** the app binds `:8000`. On an empty database
every operation also gets its embedding, so the time grows with the
catalog. Measured at the 1-CPU limit on OpenShift (#4102):

- the plain public image (574 operations, since #5665 moved evoila's VMware
  connectors out): about 1 minute (2026-11-06);
- v0.43.0, which still had the VMware connectors (1,302 operations, about
  what an overlay image with the connector packages now has): about
  5 minutes (2026-11-04);
- later boots, which find the rows: about 20 seconds.

Since #5019 a start that is stopped keeps none of the new rows, so the whole
first boot must fit in one budget: with the old 300s, a fresh
`helm install --wait` of v0.43.0 failed on the first try. The kubelet disables the liveness and readiness
probes until the startup probe first succeeds, so a slow-but-healthy first
boot no longer trips the short-delay liveness probe into a
CrashLoopBackOff. The budget is `failureThreshold × periodSeconds` (900s by
default); once it passes, the liveness probe's fast 30s detection window
takes over for genuine hang detection. Inflating
`probes.liveness.initialDelaySeconds` (the old-only lever) is strictly
worse — it also blinds liveness to a real hang for the whole life of the
Pod.

The 30-second liveness `initialDelaySeconds` gives the FastAPI app time to
import, build the JWKS cache, and bind structlog context before the first
check — under-provisioning it would restart-loop the Pod during slow image
pulls or cold-start library imports. The shorter readiness window (15s
total detection) makes the Pod fall out of rotation promptly when a
downstream dependency goes flaky, without triggering an unnecessary
restart of the backplane process itself.

Liveness and readiness are **always on** — there is no `enabled: false`
escape valve. Disabling them would mask startup deadlocks and let an
unready Pod accept traffic; that tradeoff is never the right call for a
governance backplane. Every field under `probes.liveness.*`,
`probes.readiness.*`, and `probes.startup.*` in `values.yaml` is
operator-tunable for environments that need different timings. The
`startupProbe` alone is rendered under a `{{- with .Values.probes.startup }}`
guard so an operator on a fast cluster can opt out by clearing
`probes.startup` (e.g. `--set probes.startup=null`); it ships defaulted-on
because slow first boots are the common case.

`/ready` answers 503 while any registered probe fails, so a Pod whose
Keycloak, Vault, database migration or broadcast store is not ready stays
out of rotation. An install without Keycloak or Vault (for example the
`helm-test` job in `chart.yml`) therefore points its readiness probe at
`/healthz`.

### Update strategy and pod stop (#5024)

The Deployment sets `strategy` from `updateStrategy` (default `Recreate`),
so the old pod has stopped before the new one starts: two releases never
work on the shared database at the same time. The backplane container
has a `preStop` hook that sleeps `shutdown.preStopSleepSeconds` (default
5), so the Service and the ingress drop the pod before it closes; without
it a request can reach the closing pod and get a short 502. The pod's
`terminationGracePeriodSeconds` is `preStopSleepSeconds + drainSeconds +
30`. Both drain limits get `shutdown.drainSeconds`: `SHUTDOWN_DRAIN_SECONDS`
for MEHO and `UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN` for uvicorn's wait on open
requests. What the backplane does in that time is in
[shutdown-drain.md](shutdown-drain.md). Render tests:
`backend/tests/test_chart_safe_updates.py`. The `helm-test` CI job proves
the order on a kind cluster, and the rollback after a start that fails
right after it wrote its operation rows (the test-only setting
`MEHO_TEST_FAIL_START_AFTER_REGISTRATION`, see
[rollback.md](../acceptance/rollback.md)).

**Upgrade from a chart without a strategy (#5962).** A chart before #5024
set no strategy, so Kubernetes filled in `RollingUpdate` and a
`rollingUpdate` block on the live Deployment. Helm 4 upgrades with
server-side apply. Helm never set that block, so the apply does not remove
it, and Kubernetes refuses `Recreate` together with a `rollingUpdate`
block (`spec.strategy.rollingUpdate: Forbidden`). Helm 3 (client-side
apply) removes the block itself. So `templates/update-strategy-job.yaml`
adds a `pre-upgrade` hook: a Job (weight -5, after the migration Job) that
runs `python -m meho_backplane.update_strategy`. It sends one merge patch,
`{"spec":{"strategy":{"type":"Recreate","rollingUpdate":null}}}`, with the
field manager `meho-update-strategy`. The pod template does not change, so
no pod restarts. Its own ServiceAccount, Role (`get` and `patch` on this one
Deployment) and RoleBinding come at weight -6, and Helm removes all four
objects once the Job succeeds. Their name is `<fullname>-update-strategy`,
with the fullname cut to 47 characters first. So the name always keeps its
suffix and never equals the backplane ServiceAccount, which the hook's
delete policy would otherwise remove. The chart renders them only when
`updateStrategy.type` is `Recreate` and `lookup` finds the live Deployment
with a `rollingUpdate` block. So a new install, `helm template` and every
later upgrade render nothing. Argo CD renders with `helm template`, so it
never gets this Job. Render tests:
`backend/tests/test_chart_update_strategy_job.py` (a copy of the chart in
which `lookup` returns a fixed Deployment); Job tests:
`backend/tests/test_update_strategy.py`. The CI check that upgrades from the
last release with Helm 4 server-side apply is #5963.

### Security context

The Pod runs with `runAsNonRoot: true`, `runAsUser: 1001`,
`seccompProfile.type: RuntimeDefault`; the container drops every
capability, disallows privilege escalation, and mounts the root filesystem
read-only. `/tmp` is mounted as an `emptyDir` for libraries that insist on
a writable tempdir. These defaults match cert-manager, ArgoCD, and Flux,
and they're the minimum surface that admits a Pod under the cluster's
**restricted** PodSecurity profile.

On OpenShift, `global.openshift: true` makes every pod of the chart and its
subcharts (the backplane, the setup and migration Jobs, Valkey, PostgreSQL,
Keycloak, OpenBao and the `helm test` pods) leave out `runAsUser`,
`runAsGroup` and `fsGroup`, through the shared helper
`meho.core.podSecurityContext`. OpenShift's default rule `restricted-v2`
then picks the user id from the project's range. The backplane image's files
belong to group 0, which that user is in. Everything else above stays.
`backend/tests/test_chart_openshift.py` checks every pod, and
`deploy/values-examples/values-openshift.yaml` holds the tested OpenShift
values (#4102).

### NetworkPolicy

`networkPolicy.enabled: true` ships a default-deny policy with explicit
egress rules to:

- Postgres — `tcp/5432` to `networkPolicy.postgresCIDR`; with the built-in
  PostgreSQL (`corePostgres.enabled`) instead to a `podSelector` matching
  its pod (`app.kubernetes.io/name: postgres` and the release), and
  `postgresCIDR` is not used (#4047)
- Vault — `tcp/8200` to `networkPolicy.vaultCIDR`; with the built-in
  OpenBao (`coreVault.enabled`) instead to a `podSelector` matching its pod
  (`app.kubernetes.io/name: openbao` and the release), and `vaultCIDR` is
  not used (#4047)
- Keycloak — `tcp/443` to `networkPolicy.keycloakCIDR`; with the built-in
  Keycloak (`coreKeycloak.enabled`) instead `tcp/8080` to a `podSelector`
  matching its pod (`app.kubernetes.io/name: keycloak` and the release),
  and `keycloakCIDR` is not used (#4591)
- Broadcast subchart — `tcp/<broadcast.service.port>` (default 6379) to a
  `podSelector` matching the in-cluster broadcast subchart's selector
  labels (`app.kubernetes.io/name: broadcast`); the rule is conditional
  on `broadcast.enabled: true` and is omitted when the broadcast subchart
  is disabled
- DNS — `udp/53` to the `k8s-app: kube-dns` selector (matches CoreDNS)
- The console address — only when
  `networkPolicy.ingressControllerEgress.podLabels` is set (default
  `{}`, #6612): `tcp/<ingressControllerEgress.port>` (default 8443) to
  the Pods with those labels in `ingressControllerNamespace`. The
  first-start `certificate` check connects to the backplane's own
  address, and the host port or Service in front of the ingress sends
  that connection to the ingress Pod before the rule is checked. This is
  a separate key, not an `extraEgress` item, because a later values file
  that sets `extraEgress` replaces the whole list. Install form 2 sets it
  for RKE2's Traefik (`app.kubernetes.io/name: rke2-traefik`)
- Operator rules — every item of `networkPolicy.extraEgress` (default
  `[]`), added after the rules above, exactly as written (#3516)

Without `extraEgress` the backplane cannot reach the systems it manages
or the AI service, yet `/ready` stays green, because readiness only checks
MEHO's own dependencies. Each item must have a non-empty `to` list:
Kubernetes reads a missing or empty `to` as every destination, so a stray
`- {}` would silently undo the default-deny egress. The schema checks this,
and the template checks it again with `fail`, because Helm, Flux and Argo
CD can all skip the schema (`--skip-schema-validation`). The schema also
accepts only the keys Kubernetes knows in a rule, a `to` item and a `ports`
item, so a typo cannot quietly drop a port limit. Kubernetes leaves
it undefined whether a rule is checked before or after a Service redirect;
Calico / Canal with kube-proxy check it after. So when Vault or Keycloak
sit behind an in-cluster ingress, traffic arrives at the ingress Pod's own
port (Traefik `websecure` 8443), the fixed `tcp/8200` / `tcp/443` rules do
not match, and the operator adds an `extraEgress` rule selecting the
ingress Pods on that port.

An OpenAI-compatible model endpoint (`agent.openai`, #5851) is reached
the same way: there is no fixed rule for it. The operator adds one
`extraEgress` rule, either an `ipBlock` with the endpoint's address range
and port, or, for a model server in the cluster, a `namespaceSelector` +
`podSelector` on the model server's Pods and the container port (for
vLLM 8000), not the Service port. Both examples are in the
`networkPolicy.extraEgress` comment in `values.yaml` and in
`deploy/values-examples/README.md` ("OpenAI-compatible model endpoint").

The `agent.openai` block itself renders `OPENAI_API_KEY` as a
`secretKeyRef` (to `agent.openai.secretName`, or to the
`<release>-agent-openai` Secret that `eso.agentOpenai.enabled` makes from
`<vault.paths.kv>/agent-openai`), and `OPENAI_BASE_URL` /
`OPENAI_DEFAULT_MODEL` as plain values only when they are set. The schema
has no field for the key, so a plain key is refused. `agent.modelBackend`
renders `AGENT_MODEL_BACKEND` (which backend every agent run uses) only
when set; the schema accepts `anthropic`, `openai`, `bedrock` and
`vcf-paif`. Both are off by default, and
then the render is unchanged; `backend/tests/test_chart_openai_endpoint.py`
and a step in `.github/workflows/chart.yml` check both.

The broadcast clause above is an **egress** allowance on the backplane
side. A Pod is ingress-isolated only when *some* NetworkPolicy selects it,
and this policy selects the backplane Pods — not the broadcast store. The
broadcast subchart therefore ships its **own** ingress NetworkPolicy
(`charts/broadcast/templates/networkpolicy.yaml`) selecting the
broadcast Pod and admitting `tcp/6379` only from the backplane Pods (and
any `broadcast.networkPolicy.extraAllowedSelectors`), so the store's
isolation does not depend on the umbrella policy alone.

Ingress is permitted only from the namespace whose
`kubernetes.io/metadata.name` label matches
`networkPolicy.ingressControllerNamespace` (default `ingress-nginx`,
RKE2's bundled controller).

`networkPolicy.ingestAllowedNamespaces` (default `[]`) renders a
**second** ingress rule for **in-cluster webhook senders** delivering to
the inbound event-ingest endpoint (`POST
/api/v1/events/ingest/{source_slug}`, #2881): each listed namespace
becomes an OR-ed `kubernetes.io/metadata.name` peer admitted to
`tcp/8000`, matched on the label kube-apiserver stamps on every namespace
(Kubernetes ≥ 1.22). Empty by default, so the rule is omitted and the
backplane stays default-deny — a sender in another namespace otherwise
has to hair-pin through the ingress hostname. The full operator flow
(enable the knob, register the `event_source`, custody its per-source
secret, point the sender's webhook at the in-cluster Service URL) is the
[In-cluster webhook senders](../deploying.md#in-cluster-webhook-senders)
section of the deploy guide. SaaS-origin senders and the satellite-runner
inbound listener are out of scope — they reach the endpoint through the
ingress hostname, not this rule.

The three egress CIDR fields ship **empty** in `values.yaml`. With
`networkPolicy.enabled: true`, the schema requires the CIDR of each part
you bring yourself (PostgreSQL, Vault, Keycloak) and checks its shape. A
built-in part needs no CIDR: the policy reaches its pod by `podSelector`
(`allOf` rules in `values.schema.json`). So a typo can never quietly
allow a wide subnet.

Operators on clusters running an equivalent mesh-level policy (Istio
`AuthorizationPolicy`, Cilium `CiliumNetworkPolicy`, etc.) can set
`networkPolicy.enabled: false` to skip the chart's NetworkPolicy
entirely; the schema's conditional `if/then` relaxes the CIDR
requirements in that mode so the values overlay does not need to
populate them. Disabling without a replacement policy in place removes
the chart's least-privilege egress story — only do it when an
equivalent control is enforced upstream.

### Migration Job (`templates/migration-job.yaml`)

**Where the migration runs.** The Job below renders only when the install
brings its own PostgreSQL (`corePostgres.enabled: false`). With the
built-in PostgreSQL on, Helm would run this pre-install hook before it
creates the database, so the Job would wait for a database that does not
exist yet and a fresh `helm install` could never finish (#5233). In that
mode the chart renders no Job; the backplane Deployment
(`templates/deployment.yaml`) gets the init container `migrate` instead:

- Same container as the Job: image (with the digest pin), command,
  `envFrom` the backplane ConfigMap, `DATABASE_URL` from
  `postgres.credentialsSecret`, `extraEnv`, the `tmp` emptyDir,
  `extraVolumeMounts`, the container `securityContext` and
  `migrationJob.resources`. It runs in the backplane pod, so it has the
  pod's security context (`runAsNonRoot`, `seccompProfile: RuntimeDefault`;
  with the container's `drop: [ALL]` and no privilege escalation it meets
  the `restricted` Pod Security Standard) and the pod's NetworkPolicy,
  which already lets the backplane reach the database.
  `backend/tests/test_chart_migrate_init_container.py` compares the two
  container specs and checks both modes.
- Every replica runs it before the backplane container starts. The runner
  waits for the database (`MIGRATION_DB_WAIT_SECONDS`, default 300 s) and
  holds a PostgreSQL advisory lock while it migrates, so a second replica
  waits and then changes nothing. An older image (after `helm rollback`)
  leaves a newer schema alone. Details:
  [migrations.md](migrations.md) § "Where the migration runs".
- `migrationJob.backoffLimit` and `ttlSecondsAfterFinished` do not apply;
  the kubelet restarts a failed init container with back-off.
- **Failure semantics.** A failed migration keeps the pod out of Ready.
  `helm install --wait` / `helm upgrade --wait` fail at their timeout. On
  an upgrade with the default `Recreate` strategy (#5024) the old pod has
  already stopped, so MEHO is down until `helm rollback`
  ([rollback.md](../acceptance/rollback.md)). Without `--wait`, Helm reports
  success and only the pod status shows the failure, so install the
  built-in core with `--wait` (the form-2 installer does). Logs:
  `kubectl logs <pod> -c migrate`.

The rest of this section describes the bring-your-own Job.

A Kubernetes `Job` runs as a Helm hook before the Deployment is created
(install) or rolled forward (upgrade). The container executes
`python -m meho_backplane.db.migrate` — the migration runner entrypoint —
which invokes `alembic upgrade head` against the same
`DATABASE_URL` Secret the backplane Deployment consumes. The Job uses
the same image as the backplane (`{{ .Values.image.repository }}:{{ .Values.image.tag }}`)
so the migrations applied match exactly the revision the rolling-out
Deployment expects — a separate migration image would drift.

The backplane pod reads its settings from `<release>-settings`
(`templates/configmap.yaml`), a normal release object, so
`helm upgrade --no-hooks` changes it too and `helm uninstall` deletes it.
The Job runs before Helm creates or changes release objects, so it reads
`<release>-config` (`templates/migrate-configmap.yaml`): a hook with the
same data (`meho.configData` in `templates/_config.tpl`), made just before
the Job. The pod's ConfigMap has a new name because Helm checks who owns
an object before it runs any hook, and refuses to take over the hook
`<release>-config` that an older chart made.

Hook semantics:

| Annotation | Value | Meaning |
| --- | --- | --- |
| `helm.sh/hook` | `pre-install,pre-upgrade` | Runs the Job both on a fresh `helm install` and every `helm upgrade` |
| `helm.sh/hook-weight` | `"-10"` | Runs after the hook ConfigMap `<release>-config` (weight `-20`), which the Job reads, and after the core secrets hooks |
| `helm.sh/hook-delete-policy` | `before-hook-creation,hook-succeeded` | Overwrites the previous Job on retry; GCs the Job once it exits 0. `hook-failed` is **intentionally absent** — failed Jobs stay in the namespace for `kubectl logs` forensics |

Pod spec:

- `restartPolicy: OnFailure` — retry in-place on transient asyncpg
  errors without re-scheduling the whole Pod.
- `backoffLimit: 3` (operator-tunable via `.Values.migrationJob.backoffLimit`) —
  catches transient network blips between the Job pod and PostgreSQL.
  Alembic migrations are idempotent so re-running a partially-applied
  step is safe.
- `ttlSecondsAfterFinished: 600` (operator-tunable via
  `.Values.migrationJob.ttlSecondsAfterFinished`) — Kubernetes-side
  garbage-collection backstop: even if `helm uninstall` is delayed, the
  Job + Pod logs are reaped after the configured window (10 minutes by
  default).
- **No `serviceAccountName`** — unlike the backplane Deployment, the Job
  deliberately omits it (#2391). As a `pre-install,pre-upgrade` hook the
  Job is scheduled *before* Helm creates the chart's normal (non-hook)
  resources, so referencing the chart-managed `meho` ServiceAccount here
  deadlocks a fresh `helm install` (`serviceaccount "meho" not found` on
  every admission attempt until the release times out). The runner needs
  no Kubernetes API access, so the pod falls back to the namespace
  `default` SA and — with `automountServiceAccountToken: false` — mounts
  no token. Annotating the shared `meho` SA as a hook is *not* the fix:
  it backs the running Deployment and a hook-delete-policy would delete
  it out from under that Deployment.
- Same `imagePullSecrets` and pod/container `securityContext` as the
  backplane Deployment (`runAsNonRoot`, `readOnlyRootFilesystem`,
  `drop: [ALL]`), with `/tmp` mounted as an `emptyDir` to keep the
  read-only root invariant.
- `envFrom` reuses the backplane's ConfigMap so any Alembic-relevant env
  vars (pool sizes, timeouts) stay in lock-step; `DATABASE_URL` is
  pulled from `Values.postgres.credentialsSecret` at the `url` key
  exactly like the Deployment does.

**Failure semantics.** When the Job exhausts `backoffLimit`, Helm fails
the release at the pre-install/pre-upgrade hook step. The Deployment is
never created against an unmigrated schema. The failed Job is left in
the namespace; `kubectl logs -n <ns> job/<release>-meho-migrate` shows
the Alembic error (rendered to stderr by the runner as
`migration_failed: <ExcClass>: <msg>`).

**pgvector superuser prerequisite (cold install).** Revision `0003`
(`backend/alembic/versions/0003_create_documents_with_pgvector.py`) runs
`CREATE EXTENSION IF NOT EXISTS vector`, which PostgreSQL only allows a
**superuser** to execute (the `vector` extension is not marked trusted).
The migration Job runs under the app-role `DATABASE_URL`, so a **cold**
install against a least-privilege role fails at this step with
`permission denied to create extension "vector"`. The extension must be
pre-created once by a superuser (or bootstrapped via CNPG
`postInitSQL`) — see the `deploy/values-examples/README.md` § *pgvector
extension prerequisite* and the recorded decision at
`docs/decisions/pgvector-superuser-prerequisite.md` (which rejects a
dedicated `migrationSuperuserDsn` chart value in favour of the documented
prerequisite). The chart does **not** ship a superuser migration DSN. With
the built-in PostgreSQL (`corePostgres.enabled: true`, below) the chart
pre-creates the extension itself, so this step goes away; the migrations
still run as a role that is not a superuser.

### Core secrets Job (`templates/core-secrets-*.yaml`)

Rendered only when a built-in part is on (`corePostgres.enabled`,
`coreKeycloak.enabled` or `coreVault.enabled`); with every part off the chart renders none of these
objects. A pre-install and pre-upgrade hook Job (weight -30) runs
`python -m meho_backplane.core.secrets` from the backplane image and makes
every missing `<release>-core-*` Secret: database passwords, the Keycloak
first-start service account, the three MEHO client secrets, the approval
hand-off key, the Valkey password and a first TLS certificate. It never
changes an existing Secret and prints no value. It runs under its own hook
ServiceAccount, Role and RoleBinding (weight -40, all four phases), which
may create Secrets, read and patch only the `<release>-core-*` names, and
read the Secrets the operator names in values.
Secret table, rules and rights: [core-secrets.md](core-secrets.md).

### Wiring the built-in core to the backplane (`templates/_core-wiring.tpl`, #4047)

The three built-in parts are on by default (chart 0.2.0). With a part on,
the chart derives the backplane's settings for it from the subchart, and
the values keys of the bring-your-own part stay unused. The Keycloak half
is `meho.keycloakSettings` in `_core-keycloak.tpl` (#4591).

| Part on | The backplane gets | Must stay empty (the render stops otherwise) |
| --- | --- | --- |
| `corePostgres` | `DATABASE_URL` from `<release>-core-postgres-meho`, key `url` (`migrate` init container, helm test pod; the running backplane uses `<release>-core-postgres-meho-app`, #5699); NetworkPolicy egress by pod | `postgres.credentialsSecret` (or that name), `eso.enabled` |
| `coreVault` | `VAULT_ADDR=http://<release>-vault:<coreVault.service.port>`, `VAULT_OIDC_ROLE=meho-mcp`, `VAULT_OIDC_MOUNT_PATH=jwt`, `VAULT_SCHEDULER_TOKEN_FILE` from `<release>-core-vault-scheduler` (an optional Secret volume, so the pod starts before the setup Job made it, and the file is read at every use); NetworkPolicy egress by pod | `vault.address`, `config.vaultAddr`; `config.credentialBackend` must be `vault`; `extraEnv` must not set `VAULT_KV_TENANT_SCOPE_PREFIX` empty |
| any part | `APPROVAL_HANDOFF_ENCRYPTION_KEY` from `<release>-core-approval-handoff` while `approvalHandoff.enabled` is unset; `PARAMS_HASH_KEY` from `<release>-core-params-hash` while `paramsHashKey.secretName` is empty (the `migrate` init container and the migration Job get the same key); the Ingress certificate `<release>-core-tls` while `ingress.tls.secretName` is empty | |

With your own PostgreSQL and a separate runtime database login, set
`paramsHashKey.secretName`: the pods and the containers that run
migrations then use the same params hash key.

**Tenant separation.** The setup Job makes one login role, `meho-mcp`, for
every tenant: it copies the token's `tenant_id` into the login, and the
tenant policies allow only `secret/tenants/<that id>/`
([core-vault-init.md](core-vault-init.md)). So the chart leaves
`VAULT_OIDC_ROLE_BY_TENANT` empty, and it never sets
`VAULT_KV_TENANT_SCOPE_PREFIX`: the code default
`secret/tenants/{tenant_id}/` makes the backplane refuse a path outside
the caller's tenant before it asks OpenBao.

**Bring-your-own.** Set `corePostgres.enabled`, `coreKeycloak.enabled` and
`coreVault.enabled` to `false` and fill `postgres:`, `keycloak:` /
`config.keycloak*`, `vault:` / `config.vaultAddr` and the three
NetworkPolicy CIDRs as before. With all three off the chart renders
exactly what it rendered before the built-in core;
`backend/tests/test_chart_bring_your_own_render.py` compares the render of
`deploy/values-examples/values-bring-your-own-fixture.yaml` with a saved
copy, with only the chart version evened out.

**Not wired yet.** Valkey and the backplane keep reading the broadcast
subchart's own `<release>-broadcast-auth`, not `<release>-core-broadcast-auth`:
the subchart cannot read the parent's `core*` switches, so it needs a
`global` value or a subchart value first.

**The scheduler's OpenBao token.** The scheduler renews it itself, every
hour and after each successful read or write
(`backend/src/meho_backplane/scheduler/vault_credentials.py`). If it has
expired anyway, a later run of the setup Job makes a new one, and the
backplane reads the new file without a restart.

### Broadcast subchart (`charts/broadcast/`)

A custom in-tree Helm subchart deploys Valkey 9.x as the
Redis-protocol-compatible activity-broadcast store. ADR 0005 locks the
upstream choice and the workload shape; the subchart is the
implementation of that decision.

| Aspect | Value | Rationale |
| --- | --- | --- |
| Upstream image | `valkey/valkey:9.0-alpine` (Docker Hub) | BSD-3-Clause; Linux Foundation governance; carries Redis 7.2.4's last permissive license forward |
| Slug | `broadcast` (not `redis`) | The protocol contract matters more than the brand |
| Workload | `Deployment` (not `StatefulSet`), single replica | Streams are ephemeral in v0.1; HA via Sentinel/Cluster is v0.2+ |
| Persistence | None (no PVC, `save ""`, `appendonly no`) | Restart-loss of stream history is acceptable in v0.1 |
| Auth | `requirepass` (default on), Secret-sourced via `secretKeyRef` | Defense in depth alongside the ingress policy; `protected-mode` stays on |
| Network isolation | Own ingress NetworkPolicy — `tcp/6379` from backplane Pods only | The parent policy selects the backplane, not the store; the store needs its own selector to be isolated |
| Update strategy | `Recreate` | Single-replica + port-bind constraint makes RollingUpdate worse |
| Probes | TCP `connect` on 6379 | Minimal — avoids coupling to `redis-cli` / `valkey-cli` binary naming variance |
| Service | ClusterIP `<release>-broadcast:6379` (port name `redis`) | In-cluster only; backplane consumes via the operator-facing `BROADCAST_REDIS_URL` env |

The subchart lives unpacked at `deploy/charts/meho/charts/broadcast/`.
The parent `Chart.yaml` declares it as a dependency with
`repository: ""` (the documented Helm shape for an unpacked local
subchart — `helm dependency update` is not required and would fail
trying to fetch from a remote registry). `condition: broadcast.enabled`
lets operators flip the entire subchart off with a single boolean — for
example, on clusters where an external managed Valkey/Redis (Azure
Cache, AWS ElastiCache, GCP Memorystore) is already available. The
v0.2+ `broadcast.externalEndpoint` opt-out lands when the broadcast
feature actually carries cross-deployment streams.

**Schema interaction with the parent.** The umbrella chart's
`values.schema.json` declares a `broadcast` property with
`additionalProperties: false` plus an explicit list of permitted keys,
**plus a permissive `global` property** because Helm injects
`.Values.global` into every subchart's values namespace. Without the
`global` allowance, `helm lint` reports
`at '/broadcast': additional properties 'global' not allowed`. The
subchart's own values.yaml shape is also enforced by Helm independently —
this parent block is the surface visible to the umbrella's `--set` flags.

**Backplane wiring.** When `broadcast.enabled: true` (the default), the
backplane Deployment renders a `BROADCAST_REDIS_URL` env var pointing at
`redis://{{ .Release.Name }}-broadcast:{{ .Values.broadcast.service.port }}/0`.
The env-var name is load-bearing: `Settings.broadcast_redis_url`
(`backend/src/meho_backplane/settings.py`) resolves from
`BROADCAST_REDIS_URL` and falls back to `redis://localhost:6379` when it
is unset, so a chart that injects any other name (the v0.2 `REDIS_URL`
mismatch fixed in #583) leaves the readiness probe's broadcast leg
dialing localhost while the healthy Service is never contacted. ADR 0005
locked `redis-py` as the driver — it parses `redis://` schemes against a
Valkey endpoint unchanged (wire-protocol compatibility carries from
Redis 7.2.4).

**Valkey auth.** `broadcast.auth.enabled: true` (the default)
renders a chart-managed Secret (`<release>-broadcast-auth`, key
`requirepass`) — the password is `broadcast.auth.password` when set, an
operator's `broadcast.auth.existingSecret` when supplied, or a generated
32-char value preserved across upgrades via a `lookup` of the existing
Secret. The store reads it into a runtime config file at Pod start-up (kept
out of the ConfigMap and off the process command line); the backplane reads
the *same* Secret into `BROADCAST_REDIS_PASSWORD`, and
`Settings.broadcast_redis_password` is applied as the `password` kwarg on
both `redis.asyncio.from_url` clients (`broadcast/client.py`). The
`BROADCAST_REDIS_URL` above stays password-free so no secret rides a
plaintext env `value:`. Setting `broadcast.auth.enabled: false` drops the
Secret, the client password, and flips `protected-mode` off so the
NetworkPolicy-gated port still accepts connections.

**Operator-supplied secrets.** The Job + the backplane both consume
`DATABASE_URL` from a Kubernetes Secret named by
`postgres.credentialsSecret` at key `url`. The chart references this
Secret by name only — provisioning it is the operator's job. Production
deployments use **External Secrets Operator (ESO)** to sync the value
from HashiCorp Vault (G2.5-T4 ships the example overlay; G2.6 wires the
ESO ExternalSecret resources). Dev installs may pre-provision the Secret
manually:

```bash
kubectl create secret generic meho-postgres \
  --from-literal=url='postgresql+asyncpg://meho:<password>@<host>:5432/meho' \
  --namespace meho
```

### Result-cache subchart (`charts/result-cache/`)

A second in-tree Valkey 9.x subchart, off by default
(`resultCache.enabled: false`). It holds the full rows behind result
handles, so a burst of large handles can only fill this store, not the
broadcast store that also holds rate limits and approval waits.

- **Shape.** Same as the broadcast subchart: `valkey/valkey:9.0-alpine`,
  one-replica `Recreate` Deployment, no PVC (`save ""`, `appendonly no`),
  read-only root filesystem, `requirepass` from a Secret
  (`<release>-result-cache-auth` or `resultCache.auth.existingSecret`),
  ClusterIP Service `<release>-result-cache:6379`, and its own ingress
  NetworkPolicy (tcp/6379 from the backplane Pods only).
- **Memory ceiling.** `valkey.conf` sets `maxmemory`
  (`resultCache.maxmemory`, default `768mb`) and `maxmemory-policy`
  (`resultCache.maxmemoryPolicy`, default `noeviction`). At the ceiling
  Valkey refuses new result writes; the backplane treats that as "rows not
  stored" and still returns the inline sample. The pod memory limit
  (`1Gi`) sits above the ceiling. The broadcast store is not changed.
- **Values key.** The parent `Chart.yaml` maps `resultCache:` to the
  subchart with `alias: resultCache`. An alias also renames
  `.Chart.Name`, so the subchart helpers pin the resource name to
  `result-cache`. There is no `nameOverride`: the backplane URL, the
  Secret reference, and the egress selector all use the fixed name, and
  the schema rejects the key. The parent chart builds the URL host and
  the Secret name with the subchart's `resultCache.fullname` helper, so
  a long release name that gets cut to 63 characters still matches.
- **Ports.** `resultCache.service.port` only changes the Service's front
  port. Valkey always listens on 6379, and both NetworkPolicies admit
  that Pod port, so a custom Service port does not block the traffic.
- **Config changes roll the pod.** The pod template carries a
  `checksum/config` annotation over the ConfigMap. A new `maxmemory` or
  `maxmemoryPolicy` therefore restarts the pod on upgrade; Valkey reads
  its config at start-up only.
- **Backplane wiring.** When enabled, the backplane Deployment gets
  `RESULT_CACHE_REDIS_URL`, `RESULT_CACHE_REDIS_PASSWORD` (secretKeyRef),
  and `RESULT_CACHE_WRITER_ENABLED` (from `resultCache.writerEnabled`),
  and the parent NetworkPolicy gets an egress rule to the result-cache Pods.
  How reads and writes move between the two stores:
  [result-spill.md](result-spill.md#dedicated-result-cache-store-3639).

**Roll order (result-cache).** Every deploy that turns this on (the
central deploy and any GitOps-managed install) gains one result-cache pod.

1. Set `resultCache.enabled: true` with `resultCache.writerEnabled: false`
   and roll out. Backplane Pods now read the result-cache store first and
   fall back to the broadcast store; they still write to the broadcast store.
2. Check that the backplane can reach the new store. A wrong NetworkPolicy
   drops the traffic without an error, and every result read on the new
   store then misses. Check that `result_cache_reads_total` rises and that
   backplane logs show no `result_handle_fetch_failed` with
   `namespace=v2`.
3. Only after every backplane Pod runs this code, set
   `resultCache.writerEnabled: true` and roll out again. New handles are
   then written to the result-cache store. Old handles stay readable from
   the broadcast store until their TTL ends.

### PostgreSQL subchart (`charts/postgres/`, #4039)

The built-in PostgreSQL of the core. On by default
(`corePostgres.enabled: true`, since chart 0.2.0); an install that brings
its own PostgreSQL sets it to `false`.
Design: the internal core design note, §2 (one database server) and §1
(images, OpenShift).

- **Shape.** One StatefulSet `<release>-postgres` with one replica, one PVC
  (`data`, 10 Gi, `corePostgres.persistence.*`) and a ClusterIP Service
  `<release>-postgres:5432`. Image `pgvector/pgvector:0.8.7-pg17-bookworm`,
  pinned by digest (`corePostgres.image.{repository,tag,digest}`, digest
  wins). The image is built FROM the official `postgres:17-bookworm` image,
  so the official entrypoint runs. PostgreSQL 18 is not used: it moves the
  data directory layout.
- **Two databases, three roles.** One SQL file (`core.sql` in the ConfigMap)
  makes the roles `meho` and `keycloak` (`LOGIN NOSUPERUSER NOCREATEDB
  NOCREATEROLE`, connection limits 60 and 25), the databases `meho` and
  `keycloak`, each owned by its role, takes CONNECT and TEMPORARY away from
  PUBLIC, and creates `vector` in `meho` as the image superuser. It also
  makes `meho_app`, the login of the running backplane (same role
  settings, connection limit 60, `CONNECT` on `meho`, owns nothing); the
  migration, which runs as the owner `meho`, grants it its rights on the
  tables (`docs/codebase/migrations.md`, "The runtime role"). Every
  statement is safe to run twice (`CREATE` is guarded with `\gexec`).
  Passwords reach SQL only as psql variables (`\getenv`).
- **Two paths, one file.** On an empty disk the entrypoint runs `apply.sh`
  from `/docker-entrypoint-initdb.d`. On every pod start, and whenever a
  mounted password changes, the `reconcile` sidecar runs the same
  `apply.sh`. So a regenerated or restored Secret never drifts from the
  live role (the failure shape of a chart regenerating a database password
  while the database keeps the old one). The sidecar waits for the server
  on TCP (the initdb temporary server listens on the socket only), checks
  every 30 s, and connects as `postgres` over the shared socket directory
  (`/var/run/postgresql`, an emptyDir) through initdb's `local all all
  trust` line. It never needs the superuser password.
- **Secrets.** The chart makes no password. It reads
  `<release>-core-postgres-superuser`, `-meho`, `-meho-app` and `-keycloak`
  (key `password`), which the install's secrets Job makes (#4041). The
  superuser Secret is mounted by the `postgres` container alone, as
  `POSTGRES_PASSWORD_FILE`; initdb reads it once. The sidecar mounts only
  the three role Secrets. `corePostgres.existingSecrets.{superuser,keycloak}`
  names operator-made Secrets instead.
- **Logins.** `POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256`: TCP logins
  from inside the pod (127.0.0.1, also `kubectl port-forward`) need a
  password; only the local socket is `trust`. Other pods use
  `scram-sha-256`.
- **User ids.** `runAsUser`/`runAsGroup`/`fsGroup` 999 (the image's
  `postgres` user). `global.openshift: true` leaves the three out through
  the shared helper `meho.core.podSecurityContext`
  (`templates/_core-postgres-helpers.tpl`), so OpenShift picks them;
  `runAsNonRoot`, `seccompProfile: RuntimeDefault`, `drop: [ALL]` and no
  privilege escalation stay. PGDATA is a sub-directory of the mount
  (`/var/lib/postgresql/data/pgdata`), so initdb gets an empty directory it
  owns under any user id; the image's entrypoint fakes a passwd entry for a
  user id it does not know. The root filesystem is read-only, with
  emptyDirs at `/tmp`, `/var/run/postgresql` and a memory emptyDir at
  `/dev/shm`.
- **Probes.** `pg_isready` on `127.0.0.1:5432` for startup (up to 5 min
  for a first setup), readiness and liveness.
- **NetworkPolicy.** Its own ingress-only policy admits tcp/5432 from the
  backplane pods (`networkPolicy.backplanePodLabels`; the `migrate` init
  container runs in the backplane pod, and the helm test pod carries the
  same labels) and the Keycloak pods
  (`networkPolicy.keycloakPodLabels`) of the release. The parent policy
  reaches the database by pod, not CIDR (#4047).
- **Disk lifetime.** The PVC outlives `helm uninstall` (StatefulSet default).
  Delete the PVC and the generated Secrets together, or neither.
- **After a restore.** A restored dump brings the role passwords of the
  dump. Restart the pod after a restore: the sidecar then sets the
  passwords from the Secrets again (it also does so on the next Secret
  change, but not on its own clock).
- **What wires it to the backplane.** Not this subchart, the parent. The
  migration runs as the backplane's `migrate` init container in this mode
  (#5233, see [Migration Job](#migration-job-templatesmigration-jobyaml)),
  with the owner login from `<release>-core-postgres-meho` (key `url`,
  `meho.databaseSecretName` in `templates/_core-wiring.tpl`, #4047) and
  `DATABASE_RUNTIME_ROLE=meho_app`; the backplane container reads
  `DATABASE_URL` from `<release>-core-postgres-meho-app` (parent helpers
  `meho.postgres.*` in `templates/_helpers.tpl`). `postgres.credentialsSecret`
  must stay empty or name `<release>-core-postgres-meho`, and `eso.enabled`
  must be off; the render stops otherwise.

**Helm test.** `templates/tests/test-pgvector.yaml` runs on the same
image (`corePostgres.image`), in both modes, as user 999. It needs no
Bitnami image.

**Bring-your-own render.** With the built-in parts off, a new chart version
must render the same objects as the previous one.
`backend/tests/test_chart_bring_your_own_render.py` renders
`deploy/values-examples/values-bring-your-own-fixture.yaml` and compares it
with `backend/tests/fixtures/chart/bring-your-own-render.golden` (blank
lines and the random broadcast password evened out). A wanted change is
committed with a new copy (`MEHO_UPDATE_CHART_RENDER=1`), so the review
shows it.

**Database tests.** `backend/tests/_pgvector_image.py` gives the
testcontainers database tests the chart's image (`repository@digest` from
`values.yaml`); CI's `MEHO_TEST_PGVECTOR_IMAGE` pins the same digest
through the registry mirror, and a test keeps the two equal.

**CI.** `chart.yml` validates a `corePostgres.enabled=true` render (also
with `global.openshift=true`) with kubeconform. The kind job installs the
release with `corePostgres.enabled=true` in one `helm install --wait
--wait-for-jobs` (#5233): the secrets Job makes the Secrets, and the
backplane's `migrate` init container waits for the new database and runs
every migration as `meho`. No step starts the database by hand. The job
points the readiness probe at `/healthz`, because the kind cluster has no
Keycloak and no Vault and `/ready` stays 503 there; it then checks that
the init container exited 0 and that the `db` check of `/ready` is ok,
runs `helm test`, and checks the roles, the fencing, `vector` and a
reconcile after a changed Secret plus a pod restart.

A second kind job, `helm-test-byo` (#5412), installs the bring-your-own
way at the same time, so the hook Job runs in CI too. It applies the
chart's PostgreSQL objects outside the release (`helm template
--show-only`, plus the three Secrets made with `kubectl`), checks that
`meho` is not a superuser, and installs with `corePostgres` off, as the
namespace admin, with `--wait --wait-for-jobs`. The other flags are the
same as in `helm-test`. One more flag, `broadcast.image.digest=`, lets
kind use the Valkey image the job loaded. The `pre-install` hook Job
runs every migration as `meho`. Helm deletes the Job once it succeeds, so
the job reads Helm's record of the hook run (`helm status -o json`,
`last_run.phase` is `Succeeded`). It also checks that the Deployment has
no init container and that the `db` check of `/ready` reports
`revision=<head>`, then runs `helm test`. The required `helm-test-gate`
needs this job as well as `helm-test`, so a broken bring-your-own install
stops a chart PR. The render tests (the golden render,
`test_chart_migrate_job_no_sa.py`) and
`backend/tests/migrations/test_migrate_runner.py` still cover the Job's
render and its runner.

A third kind job, `rollback-drill`, runs only when a person starts it
(`workflow_dispatch`, input `prior`, for example `v0.44.0`). It is the
rollback drill of `docs/RELEASING.md` section 6b. It reuses the setup of
`helm-test-byo` (kind, loaded images, the database outside the release),
uses Helm 4, and passes one values file to every install and upgrade.
It installs the prior release's published chart and image, then
upgrades to the chart and image of the chosen commit with a readiness
path that answers 404, so the hook Job migrates and
`--rollback-on-failure` rolls the manifests back. It checks that the
upgrade failed on that probe and not for another reason, that the
database moved, that Helm rolled back, and that a new prior pod gets
Ready with the `db` check `db_ahead=true`. Then it rolls forward and
checks `revision=<head>`. On this event `changes` skips, so the other
kind jobs and `helm-test-gate` skip too.

A fourth kind job, `upgrade-from-release` (#5963), runs on every
same-repo pull request that touches the chart. It answers one question:
does an install made with the last release upgrade to this chart with
Helm 4 and server-side apply? `helm-test` and `helm-test-byo` cannot see
this, because they install and upgrade the same new chart with Helm 3.
The job reuses the setup of `rollback-drill`. It finds the newest GitHub
release, installs that release's published chart and image with a plain
`helm install` (Helm 4), then upgrades to the chart of the pull request
with a plain `helm upgrade`, and again with `--server-side=auto
--force-conflicts=true`, which is how the Helm job of RKE2 and k3s runs
it. Each upgrade must finish, the Deployment must run the new image and
the pod must be Ready. The second upgrade starts from the already
upgraded release, so it proves the flags work, not a second jump from the
old chart. `helm-test-gate` needs this job, so a failed upgrade blocks
the merge. The gate asks for it only on a same-repo pull request, because
other events skip it on purpose. Both charts can pin different Valkey
images under one tag, so the job loads the last release's Valkey under
its own tag, `<tag>-prior`.

### Built-in Keycloak subchart (`charts/keycloak/`)

The install can bring its own Keycloak, the login server, so nobody sets
up a realm by hand. It is **on by default** (`coreKeycloak.enabled:
true`, since chart 0.2.0). An install that brings its own Keycloak sets it
to `false`.

**What it needs.** A PostgreSQL (the built-in one, or your own: see
"Your own PostgreSQL" below) and five Secrets that the install's secrets
Job creates. Keycloak only reads them:

| Secret (default name) | Keys | Used for |
| --- | --- | --- |
| `<release>-core-postgres-keycloak` | `password` | `KC_DB_PASSWORD`, the `keycloak` database role |
| `<release>-core-keycloak-bootstrap` | `client_id`, `client_secret` | the temporary admin service account in the master realm |
| `<release>-core-keycloak-admin` | `client_secret` | the `meho-admin` client |
| `<release>-core-ui-auth` | `client_secret` | the `meho-web` client (web console login) |
| `<release>-core-check-runner` | `client_secret` | the `meho-check-runner` client |

Keycloak reads exactly these names. To use your own value, create the
Secret with that name before the install; the secrets Job keeps a Secret
that exists. Only the bootstrap Secret may have another name, through
`coreKeycloak.existingSecrets.bootstrap`, which the secrets Job reads too.
While the built-in Keycloak is on, leave
`corePostgres.existingSecrets.keycloak`,
`keycloakAdmin.clientSecret.secretName`, `uiConsole.secretName` and
`checkRunner.clientSecret.secretName` empty (or set them to the core name):
the subchart cannot read these parent keys, so with another name the
secrets Job would check that Secret, not make the core one, and the
Keycloak pod would wait for it forever. The render stops with one sentence
that names the key and the expected Secret (#4591). The pod does not start
until all five exist.

**Your own PostgreSQL.** With `corePostgres.enabled: false`, Keycloak
connects to the server in `coreKeycloak.database.host` and needs its own
database and role there. Either `coreKeycloak.database.create.enabled`
makes them (a `pre-install,pre-upgrade` hook Job, `database-job.yaml`, safe
to run twice, with an admin login from `create.adminSecret.name`), or your
database team makes them and you name them in `database.name`, `user` and
`passwordSecret`. `database.sslMode` sets the TLS mode; `verify-ca` and
`verify-full` also need `database.caBundle`, a ConfigMap with the CA
certificate that both pods mount. The built-in PostgreSQL keeps the fixed
names, so its render does not change. See
[core-secrets.md](core-secrets.md).

**What it renders.**

| Object | Shape |
| --- | --- |
| StatefulSet `<release>-keycloak` | one pod, `quay.io/keycloak/keycloak:26.8.1` pinned by digest, `start --import-realm`, `KC_CACHE=local` |
| init container `wait-for-database` | the PostgreSQL image; loops `pg_isready -U keycloak -d keycloak` until the database answers, because Keycloak does not retry at start |
| ConfigMap `<release>-keycloak-realm` | `meho-realm.json`, mounted at `/opt/keycloak/data/import` |
| Service `<release>-keycloak` | port 8080, plain HTTP inside the namespace |
| two more paths on the backplane's Ingress (parent chart, `templates/_core-keycloak.tpl`) | on `ingress.host`: `/auth/realms/meho` and `/auth/resources` only (`Prefix`), to the Keycloak Service; `coreKeycloak.ingress.exposeAdmin: true` adds `/auth/admin` and `/auth/realms/master`. One Ingress keeps one set of annotations and one TLS certificate for the host |
| NetworkPolicy `<release>-keycloak` | on by default; admits port 8080 from the backplane pods, the core hook Jobs, the built-in OpenBao and its `vault-init` Job, and `networkPolicy.extraFrom`. The management port 9000 is admitted from no pod |
| NetworkPolicy `<release>-keycloak-ingress` (parent chart, `templates/core-keycloak-networkpolicy.yaml`) | rendered with the Keycloak NetworkPolicy; admits port 8080 from the namespace in the parent's `networkPolicy.ingressControllerNamespace`, for browser and CLI logins. The subchart cannot read that parent key |

**Addresses.** Browsers, the CLI and the `iss` claim use the public URL
`https://<coreKeycloak.hostname>/auth` (`KC_HOSTNAME`,
`KC_HTTP_RELATIVE_PATH=/auth`). `coreKeycloak.hostname` must equal
`ingress.host`; the render fails otherwise. Pods use the Service,
`http://<release>-keycloak:8080/auth`. With
`KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true`, the discovery document fetched
at the Service URL names the public `issuer` and Service-URL
`jwks_uri` and `token_endpoint`, so tokens keep the public `iss`.
`KC_PROXY_HEADERS=xforwarded`, because TLS ends at the ingress.

**Settings that matter.** `KC_DB_POOL_MAX_SIZE=20` (initial and minimum
2), so Keycloak and the backplane fit PostgreSQL's 100 connections. Probes
use the management port 9000: `startupProbe` on `/auth/health/started`
(60 × 5 s, for the build, the schema and the import at the first start),
then `/auth/health/ready` and `/auth/health/live`. Resources: request
250m / 1Gi, limit 1 CPU / 2Gi (the heap is 70 % of the limit). Measured on
kind: about 45 seconds from container start to ready; 168 MiB written to
the container's own disk by the build at start.

**Security.** No `runAsUser`: the image runs as user 1000 in group 0 and
`runAsNonRoot` checks that number. `global.openshift: true` removes
`runAsUser`, `runAsGroup` and `fsGroup` from every security context of the
subchart (OpenShift assigns them), through the shared helper
`meho.core.podSecurityContext`; the image reference uses `meho.core.image`
(both in `templates/_core-postgres-helpers.tpl`). The init container uses user 999 (the
PostgreSQL image has no `USER` line), also removed under
`global.openshift`. `readOnlyRootFilesystem: false` for the Keycloak
container only: the stock image rebuilds under `/opt/keycloak` at every
start. Checked on kind: the pod starts under the `restricted` Pod Security
Admission label, and again with user id 1000650000 in group 0.

#### The realm (`charts/keycloak/files/meho-realm.json`)

Keycloak imports the file at its **first start only**. When the realm
exists, the import is skipped, so a changed file does not change a running
realm. Changes after the first start go through the realm stage of the
bootstrap Job.

The file holds **no secret and no host name**. Keycloak fills every
`${...}` from the pod's environment during the import:

| Placeholder | Value |
| --- | --- |
| `MEHO_REALM_PUBLIC_URL` | `https://<coreKeycloak.hostname>` |
| `MEHO_REALM_TENANT_ID` | `coreKeycloak.firstTenantId` (a UUID; pick one per install and keep it for a move) |
| `MEHO_REALM_TENANT_NAME` | `coreKeycloak.tenantName` (the first tenant's short name, default `main`; goes into `meho_tenant`) |
| `MEHO_REALM_ADMIN_CLIENT_SECRET`, `MEHO_REALM_WEB_CLIENT_SECRET`, `MEHO_REALM_CHECK_RUNNER_CLIENT_SECRET` | the three client Secrets above |

**Groups.** Each group carries the first tenant id and a role:

| Group | `tenant_role` | Other attribute |
| --- | --- | --- |
| MEHO-Readers | `read_only` | |
| MEHO-Operators | `operator` | |
| MEHO-Admins | `tenant_admin` | |
| MEHO-Platform-Admins | (none, and no `tenant_id`) | `platform_admin` = `true` |

**A person is in exactly one of the three role groups.** `MEHO-Platform-Admins`
is not a role group; it only adds `platform_admin`. The mappers take the first
group that has the attribute; with two groups the result is not
predictable. The realm keeps Keycloak's default user profile, which does
not accept attributes it does not declare, so nobody can put `tenant_role`
on a person directly: the claim always comes from the group.

**Clients.**

| Client | Kind | Notes |
| --- | --- | --- |
| `meho-backplane` | confidential, no login flow | the token audience only |
| `meho-cli` | public, device flow | `meho login`; optional scope `offline_access`; offline login idle limit 48 hours (as `bootstrap-clients` with its default `--cli-offline-access`) |
| `meho-cli-approve` | public, authorization code + PKCE (S256) | redirect `http://127.0.0.1:*`; the approval sign-in: its own login flow `meho approval sign-in level` (password, then the one-time code; gives `acr` `meho-approve`), a 15-minute access token and no refresh token |
| `meho-mcp` | public, authorization code + PKCE (S256) | redirect URIs `http://localhost:*`, `http://127.0.0.1:*`; optional scopes `offline_access`, `mcp:read`, `mcp:execute`, `mcp:admin`; offline login idle limit 48 hours |
| `meho-web` | confidential, authorization code + PKCE (S256) | redirect `https://<host>/ui/auth/callback`, after logout `https://<host>/ui/auth/login` |
| `meho-admin` | confidential, service account | realm-management roles `manage-clients`, `manage-realm` (the login flows, #6280) and `manage-users`; with the company login on, the chart adds `manage-identity-providers` (#4592) |
| `meho-check-runner` | confidential, service account | its tokens carry the audience `meho-check-runner`, not `meho-backplane` |

The three main clients people log in with (`meho-cli`, `meho-mcp`, `meho-web`)
have the default scopes `basic`, `roles`, `web-origins`, `acr`,
`profile`, `email` and the eight mappers `meho admin keycloak
bootstrap-clients` sets: `tenant_id`, `tenant_role`, `approver` and
`platform_admin` with the stock User Attribute mapper (`aggregate.attrs`
and `multivalued` false; into the access token and userinfo; `approver`
and `platform_admin` as booleans), `meho-tenants` (the `meho_tenant`
values of all the person's groups as the list `meho_tenants`;
`aggregate.attrs` and `multivalued` true), the audience mappers for
`meho-backplane` and `https://<host>/mcp`, and the `groups` claim.
`meho-cli-approve` has the same default scopes and seven of these
mappers: all but the `https://<host>/mcp` audience. No client has a fixed-value tenant or role mapper. The group model is
the decision in `docs/decisions/login-role-groups.md`.

**Realm settings.** Offline sessions end after 7 days at most
(`offlineSessionMaxLifespanEnabled`). Brute-force detection is on.
Registration is off. `identityProviders` is empty in the file; with
`coreKeycloak.companyLogin.enabled: true` the bootstrap Job adds the
company login (see [core-bootstrap.md](core-bootstrap.md)). `attributes.CreateDefaultClientScopes: "true"` keeps Keycloak's
built-in client scopes (`basic`, `profile`, `roles`, …) even though the
file lists its own `mcp:*` scopes; this attribute needs Keycloak 26.6 or
newer.

#### How the backplane uses it (#4591)

With `coreKeycloak.enabled` on, the chart sets every Keycloak setting of the
backplane itself (helper `meho.keycloakSettings` in
`templates/_core-keycloak.tpl`). The values come from the subchart and the
realm file, not from `config.*` or `keycloakAdmin.*`. The chart also
fills in the Secret names and the check runner client id, so the web
console, the check runner and the Keycloak admin each turn on with one
switch (#4766): `uiConsole.enabled` (with `UI_KEYCLOAK_CLIENT_ID` and the
Secret `<release>-core-ui-auth`), `checkRunner.enabled` (with
`CHECK_RUNNER_CLIENT_ID=meho-check-runner` and the Secret
`<release>-core-check-runner`). `keycloakAdmin.enabled` is not needed:


| Setting | Value |
| --- | --- |
| `KEYCLOAK_ISSUER_URL` | `https://<coreKeycloak.hostname>/auth/realms/meho`, the `iss` of every token |
| `KEYCLOAK_DISCOVERY_URL` | `http://<release>-keycloak:8080/auth/realms/meho`, the Service |
| `KEYCLOAK_AUDIENCE` | `meho-backplane` |
| `KEYCLOAK_CLI_CLIENT_ID` | `meho-cli` |
| `KEYCLOAK_CLI_APPROVE_CLIENT_ID` | `meho-cli-approve` |
| `UI_KEYCLOAK_CLIENT_ID` | `meho-web` |
| `KEYCLOAK_ADMIN_URL` | `http://<release>-keycloak:8080/auth/admin/realms/meho` |
| `KEYCLOAK_ADMIN_CLIENT_ID` | `meho-admin` |
| `KEYCLOAK_ADMIN_CLIENT_SECRET` | Secret `<release>-core-keycloak-admin`, key `client_secret` |

The `KEYCLOAK_ADMIN_*` settings render whether or not
`keycloakAdmin.enabled` is set. `KEYCLOAK_DISCOVERY_URL` is the realm base
URL for the backplane's own calls: the discovery document (keys, readiness
probe, web console endpoints) and the token endpoint (admin client, check
runner, agent runs). The discovery document fetched there names the public
issuer and authorization endpoint and Service-URL keys and token endpoints,
so tokens keep the public `iss`, browsers keep the public login pages, and
no pod calls the public address. The issuer check, `/api/v1/auth-config`
and `/.well-known/oauth-protected-resource` keep the public issuer. With
the built-in Keycloak off, none of this renders: `KEYCLOAK_DISCOVERY_URL`
is absent and every other setting comes from values as before, so a
bring-your-own render is byte for byte the same
(`backend/tests/test_chart_bring_your_own_render.py`).

The render fails with one sentence when the values contradict the built-in
Keycloak:

- `config.keycloakIssuerUrl` or `keycloak.issuer` is set (the chart sets
  the issuer);
- `corePostgres.existingSecrets.keycloak`,
  `keycloakAdmin.clientSecret.secretName`, `uiConsole.secretName` or
  `checkRunner.clientSecret.secretName` names a Secret other than the
  matching `<release>-core-…` one;
- `config.uiKeycloakClientId`, `checkRunner.clientId`, `keycloakAdmin.url`
  or `keycloakAdmin.clientId` is set to anything but the value in the table
  above (or `meho-check-runner` for the check runner). For example
  `uiConsole.secretName must be empty or "meho-core-ui-auth" while
  coreKeycloak.enabled is on: the chart sets it itself.`

Each of these keys is empty by default, so the operator sets none of them.

The schema needs `keycloak.issuer`, `config.keycloakIssuerUrl` and
`config.keycloakAudience` only while the built-in Keycloak is off. It needs
`uiConsole.secretName` and `config.uiKeycloakClientId` (with
`uiConsole.enabled`), `checkRunner.clientId` and
`checkRunner.clientSecret.secretName` (with `checkRunner.enabled`), and
`keycloakAdmin.url` and `keycloakAdmin.clientId` (with
`keycloakAdmin.enabled`) only while it is off. The helm test pod
`test-agent-runtime-config` also runs with the built-in Keycloak and
`agent.enabled`.

**HTTPS inside the cluster.** The realm keeps `sslRequired: external`, and
pods still call the Service over plain HTTP. That works for every pod
address: Keycloak's check (`TokenEndpoint.checkSsl`, Keycloak 26.8.1) looks
at the scheme of the frontend address, which `KC_HOSTNAME=https://<host>/auth`
fixes to https. Without `KC_HOSTNAME` the request's own scheme and source
address decide, and a plain HTTP call from a non-private address would get
"HTTPS required". Both cases are tested against a real Keycloak in
`backend/tests/integration/test_core_keycloak_realm_import.py`
(`sslRequired: all` still passes with the fixed address and fails without
it). Browsers and the CLI come through the ingress, which ends TLS.

**Trust inside the cluster.** With the built-in Keycloak, every call from a
pod to Keycloak is plain HTTP. Nothing on this path is encrypted:

- the signing keys the backplane uses to check every token;
- the client secrets of `meho-admin`, the agents and the check runner, and
  the tokens Keycloak sends back;
- the web console's login code exchange and the user tokens it returns;
- the realm setup Job's bootstrap client secret.

This matters for two reasons:

- `meho-admin` can manage the realm's clients and users. Anyone who reads
  its secret can make any person a MEHO admin.
- Anyone who can serve fake signing keys to the backplane can sign tokens
  that the backplane accepts, for any tenant and any role.

`sslRequired` does not protect this path (see above).

What protects it today:

- The backplane's own NetworkPolicy (`networkPolicy.enabled`, on by
  default) lets the backplane connect only to this release's Keycloak pods,
  on 8080. So a pod elsewhere in the cluster cannot pose as Keycloak. This
  needs a network plugin that enforces NetworkPolicy. Someone who can
  create pods in this namespace can still pose as Keycloak, but that person
  can already read the namespace's Secrets.
- The Keycloak subchart's own NetworkPolicy
  (`coreKeycloak.networkPolicy.enabled`, on by default). Only the
  backplane, the setup Jobs, the built-in OpenBao and the ingress
  controller's namespace (`networkPolicy.ingressControllerNamespace`)
  reach Keycloak on 8080, which also serves the Admin REST API. No pod
  reaches the management port 9000. The ingress hides the admin paths
  from callers outside the cluster.

What an operator can do now:

- Run a service mesh that encrypts traffic between pods (mutual TLS).

A NetworkPolicy controls who can connect. It does not encrypt. Only
encryption helps against someone who can read traffic on the cluster
network, for example from a taken-over node. #4050 decides whether
Keycloak's port 8080 gets TLS, along with OpenBao's port 8200.

**Known limits.**

- The admin console does not work through `kubectl port-forward`: its
  login page uses the public address, and `/auth/realms/master` is not
  routed unless `exposeAdmin` is true. The Admin REST API works through
  the Service and through `port-forward`.

### Built-in OpenBao subchart (`charts/openbao/`, #4044)

The install can bring its own password safe, OpenBao (ADR 0008: OpenBao,
not HashiCorp Vault). It is **on by default** (`coreVault.enabled:
true`, since chart 0.2.0). An install that brings its own Vault sets it to
`false`.
The `vault:` block stays for a Vault you bring yourself. MEHO's names stay
`vault` (`coreVault`, `<release>-vault`, `VAULT_ADDR`): they name the job,
not the product.

**Setup.** The Job `<release>-vault-init-<hash>` starts OpenBao the first
time, stores the unseal key in `<release>-core-vault-unseal`, sets up the
logins, the policies and the tenant separation, and revokes the root token.
The chart refuses `coreVault` without `coreKeycloak`. Details:
docs/codebase/core-vault-init.md.

**What it renders.**

| Object | Shape |
| --- | --- |
| StatefulSet `<release>-vault` | one pod, `quay.io/openbao/openbao:2.7.1` (the plain image, which runs on x86-64-v2 CPUs) pinned by digest, the image's start script with `server` and `SKIP_CHOWN=true`; a 10Gi disk (`persistence.size`) at `/openbao/data`; a second container `unseal` (below) |
| ConfigMap `<release>-vault-config` | `server.hcl` at `/openbao/config`: raft storage, a plain-HTTP listener on 8200 (`tls_disable`), `ui = false`, the `file` audit device with `file_path = "stdout"`. A changed config restarts the pod (checksum annotation) |
| Service `<release>-vault` | port 8200; `publishNotReadyAddresses: true` |
| Service `<release>-vault-internal` | headless, ports 8200 and 8201; `publishNotReadyAddresses: true`. It gives the pod its DNS name, which sets `BAO_API_ADDR` and `BAO_CLUSTER_ADDR` |
| NetworkPolicy `<release>-vault` | on by default; admits port 8200 from the backplane pods, the `vault-init` Job and `networkPolicy.extraFrom` |
| ServiceAccount `<release>-vault` and ClusterRoleBinding `<namespace>-<release>-vault-auth-delegator` | only with `coreVault.authDelegator: true` (default false); the chart's only cluster-wide object |

**A locked pod is not ready.** The readiness check is `bao status`, which
exits 2 while OpenBao is locked ("sealed") or not set up yet. There is no
liveness check: a restart would not unlock it. Both Services still reach a
pod that is not ready, so the setup Job can start OpenBao and the backplane
reports `sealed` instead of "unreachable". The StatefulSet uses
`podManagementPolicy: Parallel`: with the default `OrderedReady`, Kubernetes
waits until the pod is ready before it rolls out a change, so a locked pod
would keep the old version and be replaced, locked again, right after
someone unlocks it. Keep the line: the field cannot be changed after the
first install.

**Unseal after a restart (#4046).** The `unseal` container (same image,
same security settings, `coreVault.unseal.resources`) checks `bao status`
every 5 seconds. When the server is sealed and `/unseal/key` exists, it runs
`tr -d '[:space:]' </unseal/key | bao write sys/unseal key=-` against
`127.0.0.1:8200`. The key file is the Secret `<release>-core-vault-unseal`,
mounted only in this container, `optional: true` and without `subPath`.
The Secret's `key` value is the key alone. White space around it (such as
the line break `echo` adds) is dropped, so the setup Job (`vault-init`),
the installers and an operator restoring by hand can write it either way;
without the `tr`, a key with a line break never unseals.

- The mode is whether the Secret exists; there is no mode value. Secret
  present: self-unseal. Secret absent: "keyholder at boot", the pod stays
  not ready and `/ready` says `vault: sealed`.
- The key goes from the file through a pipe into `bao` on every pass, and
  the call's output is thrown away. The key is never on a command line, in a shell variable or
  in a log, and nothing keeps it: a deleted Secret takes effect on the next
  pass once the kubelet removes the file (about one to two minutes on a
  running pod).
- The log has fixed lines only, printed when the state changes
  (`unseal: unsealed`, `unseal: sealed, no unseal key in /unseal ...`).
- No RBAC, no CronJob. NOTES print the `kubectl get secret` command for the
  key, never the key.
- Switching modes, the trade-off and recovery mode: the operator page
  `docs-site/install/openbao-unseal-key.md`.
- Cluster check: `scripts/ci/check-openbao-unseal.sh <namespace> <release>`
  (pod restart, keyholder mode, server process restart without the Secret,
  and a search for the key in pod logs and `helm get`). Checked on RKE2
  v1.37.1 with the CIS profile, after install and after an upgrade.

**Audit.** OpenBao refuses audit devices made through the API, so the
device is in the config file. The lines go to the container log, which the
kubelet rotates; they count against the container's `ephemeral-storage`.

**A Vault image (tests only).** `coreVault.binary: vault` with a matching
`image` switches the program name, the variables (`VAULT_*`), the paths
(`/vault/...`) and the config: `disable_mlock = true` is written, and the
audit device is left out; the setup Job does not turn one on either.

**`authDelegator`.** A Kubernetes login method checks tokens through the
cluster's TokenReview API, which needs the cluster-wide binding to
`system:auth-delegator`. MEHO does not need it: a test on RKE2 with the CIS
profile proved a login for the setup Job that checks tokens with the
cluster's public keys, with namespace rights only.
The option gives OpenBao its own service account, so the namespace's
`default` account does not get the right.

**Security.** User 100 and group 1000 (the image's `openbao` user), with
`fsGroup` 1000 for the disk; `global.openshift: true` removes all three
through `meho.core.podSecurityContext`. Read-only root filesystem, no
added capabilities, no service-account token (unless `authDelegator`),
`enableServiceLinks: false`. Resources: request 100m / 256Mi, limit
500m / 512Mi. Checked on RKE2 v1.37.1 with the CIS profile and namespace
rights only: the pod starts under the strict pod rules, reaches ready after
a setup and unlock by hand, keeps its data across a pod restart, and the
network rule blocks other pods.

### Metrics scrape wiring (`templates/servicemonitor.yaml`, `templates/prometheusrule.yaml`)

The backplane serves Prometheus exposition at the `/metrics` route
(`backend/src/meho_backplane/metrics.py`, legacy
`0.0.4` content type for universal scraper support), but nothing scrapes
it out of the box. With the chart default `metricsAuth.enabled: true`,
`/metrics` answers only a caller with the bearer token from the Secret
`<release>-metrics-auth`, and the ServiceMonitor below sends that token
([metrics-ready-access.md](metrics-ready-access.md)). Two **optional,
disabled-by-default** Prometheus
Operator resources close that gap (Initiative #2884, #2885):

- `serviceMonitor` (`serviceMonitor.enabled`, default `false`) renders a
  `ServiceMonitor` (`monitoring.coreos.com/v1`) that selects **this
  release's** backplane `Service` by its `app.kubernetes.io/name` +
  `app.kubernetes.io/instance` labels and scrapes the named
  `service.portName` port at `serviceMonitor.path` (default `/metrics`).
  The broadcast subchart's Service carries a different
  `app.kubernetes.io/name`, so it is not matched.
- `prometheusRule` (`prometheusRule.enabled`, default `false`) renders a
  starter `PrometheusRule` with four conservative alerts:
  - `MehoMetricsScrapeAbsent` — `absent(up{job=<fullname>, namespace=<ns>})`;
    fires when Prometheus has **no** target series for this release at
    all (the ServiceMonitor was never picked up, the selector drifted, or
    the Service was removed). A known-but-failing target surfaces as
    `up == 0`, a separate signal the starter set does not cover.
  - `MehoBroadcastPublishErrors` — `rate(broadcast_publish_errors_total[5m]) > 0`;
    the fail-open broadcast publisher swallows dropped events by design
    (`broadcast/publisher.py`), so a sustained nonzero rate is the only
    signal that the activity feed is silently losing events.
  - `MehoBackgroundLoopStalled` (#2888) —
    `(time() - background_loop_last_tick_timestamp_seconds) > (N * background_loop_interval_seconds)`;
    every lifespan background loop stamps
    `background_loop_last_tick_timestamp_seconds{loop}` on each completed
    tick (via `metrics.note_loop_tick`, called at the end of every loop
    body incl. no-op/heartbeat ticks) and re-publishes its cadence as
    `background_loop_interval_seconds{loop}`. That companion gauge lets one
    rule threshold each loop at `N x its own interval`
    (`N = prometheusRule.loopLiveness.missedTicks`) — matched element-wise
    on the `loop` label — without the chart enumerating loop names or baking
    in intervals that would drift from settings. A wedged or dead loop stops
    advancing its stamp while healthy loops move on; the stamp is
    per-process (scraped per-pod), so a single stalled replica fires without
    healthy siblings masking it. Complements — does not replace — the
    sensor-runner watchdog's faster in-process broadcast stall detection
    (`checks/watchdog.py`), which is unchanged.
  - `MehoDocsScopedZeroHits` (#3915) —
    `sum(increase(docs_search_scoped_zero_hits_total{job=<fullname>, namespace=<ns>}[W])) >= T`;
    the docs search service counts every search that requested a `product`
    or `version` and returned no chunks (`docs_search/call_log.py`),
    whatever the collection's scope gates (#3912) did with them. Where they
    went out as hard filters (`scope_forwarded="filters"`), a run of them
    means the filter vocabulary callers send does not match the corpus's;
    with `"soft"` or `"none"` the backend did not filter on them. The
    counter has no labels (`/metrics` can be unauthenticated); the matching
    `docs_search_scoped_zero_hits` warning log line names the collection,
    product, version and `scope_forwarded`
    (`docs/codebase/docs-search.md` § Per-call logs). `T` and `W` are
    `prometheusRule.docsScopedZeroHits.threshold` (default 5) and `.window`
    (default `1h`). The counter counts backend searches, not calls: a local
    `ask_docs` runs one search per expansion variant (up to 4), so one
    scoped ask that finds nothing counts up to 4, and two such asks in the
    window reach the default threshold. A `search_docs` call counts once;
    an upstream ask (#3911) runs no search and never counts.

  The rules are split into groups **by concern** (`meho.scrape`,
  `meho.broadcast`, `meho.loops`, `meho.docs`) so follow-up tasks extend
  them cleanly — a new alert lands as a new group, not an edit to an
  existing group.

Both resources require the Prometheus Operator CRDs
(`monitoring.coreos.com/v1`) to be installed in the cluster; a default
install renders neither and is unaffected. **The `labels` knob on each is
the discovery contract, not cosmetic**: a Prometheus custom resource only
picks up ServiceMonitors / PrometheusRules whose labels match its
`serviceMonitorSelector` / `ruleSelector`. On a kube-prometheus-stack
install that selector defaults to `release: <prometheus-release>`, so
`serviceMonitor.labels` / `prometheusRule.labels` must carry
`release: kube-prometheus-stack` (or the site's equivalent) or the scrape
config / rules are silently never generated. The alert `for` durations
and `severity` labels are operator-tunable under
`prometheusRule.scrapeAbsent` / `prometheusRule.broadcastPublishErrors` /
`prometheusRule.loopLiveness` / `prometheusRule.docsScopedZeroHits` —
`loopLiveness` also exposes `missedTicks`, the per-loop staleness
multiplier `N`, and `docsScopedZeroHits` its `threshold` and `window`.

Render assertions live in `backend/tests/test_chart_observability_scrape.py`
(unit layer, skips where `helm` is absent) and in the `chart.yml`
`validate` job (the authoritative CI gate: renders with both opt-ins on
and greps the load-bearing fields, and re-checks the default render
carries neither resource).

### Safe-by-default values

`values.yaml` deliberately ships **blank** for every field the backplane
cannot start without. Operators MUST override these via `--set` or a
values overlay:

| Field | Why blank |
| --- | --- |
| `image.tag` | v0.1 deploy rule: every install pins an immutable tag, never a moving reference |
| `ingress.host` | Per-environment; no generic placeholder is correct. Required only when `ingress.enabled: true` (the default) — relaxed when ingress is disabled |
| `ingress.tls.secretName` | Per-environment Secret name (cert-manager-managed or pre-provisioned). Required only when both `ingress.enabled` and `ingress.tls.enabled` are true and no built-in part is on; with a built-in part an empty name means `<release>-core-tls`, which the install makes |
| `postgres.credentialsSecret` | Per-environment Secret holding `DATABASE_URL` (ESO-synced from Vault in production). Bring-your-own PostgreSQL only; with the built-in PostgreSQL it stays empty or names `<release>-core-postgres-meho` |
| `vault.address` | Per-environment Vault endpoint. Required only when `config.credentialBackend: vault` (the default) — a `gsm` install leaves it blank (#2231) |
| `keycloak.issuer` | Per-environment Keycloak issuer URL. Not set with the built-in Keycloak (`coreKeycloak.enabled`): the chart derives the issuer and the render fails if one is set |
| `config.keycloakIssuerUrl` / `config.keycloakAudience` / `config.vaultAddr` | ConfigMap env-var mirrors of the above (`backend/src/meho_backplane/settings.py` contract). `config.vaultAddr` is required-when-`credentialBackend: vault`, like `vault.address` |
| `config.backplaneUrl` / `config.mcpResourceUri` | G0.8-T4 (#633). Blank by design: for the common ingress-fronted deploy the chart derives `BACKPLANE_URL=https://<ingress.host>` (scheme follows `ingress.tls.enabled`) and `MCP_RESOURCE_URI=${BACKPLANE_URL}/mcp` via the `meho.backplaneUrl` / `meho.mcpResourceUri` helpers, so the `/mcp` audience resolves without operator action. Set explicitly only when the public URL differs from the Ingress host, or for a non-default MCP mount. When neither resolves (no ingress / empty host, nothing set) the chart `fail`s at `helm template` / `helm install` time with an actionable message naming `config.backplaneUrl` / `config.mcpResourceUri` / `ingress.host` (#2394, in `templates/configmap.yaml`) instead of rendering an empty audience and letting the pod crash-loop at startup on `audience_not_configured` (`_assert_mcp_resource_uri_configured` in `main.py`, still the runtime backstop). There is no `allowNoMcpResourceUri` escape hatch — for a deliberate MCP-less bring-up before ingress/DNS exists, set a placeholder `config.backplaneUrl`; `/mcp` stays per-request fail-closed regardless. The operator must still add a matching Keycloak `oidc-audience-mapper` — see `docs/cross-repo/mcp-client-setup.md` Step 1 |
| `networkPolicy.{postgres,vault,keycloak}CIDR` | Per-environment subnet for each upstream you bring yourself. Required only when `networkPolicy.enabled: true` (the default) — relaxed when networkPolicy is disabled. Not used for a built-in part |

A blank field falls into the typed-schema contract immediately — `helm
install` fails before a single Kubernetes resource is created. The
operator sees the exact missing path (e.g. `at '/vault/address':
minLength: got 0, want 1`) and a single targeted override fixes it.

Conservative resource defaults (`requests: {cpu: 100m, memory: 256Mi}`,
`limits: {cpu: 1000m, memory: 1Gi}`) reflect observed steady-state usage
of the v0.1 chassis (authn/authz traffic + synchronous audit-write fanout);
tune limits up for higher-throughput deployments.

### Full values reference

The complete operator-facing values surface. These two tables are the
authoritative reference (the README links here rather than duplicating
them).

**Operator-required** (MUST be set; the schema rejects empty defaults):

| Path | Type | Notes |
| --- | --- | --- |
| `image.tag` | string | Immutable tag (`sha-<git-sha>` or `v<x.y.z>`); never `:latest`. |
| `image.digest` | string | Optional `sha256:<64 hex>` digest pin. When set, the Deployment + migration Job render `repository@digest` instead of `repository:tag`; empty (default) uses `image.tag`. |
| `ingress.host` | string (`hostname`) | External hostname the chart publishes. Required only when `ingress.enabled: true` (default); skipped when ingress is disabled. |
| `ingress.tls.secretName` | string | TLS Secret (cert-manager-managed or pre-provisioned). Required only when both `ingress.enabled` and `ingress.tls.enabled` are true and no built-in part is on (then empty means `<release>-core-tls`). |
| `postgres.credentialsSecret` | string | Kubernetes Secret holding `DATABASE_URL` at key `url`. Bring-your-own PostgreSQL only; with the built-in PostgreSQL it stays empty or names `<release>-core-postgres-meho`. |
| `vault.address` | string (`uri`) | Vault endpoint, e.g. `https://vault.example.org`. Required only when `config.credentialBackend: vault` (the default); a `gsm` install leaves it blank (#2231). |
| `keycloak.issuer` | string (`uri`) | Keycloak issuer URL (used for `iss` validation + JWKS discovery). Must stay empty with the built-in Keycloak, which sets it. |
| `config.keycloakIssuerUrl` | string | ConfigMap mirror of the above; consumed by the backplane env. Must stay empty with the built-in Keycloak. |
| `config.keycloakAudience` | string | Keycloak client ID fronting the backplane. Not needed with the built-in Keycloak (`meho-backplane`). |
| `config.vaultAddr` | string (`uri`) | ConfigMap mirror of `vault.address`. Required-when-`credentialBackend: vault`, like `vault.address`. |
| `config.credentialBackend` | enum `vault` \| `gsm` | Credential backend a schemeless target `secret_ref` and the `/api/v1/health` federation proof resolve through (#2227). Default `vault` (rendered `CREDENTIAL_BACKEND`). `vault` requires `vault.address` + `config.vaultAddr`; `gsm` requires `gsm.enabled: true` + `gsm.project` (root-level `allOf` conditional). |
| `gsm.enabled` / `gsm.project` | boolean / string | GSM credential backend. Required (`enabled: true` + non-empty `project`) only when `config.credentialBackend: gsm`; inert on a Vault install. Runtime values the backplane reads are `config.gsmProject` (`GSM_PROJECT`) + optional `config.gsmImpersonateSa` (`GSM_IMPERSONATE_SA`). The `gsm.workloadIdentityFederation.*` keys render as `GSM_WIF_*`; a non-empty `audience` switches credential reads onto the calling operator's identity, which makes *background* dispatch (Sensors and the topology-refresh scheduler — the callers that dispatch with no operator JWT at all) need an identity of its own — an ambient pod identity or `checkRunner.*`. A runbook check step is not background dispatch: it runs with the token of the caller who advances the run. Connector `probe()` / `fingerprint()` are **not** covered by either: they carry a non-empty placeholder JWT, so they take the WIF branch and fail the exchange regardless. See `docs/deploying.md` § GSM / Vault-free, `deploy/values-examples/values-gsm-example.yaml` (SA-direct), and `deploy/values-examples/values-gsm-wif-example.yaml` (per-operator WIF). |
| `checkRunner.enabled` / `.clientId` / `.clientSecret.*` | boolean / string / object | In-process check-runner service principal (#2642). `enabled: true` requires a non-empty `clientId` + `clientSecret.secretName`, and wires `CHECK_RUNNER_CLIENT_ID` (plain env) + `CHECK_RUNNER_CLIENT_SECRET` (`secretKeyRef` only). Default `false` renders nothing: background dispatch carries no bearer token and a Sensor whose target needs an operator-context credential read evaluates `unknown`. |
| `networkPolicy.postgresCIDR` | CIDR (IPv4) | Egress CIDR; pattern-validated. Required only when `networkPolicy.enabled: true` (default) and the PostgreSQL is your own. |
| `networkPolicy.vaultCIDR` | CIDR (IPv4) | Same, for a Vault you bring yourself (not used with the built-in OpenBao). |
| `networkPolicy.keycloakCIDR` | CIDR (IPv4) | Same, but not used (and not required) with the built-in Keycloak, which the backplane reaches by podSelector. |

**Common operator overrides** (safe defaults provided; tune as needed):

| Path | Default | Notes |
| --- | --- | --- |
| `replicaCount` | `1` | Single-replica baseline. |
| `updateStrategy` | `{type: Recreate}` | The old pod stops before the new one starts (#5024). `RollingUpdate` only for installs with several pods. See [shutdown-drain.md](shutdown-drain.md). |
| `shutdown.preStopSleepSeconds` / `shutdown.drainSeconds` | `5` / `60` | The `preStop` sleep and the drain limit (`SHUTDOWN_DRAIN_SECONDS`, `UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN`). The grace period is their sum plus 30 seconds. |
| `image.repository` | `ghcr.io/evoila/meho` | OCI repo from the image pipeline. |
| `image.pullPolicy` | `IfNotPresent` | `Always` \| `IfNotPresent` \| `Never`. |
| `service.type` / `service.port` | `ClusterIP` / `8000` | Service shape. |
| `ingress.className` | `""` | Cluster default IngressClass when empty. |
| `probes.liveness.*` / `probes.readiness.*` | `/healthz` / `/ready` httpGet + tuned timings | Operator-tunable; never disabled. |
| `probes.startup.*` | `/healthz` httpGet + 15-min first-boot budget (#2393, #4102) | Operator-tunable; defaulted-on, opt-out by clearing `probes.startup`. Gates liveness/readiness through catalog registration + fastembed preload. |
| `resources.requests` / `resources.limits` | `100m`/`256Mi` / `1000m`/`1Gi` | Conservative chassis baselines. |
| `networkPolicy.ingressControllerNamespace` | `ingress-nginx` | RKE2 default; override per cluster. |
| `networkPolicy.ingressControllerEgress.podLabels` / `.port` | `{}` / `8443` | Labels and Pod port of the ingress controller, so MEHO can reach its own console address (#6612). Empty labels: no rule. |
| `audit.postgresOnly` | `true` | Postgres-only audit sink baseline. |
| `broadcast.enabled` | `true` | Deploys the bundled Valkey broadcast subchart. |
| `corePostgres.enabled` / `coreKeycloak.enabled` / `coreVault.enabled` | `true` | Built-in core parts (#4041), on by default since chart 0.2.0. When on, the core secrets Job makes the missing `<release>-core-*` Secrets; see [core-secrets.md](core-secrets.md). A bring-your-own install sets all three to `false`. |
| `corePostgres.existingSecrets.{superuser,keycloak}` / `coreKeycloak.existingSecrets.bootstrap` | `""` | Your own Secret instead of a made one; the Job only checks its keys. |
| `coreKeycloak.enabled` | `true` | Also deploys the built-in Keycloak subchart (#4040). When true it needs `coreKeycloak.hostname` (equal to `ingress.host`) and `coreKeycloak.firstTenantId` (a UUID). With `corePostgres.enabled: false` it also needs `coreKeycloak.database.host` and a password Secret, or `coreKeycloak.database.create` (a Job makes the database). See [Built-in Keycloak subchart](#built-in-keycloak-subchart-chartskeycloak). |
| `connectors.enabled` | `[]` | Opt-in list; pick from the shipped connector catalog (see [`docs/architecture/connectors.md`](../architecture/connectors.md) — VMware/VCF, NSX, Kubernetes, Vault, Harbor, Keycloak, ArgoCD, GCloud, BIND9, pfSense, and more). |
| `config.ingestJobTimeoutSeconds` | `""` | Async ingest-job watchdog budget override, in seconds (#2318, hardens #2275). Empty (default) omits `INGEST_JOB_TIMEOUT_SECONDS` so the backend's built-in 30-min ceiling applies; set a positive number to raise it for a slow shared executor / large spec fleet. Set via a values file or `--set-string` (bare `--set` coerces to a number and fails the `type: string` schema — as with every `*Seconds` knob here). Non-finite (`inf`/`nan`), non-positive, or malformed values are rejected at the backend (warn + fall back to 30 min), so the watchdog can never be disabled. |

### `values.schema.json` typed contract

The chart ships a **JSON Schema draft-07** contract for `values.yaml`
(Helm's supported dialect). Helm validates the merged `.Values` object
against this schema on:

- `helm lint`
- `helm template`
- `helm install` / `helm install --dry-run`
- `helm upgrade`

Three properties make this the right contract:

1. **`additionalProperties: false` at every object level.** A typo
   (`postgress` for `postgres`) fails at `helm install` time with the
   exact path, not silently at first request when the backplane fails to
   resolve a Vault secret. Helm reports e.g. `at '': additional properties
   'postgress' not allowed`.
2. **`minLength: 1` on every required-but-blank field plus
   `format: uri` / `format: hostname` / `pattern: …` shape validation
   on URLs / hostnames / CIDRs.** The safe-by-default empty placeholders
   in `values.yaml` are intentionally rejected, surfacing the exact field
   the operator must override.
3. **Subchart compatibility.** The umbrella's `properties` map declares
   a `broadcast` key for the in-tree subchart at `charts/broadcast/`, and
   the subchart's own `values.schema.json` (if shipped) is also enforced
   by Helm independently — the parent chart cannot circumvent subchart
   restrictions. A permissive `broadcast.global` allowance is required
   because Helm injects `.Values.global` into every subchart's
   values namespace; omitting it causes
   `at '/broadcast': additional properties 'global' not allowed`.

`helm lint` against the unmodified `values.yaml` **deliberately fails**
with the safe-by-default empty fields. The chart's `validate` job in
[`.github/workflows/chart.yml`](../../.github/workflows/chart.yml) and
[`deploy/values-examples/values-example-lab.yaml`](../../deploy/values-examples/values-example-lab.yaml)
both supply the required overrides; ad-hoc lint invocations pass them via
`--set` or `-f`.

### Example values + ESO patterns

A sanitized example values file lives at
[`deploy/values-examples/values-example-lab.yaml`](../../deploy/values-examples/values-example-lab.yaml).
It targets a lab with PostgreSQL, Vault and Keycloak inside the cluster
and an ingress-nginx controller, and is structured so that other Vault-+-Keycloak-+-Postgres-shaped labs can
copy it, substitute the `<REPLACE: ...>` placeholders, and apply it.

The placeholders are deliberate: every site-specific field
(`image.tag`, the Keycloak realm in `config.keycloakIssuerUrl` /
`keycloak.issuer`, the three NetworkPolicy CIDRs) is left as a
`<REPLACE: ...>` literal that fails the schema's `format: uri` /
`format: hostname` / IPv4-CIDR pattern at `helm install` time. A
forgotten substitution surfaces as `at '/networkPolicy/postgresCIDR':
'<REPLACE: ...>' does not match pattern …` instead of silently rendering
a NetworkPolicy that allows everything (or nothing).

The real values file of each consumer is environment-private and stays
in that consumer's own deploy repo; the example here is the public
template.

**External Secrets Operator (ESO) sync patterns.** The chart references
operator-provisioned Kubernetes Secrets *by name*
(`postgres.credentialsSecret` and, in v0.2, a Keycloak client-secret
Secret). It does not ship a `Secret` template or accept secret values
via `--set`. The recommended sync mechanism is
[ESO](https://external-secrets.io/) with the upstream store of the
operator's choice (for example
[HashiCorp Vault](https://external-secrets.io/latest/provider/hashicorp-vault/)).
Two resources combine to materialise a chart-consumable Secret:

1. **`ClusterSecretStore`** (cluster-scoped pointer at Vault, carrying
   the auth credentials). Created once per cluster by the platform team.
   **Owned by the consumer's GitOps repo**, not this chart — it outlives
   any release and embeds cluster-level Vault credentials.
2. **`ExternalSecret`** (namespaced resource that pulls keys out of the
   upstream store into a target k8s Secret). Two ownership options:
    - **Default (consumer-managed):** the consumer's GitOps repo applies
      the ExternalSecret alongside or before the chart. The chart
      references the resulting Secret by name. This is the usual way.
    - **Opt-in (chart-managed):** flip `eso.enabled: true` in values and
      the chart renders the ExternalSecret(s) itself via
      `templates/externalsecrets.yaml`. The schema requires
      `eso.secretStore.{name,kind}` when `eso.enabled: true`, so a
      misconfigured opt-in fails at install. With the default
      `eso.enabled: false`, `helm template ... | grep -c ExternalSecret`
      returns `0`.

The full ExternalSecret + ClusterSecretStore manifests, the Vault KV
path mapping (`secret/meho/postgres` → `DATABASE_URL`, etc.), and the
end-to-end install ordering (ESO → ClusterSecretStore → ExternalSecret →
wait-for-Secret → `helm install`) are in
[`deploy/values-examples/README.md`](../../deploy/values-examples/README.md).

## Install / upgrade

> For the operator-facing deployment & upgrade guide (cold-install
> prerequisites, Helm-4 SSA upgrade caveats, credential-backend variants),
> see [`../deploying.md`](../deploying.md). This section covers the chart
> mechanics.

The recommended flow uses the example values file rather than long
`--set` strings:

```bash
# Copy + substitute the example into your private deploy repo first
# (see deploy/values-examples/README.md).
helm upgrade --install meho ./deploy/charts/meho/ \
  --namespace meho \
  --create-namespace \
  --set image.tag=sha-<git-sha> \
  -f my-values.yaml
```

With the default values (the built-in PostgreSQL, Keycloak and OpenBao
on), four keys are enough:

```bash
helm install meho ./deploy/charts/meho/ \
  --namespace meho \
  --create-namespace \
  --set image.tag=sha-<git-sha> \
  --set ingress.host=meho.example.org \
  --set coreKeycloak.hostname=meho.example.org \
  --set coreKeycloak.firstTenantId=<a new UUID>
```

The bare-`--set` equivalent for a bring-your-own install (no values
file) — the shape `ci.yml` renders:

```bash
helm install meho ./deploy/charts/meho/ \
  --namespace meho \
  --create-namespace \
  --set image.tag=sha-<git-sha> \
  --set ingress.host=meho.example.org \
  --set ingress.tls.secretName=meho-tls \
  --set corePostgres.enabled=false \
  --set coreKeycloak.enabled=false \
  --set coreVault.enabled=false \
  --set postgres.credentialsSecret=meho-postgres \
  --set vault.address=https://vault.example.org \
  --set keycloak.issuer=https://keycloak.example.org/realms/meho \
  --set config.keycloakIssuerUrl=https://keycloak.example.org/realms/meho \
  --set config.keycloakAudience=meho-backplane \
  --set config.vaultAddr=https://vault.example.org \
  --set networkPolicy.postgresCIDR=10.0.1.0/24 \
  --set networkPolicy.vaultCIDR=10.0.2.0/24 \
  --set networkPolicy.keycloakCIDR=10.0.3.0/24
```

Missing any required override fails the schema validation at install
time with the exact field path — e.g. omitting `--set vault.address=...`
produces `at '/vault/address': '' is not valid uri: relative url`. The
backplane never starts against a misconfigured set of values.

## Verification

```bash
# helm lint passes only with a values overlay or `--set` overrides for every
# required-but-blank field; the bare chart deliberately fails-loud.
# These are the bring-your-own flags of ci.yml's helm-lint-template job:
helm lint deploy/charts/meho/ \
  --set image.tag=test \
  --set ingress.host=meho.test \
  --set ingress.tls.secretName=meho-tls \
  --set corePostgres.enabled=false \
  --set coreKeycloak.enabled=false \
  --set coreVault.enabled=false \
  --set postgres.credentialsSecret=meho-postgres \
  --set vault.address=https://vault.test \
  --set keycloak.issuer=https://keycloak.test/realms/meho \
  --set config.keycloakIssuerUrl=https://keycloak.test/realms/meho \
  --set config.keycloakAudience=meho-backplane \
  --set config.vaultAddr=https://vault.test \
  --set networkPolicy.postgresCIDR=10.0.0.0/24 \
  --set networkPolicy.vaultCIDR=10.0.0.0/24 \
  --set networkPolicy.keycloakCIDR=10.0.0.0/24

# Same flags reproduce the render:
helm template test-release deploy/charts/meho/ \
  --set image.tag=test \
  --set ingress.host=meho.test \
  --set ingress.tls.secretName=meho-tls \
  --set corePostgres.enabled=false \
  --set coreKeycloak.enabled=false \
  --set coreVault.enabled=false \
  --set postgres.credentialsSecret=meho-postgres \
  --set vault.address=https://vault.test \
  --set keycloak.issuer=https://keycloak.test/realms/meho \
  --set config.keycloakIssuerUrl=https://keycloak.test/realms/meho \
  --set config.keycloakAudience=meho-backplane \
  --set config.vaultAddr=https://vault.test \
  --set networkPolicy.postgresCIDR=10.0.1.0/24 \
  --set networkPolicy.vaultCIDR=10.0.2.0/24 \
  --set networkPolicy.keycloakCIDR=10.0.3.0/24 \
  > /tmp/rendered.yaml

grep -c '^kind:' /tmp/rendered.yaml  # expect >= 6

# Negative tests — the chart fails-loud on the misuse cases the schema covers:
helm template test deploy/charts/meho/ 2>&1 | grep -E "minLength|valid"
helm template test deploy/charts/meho/ --set bogus.field=x 2>&1 | grep -i "additional property"
```

## Publish workflow (`.github/workflows/chart.yml`)

The chart is packaged, pushed to OCI, and cosign-signed by
`.github/workflows/chart.yml`. Its `publish` and `verify-anonymous-pull` jobs run on `meho-runners-ci`
(the project's self-hosted runner pool on a dedicated CI cluster,
introduced by #160 + #167). It shares the
hardening conventions of `image.yml`: job-level fork-PR guard (the `validate` job runs on GitHub-hosted `ubuntu-latest`),
SHA-pinned actions with `# vX.Y.Z` comments, a minimum `permissions:`
block (the workflow default is `contents: read`; only the `publish` job
adds `packages: write` and `id-token: write`), per-job
`timeout-minutes`, and a `concurrency:` group (see "Every main commit gets
its image and chart" below).

### Every main commit gets its image and chart

`image.yml` and `chart.yml` put each run in a `concurrency:` group:

- **Push to `main`:** one group per commit (the group name ends with the
  commit sha). A newer push never cancels an older push's run. So every
  `main` commit gets its own image (`:sha-<commit>`) and its own chart
  (`0.1.<date>-<short-sha>`).
- **Pull request:** one group per pull request. A new push to the pull
  request cancels the old run, as before.
- **Tag push (`v*`):** one group per tag, as before.

Why: a merge lands on `main` about every 15 minutes, and the image build
takes about 25 minutes. With one group per branch, each new merge
cancelled the build of the merge before it, and for hours no `main`
commit got its image. Only turning off `cancel-in-progress` would not
fix this. GitHub keeps one waiting run per group, and a newer run
replaces the waiting one.

What it costs:

- Two or three `main` image builds can run at the same time. They use
  the `meho-runners-ci` pool (the same pool as the integration test
  shards), so they take two or three of its runners for about 25
  minutes. The chart jobs on this pool take a few minutes.
  Pull request image builds do not use this pool: since #4626 (step 3)
  they run on GitHub-hosted `ubuntu-latest` runners. A pull request
  build never logs in, pushes or signs, so it needs nothing from the
  internal network. Publishing from `main` and from tags stays on
  `meho-runners-ci`.
- Runs can finish out of order. The moving `:main` image alias then
  points at an older commit for a short time, until the newer run
  finishes. `:main` is never a deploy target: deploys pin
  `sha-<commit>` or a release tag.

### Triggers and locked publish behaviour

| Trigger | Jobs run | Side effects |
| --- | --- | --- |
| `pull_request` against `main` (same-repo PRs only) | `changes`, `validate`, `helm-test`, `helm-test-byo`, `upgrade-from-release`, `helm-test-gate` (the kind jobs skip when no chart file changed) | Lint + render + kubeconform + kind install; no push, no sign |
| `merge_group` | `changes`, `validate`, `helm-test`, `helm-test-byo`, `helm-test-gate` | Full kind install on the merge result; no push, no sign |
| `push` to `main` (every commit) | `validate` -> `publish` -> `verify-anonymous-pull` | Push at calver `0.1.YYYYMMDD-<short-sha>`, cosign-sign, anonymous-pull check |
| `push` of a `v*` tag | `validate` -> `publish` -> `verify-anonymous-pull` | Push at plain semver `<x.y.z>` (leading `v` stripped), cosign-sign, anonymous-pull check |
| `workflow_dispatch` (started by hand) | `rollback-drill` | kind rollback drill (RELEASING section 6b); no push, no sign |
| Fork PR | (skipped at job level) | None — `head.repo.full_name != github.repository` short-circuits |

The `push:` block intentionally has no `paths:` filter — path filtering
applies to both branch and tag pushes when set, which would silently skip
a `v*` tag annotating a non-chart commit. Releases always publish; the
cost of an occasional chart re-publish on a non-chart main push is
negligible.

### Namespace-only install check (#4099)

The chart must install with the rights of a namespace admin (install
form 3). Two checks keep it that way:

- `validate` renders the chart with the default values and with every file
  in `deploy/values-examples/`, and pipes each render into
  `scripts/ci/check_chart_namespace_scope.py`. It fails on any object whose
  kind is not in the script's `NAMESPACED_KINDS` allow-list, and on any
  object in another namespace. A new namespaced kind is added to that list.
- `helm-test` and `helm-test-byo` bind the user `meho-installer` to the
  built-in `admin` role in `meho-test` only, then run `helm install` and
  `helm test` with `--kube-as-user meho-installer`.

### Version stamping

Inline Python (with the standard-library + PyYAML on the runner) reads
`Chart.yaml`, rewrites `version` and `appVersion` in place, and re-dumps
the file before `helm package` runs. The chart's `name` field stays
`meho-chart` (set permanently in-tree); only `version` and `appVersion`
are workflow-stamped. The post-stamp `cat` of `Chart.yaml` lands in the
workflow log so operators can confirm the published metadata.

### OCI push and signing

`helm push <tgz> oci://ghcr.io/evoila` lands the artefact at
`ghcr.io/evoila/meho-chart:<version>` because Helm derives the basename
from `Chart.yaml`'s `name` field. The push step parses the `Digest:
sha256:...` line from Helm's stdout and exposes it as a step output;
`cosign sign --yes "ghcr.io/evoila/meho-chart@<digest>"` then signs the
chart by digest under the same keyless OIDC identity as the image — the
operator-facing verification command shape is identical between the two
packages (one workflow file path differs from the other, matched by the
`--certificate-identity-regexp`).

### Anonymous-pull verification

A dedicated `verify-anonymous-pull` job runs after `publish` on main / tag
pushes. It installs Helm in a fresh job context and intentionally does
**not** call `helm registry login`. It runs Helm with a new, empty `HOME`
folder (and XDG folders), so no login left on the self-hosted runner can
be used. `helm pull oci://ghcr.io/evoila/meho-chart --version <ver>` from
that empty environment can only succeed if the GHCR package is public
— a successful pull is the DoD signal.

### First-time public-package step

GHCR creates a new package PRIVATE by default. The first time
`chart.yml` pushes to `ghcr.io/evoila/meho-chart`, the
`verify-anonymous-pull` job will fail with `unauthorized` until a
maintainer flips visibility to public **once**:

```bash
gh api --method PATCH /orgs/evoila/packages/container/meho-chart \
  -f visibility=public
```

(Or via the GHCR UI: org -> Packages -> meho-chart -> Package settings ->
Change visibility -> Public.) The workflow itself cannot do this safely
from CI — visibility is org-scoped and changing it from a workflow would
require a PAT with org-admin scope, which the `GITHUB_TOKEN` lacks. The
image package at `ghcr.io/evoila/meho` had the same one-time gate
documented in `image.yml`'s header comment.

### Verification commands (operator copy-paste)

The published-chart's verification commands live in
[`backend/README.md`](../../backend/README.md) (sections "Verifying chart
signatures" and "Pulling the chart anonymously"), alongside the image's
equivalent commands so an operator learns one verification pattern for
both artefacts. The workflow itself also emits the verification block
into `GITHUB_STEP_SUMMARY` on every successful publish.

## PR-level CI (`.github/workflows/ci.yml`)

`ci.yml` is the central per-PR test harness. Every PR targeting `main`
runs the toolchain jobs in parallel, and so does every merge-queue run.
A push to `main` starts no `ci.yml` run (#6387). Every pull request
reaches `main` through the merge queue, except the advisory path in
`docs/RELEASING.md`, which the nightly run covers. The queue run already ran
the full matrix on exactly that code. A run on every push would only
repeat it, take heavy runners and be cancelled by the next merge. The nightly run on
`main` keeps the caches on `main` warm.

`backend/tests/test_ci_main_push.py` pins this. Branch protection consumes the
required jobs' status per
`branches/main/protection.required_status_checks.contexts` —
re-verified after the 2026-05-20 #698 promotion of the integration
lane, the structural corrective to the v0.2 / G3.4 green-but-hollow
incidents #634 / #697.

A failed Docker Hub login does not fail a job. Every "Docker Hub login" step
in `ci.yml` has `continue-on-error: true`. The test images come through the
Harbor image proxy (the step "Read the CI repository secrets" sets the
`MEHO_TEST_*_IMAGE` variables), so the login only
adds pull headroom on Docker Hub. A short network problem on the way to Docker
Hub then costs nothing, and cannot throw a pull request out of the merge queue.
`backend/tests/test_ci_dockerhub_login_soft_fail.py` pins this.

Since #3251 the required unit lane is **sharded**: the required context
`Python (ruff + mypy + pytest)` no longer maps to one monolithic job but
to a **fan-in** (`python-unit-lane`) over a lint job (`python-lint`) and a
6-way pytest matrix (`python-unit-shard`). The required-context
_string_ is unchanged, so branch protection / the ruleset are untouched —
see [Sharded unit lane (#3251)](#sharded-unit-lane-3251) below.

### What runs on a pull request, in the merge queue and at night

The full set of tests runs once before a merge: in the merge queue. A pull
request run is lighter.

| Run | What runs |
| --- | --- |
| Pull request | Lint and type checks, the unit shards (or the one-connector run, or the tests the test map picked), the timing tests, Go, Helm, the snapshot check, the template check, the compare job, and the migration tests when migrations change. The four integration shards do **not** run. The required check `Python (integration testcontainers)` still reports and passes, and its summary says: "The integration tests run in the merge queue." When the pull request adds or changes integration test files, those files run (see the next section). |
| Merge queue group | Everything, with the four integration shards, for every group: a docs-only group and a group with no backend change too. The `changes` job reads no diff in the queue. |
| Nightly run | Everything, always. The detector never reads a diff. |

The four integration shards were 52 of the 175 runner minutes of a pull
request run (30 percent), and the queue ran them again before every merge.
The number to watch: merge queue runs that fail in an integration shard
for a pull request whose own run did not run them. The goal is under 1 in
25 merges.

Tests: `backend/tests/test_ci_integration_in_merge_queue.py` checks the job
gates for each event and runs the real fan-in step and the real detect step.

### Integration tests of a pull request

A pull request from a branch of this repo that adds or changes a file
under `backend/tests/integration/` runs that file before the merge queue.
Before this, such a test ran for the first time in the merge queue, and a
mistake in the test took the pull request out of the queue.

- The step "Pick the integration tests of this pull request" in the
  `changes` job runs `backend/tests/_integration_pr_select.py` on the
  changed files. It writes the outputs `integration_pr_legs` and
  `integration_pr_files`.
- No changed file there: nothing runs, and the job
  `python-integration-pr` is skipped.
- 1 to 5 changed test files (`test_*.py`): one job runs exactly those
  files (`Python integration tests of this pull request (files)`). It takes about
  4 minutes of set-up (most of it the image pull) plus the time of the
  files; most files take under 30 seconds.
- More than 5 changed test files: the shards of the merge-queue split that
  hold them run (`Python integration tests of this pull request (N)`, N
  is the shard number).
- A changed shared helper there (a file whose name does not start with
  `test_`, whatever its ending, for example `conftest.py`, a file in
  `_fixtures/` or a `.md` file): all four shards run.
- A deleted test file runs nothing. A path that is not plain (letters,
  digits, `_`, `-`, `.`, `/`) runs all four shards. When the diff or the
  tool fails, all four shards run too.
- The job uses the steps, the images and the settings of
  `python-integration-shard` (YAML anchors `integration-*` in `ci.yml`),
  on `meho-runners-ci-heavy`, the pool of the pull request's unit shards.
  It reads the same repository secrets as those shards; it adds no secret,
  no trigger and no permission.
- The required check `Python (ruff + mypy + pytest)` (`python-unit-lane`)
  needs the job. When files were picked, the job must pass. When nothing
  was picked, the job must be skipped. Any other result is red.
- A pull request from a fork never starts it: the pick step and the job
  both check that the branch is in this repo.
- The merge queue and the nightly run do not run this job. They run the
  four integration shards as before.

Tests: `backend/tests/test_ci_integration_on_pull_request.py`.

### When a test runner dies (memory lines in the job log)

Sometimes a test job ends with "lost communication with the server" and no
failed test. The runner container was most likely killed because it ran out
of memory. The files of the container are gone, but GitHub keeps the job log
lines it already got.

So the unit shards, the coverage shards and the integration shards print
memory lines into the log of their pytest step. The sampler is
`scripts/ci/memory_sampler.sh`:

- One line every 15 seconds, starting with `[memory]`: the time, the
  memory in use (without the file cache that the kernel frees first), the
  limit, and the pytest worker with the most memory.
- Each process that runs tests writes its process id and its running test
  to a small file in `MEHO_CI_PROGRESS_DIR` (the hook
  `pytest_runtest_protocol` in `backend/tests/conftest.py`). The sampler
  reads the memory of only these processes, so a bigger process that is not
  a pytest worker is never named.
- Above 85 % of the limit, the line is followed by one line for each worker:
  its memory and the test it runs at that moment. Without progress files
  the line says so.
- The lines are not in a log group: a group would also hide the test output
  that comes between them. Search the log for `[memory]` instead.

Where to look when a runner dies: open the log of the pytest step, go to
the end, and read the last `[memory]` lines. If memory was high, the lines
under it name the tests that ran. The "Print peak memory" step at the end
of the job does not run when the runner dies, so these lines are the only
trace. The integration shards have no "Print peak memory" step; a short
"Stop memory sampling" step ends the sampler there.

### Merge queue (#769, #3253)

Every workflow that owns a required status check triggers on
`merge_group` in addition to `pull_request`: `ci.yml`,
`security-scan.yml`, `secret-scan.yml`, `dependency-license-check.yml`
(all landed with #769), `chart.yml` (closed by #3253) and
`migration-heads.yml` (#4204, see `docs/codebase/migrations.md`). Except `ci.yml`, they also run on `push`.
The `merge_group` event fires when a PR is admitted to the GitHub merge
queue and runs the check matrix against the **synthesised merge
commit** — PR head + current `main` tip + any PRs ahead in the queue. A
merge that would break `main` fails in the queue and never reaches
`main`, ending the inherited-red episodes from 2026-05-20/21 where
cancelled post-merge CI allowed broken combinations to land silently.

**Why the queue is worth enabling — two distinct wins:**

- *Inherited-red race.* Without the queue, two independently-green PRs
  can merge in sequence and produce a broken `main` (each was tested
  against an older tip). The queue tests the **actual** merge result of
  each admission, so a semantically-broken combination is caught before
  it lands.
- *Changelog-churn / full-relap cost.* Today every force-push to a PR —
  including the mechanical rebases that resolve `[Unreleased]`
  CHANGELOG-union conflicts when a sibling PR merges first — reruns the
  **entire** check matrix on that PR. On a busy day the same PR pays for
  many full laps it did not semantically change. The queue replaces that
  with a single batched rebase-test-merge against the queued tip: one
  authoritative lap per batch instead of N redundant laps per PR. This
  is the code-side lever for the CI capacity of the lab.

**Required-check → workflow map** (branch protection on `main`,
`branches/main/protection.required_status_checks.contexts`, 11
contexts). Enabling the queue means every one of these must report on
`merge_group` refs — a required check that never reports on a queue ref
hangs the queue forever:

| Required context | Owning workflow | Reports on `merge_group`? |
| --- | --- | --- |
| `Python (ruff + mypy + pytest)` | `ci.yml` | yes (#769) |
| `Python (integration testcontainers)` | `ci.yml` | yes (#769) — since #5384 the `python-integration` fan-in over four integration shards carries it |
| `Python (database migrations)` | `ci.yml` | yes (#769) — `changes` job emits `true` on non-PR events |
| `Go (golangci-lint + go test)` | `ci.yml` | yes (#769) |
| `Helm (lint + template + kubeconform)` | `ci.yml` | yes (#769) |
| `Semgrep SAST` | `security-scan.yml` | yes (#769) |
| `TruffleHog Secret Scan` | `secret-scan.yml` | yes (#769 trigger; #3307 scan-range fix) — see caveat below |
| `Python License Check` | `dependency-license-check.yml` | yes — `changes` + job-level `if:` |
| `NPM License Check` | `dependency-license-check.yml` | yes — same shape |
| `helm install + helm test (pgvector preflight)` | `chart.yml` | **yes (#3253)** — the `helm-test-gate` aggregator (`if: always()`) is the required context and fails closed |
| `Migration chain (single head)` | `migration-heads.yml` | yes (#4204) — no path filter on `pull_request` and `merge_group`; when a migration lands on `main`, the `push` trigger of `migration-heads.yml` (the only run this check has on a push to `main`) also posts a fresh check run under this name on every open PR that adds a migration (`scripts/ci/recheck_migration_prs.py`). The operator registered the context after #4204 landed. |

Two shapes are load-bearing for queue compatibility and appear across
these workflows:

- **No `paths:` filter on the `pull_request` or `merge_group` trigger of a
  required-check workflow.** (A filter on `push` to `main` is fine:
  `migration-heads.yml` and `dependency-license-check.yml` have one there.)
  A workflow
  skipped by a path filter leaves its required context stuck at
  "Expected — waiting for status" and blocks the merge (the #2140
  skipped-vs-pending trap). Instead each conditional workflow always
  triggers, a lightweight `changes` job detects relevance, and the
  expensive jobs are gated by a job-level `if:` — a job skipped via `if:`
  reports **Success** and satisfies the required check. `chart.yml` adds
  one more layer: an `always()` `helm-test-gate` aggregator carries the
  required-context *name* and explicitly re-checks the upstream job
  results so a skipped-because-a-dependency-failed run cannot masquerade
  as green.
- **Concurrency scoped so a queue run is never cancelled.** Each
  workflow's `concurrency` group is suffixed with
  `${{ github.event_name }}` and sets
  `cancel-in-progress: ${{ github.event_name != 'merge_group' }}`. A
  cancelled queue check fails the merge attempt and drops the PR out of
  the queue, so `merge_group` runs are never cancelled; `pull_request` /
  `push` runs still cancel their own predecessors as before. In
  `chart.yml` a push to `main` has its own group per commit, so nothing
  cancels it (see "Every main commit gets its image and chart").
- **The runs of a dropped group are cancelled.** GitHub does not stop the
  runs of a group that leaves the queue. `merge-queue-cleanup.yml` (#5292)
  does it, so the runs stop using our runners. It runs
    `scripts/ci/merge_queue_cleanup.sh` every 5 minutes on a GitHub-hosted
    runner and covers every workflow. A dropped group's run goes on until
    the next sweep cancels it. It cancels an open merge-queue run
    only when the run's commit is not in the queue (GraphQL `mergeQueue`),
    its queue branch is gone, and its commit is not on `main` (the merge
    base of the commit and `main` is not the commit itself). Right before
    each cancel it reads the queue and the run's branch once more, in case
    a new group took the same commit or branch. A failed read stops the
    sweep. The reads and the cancel are separate calls, so a wrong cancel
    is very unlikely, not impossible. Only the sweep job may cancel; the
    dry run on a pull request has a read-only token.
  - No job of a merge-queue run waits on a runner only to watch the run.
    Before, a `merge-queue-watchdog` job in `ci.yml` did that. It held a runner of the main pool for the whole queue run (about
    1,040 runner-minutes a day), and once it cancelled a run whose other
    jobs had passed, so the pull request fell out of the queue.
    `test_no_merge_group_job_only_watches_the_run` in
    `backend/tests/test_ci_merge_queue_cleanup.py` keeps it so.
- **Third-party actions that derive their own scan range must be told
  the `merge_group` range explicitly.** A `merge_group` trigger makes the
  workflow *run*, but an action that computes its diff from the event
  payload can still misfire: the TruffleHog action's dispatch handles
  only `push` / `pull_request` / `workflow_dispatch` / `schedule`, so on a
  `merge_group` event its `BASE`/`HEAD` stay empty and it falls back to a
  full-filesystem scan of the whole tree — which, with
  `--results=verified,unknown`, trips `--fail` on pre-existing unverified
  fixture findings and ejected the first real queue entry `failed_checks`
  (#3306 → #3307). The fix passes `base: ${{ github.event.merge_group.base_sha }}`
  / `head: ${{ github.event.merge_group.head_sha }}` so the queue ref is
  scanned as a `base..head` diff; both expressions are empty off the
  queue, preserving PR/push behaviour. When adding any range-deriving
  action to a required-check workflow, check its `merge_group` handling —
  the trigger alone is not enough.
- **The TruffleHog scanner container image is digest-pinned.** The action shells out to `docker run "${IMAGE}:${VERSION}"`,
  defaulting `VERSION` to the mutable `:latest` tag — so the required
  secret-scan gate would otherwise run whatever `:latest` resolves to at
  pull time. `secret-scan.yml`
  now sets a job-level `TRUFFLEHOG_VERSION: <ver>@sha256:<digest>` and
  feeds it to both the warm-cache pre-pull and the action's `version`
  input, so both reference the same digest-pinned image. The action's
  `uses:` SHA is bumped weekly by Dependabot (github-actions ecosystem);
  Dependabot cannot resolve a digest held in a `with:`/`env:` value, so
  the pinned scanner digest is bumped in lockstep in the same PR (the job
  `env:` comment carries the `imagetools inspect` command that resolves
  the new digest).

`chart.yml` additionally guards its `publish` and `verify-anonymous-pull`
jobs to `github.event_name == 'push'` (was `!= 'pull_request'`), so a
queue admission validates the merge result at full depth **without**
packaging or pushing a chart to GHCR — the merge has not happened yet.

**The queue is on.** The `protect main` ruleset has the `merge_queue`
rule (squash, all checks green, up to 10 entries merged together;
`gh api repos/evoila/meho/rules/branches/main`). The 11 required contexts
above live in classic branch protection
(`branches/main/protection.required_status_checks.contexts`), and the
queue waits for them on the merge ref. Repo settings and rulesets are
changed by a maintainer, never by a pull request.

### Matrix

| Job | Surface | Steps |
| --- | --- | --- |
| `python-lint` (`Python lint + typecheck (ruff + mypy)`) | `backend/src/` + `backend/tests/` | `uv sync --locked --all-groups` -> `ruff check` -> `ruff format --check` -> `mypy --strict`. Non-required; whole-tree, unshardable-by-file, runs once on a GitHub-hosted runner (#3251, #4626). |
| `python-unit-shard` (`Python unit shard N/6`) | `backend/` unit + acceptance subtree, split 6 ways | `pytest -n 3 --dist loadscope --maxfail=1 --timeout=180 --timeout-method=signal` over a deterministic file set split by measured time (excludes `tests/integration/` and `tests/migrations/`; `-n 3` per shard for CPU/memory headroom — see [runner-CPU rule](#runner-cpu-rule)). Non-required matrix (#3251). A pull request that changes one connector runs one leg instead (`Python unit tests for connector <name>`, see [One-connector unit run](#one-connector-unit-run-5297)). Another pull request may run one leg with the tests the test map picked (`Python unit tests picked by the test map`, see [Test map run](#test-map-run-5642)). |
| `python-outside-backend` (`Python tests that read files outside backend`) | the backend tests that read files outside `backend/` | Runs only on a PR with no `backend/` change (`backend_python=false`) that is not docs-only. `pytest -n 3` over the files that `backend/tests/_outside_backend_tests.py` finds, on a GitHub-hosted runner. Non-required; the fan-in requires it on that path (#5296). See [No-backend path (#5296)](#no-backend-path-5296). |
| `python-light-tests` (`Python light tests (CI files, chart, docs)`) | the unit test files that read only CI files, the chart or the docs | Runs whenever the unit shards run (backend change, merge queue, nightly run). `pytest -n 3` over the fixed list in `backend/tests/_light_tests.py`, then the skip check. The six shards leave these files out on a full run. GitHub-hosted runner, `meho-runners-ci` in the merge queue (GitHub-hosted there too when `MEHO_CI_QUEUE_LIGHT_HOSTED` is `on`). Non-required; the fan-in requires it on a backend change. See [Light tests](#light-tests). |
| `python-unit-lane` (`Python (ruff + mypy + pytest)`) | fan-in | `needs: [changes, python-lint, python-unit-shard, python-unit-shard-second-site, python-unit-shard-third-site, python-unit-shard-hosted, python-outside-backend, python-light-tests, python-integration-pr]`; **required check** — fails iff lint, any shard or the light tests failed, the integration tests of the pull request did not pass when they ran (or the detector is not green). Carries the exact branch-protection required context so the ruleset is untouched; reports success-by-skip on a docs-only diff; on a no-backend diff it requires `python-outside-backend` to pass. |
| `python-integration-shard` (`Python integration shard N/4`) | `backend/tests/integration/`, split 4 ways | `uv sync --locked --all-groups` -> `pytest -x -rs` over a file set split by measured time, against pgvector / valkey / k3d / vcsim / vault testcontainers via DinD. No xdist inside a shard. Non-required matrix (#5384). Runs only in the merge queue and in the nightly run, never on a pull request. |
| `python-integration` (`Python (integration testcontainers)`) | fan-in | `needs: [changes, python-integration-shard]`; **required check (#698)** so the lane that exercises real connector dispatch can no longer ship red. Runs on every event, also on a fork PR. On a pull request it passes with the summary line "The integration tests run in the merge queue." In the merge queue and at night it fails when any shard failed, was cancelled or skipped, or the detector is not green. |
| `python-integration-pr` (`Python integration tests of this pull request`; each leg adds its value: `(files)`, or the shard number `(N)`) | the integration test files a pull request adds or changes | Same steps and settings as `python-integration-shard`, on `meho-runners-ci-heavy`. Only on a pull request from this repo that changed integration test files; see [Integration tests of a pull request](#integration-tests-of-a-pull-request). `python-unit-lane` needs it. |
| `python-timing-tests` (`Python timing tests (non-blocking)`) | test files with a `slow_runner_tolerant` test | Runs only the tests that compare real elapsed time with a wide fixed limit (`tests/_time_limits.py`). The required unit and integration shards set `MEHO_SKIP_TIME_LIMITS=1`: those tests still run there, but their time limit does not fail the job. Not a required check, and `continue-on-error`, so a busy runner cannot block a merge with a time limit (#6270). |
| `python-migration-tests` (`Python (database migrations)`) | `backend/tests/migrations/` | `pytest` over the migration suite, with a pgvector testcontainer. **Required check.** Runs in the merge queue and in the nightly run. On a pull request it runs only when the `changes` job gives `migrations=true`, else it skips and reports success. See [Migration test path rule](#migration-test-path-rule). |
| `go-lint-test` (`Go (golangci-lint + go test)`) | `cli/` | `golangci-lint` (v9 action, golangci-lint v2) -> `go build ./...` -> `go test -race -cover ./...` |
| `go-test-windows` (`Go tests on Windows (private files)`) | `cli/internal/privatefile/`, `cli/internal/auth/` and `cli/internal/cmd/` | `go test` of `cli/internal/privatefile`, of only the four lock tests of `cli/internal/auth` (the login file and the config file), and of only the config file tests of `meho login` and `meho tenants use` (in `cli/internal/cmd` and `cli/internal/cmd/tenants`) on a `windows-latest` runner, so the Windows rights of private files are tested on Windows. Runs only on a pull request, and its test steps run only when the pull request changes a file under `cli/` (or `ci.yml`); any doubt runs them. On every other event it skips by its own `if:`, which counts as success, so it can be a required check. |
| `helm-lint-template` (`Helm (lint + template + kubeconform)`) | `deploy/charts/meho/` | `helm lint` -> `helm template` -> `kubeconform --strict --kubernetes-version 1.28.0` |

Time limits in tests come in two kinds (`backend/tests/_time_limits.py`):

- `check_time_limit` with the `slow_runner_tolerant` marker: the required
  shards turn the limit off, and only the `python-timing-tests` job
  above checks it (#6270).
- `wallclock_limit(seconds)`: the limit counts in every job, but it is
  multiplied by `MEHO_TIME_LIMIT_FACTOR`. The pytest steps of the unit
  shards and the integration shards set it to 3 on a pull request and in
  the merge queue, and to 1 on the nightly run and on a run started by
  hand, so the real limits are checked once a night and in each run by
  hand (#7220). Unset means 1. A test that waits for a condition with a
  timeout takes the timeout from it too.
  `test_time_limits.py` fails when a test file gets a new `assert` that
  compares a measured time (`elapsed`, `took`, `duration`, a name ending
  in `_ms`, `monotonic()`, `perf_counter()`, `loop.time()`) with a
  number without the helper. The files that still do it are listed
  there with their count, and the counts may only go down.
  Only the integration tests are left on that list.
- `fastest_times(runs, good_enough)`: for a test that times code that
  runs for well under a second, such as the speed tests of the redaction
  rules. A busy runner can pause the test during one run, and that one
  time is then far too long. The helper times each run up to three times
  and keeps the fastest time of each. It stops as soon as `good_enough`
  accepts the times, so quick code is timed once. A test that compares
  two times (twice the text takes about twice the time) times both texts
  this way.

The nightly coverage job (`python-coverage`) sets `MEHO_TIME_LIMIT_FACTOR`
to 3 at every run, because coverage makes the code slower. The unit
shards of the same nightly run check the real limits without coverage.
`check_time_limit` takes the factor too, so a marked test does not fail
the coverage job on time either. The `python-timing-tests` job sets no
factor, so it checks the real limits.

A test whose limit must stay the real one on a pull request, in the merge
queue and in the nightly unit shards takes it from `coverage_time_limit`.
That helper reads only `MEHO_COVERAGE_TIME_FACTOR`, and only the coverage
job sets it (to 3). Inside the coverage job such a test can pass on a slow
case, because time is checked in the other jobs.

The six `python-unit-shard` legs run on one of two heavy runner sets
(ARC scale sets on the same machines; their sizes live outside this
repo, #761). The set depends on the event:

- `merge_group` only: `meho-runners-ci-heavy-queue` (6 runners, enough
  for the six shards of one merge-queue run).
- Every other event (pull requests and the nightly run):
  `meho-runners-ci-heavy`.

Measured wait for a heavy runner, 16 Nov 2026, 16:32 to 18:32 UTC
(#6590). The data is from the Actions jobs API, one row per job:

- Merge-queue runs: 42 jobs on `meho-runners-ci-heavy-queue`, none on
  `meho-runners-ci-heavy`. Middle wait 7.3 min, longest 14.7 min. The
  `test_no_merge_group_job_uses_the_shared_heavy_pool` test keeps it so.
- Pull request runs: 127 jobs on `meho-runners-ci-heavy`. Middle wait
  45 min, 90th percentile 91 min, longest 118 min. 21 of 22 runs
  started six heavy jobs. The test map gave a narrow run for none of
  them. Reasons seen: a migration changed (6 runs), a new source file
  the map did not know (11, fixed by #6597 after the window), the map
  picked 2,000 tests or more (2), a workflow or test helper changed (3).
- No heavy job of a replaced pull request run kept a runner: no
  cancelled job had started.
- Pool size, from replaying the same jobs through a first-come queue
  (the fit to the 45 min middle wait is a pool of about 11 runners):
  +2 runners give a middle wait of about 24 min, +4 give about 19 min.
  Under 20 min needs about 4 more runners. A pool change is for the
  owner to decide.

Why two sets: GitHub gives queued jobs to runners in queue order, with
no priority for the merge queue. When many pull requests ran at once,
their shards filled the heavy runners and the merge queue's shards
waited behind them. The nightly `python-coverage` shards
stay on `meho-runners-ci-heavy`. The four
`python-integration-shard` legs, `python-migration-tests` and the
nightly `python-coverage-combine` run on the dense `meho-runners-ci` pool
(4-core): they pull their test images from the internal image mirror or
read the private vendor spec shelf.

**The nightly run uses at most 6 heavy runners at a time (#7304).** The
nightly run starts at 02:17 UTC and shares `meho-runners-ci-heavy` with
pull request runs. It has two heavy matrices: the 6 `python-unit-shard`
legs and the 10 `python-coverage` shards. On 28 Nov 2026 it took every
heavy runner, and between 02:00 and 04:00 UTC a pull request job waited a
median of about 40 minutes for one. So:

- On a `schedule` run and on a run started by hand (`workflow_dispatch`),
  each of the two matrices runs at most 3 legs at a
  time (`strategy.max-parallel`), 6 heavy runners in total. The other
  legs wait for a free place in their own matrix. The run still runs
  every job; it takes longer.
- On every other event the value is 256 (the largest matrix GitHub
  allows), so pull request and merge queue runs do not change.
- The number is set once, on the YAML anchor `nightly-heavy-max-parallel`
  in `python-unit-shard`; `python-coverage` reuses it.
  `backend/tests/test_ci_nightly_heavy_cap.py` checks the total, that the
  other events have no cap, and that no other heavy job runs at night
  without it.

Since #4626 (step 1), the six small jobs that need nothing from the
internal network run on GitHub-hosted `ubuntu-latest` runners. The
`python-integration` fan-in (#5384) joined them later:

| Job | Runs on | Why it can leave the internal pool |
| --- | --- | --- |
| `changes` | `ubuntu-latest` | one `git diff`, 12 s of work |
| `python-lint` | `ubuntu-latest` | `uv sync` from PyPI + ruff + mypy |
| `python-unit-lane` | `ubuntu-latest` | one bash step over `needs.*.result` |
| `python-integration` | `ubuntu-latest` | the integration fan-in (#5384): one bash step over `needs.*.result` |
| `go-lint-test` | `ubuntu-latest` | Go toolchain + public egress; gcc and make are preinstalled, so the "install if missing" steps are no-ops |
| `cli-api-snapshot-freshness` | `ubuntu-latest` | Go + uv + `make`; regenerates committed artifacts offline |
| `helm-lint-template` | `ubuntu-latest` | helm + kubeconform from public releases |

Before the move, every one of these jobs waited a median of about 14
minutes for a free slot on the 8-slot internal pool to run for seconds to
two minutes, and the detect job at the start and the fan-in at the end of
every run put that wait on the critical path twice. Each moved job keeps
its name, its `if:` guard and its triggers, so the required checks are
unchanged. GitHub-hosted runners are free for public repositories; the
organisation shares a 20-concurrent-job limit across all its repositories
on the current plan, so a job on a hosted runner can still wait when many
hosted jobs run at once — measure the hosted wait before moving a long
job such as the image build (#4626, step 3).

Step 3 measured it first: on 2026-11-07, after steps 1 and 2, 172 hosted
jobs of pull request runs waited a median of 0.9 minutes (90% under 3
minutes). The pull request image build then moved to `ubuntu-latest`. It
is now its own `image.yml` job, `build-pr`, with a read-only token. On main
and on tags the `build` job runs on `meho-runners-ci`, because those runs
push and sign the image; only that job gets `packages: write`,
`id-token: write` and `security-events: write`. GitHub
promises only 14 GB of disk on a hosted runner, so the pull request build
prints `df -h /` right after the build step. On the first hosted run
(#4626, step 3) the build waited 3 seconds, took 2 minutes 20 seconds
with a warm cache, and left 85 GB free.

Each `python-unit-shard` carries a 35-minute
`timeout-minutes` (hang backstop only — the expected shard job wall is
~17-21 min: ~2 min setup + ~15-19 min pytest on busy runners; it was
30 minutes until 2026-11-27); a per-shard
perf-budget-guard step (`budget_s=1500` for all six shards; 1200 s until 2026-11-27; 900 s until 2026-11-18; 660 s until 2026-10-24, scaled
from the old 1320 s whole-suite budget) is the PR-level early-warning
gate that fires well below the cap. `python-lint` and the fan-in carry
10 and 5 minutes.
`go-lint-test` and `helm-lint-template` carry 10 minutes;
each `python-integration-shard` carries 30 minutes (hang backstop; the
slowest shard is about 10 minutes of pytest plus about 2 minutes of
setup) and its fan-in 5 minutes. Wall-clock for a green PR is the
slowest job's elapsed time because the jobs never block each other.
Until #5384 the serial integration job (60-minute cap, about 28 minutes
of pytest) was the slowest job of every merge-queue run; see
[Sharded integration lane (#5384)](#sharded-integration-lane-5384).

### Sharded unit lane (#3251)

The required unit lane was a single `python-lint-test` job running ruff +
ruff format + mypy + the whole ~13k-test unit sweep serially (~19-min
wall) — the biggest single contributor to PR wall-time. #3251 split it
into three cooperating jobs, mirroring the #3172/#3177 coverage-sweep
shape (deterministic file-level matrix + fan-in):

- **`python-lint`** — ruff check + ruff format --check + mypy. Whole-tree
  checks that cannot be split by test file and cost ~1-2 min, so they run
  **once** on the light pool rather than N times per shard. Only pytest
  fans out.
- **`python-unit-shard`** — the pytest sweep as a **6-way matrix split by
  measured file time**. Each shard lists the test files with `find tests
  -name 'test_*.py' -not -path 'tests/integration/*' -not -path
  'tests/migrations/*' | sort` and pipes the list into
  `tests/_unit_shard_split.py --shard N --total 6`. The splitter reads the
  measured seconds per test file from `tests/_unit_shard_durations.json`,
  sorts the files slowest first, and gives each file to the shard with
  the least time so far (a file without a measurement counts as the
  median; every file also carries a small fixed cost for import and
  collection, so files whose tests all skip still spread out). The same
  list always gives the same split, and the six shards partition the
  file set **exactly** (union == full, pairwise disjoint;
  `tests/test_unit_shard_split.py` pins both). The splitter prints the
  file count and the predicted seconds per shard on stderr, so the shard
  log shows when the measurements drift from the real wall. Each shard
  writes its per-test times with `-o junit_family=xunit1 --junitxml` and
  uploads them as the artifact `python-unit-shard-junit-<N>`. To refresh
  the measurements, download the artifacts of one green run (one per
  shard) and pass them to `tests/_unit_shard_split.py --measure`; the module
  docstring has the exact commands. Take the numbers from CI, not from a
  laptop: tests that need Docker or the spec shelf skip locally but run
  in CI, and a local measurement put all of them into one shard (584 s
  against 443 s for the lightest). #3251 started with 3 shards and gave
  every N-th file of
  the sorted list to one shard. #4655 raised the count to 4 when the
  slowest shard reached the 660 s per-shard budget (579 s as a middle
  value and up to 605 s on `main`; 663 s on a pull request). #4809
  replaced the every-N-th-file rule with the measured split when shard 4
  ran 613 s as a middle value against 465 s for shard 2, and the merge
  queue dropped pull requests whose tests had all passed. The budget
  stayed at 660 s: the rule in `ci.yml` is to measure, then rebalance or
  add shards, not to raise the budget. On 2026-10-24 the budget went to
  900 s. From the measured split until that day, the slowest good shard
  took 625 s, even when every heavy runner was busy (2 jobs per node).
  That afternoon every heavy runner was busy again. Four shards that
  passed every test took 674-710 s, and the merge queue dropped good pull
  requests. With few runners busy, the four shards of one run took
  448-515 s. So the extra time came from the busy runners, not from
  slower tests. On 2026-10-30 the busy runners pushed the shards over
  900 s 16 times in 18 hours, only shards 1 and 3, with every test
  passing (#5433). Real per-test times from seven runs on `main` that
  day showed two causes. The file times were a week old, and 181 newer
  files had no measurement, so one shard carried up to 14% more test
  time than the average. But even in a run that was well balanced, all
  four shards took 783-805 s. Fresh file times alone would leave the
  busiest run near 850 s per shard, so #5433 refreshed the file times
  (now the mean of those seven runs) and raised the count to 5. In the
  busiest of those runs the slowest shard carried 2,497 s of test time
  with the old split and would carry 1,924 s with the new one. Three
  days later, on 2026-11-02, shard 4 ran past 900 s three times in one
  morning in the merge queue, with every test passing (#5623). The unit
  tests had grown by about 15% in two days, 132 test files had no
  measured time, and in green runs the five shards took 600-890 s. The
  file times are now the mean of eight green merge-queue runs of that
  morning, and the count is 6. In the run that failed on time, the
  slowest shard carried 2,568 s of test time (933 s). Fresh file times
  with five shards would still leave 2,344 s (about 850 s); with six
  shards it is 1,965 s (about 720 s). On 2026-11-17 shard 2 ran 915 s
  in the merge queue, with every test passing (#6662). The file times
  were refreshed again, and all six shards got a budget of 1200 s.
  Measured in that merge-queue run: 765, 915, 873, 850, 805 and 854 s,
  which is 64 to 76 percent of 1200 s, so every shard stays under 80
  percent. The gate stays on. A seventh shard was not added: it changes
  the required check names. On 2026-11-27 a merge-queue run failed only
  on time: shard 3 took 1212 s, with every test passing (#7160). In four
  green merge-queue runs the shards took 907-1123 s, and in five pull
  request runs 827-1136 s, so every shard was near 1200 s. Fresh file
  times do not help: they were refreshed on 2026-11-26 (#7033), and the
  split already gives each shard about 2,248 s of test time. A seventh
  shard needs a seventh runner in the merge-queue runner set, which is
  sized outside this repository. So all six shards now have a budget of
  1500 s. The slowest measured shard (1212 s) uses 81 percent of it,
  and the average shard (about 1040 s) about 70 percent. The time check
  stays on as an early warning: it still fails a shard that runs longer
  than 1500 s. The job limit is 35 minutes, and setup plus 1500 s fits
  under it. So a shard whose tests end after 1500 s but before the job
  limit fails on the time check with its measured time. A shard whose
  tests still run at the job limit is stopped by the job limit, and the
  time check does not run. A fixture timing run of shard 3 of 6
  (`MEHO_FIXTURE_TIMING_FILE` and `MEHO_LIFESPAN_TIMING`, `-n 3 --dist
  loadscope`, a local run on 2026-11-27, all tests passed) shows the top
  five fixtures: `kc` 334 setups 743.6 s, `_audit_db_url` 15 setups
  351.3 s, `keycloak` 139 setups 232.4 s, `client_with_operator` 135
  setups 215.8 s and `registered` 33 setups 108.8 s. The top three
  start-up steps: `operation_catalog_write` 206 calls 47.1 s,
  `_preload_embedding_model` 206 calls 6.9 s and
  `_eager_import_connectors` 211 calls 0.3 s.
  To change the count, edit the
  matrix and `TOTAL` in the pytest step together; `tests/test_unit_shard_split.py` checks that they match. File-level sharding is
  strictly coarser than what xdist `--dist loadscope` already does across
  workers (whole modules stay together, conftest semantics identical to a
  full run), so an xdist-safe suite is shard-safe — proven live by the
  `python-coverage` sweep, which runs a file-level split (every N-th
  file) over a superset of these files. `fail-fast:
  false` so one red shard does not cancel the others; each shard keeps
  `--maxfail=1` for fast per-shard feedback. Each shard also arms a
  per-test hang guard, `--timeout=180 --timeout-method=signal` (#4270):
  a test that stops making progress fails on its own after 180 s with
  its name and a stack dump of every thread, instead of sitting silent
  until the 35-minute job cap (the shards print one dot per test, so a
  hang left no test name in the log). `signal`, not `thread`, because
  the thread method calls `os._exit()`, which xdist reads as a worker
  crash. The `tests/integration` /
  `tests/migrations` exclusions are preserved on **every** shard. Every shard also
  installs Helm v3.16.4 (the same pinned `azure/setup-helm` step as
  `chart.yml`) and sets `MEHO_REQUIRE_HELM=1`, so the `tests/test_chart_*.py`
  render tests really run there and fail, not skip, if helm is missing.
  In the same way, every shard installs node 22 (step "Install Node", the
  same pinned `actions/setup-node` as `plugin-test.yml`) and sets
  `MEHO_REQUIRE_NODE=1`, so the console script tests (they run the
  JavaScript in node) fail, not skip, if node is missing.
- **Skip limit check.** A skipped test shows as green. So after pytest,
  each unit shard and each integration shard runs the step "Check the
  skipped tests of this shard". The unit step runs
  `uv run python tests/_skip_limit_check.py --lane unit --selection "${RUNNER_TEMP}/unit-files.txt" [--without-secrets] pytest-unit-shard.xml`,
  and the integration step runs
  `uv run python tests/_skip_limit_check.py --lane integration [--without-secrets] pytest-integration-shard.xml`.
  `--without-secrets` is added only in a run without the repository
  secrets (see below). The step counts the skipped tests (xfail too) per test file in the
  shard's JUnit file. `backend/tests/_skip_limits.json` holds one allowed
  number per test file and lane. A file that is not in it may skip 0
  tests. The step fails when a file skips more than its number. A pull
  request that adds a skip raises the number in the same pull request.
  A file that ran whole and skips fewer tests gives only a notice to
  lower the number, because some k3s skips depend on how fast pods start.
  A file that a test map run picked by test id gives no such notice: the
  unit step passes the list of what pytest ran (`--selection`).
  A row is one number, or two numbers (`with_secrets` and
  `without_secrets`). A run without the repository secrets takes the
  second number: in the unit lane when `SPEC_SHELF_READY` is not `true`
  (no vendor API files, so the spec tests skip), in the integration lane
  when `MEHO_TEST_KEYCLOAK_IMAGE` is empty (no image proxy, so the live
  Keycloak tests skip). The step runs in both kinds of run. A row names a
  test file in the plain form `tests/<path>.py`. The step also fails
  when the JUnit file or the count file is missing or broken, when a row
  name is absolute or holds a `.` or `..` part, and when the count file
  names a test file that is not in the repo. The count is per test file,
  not per shard, so it holds for any shard split and for the short runs
  (one connector, test map).
- **`python-unit-lane`** — the **fan-in** carrying the exact
  branch-protection required context `Python (ruff + mypy + pytest)`. It
  `needs: [changes, python-lint, python-unit-shard, python-unit-shard-second-site,
  python-unit-shard-third-site, python-unit-shard-hosted, python-outside-backend,
  python-light-tests, python-integration-pr]`
  and, via `if: always()`, runs regardless of upstream results, then inspects
  `needs.*.result`. `always()` is load-bearing: a plain `needs:` gate would
  be *skipped* when a shard fails, and a skipped required check counts as
  Success (#2140) — i.e. a red shard would let the PR merge. A hung shard
  hits its own `timeout-minutes` → `cancelled` leg → aggregate
  `cancelled`/`failure` → the gate FAILS (not open). The job runs on a fork
  PR too (#4835). There the shards skip, because they use our own pool.
  The job passes when lint passed, or when lint skipped for a docs-only or
  no-backend diff. A failed or cancelled lint or shard, a lint that did not
  run for a diff with backend code, or a failed detector fails it. When it
  passes, its step summary says that the unit tests did not run and gives
  the maintainer the commands to start a full run on the exact commit (see
  [Fork-PR guard](#fork-pr-guard)). Since #3252 the step first
  fails CLOSED if the `changes` detector did not itself succeed, then
  branches on `needs.changes.outputs.docs_only` (and, since #5296,
  `backend_python`): on the **docs-only fast
  path** it accepts the detect-driven `skipped` lint/shards as pass. Since
  #5296, when no `backend/` file changed (`backend_python=false`), it accepts
  the skipped lint/shards and passes only if `python-outside-backend` passes
  (see [No-backend path (#5296)](#no-backend-path-5296)). On a **full run**
  it requires strict `success` from lint and shards (a `skipped` lint/shard
  there is anomalous and fails the gate), `python-outside-backend` must
  be skipped or passed, and `python-light-tests` must pass (see
  [Light tests](#light-tests)). `python-integration-pr` must pass when the
  run picked integration tests of the pull request, and be skipped when it
  picked none (see [Integration tests of a pull
  request](#integration-tests-of-a-pull-request)). See [Docs-only fast path
  (#3252)](#docs-only-fast-path-3252).

Because the required context string is unchanged and stays on a job, the
**branch-protection ruleset and merge-queue required-check list need no
edit** — the required name simply moved from the monolithic job onto the
fan-in (the `python-coverage-combine` technique that kept quality-gate.yml
byte-identical). No escape-hatch label (the coverage lane's
`ci-coverage-validate`) is needed: the coverage lane runs once a night and
must be *forced* onto a PR, whereas the unit lane runs on every PR by default,
so a sharding PR self-validates through its own `pull_request` run.

### Temporary files of a unit run

Every unit test gets its own copy of the migrated SQLite template database
(about 1 MB) in its `tmp_path`. The suite has about 18,000 tests, so the
copies of one full run would add up to about 20 GB. The autouse fixture
`_default_database_url` in `backend/tests/conftest.py` now deletes the copy
when the test ends. So the size during a run depends on the number of
workers, not on the number of tests: one template and one live copy per
worker, plus the other files of the tests that are running. A sample of
1,052 tests with 4 workers peaked at 75 MB. Pass
`-o tmp_path_retention_policy=failed` as well: when every test passes,
pytest then removes the whole temporary folder at the end, so nothing is
left. The full suite was not measured this way; its peak is an estimate
from the sample.

The autouse fixture `_reset_structlog_logger_cache` clears the cached bound
logger of every module-level structlog logger in `meho_backplane` before and
after each test. Without it, a test that captures log lines can miss a logger
that an earlier test in the same process used under another setup.

The autouse fixture `_clear_structlog_contextvars` empties the log context
(the structlog context variables) before and after each test. A sync test
that binds keys would otherwise leave them for the next test on the same
worker. Test apps that store a row with a value from the log context (a row
of `audit_log`, `approval_request`, `operation_search_record`,
`operation_call_record` or `tenant_convention_history`) add
`RequestContextMiddleware` outside any audit middleware, as `main.py` does, so
each request starts with an empty log context.
`tests/test_audited_test_apps_log_context.py` checks this for the shared app
builders whose routes store such rows themselves. Two test apps have no such
middleware on purpose:

- `_drive_audit_middleware` in `tests/test_audit_work_ref_bind.py` binds
  `operator_sub` and `tenant_id` itself and then calls `AuditMiddleware`
  directly. A clear at the start of the request would remove the keys the
  test checks.
- `_app_with_middleware` in `tests/test_work_ref_rule.py` wraps a bare app for
  the header refusal tests, and the file reads no audit row.

### The embedding model in a unit run (#7718)

Every test that starts the app loads the embedding model
(`_preload_embedding_model` in `main.py`). Each test worker keeps the model
in its own folder (`_shared_model_cache_dir` in `backend/tests/conftest.py`),
so the workers never write into one folder at the same time.

In CI the step "Embedding-model drift guard" fills `.fastembed-cache` before
pytest starts. These jobs set `MEHO_TEST_MODEL_CACHE_SEED` to that folder in
their pytest step:

- the unit shards,
- the coverage shards,
- `python-outside-backend` (#7734): its test list holds
  `test_operations_meta_tools.py`, which loads the real model.

Each worker then starts with a copy of the folder (about 65 MB), and
fastembed loads the model from disk with no network call. Before this, each worker downloaded the model from HuggingFace
in the setup of its first app test. On busy runners that download took 3 to
6 minutes, and the test ran past its 180 second limit.

When `MEHO_TEST_MODEL_CACHE_SEED` is set but the folder holds no model file
(`*.onnx`), the tests fail with a clear message. The
`python-outside-backend` step also sets `HF_HUB_OFFLINE=1`, because none of
its tests download anything.

The other jobs do not load the real model today: the integration shards,
the timing tests and the light tests. A job whose tests start to load it
needs the same two steps (the model cache and the drift guard) and the
seed in its pytest step. On your own machine leave it unset (each worker downloads
the model once), or fill a folder once and point it there:

```bash
MEHO_WARM_CACHE_DIR=/tmp/meho-model uv run python -m meho_backplane.retrieval.warm
MEHO_TEST_MODEL_CACHE_SEED=/tmp/meho-model uv run pytest tests/test_mcp_tools_topology.py
```

### Sharded integration lane (#5384)

The integration tests ran as one serial job. By October 2026 its pytest
step took about 28 minutes, and the job finished last in every
merge-queue run (median 32 minutes to the last required check). #5384
split it the same way as the unit lane:

- **`python-integration-shard`** — a **4-way matrix** on
  `meho-runners-ci` (not the heavy pool: the tests run serially and
  mostly wait on containers). Each shard lists `find tests/integration
  -name 'test_*.py'`, sorts the list, and pipes it into `tests/_unit_shard_split.py
  --durations tests/_integration_shard_durations.json --shard N --total
  4`. Same splitter as the unit shards, with its own measurements. Every
  file lands in exactly one shard; `tests/test_unit_shard_split.py` pins
  that, and also checks that the matrix size matches `TOTAL` and that the
  file list in the workflow is the one the test uses. Each shard keeps
  `-x -rs` and runs without xdist (the container fixtures were never
  checked under xdist). Every shard has the full set-up of the old job:
  the spec-shelf checkout and its layout check (for the canary), the
  Docker Hub login, the test image variables, Go (for the Keycloak CLI
  test) and `uv sync`. `fail-fast: false`, so one red shard does not
  cancel the others. Each shard uploads its per-test times
  (`python-integration-shard-junit-<N>`, xunit1); refresh
  `tests/_integration_shard_durations.json` from the four artifacts of a
  green run with `--measure`, as for the unit file.
- **`python-integration`** — the **fan-in** with the exact required
  name `Python (integration testcontainers)`, so branch protection and
  the rulesets need no change. `if: always()`, fails closed when
  `changes` did not succeed. On a pull request the shards never start
  and it passes with one summary line. In the merge queue and at
  night it needs strict `success`. It runs on `ubuntu-latest`.

The first measurements (`tests/_integration_shard_durations.json`) are
the median of four green merge-queue runs of the serial job (29 October
2026), taken from the time of each file's log line. The slowest file,
`tests/integration/test_connectors_k8s_k3d.py`, takes about 9 minutes on
its own, so it gets a shard to itself, and it sets the lower limit of
the integration wall. The other three shards are predicted at about 7
minutes each. To change the shard count, edit the matrix and `TOTAL` in
the pytest step together.

### Docs-only fast path (#3252)

A PR whose diff is **purely documentation** cannot affect the Python
toolchain, yet it used to pay the full ~25-min tax of both heavy Python
lanes. The `changes` detector now classifies the diff and the heavy jobs
skip via their own `if:`, so a changelog roll / guide edit / README fix
completes CI in minutes.

- **Classification (allow-list, fail-closed).** In the `changes` job,
  `docs_only` starts `false` and flips to `true` **only** when *every*
  changed path matches the allow-list `^docs/` (any file under `docs/`) **or**
  `\.md$` (any Markdown file anywhere). Anything else — a `.py`, a workflow, a
  config, a `cli/` or `deploy/` file — sets `docs_only=false` and forces the
  full matrix. The diff is taken with `git diff --name-only --no-renames
  HEAD^1 HEAD`. On a PR, HEAD is the test merge (the PR on top of the newest
  `main`) and `HEAD^1` is that `main` commit, so the list holds exactly what
  the PR changes. The detector does not use `github.event.pull_request.base.sha`:
  that is `main` as of when the PR was opened, and once `main` moves a diff
  against it also lists other PRs' files, which cost docs-only PRs the fast
  path (#4657). `--no-renames` makes a rename appear as delete(old) +
  add(new) so a code→`*.md` (or `*.md`→code) rename can never smuggle a
  non-docs path past the allow-list. The step always exits `0` and emits
  every output. It is "full run unless proven": the outputs start at the
  full run (`migrations=true`, `docs_only=false`, `backend_python=true`, no
  `single_connector`), and a shorter run is taken only when every step of
  the classification worked. The list of changed files is written to a file
  under `RUNNER_TEMP` (not a here-string and not a pipe: both can fail
  before `grep` runs, and that failure read as "no match"), each classifier
  `grep` gets the file as an argument and must exit `0` (match) or `1` (no
  match), and the connector selection runs after that. Anything else (the
  list cannot be written, the diff fails or is empty, a quoted path, a
  `grep` error, a failing selection tool) keeps the full run, with one log
  line that says why. Tests: `backend/tests/test_ci_backend_python_skip.py`.
  `merge_group` and `push` NEVER fast-path (a queue batch may mix docs +
  code; a `main` push must always run the full matrix).
- **What skips.** `python-lint` and the six `python-unit-shard` legs
  gain `needs: changes` and an
  `if:` that skips them when `docs_only == 'true'` (same #2140 shape as the
  `python-migration-tests` gate). The required contexts `Python (ruff +
  mypy + pytest)` and `Python (integration testcontainers)` come from
  fan-ins that still run and pass on these skips. The integration shards
  do not run on any pull request.
- **What still runs.** `go-lint-test`, `helm-lint-template`, and the sibling
  workflows' required contexts (`Semgrep SAST`, `TruffleHog Secret Scan`,
  `Python License Check`, `NPM License Check`, `helm install + helm test`)
  are untouched — already fast, and docs can still hold a secret.
- **Why it cannot skip for code.** A required check that skipped on a *code*
  diff would let an untested change land green. Two independent guards prevent
  it: (1) the classifier is fail-safe, so a code path is never proven
  docs-only; (2) if the detector itself does not succeed, the
  `python-unit-lane` fan-in fails **CLOSED** (it asserts
  `needs.changes.result == 'success'` before trusting `docs_only`), which
  blocks a code PR. Since #5384 the `python-integration` fan-in has the
  same guard. The integration shards stay on the plain `needs:`+`if:`
  shape (no `always()`) to keep cancel-in-progress on the heavy legs; if
  the detector crashes they skip-cascade, and the fan-in fails closed.

### Migration test path rule

The job `Python (database migrations)` runs the tests in
`backend/tests/migrations/`. In the merge queue and in the nightly run it
always runs. On a pull request it runs only when the `changes` job sets
`migrations=true`. That happens when the pull request changes one of
these files:

- a file under `backend/alembic/` (the migration files) or under
  `backend/tests/migrations/`,
- a file under `backend/src/meho_backplane/`, except the console
  templates (`ui/templates/`) and `.md` files,
- a shared test file that the migration tests use from outside their
  folder: `backend/tests/conftest.py` (its fixture runs
  `alembic upgrade head` for them), `backend/tests/__init__.py`,
  `backend/tests/_hashed_tokens.py`, `backend/tests/_oidc_jwt_helpers.py`,
  `backend/tests/_pgvector_image.py`, `backend/tests/fixtures/__init__.py`
  and `backend/tests/fixtures/synthetic_n_plus_1.py`,
- `scripts/ci/check_migration_compat.py`,
  `scripts/ci/check_migration_heads.py` or
  `scripts/ci/recheck_migration_prs.py`,
- `ci.yml`, `migration-compat.yml` or `migration-heads.yml`.

Why backend source counts: backend code can change how a stored row is
built, for example a hook that runs when an audit row object is made.
Only the migration tests see such a change. Before this rule, the job
ran on a pull request only for migration files, so this kind of change
first failed in the merge queue.

A pull request that changes only docs, the CLI, console templates or
other tests outside `backend/tests/migrations/` skips the job. A skipped job
reports success, so the required check is met. A fork pull request
always skips it. The job takes about 17 minutes (median of ten merge
queue runs, November 2026: 15.8 to 18.6 minutes) on the
`meho-runners-ci` pool. Tests:
`backend/tests/test_ci_backend_python_skip.py`.

### No-backend path (#5296)

A PR that changes no file under `backend/` (for example a Go CLI change, a
chart change, or a workflow other than `ci.yml`) cannot change the Python code.
It used to pay the four unit shards and the integration job anyway. Now it
runs one short job instead.

- **Classification (fail-closed).** The `changes` job has a third output,
  `backend_python`. It starts `true` and is `false` only when the event is
  `pull_request`, the diff could be computed, no changed path apart from
  `.md` files is under `backend/`, and neither `.github/workflows/ci.yml`
  nor the spec-shelf lists (`ci/spec-shelf/`, `scripts/ci/spec_shelf.sh`)
  changed. The shelf check runs only in the unit and integration shards,
  so a new list file must not skip them. `push` and `merge_group` always keep it `true`. It uses the same
  `HEAD^1..HEAD` diff as `docs_only`. The diff runs with
  `core.quotePath=false`, so a path with non-ASCII characters (for example
  `café.json`) is printed as is and the `backend/` check sees it. Git still
  quotes a path that holds a double quote, a backslash or a control
  character; such a line keeps every fail-safe default (full run and
  migration gate on).
- **What skips.** `python-lint` and the six `python-unit-shard` legs skip
  by their own `if:` when `backend_python` is `false`, the same way as on a
  docs-only PR. The integration shards do not run on any pull request.
- **What runs instead.** Some backend tests read files outside `backend/`:
  the Helm chart, the Go CLI, the workflows, the docs and the examples. A PR
  that changes no backend file can still break them. The job
  `python-outside-backend` runs exactly these test files. The job gets them
  from `uv run python tests/_outside_backend_tests.py`, which works them out
  from the test source (there is no hand-kept list). It runs on a GitHub-hosted
  runner with Helm and node installed, `MEHO_REQUIRE_HELM=1` and
  `MEHO_REQUIRE_NODE=1`.
- **How a file is found.** `scan()` in `backend/tests/_outside_backend_tests.py`
  reads the unit test files (everything under `backend/tests/` except
  `integration/` and `migrations/`). A file reads outside `backend/` when it
  climbs from `Path(__file__)` to the repository root with `.parents[N]` or a
  `.parent` chain, calls a local `_repo_root` helper, or imports a helper
  module in `tests/` that does. A new test file needs no list edit.
  `backend/tests/test_outside_backend_tests.py` checks the scan, and checks
  that it still finds every file the old hand-kept list held on 2026-11-28
  (`FOUND_ON_2026_11_28`; a deleted file is skipped).
- **The fan-in.** On this path `python-unit-lane` accepts the skipped lint and
  shards and requires `python-outside-backend` to pass. On a full run that job
  is skipped and lint and shards must pass, as before. The required check name
  does not change.
- **What is not covered.** The migration tests have their own detector
  (`migrations`). A few integration tests read files outside `backend/` (the
  Keycloak sub-chart, `examples/`, the CLI). They need containers, so on a
  no-backend PR only the merge queue runs them.
- **Tests.** `backend/tests/test_ci_backend_python_skip.py` runs the real
  detect script and the real fan-in script from `ci.yml` for each case.

### Light tests

Many unit test files only read CI workflow files, the Helm chart or the
docs. They do not need the heavy runners. The job `python-light-tests`
runs them on a light runner, and the six unit shards leave them out.

- **Which files.** A file is light when it is in
  `backend/tests/_outside_backend_tests.py` and imports no `meho_backplane`
  module and no container library (`testcontainers`, `docker`). Imports
  through a module in `backend/tests/` or `backend/scripts/` count too,
  also through several modules. So the job needs no test image. The rule is
  a fixed scan of the source, not the test map: the map changes from night
  to night. The list lives in `backend/tests/_light_tests.py`;
  `uv run python tests/_light_tests.py` prints it.
- **The shards.** On a full run the step "Pytest (unit shard N/6)" gives
  the file list to `tests/_light_tests.py --exclude` before the shard split.
  The test map run and the one-connector run pick their own files and do
  not change. The same step is used by `python-unit-shard`,
  `python-unit-shard-second-site`, `python-unit-shard-third-site` and
  `python-unit-shard-hosted`.
- **When it runs.** Whenever the unit shards run: a pull request from this
  repository that changes backend Python, the merge queue and the nightly
  run. It runs on a GitHub-hosted runner, and on `meho-runners-ci` in the
  merge queue. When `MEHO_CI_QUEUE_LIGHT_HOSTED` is `on`, the merge queue
  uses a GitHub-hosted runner too. It installs Helm and Node, and jq and git when they are
  missing (`scripts/ci/apt_install.sh`). It sets `MEHO_REQUIRE_HELM=1` and
  `MEHO_REQUIRE_NODE=1`, and runs the skip check with the numbers of a run
  with the secrets.
- **Fail closed.** The job fails when the list command fails or prints
  nothing. The shard step fails when the filter fails. On a backend change
  the fan-in `python-unit-lane` fails unless the light job reports
  `success`: a failed, cancelled or skipped light job fails the required
  check.
- **Tests.** `backend/tests/cross/test_light_tests.py` checks that the list and
  the scan agree, that the six shards plus the light set hold every unit
  test file exactly once, and that the list step and the shard filter fail
  closed. `backend/tests/test_ci_backend_python_skip.py` runs the fan-in
  with each result of the light job. Add a new light file to both lists in
  the same pull request that adds it.

### One-connector unit run (#5297)

A pull request that changes only one connector folder runs **one** unit
job instead of the six `python-unit-shard` legs. The job is named
`Python unit tests for connector <name>`. It runs that connector's tests
plus a fixed contract set. The merge queue and the nightly run always run
the six shards, so every test still runs before a change lands on `main`.

- **Who decides.** The `changes` job sets the output `single_connector`.
  It gives its file of changed files to
  `python3 backend/tests/_unit_connector_select.py detect` (standard
  library only, because the job installs nothing) on standard input. Empty
  means the full run. It is only computed on a `pull_request` that is not
  docs-only, and only after every classifier gave an answer; when the tool
  fails, the whole step keeps the full run.
- **When it is set.** Every changed file that is not `.md` is in one folder
  `backend/src/meho_backplane/connectors/<name>/`, or is that connector's
  test file (`backend/tests/test_connectors_<name>_*.py`,
  `test_connectors_<name>.py`, `_<name>_fixtures.py`). The folder is a real
  connector (not `_shared`, `adapters` or `profiles`). And no code outside
  the connector folders uses the connector, directly or through another
  connector that uses it. Core code is shared by many tests, so a connector
  that core code uses (for example `vault` or `kubernetes`)
  always gets the full run. Anything else, including a change to `ci.yml`
  or to the tool itself, gives the full run.
- **What runs.** The matrix of `python-unit-shard` becomes `[1]`. Its
  pytest step calls `tests/_unit_connector_select.py select --connector
  <name>`. That picks: the test files that use the connector, or any
  connector that uses it (found by scanning imports and
  `meho_backplane.connectors.<name>` names, also through test helper
  modules); and the fixed list `CONTRACT_TESTS` in the same file, whose
  files are in `backend/tests/cross/`
  (registry, catalog, operation contract, flight recorder, reference docs,
  MCP tool list and app start tests, plus the tests that scan the source of
  every connector or all docs: read-back hints, broadcast and audit calls,
  the test mode mark on audit rows, one unique class name, `sudo` command lines, and imports of
  a leaving VMware folder). A missing contract file fails the job.
- **The required check.** The fan-in `python-unit-lane` is unchanged: the
  matrix result is `success` only if its one leg passed, so the required
  check `Python (ruff + mypy + pytest)` keeps its name and its strict rule.
  The one-connector job does not upload its per-test times, so a partial
  run never feeds the shard split.
- **Tests.** `tests/test_unit_connector_select.py` checks the rules on a
  small fake tree and checks the wiring in `ci.yml`. It also fails when a
  unit test walks a folder tree (`rglob`, `os.walk`) and is neither in
  `CONTRACT_TESTS` nor in its short list of tests that walk something else.
  So a new test that scans every connector cannot be left out of the
  short run by mistake. These two lists stay by hand: whether a walk
  reads every connector is a choice the file does not show. The failure
  names the file, both lists and the exact line to add to each. It also
  checks the test folders with `folder_problems` (see "Where tests go" in
  [how-code-is-organised.md](how-code-is-organised.md)).

### Test map run (#5642)

A pull request that would run all the `python-unit-shard` legs can run
**one** unit job instead, with only the tests its change can break. The
job is named `Python unit tests picked by the test map`. The merge queue
and the nightly run always run all the shards, so every test still runs
before a change lands on `main`. A wrong pick costs one failed merge-queue
run, not a broken `main`.

- **The map.** It says which tests run each source file. The nightly run
  makes it. `backend/.coveragerc.ci` sets `dynamic_context = test_function`,
  so the coverage data records which test function ran each line. That
  needs the C tracer (`COVERAGE_CORE=ctrace`), which is slower, so the
  coverage pytest step may take 45 minutes. The sweep runs in 10 shards
  with three test workers each (`-n 3`). `.coveragerc.ci` leaves out files
  in pytest temp folders: some tests import a package from their temp
  folder, and that folder is gone when the combine job writes
  `coverage.xml`. Each coverage shard also writes
  a pytest junit file with every test id. The combine job runs
  `tests/_unit_test_map.py build` and uploads the artifact `unit-test-map`
  (kept 8 days). It does this only on the nightly run (`schedule`, or
  `workflow_dispatch` when started by hand), and only when all
  ten shards delivered their data. A crashed worker leaves a junit file
  but no coverage data (the worker writes its data only at the end of its
  session), and the download of that shard still works. In the coverage
  job, each test in the junit file names its xdist worker (property
  `xdist_worker`, set in `tests/conftest.py`). So the tool checks each
  junit file: one that reports a crashed worker, a test without its
  worker, or a worker none of whose tests are in the coverage data, means
  no map that night. A pull request with
  the `ci-coverage-validate` label never makes a map.
- **The record of read files.** Coverage sees only Python. So the
  coverage shards also set `MEHO_TEST_MAP_READS_DIR`, and
  `tests/_test_map_reads.py` (turned on by `tests/conftest.py`) records
  which other files of the repository each test reads: templates, JSON
  and YAML data, snapshots, the Dockerfile, files outside `backend/`. It
  sees a file a test opens (Python's audit hook, event `open`), a template
  that Jinja looks up (also one from Jinja's cache), a path in the
  arguments of a program a test starts, or the folder the program runs in
  (stored as `<folder>/**`, but never the repository root or `backend/`),
  and a folder whose file list a test reads (`Path.glob`,
  `Path.iterdir`; stored as `<folder>/`, the repository root as `/`). A
  program counts the same way when it starts with `subprocess`,
  `os.system` or `os.posix_spawn`, and the paths of a program
  whose folder is a relative path are read from that folder. A unit test
  file must not start a program with `os.spawn*`, `os.posix_spawn*`,
  `os.fork` or `os.exec*`: the record does not see all of them, so a guard
  in `tests/test_unit_test_map.py` asks for `subprocess`. Two folder
  listings are no read and are left out: pytest's own listing of the test
  folders while it collects (it looks only for Python test files and
  `conftest.py`), and a search for installed packages (`importlib.metadata`,
  which looks only for `*.dist-info` and `*.egg-info`). Without them,
  `backend/`, `backend/tests/` and `backend/src/` got the reader "unknown",
  and every file under them that is not Python meant all the shards. The reader comes from the
  innermost call in the repository: a template that Jinja looks up belongs
  to the running test; a read by the code of the running test's own file
  (the test, or a fixture or helper in that file) belongs to that whole
  test file, because a fixture can read once for all its tests; at import
  or while pytest collects, a read by a unit test file belongs to that
  file. A read by any other code (a `conftest.py`, a helper, the source,
  a script outside `backend/`) is "unknown": a fixture or a cache there can read once for many tests.
  The same holds for a folder that other code lists and for the paths of
  a program that other code starts. What a program reads by itself is not
  known, so the record also keeps every test that started a program (key
  `<programs>`). A fixture that runs once for many tests (scope `class`,
  `module`, `package` or `session`) can start a program during the first
  test and serve the others. So when the code of such a fixture starts a
  program, at setup or at teardown, every test that uses a fixture of that
  name is kept in `<programs>`, not only the test that ran. A test of a
  file that calls `request.getfixturevalue()` counts as a user of every
  such fixture, because pytest does not list a fixture fetched that way.
  A program that a teardown callback of such a fixture starts (for example
  one added with `request.addfinalizer`) keeps the whole test file of the
  fixture, or the reader "unknown" when the fixture is not in a test file.
  When no test
  that uses it is known, `<programs>` gets the reader "unknown", and every
  file that is not Python means all the shards. A tool that the standard
  library starts to look up system libraries (`ctypes.util`, `platform`:
  `ldconfig`, `gcc`, `file`) reads no file of the repository, so it keeps
  only the running test, also from a shared fixture: a session fixture
  that imports all modules would else put every test into every pick.
  Two reads stay unseen: a template that the code keeps
  after one lookup and uses again with no new lookup, and a check whether
  a file exists (`os.path.exists`), which opens nothing. Python files, the
  virtual environment and git data are left out. Each test worker writes
  one record into `backend/test-map-reads/`, named `reads.<random id>.json`
  (no host name: the shard uploads it with its coverage data, which is
  public). A record counts as broken unless each of its readers is a list
  of strings. `tests/_unit_test_map.py build --reads` puts the
  records into the map (key `reads`). When a worker of a shard wrote no
  record, or a record is broken or cut off, the map of the Python files
  is still made, but it has no `reads` (it says why in `reads_missing`), and
  every file that needs the record means all the shards, as before.
- **Who decides.** The `changes` job, step `map`. It uses the map only on
  a pull request of a branch of this repo that is not docs-only, has a
  backend change and is not a one-connector run. It downloads the newest `unit-test-map` artifact of a
  run of this repo on `main` (the job has `actions: read` for that). It
  pipes the changed files into `python3 backend/tests/_unit_test_map.py pick`
  (standard library only). The step `upload-selection` stores the picked
  list as the artifact `unit-test-selection`. The output `test_map` is
  `true` only when both worked.
- **The rules.** A changed source file picks the tests that ran it. A
  changed test file picks its own tests. A changed file that is not
  Python (a template, a data file, a snapshot under `backend/tests/`, the
  Dockerfile, a file outside `backend/` such as the Go CLI) picks the
  tests and test files that read it in the record, plus the tests that
  listed its folder or a folder above it (the repository root too), or
  started a program on a folder above it, plus every test that started a
  program. A file with no
  record means all the shards, and so does a file that "unknown" code
  read, or whose folder or a folder above it "unknown" code listed or
  started a program on, and every such file when `<programs>` holds
  "unknown". One exception: a file under
  `cli/` with no record picks only the tests that listed its folder or a
  folder above it; when no folder above it has a record either, all the
  shards run. No unit test starts a program in `cli/`, so the record sees every read
  there (`test_no_unit_test_starts_a_program_in_cli` keeps this true). The
  two timing files (`_unit_shard_durations.json`,
  `_integration_shard_durations.json`) pick nothing: only the shard split
  reads them. The other files of the pull request decide. A source file that no test ran
  (its code runs only on import, like most `*_schemas.py` files) picks,
  by import analysis, every test file that imports it directly or through
  other modules, plus the tests that the map links to those modules. The
  analysis does not follow `conftest.py` files; when a unit `conftest.py`
  imports the changed file itself, all the shards run. Docs pick nothing.
  Every other file means all the shards: a migration, a `conftest.py` or
  other Python test helper, a Python file outside `backend/src/` (for
  example under `backend/scripts/`, `backend/connector-kit/` or
  `scripts/`), a file of the Python setup under `backend/`
  (`pyproject.toml`, `uv.lock`, `.python-version`, `alembic.ini`), a
  workflow under `.github/workflows/`, a source file the map does not know that is gone from the tree. A new source file (in the tree, not in the map) is
  handled by import analysis like a file no test ran, and picks nothing
  of its own: the tests come from the files that import it. A new file
  that no file imports means all the shards, because it may be loaded by
  name at run time (#6590: on 16 Nov 2026 about a third of the pull request
  runs with a backend change ran all six shards only for this reason).
  No map, a map older than 7 days, 2,000 or more picked tests, or any
  error also means all the shards. Every selected run also runs
  `CONTRACT_TESTS` from `backend/tests/_unit_connector_select.py`.
- **How the tests are counted.** The map says how many test items each
  test runs, and that count is used for a test id and for a test file the
  pull request did not change. A test file the pull request changed, or
  that the map does not know, is counted from its source: its test
  functions and `Test*` classes, times the cases of each `parametrize`
  list that is written out or named at module level (also one in
  `pytestmark`), times the `params` of every fixture with `params` in the
  file and in the `conftest.py` files above it, as if every test used
  every such fixture. An empty list counts as one item, as pytest
  collects one skipped test for it, so an unused fixture with an empty
  `params` list never hides a file from the limit. The larger of that
  count and the map's count is used, so a new or expanded test counts
  fully, also when a shared fixture multiplies it. When the file's count
  is uncertain (a
  parametrize or params list built by code, a `pytestmark` that is not
  one plain assignment at module level, `pytest_generate_tests`, a
  `conftest.py` that names `pytest_plugins`, a test class with a base
  from another file, or a bare decorator name from another file), all
  the shards run. On 2026-11-02 the count was certain for 1,078 of the
  1,235 unit test files: right for 1,074, and higher than pytest collects
  for 4 files whose parametrized fixture only some tests use.
- **Old test ids.** The map can be a few days old. A test file can have
  moved to another folder: when its old path is gone and exactly one unit
  test file has the same name, its test ids use the new path. Each unit
  test file name is used once (`tests/test_unit_test_map.py` checks that).
  Otherwise a test id whose file is gone is dropped. A test id that its
  file no longer defines picks the whole file, so pytest never gets an id
  it cannot find.
- **Old map.** A map older than 2 days (`STALE_DAYS`) means all the
  shards too: the nightly run made no new map since then (#7103). The tool
  still picks with such a map and keeps its 7-day limit; the step `map`
  then drops the picked list.
- **The log.** The step `report` of the `changes` job writes one
  line on every pull request, as an annotation and in the step summary. It
  runs after the upload of the picked tests, so it says what the unit
  test jobs really do, for example
  `test map from 2026-11-01 (commit abc1234): 940 of 24,112 tests` or
  `full suite: a migration changed (backend/alembic/versions/0118_x.py)`.
  A failed upload gives `full suite: could not store the picked tests`.
  The line is a notice only when the unit tests run the tests the map
  picked. Every pull request that skips the map gets a warning, so a
  missing or old map is seen (#7103), with the reason: the full suite, one
  connector's tests, a docs-only change, a pull request from a fork (the
  unit test jobs need this repo's runners), one with no backend change
  (only `python-outside-backend` runs), or an earlier failed step of the
  `changes` job (then every unit test job skips). An old map gives one
  more warning, `Old unit test map`.
- **Start the nightly run by hand.** After a night with no map (the alarm
  below is red), start the nightly run by hand on `main`: Actions -> CI ->
  Run workflow, or `gh workflow run ci.yml --ref main`. It runs the same
  jobs as the nightly run and has its own concurrency group, so it cancels
  no pull request or merge queue run (#7236). A run started by hand on
  another branch makes no map: pull requests take only a map of a run on
  `main`. `quality-gate.yml` still analyzes only the nightly run on its
  clock, and a run by hand never cancels that analysis.
- **The alarm.** `.github/workflows/unit-test-map-check.yml` runs after
  each nightly CI run, and after a run started by hand on `main`. It is
  red when that run uploaded no `unit-test-map` artifact, and its summary lists the coverage jobs that did not pass.
  When it cannot read the artifacts of that run, it is red too, with the
  title `Could not check the unit test map`. It
  says only what it found in that run: pull requests may still use an
  older map for 2 days. It
  is a separate workflow, not a job in `ci.yml`: a red job would turn the
  nightly run red, and `quality-gate.yml` runs SonarCloud only after a
  green nightly run.
- **The required check.** The fan-in `python-unit-lane` is unchanged; the
  required check `Python (ruff + mypy + pytest)` keeps its name and its
  strict rule. A selected run does not upload its per-test times.
- **What the map cannot see.** Coverage links a test only to the lines that
  run inside the test function. Code that runs only in fixtures, at app
  start or in background tasks gets no test, so the map can pick too few
  tests for a change there. Tests that a decorator wraps (coverage names
  them after the decorator, like `functools.test_x`) and tests added after
  the map was made run only when their own file changes, and in the merge
  queue.
- **Tests.** `tests/test_unit_test_map.py` checks the rules on a small fake
  tree, runs the real step script from `ci.yml` with a fake `gh`, and
  checks the wiring. It also checks the recorder of read files, with its
  audit hook in a fresh Python. `tests/test_ci_coverage_shards.py` checks that the map
  step waits for every coverage shard, and runs the real step of the alarm
  with a fake `gh`.

### Second runner site

**What it is for.** The heavy runner pool is often full, so pull request
shards wait for a free runner. A second runner site adds room for unit test
shards 5-6 of a pull request. Another team runs the site, on other
machines. So a job there gets no secret of this repository, and a site that
is down must not hold up CI.

**Which jobs may use it.** Only the job `python-unit-shard-second-site` in
`ci.yml` (shards 5-6 of a pull request) and the smoke check
`second-site-smoke.yml`. Only these two name the label
`meho-runners-ci-heavy-site2`. No workflow other than the smoke check, and
no job other than `python-unit-shard-second-site`, runs on the site. So the
merge queue, the nightly run, coverage, integration, migrations, image
build, signing and release workflows, `pr-smoke.yml`, and every job with a
registry or release secret never run there. The smoke check runs there on
its schedule, and when a person starts it by hand.

**Why two shards, not three.** The site has 9 runners, and a shard takes
longer there (about 22 minutes, against about 16 on our own runners). When
every run sent three shards there, more jobs came in than the site could
finish, and jobs waited up to 70 minutes. GitHub does not hand out waiting
jobs in the order they came in, so one run can wait much longer than the
queue length suggests. So a run sends two shards, and none when the site
has no free runners for them (see the last rule below). A run sends a third
shard (shard 3) only when the site has a free runner for it too and the
third site does not take shard 3 (see "Extra shards" under "Third runner
site").

**When shards 5-6 go there.** The step "Pick the runner sites for unit
shards 2-6" in the `changes` job (`scripts/ci/pick_second_site.sh`) writes
`second_site=on` only when all of these hold:

- the repository variable `MEHO_CI_SECOND_SITE` is exactly `on` (lower
  case; `ON` counts as off);
- the event is `pull_request`, from this repository (not a fork);
- the pull request does not have the label `ci-coverage-validate`. The
  coverage job joins the coverage files of all shards and works in the
  checked-out code, so all the files it joins come from the usual runners;
- the actor is not Dependabot;
- it is the first attempt of the run;
- all six shards really run (not docs-only, a backend change, not a
  one-connector run, not a test map run);
- the newest finished run of `second-site-smoke.yml` on `main` of this
  repository passed and started at most 45 minutes ago. The pick reads the
  newest finished run, passed or not: a failed or cancelled newest run keeps
  the site off at once, also when an older run passed. Both repository
  names of that run must be this repository; a missing name does not count;
- the job "Smoke check of the second runner site" passed in that same run
  attempt. A run where the smoke job did not run can also count as passed
  on GitHub, but no runner of the site took a job in it;
- the site has free runners for shards 5-6: the jobs that run at the site,
  the jobs that wait for it and shards 5-6 of this run are at most the
  number of runners of the site (see "Free runners" below). A job counts
  when its labels hold the site label. It runs there when its status is
  in progress, and it waits when its status is queued, waiting, requested or
  pending. A job that runs or waits
  must have a list of labels in which every entry is a text. When one does
  not, the script cannot tell which site it waits for, so the site stays on
  today's pool. The script reads
  the runs that are not completed of `ci.yml` and `second-site-smoke.yml`,
  created in the last 3 hours, and their jobs. The job token cannot list
  the runners of the site (GitHub answers 403), so the jobs are the only way
  to see the queue. Of `ci.yml` it counts only the open pull request runs.
  When more than 8 runs that can use the site are open (`max_open_runs`),
  it reads the jobs of only the 8 newest (by `created_at`) and decides from
  those. Each open run counts once, also when it shows on two pages of the
  run list. An open run whose id is not a number is a doubt. The notice says
  how many jobs run there, how many wait there and how many runners the site
  has. It also says how many runs are open and how many were read, also when
  the count stopped early because the site was already full ("read 1 of 2
  open runs").

**Free runners.** A site gets shards of a run only when it has free runners
for them. Each site has a number of runners: one value per site at the top
of `scripts/ci/pick_second_site.sh` (`site2_runners`, `site3_runners`). A
repository variable per site replaces it; planning sets it when the number
of runners of a site changes. An empty or unset variable means the value in
the script. A value that is not a whole number from 0 to 9999 keeps the site
off for the run, and the notice says why. The pick needs no more reads for
this: it counts the running jobs in the same job lists as the waiting jobs.

| Site | Runners (variable) | First shards | Extra shards | Gets its first shards when | Also gets its extra shards when |
| --- | --- | --- | --- | --- | --- |
| second | 9 (`MEHO_CI_SECOND_SITE_RUNNERS`) | 5, 6 | 3 | running + waiting + 2 <= runners | running + waiting + 3 <= runners |
| third | 6 (`MEHO_CI_THIRD_SITE_RUNNERS`) | 4 | 2, 3 | running + waiting + 1 <= runners | running + waiting + 3 <= runners |

"Running" and "waiting" are the jobs that run at the site and the jobs that
wait for it. A site that has no room keeps the shards where they run without
it. So with 6 runners at the third site: 6 running jobs give it no shard, 3
give it shards 2, 3 and 4, and 4 give it shard 4 only.

**How many reads one pick makes.** The job token may make 1,000 API reads
per hour in this repository. So one pick has a fixed upper limit of 13
reads for the second site: the list of finished smoke runs, the jobs of the
newest run, at most 2 pages of 100 pull request runs of `ci.yml`, open and
finished (`run_pages`), 1 page of smoke runs, and at most 8 job list pages.
A job list of 100 or more jobs is read on a second page, and that page is
one of the 8. A list that goes on after its last allowed page is a doubt,
and the notice then says that the reads of one pick ran out before every
list was read. At 30 pull request runs per hour that is at most 390 reads
per hour. The watchdog job of the site (see "When the site dies") reads too:
once a minute, this run's job list, until every shard of the site has a
runner. A site is picked only when its queue is short, so we expect about 3
reads per watchdog: about 90 reads per hour at 30 runs. So the second site
makes about 480 reads per hour, under half of the limit. With the third
site switched on too, see "Third runner site".

Every doubt (an API error, an odd answer, no smoke run, a queue that
cannot be counted) gives empty, which
means today's pool. The step never fails the job. Its notice says why.

**What changes when it is on.** `python-unit-shard` runs shards 1-4, with
its own runner, secrets and steps. `python-unit-shard-second-site`
runs shards 5-6, under the same check names `Python unit shard N/6`:

- its text names no secret, no `environment` and no `id-token`, and its
  token is read-only. GitHub may send a job every secret its text names,
  also when a condition makes the value empty, so a condition is not
  enough;
- the test images are the public `docker.io/` names, from the same image
  lines as the other job. There is no Docker Hub login, and the spec-shelf
  tests skip, as on a fork. So the skip limit check of the job takes the
  `without_secrets` numbers;
- its first step fails on the first attempt unless the runner has
  `MEHO_CI_SITE=site2`;
- its test steps are YAML aliases (`*unit-...`) of the steps of
  `python-unit-shard`, so the two jobs cannot drift apart. Only the steps
  that read a secret, the cache steps and the step "Hide the proxy name in
  the test reports" differ. That step is the same as in
  `python-unit-shard`, with no `env:` block, so it names no secret;
- its time limit (`timeout-minutes`) is the same as in `python-unit-shard`;
- the job sets `cache-mode: read`, so GitHub lets its token restore caches
  and never save one;
- it restores caches and never saves one: its cache steps use
  `actions/cache/restore`, its `astral-sh/setup-uv` step has
  `save-cache: false`, and it has no step that saves the PHP or the GBK
  locale package files.

The fan-in `Python (ruff + mypy + pytest)` needs both jobs to succeed when
the site is on. When it is off, the second-site job must be skipped.

**The smoke check.** `second-site-smoke.yml` runs by hand, and at minutes 7
and 37 of each hour. The schedule also runs while the site is switched off,
so a site that was down can show that it is back before a person switches
it on again. It has no `pull_request` and no `pull_request_target` trigger.
`scripts/ci/second_site_smoke.sh` fails unless the runner has
`MEHO_CI_SITE=site2`, reaches the hosts a shard needs, can get php and the
GBK locale data, and pulls one test image. Each host is checked on a file that
exists, and only a 2xx answer counts: an error answer from a proxy (for
example 502) fails the check.
A public server can be slow for a moment, so each host and the image pull
get up to three tries, with a pause of 10 seconds between them. Each failed
try prints one line with its exit code or HTTP status, and a pass after a
retry says so. Each pull is stopped after 40 seconds (and 5 more seconds
to end it) and then counts as a failed try.

Ubuntu packages (`--ubuntu-packages`): a unit shard needs php and the GBK
locale data. The check passes in one of two ways, and the output says which:
php, `localedef` and the files `locales/zh_CN`, `charmaps/GBK.gz` and
`charmaps/GB18030.gz` under `/usr/share/i18n` are in the runner image (the
same checks as the step "Install the GBK locale data" in `ci.yml`), or else
Ubuntu's archive `http://archive.ubuntu.com/ubuntu/` gives a 2xx answer in
up to three tries, as for the hosts above. Then a shard whose package cache
misses can install them. When neither is true, the check fails. It only
checks: it installs nothing and changes no apt file. The setting
`MEHO_CI_I18N_DIR` gives another folder than `/usr/share/i18n`; the tests
use it for their fake locale files.

The check asks the archive for a file, not for a folder:
`dists/<release>/InRelease`, which every release has. The archive can
answer 403 for a folder while its files answer 200. `<release>` is the
release name of the runner image (for example `noble`), from
`UBUNTU_CODENAME` or else `VERSION_CODENAME` in `/etc/os-release`. Without
a release name the check fails. The setting `MEHO_CI_OS_RELEASE` gives
another file than `/etc/os-release`; the tests use it.

In the worst case that still passes, the five hosts and the archive take 11
minutes (two tries of 30 seconds, two pauses and a third try of 30 seconds
each) and the pulls take 155 seconds (three tries of 45 seconds and two
pauses). That is 13 minutes 35 seconds, and the rest of the job's limit of
15 minutes is for the checkout and the addresses below (10 seconds each).
Every address in the private pod env `MEHO_CI_DENY_PROBE_HOSTS` (a comma or
a line break ends an entry) must end in a timeout with no connection made. A
refused connection, a certificate error, a success, a name that never
resolved and an empty list all fail. These addresses get one try each, never
a retry: one answer fails the check at once. The log shows only the position and
the exit code of each address, never the address. The smoke job sets
`cache-mode: none`, so GitHub gives it no cache access.

**When the site dies.** The job `second-site-watchdog` runs on a
GitHub-hosted runner when the site was picked. It watches only the shards
of the second-site job (5 and 6, the list `site2_shards` in
`scripts/ci/second_site_watchdog.sh`, which a test ties to the job's
matrix, and shard 3 from `site2_more` when the site runs it too). It finds them by name, so shard 4, which waits for our own
runners, is not watched. It stops the run only when a
shard of the second-site job waited 30 minutes for a runner and the site
started no job at all in those 30 minutes, in any run of the workflows that
use it, or when it cannot read the jobs of those runs. When the site did
start a job, it is busy, not down: the watchdog keeps waiting, at most 35
minutes more (the time limit of a shard). The run list of the smoke check
covers 30 days and is read in parts of 5 days, because GitHub returns at
most 1,000 runs for a search by creation time. Each of these cancels comes
right after a fresh read that shows at least one shard with a waiting status
(queued, waiting, requested or pending). For "the site looks down", that
read must also show that no shard of this run has started: a started shard
shows the site is up, so the watchdog keeps waiting. When three fresh reads
of the run in a row fail, or do not show the state of every shard (for
example a shard with no status), the watchdog cannot decide. Then it cancels the run anyway, so that
the run does not wait on the site until GitHub ends it after 24 hours. Only
when every cancel try fails does the job end red, with a line that asks for
a cancel by hand. Only this job has `actions: write` in `ci.yml`.

**Switch on.** Start "Second runner site smoke" by hand on `main` and check
that it passes. Then set the repository variable `MEHO_CI_SECOND_SITE` to
`on`.

**Switch off.** Set `MEHO_CI_SECOND_SITE` to any other value, or delete it.
The next run uses today's pool for all six shards. The scheduled smoke runs
go on, so their history shows when the site works again.

**A re-run.** A re-run (attempt 2 or later) never uses the site. "Re-run all
jobs" picks again, and the pick says today's pool. "Re-run failed jobs"
keeps the old split, and the failed shards 5-6 run on today's pool, still
with no secret and with the public images.

**Forks.** A fork pull request never uses the site: the job-level guard on
`head.repo`, the pick rule, and no `pull_request` trigger on the smoke
workflow. The repository setting "Require approval for all external
contributors" must stay on, because a fork can edit its own copy of a
workflow.

**Tests.** `tests/test_ci_second_runner_site.py`.

### Third runner site

**What it is for.** Shard 4 is the shard that always waited for our heavy
pool. A third runner site takes it, and with free runners also shards 2
and 3. So when the third site takes its extra shards and the second site
is picked too, our heavy pool runs only shard 1 of a full pull request run
(see the table under "Extra shards").

**How it works.** The same way as the second site, with its own values:

- the repository variable `MEHO_CI_THIRD_SITE` (only the exact value `on`
  counts);
- the runner label `meho-runners-ci-heavy-site3`. Only the job
  `python-unit-shard-third-site` in `ci.yml` and `third-site-smoke.yml`
  name it;
- the smoke check `third-site-smoke.yml` with the job "Smoke check of the
  third runner site", at minutes 22 and 52 of each hour. It runs
  `scripts/ci/second_site_smoke.sh --site site3`, so the runner must have
  `MEHO_CI_SITE=site3`;
- it gets shards only when it has free runners for them (see "Free
  runners" under "Second runner site"); it has 6 runners, or the value of
  `MEHO_CI_THIRD_SITE_RUNNERS`.

The same step "Pick the runner sites for unit shards 2-6"
(`scripts/ci/pick_second_site.sh`) decides both sites in one call. It
writes `second_site=` and `third_site=` (each `on` or empty) and one notice
per site. The shared rules (a pull request from this repository, no label
`ci-coverage-validate`, not Dependabot, the first attempt, all six shards
run) hold for both. The two answers do not depend on each other: a full
second site does not stop the third, and the other way round. With
`MEHO_CI_THIRD_SITE` off, the second site works exactly as before, with the
same reads.

**How many reads.** When both sites are still in the running, the pick reads
each open run's job list once and counts the waiting jobs of both labels
from it. The third site adds 3 reads: its list of finished smoke runs, the
jobs of its newest run, and 1 page of its smoke runs. So one pick makes at most 16
reads, and at 30 pull request runs per hour at most 480 reads per hour.
The extra shards (below) need no read of their own.

The two sites share the 8 job list reads of one pick. The order of the
reads gives each site a fair share: first the runs that both sites need
(one read counts for both), then the runs of the site with the most waiting
jobs so far, so a site that is nearly full can finish its count. When both
have the same count, the site with fewer runs left to read goes first. On
a full tie the run number decides: an odd run number tries the sites from
the end of the list, an even one from the start. So both sites get a turn
across picks. A
site that cannot read all its runs is a doubt and stays on today's pool;
its notice then says that the reads of one pick ran out.

Each picked site also starts one watchdog job, which reads this run's job
list once a minute until every shard of its site has a runner. We expect
about 3 reads per watchdog, because a site is picked only when its queue is
short. With both sites at 30 pull request runs per hour that is about 180
reads per hour. So the picks and the two watchdogs together make about 660
of the 1,000 reads per hour of the job token. A watchdog whose site makes
shards wait reads more: once a minute for up to 30 minutes, and then the
job lists of the site's other runs.

**The job.** `python-unit-shard-third-site` runs shard 4 (check name
`Python unit shard 4/6`), and shards 2 and 3 too when the site takes its
extra shards (see "Extra shards"). It has the same safety shape as the
second-site job: the same `if:` with `third_site`, no secret, no
`environment`, no `id-token`, a read-only token, `cache-mode: read`, and its label only on
the first attempt (else `meho-runners-ci-heavy`). Its steps are the steps
of the second-site job as YAML aliases, except the first step, which fails
on the first attempt unless the runner has `MEHO_CI_SITE=site3`.

The required check `Python (ruff + mypy + pytest)` needs the third-site job
to pass when `third_site` is `on`, and to be skipped when it is empty.

**When the site dies.** The job `second-site-watchdog` runs once per picked
site (a matrix of `site2` and `site3`). `scripts/ci/second_site_watchdog.sh
site3` watches the shards of the third site (shard 4, and shards 2 and 3
when it takes its extra shards), the label of the third site and the runs of
`ci.yml` and `third-site-smoke.yml`, and its messages name
`MEHO_CI_THIRD_SITE`. It is still the only job with `actions: write`. When
a site runs its extra shard, the job passes `on` as the second value, and
the watchdog watches that shard too (`site2_more`, `site3_more`).

**Extra shards.** A picked site also takes more shards when it has free
runners for them too: the second site shard 3, the third site shards 2 and
3. The jobs that run and wait there, its first shards and its extra shards
must be at most its runners (see "Free runners" under "Second runner
site"). A site that is fuller keeps only its first shards. The
pick writes `second_site_more=on` and `third_site_more=on` for this; the
`changes` job passes each on only together with `on` for its site. Every
doubt means empty.

When both sites have room for shard 3, the third site gets it, and
`second_site_more` stays empty. The third site has the most free runners:
on 1 December 2026 a job waited 0.2 minutes there. Shard 3 is the shard
whose slowest test is farthest from the time limit of one test on the
site (270 s): about 18 s on our own pool in the three newest merge queue
runs, so about 25 s on the third site. The other shards that the third site
could take have slower tests: shard 5 up to 35 s, shard 1 up to 51 s and
shard 6 up to 63 s. Shard 1 is not a pick either: `python-unit-shard`
keeps it whenever the second site is on, and only that job checks the spec
shelf (see below).

A shard that a site takes does not run in `python-unit-shard` or in
`python-unit-shard-hosted`. When the second site is on and the third site
takes its extra shards while the GitHub-hosted runners are on, no shard is
left for the hosted job: it is skipped, and the required check expects it
to be skipped. A re-run puts
every shard back on our heavy pool, as before. The merge queue, pushes and
the nightly run never use a site.

**Which shard runs where** (first = `python-unit-shard`, our heavy pool;
"on + extra" = the site also takes its extra shard):

| GitHub-hosted / second site / third site | first | GitHub-hosted | second site | third site |
| --- | --- | --- | --- | --- |
| off / off / off | 1, 2, 3, 4, 5, 6 | - | - | - |
| off / off / on | 1, 2, 3, 5, 6 | - | - | 4 |
| off / off / on + extra | 1, 5, 6 | - | - | 2, 3, 4 |
| off / on / off | 1, 2, 3, 4 | - | 5, 6 | - |
| off / on / on | 1, 2, 3 | - | 5, 6 | 4 |
| off / on / on + extra | 1 | - | 5, 6 | 2, 3, 4 |
| off / on + extra / off | 1, 2, 4 | - | 3, 5, 6 | - |
| off / on + extra / on | 1, 2 | - | 3, 5, 6 | 4 |
| off / on + extra / on + extra | 1 | - | 5, 6 | 2, 3, 4 |
| on / off / off | 4, 5, 6 | 1, 2, 3 | - | - |
| on / off / on | 5, 6 | 1, 2, 3 | - | 4 |
| on / off / on + extra | 5, 6 | 1 | - | 2, 3, 4 |
| on / on / off | 1, 4 | 2, 3 | 5, 6 | - |
| on / on / on | 1 | 2, 3 | 5, 6 | 4 |
| on / on / on + extra | 1 | - | 5, 6 | 2, 3, 4 |
| on / on + extra / off | 1, 4 | 2 | 3, 5, 6 | - |
| on / on + extra / on | 1 | 2 | 3, 5, 6 | 4 |
| on / on + extra / on + extra | 1 | - | 5, 6 | 2, 3, 4 |

"On" means that the pick of the run said `on`. In the rows "on + extra /
on + extra", the second site had room for shard 3 too, but the third site
takes it. `python-unit-shard` keeps at least one shard in every row,
because only it checks the spec shelf.
`tests/test_ci_runner_site_extra_shards.py` checks this table against the
jobs in `ci.yml`.

**Switch on.** First, outside this repository: register the runner set of
the third site for this repository with the label
`meho-runners-ci-heavy-site3`; give each runner `MEHO_CI_SITE=site3` and a
filled `MEHO_CI_DENY_PROBE_HOSTS` in its env; keep every secret of this
repository off the site. Then start "Third runner site smoke" by hand on
`main` and check that it passes. Then set `MEHO_CI_THIRD_SITE` to `on`.

**Switch off.** Set `MEHO_CI_THIRD_SITE` to any other value, or delete it.
Shards 2, 3 and 4 then run where they ran before.

**Tests.** `tests/test_ci_third_runner_site.py` and
`tests/test_ci_runner_site_extra_shards.py`.

### A runner site can be slower

The second and the third runner site run the same unit shard slower than
our own pool. Measured on 30 November 2026: the third site about 40%
slower, the second site 22 to 30% slower. So a shard there can pass every
test and still run longer than the numbers made for our own pool.

These numbers follow the speed of a site. Each site job
(`python-unit-shard-second-site` and `python-unit-shard-third-site` in
`ci.yml`) sets them in its own block:

- `MEHO_CI_SITE_TIME_FACTOR` in the job's `env` (start: `1.5` for both
  sites). This is the one place of the factor.
- **The time limit of one test.** The pytest step runs with
  `--timeout` of 180 s times the factor (270 s at 1.5).
- **The shard budget** (1500 s of pytest time) stays the same, but on a
  site it only warns: the step prints the measured time and a warning
  line, and does not fail the job. The budget is an early warning for our
  own pool.
- **The cap of the whole job** (`timeout-minutes`) is the cap of
  `python-unit-shard` (35 minutes) times the factor, rounded up (53
  minutes). Change it together with the factor.
- **The wait for a test container.** `start_test_container` in
  `backend/tests/_container_ready.py` waits for a container times the
  factor (60 s and 120 s become 90 s and 180 s at 1.5).

A later attempt of a site job (a re-run) runs on our own pool, so it has
no factor: 180 s per test, a budget that fails the job, and a cap of 35
minutes. The factor and the cap use the same attempt check as `runs-on`.

Every other job has no factor: our own pool, the GitHub-hosted shards, the
merge queue and the nightly run keep 180 s per test, fail on the budget,
and keep 35 minutes. Tests that use `wallclock_limit` have their own factor
(`MEHO_TIME_LIMIT_FACTOR`). The watchdog of the sites does not change.

**Tests.** `tests/test_ci_runner_site_time_factor.py`.

### GitHub-hosted unit shards

**What it does.** With the repository variable `MEHO_CI_PR_HOSTED` set to
exactly `on`, unit shards 1-3 of a pull request run on GitHub-hosted
`ubuntu-latest` runners, in the job `python-unit-shard-hosted`. When the
second site is on too, shards 1 and 4 stay on our heavy pool, shards 2-3
go to GitHub-hosted runners and shards 5-6 to the second site. So a pull request uses fewer of our heavy
runners, and that pool serves the merge queue and the nightly run. Shards
4-6 still wait for our heavy pool when the second site is off, and shard 4
when it is on. The check
names stay `Python unit shard N/6`, and the required check `Python (ruff +
mypy + pytest)` still needs all six shards to pass, wherever they ran.

**One shard always stays on our pool.** Only the job `python-unit-shard`
checks out the spec shelf and runs the step "Verify spec-shelf provisioned
the pinned specs". So on every full pull request run from this repository,
that job runs at least one shard, in every switch state. The required check
fails when that job did not succeed on such a run.

**When shards 1-3 go there.** The step "Pick the runners for unit shards
1-3" in the `changes` job (`scripts/ci/pick_pr_hosted.sh`) writes
`pr_hosted=on` only when all of these hold: the variable is exactly `on`,
the event is `pull_request` from this repository (not a fork), it is the
first attempt of the run, and all six shards really run (not docs-only, a
backend change, not a one-connector run, not a test map run). Every doubt
gives today's pool. Its notice says why.

**Which shard runs where.**

| Case | Shard 1 | Shards 2-3 | Shard 4 | Shards 5-6 |
| --- | --- | --- | --- | --- |
| switch off, second site off (or not set) | our heavy pool | our heavy pool | our heavy pool | our heavy pool |
| switch off, second site on | our heavy pool | our heavy pool | our heavy pool | second site |
| switch on, second site off | GitHub-hosted | GitHub-hosted | our heavy pool | our heavy pool |
| switch on, second site on | our heavy pool | GitHub-hosted | our heavy pool | second site |
| merge queue | heavy queue pool | heavy queue pool | heavy queue pool | heavy queue pool |
| nightly run | our heavy pool | our heavy pool | our heavy pool | our heavy pool |
| fork pull request | skipped, as before | skipped, as before | skipped, as before | skipped, as before |
| re-run (attempt 2 or later) | our heavy pool | our heavy pool | our heavy pool | our heavy pool |

"Second site on" means that the pick of the run said `on`. When the site
is switched on but the pick says today's pool (for example, more than 3
jobs already wait there), the run is in the "second site off" row. The
third site and the extra shards of the sites change this table: a shard
that a site takes does not run here. The full table is under "Third runner
site".

"Re-run all jobs" picks again and gets today's pool. "Re-run failed jobs"
keeps the old split, and the job's `runs-on` sends the failed shards 1-3 to
our heavy pool, so one click gets a run off a GitHub outage.

**The job shape.** The same as `python-unit-shard-second-site`: its text
names no secret, no `environment` and no `id-token`, its token is
read-only, it uses the public `docker.io/` test images, and the spec-shelf
tests skip. Its steps are YAML aliases of the steps of the second-site job,
without the second-site check, the step "Hide the proxy name in the test
reports" and the upload of the per-test times (times from other machines
must not go into the shard split; refresh the split from a merge queue or
nightly run). It uses only the free `ubuntu-latest` label.

**Waits.** Standard GitHub-hosted runners are free for a public repository,
but the organisation shares a limit of 20 GitHub-hosted jobs at the same
time (GitHub Free plan). Above it, a job waits in the queue for a free slot;
nothing fails. Some jobs of a merge queue run are GitHub-hosted too (for
example the two `kind` jobs of the chart test), so they share these 20
slots; this switch moves none of them. With the switch on, the shards that
still run on our heavy pool wait for it as before: shards 4-6 when the
second site is off, shards 1 and 4 when it is on.

**Switch on.** Set the repository variable `MEHO_CI_PR_HOSTED` to `on`.

**Switch off (the way back).** Set it to any other value, or delete it. The
next run puts shards 1-3 back on our heavy pool. Shards 4-6 run on our
heavy pool, or shards 5-6 on the second site when that site is on. No code change is
needed.

**Tests.** `tests/test_ci_pr_hosted_unit_shards.py`.

### Light merge-queue jobs on GitHub-hosted runners

**What it does.** With the repository variable `MEHO_CI_QUEUE_LIGHT_HOSTED`
set to `on`, these light jobs of a merge-queue run use GitHub-hosted
`ubuntu-latest` runners instead of our small pool `meho-runners-ci`:

| Workflow | Job | Why it needs nothing inside |
| --- | --- | --- |
| `ci.yml` | `python-lint` (Python lint + typecheck) | uv, ruff and mypy from public sources; no secret, no image. |
| `ci.yml` | `connector-package-template` | Runs the sample connector's tests and builds its wheel with public Python packages; no secret, no image. |
| `ci.yml` | `go-lint-test` (Go (golangci-lint + go test)) | Go and golangci-lint from public sources; no secret. |
| `ci.yml` | `cli-api-snapshot-freshness` | Makes the API snapshot again with uv, Go and make from public sources; no secret. |
| `ci.yml` | `python-light-tests` (Python light tests) | uv, Helm, Node, jq and git from public sources; no secret, no image. |
| `chart.yml` | `validate` (Lint + template + kubeconform) | helm and kubeconform from public sources; no cluster, no secret. |

Each of these jobs already runs on `ubuntu-latest` in every pull request
run. With the switch off or not set, they use `meho-runners-ci` in the
merge queue, as before. Pull request runs, pushes to `main` and the
nightly run do not change in any switch state.

**Not on the list.**

- `redaction-compare` (Secret hiding compared with the base branch): in
  the merge queue it pulls its Python image through the image proxy cache
  (the secret `CI_IMAGE_PROXY`), which only our own runners reach. It
  stays on `meho-runners-ci`.
- `gitleaks` (secret-scan.yml) and `python-deps` (security-scan.yml): they
  do not run in the merge queue at all, so there is nothing to move.

**Required checks.** The switch changes only `runs-on`. No `if:`, secret,
permission or `needs:` changes. The fan-in checks (`Python (ruff + mypy +
pytest)`, the chart gate) read the result of each job as before, so a
skipped or cancelled job still fails them.

**Waits.** GitHub-hosted jobs of the organisation share one limit of 20
jobs at the same time (see "GitHub-hosted unit shards"). The switch adds
about six jobs per merge-queue run to that limit.

**Switch on.** Set the repository variable `MEHO_CI_QUEUE_LIGHT_HOSTED` to
`on`. GitHub compares text without looking at upper and lower case, so
the switch is on for `on` in any case of letters (`on`, `ON`, `On`,
`oN`). Any other value means off.

**Switch off (the way back).** Set it to any other value, or delete it.
Do this when merge-queue jobs wait for GitHub-hosted runners (for example
during a GitHub outage, or when the 20-job limit is full). The next run
puts the jobs back on `meho-runners-ci`. No code change is needed.

**Tests.** `tests/test_ci_queue_light_hosted.py`.

### Runner-CPU rule

**`pytest-xdist -n` must stay below the runner container's usable
cores**, leaving at least one core for the GHA agent + xdist
coordinator.

The `meho-runners-ci-heavy` pod is currently `requests=limits=6000m`
(QoS Guaranteed — no burst slack). With a hard 6-core cgroup quota the
kernel enforces the cap via CPU throttle: once `-n` workers + the xdist
coordinator + the GHA agent saturate the quota, the agent is
CPU-throttled, misses its heartbeat, and GitHub kills the job with
"runner lost communication" — even though the node is at ~0% CPU.
That is the root cause of the `~15-21 min` failures that `-n 6 → 4 → 3`
failed to fix: reducing `-n` only shifts the throttle timeline by a few
minutes against a hard cap.

**The correct fix is burst headroom on the pod's CPU _limit_**, not a
smaller `-n`. Target: request 4000m / limit 7000m (a change of the runner
pool, outside this repo; tracked here as #1983). Until that lands,
do not raise `-n` above the current value to chase wall-clock gains — the
heartbeat failures will return.

### Runner allow list

`backend/tests/test_ci_runner_allow_list.py` fails when a workflow job names a runner
that is not on its short allow list (the standard GitHub-hosted runners we use and our
own runner sets), because larger GitHub runners are billed also for a public repository.

The test reads each workflow file as text. The list holds exact texts: every line with
`runs-on` (outside a comment) must match one of them word for word, and the test names
the file and line number of each line that does not. The test does not work out what an
expression gives. `runs-on: ${{ matrix.runner }}` passes only with the one allowed
`include:` line as the job's whole matrix. A new form, or a changed one, is added to the
list on purpose, in the pull request that brings it.

### Vendor spec shelf in CI (#2949)

The real-spec lanes check ingest and op_id reconciliation against **real**
vendor API files that are deliberately not in this public repo (often
because of their licence). The lists in `ci/spec-shelf/` name the files
(today Argo CD, Azure ARM, Harbor, Hetzner Robot, Keycloak, Loki, Proxmox
and RabbitMQ). The vCenter files that started this wiring left with
evoila's own connectors. `ci.yml` provisions the files at runtime, gated
on a secret:

- Both Python test jobs (`python-unit-shard` and
  `python-integration-shard` — every shard of each) carry a
  secret-gated "Checkout vendor vCenter spec-shelf" step: a cone-mode sparse
  checkout of the listed shelf folders from a private shelf repo into
  `$GITHUB_WORKSPACE/spec-shelf`, authenticated by the **`SPEC_SHELF_TOKEN`**
  repo secret (fine-grained PAT, Contents read-only, that single repo).
- `MEHO_CONSUMER_DOCS_ROOT` is set **unconditionally** to
  `$GITHUB_WORKSPACE/spec-shelf/docs` on both jobs. When the secret is absent
  (fork PRs, Dependabot runs, not-yet-provisioned repos) the checkout step
  skips, the directory doesn't exist, and the resolvers
  (`backend/tests/_spec_shelf.py`, the product-agnostic #2980 harness)
  return `None` → the lanes
  `pytest.skip()`. The skip limit check then takes the `without_secrets`
  numbers of `backend/tests/_skip_limits.json`, so such a run passes, and a
  test file that skips more tests than its number fails. When the secret exists, the lanes run for real, and a fail-loud verify step turns any shelf-layout
  drift into a job failure instead of a silent regression to lane-skip.
- Lane placement (#2980): the seconds-cheap reconcile lanes run armed in
  the unit sweep. Full-ingest tests of a real vendor spec (minutes per
  lane) belong in `python-integration-shard`, never in the unit sweep;
  rule of record: `docs/decisions/spec-reconcile-guards-standard.md`.
  The vSphere canary that first set this rule left with evoila's own
  connectors (#3345) and runs in the private connector package.
- The required shelf files are listed in `ci/spec-shelf/`, one small
  `.txt` file per product version, one file path per line. The script
  `scripts/ci/spec_shelf.sh` reads the lists: a step before the checkout
  prints the shelf folders as its `paths` output (the checkout's
  `sparse-checkout` input), and the verify step checks each file and
  prints one line per file. A missing file fails the job with the
  "Spec-shelf layout drift" error; a missing, empty or bad list fails it
  too. `ci.yml` names no shelf file. Tests:
  `backend/tests/test_ci_spec_shelf_lists.py`.
- Per-vendor reconcile lanes (#2981-#2993) extend the same
  wiring — one new list file per product version, no change in
  `ci.yml`, same `SPEC_SHELF_TOKEN`, never a new secret. Standard + extension
  mechanics + red-lane protocol:
  [`docs/decisions/spec-reconcile-guards-standard.md`](../decisions/spec-reconcile-guards-standard.md).
- The `secrets` context is unavailable in step-level `if:`, so the gate is
  the job-env boolean `SPEC_SHELF_READY` — `true` when the token and the
  `SPEC_SHELF_REPOSITORY` secrets are both set; never the token value.

Licensing record, signoff gate, and the full provisioning/rotation runbook:
[`docs/decisions/vendor-spec-ci-provisioning.md`](../decisions/vendor-spec-ci-provisioning.md).
The `SPEC_SHELF_TOKEN` secret is set on this repo (`gh secret list`), so
the lanes run on same-repo pull requests and in the merge queue.

### Fail-loud posture

No step in `ci.yml` that checks a rule carries `continue-on-error: true`.
Linters, formatters, type checkers, tests, and the kubeconform schema
validation are all allowed to fail the job. Only steps that store or
measure something (artefact and junit uploads, timing and memory
samples) and the two nightly coverage jobs (`python-coverage`,
`python-coverage-combine`) soft-fail: losing them degrades a signal (for
example SonarCloud gets no coverage for the run) but never invalidates
the test outcome, and `quality-gate.yml` already guards its own
`actions/download-artifact` with `continue-on-error` for the same
reason.

### Internal names come from repository secrets

The workflows name no internal host, repository or CA. They read four
repository secrets instead:

| Secret | Holds | Read by |
|---|---|---|
| `CI_IMAGE_PROXY` | `<host>/<project>` of the image proxy cache of the CI cluster | `ci.yml` (test images), `security-scan.yml` (Semgrep image), `runner-smoke.yml` |
| `SPEC_SHELF_REPOSITORY` | `<owner>/<name>` of the vendor spec shelf | `ci.yml` (shelf checkout) |
| `CI_PROXY_CA_NAME` | the common name of the CA that signs the proxy certificate | `runner-smoke.yml` |
| `RKE2_OIDC_AUDIENCE` | the OIDC audience the CI cluster API server trusts | `pr-smoke.yml` |

- **Why secrets, not repository variables.** The run logs of this
  public repository can be read by everyone. GitHub prints each step's
  `env:` and inputs in the log before the step runs, and a container
  image before any step runs. A variable shows there in clear, before an
  `::add-mask::` can hide it. A secret shows as `***` everywhere.
- **No `container:` with the proxy.** `container.image` cannot read a
  secret, so the Semgrep job runs its image with `docker run` in a step.
- **The first step checks them.** In the jobs that need them, the step
  "Read the CI repository secrets" (`scripts/ci/repo_secrets.sh`) fails
  with a message that names an empty secret, so no test skips quietly.
  It also hides the parts of a value that GitHub does not hide on its
  own (the proxy host, the shelf name without its owner) and sets the
  test images. In another repository (a fork that runs the workflows
  itself) the images come from Docker Hub instead.
- **Dependabot runs** read only the Dependabot secret store, so
  `CI_IMAGE_PROXY` and `SPEC_SHELF_REPOSITORY` must be set there too.
- `backend/tests/test_ci_repo_secrets.py` checks all of this, and that
  no workflow reads these names from `vars`.

### Test images come through the image proxy

A test must not pull from Docker Hub, quay.io or another outside registry
while it runs. Docker Hub answers "429 Too Many Requests" when too many pulls
come from one address, and the self-hosted runners share one address. A
required check that fails this way can throw a ready pull request out of the
merge queue.

The rule:

- A CI test job pulls or builds from an image only through the CI image proxy
  cache (the secret `CI_IMAGE_PROXY`), or from the organisation's own
  registry where a job cannot reach the proxy.
- Each image that a test uses has a variable `MEHO_TEST_<NAME>_IMAGE` with a
  public default in the test file (`os.environ.get("MEHO_TEST_X_IMAGE",
  "<default>")`). A test never names an image in plain text.
- A Dockerfile that a test builds takes its base image from a build argument
  (`ARG DEBIAN_IMAGE=...` and `FROM ${DEBIAN_IMAGE}`). The test passes the
  variable as the build argument.
- A test builds its image with `build_test_image` in
  `backend/tests/_test_image_build.py`. The step "Pull the test images"
  pulls the base image before pytest, and the build asks for no pull, so
  Docker uses the copy on the runner. A failed build names only the image
  tag, not Docker's output. `backend/tests/test_ci_test_image_build.py`
  checks that each job pulls the base images of the builds it runs.
- CI sets each variable with `PROXY/<image>` (or `PROXY_ONLY/<image>` for a
  large image) in the image block of the step "Read the CI repository
  secrets", in every job that runs the test. Official Docker Hub images
  need the `library/` part: `PROXY/library/mongo:8`.
- The proxy serves Docker Hub images and quay.io images (Keycloak,
  OpenBao).
- The Docker daemon of a runner has no registry mirror. So the testcontainers
  library would pull its Ryuk clean-up helper from Docker Hub.
  `RYUK_CONTAINER_IMAGE` in the same block names it through the proxy.
- The core Keycloak and OpenBao images (`MEHO_TEST_CORE_KEYCLOAK_IMAGE`,
  `MEHO_TEST_CORE_OPENBAO_IMAGE`) name the digest that the chart pins in the
  subchart's `values.yaml`, not the tag: a tag can move to another build. With
  an empty variable the core tests use the chart's own image.
- A test that runs several versions has one variable for each version
  (`MEHO_TEST_POSTGRES_16_IMAGE`, `MEHO_TEST_MONGODB_8_IMAGE`). The single
  name (`MEHO_TEST_POSTGRES_IMAGE`) runs one image by hand. Each version run
  has a fixed test id (`postgres-16`, `mongo-8`). A step before each upload
  of a test report replaces the proxy name in it.
- The k3s node inside a test container has its own image store and does not
  pull through the proxy. So the fixture of `test_connectors_k8s_k3d.py`
  has the Docker daemon of the tests pull the images its pods need: busybox
  (`MEHO_TEST_BUSYBOX_IMAGE`) and the pause image that every pod needs
  before its containers start (`MEHO_TEST_K3S_PAUSE_IMAGE`). It copies both
  into the node (`tests/integration/_k3s_node_images.py`) and starts k3s
  with `--pause-image`. The node then pulls nothing for these pods. When a
  copy fails, the test run gives a warning, and a pod test that cannot
  start skips with the pod's warning events. The warning names the image
  without its registry part and the exit code of the import.
- Packages that a Dockerfile installs at build time (the bind9 test images
  run `apt-get`) come from the Debian package servers. They are a package
  download, not an image pull, and stay outside the proxy.
- When the proxy is down or has no copy of an image, the pull fails. CI does
  not pull that image from Docker Hub instead. The test then fails, or skips
  where its fixture skips when its container cannot start.
- GitHub hides a secret in the job log only. So the unit shard jobs (also
  `python-unit-shard-second-site`), the coverage job and the integration
  shard jobs run the step "Hide the proxy name in the test reports" before
  they upload their JUnit files and pytest log.
  `scripts/ci/hide_proxy_name.py` replaces the proxy value and its host with
  `PROXY`, also in URL-encoded form. Each upload of these reports runs only
  when this step passed. The coverage data files stay as they are.

`backend/tests/test_ci_test_images.py` pins the rule, with the reader in
`backend/tests/_ci_image_check.py`. It finds the test jobs in `ci.yml` itself:
each job with a pytest step (`uv run pytest`, `uv run python -m pytest` or
`python -m pytest`), and the test files that step runs (its `find` and
`grep -rl` lists, the files that `tests/_outside_backend_tests.py` finds, and the
paths on the pytest command line). It fails:

- when a test file names an image in plain text, or has a `FROM` line with a
  fixed name. It reads every file under `tests/integration` and
  `tests/migrations`, and every other file that imports testcontainers or
  the Docker SDK. In the image place of a container start (the first
  argument of a testcontainers class that the file calls by its imported
  name, or `image=` of any call), of a pod spec (the
  `image` key) or of a client model (`image=`), any fixed text counts: a
  bare name, a name without a tag, an f-string, a joined string, or a
  constant with `DEFAULT` in its name. A testcontainers class with no image
  argument fails too, because it starts its own default image;
- when a job runs a test that reads an image variable, and does not set the
  variable with `PROXY/` or `PROXY_ONLY/`. A test counts with its
  `conftest.py` files and every helper module under `tests/` that it
  imports (for example `tests/_pgvector_image.py`);
- when a command of a test job in `ci.yml` or `chart.yml` pulls or builds
  from an image, and names no image variable that the job sets through the
  proxy. Each command counts on its own: `docker pull`, `docker run`,
  `docker create`, `docker build`, `docker buildx build`, `docker compose`,
  `docker-compose`, `kind create cluster`, and the actions `docker://...`,
  `setup-kind` and `docker/build-push-action`. Comment lines do not count.
  The check reads pull request runs and merge-queue runs.

**The exception list** is `backend/tests/ci_test_image_exceptions.json`. Each
entry has a reason. The test fails when an entry no longer applies, so the
list does not grow old. It holds:

- `redaction-compare` in `ci.yml`, for its pull request runs only. They run
  on a GitHub-hosted runner, which cannot reach the proxy, and pull one
  pinned Python image by digest. A merge-queue run of the job runs on the
  self-hosted pool and takes the same image, by the same digest, through the
  proxy (`MEHO_TEST_PYTHON_IMAGE`). The check fails when a merge-queue run
  of a job on the list pulls from outside.
- `python-outside-backend` in `ci.yml`: a GitHub-hosted runner on pull
  requests. The merge queue runs the same tests in the unit shards, through
  the proxy.
- `python-unit-shard-second-site` in `ci.yml`: the job names no secret, so
  it reads no proxy name. Its step "Use the public test images" sets the
  same image lines as `python-unit-shard`, with the public `docker.io/`
  names, and `test_image_step_uses_the_same_image_lines_with_no_secret`
  keeps the lines equal.
- the four kind jobs in `chart.yml` (`helm-test`, `helm-test-byo`,
  `rollback-drill`, `upgrade-from-release`): GitHub-hosted runners. kind
  pulls its node image, and the jobs pull the images they load into kind.
- variables that a job may leave unset, each with the jobs it holds for:
  the single-image variables `MEHO_TEST_POSTGRES_IMAGE` and
  `MEHO_TEST_MONGODB_IMAGE` in the integration shards (CI sets the
  per-version ones), and `MEHO_TEST_KEYCLOAK_IMAGE` in the unit shards and
  the coverage job (the acceptance tests import a helper from
  `tests/integration/conftest.py` and never start Keycloak). Such an entry
  fails when no listed job still runs a test that reads the variable, or
  when the job sets it in the image block of the step "Read the CI
  repository secrets".

The jobs that set test images are `python-unit-shard`, `python-coverage`,
`python-integration-shard`, `python-migration-tests`, `python-timing-tests`
and, in merge-queue runs, `redaction-compare`.

### Why no image build job

`ci.yml` deliberately does **not** build the backplane container image.
[`image.yml`](../../.github/workflows/image.yml) runs on PRs that touch
`backend/**` or `.github/workflows/image.yml`
(path-filtered, see `image.yml`'s `on.pull_request.paths`) with
`push: false` — the Dockerfile + dep-resolution gate. The trivy scan of
`backend/uv.lock` is not in `image.yml`: it is the `python-deps` job of
`security-scan.yml`, which runs on every PR (see
`docs/codebase/backend.md`). PRs that don't touch the backend
(chart-only, CLI-only, docs-only) skip the image build by design,
because the gate's inputs haven't changed and rebuilding would add zero
signal. Repeating the build in `ci.yml` would double the cost for
backend PRs and pointlessly run the gate for the non-backend PRs that
`image.yml` already filters out. The same reasoning applies to the
chart publish (`chart.yml` runs `validate` + the required `helm-test`
job on PRs, gated by a `changes` job rather than an `on:` path filter —
a path-filtered workflow whose job is a *required* check would block
non-chart PRs on a never-reported status, so the jobs skip via a
job-level `if:` (→ reported Success) when the chart is untouched) —
`ci.yml` exercises a parallel `helm lint`/`helm template`/
`kubeconform` pass unconditionally so a chart-touching regression also
fails the central CI check, but it does not duplicate the publish
path. Migration backward-compat (`migration-compat.yml`), dependency
license scan (`dependency-license-check.yml`), secret scan
(`secret-scan.yml`), and the SAST stack (`security-scan.yml`) all stay
in their dedicated workflows. There, the `Semgrep SAST` job sends every
finding of its four rule packs and the MEHO rules (error, warning and
info) to the GitHub Security tab and shows new ones as annotations on
pull requests, but it fails only on a finding from an error-level rule.

### MEHO Semgrep rules (`.semgrep/rules/`)

The `Semgrep SAST` job also runs MEHO's own rules. They check the rules of
this codebase that the registry packs cannot know. Every rule is error
level, so a finding fails the required check.

| Rule | Reports |
|---|---|
| `meho-shell-command` | `shell=True`, `os.system`, `os.popen`, `asyncio.create_subprocess_shell` |
| `meho-ssh-command-from-params` | a value from the operation's `params` in an SSH command (`_run_command`) without `shlex.quote`, `int(...)` or a check against a fixed list |
| `meho-powershell-script-from-params` | a value from `params` in a `pwsh_run` or `encode_pwsh_command` script without `ps_single_quote`, `int(...)` or a check against a fixed list |
| `meho-sql-string-built` | SQL text built with an f-string, `+`, `%` or `.format` in `text(...)`, `.execute(...)` and the like |
| `meho-httpx-client-unpinned` | a connector `httpx` client with no `transport=` (use `build_http_client` or a pinned transport) |
| `meho-tls-verify-off` | `verify=False` or `ssl=False` |
| `meho-vault-direct-call` | `hvac.Client(...)` or a KV call outside the reviewed Vault files |
| `meho-yaml-unsafe-load` | a YAML load that is not safe (`yaml.load` without `SafeLoader`, `unsafe_load`, `full_load`) |
| `meho-xml-stdlib-parse` | XML parsed with the standard library or `lxml` (use `defusedxml`) |
| `meho-route-without-login` | a route with no signed-in caller or login check in its parameters and no `dependencies=`. A login check counts only as the type (`Operator`), inside `Depends(...)`/`Security(...)`, or as a module-level name such as `_require_operator`; a plain `verify_tls: bool` or `is_admin: bool` does not |
| `meho-url-path-from-params` | in a connector, a value from `params` in a URL path (an f-string, `+`, `.format` or `%` that starts with `/` or `http(s)://`) without `quote(value, safe="")` or a checking helper. `str()`, `.strip()`-like methods and `quote(value)` with no `safe=` (it keeps `/`) are not a check |
| `meho-limit-without-max` | a page size (`limit`, `page_size`, `per_page`, `max_results`, `max_rows`, `max_items`, `top_k`, `batch_size`) declared with `Query`, `Form`, `Body` or `Field` without `le=` or `lt=` |
| `meho-yaml-read-unbounded` | YAML parsed from a whole read with no size cap (`read_text()`, `read()`, `request.body()`, `response.text`/`.content`, an open file) unless a check of `len(...)` against an upper bound raises first. A check for an empty or short text is not a cap |
| `meho-archive-read-unbounded` | `extractall`, `shutil.unpack_archive`, `gzip`/`zlib`/`bz2`/`lzma.decompress`, `decompressobj().decompress(data)` without a max length (or with 0), `read()` with no size on a gzip/bz2/lzma stream or a zip member, and zip or tar member reads or extracts |

The taint rules (`params` into a command or script) treat a call to a
helper as safe, so a helper that builds and quotes the text is trusted.
Only string building (f-string, `+`, `.format`, `.join`) carries a value
through.

Semgrep reads a file with a `type X = ...` line with an older parser. That
parser cannot match a pattern inside an f-string, and it drops the quotes
of a plain string. So `meho-url-path-from-params` matches the whole
f-string, and its fixture `meho-url-path.type-alias.py` has such a line.

Each rule has a fixture file in `.semgrep/rules/tests/` with the same
name (a second one may add a part, like `meho-url-path.type-alias.py`):
`# ruleid:` marks a line the rule must report, `# ok:` a line it must not,
and `# todoruleid:` a known miss. The step "Test the MEHO rules" runs
`semgrep --test --config .semgrep/rules .semgrep/rules/tests`. Run the same
command, and `semgrep scan --config .semgrep/rules --error .`, before you
change a rule. Default Semgrep scans skip folders named `tests`, so the
registry packs never read the fixtures.

A reviewed exception goes in the rule, with the reason in a comment: a
file in `paths.exclude` (the SQL, HTTP client, Vault, YAML and limit
rules) or a handler name and route path in the public-route list of
`meho-route-without-login`. Do not use `# nosemgrep`: the reason then
sits far from the rule, and some registry rules do not honour it.

### Secret scan (`secret-scan.yml`)

Two jobs scan for secrets:

- **`TruffleHog Secret Scan`** (a required check) scans the commits of
  the push, pull request or merge-queue range.
- **`Gitleaks whole-tree scan`** (#5333) scans every file of the
  checkout with `gitleaks dir`. It uses the same gitleaks version as the
  pre-commit hook (`.pre-commit-config.yaml`), downloaded from the
  release and checked against a pinned SHA-256. The hook checks only the
  lines a commit adds. So without this job, a made-up secret with no
  skip mark showed up only later, when a merge of main into an older
  branch brought the whole file into a commit.

A test that needs a made-up secret marks its line with a
`# gitleaks:allow` comment (gitleaks skips any line that holds this
text). The repo has no `.gitleaksignore` file: its entries name a line
number, so they stopped working when the value moved. When a value
cannot carry a comment on its own line (for example a shell line that
ends in `\`), move it to a line that can.

### Private name check (`private-names-check.yml`)

The job `Private name check` keeps internal names out of public text. It
reads only the lines a pull request adds, in every file except
`CHANGELOG.md`, and compares them with a list of patterns.
Files that Git treats as binary are read as text too (`git diff --text`),
so a NUL byte or a `-diff` attribute cannot hide an added line.

- The list is the repository secret `PRIVATE_NAME_LIST`: one pattern per
  line, case does not matter. It is not stored in this repository, and
  the job never prints it.
- On a hit the job prints the file and the line number and the sentence
  "this line holds a word of the private name list". It never prints the
  word, the pattern or the line.
- It runs on `pull_request` and on `merge_group`, with no path filter.
  A pull request from a fork gets no secrets, so the job prints a note
  and passes. The merge queue checks the same lines before the merge.
- With no secret set, a pull request gets a warning and passes, and so
  does the CI of a fork. In the merge queue of this repository a missing
  secret fails the job, so the check cannot go quiet unnoticed.
- The logic is in `scripts/ci/check_private_names.py`. Its tests use made-up
  words only (`backend/tests/test_ci_check_private_names.py`).
- Why not hashes of the words in the repository: most names are short, so
  anyone can guess them one by one from a list of hashes.
- The source of the list is kept outside this repository. A maintainer
  sets or changes the secret. To make the check required, register the
  context `Private name check` in branch protection (a manual step, as for
  the other required contexts).

### Nightly fuzz run (`fuzz-nightly.yml`)

Every night the workflow sends made-up input to the parsers and the API of
`main`, to find a crash (an unhandled error, a 500) before a caller does.

- **Parsers** (`backend/tests/fuzz/test_fuzz_parsers.py`, Hypothesis): the
  OpenAPI import, the YAML loader of the console imports, the SOAP fault
  parser (XML), webhook bodies of every event source kind, and JSONFlux
  `result_query` arguments run on stored rows. A parser must answer or
  raise the error its callers turn into a clean refusal.
- **API** (`backend/tests/fuzz/api_fuzz.py`, Schemathesis): made-up requests
  to every route of the in-process app, without its lifespan, on the
  per-test SQLite database. The requests carry no sign-in. A 500 fails.
- **The checks can fail.** `test_fuzz_seeded_bugs.py` and the last tests of
  `api_fuzz.py` plant a malformed-input bug and expect the same check to
  catch it.
- **Two profiles** (`backend/tests/fuzz/_profile.py`, `MEHO_FUZZ_PROFILE`):
  the parser tests also run in the unit shards of every pull request with
  `ci` (40 fixed inputs per test). The nightly run uses `nightly` (3000
  random inputs). `api_fuzz.py` has no `test_` prefix, so only the nightly
  run collects it.
- **Schemathesis is in the `fuzz` dependency group**, not `dev`. The
  nightly `api` job installs it with `uv sync --locked --group fuzz`; the
  pull request jobs get it through `--all-groups`. It brings `jsonschema-rs`,
  which `openapi-spec-validator` then picks. The OpenAPI import builds its
  own `jsonschema` validator (`_metaschema_validator`), so its refusals keep
  the same text with or without `jsonschema-rs`.
- The security fuzz tests of `backend/tests/test_fuzz_*.py` (quoting, path
  parameters, the address guard, redaction) are separate: they run on every
  pull request with one fixed setting (`tests/_fuzz_settings.py`).
- **Crash reports stay private.** The job log shows only the counts. The
  pytest output and the failing inputs are encrypted with the repository
  secret `FUZZ_REPORT_KEY` and kept as a 14-day artifact. Decrypt with
  `gpg --decrypt fuzz-report.tar.gz.gpg | tar -xz`. A failed run with no
  key set fails its report step too.
- A failing input found at night goes into the test as an `@example`
  with its fix, so the pull request run checks it from then on.

### Coverage handoff to SonarCloud

Coverage runs **once a night**, not after every merge (#4910). `ci.yml`
has a `schedule` trigger (`cron: '17 2 * * *'`, 02:17 UTC). That run is a full
CI run on `main`. The 10 `python-coverage` shards and the
`python-coverage-combine` job run only in that run, or on a PR that
carries the `ci-coverage-validate` label; their `if:` conditions allow
`schedule` and the label, never `push` or `merge_group`. The combine job
uploads `backend/coverage.xml` as the `python-coverage` artefact.
[`quality-gate.yml`](../../.github/workflows/quality-gate.yml) listens
on `workflow_run: workflows: ["CI"]`, runs only when the CI run's event
is `schedule` and its conclusion is `success`, downloads that exact
artefact name, and feeds the XML into the SonarCloud scan. The workflow
name (`CI`), the artefact name (`python-coverage`) and the event filter
are the load-bearing contract between the two workflows — changing one
side without the other would silently lose coverage reporting in
SonarCloud, or make SonarCloud import 0% backend coverage from a run
that never produced the file.

Why nightly: before #6387 a push to `main` started 8 coverage shards next
to the 4 unit shards, so every merge filled the 12-runner heavy pool.
Coverage took about 3,000 heavy-runner minutes a day, and the next merge
cancelled most of it. Meanwhile the merge queue's unit shards waited for
a runner or ran over their time budget. Coverage is not a required
check, so one analysis a day is enough. The nightly run has its own
concurrency group, so a merge does not cancel it. It runs at most 3
coverage shards and 3 unit shards at a time, so it leaves heavy runners
for pull requests (see "The nightly run uses at most 6 heavy runners at a
time" above).

History: #726 gated `--cov` to push-only on the belief that pytest-cov
was the unit job's dominant cost; the #771 diagnostic (#793) disproved
that — the real cost was per-test descriptor re-embedding (fixed in
#799) — and `--cov` ran on every PR for a while. #1982 then took
coverage out of the required unit lane for good (the OOM story in
[`sonarcloud.md`](sonarcloud.md)), #1987 gave it its own non-required,
push-only job, #3172 sharded that job, and #4910 moved it to the nightly
run. The `quality-gate.yml` whole-job
`continue-on-error` means a missing or late artefact never blocks a
merge. `COVERAGE_CORE=sysmon` (#739) swapped coverage.py's default C
tracer for the PEP 669 `sys.monitoring` backend (Python 3.12+,
supported by coverage.py 7.4+; the lockfile pins 7.14). Sysmon's
event-driven model removes most of the per-line tracing tax; line
counts matched the C tracer exactly (2913/11832 in both), so the
SonarCloud signal is unaffected. Since #5642 the coverage shards use the C tracer
again (`COVERAGE_CORE=ctrace`): they record which test ran each line for
the test map, and sysmon cannot record that (see
[Test map run](#test-map-run-5642)).

### Fork-PR guard

Every job that runs on a pull request, except the six hosted jobs named
below, carries the same `if:` guard the publish workflows use (the integration fan-in wraps
it in `always() && ...`):

```yaml
if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
```

This is defence in depth on top of branch protection — the
`meho-runners-ci` self-hosted runner pool is internal infrastructure, so
arbitrary code from a forked PR (`go test`, `pytest`, `helm template`
with custom values) is never allowed to execute on it. The OR
short-circuits on `merge_group` and nightly `schedule` events, so those
runs are unaffected.

The six jobs that moved to GitHub-hosted runners (#4626, step 1) have no
guard since #4835: `changes`, `python-lint`, `go-lint-test`,
`cli-api-snapshot-freshness`, `helm-lint-template` and the fan-in
`python-unit-lane`. On a pull request they run on GitHub-hosted runners
with a read-only token and no secret, so a fork pull request runs them.
The unit shards still skip on a fork PR. The `python-unit-lane` fan-in
then passes when lint passed, or when lint skipped for a docs-only or
no-backend diff, and its step summary says that the unit tests did not
run. `test_ci_fork_runner_isolation.py` pins both sides:
the six jobs have no guard, and every job on our own pool keeps it.
`CONTRIBUTING.md`, "Pull requests from forks", has the maintainer steps
to get a full CI run: push the exact commit the maintainer read, by its
full SHA, to a branch here and open a draft pull request from it.
Job results and change detector outputs reach a `run:` script only
through `env:`, never as `${{ ... }}` text in the script. The same test
file pins this for `ci.yml`.

This guard is `ci.yml`'s arm of the repo-wide untrusted-PR isolation
model — the full inventory, the disposable-runner routing pattern, and
the GitHub-settings enforcement live under "Untrusted pull-request
isolation" below.

### Local reproduction

Every gate the workflow runs can be reproduced locally with the same
commands. From the repo root:

Each toolchain command runs in its own subshell so `cd` never leaks
between sections — copy-paste the whole block and every command lands
in the correct subdir on its own.

```bash
# Python
(cd backend && uv sync --locked --all-groups)
(cd backend && uv run ruff check src/ tests/)
(cd backend && uv run ruff format --check src/ tests/)
(cd backend && uv run mypy src/)
(cd backend && uv run pytest -x --cov=meho_backplane --cov-report=term tests/)
# The CI coverage run is nightly, in 10 shards, with COVERAGE_CORE=ctrace;
# see "Coverage handoff to SonarCloud" above and sonarcloud.md.

# Go
# CGO_ENABLED=1 is required for `go test -race` — same reason ci.yml
# sets it on the race step. The build/lint steps don't need cgo.
(cd cli && golangci-lint run)
(cd cli && go build ./...)
(cd cli && CGO_ENABLED=1 go test -race -cover ./...)

# Helm + kubeconform (run from repo root)
helm lint deploy/charts/meho/ <same --set overrides as ci.yml>
helm template test deploy/charts/meho/ <same --set overrides> > /tmp/rendered.yaml
kubeconform -strict -kubernetes-version 1.28.0 -ignore-missing-schemas -summary /tmp/rendered.yaml
```

The `--set` override block is the same one this doc's `## Verification`
section above documents — `ci.yml`, `chart.yml`, and the operator
copy-paste in [`backend/README.md`](../../backend/README.md) all keep
it in sync intentionally. Any drift means one of the three is wrong.

### Action pinning audit

All third-party actions in `ci.yml` are pinned to immutable SHAs with
the human-readable tag in a trailing comment. The SHAs match the ones
the publish workflows use where the action overlaps
(`actions/checkout`, `actions/setup-go`, `azure/setup-helm`,
`actions/upload-artifact`), so a single supply-chain audit covers all
of CI. Two actions are unique to `ci.yml`:

- `astral-sh/setup-uv@v10.3.2` — the uv installer, with
  `enable-cache: true` keyed by `uv.lock`. Every setup-uv step (also in
  `eval-gate.yml`, `docs-site.yml` and `connector-overlay.yml`) pins uv itself with `version:`,
  so a new uv release cannot change CI on its own. The Python version
  comes from `backend/.python-version` (3.14, the same as the image's
  `python:3.14-slim`). Raise the uv pin by hand, in all steps at once.
- golangci-lint, kubeconform and kind are pinned in
  [`scripts/ci/tool-versions.env`](../../scripts/ci/tool-versions.env), one
  version and one sha256 per tool. The in-tree
  [`cli/.golangci.yml`](../../cli/.golangci.yml) uses the golangci-lint
  v2 config schema. Raise a tool by changing its two lines there.

### Tools that CI downloads

**Rule: no step of a merge queue run takes a file from an outside server
without our proxy or cache.** A merge queue run must not fail for a
reason outside its pull request. A file from an outside server (a tool,
a package, a schema, an image) comes from the runner image, our image
proxy, or a cache (`actions/cache`) that the runs on `main` fill. A
download is only the last way, when the cache does not have the file
yet. Then a retry is allowed around that one network step: three tries
at most, and the log says each new try. Never retry a whole job, and
never skip a test or mark it as expected to fail to hide a download
problem.

A job must not fail because a download failed once. The rules:

- `scripts/ci/install_tool.sh` puts a pinned tool on the PATH. It uses the
  tool already on the runner when the version matches, then the copy in
  `~/.cache/meho-ci-tools` (restored with `actions/cache`, keyed by the
  hash of `tool-versions.env`), and downloads last.
- `scripts/ci/fetch_with_retry.sh` is the download. It tries three times
  (pauses of 5 s and 15 s) and counts a wrong sha256 as a failed try.
- `scripts/ci/install_spacy_model.sh` puts the spaCy model into the job's
  Python environment. The model version and sha256 are pinned in
  `tool-versions.env`. It uses the model when it is installed at that
  version, then the model file in `~/.cache/meho-ci-tools`, and downloads
  last.
- `scripts/ci/retry.sh` runs any download command (the language model
  warm-up) with the same three tries.
- A `curl` call in a workflow file uses one form:
  `--retry 3 --retry-all-errors --max-time 120`. That is three more tries,
  also after an error answer, and at most two minutes for each try. The
  `sha256sum -c` check after the download stays. A call that writes to
  `/dev/null` is left out: it only checks that an address answers, in a
  loop that already tries again. `backend/tests/test_ci_curl_retry.py`
  reads the workflow files and names each call without the form.
- `scripts/ci/apt_install.sh <package>...` installs Ubuntu packages. Every
  workflow step that runs `apt-get` uses it. The Ubuntu package mirror
  sometimes answers with an error (520 or 522) for a minute, and apt's
  own retry of a file lasts only a few seconds. So each try runs
  `apt-get update` and then `apt-get install`, up to five tries, with
  waits of 10, 20, 40 and 60 s. A failed update is only a warning, because
  one dead mirror makes it fail even when the Ubuntu indexes downloaded.
  After the last try the step fails with apt's exit code, and apt's error
  is in the log. It runs apt as root, or with `sudo -n` when the job is
  not root. Three steps keep their own apt commands: "Install PHP CLI"
  and "Install the GBK locale data" in `ci.yml` have their own two tries
  and a package cache, and the quality gate job must not run files from
  its checkout. `backend/tests/test_ci_apt_install.py` tests the script
  with a stand-in `apt-get` and checks that no other step runs `apt-get`.
- `scripts/ci/pull_test_images.sh` pulls the test images in the step
  "Pull the test images", before pytest, in every job that starts test
  containers. It pulls each `MEHO_TEST_*_IMAGE` and `RYUK_CONTAINER_IMAGE`
  value the job sets (and the k3s image with each tag of
  `MEHO_TEST_K3S_TAGS`). It looks on the runner first: an image that is
  there is used, with no pull. Only a missing image is pulled: at most 3
  tries, 10 s apart, each with the time limit `PULL_TIME_LIMIT` that the
  step sets (50 s, and 150 s in the integration shards), so 3 tries and
  2 pauses fit into the step's limit. Docker's own output is thrown away,
  because the logs are public; the step prints only the image name, the
  exit code and a line for each new try. When an image is still missing
  after 3 tries, the step fails with a clear text. Under CI
  (`GITHUB_ACTIONS` set) a container test whose container does not start
  fails instead of skipping. `tests/test_ci_pull_test_images.py` checks
  the step, the script and the fixtures.
- Every test under `backend/tests/` starts its containers with
  `start_test_container` from `backend/tests/_container_ready.py`. This
  holds for the integration fixtures and for the tests in other folders
  (acceptance, migrations, the unit tests that use a real container).
  An image build or a network for a container goes through
  `run_docker_step` from the same file. The helper waits until the
  container answers, and starts a fresh container once when it gives no
  answer in time. A call to Docker that takes longer than the Docker
  client's own limit (60 s, the error `ReadTimeout`) also gets this
  second start: a busy disk on a slower runner site can make the first
  start of a container that slow. When both tries fail, the message says
  how long each try took. A container that does not start ends the test with a
  fixed message: the image name without its registry part, and the kind
  of error (a fixed word and the error's class name). The message never
  holds the text of the Docker daemon's error, because the logs and the
  junit files are public. Under CI the test fails with this message and
  no traceback; on a laptop it skips. A registry that refuses a pull for
  too many requests gets the same answer on both tries.
  `tests/test_integration_container_start_guard.py` fails when a fixture
  calls `start()`, `build()` or `create()` itself, starts a container
  with a `with <...>Container(...)` block, or puts a Docker client error
  into a text. It reads every module under `tests/integration/` and every
  other module under `tests/` that imports `docker` or `testcontainers`.
  A module that may run a Docker step itself is in the guard's list
  `_OWN_DOCKER_STEP_REASONS`, with the reason.
- `_container_ready.py` sets the `testcontainers`, `docker` and `urllib3`
  loggers to WARNING. `tests/_stand_in_docker_daemon.py` is a
  stand-in Docker daemon on a loopback port whose pulls always fail; the
  tests of a failed start use it.
- `.github/actions/setup-kind` installs kind this way and starts the
  cluster. It replaces `helm/kind-action`, which downloaded kind on every
  run. It also installs kubectl (`azure/setup-kubectl`), yq (pinned in
  `tool-versions.env`), and jq and openssl when they are missing. The kind
  jobs need them, and the image of our own runner pools does not have
  them, so the merge-queue runs on `meho-runners-ci-heavy-queue` would
  fail without them.
- In `image.yml`, two actions used to download their tool with one try.
  Now a step of our own installs each tool first, at the version and
  sha256 pinned in `tool-versions.env`, with three tries:
  - Syft for `anchore/sbom-action`: the step "Install Syft for the SBOM
    step" puts it in the runner's tool cache
    (`RUNNER_TOOL_CACHE/syft/<version>/x64` and the marker file
    `x64.complete`). The action looks there first for the version in its
    `syft-version` input, so it downloads nothing.
  - trivy for `aquasecurity/trivy-action`: `install_tool.sh` puts it on
    the PATH, and the action runs with `skip-setup-trivy: true`. A bump
    of the action no longer changes the trivy version: change
    `TRIVY_VER` and `TRIVY_SHA` too.
  - `sigstore/cosign-installer` needs no step: its own `curl` calls try
    six times. The QEMU action pulls an image with Docker, and the Buildx
    action uses the Buildx of the runner (the workflow sets no `version` input for the Buildx action).
  - `backend/tests/test_ci_image_tool_downloads.py` checks these steps and
    runs the Syft step with a stand-in download.
- Release-time workflows that cannot rely on the script (they check out a
  tag) use `curl --retry 3 --retry-all-errors`.
- `scripts/tests/test_ci_tool_scripts.py` tests these scripts with fake
  commands and no network. The `linux-server-test` workflow runs it when
  one of the scripts changes.
- A runner image that carries the tools at the pinned versions makes the
  download step a no-op. Change the pin in `tool-versions.env` and in the
  image together.

## Untrusted pull-request isolation

Self-hosted runners are internal infrastructure. Any workflow that runs
on the `meho-runners-ci` pool in response to a **fork** pull request runs
attacker-controlled code (the fork's checked-out content, and for a fork
`pull_request` event the fork's own copy of the workflow body) on that
pool. GitHub documents this as the primary self-hosted-runner risk; see
the [secure-use reference](https://docs.github.com/en/actions/reference/security/secure-use).
`ci.yml`, `image.yml`, `chart.yml`, `pr-smoke.yml`, `plugin-test.yml`,
`eval-gate.yml`, `mcpb-bundle.yml` and `consumer-tool-name-check.yml`
already carried the fork guard; the audit below closed the workflows
that did not.

### Inventory — every PR-triggered job

Jobs that run in response to `pull_request` / `pull_request_target` and
their isolation posture:

| Workflow | Runs untrusted PR code? | Isolation mechanism |
| --- | --- | --- |
| `ci.yml` | yes (build/test/lint) | fork guard on every job that can use an own pool (skip on fork PR). Six jobs run on a fork PR (#4835): `changes`, `python-lint`, `go-lint-test`, `cli-api-snapshot-freshness`, `helm-lint-template` and the fan-in `python-unit-lane`. They use hosted runners on a pull request and read no secret. The fan-in says in its step summary that the unit shards did not run. `CONTRIBUTING.md`, "Pull requests from forks", has the maintainer steps |
| `image.yml` | yes (Docker build) | fork guard (skip on fork PR) on the `build-pr` job, which runs on GitHub-hosted `ubuntu-latest` with a read-only token; the `build` job (push, sign) is `push`-only and runs on `meho-runners-ci` |
| `chart.yml` | yes (helm template) | fork guard on the `validate` job, which runs on GitHub-hosted `ubuntu-latest`; publish/verify jobs are `push`-only |
| `pr-smoke.yml` | yes (`pull_request_target`), but turned off for now: only `workflow_dispatch` (see "Turned off for now") | fork guard + `environment: rke2-ci` + PR-head-SHA checkout + isolated `pr-smoke` cache scope |
| `migration-compat.yml` | yes (runs `check_migration_compat.py`) | **route**: fork PR → disposable GitHub-hosted runner |
| `migration-heads.yml` | yes (runs `check_migration_heads.py`) | **hosted runner** for every event, also the merge queue (#6350); the `recheck-open-prs` job is `push`-only, runs on `ubuntu-latest` from a checkout of `main`, and only reads PR migration files (never runs PR code) |
| `dependency-license-check.yml` | yes (`uv sync --locked` runs the build backend; every tool and dependency comes from a lock file or a hash-pinned list) | **route**, all 3 jobs (#6325); the jobs are skipped in the merge queue (#6350) |
| `readme-version-check.yml` | yes (inline shell over PR content) | **route** (#6325); no merge-queue trigger (#6350) |
| `plugin-version-check.yml` | yes (runs `check_plugin_version.py`) | **route** (#6325) for pull requests; the merge-queue run uses a hosted runner (#6350) |
| `advisory-ledger-check.yml` | yes (runs `scripts/release/check_advisory_ledger.py` over the CHANGELOG and the advisory ledger) | **route**; no merge-queue trigger. On a `v*` tag push it also fails a GA tag (v1.0.0 and later) with an *Owed* ledger row; `image.yml` runs the same check on a tag before it builds |
| `linux-server-test.yml` | yes (shellcheck, and the unit tests run `deploy/linux-server/install.sh` against stub commands) | **route**: fork PR → disposable GitHub-hosted runner |
| `k8s-policies.yml` | yes (runs `scripts/ci/check_k8s_policies.sh`: kubeconform, `kyverno test`, the Policy Controller tester and `falco -V` over `deploy/k8s-policies/`) | **hosted runner** for every event; path-scoped and advisory; reads no secret. See [k8s-policy-bundle.md](k8s-policy-bundle.md) |
| `secret-scan.yml` | yes (`docker run` TruffleHog and a second scanner binary over PR content) | **hosted runner** for pull requests; both scanner jobs are skipped in the merge queue (#6350) |
| `security-scan.yml` | yes (Semgrep over PR content) | **fork guard** on the Semgrep job (skip on fork PR — the job pulls its scan image from the internal image proxy, which a GitHub-hosted runner cannot reach; the required context still runs on `merge_group` + `push`); the `python-deps` job runs on GitHub-hosted `ubuntu-latest` for pull requests, is skipped in the merge queue, reads `backend/uv.lock`, and runs `scripts/ci/vex_filter.py` (drops the findings `.vex.json` marks as not affecting MEHO, fails on a kept fixable CRITICAL or HIGH) and `scripts/ci/cve_patch_plan.py` (prints the patch pull request; dry run, pushes nothing) |
| `private-names-check.yml` | yes (runs `scripts/ci/check_private_names.py` from the checkout of the pull request over its added lines) | **hosted runner** for every event, also the merge queue; a fork pull request gets no secrets, so the job prints a note and skips the checkout |
| `security-weekly.yml` | no (`schedule` and `workflow_dispatch` only; trivy reads the lock files of `main`) | GitHub-hosted `ubuntu-latest`; built-in token is `contents: read`; the findings go to a private repo with a separate token (repository secrets `SECURITY_FINDINGS_REPO` and `SECURITY_FINDINGS_TOKEN`, so the log masks the repo name), so a finding is never public before its fix. all severities are reported. `scripts/ci/vex_filter.py` drops the findings `.vex.json` marks as not affecting MEHO, then `scripts/ci/security_weekly_issue.py` opens one issue or comments only the new findings |
| `base-image-compare.yml` | yes (on a pull request it runs `scripts/ci/base_image_compare.py` from the pull request checkout, and trivy pulls public base images from their registries; no secrets, read-only token) | GitHub-hosted `ubuntu-latest`; built-in token is `contents: read`; runs only for a pull request that changes the workflow or the script, and by hand. It compares the advisories of the runtime base image of `backend/Dockerfile` with minimal images, see `docs/security/base-image-comparison.md` |
| `fuzz-nightly.yml` | no (`schedule` and `workflow_dispatch` only; fuzzes the code of `main`) | GitHub-hosted `ubuntu-latest`; built-in token is `contents: read`; the log shows only counts, and the crash report is kept only encrypted with the repository secret `FUZZ_REPORT_KEY`, so a crash input is never public before its fix. See "Nightly fuzz run" |
| `unit-test-map-check.yml` | no (`workflow_run` after a nightly CI run; checks out nothing and only reads the API) | GitHub-hosted `ubuntu-latest`; job token `actions: read` only (the job's own `permissions` list replaces the workflow's `contents: read`) |
| `docs-site.yml`, `quality-gate.yml` | n/a | already on GitHub-hosted `ubuntu-latest` / `workflow_run` (trusted); `docs-site.yml` `build` stays in the merge queue on a hosted runner (#6350) |

### Two in-repo isolation patterns

- **Fork guard (skip).** The job-level `if:` the publish workflows use:

  ```yaml
  if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
  ```

  A fork PR (`head.repo.full_name != github.repository`) skips the job;
  a skipped required job reports **Success**, so branch protection is
  satisfied while nothing executes on the internal pool. Used where the
  job genuinely needs an internal resource — the Semgrep job of
  `security-scan.yml` pulls its scan image through the internal image proxy
  with `docker run`, so relocating it to a disposable runner is impossible; the real scan runs on the trusted `merge_group`
  (queue admission) and `push` refs instead.

- **Route to a disposable runner.** Where the job needs no internal
  route, deployment credential or trusted build cache — only a language
  toolchain and public-registry egress — the fork PR runs on an
  ephemeral GitHub-hosted runner rather than being skipped, so the check
  still gives external contributors real feedback:

  ```yaml
  runs-on: ${{ (github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name != github.repository) && 'ubuntu-latest' || 'meho-runners-ci' }}
  ```

  Trusted refs (same-repo PR, `push`, `merge_group`) stay on the internal
  pool. `migration-compat.yml`, `linux-server-test.yml`, `compat-gates.yml`,
  `dependency-license-check.yml`, `migration-heads.yml`,
  `plugin-version-check.yml`, `readme-version-check.yml` and
  `advisory-ledger-check.yml` use this
  expression. (#4626 step 2 had moved the last five to plain
  `ubuntu-latest`; #6325 moved them back, so a busy evening of hosted jobs
  does not stop them.)

- **Merge-queue route.** For a job that must run for fork pull requests
  on a hosted runner, but must never wait for one in the merge queue:

  ```yaml
  runs-on: ${{ github.event_name == 'merge_group' && 'meho-runners-ci' || 'ubuntu-latest' }}
  ```

  Pull requests, pushes and schedules get `ubuntu-latest`. A merge-queue
  run gets the own pool. Jobs that need Docker or testcontainers name
  `meho-runners-ci-heavy-queue` instead.

  The five light jobs of "Light merge-queue jobs on GitHub-hosted
  runners" use the same route with the switch:

  ```yaml
  runs-on: ${{ github.event_name == 'merge_group' && vars.MEHO_CI_QUEUE_LIGHT_HOSTED != 'on' && 'meho-runners-ci' || 'ubuntu-latest' }}
  ```

  The switch only adds a condition before the own pool, so the own pool
  is still used only in a merge-queue run. `test_ci_fork_runner_isolation.py`
  accepts these two expressions, each with a known pool label, and no
  other form of the route.

### The rule for the merge queue

A merge-queue run starts as few jobs as it can, and none of them waits
for a pool that is full. Three rules:

1. **A job that only checks the pull request's own files does not run in
   the queue.** The pull request run did it already. A required check
   keeps its workflow trigger and skips with
   `if: github.event_name != 'merge_group'`: a skipped job reports as
   passed, so the required name still comes and no runner starts. A check
   that is not required loses its `merge_group` trigger. This holds for
   the licence checks, TruffleHog, Gitleaks, the Python dependency scan,
   and the readme version check (#6350).
2. **A job that can break only when two pull requests meet stays, on an
   own pool.** These are the Python and Go test gates, the migration
   checks, the compatibility checks and the chart jobs. Semgrep stays
   too, because a fork pull request skips it. The plugin version check
   and the strict docs build stay as well (on a hosted runner, rule 3):
   two pull requests can raise the same plugin version, or break the
   docs build together. A queue run starts about
   12 jobs on `meho-runners-ci`, 6 on `meho-runners-ci-heavy-queue`
   (the unit shards) and 12 hosted jobs (rule 3).
3. **A short job that must stay and does not need a pool may use a
   hosted runner.** It goes on `_HOSTED_ON_MERGE_GROUP_ALLOWED` in
   `backend/tests/test_ci_fork_runner_isolation.py`, with its reason.
   Today these are: `docs-site.yml` `deploy` and `build`,
   `plugin-version-check.yml` `plugin-version`, `ci.yml` `changes`,
   `python-unit-lane`, `python-integration` and `helm-lint-template`,
   `chart.yml` `changes` and `helm-test-gate`, `migration-heads.yml`
   `check`, and `private-names-check.yml` `check`. Each runs for seconds to about a minute, so it does not fill the
   hosted limit. The two kind installs of `chart.yml` (`helm-test` and
   `helm-test-byo`) are hosted too, for a different reason: they need
   more CPU than the heavy queue pool has today (#6347).
   With the switch `MEHO_CI_QUEUE_LIGHT_HOSTED` on, six more jobs use a
   hosted runner in the queue: `ci.yml` `python-lint`,
   `connector-package-template`, `go-lint-test`,
   `cli-api-snapshot-freshness` and `python-light-tests`, and `chart.yml`
   `validate`. They are on
   `_SWITCHED_HOSTED_ON_MERGE_GROUP_ALLOWED` in the same file, with their
   reasons, and pass only with the switched route. See "Light merge-queue
   jobs on GitHub-hosted runners".

`test_no_merge_group_job_uses_a_hosted_label` fails when a job that can
run on `merge_group` resolves to a hosted label and is not on the
allowlist (or, for a switched route, not on the list of the six light
jobs). It reads only the `runs-on` routes it knows. Any other
expression fails the test, also when it names an own pool.

A pull request from a fork never runs on an own runner. It runs on the
hosted runner. Once a maintainer adds that pull request to the merge
queue, its merge-queue run does use the own pool (the jobs that stay in
the queue, such as the unit shards and Semgrep, run the code of the merged
commit). So a fork pull request enters the queue only after review.
Own pools have no `gh` program: a job that needs it installs it in a step.

Every workflow that runs on `pull_request` also has `concurrency` with
`cancel-in-progress`, so a new push cancels the run of the old commit.
In `compat-gates.yml` only the runs for new commits share a group, so a
new commit cancels the run of the old one. A run for a label or a text change has a group of its own
(made from its run id), so it is never cancelled; see
`docs/codebase/compat-gates.md`.
For `merge_group` it is always off, because a cancelled queue check
fails the merge. `test_pull_request_workflows_cancel_old_runs_but_not_merge_group`
checks this.

### Enforcement outside PR-editable YAML

For a fork `pull_request`, GitHub runs the workflow body **from the PR
head** — so the in-YAML arms above hold only while the fork does not also
rewrite the workflow. They cover the exact case the audit found (a
fork PR touching *only* a checker script inherits `main`'s workflow and
so routes off the internal pool), but the durable enforcement lives in
GitHub settings, which a PR cannot edit. Effective settings recorded
2026-09-07 (`gh api repos/evoila/meho/...`):

- **Fork-PR approval policy** = `all_external_contributors`
  (`actions/permissions/fork-pr-contributor-approval`) — every external
  fork PR needs a maintainer's "Approve and run" before any workflow
  runs. This is the primary containment (flipped 2026-09-06); keep it.
- **Default workflow token** = `read`, `can_approve_pull_request_reviews`
  = false (`actions/permissions/workflow`) — least privilege by default;
  jobs opt into `packages: write` / `id-token: write` explicitly.
- **Runner-group access** is an org-level setting (not readable from the
  repo API) and must restrict which repositories/workflows may schedule
  the `meho-runners-ci*` groups — the belt-and-suspenders against a fork
  that rewrites `runs-on` back to the internal pool.
- **`pull_request_target` environment approval**: `pr-smoke.yml`
  references `environment: rke2-ci`, but that environment does not yet
  exist (`copilot` and `github-pages` are the only ones). Before
  `vars.RKE2_SMOKE_ENABLED` is flipped on, `rke2-ci` must be created with
  required reviewers so the secret-bearing same-repo `pull_request_target`
  run gates on a human.

### Signing, deployment and cache separation

Untrusted PR jobs carry no signing or deployment identity: cosign
signing lives in `image.yml` (fork-guarded), the `chart.yml` publish
job (`push`-only), `cli-release.yml` (tag-only) and the `publish` job of
`linux-download.yml` (tag-only, called by `cli-release.yml`; it signs the
form-2 download's `SHA256SUMS-linux`, see
[linux-server-download.md](linux-server-download.md)), and `pr-smoke.yml`
exports its buildx cache to an isolated `pr-smoke` scope so an unmerged
PR-head build can never seed the default cache the cosign-signed
`image.yml` release build restores from (#3475). The CI cluster is recorded as separate from the automation
cluster; verifying the firewall/routing that a compromised CI runner
could traverse is an infra check, tracked outside this repo.


## Per-PR ephemeral cluster smoke (`.github/workflows/pr-smoke.yml`)

`pr-smoke.yml` is the per-PR ephemeral-cluster discipline of the v0.1
deploy goal: every PR against `main` builds a PR-tagged
backplane image, deploys the chart into a fresh `meho-ci-<pr-number>`
namespace on a Kubernetes cluster that the consumer runs, runs
`scripts/ci/pr-smoke.sh`, and tears the
namespace down regardless of smoke outcome. It is the inversion of
MEHO.X's failure mode — every code path that ships through G2.0–G2.6
closes the real-target feedback loop on a real Kubernetes API before
merge, not against mocks.

### Turned off for now

The smoke test is off. No pull request starts it, so no pull request
shows a `pr-smoke` check.

- **Why.** The smoke job never ran: the cluster sign-in and the GitHub
  environment `rke2-ci` are not ready, so every run was skipped. Since
  2 December 2026, GitHub did not start the workflow at all. Every run
  ended with "startup_failure", and every pull request showed one
  failed check that meant nothing.
- **How it is off.** The only trigger is `workflow_dispatch` (start by
  hand). A run started by hand is skipped: the event has no pull
  request, so the job-level gate below is false.
- **What turns it on.** All of these:
  1. The cluster sign-in and RBAC are ready
     ([`docs/cross-repo/ci-cluster-coordination.md`](../cross-repo/ci-cluster-coordination.md)).
  2. The GitHub environment `rke2-ci` exists, with required reviewers
     (see "`pull_request_target` environment approval" above).
  3. The sign-in values are set: the secret `RKE2_CA_CERT`, the variable
     `RKE2_API_SERVER` and the secret `RKE2_OIDC_AUDIENCE` (Option A), or
     the smoke cluster's kubeconfig secret (Option B). The audience is
     read as a secret, like the other internal names (see "Internal
     names come from repository secrets").
  4. The repository variable `RKE2_SMOKE_ENABLED` is `true`.
  5. A pull request puts the `pull_request_target` trigger below back in
     place of `workflow_dispatch`. The comment at `on:` in the workflow
     has the exact lines. `test_ci_pr_smoke_off.py` and the `pr-smoke.yml`
     case in `test_ci_fork_runner_isolation.py` then need the same change.

The rest of this section describes the workflow as it runs when it is on.

### Trigger and concurrency

| Property | Value |
| --- | --- |
| Event (when on) | `pull_request_target` against `main` (`opened`, `synchronize`, `reopened`); today only `workflow_dispatch` |
| Runner | `meho-runners-ci` (self-hosted) |
| Concurrency group | `pr-smoke-${{ github.event.pull_request.number }}` with `cancel-in-progress: true` |
| Permissions | `contents: read`, `packages: write`, `id-token: write`, `pull-requests: write` |
| Job timeout | 12 min (8 min smoke budget + cold-cache headroom) |

`pull_request_target` (not `pull_request`) is the load-bearing choice:
GitHub Actions executes the workflow file from `main`, not from the PR
head ref. That trigger is documented for "needs org secrets / OIDC on
PRs" precisely because the workflow body the runner executes is the
trusted base-branch version, not whatever the PR author pushed. The
job-level fork-PR guard (same shape as `ci.yml` / `image.yml` /
`chart.yml`) then skips fork PRs entirely so no untrusted Dockerfile
or shell ever executes on the self-hosted runner pool with secret
access. Same-repo PRs run with full secret + OIDC access; the PR head
SHA is checked out by SHA (not by ref) so a force-push during an
in-flight run cannot inject newer code after the secret-access gate
fired. The `pull_request_target` hardening pattern lifted from
[`securitylab.github.com/research/github-actions-preventing-pwn-requests/`](https://securitylab.github.com/research/github-actions-preventing-pwn-requests/).

`cancel-in-progress: true` on the per-PR concurrency group means an
author push during an in-flight run cancels the prior run; the
always-teardown step on the cancelled run still fires (GitHub Actions
runs `if: always()` steps even on cancellation) so the namespace is
reclaimed. Two PRs share no concurrency group, so the runner pool's
smoke capacity scales linearly with PR throughput.

### Consumer-side auth (gated)

Cluster auth + RBAC for `meho-ci-*` namespaces is provisioned in the
consumer's own repo, not in this repo — see
[`docs/cross-repo/ci-cluster-coordination.md`](../cross-repo/ci-cluster-coordination.md)
for the full contract (Section 1: auth options; Section 2: RBAC verb
set; Verification: end-to-end check).

When the trigger is on, the job is **skipped** at job level (not red)
while the consumer side is still being provisioned. The gate is:

```yaml
if: |
  (github.event.pull_request.head.repo.full_name == github.repository) &&
  (vars.RKE2_SMOKE_ENABLED == 'true')
```

GitHub Actions does **not** expose the `secrets` context to job-level
`if:` expressions (only `github`, `needs`, `vars`, and `inputs` are
available — see the
[GitHub Actions contexts reference](https://docs.github.com/en/actions/reference/contexts-reference)).
A clause like `secrets.<kubeconfig secret> != ''` therefore collapses to
undefined at evaluation time and the gate silently breaks. The single
repository-scoped `vars.RKE2_SMOKE_ENABLED` is the documented gate;
maintainers flip it to `'true'` after the consumer-side auth lands. The "Build kubeconfig" step still inspects
`env.RKE2_CA_CERT` / `env.<kubeconfig secret>` to pick Option A vs Option B
at step level (where the env indirection makes `secrets.*` legal).

The exact secret name is set in `.github/workflows/pr-smoke.yml` (the
`env:` block of the smoke job).

Two auth modes are supported, matching the cross-repo doc's Sections 1A
and 1B:

| Mode | Required from consumer | Selected when |
| --- | --- | --- |
| Option A (OIDC trust) | `RKE2_CA_CERT` secret + `RKE2_API_SERVER` var + apiserver `--oidc-issuer-url=https://token.actions.githubusercontent.com` (or `AuthenticationConfiguration`) | `RKE2_CA_CERT` is set AND `RKE2_API_SERVER` is set |
| Option B (kubeconfig) | the kubeconfig secret of the smoke cluster (base64-encoded SA kubeconfig) | Only the kubeconfig secret is set |

When both are set, Option A wins (the cross-repo doc's preference
order: short-lived OIDC tokens vs. a long-lived stored kubeconfig).
When neither is set, the "Build kubeconfig" step errors out — but
the job-level `vars.RKE2_SMOKE_ENABLED` gate is the upstream guard
that prevents that path from ever running while the consumer side
is still unrolled-out.

The repository-scoped `vars.RKE2_SMOKE_ENABLED == 'true'` clause is the
**single enable knob** for maintainers: once the consumer side rolls
out and the secrets are provisioned, set the variable to `true` and
the gate flips on for every subsequent PR. Useful for the `5
consecutive green smokes` window of the v0.1 deploy goal — flip the var, queue 5 PRs,
count. While the variable is unset (or `'false'`), the workflow is
`skipped` at job level (not `failure`), so PRs are never blocked on
the unrolled-out consumer side.

### Job structure

A single job (`smoke`) with sequential steps. Splitting into multiple
jobs (build / deploy / smoke / teardown) would force per-job runner
startup overhead onto every PR's 8-minute budget, and `if: always()`
would have to traverse `needs:` edges with explicit
`if: ${{ always() && needs.deploy.result != 'skipped' }}` plumbing —
a single-job layout keeps the teardown invariant trivially correct
("always() runs even on cancel").

Steps, in order:

1. **Checkout PR head SHA** — `actions/checkout@v7.0.1` against
   `${{ github.event.pull_request.head.sha }}` (not `head.ref`).
2. **QEMU + buildx + GHCR login** — same action SHAs as `image.yml`.
3. **Build + push PR-tagged image** — `docker/build-push-action@v7.4.0`
   pushing `ghcr.io/evoila/meho:pr-<n>-<sha>`. The `<sha>` suffix
   makes the tag immutable per push: a force-push to the PR branch
   produces a NEW tag (new sha), so the deploy step always pulls the
   build the smoke is about to assert against. amd64-only — the
   per-PR feedback loop optimises for time, not for proving multi-arch
   (that invariant belongs to `image.yml` on main-push).
4. **Install kubectl + Helm** — `azure/setup-kubectl@v5.2.0` (v1.28.15
   tracking the chart's `kubeVersion: ">=1.28.0-0"` floor) +
   `azure/setup-helm@v5.0.1` (same SHA as `chart.yml`).
5. **Configure kubectl (OIDC mode)** — `actions/github-script@v9.0.0`
   mints an OIDC ID token via `core.getIDToken(audience)` against the
   consumer-chosen audience from the repository secret
   `RKE2_OIDC_AUDIENCE`. There is no default: when the secret is empty,
   the step fails with a message that names it. Skipped when Option A's inputs
   aren't set, so Option B's kubeconfig path takes over below.
6. **Build kubeconfig** — assembles `$HOME/.kube/config` from either
   the OIDC token + CA cert (Option A) or the base64-decoded
   kubeconfig secret (Option B). Pins the default namespace on the
   active context. Surfaces `kubectl auth whoami` in logs so any
   later RBAC denial is debuggable.
7. **Create ephemeral namespace** — idempotent
   `apply --dry-run=client -o yaml | apply -f -` so a leftover
   namespace from a cancelled run doesn't trip `AlreadyExists`.
   Labels the namespace with `meho.io/managed-by=pr-smoke` and
   `meho.io/pr-number=<n>` for consumer-side audit-log filtering.
8. **Helm install** — `helm upgrade --install meho deploy/charts/meho/
   -f deploy/values-examples/values-example-lab.yaml
   --set image.tag=pr-<n>-<sha> --wait --timeout 5m`. Uses the
   in-tree example overlay as the base (real-target fixture layout)
   with the PR-tagged image as the only override.
9. **Run smoke** — `bash scripts/ci/pr-smoke.sh "$NS"`. See "Smoke
   contract" below.
10. **Teardown** — `if: always()`. `helm uninstall` + `kubectl delete
    namespace --wait=false --ignore-not-found`. `|| true` on each so
    a partial-cleanup error doesn't block the namespace delete that
    follows. Final `kubectl get namespace "$NS"` echo for observability.
11. **PR comment** — `if: always() && github.event.pull_request.number
    != ''`. `actions/github-script@v9.0.0` posts a one-paragraph
    pass/fail summary with the workflow-run link.

### Smoke contract (`scripts/ci/pr-smoke.sh`)

The smoke script is deliberately scoped to the **unauthenticated
operator surface** — four assertions, no Keycloak access token:

| Endpoint | Assertion | Why |
| --- | --- | --- |
| `/healthz` | HTTP 200 | Liveness probe contract; the in-cluster kubelet uses this exact path |
| `/version` | `git_sha` present and not `"unknown"` | Confirms the deployed image carries build metadata (`image.yml` / `pr-smoke.yml` pass `GIT_SHA` as a Docker `build-arg`, #631) and isn't a fallback build |
| `/version` | `chart_version` present, not `"unknown"`, non-empty | Confirms the helm-installed chart injected `CHART_VERSION` from `.Chart.Version` (#631) — the deployed-chart provenance the governance backplane exists to answer |
| `/api/v1/health` | HTTP 401 unauthenticated | Negative auth test — a 200 here would mean auth middleware regressed open OR Keycloak realm is wired wrong; both are PR-blocking regressions the v0.1 deploy goal treats as non-negotiable |

The full authenticated federation-chain smoke (the consumer's own
`smoke.sh` — operator-facing, real Keycloak + Vault credentials, against
the persistent install) is
**out of scope** for the per-PR ephemeral lane: every PR provisioning
a Keycloak realm + Vault role would be both slow and a security
liability. The acceptance contracts below cover the authenticated smoke
against the production-style instance.

Script invariants:

- `set -euo pipefail` aborts on first failure (a half-ready backplane
  shouldn't be probed for more endpoints than the first one that
  failed).
- Inline literal compare (`[ "$X" = "200" ]`), not `-eq` family —
  `-eq 200` also matches an empty string from a failed curl on some
  bash builds. Literal-string comparison fails-loud as intended.
- Background `kubectl port-forward` PID captured into `PF_PID` with
  an `EXIT` trap that kills it even on bash abort, so a CI runner
  doesn't leak the port-forward process for the next job on the same
  runner.
- `curl --retry 5 --retry-delay 1 --retry-connrefused` covers the
  port-forward warm-up gap — the socket is bound before the
  kubectl-proxy handshake fully settles. The retry budget (5s total)
  is shorter than helm's `--wait` budget (5m) so a failing rollout
  surfaces in helm, not in the smoke retry.

### Acceptance-criterion verification

| Criterion | Verification path |
| --- | --- |
| Workflow exists; runs after PR open/update | `gh workflow list --repo evoila/meho` shows `pr-smoke` |
| Pushes image to `ghcr.io/evoila/meho:pr-<n>` | Verifiable on a live PR run once consumer-side auth is provisioned |
| Deploys chart to `meho-ci-<n>` on the consumer's cluster | Same — deferred-AC pending consumer side |
| Tears down namespace regardless of smoke result | `if: always()` on teardown step; `cancel-in-progress: true` invariant covered in concurrency block above |
| Smoke result posted as PR comment | `actions/github-script` step with `if: always()` gate |
| Concurrency: PR update cancels prior smoke | `concurrency.cancel-in-progress: true` |
| Wall-clock < 8min for green smoke | 12-min job timeout with 8-min headline budget; cold buildx cache is the typical worst case; main-push image.yml's cache fills shared layers |

Deferred-AC: every criterion that requires a live run against
the consumer's cluster (image-push verification, namespace-create-then-teardown
verifiability) is gated on the consumer-side OIDC trust OR
kubeconfig secret of the smoke cluster landing. Until then the workflow ships in
"skipped at job level" mode and the AC bullets stay open in the
Task body's tracking checklist. The cross-repo doc's "Status" table
is the source of truth for when these bullets close.

### Workflow-coexistence map

`pr-smoke.yml` is the per-PR ephemeral-cluster layer **above** the
toolchain matrix; the layers below it are unchanged and run in
parallel on every PR:

| Layer | Workflow | Surface | Cost |
| --- | --- | --- | --- |
| Toolchain matrix | `ci.yml` | Python + Go + Helm lint/template/test | ~5 min |
| Image gate | `image.yml` | Dockerfile + deps build (path-filtered) | ~3 min on backend PRs, skipped otherwise |
| Chart validation | `chart.yml` | helm lint + template + kubeconform | ~1 min |
| **Per-PR ephemeral** | **`pr-smoke.yml`** | **Build → deploy → smoke → teardown** | **~6-8 min on green** |
| Migration backward-compat | `migration-compat.yml` | Path-scoped to `backend/alembic/versions/**` | ~30s when triggered |

`pr-smoke.yml` does **not** duplicate the image build with
`image.yml` — it pushes a transient PR-tag, while `image.yml` on PRs
builds without pushing (gate only). The smoke build **reads** the shared
GHA buildx cache (`cache-from: type=gha`, the default `buildkit` scope),
so it typically hits a warm cache when application code is the only
delta — but it **exports** only to an isolated `cache-to:
type=gha,scope=pr-smoke,mode=max` scope. Because `pr-smoke.yml` runs
under `pull_request_target` with `GITHUB_REF` pinned to `main`, that
isolation keeps an unmerged PR-head build from writing the default cache
scope the cosign-signed `image.yml` release build restores from; the
release image's trust chain never depends on cache produced by unmerged
code, while the per-PR build keeps its warm-cache read.

## Dependencies wait 7 days before we take a new version

We take a new version of a dependency only when it is at least 7 days
old. A new release can carry harmful code, for example when someone
takes over a maintainer's account. Such releases are usually found and
removed within a few days. The wait skips them. Two settings do this:

- **Dependabot.** Every entry in `.github/dependabot.yml` has a
  `cooldown` block with `default-days: 7`. Dependabot opens a
  version-update pull request for a new release (a GitHub Action, a
  Python package in `backend/uv.lock`, or a base image in a Dockerfile)
  only when that release is at least 7 days old. Without the block,
  Dependabot already waits 3 days on github.com. The block makes the
  wait visible in the file and sets it to 7 days.
- **uv.** `[tool.uv]` in `backend/pyproject.toml` has
  `exclude-newer = "7 days"`. uv ignores every package version uploaded
  in the last 7 days, in every lock: Dependabot's, a person's and an
  agent's (`uv add`, `uv lock --upgrade`). `backend/uv.lock` records the
  wait as `exclude-newer-span = "P7D"` under `[options]`. The span is
  relative, so `uv sync --locked` keeps passing as days go by. The
  `exclude-newer = "0001-01-01T00:00:00Z"` line next to it has no
  effect; uv writes it for older uv versions. Relative values need uv
  0.9.17 or newer. CI uses uv 0.13.0, the image build uses uv 0.11.12.

**Security updates.** Dependabot's `cooldown` applies to version updates
only. A security update still comes at once. But uv cannot tell a
security update from a normal release. Dependabot runs uv with our
settings, so a security update to a version that is younger than 7 days
fails to lock until that version is 7 days old.

**How to take an urgent fix at once.** Lift the wait for that one
package, and only for that package:

1. Add this line to `[tool.uv]` in `backend/pyproject.toml`, with the
   name of the package:

   ```toml
   exclude-newer-package = { <package> = false }
   ```

   When the fixed version needs a version of another package that is
   also younger than 7 days, name that package in the same line. For
   example, a boto3 release needs the botocore release of the same day:
   `{ boto3 = false, botocore = false }`.
2. Run `cd backend && uv lock --upgrade-package <package>`. A plain
   `uv lock` is not enough: it keeps the version that is in the lock
   file. The flag tells uv to take the newest version of that package.
   uv writes the exception into `uv.lock` under
   `[options.exclude-newer-package]`.
3. Check the version in the lock file. It must be the version with the
   fix:

   ```bash
   grep -A1 '^name = "<package>"$' backend/uv.lock
   ```

   An older version means a package it needs is still inside the wait.
   Add that package to the line and run step 2 again.
4. Run `uv sync --locked --all-groups`, then the tests of the code that
   uses the package.
5. Remove the line only once the fixed version is 7 days old, and run
   `uv lock` again. uv then keeps the version and drops the exception
   from `uv.lock`. Removed earlier, `uv lock` goes back to the newest
   version that is old enough, and the fix is gone.

## Dependencies

- Image — `ghcr.io/evoila/meho:<tag>` from `image.yml`. Multi-arch
  (amd64 + arm64), cosign-signed, SBOM-attested.
- Migration runner — `python -m meho_backplane.db.migrate`. With the
  built-in PostgreSQL (the default) the backplane pod's `migrate` init
  container runs it; with your own PostgreSQL the `pre-install,pre-upgrade`
  Job hook in `templates/migration-job.yaml` runs it.
- Broadcast subchart — in-tree at `charts/broadcast/`, Valkey 9.x per
  ADR 0005. Declared in `Chart.yaml`'s `dependencies:` block with
  `repository: ""` (local unpacked subchart; no
  `helm dependency update` needed).
- External Secrets Operator (ESO) — owns the Kubernetes Secrets the chart
  references (`postgres.credentialsSecret`, future Keycloak client secret,
  future Vault role bindings). ESO is consumer-owned by default; the chart
  references the synced Secrets by name only. The chart can optionally
  render `ExternalSecret` resources itself when `eso.enabled: true` — see
  the ESO patterns section above.

## Known gaps (filled by sibling tasks)

- HPA / PDB / topologySpreadConstraints — not built yet. The chart is
  single-replica. (ServiceMonitor + PrometheusRule
  shipped in #2885 — see "Metrics scrape wiring" under Chart contract.)
- Broadcast subchart HA (Sentinel/Cluster) and persistence — not built
  yet (ADR 0005). (Valkey `requirepass` auth + the subchart's own
  ingress NetworkPolicy shipped — see "Broadcast subchart" above.)
- `broadcast.externalEndpoint` opt-out for operators with a managed
  Redis/Valkey already running — not built yet; the key is reserved in
  `values.yaml`. `broadcast.enabled: false` is the disable path.

## Cross-repo handshake

The v0.1 deploy contract crosses one repo boundary: `evoila/meho`
produces the chart + image; the consumer, in its own repo,
operates the cluster the per-PR ephemeral smoke and post-merge deploy
run against. The handshake spec — cluster auth
options (OIDC trust preferred over a long-lived kubeconfig secret),
namespace-scoped RBAC for `meho-ci-*`, the `meho-image-pushed`
`repository_dispatch` event shape, and the verification commands
either side can run to prove the contract holds — lives in
[`docs/cross-repo/ci-cluster-coordination.md`](../cross-repo/ci-cluster-coordination.md).

## Acceptance contracts (v0.1 deploy goal)

The Definition of Done of the v0.1 deploy goal is a deploy contract — it
is satisfied when an operator of the consumer can install, smoke, roll back,
and observe a MEHO instance against the real lab in bounded wall-clock
time. The producer-side acceptance contracts that codify what
"passing" looks like for each DoD bullet live in
[`docs/acceptance/`](../acceptance/README.md), each pointing at the
companion verifier shell under
[`scripts/acceptance/`](../../scripts/acceptance/).

| DoD bullet | Contract | Verifier |
| --- | --- | --- |
| 1 — `install.sh` cold-deploy → working MEHO in <5 min | [`docs/acceptance/install.md`](../acceptance/install.md) | [`scripts/acceptance/install-verify.sh`](../../scripts/acceptance/install-verify.sh) |
| 2 — `smoke.sh` passes (login + status + audit-row + Vault + DB-migration state) — federation chain end-to-end | [`docs/acceptance/smoke.md`](../acceptance/smoke.md) | [`scripts/acceptance/smoke.sh`](../../scripts/acceptance/smoke.sh) |
| 3 — `helm rollback meho` end-to-end with a non-trivial schema diff (cluster-level forward-compat proof) | [`docs/acceptance/rollback.md`](../acceptance/rollback.md) | [`scripts/acceptance/rollback-verify.sh`](../../scripts/acceptance/rollback-verify.sh) (sample N+1 migration at [`scripts/acceptance/synthetic-n-plus-1.sql`](../../scripts/acceptance/synthetic-n-plus-1.sql)) |
| 4 + 5 — 5-consecutive-merged-PR green-smoke counter + `targets.yaml` entry for the consumer's install (deploy-stability proof + chassis registration) | [`docs/acceptance/green-counter.md`](../acceptance/green-counter.md) | producer-side contract only — counter implementation and the `targets.yaml` entry land on the consumer side per the cross-repo split. Schema for the `targets.yaml` entry lives at [`docs/cross-repo/targets-yaml.md`](../cross-repo/targets-yaml.md); the draft consumer-side issue body the maintainer files is at [`docs/cross-repo/issue-58-consumer-ticket-body.md`](../cross-repo/issue-58-consumer-ticket-body.md); the README ships a badge placeholder the maintainer swaps for the live Shields endpoint URL once the consumer-side counter is up |

The split between producer-owned contracts + verifiers and
consumer-owned wrappers (`install.sh`, `smoke.sh`,
`rollback-drill.sh`, …) is the same shape as the cross-repo
handshake above: the chart producer owns "what passing means"; the
consumer owns "how to drive the install on this environment". The
verifier is invoked as the last step of the consumer's wrapper, and
the verifier's exit code becomes the wrapper's exit code.

The rollback contract is the **cluster-level** half of the
forward-compat assurance DoD bullet 3 promises; the
**unit-level** half lives at
[`backend/tests/migrations/test_migration_rollback.py`](../../backend/tests/migrations/test_migration_rollback.py)
and runs on PRs from a branch of this repository that change, for
example, a migration or backend source via the
`python-migration-tests` job in
[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (relocated
out of the every-PR unit lane by #2140; a broken chain still fails
every PR from a branch of this repository via the unit lane's `alembic upgrade head` fixture, so only
the deep per-migration assertions wait for such a PR; for the full
list of paths see
[Migration test path rule](#migration-test-path-rule)).
Together they assert "the N image runs cleanly against the N+1
schema" at two layers: testcontainers in CI (fast, on the PRs named
above) and real `helm rollback` against the lab (slow, Goal-closing milestone).

One more check in the same folder runs **before** an upgrade, not after
it: [`scripts/acceptance/ssh-host-key-pins.sh`](../../scripts/acceptance/ssh-host-key-pins.sh).
Since v0.34.0 the SSH connectors refuse a target whose secret has no
`known_hosts` entry and no `known_hosts_insecure` setting. The script
lists the SSH targets of the running release (`GET /api/v1/targets`),
reads each secret with the `vault` CLI, applies the target's
`secret_field_map` the way the connector does, and ends with exit code 1
when a target has neither setting. Step 6 of [`RELEASING.md`](../RELEASING.md)
runs it before the deploy. Its product list must match the
`SshConnector` subclasses;
[`backend/tests/test_ssh_host_key_pins_script.py`](../../backend/tests/test_ssh_host_key_pins_script.py)
checks that and runs the script against fake `curl` and `vault`
commands.

## References

- The acceptance contracts: `docs/acceptance/install.md`,
  `docs/acceptance/smoke.md`, `docs/acceptance/rollback.md`,
  `docs/acceptance/green-counter.md` and their verifiers under
  `scripts/acceptance/`.
- The unit-level forward-compat regression test:
  `backend/tests/migrations/test_migration_rollback.py`.
- Helm `helm rollback` reference: https://helm.sh/docs/helm/helm_rollback/
- Helm chart hooks reference: https://helm.sh/docs/topics/charts_hooks/
- GitHub Actions OIDC: https://docs.github.com/en/actions/concepts/security/openid-connect
- `pull_request_target` hardening guide: https://securitylab.github.com/research/github-actions-preventing-pwn-requests/
- Helm chart structure: https://helm.sh/docs/topics/charts/
- Kubernetes NetworkPolicy: https://kubernetes.io/docs/concepts/services-networking/network-policies/
- cert-manager Ingress annotations: https://cert-manager.io/docs/usage/ingress/
- External Secrets Operator: https://external-secrets.io/
- ESO Vault provider: https://external-secrets.io/latest/provider/hashicorp-vault/
- ESO ExternalSecret API: https://external-secrets.io/latest/api/externalsecret/
- Cross-repo handshake spec: [`docs/cross-repo/ci-cluster-coordination.md`](../cross-repo/ci-cluster-coordination.md)
