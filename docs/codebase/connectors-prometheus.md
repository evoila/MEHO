# Prometheus connector

Read-only connector over the Prometheus HTTP API (`/api/v1`). One
connector serves the three PromQL-HTTP-compatible metrics backends an
estate runs: **Prometheus**, **Thanos Query**, and **Grafana
Mimir/Cortex**. Initiative #2228 / Task #2234.

## Overview

The metrics tier is the first place an operator looks when a feed goes
stale. `PrometheusConnector` brings that surface inside MEHO's dispatch →
policy-gate → audit boundary as a **read-only** connector: it can query
PromQL, discover series/labels, and inspect scrape-target / rule / alert
state, but it cannot write, delete, or reload anything.

Thanos Query and Mimir/Cortex expose the same `/api/v1` verbs, so one op
surface covers all three. Backend-specific differences are handled at the
connector level (Thanos Query has no scrape targets; Mimir mounts the API
under a `/prometheus` path prefix), not in the op catalog.

## Key types

- `PrometheusConnector` (`connectors/prometheus/connector.py`) — the
  `HttpConnector` subclass. Registry v2 triple
  `("prometheus", "2.x", "prometheus-api")` plus the
  `("prometheus", "", "")` wildcard fallback.
- `PROMETHEUS_OPS` (`connectors/prometheus/ops.py`) — the eight
  `PrometheusOp` descriptors registered at lifespan startup.
- `PrometheusReadOnlyError` — raised by the read-only gate before any
  upstream call.
- `PrometheusAnswerError` (`connectors/prometheus/answer.py`) — raised when
  a 200 answer is not a Prometheus success envelope. See
  [Bad answers fail closed](#bad-answers-fail-closed).
- `PrometheusSecretLoader` — injectable KV-v2 secret loader (defaults to
  `load_vault_secret_data`), the seam tests use to exercise Bearer/Basic
  selection without a live Vault.

## Read-only by construction

Every dispatched request flows through `_api_get`, which calls
`_enforce_read_only(method, logical_path)` before touching the wire:

1. **GET-only** — any other method raises `PrometheusReadOnlyError`.
2. **`/api/v1/` path-allowlist** — a path outside `/api/v1/` (e.g.
   `/-/reload`) is rejected.
3. **`/api/v1/admin/` blocklist** — the Prometheus admin HTTP API
   (TSDB-delete, clean-tombstones, snapshot) is POST-only, so the GET
   gate already neutralises it; the path is blocklisted too so "admin is
   unreachable" holds by construction.
4. **traversal guard** — a `.` or `..` segment is rejected so a crafted
   path cannot climb out of the prefix. The check decodes the path until
   it stops changing (`connectors/_shared/path_segments.py`), so
   `%2e%2e`, `%252e%252e`, `..%5c` and `..;` are rejected too; Prometheus
   decodes the path before it cleans it. A decoded `?` or `#` ends a
   segment, and a literal `#` is refused (the client drops a fragment, so
   `/api/v1/..#x` would reach the server as `/api/v1/..`). The admin
   blocklist checks the path as the server routes it (decoded, `//` and
   `;` parameters dropped), so `%61dmin`, `//admin`, `%2fadmin`,
   `%5cadmin`, `admin;x` and the bare `/api/v1/admin` are blocked like
   `admin/`.

The gate runs on the API-relative `logical_path` (the op's declared
path), *before* the per-target mount prefix is applied — so the allowlist
is checked against the caller's intent, not the wire path.

## Bad answers fail closed

Every `/api/v1` answer is wrapped in `{"status": "success", "data": ...}`
on Prometheus, Thanos Query and Mimir. `_api_get` checks each 200 answer
with `success_envelope` (`connectors/prometheus/answer.py`). An empty body,
a body that is not JSON, a JSON value that is not an object, or another
`status` raises `PrometheusAnswerError`, so the call ends with a
`connector_error` and no op turns the answer into an empty list or a zero.

- The error text is fixed. It never holds the answer body, the path or
  the query.
- `fingerprint` and `probe` treat such a buildinfo answer as not
  reachable. A bad answer on a best-effort count (targets, alerts, rules)
  leaves that count `None`.
- `prometheus.targets` also needs a `data.activeTargets` list. Without one
  it raises, so a broken answer never reads as zero targets down. Only a
  `state=dropped` read may leave that list out.

## Ops

| op_id | endpoint | group |
|---|---|---|
| `prometheus.query` | `GET /api/v1/query` | query |
| `prometheus.query_range` | `GET /api/v1/query_range` | query |
| `prometheus.series` | `GET /api/v1/series` | metadata |
| `prometheus.labels` | `GET /api/v1/labels` | metadata |
| `prometheus.targets` | `GET /api/v1/targets` | monitoring |
| `prometheus.rules` | `GET /api/v1/rules` | monitoring |
| `prometheus.alerts` | `GET /api/v1/alerts` | monitoring |
| `prometheus.get` | `GET <path under /api/v1/>` | passthrough |

All are `safety_level="safe"`, `requires_approval=False`, tagged
`read-only`. `prometheus.get` is the escape hatch for read endpoints the
curated ops do not cover (`/api/v1/status/tsdb`, `/api/v1/metadata`, …);
its `path` param is re-validated by the same gate, so the passthrough
cannot leave the read-only surface.

`prometheus.get` follows no redirect. When the target answers with a
redirect (`301`, `302`, `303`, `307` or `308`), MEHO sends no second
request and reads no body of that answer. The call ends with
`connector_error`, and `extras.exception_message` is
`Redirect response <code> from <host> to <host>, not followed.` Both are host
names only, with no path and no query. A relative `Location` names the
target's own host. A redirect to another host names that host. A `3xx` answer with no
`Location` gives `Redirect response <code> from <host>, with no Location
header.` MEHO reads no body of these answers either. On a satellite runner, the result and the log line give
the same text after `HTTPStatusError: `. The handler sends its request inside
`follow_no_redirect()` from `connectors/adapters/http.py`. The curated
Prometheus operations keep the shared rule: a read follows a redirect on the
same origin.

## Derived numeric sample values (#2871)

The Prometheus HTTP API encodes every sample value as a JSON **string**
(`"value": [1786369537.197, "1"]`). The checks threshold comparator
(`_compare_threshold`) requires a real number by contract (#2504) and maps
a string to `unknown`, so a sensor could not assert an observed metric
value directly — only the alert-shaped workaround (push the threshold into
the PromQL, then assert the result-set count) worked.

`query` and `query_range` therefore run their raw envelope through
`_augment_numeric_samples` (`connectors/prometheus/ops_read.py`) before
returning, adding derived numeric siblings in the `net.tls_inspect`
`days_to_expiry` shape (#2772 / #2808):

- **vector** result → `value_num` (float or null) on each sample dict,
  beside the untouched `value`.
- **matrix** result (`query_range`, and `query` with a range selector) →
  `values_num` (a list of floats/nulls **parallel** to `values`) on each
  series dict.
- **`first_sample_value`** (float or null) on the top-level envelope — the
  numeric of the first series' first sample, mirroring #2808's top-level
  leaf alias. A sensor asserts `$.first_sample_value` directly. `scalar` /
  `string` results (whose `result` is a bare `[ts, "val"]` pair, not a list
  of dicts) surface only through this envelope alias.

Non-finite (`NaN` / `+Inf` / `-Inf`) and unparseable values derive to
**null**: JSON has no NaN/Inf literal (so the payload stays strict-JSON
serialisable), and a null lands the sensor in `unknown` — fail-safe, never a
bogus reading. The raw `value` / `values` fields are left **byte-identical**
(wire fidelity); the derivation is purely additive.

The fix lives entirely at the op layer. The checks evaluator's strict type
contract is **untouched** — a central numeric coercion there was rejected
because it would silently flip any existing sensor whose string field
happens to parse (a port `"443"`, a version, a serial) from `unknown` to a
live state on upgrade. `prometheus.alerts`' per-alert string `value` is left
as-is (out of the minimal scope).

## Derived target health (#3673)

`prometheus.targets` returns the raw `{status, data: {activeTargets,
droppedTargets}}` body. The target list sits one level deep under `data`,
and result reduction only looks for a collection at the top level. So a
large target list never became rows that `result_query` can count or
group, and an agent could not answer "how many targets are down?".

`targets` therefore runs the body through `_augment_target_health`
(`connectors/prometheus/ops_read.py`). It leaves `status` and `data`
**byte-identical** and adds two top-level members, in the same additive
shape as `_augment_numeric_samples`:

- **`target_health`** — one flat row per active target:
  - `health`: `up`, `down` or `unknown`. A missing, empty or other value
    counts as `unknown`.
  - `job` and `instance` (from `labels`), `scrape_pool`, `scrape_url`,
    `last_scrape`, `last_error`.
  - `has_last_error`: true when `lastError` is a non-empty string.
- **`target_health_totals`** — `{"up": N, "down": M, "unknown": K}`.

`target_health` is the only top-level list, so result reduction picks it
as the collection with no change to the reducer. When the result comes
back as a handle, a `result_query` with `group_by: ["health"]` and a
`COUNT` aggregate returns the totals, and a filter `health = 'down'`
lists the failing targets with their `last_error`. The op's
`result_objects` hint keeps `target_health_totals` inline in the reduced
summary, so the totals are visible without a query.

Limits:

- `target_health` is left out when there are no active targets (for
  example `state=dropped`). An empty list would be picked as the
  collection and stop a large `droppedTargets` body from being kept
  whole as a document record. `target_health_totals` is present on every
  answer the op returns.
- When the body is reduced on `target_health`, the raw `data` object is
  not part of the stored rows. Call with `state=dropped` to read dropped
  targets; that body has no `target_health` and is kept whole as a
  document record when it is large.

## Optional auth

In-cluster Prometheus is typically reached via port-forward and is
unauthenticated. `secret_ref = None` is therefore a first-class state:
`auth_headers` returns `{}` — **no credential load is attempted**. The
loki and tempo connectors use the same rule. Other connectors fail closed on
an unset `secret_ref` (`_require_secret_ref` in `_shared/vault_creds.py`). The
only prior unauthenticated precedent was fingerprint/probe (argocd's
`_get_version_unauthenticated`), not execute.

When `secret_ref` *is* set, the KV-v2 secret is read under the operator's
identity and the auth scheme is chosen by the stored fields:

- a `token` field → `Authorization: Bearer <token>`
- a `username` + `password` pair → `Authorization: Basic <b64>`

The field-shape discriminator mirrors the gh-rest connector's
App-vs-PAT selection; a secret carrying neither shape raises
`VaultCredentialsReadError`.

## Scheme and path prefix (per-target `extras`)

A port-forwarded Prometheus is plain `http` on `:9090`, and Mimir mounts
the API under a `/prometheus` prefix. Both are read from `target.extras`
so no new Target column is needed. `PrometheusConnector` has its own
`_scheme` / `_base_url`:

- `extras["scheme"]` ∈ `{http, https}` (default `https`). Any other value
  falls back to `https`. (The base `HttpConnector` refuses such a value
  with a `ValueError` instead.)
- `extras["path_prefix"]` (default none; Mimir → `/prometheus`).

The prefix is applied to the **wire path** (`_wire_path`), not folded
into `base_url` — an absolute request path (`/api/v1/...`) would
otherwise replace a `base_url` that carried the prefix (httpx / RFC 3986
reference resolution).

## Fingerprint

`fingerprint()` reads `GET /api/v1/status/buildinfo` (the reachability +
version signal) and best-effort augments it with `/-/ready`, the
scrape-target count, the firing-alert count, and the rule-group count.
Each augmentation is `None` when unavailable (Thanos Query has no scrape
targets; Mimir exposes `/ready` rather than `/-/ready`). The `/-/ready`
read keeps only the status code and never reads the body.

### Why the flavour is operator-asserted

`fingerprint()` surfaces a `flavour` hint (`prometheus` | `thanos` |
`mimir`) in `extras["flavour"]` and as `FingerprintResult.edition`. It is
read from `target.extras["flavour"]` (default `prometheus`) — **not**
sniffed from the API response.

The reason is grounded in the upstream code: the buildinfo payload is
byte-identical across the three backends. Thanos and Mimir vendor
Prometheus's `PrometheusVersion` struct
(`version`/`revision`/`branch`/`buildUser`/`buildDate`/`goVersion`) and
its `serveBuildInfo` handler verbatim, so a Thanos or Mimir target is not
self-identifying from `/api/v1/status/buildinfo`. Rather than ship an
unreliable heuristic, the operator (who knows which of the three they
deployed) asserts the flavour. This is the substrate-minimalism call: a
dumb, honest hint over a smart-but-wrong sniffer.

## Dependencies

- `HttpConnector` (`connectors/adapters/http.py`) — pooled httpx client,
  retry, TLS trust, SSRF guard.
- `_shared/vault_creds.py` — `load_vault_secret_data` (raw KV-v2 field
  dict), `strip_credential_value`, `VaultCredentialsReadError`.
- `_shared/system_operator.py` — `synthesise_system_operator` for the
  operator-less probe/background-fingerprint path.
- `operations/typed_register.py` — `register_typed_operation` +
  `register_typed_op_registrar`.

## Known issues / notes

- The `flavour` hint is only as accurate as the operator's `extras`
  assertion; a mislabelled target reports the wrong flavour. This is
  accepted (see above) — auto-detection is not reliable.
- Reaching an in-cluster / port-forward target (`localhost`, ClusterIP,
  internal DNS) requires the operator to add the host to
  `MEHO_TARGET_SSRF_ALLOWLIST`; the shared SSRF guard otherwise blocks
  private destinations. This is a target-config concern, not connector
  behaviour.
- Write coverage is out of scope by construction (Initiative #2228). A
  future G3.x write-surface initiative would add any mutating ops behind
  the approval gate.

## What a target needs

Extra settings: `scheme` (choice, default `https`), `path_prefix` (for example `/prometheus` for Mimir) and `flavour` (choice `prometheus`, `thanos` or `mimir`). Two ways to log in, both optional because a target with no secret is called without a login: `token` (`token`) and `basic` (`username`, `password`). Test read: `prometheus.labels`.
See [connector-target-form.md](connector-target-form.md).

## References

- Prometheus HTTP API: <https://prometheus.io/docs/prometheus/latest/querying/api/>
- Thanos Query API compatibility: <https://thanos.io/tip/components/query.md/>
- Grafana Mimir HTTP API: <https://grafana.com/docs/mimir/latest/references/http-api/>
- Dual-registration pattern: `connectors/bind9/__init__.py`,
  `connectors/pfsense/__init__.py`.
- Unauthenticated precedent: argocd `_get_version_unauthenticated`.
