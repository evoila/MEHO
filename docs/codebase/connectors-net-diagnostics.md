# Network diagnostics connector (`connectors/net`)

## Overview

The `net.*` connector gives the backplane a **network vantage**: ops
that open a socket toward an operator-named `host:port` to answer
reachability and connectivity questions ("can we reach the database on
5432 from here?", "is 443 open on the load balancer?"). It is the second
**synthetic** connector after the secret broker — no vendor connector
backs it, there is no `Connector` subclass, and the package calls neither
`register_connector` nor `register_connector_v2`. The handlers are
module-level functions the dispatcher routes to with
`connector_instance=None` / `target=None`; the probe destination is a
**param**, not a registered `Target`.

This page describes the keystone (#2406, Initiative #2405 T1):
`net.tcp_check` plus the three foundations every sibling op reuses, and
the sibling ops `net.tls_inspect` (#2407, T2), `net.http_probe` (#2408,
T3), `net.dns_lookup` (#2409, T4), `net.ntp_check` (#2410, T5), the
ICMP cohort `net.ping` / `net.trace` / `net.path_mtu` (#2411, T6), and
`net.ssh_keyscan` (#3556) built on that mold — all described below.

Each op queues a registrar in `__init__.py` via
`register_typed_op_registrar` (`net.tcp_check` and `net.dns_lookup` share
`ops.register_net_typed_operations`; `net.tls_inspect` →
`tls.register_net_tls_inspect_operation`; `net.http_probe` →
`http_probe.register_net_http_probe_operations`; `net.ntp_check` →
`ntp.register_net_ntp_check_operation`; `net.ping` / `net.trace` /
`net.path_mtu` share `icmp.register_net_icmp_operations`; `net.ssh_keyscan` →
`ssh_keyscan.register_net_ssh_keyscan_operation`; `net.fingerprint` →
`fingerprint.register_net_fingerprint_operation`). Siblings therefore extend the
package by adding (at most) a module and one registrar-queue line rather
than contending for a single registrar function — which also keeps
parallel task branches from colliding on one shared file.

## Core mechanism

`net.tcp_check(host, port, timeout_seconds?)`:

1. screens `host` against the probe allowlist (`assert_probe_allowed`)
   **before** any socket opens — a refusal fails the dispatch with
   `connector_probe_refused` (#2784), it is not a reading;
2. `asyncio.open_connection(host, port)` under `asyncio.wait_for` with a
   bounded timeout;
3. measures the connect latency and closes the connection immediately;
4. returns a structured dict — always, whether the connect succeeded or
   failed.

The op is registered under the natural key
`(product="net", version="1.x", impl_id="net-probe")`, so the wire
`connector_id` is `net-probe-1.x`, which round-trips through
`parse_connector_id` back to `("net", "1.x", "net-probe")`.
`safety_level="safe"` + `requires_approval=False` make it
agent-auto-runnable and ungated.

**The `net.*` ops need no approval.** Their address fields (`host`,
`url`, and the `resolver` of `net.dns_lookup`) carry no
`x-meho-caller-address` marker, so the caller-address floor
(`docs/codebase/spec-ingestion.md`, "Caller-address floor") does not
apply to them. The probe allowlist below is their guard. So a Sensor can
run them. The contract check lists these fields in
`NOT_CALLER_ADDRESSES` (`tests/_operation_contract_addresses.py`) with
this reason.

## `net.dns_lookup` — full `dig` parity (#2409)

`net.dns_lookup(name, type?, resolver?, timeout_seconds?)` resolves DNS
from the backplane's vantage via **dnspython** (`dns.asyncresolver`,
which runs the query off the event loop natively — no
`asyncio.to_thread` wrapper). It is the same synthetic, targetless op
under the same `net-probe-1.x` connector, registered alongside
`net.tcp_check` by `register_net_typed_operations`.

- **Forward**: `type` (default `A`, one of
  A/AAAA/CNAME/MX/TXT/SRV/NS/SOA/PTR) drives `resolve(name, type)`.
- **Reverse**: when `name` is an IP literal, the `type` is ignored and a
  PTR lookup runs via `dns.reversename.from_address` (mirrors `dig -x`).
- **Chosen resolver**: an optional `resolver` IP sets
  `resolver.nameservers = [resolver]`, so an operator can compare "what
  the pod's resolver returns" against an authoritative/other nameserver
  — the split-horizon case that forced registering a vCenter by IP. A
  non-IP `resolver` is rejected with `reason="bad_resolver"` (dnspython's
  `nameservers` setter accepts only IPs, and an unresolved name pins no
  server).

Success returns `{resolved: true, name, type, resolver: "system"|<ip>,
records: [{type, value, ttl}], authoritative, authenticated_data, reason:
null}`. `authoritative` is the answer's AA flag; `authenticated_data` is
the DNSSEC AD flag **reported, not validated** (chain validation, AXFR,
and `dig +trace` are out of scope, #2409).

**Gating (one guard, uniformly — #1177):** the queried `name` is passed
through `assert_probe_allowed` before any query (a hostname matched
verbatim, an IP by range), and a custom `resolver` IP is gated the same
way — querying an internal resolver or resolving internal names is itself
mild recon. Both must be allowlisted; either being unlisted fails the
dispatch with `connector_probe_refused` (no query is sent, so there is no
`resolved=false` reading to report — see *Refusal is a dispatch error*
below).

**Return-failures:** `NXDOMAIN` / `NoAnswer` / `NoNameservers` (SERVFAIL)
/ `dns.exception.Timeout` map to `{resolved: false, reason:
nxdomain|no_answer|servfail|timeout}` with `status="ok"`; a missing
system resolver config with no chosen resolver maps to
`reason="no_resolver"`. None are raised as `connector_*` errors. The
`name`/`type`/`resolver` in the return dict are audit-visible via
`raw_payload`.

## The three foundations

### 1. Probe allowlist — `MEHO_NETDIAG_PROBE_ALLOWLIST` (inverted)

`connectors/net/allowlist.py` is a deliberate sibling of
`targets/ssrf_guard.py`, with the **opposite default**:

- The SSRF guard is *deny-non-public-minus-allowlist*: a destination is
  dialable unless it is non-public and not opted back in. Its default
  (unset) is permissive for public addresses.
- The probe allowlist is *allow-only-what-is-listed*: the parsed set is
  the **whole permitted probe space**, and **empty ⇒ deny everything**,
  so the connector is **inert** until an operator opts a range in.

That opposite default is why the two do not share a parser: reusing the
SSRF guard verbatim would carry its permissive-when-unset default into a
surface where unset must mean closed. The `net.*` network checks are
`safety_level="safe"` (an agent can run them), so the allow-list limits
where checks can connect.

Matching:

- an **IP literal** is allowed iff it falls inside a listed
  CIDR/network/bare-IP;
- a **hostname** is allowed iff it is listed **verbatim**
  (case-insensitive, trailing dot stripped). A name is *not*
  resolved-then-network-matched: a resolve-to-allow step would let a DNS
  answer that changed between the check and the dial (rebind) widen the
  permitted space. Verbatim matching keeps the floor fail-closed and
  TOCTOU-free.

There is no port dimension in v1 (the allowlist scopes hosts; the per-op
timeout bounds the probe). A port-scoped allowlist is a follow-up only
if an operator needs one (#1177: one closed-set config, no DSL).

#### Per-tenant bound — `MEHO_NETDIAG_PROBE_ALLOWLIST_TENANTS` (#3498)

Every `net.*` op is **targetless** (the destination is a param,
`target=None`) and `safety_level="safe"` + `requires_approval=False`. An
**agent** principal needs a grant whose `target_scope` is `*` or empty (a
grant for named targets never matches a call with no target); with no such
grant the call is refused (`agent_no_grant`). With such a grant it
auto-executes. When it runs, it **bypasses
the per-target tenant boundary entirely** — it is the one op family that
can reach an address no target in the caller's tenant resolves to. The
instance-wide `MEHO_NETDIAG_PROBE_ALLOWLIST` is a **single** knob: on a
shared instance it cannot be narrowed for one (untrusted) tenant without
also removing the probe scope other tenants' production sensors depend
on. So an untrusted-visitor tenant's agent could port-scan / DNS-
enumerate / HTTP-fingerprint any host in the instance allowlist.

`TENANT_PROBE_ALLOWLIST_ENV` (`MEHO_NETDIAG_PROBE_ALLOWLIST_TENANTS`) is a
per-tenant scope map evaluated **before** the instance allowlist, keyed
on the caller's `tenant_id` (threaded into `assert_probe_allowed` by
every handler from its `Operator` — so the bound holds for an agent
principal exactly as for an operator; it is **tenant-scoped, not
principal-scoped**):

- a tenant **absent** from the map **inherits** the instance allowlist —
  the default, so existing deployments are byte-for-byte unchanged;
- a tenant **present** with a populated scope is bounded to **exactly**
  that scope, and the instance allowlist is **not consulted** for it (the
  per-tenant list is that tenant's whole permitted probe space — it can
  narrow *or* differ from the instance floor, so an operator scoping an
  untrusted tenant lists only what that tenant may reach);
- a tenant **present** with an **empty** scope (`<uuid>=`) has **every**
  targetless `net.*` probe denied.

Format: semicolon-separated `<tenant-uuid>=<tokens>` entries where
`<tokens>` uses the same comma-separated CIDR / bare-IP / verbatim-
hostname grammar as the instance allowlist (both share
`_parse_tokens`). Keys are normalised to the canonical dashed-lowercase
UUID form so a lookup by an `Operator.tenant_id` matches regardless of
the casing configured. A malformed entry (missing `=`, a non-UUID key,
or a bad CIDR in the value) raises at parse time naming the offending
piece — the same fail-closed-loud posture as the instance parser: a
broken security config must not silently widen the probe space.

Like the instance allowlist it is a **deployment-config** knob (chart
value `netdiag.probeAllowlistTenants` → ConfigMap → env), read per call
with no process-lifetime cache. There is **no** agent-surface, REST, CLI,
or MCP verb that mutates it (postulate 5); narrowing a tenant is a Helm
value change, the same operating model as the instance allowlist it
bounds. A refusal from the per-tenant scope raises the same
`ProbeNotAllowedError` (so it still surfaces as `connector_probe_refused`
— see below) but its message names `MEHO_NETDIAG_PROBE_ALLOWLIST_TENANTS`
so the operator knows the per-tenant bound, not the instance floor,
refused.

#### The tenant bound lists addresses the backplane can reach

The bound is checked on the address the probe dials. It does not know
whether the backplane has a route to that address. Some estates use a
private network that the backplane cannot reach directly. The backplane
reaches them only through NAT alias addresses on a routing host. If the
tenant bound lists only the private network, then:

- a probe to a private address passes the check, but it times out;
- a probe to the alias address is refused by the bound.

So put the addresses the backplane really reaches (for example the NAT
aliases) in the tenant bound. Do this in
`netdiag.probeAllowlistTenants`. The allow list check itself is
unchanged.

A switch can add a `hint` field to a `timeout` result from
`net.tcp_check`, `net.dns_lookup` or `net.http_probe`. The hint says
that no route from the backplane is a possible cause, so a timeout is
not read as an outage of the probed service.

- The switch is the env var `MEHO_NETDIAG_TIMEOUT_HINT`. Set it with
  the chart's `extraEnv`.
- It is off by default. Only the value `true` turns it on. It is read
  on each probe.
- With the switch off, every result keeps its old shape: no `hint`.
- Other results never have a `hint`, also with the switch on.

### 2. Audit-visible host:port

Unlike `secret.move` (whose refs are secret-adjacent and are only
hashed), a probed `host:port` is not a secret and is the exact thing an
auditor needs. The dispatcher stores the handler's **return dict** as
the audit row's `raw_payload` verbatim; the handler therefore includes
the literal `host`/`port` in its return value so the durable row answers
"who probed what". (The op params themselves are only hashed into
`payload`.)

### 3. Return-failures contract

A refused-by-peer, timed-out, or DNS-failed connect is the **product**,
not an error. The handler catches `asyncio.TimeoutError` /
`socket.gaierror` / `ConnectionRefusedError` / `OSError` and returns
`{"connected": false, "reason": <code>, "latency_ms": null, host, port}`
with the dispatch `status="ok"`. It never raises a `connector_*` error
for a failed connection — only an unexpected bug would propagate. Reason
codes: `timeout`, `refused`, `dns_failure`, `unreachable`. This is the
shared mold T2–T4 follow.

The contract covers probes that **ran**. See the next section for the
one case it deliberately excludes.

### Refusal is a dispatch error, not a reading (#2784)

An allowlist refusal is **not** part of the return-failures contract. The
contract's rationale is "a failed probe is the product"; a probe the
allowlist refused never opened a socket, so it produced no product.
`ProbeNotAllowedError` therefore **propagates** out of every `net.*`
handler and the dispatcher classifies it as the structured
`connector_probe_refused` error (the `connector_vault_forbidden` /
`connector_unsupported` mould — `operations/_errors.py`,
`is_probe_refused` + `result_connector_probe_refused`). The reason code
`not_in_probe_allowlist` no longer exists on any `net.*` response.

Why it matters, and the incident that forced it: the refusal used to
return `status="ok"` with `{"connected": false, "reason":
"not_in_probe_allowlist"}`. A Sensor asserting on `$.connected` reads a
scalar, so `false` mapped straight to `critical` and the `reason` sibling
was dropped at the assertion select — a redeploy that reverted
`MEHO_NETDIAG_PROBE_ALLOWLIST` paged as an 11-hour fleet outage
indistinguishable from a real one. As a dispatch error it now rides the
check-runner's existing non-`ok` mapping (`checks/runner.py`) into
`unknown` with `reason: dispatch_not_ok` and
`dispatch_error: connector_probe_refused: ProbeNotAllowedError` — the
same truthful "I can't tell" a denied Vault
credential read yields. No checks-layer code changed.

The error's `extras` carry `error_code` / `allowlist_env` / `host` /
`detail` / `exception_class`; the operator-facing message names the env
var, states that no probe ran, and carries the
add-the-range-or-hostname remediation plus the `netdiag.probeAllowlist`
chart key. The message stays **address-free** (the allowlist's raise
sites never echo a destination); the caller's own destination string
rides `extras.host` instead, which keeps the audit-visible-host
foundation intact on the durable error row (#2680 threads `extras` into
`audit_log.payload`) now that a refusal writes no `raw_payload`.

**The one carve-out** is `net.http_probe`'s mid-chain redirect re-gate: a
refused *redirect* hop keeps `status="ok"` with `reachable: true` and
`reason: "blocked_redirect"`, because the prior hop did answer — that is
a genuine observation. Only the **initial** destination's refusal fails
the dispatch.

Agent-visible consequence: a `net.*` call against a non-allowlisted
destination now returns an error envelope rather than a `connected=false`
/ `reachable=false` / `resolved=false` body. Treat it as *unknown*
reachability, not *down*.

Exception-ordering note: `asyncio.TimeoutError` is the builtin
`TimeoutError` on Python 3.11+, and `TimeoutError`, `socket.gaierror`,
and `ConnectionRefusedError` are all `OSError` subclasses — so the
handler's `except` arms are ordered specific-before-general
(timeout → DNS → refused → generic `OSError`).

### The probe pool and each tenant's share

`net.ping`, `net.trace`, `net.path_mtu` and `net.tls_inspect` use
blocking sockets. They run on a small thread pool of their own
(`connectors/net/probe_pool.py`, `run_blocking_probe`), not on the
default thread pool of the event loop:

- The pool has `PROBE_POOL_WORKERS` (4) threads.
- Each tenant may have `PROBE_TENANT_SHARE` (2) probes in the pool at one
  time, running or waiting for a thread. The share is below the number of
  threads, so one tenant never holds every thread.
- A probe over its tenant's share waits for a free place in that share,
  first come, first served. It waits outside the pool, so it holds no
  thread. When a probe of the tenant ends, its place goes to the next
  waiting probe. So several sensors of one tenant that are due at the same
  time all run, two at a time.
- All time a probe waits, for its share and then for a thread, counts
  against its own timeout (the per-echo timeout for `net.ping`, the
  per-hop timeout for `net.trace`). When that time runs out, the probe
  does not start. It fails with `ProbePoolBusyError`, and the dispatcher
  returns the error code `probe_pool_busy` (`is_probe_pool_busy` +
  `result_probe_pool_busy` in `operations/_errors.py`). `extras` carries
  `tenant_share`, `detail` and `exception_class`.
- A place is free again when the probe's thread ends, also when the caller
  stopped waiting earlier. A probe that is cancelled while it waits for
  its share leaves the line.

No socket was opened, so like `connector_probe_refused` this is not a
reading: a Sensor on it reads `unknown`. Tests:
`tests/test_blocking_work_limits.py`.

## `net.http_probe` (T3, #2408)

`net.http_probe(url, method=HEAD|GET, timeout_seconds?)` issues a
**single** HTTP request from the backplane and reports the
reachability/identity surface — `status`, response `headers`, the
`redirect_chain`, a `tls` summary, `timing_ms`, `final_url`, and the
body's `body_size` / `body_sha256` — but **never the response body**. It
is a reachability/identity probe, not a fetch/exfil path (the anti-exfil
floor). The body is read under the same response-body cap as every
connector call (`MEHO_CONNECTOR_MAX_RESPONSE_BYTES`, 100 MiB by default):
the bytes on the wire and the decoded bytes each stay under it, and an
answer that names more than one content coding is refused before its body
is read. Then the result has `reason="body_too_large"`, `reachable=true`,
the status and headers, and `body_size` / `body_sha256` null — never a
size or hash of a part of the body. Lives in `connectors/net/http_probe.py` with its own registrar
(`register_net_http_probe_operations`), queued alongside
`net.tcp_check`'s registrar in the package `__init__`.

It reuses the same three foundations plus two probe-specific rules:

1. **Fresh client, manual redirects.** Unlike the target-coupled
   `HttpConnector` (per-target pooled client), the op builds a fresh
   `httpx.AsyncClient(follow_redirects=False)` per call and walks
   redirects itself — httpx's own follower would dial the next host
   *before* the allowlist could see it.
2. **Per-hop redirect re-gating (open-redirect SSRF floor).** Every
   redirect hop's host is passed through `assert_probe_allowed` **before
   it is followed**. A redirect to a non-allowlisted host (e.g. a
   cloud-metadata / credential host) halts the walk with
   `{"reachable": true, "reason": "blocked_redirect",
   "blocked_redirect": "<host>"}` and is **never dialed**. The address of
   a redirect hop is the vendor's choice, so `blocked_redirect` holds only
   the host name httpx reads (or the fixed mark `<unparseable-location>`),
   and `final_url` and each `redirect_chain[].url` hold only the origin
   (`scheme://host[:port]`): no path, query or user part. `url` keeps the
   address the caller asked for. A `Location` httpx cannot read gives one
   fixed error text in `error_detail`. `_SameOriginRedirectClient` in
   `connectors/adapters/http.py` handles the same concern for
   target-coupled dispatch. In `headers`, the `location` and
   `content-location` values hold only the host name of their address
   (a relative address names the host of the request; an address httpx
   cannot read gives `<unparseable-location>`). This holds for every
   last answer, for example a `300`, a `201` or a `200`. The redirect
   count is bounded
   (`_MAX_REDIRECTS`) and the whole walk runs under one
   `asyncio.wait_for(timeout)` ceiling. This mid-chain refusal stays a
   `status="ok"` observation — the #2784 carve-out; only the **initial**
   host's refusal fails the dispatch.

The body is streamed chunk-by-chunk only to accumulate a running length
and SHA-256 (`_consume_body_size_and_hash`); the full body is never
materialised or returned. The `tls` summary is read off httpx's
`network_stream` response extension (`ssl_object`) before the stream is
consumed — negotiated version, cipher, ALPN, and the peer cert's
subject/issuer/`notAfter` (public identity, never private material);
`null` for plain HTTP. `method` is restricted to `HEAD`/`GET` by a schema
`enum`, so the dispatcher rejects anything else with `invalid_params`
before the handler runs. Reason codes extend the T1 set with
`invalid_url`, `blocked_redirect`, `too_many_redirects`, and `tls_error`.

**Transport-failure classification (#2771).** A connection-level failure
is mapped to its reason code by walking the caught `httpx.TransportError`
*tree* — the `__cause__` chain, the `__context__` chain, **and** any
`ExceptionGroup` children (`.exceptions`, PEP 654) — not just
`__cause__`. `__context__` matters because httpcore's connection pool
re-raises with `raise exc from None` (httpcore 1.0.9), which clears
`__cause__`; the `ssl.SSLCertVerificationError` of a self-signed or
unknown-CA certificate is then reachable only as `__context__`, and a
walk without it read `unreachable` (#5343). The group children matter
because anyio's happy-eyeballs connect raises `OSError("All connection
attempts failed") from ExceptionGroup(...)` on a multi-address (dual-stack
A+AAAA) host, so the real per-attempt errors (`ConnectionRefusedError`,
`socket.gaierror`, `ssl.SSLError`) sit in the group's children, invisible
to a `__cause__`-only walk — which is why they used to collapse to
`unreachable`. When several inner causes disagree, the most
specific/actionable wins: `tls_error` > `dns_failure` > `refused` >
`timeout` > `unreachable`. TLS-phase failures that carry **no**
`ssl.SSLError` are also caught: httpcore's `start_tls` maps
`anyio.EndOfStream` / `anyio.BrokenResourceError` to `ConnectError` when
the peer closes or sends an alert mid-handshake; `EndOfStream` is
start_tls-only, and `BrokenResourceError` is disambiguated by the probe
scheme (it only reads `tls_error` on `https`, since `connect_tcp` also
maps it). Every connection-level failure additionally carries
`error_detail` — a bounded, innermost-first `[{type, message}]` of the
mapped exception chain (exception type + message only, never the response
body) — so a caller sees the actual inner error without re-running the
probe under instrumentation. `error_detail` is `null` on a clean response
or a pre-dial rejection (`invalid_url`).

Because it issues an HTTP request, `net.http_probe` adds **`httpx`** to
the family's dependency surface (already a project dep). It also imports
**`anyio`** directly (httpx's async transport backend) to `isinstance`
the TLS-phase stream exceptions above; anyio is already present
transitively via httpx and is now declared a direct dependency in
`backend/pyproject.toml` so the requirement is explicit (same pattern as
`dnspython` / `cryptography`).

### Private or demo CA — the CA pin of a registered target

A service with a private or demo CA fails the default TLS check and reads
`tls_error`. For an `https` URL the probe now looks for a registered
target of the **same tenant** whose `host` or `fqdn` equals the probed
host (or the host name in `host_header`), ignoring case, and that has a
`tls_ca_pin`. Soft-deleted targets never match. The code is in
`connectors/net/http_probe_trust.py`.

- The agent supplies no certificate and there is no "skip verification"
  switch. Only a pin an operator registered on a target is used. The
  certificate chain and host name checks stay on.
- The pin is used for the first host only. `_walk_redirects` sends a hop
  to another host through the default-trust client. A redirect to the
  same host keeps the pin. Both clients share one cookie jar, so a
  cookie set on one hop is sent on the next.
- When several targets match, the one registered with the probed port
  wins (port 443 when the URL has no port). Else the first by name.
- No target lookup runs for a plain-http URL or for a host the allowlist
  refuses.
- The result carries `trust` (`default` or `pinned`) and `trust_target`
  (the target name, or null). `net.http_probe` stays `safe`.

### Vhost-routed probes by IP — `host_header` (#2896)

A **strict-vhost appliance** (VCFA and friends) vhost-routes: it answers
only when the request's `Host:` matches a virtual host it serves, and
returns 404 for anything else. Probed by its NAT-alias IP **before DNS
exists** — `https://<IP>/health` — the probe derives `Host:` and TLS SNI
from the URL host (the IP), so a healthy service and a wedged one both
read 404 (or `tls_error` with `verify` on): the reading is useless. Two
labs sat API-dead ~14h behind green TCP/UI probes for exactly this.

The optional **`host_header`** param (`hostname[:port]`) decouples the
vhost identity from the dialed address, the same seam
`HttpConnector.tls_server_name` uses for target-coupled dispatch (#2002 /
#2863):

- The raw IP stays in `url` — that host is what is **dialed** and what
  `assert_probe_allowed` gates. `host_header` is **never dialed** and can
  **never widen the allowlist**; the SSRF floor is unchanged.
- `host_header` is sent **verbatim** as the initial request's `Host:`
  header, and — for an `https` URL — also as
  `extensions={"sni_hostname": <host minus port>}`. httpcore reads that
  extension as `server_hostname`, the single value driving **both** the
  wire TLS SNI extension **and** the certificate hostname check — so the
  cert is verified against the vhost name and `verify` stays on against a
  cert pinned to the FQDN rather than the IP. The `Host:` header alone
  does not suffice for https: without the SNI override the handshake
  offers the IP and fails verification (`tls_error`).
- The override rides the **first hop only**. A redirect target has its own
  canonical host, so `_walk_redirects` drops it after hop 1 (and re-gates
  every hop's host as before). `headers` / `tls` in the result therefore
  reflect the vhost-routed virtual host.

Rejected (audit / anti-exfil posture, #2896): a free-form `headers` map
(open header-injection + exfil surface on a deliberately body-less probe)
and a full `--resolve`-style name→IP override (equivalent power, more
surface — a caller can already put the IP in `url` and the vhost in
`host_header`). The single closed-purpose param is the minimal shape.

**Strict-vhost health sensor.** This makes a deterministic health check
for a by-IP strict-vhost appliance expressible with the existing Sensor
machinery: pin a `net.http_probe` Sensor whose args carry the IP `url` +
the vhost `host_header`, and assert on `$.status` (e.g. `threshold`
`== 200`, or membership). Without `host_header` the same Sensor reads a
misleading 404 regardless of health.

## `net.ntp_check` — clock offset/skew + stratum (T5, #2410)

`net.ntp_check(host, port=123, timeout_seconds?)` sends **one** mode-3
(client) NTPv4 packet to `host:port` over an **unprivileged** client UDP
socket and reports reachability plus the queried server's **clock offset
and skew against the backplane's own clock** (RFC 5905 §8), the
`stratum`, `ref_id`, `root_delay_ms` / `root_dispersion_ms`, and the
`leap` indicator — `ntpdate -q` / `sntp` parity. Clock skew is a common
root cause of TLS-cert-validity and Kerberos/auth failures, so "is this
appliance's clock sane from here" is a real pre-flight / post-mortem
read. It is **read-only**: it reads the time, it never sets a clock.

Lives in `connectors/net/ntp.py` with its own registrar
(`register_net_ntp_check_operation`), queued alongside `net.tcp_check`'s
in the package `__init__`. It reuses the same three foundations and the
shared timeout bounds/clamp from `ops.py`.

**No dependency — stdlib only.** A mode-3 SNTP request is a fixed 48-byte
packet (RFC 5905 §7.3): a first octet of `0x23` (leap 0, version 4, mode
3) and a transmit timestamp; the reply is the same 48-byte header.
`struct` (`"!B B b b 11I"`) builds and parses it; `asyncio`'s
`loop.create_datagram_endpoint` sends and receives it off the event loop.
No raw socket and no added pod capability — a client UDP socket needs
none.

Control flow:

1. `assert_probe_allowed(host)` — the T1 allowlist floor, before any
   socket opens.
2. A one-shot `DatagramProtocol` (`_NtpClientProtocol`) stamps the
   transmit time `t1` as close to the send as possible, fires the packet,
   and stamps the receive time `t4` on the reply. The exchange is bounded
   by `asyncio.wait_for(timeout)`.
3. `_parse_reply` checks the reply echoes our transmit timestamp in its
   origin field (an off-path / stale packet fails this → `invalid_response`),
   then computes offset and round-trip per RFC 5905 §8 with `t1`/`t4` on
   the backplane clock and the server's receive (`T2`) / transmit (`T3`)
   timestamps on the server clock:

   ```
   offset     = ((T2 - t1) + (T3 - t4)) / 2
   round_trip = (t4 - t1) - (T3 - T2)
   ```

Timestamps convert via the NTP epoch offset (`2_208_988_800` s between
1900 and 1970) and a 2**32 fraction scale; `root_delay` / `root_dispersion`
are NTP 16.16 fixed-point "short" values (`/2**16` seconds → ms). `ref_id`
renders as a 4-char ASCII refclock code at stratum ≤1 and the upstream
server's dotted IPv4 at stratum ≥2.

**Return-failures:** a timeout, DNS failure, a refused/unreachable peer,
a malformed or origin-mismatched reply, or a **kiss-o'-death** (stratum-0)
packet return `{reachable: false, reason}` with `status="ok"` — reason
codes extend the T1 set with `kod` and `invalid_response` (an allowlist
refusal is not among them; it fails the dispatch). A KoD reply
also surfaces the 4-char `kiss_code` (e.g. `RATE`, `DENY`). None are
raised as `connector_*` errors; the `host`/`port` in the return dict are
audit-visible via `raw_payload`.

## `net.ssh_keyscan` — SSH host-key pin, ssh-keyscan parity (#3556)

`net.ssh_keyscan(host, port=22, timeout_seconds?, key_types?)` opens the
SSH transport **handshake** to `host:port` — key exchange only, **no
authentication**, **no credentials offered**, and **no application bytes
sent** — reads the server's presented host key(s), and returns each key's
type, base64 blob, SHA256 (and legacy MD5) fingerprint, and a
ready-to-paste OpenSSH `known_hosts` line, plus the joined `known_hosts`
block. `ssh-keyscan` parity.

**Why it exists.** `SshConnector` verifies host keys **fail-closed**
(#3467 / F08): an SSH-transport target (`linux-ssh`, bind9, pfSense, …)
whose Vault secret pins no `known_hosts` value refuses to connect at all
(see `docs/codebase/connectors-linux.md` and `adapters/ssh.py`). Before
this op the only way to obtain that pin was to run `ssh-keyscan` on an
operator shell with direct reach to the target — an out-of-band,
ungoverned step, and the operator-helper gap #3532 tracks. This op mints
the pin **through the backplane**, on the same policy / audit
dispatch path every operation uses, so bootstrapping a target's host-key
trust never leaves the governed path.

Lives in `connectors/net/ssh_keyscan.py` with its own registrar
(`register_net_ssh_keyscan_operation`), queued alongside `net.tcp_check`'s
in the package `__init__`. It reuses the same three foundations and the
shared timeout bounds/clamp from `ops.py`.

**Why asyncssh, not a second SSH library.** asyncssh is already the
backplane's SSH transport (every SSH connector inherits `SshConnector`),
and it exposes `asyncssh.get_server_host_key(host, port, *,
server_host_key_algs=...)` — a coroutine that connects, completes the SSH
handshake, and returns the server host key it presented **without
authenticating and without verifying** it. That is exactly the keyscan
primitive: native-async, no new dependency, and no credential ever
offered. (paramiko's `Transport.get_remote_server_key()` would do the
same, but it is a second SSH library and is LGPL — outside the Apache-2.0
outbound license allow-list the dependency-license gate enforces, whereas
asyncssh is already a vetted dependency.) Restricting
`server_host_key_algs` to one key type per call yields that type's host
key (the transport negotiates a single host key per connection), so
**one handshake per requested key type** collects the full set — the same
shape `ssh-keyscan` uses. asyncssh normalises the returned key's
`get_algorithm()` to the base `known_hosts` type (`ssh-rsa` even when
negotiated via `rsa-sha2-256`/`-512`), so the RSA request maps the whole
SHA-2 signature family and robustly collects the RSA host key from a
modern server that has disabled the SHA-1 `ssh-rsa` signature algorithm.

Control flow (`connectors/net/ssh_keyscan.py`):

1. `assert_probe_allowed(host)` — the T1 allowlist floor, before any
   socket opens.
2. For each requested key type (default: `ssh-ed25519`,
   `ecdsa-sha2-nistp256/384/521`, `ssh-rsa`), `asyncssh.get_server_host_key`
   under `asyncio.wait_for(timeout)`. A type the server does not present
   raises `asyncssh.KeyExchangeFailed`, caught **per type** and skipped
   (the next type is still tried). A connect-level failure (refused / DNS /
   timeout / unreachable) short-circuits the remaining types so the whole
   op stays bounded.
3. Each presented key is flattened to `{type, base64, sha256_fingerprint,
   md5_fingerprint, known_hosts_line}` — type + base64 from the key's
   OpenSSH export, fingerprints from asyncssh's `get_fingerprint` (already
   in the exact `SHA256:<base64>` / `MD5:aa:bb:..` OpenSSH form).
   `known_hosts_line` is `<host> <type> <base64>`, with the OpenSSH
   `[host]:port` form for a non-22 port.

Result shape: `{scanned, reason, host, port, keys: [...], known_hosts,
note}`. `known_hosts` is the joined ready-to-pin block; `note` explains
the pin flow (`vault kv patch <secret_ref> known_hosts=<known_hosts>`,
which `SshConnector` then enforces fail-closed) and the caveat that — like
`ssh-keyscan` — the op trusts whoever answers on the wire, so each
`sha256_fingerprint` must be verified against an out-of-band source before
the pin is trusted. The presented host key is **public** handshake
material (never a private key), safe to log, audit, and hand to an agent.

**Return-failures:** a refused, timed-out, DNS-failed, or unreachable
endpoint returns `{scanned: false, reason}` with `status="ok"` — reason
codes `timeout` / `refused` / `dns_failure` / `unreachable`, plus
`no_host_key` when the handshake succeeded but the server offered none of
the requested key types (or the endpoint is not SSH). None are raised as
`connector_*` errors. An allowlist refusal is the exception: nothing was
dialed, so it fails the dispatch with `connector_probe_refused` — the same
shape as `net.tls_inspect`. `host`/`port` in the return dict are
audit-visible via `raw_payload`.

It shares the `net-probe-1.x` identity, and is `safety_level="safe"` +
`requires_approval=False`: a read-only handshake that offers no credential
and sends no application data; the allow-list limits where checks can connect.

## `net.fingerprint` — identify one unknown address (#4133)

`net.fingerprint(host, timeout_seconds?)` says which product likely runs
at one address, without a login and without adding a target. It returns
the likely product (`vcenter`, `esxi`, `nsx` or `sddc`), the likely
version, how sure it is (`high` / `medium` / `low` / `none`), the rules
that matched, and the evidence.

It runs four read-only checks at the same time:

- **TLS certificate** on port 443. It calls `net_tls_inspect` and keeps
  the leaf's subject, issuer and SAN.
- **Page title** of `https://<host>/`. It follows up to three redirects,
  and only when they stay on the same host over https. It reads at most
  64 KiB and returns only the title, the status, the `Server` header and
  the path. Never the body. The title search takes time in step with the
  page size, also when a page repeats `<title>` with no closing tag.
- **vSphere "about" answer.** A `RetrieveServiceContent` call on
  `https://<host>/sdk` (the same call the nmap `vmware-version` script
  sends). vCenter and ESXi answer it without a login with their name,
  version, build and `apiType` (`VirtualCenter` or `HostAgent`). The XML
  is read with `defusedxml`.
- **SSH banner** on port 22: the first line the server sends. MEHO sends
  nothing.

Both HTTP reads (`_read_bounded`) take the bytes as they come off the
wire, before any decompression, and stop at 64 KiB. MEHO asks for an
uncompressed answer (`Accept-Encoding: identity`). A server that still
compresses (gzip or deflate) gets its answer expanded to at most the same
64 KiB with a bounded `zlib` call, so a small compressed body cannot grow
large in memory. Any other encoding, or a body that does not expand, is
no answer (`reason: unsupported_encoding` or `bad_encoding`).

The decision is in `fingerprint_rules.py`, with no network code. Each
rule looks at one field and names one product, with a weight: the "about"
answer 3, a page title 2, a certificate field 1. The weights add up per
product. The highest sum wins: 3 or more is `high`, 2 is `medium`, 1 is
`low`. No match, or two products with the same sum, gives
`product: "unknown"` and `confidence: "none"` — MEHO does not guess. Only
the "about" answer gives a version; NSX Manager and SDDC Manager do not
state their version without a login, so `version` is `null` for them.
`reachable: false` means no check got an answer.

Limits:

- **One address only.** The allowlist check runs first, as in every
  `net.*` op. A range like `192.0.2.0/24` is not an IP address, so it is
  matched as a host name and refused. There is no port parameter and no
  scan.
- An address outside the tenant's probe allowlist fails the call with
  `connector_probe_refused`; the dispatcher writes the error audit row.
- The registered-target probe (`targets.probe`) is not reused: it picks
  a connector by the target's known product and logs in with the
  target's credentials. This op has neither.
- The rules are tested with recorded answers. A check against real
  appliances is still open, so a rule may need a change after it.
- The `product` in the result names the system. It is not always the
  product token `targets.register` needs: a vCenter is detected as
  `vcenter`, but its connector is registered under `vmware`. The
  guidance tells the agent to take the token from the `product` field
  of `meho_connector_list`. `targets.register` refuses a wrong token with
  `unknown_product` and the list of valid tokens
  (`test_detected_product_is_not_the_token_targets_register_needs`).

## `net.tls_inspect` — full presented certificate chain (T2, #2407)

`net.tls_inspect(host, port, server_name?, timeout_seconds?)` opens a TLS
handshake with **certificate verification off** and reports the **full
chain the server presented** — `openssl s_client -showcerts` parity. It
inspects; it never verifies (self-signed appliances are the point), so a
self-signed / expired / hostname-mismatched cert is **reported**, never
rejected.

Why pyOpenSSL and not stdlib `ssl`: the op was built when the
`requires-python` floor was 3.12, where `ssl.SSLSocket.getpeercert`
returns only the **leaf**; the full-chain
`ssl.SSLSocket.get_unverified_chain` is 3.13+. The floor is now 3.14
(`backend/pyproject.toml`), so the stdlib call is always there, but the op
still uses pyOpenSSL (a note next to the `pyopenssl` pin says so). pyOpenSSL's
`Connection.get_peer_cert_chain(as_cryptography=True)` (the
`as_cryptography` kwarg landed in pyOpenSSL 24.3) returns the whole
presented chain as `cryptography.x509.Certificate` objects directly, so
the parse reuses the `cryptography` x509 API.

Control flow (`connectors/net/tls.py`):

1. `assert_probe_allowed(host)` — the T1 allowlist floor, before any
   socket opens.
2. `run_blocking_probe(_blocking_tls_inspect, ...)` — the blocking
   socket + handshake runs on the probe pool, off the event loop. The context is
   `SSL.Context(TLS_CLIENT_METHOD)` with `set_verify(VERIFY_NONE)`; SNI
   is set from `server_name` (default `host`) **only for hostnames**
   (RFC 6066 forbids an IP-literal SNI).
3. Because a socket with a timeout is non-blocking under the hood,
   pyOpenSSL raises `WantReadError` / `WantWriteError`; `_run_until_ready`
   drives `do_handshake` (and the best-effort `shutdown`) to completion
   by `select`-waiting under a single `deadline` derived from the
   clamped timeout, so a stalled peer cannot pin the worker thread.
4. Each presented cert is flattened to
   `{subject, issuer, san, not_before, not_after, days_to_expiry, serial,
   self_signed, fingerprint_sha256, pem}` (leaf-first). `fingerprint_sha256`
   is the hex SHA-256 of the certificate. `serial` is stringified (a serial is a
   large integer a JSON number consumer would truncate); timestamps use
   the tz-aware `not_valid_*_utc` accessors. `days_to_expiry` is
   `(not_valid_after_utc - now) / 86400` as a float (negative once
   expired), computed against a single probe-time `now = datetime.now(UTC)`
   the handler captures once and threads into `_cert_to_dict`, so every
   cert in one chain shares the same reference instant. This is the
   module's only wall-clock read (its other clock use is `time.monotonic()`
   for the handshake deadline).

Derived top-level fields:

- `leaf` — convenience alias for `chain[0]`; `not_after` — the leaf's,
  for the common "is it expiring" read.
- `days_to_expiry` — the leaf's `days_to_expiry` (float; `null` on a
  failed handshake). A **numeric** cert-expiry signal a `threshold`
  assertion can bite on, added by #2772: `not_after` is an ISO string
  (nothing to compare numerically) and `FreshnessCompare` is
  past-oriented (`age = now - timestamp`, so a future `not_after` reads
  `ok` until the cert has *already* expired). See the cert-expiry sensor
  recipe below.
- `hostname_match` — computed **independently** of the (disabled) stack
  verification: `server_name` vs the leaf SAN dNSNames (wildcard-aware,
  RFC 6125 single-leftmost-label), SAN iPAddresses for an IP
  `server_name`, falling back to the subject CN only when the cert
  carries no SAN dNSName (legacy appliances).
- `chain_complete` — whether the **last** presented cert is self-signed
  (i.e. the server sent a root), not a trust decision.

It shares the same synthetic natural key as `net.tcp_check`
(`net-probe-1.x`), reuses the return-failures contract (a refused /
timed-out / DNS-failed / non-TLS endpoint returns `handshake=false` with
a reason code — `timeout` / `refused` / `dns_failure` / `unreachable` /
`tls_error` — and `status="ok"`; an allowlist refusal instead fails the
dispatch), and is
`safety_level="safe"` + `requires_approval=False`. A completed handshake
sends **no** application bytes.

### Cert-expiry early-warning sensor (#2772)

`days_to_expiry` makes the classic "warn at 30 days, page at 7"
cert-expiry sensor expressible with the **existing** assertion machinery —
no new comparator. Point a `threshold` assertion at the field:

```json
{
  "select": {"path": "$.days_to_expiry"},
  "compare": {"type": "threshold", "op": "lt", "degraded": 30, "critical": 7}
}
```

`ThresholdCompare` (`checks/evaluate.py`) bands it — `op=lt` is a strict
`<` and `critical` is checked before `degraded`, so the more-severe band
wins: `days_to_expiry >= 30` ⇒ `ok`, `7 <= days_to_expiry < 30` ⇒
`degraded`, `days_to_expiry < 7` ⇒ `critical`. Because the field is on
every chain entry, `{"select": {"path": "$.chain[*].days_to_expiry",
"aggregate": "min"}, ...}` watches the soonest-expiring cert in the chain
(an intermediate included) with the same comparator. `FreshnessCompare`
stays untouched and past-oriented; the two are complementary, not
alternatives.

### Probe → `tls_ca_pin` — the presented certificate PEM (#3375)

Every chain entry (and so `leaf`, its `chain[0]` alias) carries a `pem`
field: the presented certificate serialised as PEM
(`cert.public_bytes(serialization.Encoding.PEM)`), alongside the metadata.

**Safety — public, not a secret.** `pem` is the public certificate
material the server *presents in the TLS handshake* to every client that
connects; it is not confidential and carries **no private key**. Only the
certificate is serialised — no private material is ever returned, on any
path. It is safe to log, store in the audit row, and hand to an agent.

This closes the governed **probe → pin** loop for target registration.
`register_target` accepts a `tls_ca_pin` (PEM) that is fed verbatim to
`ssl.SSLContext.load_verify_locations(cadata=...)` (validated at the API
boundary by `targets/schemas.py::validate_ca_pin_pem`), which is how an
operator pins a target's identity when hostname verification can never
match — e.g. an appliance dialled through a NAT alias. Before this field
the only governed way to observe a target's certificate (`net.tls_inspect`)
returned every fact *about* the cert but not the bytes the pin needs. Now:

1. Probe the endpoint: `net.tls_inspect(host, port, server_name?)`.
2. Pick the trust anchor from the result and register the target with it
   as `tls_ca_pin`, plus `tls_server_name` = the name to verify against
   (a SAN entry from `leaf.san`, since the dialled alias won't match).

Which entry to pin depends on how the appliance's cert is issued:

- **Self-signed appliance** (the common case; `leaf.self_signed == true`):
  the leaf is its own trust anchor — `leaf.pem` loads directly as
  `tls_ca_pin`.
- **CA-signed appliance**: the leaf is *not* a CA and cannot validate
  itself via `cadata`; pin the issuer/root instead — a later `chain[]`
  entry's `pem` (whichever CA the operator wants to trust). Per-chain-item
  `pem` (not leaf-only) is exactly why the field lives on every entry:
  the consumer picks the right anchor from the already-returned chain.

Behaviour for chains: `pem` is present on the **leaf and each presented
chain entry** (leaf, intermediates, and the root when the server sends
one) — leaf-only when the server presents only the leaf. A single small
certificate response stays inline unchanged. When a multi-certificate PEM
payload exceeds JSONFlux's 4 KiB threshold, the reduced summary retains the
handshake verdict (`handshake`, `reason`, `days_to_expiry`, `hostname_match`,
`chain_complete`) and the leaf's `subject`, `san`, and SHA-256 fingerprint.
Normal identity strings up to 1024 bytes remain verbatim; an exceptional
larger identity is returned as a bounded prefix and named in
`result_object_truncations`, so the caller knows the complete value is in the
handle. The PEM is deliberately absent from that summary but remains in the spilled
chain rows, retrievable with `result_query`; use that handle to obtain
`leaf.pem` or another chain entry for `tls_ca_pin`.

## ICMP cohort — `net.ping` / `net.trace` / `net.path_mtu` (T6, #2411)

The ICMP cohort completes local-tool parity (`ping` / `traceroute` /
`tracepath`) so a local agent never drops to the shell for path
diagnosis. All three live in `connectors/net/icmp.py` behind one
registrar (`register_net_icmp_operations`), share the `net-probe-1.x`
identity, and reuse the three T1 foundations. The blocking socket work
runs on the probe pool, off the event loop (see "The probe pool and each
tenant's share"). IPv4-only, Linux-only in
v1.

The load-bearing decision is the **pod-security posture** (resolved
2026-07-12): reading ICMP replies/errors normally needs `CAP_NET_RAW`,
but that capability is deliberately **not** granted to the
credential-holding backplane pod. The cohort uses only unprivileged Linux
mechanisms, and the ABI constants (`IP_RECVERR`, `IP_MTU_DISCOVER`,
`IP_MTU`, `IP_PMTUDISC_DO`, ICMP types, `sock_extended_err` layout) are
pinned as module-level integers because the stdlib `socket` module does
not expose them.

- **`net.trace` + `net.path_mtu` — fully unprivileged via `IP_RECVERR`.**
  A connected UDP socket with increasing `IP_TTL` (trace) or
  `IP_PMTUDISC_DO` (path_mtu) reads the ICMP `TimeExceeded` /
  fragmentation-needed replies off the socket **error queue**
  (`recvmsg(MSG_ERRQUEUE)`). Readiness is polled with `poll()` on
  `POLLERR` — a socket error queue does **not** wake `select`'s
  exceptional set (that is TCP out-of-band data), so `select` would block
  the full per-hop timeout even when the error is already queued. No pod
  capability, no sysctl — works on any cluster.
- **`net.ping` (ICMP echo) — best-effort, degrades gracefully.** Opens an
  unprivileged `IPPROTO_ICMP` **datagram** socket (permitted only when the
  pod's GID is inside `net.ipv4.ping_group_range`). Where it is not, the
  socket raises `PermissionError` on creation and the op returns
  `{available: false, reason: "icmp_echo_unprivileged_unavailable"}`
  (`status="ok"`), pointing the caller at `net.tcp_check` — it **degrades,
  never crashes**, and never forces a capability grant. (A *refused* host
  is a different case and fails the dispatch — see *Refusal is a dispatch
  error* above.)

Result shapes (all `status="ok"`, all audit-visible host via
`raw_payload`):

- `net.ping(host, count?, timeout_seconds?)` →
  `{available, reachable, reason, packets_sent, packets_received, rtt_ms:
  {min,avg,max}|null, host}`.
- `net.trace(host, port?, max_hops?, hop_timeout_seconds?)` →
  `{completed, reason, reached, hops: [{ttl, address|null, rtt_ms|null}],
  host, port}` — `address=null` is a silent `*` hop; an ICMP
  `DestUnreachable` (type 3) marks arrival at the destination, a
  `TimeExceeded` (type 11) an intermediate router.
- `net.path_mtu(host, port?, timeout_seconds?)` →
  `{available, mtu|null, reason, host, port}` — sends DF-set datagrams and
  reads the converged next-hop MTU from `getsockopt(IP_MTU)`.

Per-op bounds are clamped in the handler and mirrored as schema maxima:
ping `count ≤ 10`; trace `max_hops ≤ 64`, `hop_timeout ≤ 5s`, plus a
`_TRACE_HARD_WALL_SECONDS` overall ceiling; timeouts `≤ 5s`. On a
non-Linux host or a kernel that rejects the socket options, trace/path_mtu
return `completed:false` / `available:false` with a
`*_mechanism_unavailable` reason rather than raising.

### Chart posture (`deploy/charts/meho/`)

No pod-security change ships by default: `trace`/`path_mtu` are
unprivileged everywhere and `ping` degrades where the sysctl is absent.
The chart adds an **optional, default-off** `netdiag.pingGroupRange`
value that, when set to a `"<low> <high>"` GID range, renders a
`net.ipv4.ping_group_range` **pod sysctl** into the Deployment's
`securityContext.sysctls`. It is documented with a security note in
`values.yaml`: the range must include the pod's running GID, the sysctl
is *safe* on Kubernetes 1.29+ but *unsafe* (needs a kubelet allowlist) on
older clusters, and enabling it only widens who may open unprivileged
ICMP datagram sockets — it never grants `CAP_NET_RAW`. Empty (default)
renders no sysctl. A privileged `CAP_NET_RAW` sidecar remains the
documented escalation path (not implemented).

The probe allowlist itself is a first-class chart value:
`netdiag.probeAllowlist` in `values.yaml` renders into
`MEHO_NETDIAG_PROBE_ALLOWLIST` on the backplane ConfigMap
(`templates/configmap.yaml`), which the Deployment injects into the
container via `envFrom.configMapRef` — so a populated value reaches
`connectors/net/allowlist.py` with no `extraEnv` escape hatch. It is
schema-typed in `values.schema.json` as a plain optional string:
deliberately absent from any `required` list and carrying no `minLength`,
so the safe default `""` validates on every install (and surfaces under
`helm show values`). That default renders `MEHO_NETDIAG_PROBE_ALLOWLIST: ""`,
which — given the inverted allow-only-what-is-listed semantics — keeps
the connector **inert** (every probe denied). This mirrors the typed
`config.targetSsrfAllowlist` treatment (#2240) so both fail-closed
allowlists share one configuration shape, differing only in default
posture. Chart-only — the allowlist parser is untouched.

## Broadcast classification

`net.*` ops classify as `read` in the broadcast sensitivity taxonomy
(`broadcast/events.py::classify_op`). They are matched by a **product
prefix** arm (`op_id.startswith("net.")`), in the same shape as the
`audit.` / `approval.` / `GET:` arms — not by a verb suffix. A dotted
read suffix like `.check` cannot match: the last dotted segment of
`net.tcp_check` is `tcp_check` (underscore-joined), so
`"net.tcp_check".endswith(".check")` is `False`. The prefix arm keeps
the whole family classified `read` without polluting `_READ_SUFFIXES`
with underscore-bearing entries that would over-match unrelated
connectors' ops.

The dispatcher stores this class on the audit row as `op_class`
(`operations/_audit.py`, `descriptor_op_class`). A dispatch publishes no
broadcast event; the class feeds the audit row and the dispatch-time
advisories.

## Key types / control flow

- `connectors/net/__init__.py` — queues each op registrar
  (`register_net_typed_operations`, `register_net_tls_inspect_operation`,
  `register_net_http_probe_operations`, `register_net_ntp_check_operation`,
  `register_net_icmp_operations`, `register_net_ssh_keyscan_operation`)
  onto the lifespan registrar list
  via `register_typed_op_registrar` (auto-imported by the
  `_eager_import_connectors` package walk).
- `connectors/net/ops.py` — the `net_tcp_check` and `net_dns_lookup`
  handlers, their parameter / response schemas, the shared registrar
  (`register_net_typed_operations` upserts both ops), and the shared
  timeout bounds/clamp (`_DEFAULT_TIMEOUT_SECONDS` /
  `_MAX_TIMEOUT_SECONDS` / `_clamp_timeout`) reused by `tls.py`, `ntp.py`,
  and `ssh_keyscan.py` (package-internal import; `ops` imports none of
  them, so no cycle). `http_probe.py` and `icmp.py` keep their own bounds.
- `connectors/net/tls.py` — `net_tls_inspect` handler, its schemas, the
  cert-flattening / hostname-match / chain helpers, and its registrar.
- `connectors/net/http_probe.py` — `net_http_probe` handler, its
  parameter / response schema, the manual redirect walk
  (`_walk_redirects`), the TLS summary (`_tls_summary`), the
  size/hash-only body reader (`_consume_body_size_and_hash`), and the
  registrar.
- `connectors/net/ntp.py` — `net_ntp_check` handler, its schemas, the
  48-byte packet build/parse (`_build_request` / `_parse_reply`), the
  NTP-timestamp codec, the one-shot `_NtpClientProtocol`, and the
  registrar.
- `connectors/net/ssh_keyscan.py` — `net_ssh_keyscan` handler, its
  schemas, the key-type → `server_host_key_algs` map (`_KEY_TYPE_ALGOS`),
  the per-key flatten (`_key_entry`) and `known_hosts`-line builder
  (`_known_hosts_line`), and the registrar. Uses
  `asyncssh.get_server_host_key` (the house SSH transport) for a no-auth
  handshake per requested key type.
- `connectors/net/fingerprint.py` — `net_fingerprint` handler, its
  schemas, the four checks (`_check_tls`, `_check_http`,
  `_check_vsphere_about`, `_check_ssh`) and the registrar.
  `connectors/net/fingerprint_rules.py` — the rules, the "about" and
  title parsers, and `classify`.
- `connectors/net/icmp.py` — the `net_ping` / `net_trace` /
  `net_path_mtu` handlers, their schemas, the low-level errqueue / ICMP
  primitives (`_checksum`, `_build_echo_request`, `_parse_extended_err`,
  `_drain_icmp_error`), the pinned Linux ABI constants, and the shared
  registrar (`register_net_icmp_operations` upserts all three).
- `connectors/net/allowlist.py` — `PROBE_ALLOWLIST_ENV`,
  `parse_probe_allowlist`, `assert_probe_allowed`,
  `ProbeNotAllowedError` (carries the caller's `host` for the
  dispatcher's `extras`), plus the #3498 per-tenant bound:
  `TENANT_PROBE_ALLOWLIST_ENV`, `parse_tenant_probe_allowlist`, and the
  `tenant_id` keyword on `assert_probe_allowed` (every handler passes
  `operator.tenant_id`; `_walk_redirects` / `_advance_or_halt` thread it
  through so the redirect re-gate is tenant-scoped too). The shared
  `_parse_tokens` parses one comma-separated scope for both the instance
  allowlist and each per-tenant entry.
- `operations/_errors.py` — `is_probe_refused` (the dispatcher's
  narrowing predicate, a deferred import so `operations` keeps no
  module-scope dependency on `connectors.net`) and
  `result_connector_probe_refused` (the structured error builder).

Dispatch path: `dispatch(connector_id="net-probe-1.x",
op_id="net.tcp_check", target=None, params=...)` → param-schema
validation → module-level handler (`connector_instance=None`) → redact →
audit (`raw_payload` = handler return, `op_class` = `read`). No broadcast
event is published. A
handler that raises `ProbeNotAllowedError` short-circuits into the
dispatcher's `connector_probe_refused` arm instead, which writes an error
audit row carrying the structured envelope in `payload.error`.

## Dependencies

- `net.tcp_check` and the allowlist: standard library only (`asyncio`,
  `socket`, `ipaddress`, `time`).
- `net.tls_inspect`: `pyOpenSSL` (full presented chain via
  `get_peer_cert_chain`) + `cryptography` (x509 parsing) — both Apache-2.0
  (Python License Check clean). `pyOpenSSL` was promoted to a runtime
  dependency and `cryptography` from a dev-only + transitive install to a
  declared runtime dependency (the handler imports `cryptography.x509`
  directly).
- `net.http_probe`: `httpx` (already a project dependency) for the HTTP
  request and its `network_stream` TLS extension, plus **`anyio`**
  (httpx's async backend, promoted from transitive to a declared direct
  dependency, #2771) — imported to `isinstance` the TLS-phase stream
  exceptions (`anyio.EndOfStream` / `anyio.BrokenResourceError`) when
  classifying a transport failure. No **new** package enters the resolved
  set (anyio was already installed via httpx).
- `net.dns_lookup`: **dnspython** (ISC-licensed, already present
  transitively via `email-validator` / `pymongo`; pinned direct in
  `backend/pyproject.toml` so the connector's requirement is explicit) —
  used via `dns.asyncresolver` / `dns.reversename` / `dns.rdatatype` /
  `dns.flags`.
- `net.ntp_check`: standard library only (`asyncio`, `socket`, `struct`,
  `time`) — the SNTP request/reply is a fixed 48-byte packet, so no
  runtime dependency is added.
- `net.ping` / `net.trace` / `net.path_mtu`: standard library only
  (`asyncio`, `socket`, `select`, `struct`, `errno`, `os`, `time`) — no
  new runtime dependency. The Linux socket ABI constants the stdlib does
  not surface are pinned as module-level integers.
- `net.fingerprint`: no new dependency. It uses `httpx` for the two
  HTTPS reads, `defusedxml` (already a dependency) for the vSphere
  answer, the `net.tls_inspect` handler for the certificate, and
  `asyncio` streams for the SSH banner.
- `net.ssh_keyscan`: **asyncssh** (already the backplane's SSH transport
  dependency, used by every SSH connector via `SshConnector`) — used via
  `asyncssh.get_server_host_key` for the no-auth handshake and the
  `SSHKey` export / fingerprint accessors. No new runtime dependency, and
  no second SSH library: paramiko (whose `Transport.get_remote_server_key`
  would do the same) is LGPL and outside the Apache-2.0 outbound
  dependency-license allow-list, whereas asyncssh is already vetted.

## Known issues / deferred

- `net.tls_inspect` **inspects, never verifies** — trust-store
  verification, OCSP/CRL/revocation, and client-cert / mTLS presentation
  are explicitly out of scope (#2407). `chain_complete` is a
  "did the server send a self-signed root" signal, not a trust decision.
- No port-scoped allowlist (v1 scopes hosts only).
- The #3498 per-tenant bound is a config knob
  (`MEHO_NETDIAG_PROBE_ALLOWLIST_TENANTS`), not a DB-backed tenant policy
  with runtime set/clear verbs — it mirrors the instance allowlist's and
  `agent_runs_disabled_tenants`' env-config model, so narrowing a tenant
  is a Helm value change (a redeploy), not a live API call. A populated
  per-tenant scope **replaces** (does not intersect) the instance
  allowlist for that tenant, so a per-tenant scope can in principle list
  a range the instance floor omits; the intended use is narrowing (or
  emptying) an untrusted tenant, and the scope is operator-authored
  deployment config. A DB tenant-policy + REST/CLI variant is a follow-up
  if runtime mutability without a redeploy is needed.
- A refusal is reported per-dispatch, not per-destination: `net.dns_lookup`
  gates both the queried `name` and a custom `resolver`, and the error's
  `extras.host` names whichever one was refused first, not the full set.
- Hostname allowlisting is verbatim; an operator who allowlists a CIDR
  cannot probe a hostname that merely resolves into it (list the name).
- Egress rate-limiting and raw-socket ops (D3) are deferred.
- The ICMP cohort is IPv4-only and Linux-only in v1. `net.ping` degrades
  to `available:false` where `net.ipv4.ping_group_range` excludes the
  pod's GID; a `CAP_NET_RAW` sidecar for ping-everywhere is the documented
  escalation path, not implemented (#2411). `net.path_mtu` reports the
  converged next-hop MTU from the kernel PMTU cache; a full per-hop MTU
  walk (tracepath's `+mtu` detail) is out of scope.
- `safety_level="safe"` (agent-auto-runnable) is the chosen posture; the
  reviewed alternative `"caution"` (operators auto-run, agents do not)
  is a one-line change if a security review prefers it.
- **Read-surface projection (#2496):** because `net.*` registers
  module-level `source_kind='typed'` ops with **no** backing connector
  class, `resolve_authoring_kind`'s resolver replay misses. It keys on
  the row's own `source_kind` to recognize this class-less typed mold, so
  the connector listing and `meho_connector_review` report
  `net-probe-1.x` as `kind="typed"` / `dispatchable=true` rather than the
  `ingested-shim` dead end. A prior projection bug read the miss as
  non-dispatchable, so a live operator concluded the connector was dead
  (#2468 finding 3a).

## References

- Parent: Initiative #2405, Tasks #2406 (T1 `tcp_check`) + #2407 (T2
  `tls_inspect`) + #2408 (T3 `http_probe`) + #2409 (T4 `dns_lookup`) +
  #2410 (T5 `ntp_check`) + #2411 (T6 ICMP cohort
  `ping`/`trace`/`path_mtu`). Later sibling: #3556 (`ssh_keyscan`) — the
  governed host-key pin for #3467's fail-closed SSH host-key verification
  (the #3532 operator-helper ask). RFC 5905 (NTPv4) for the `ntp_check` packet
  and offset/delay math. Mold: secret broker
  (`docs/codebase/connectors-secret-broker.md`). SSRF sibling:
  `docs/codebase/target-ssrf-guard.md`. Broadcast taxonomy:
  `docs/codebase/broadcast.md`.
