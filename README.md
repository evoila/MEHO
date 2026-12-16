# MEHO

> Governance backplane for AI agents acting on infrastructure —
> policy-gated, audit-grade, MCP-native. Apache 2.0.

[![Release](https://img.shields.io/github/v/release/evoila/meho)](https://github.com/evoila/meho/releases)
[![CI](https://github.com/evoila/meho/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/evoila/meho/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![OSS](https://img.shields.io/badge/OSS-public%20from%20day%201-success.svg)](./CONTRIBUTING.md#public-from-day-1-deliberately)

**Status:** Released — see the release badge above for the current version.
The backplane image, Helm chart, and operator CLI are all shipped and cosign-signed.

**Documentation:** <https://evoila.github.io/meho/> — the published,
versioned docs site (install, client setup, task guides) and the primary
entry point for operators. It builds from `docs-site/`; the `docs/` tree
in this repo is separate, contributor-facing material.

**Download:** the VMware appliance and the Linux server install are in
[Download](#download) below.

## The problem

AI agents are getting good enough to *do* infrastructure work — roll a
credential, drain a node, restart a service — not just describe it. But
handing an agent a long-lived admin token and a shell is how you get an
un-auditable, over-privileged actor loose in production. The moment an
agent can act, you need the same controls you'd demand of any operator:
who is allowed to do what, with credentials that expire, against which
targets, with every action recorded and reviewable.

Today that control plane doesn't exist. Each team bolts ad-hoc wrappers
around an MCP server, or trusts the agent runtime to behave. MEHO is the
missing layer.

## What MEHO is

MEHO is the layer that turns **"any MCP client"** into **"any MCP client
*operating against real infrastructure under audit*."**

It sits between AI agents (Claude Code, Cursor, Cline, Continue, custom
MCP clients) and the infrastructure they operate against (Kubernetes,
vCenter / VCF, NSX, public cloud, network appliances, secrets stores).
Every operation passes through a single governed seam before it touches
anything real.

The agent runtime is *not* part of MEHO. **Bring your own agent** — MEHO
governs what it's allowed to do.

### What it guarantees

Every interaction through MEHO is:

- **Policy-gated** — operations are authorised against the caller's role
  and per-target grants before they execute.
- **Credential-federated** — the agent never holds a backend credential;
  a short-lived Keycloak OIDC token is exchanged with Vault for a
  just-in-time backend credential per operation.
- **Server-reduced** — results are reduced server-side, so the agent
  sees a compact, relevant view instead of raw firehose output.
- **Broadcast** — every action is published to a real-time activity feed
  other agents and humans can watch.
- **Audited** — every interaction lands as an immutable audit row in
  PostgreSQL, attributed to the calling principal.
- **Tenant-scoped & version-aware** — every context lookup is scoped to
  the caller's tenant and aware of resource versions.

## Why MEHO

A governance seam in front of an MCP server is reproducible. What makes
MEHO useful is the whole backplane behind that seam: policy, just-in-time
credentials, audit, broadcast, approvals, knowledge, memory, topology and
versioned connectors, all behind one narrow set of agent tools. The agent
never sees a vendor API. It picks a connector, lists operation groups,
searches operations and calls one. MEHO does the rest.

The public repository ships the backplane and the connectors for common
products under
[`backend/src/meho_backplane/connectors/`](./backend/src/meho_backplane/connectors/):
Kubernetes, Vault, Keycloak, Harbor, GitHub, Argo CD, Google Cloud, Azure,
Hetzner Robot, Proxmox, Linux and Windows over SSH, Active Directory,
DNS, SQL Server, PostgreSQL, MongoDB, RabbitMQ, Loki, Tempo, Prometheus,
pfSense, phpIPAM and more. Each one is a governed operation surface, not a
thin API wrapper: curated operation groups, risk levels, approval gates,
and results reduced to what an agent can use.

The connectors for the VMware and Broadcom estate (vSphere, NSX, VCF
Operations, VCF Automation, SDDC Manager, VCF Installer, Cloud Director,
HCX, Site Recovery Manager, vSphere Replication, Orchestrator, Aria
Automation Config, VMware Holodeck and the VCF Identity Broker), the
Fortinet connectors (FortiGate, FortiManager, FortiAnalyzer, FortiMail
and FortiSIEM) and the CrowdStrike Falcon connector are evoila's own.
They ship as a commercial enterprise pack: an overlay image built on
this public image, with these connectors installed as packages. The
full list is in the
[connector inventory](docs-site/reference/connectors.md#evoilas-enterprise-pack).
Contact evoila for the enterprise pack. The public image runs without it.

Anyone can add a connector the same way: write a connector package
against the connector kit and install it into your own build of MEHO
(see [Writing a connector package](#writing-a-connector-package)).

### How MEHO compares

| | MEHO | Teleport / StrongDM | Raw MCP gateway | `kubectl` / vendor console by hand |
| --- | --- | --- | --- | --- |
| **Built for AI agents acting on infra** | Yes — MCP-native, agent is the first-class caller | No — human-session access (SSH/DB/k8s) | Partial — transport only, no policy/audit semantics | No — human at a terminal |
| **One narrow agent surface over many vendors** | Yes — the same few tools for every connector; vendor detail stays in operation ids | No — one protocol at a time | No — the upstream MCP's own tool list, per vendor | Only what the operator knows + types |
| **Per-action policy gate + immutable audit** | Yes — every `tools/call` authorised + audited per principal | Session-level audit, not per-agent-action semantics | No — you build it | No structured audit by default |
| **Just-in-time backend credentials** | Yes — Keycloak→Vault token exchange, agent never holds a secret | Yes (its own broker) | No — you wire your own secret handling | No — long-lived admin creds |
| **Bring-your-own agent runtime** | Yes — governs any MCP client, runs no model | N/A | Yes | N/A |
| **Extensible with connector packages** | Yes — open connector kit; evoila's enterprise pack adds the VMware estate | No | N/A | N/A |

## See it work

The [`examples/r4-local-claude/`](./examples/r4-local-claude/) reference
pattern wires your local Claude Code to a MEHO backplane under your own
Keycloak identity. The full walkthrough is in
[`GUIDE.md`](./examples/r4-local-claude/GUIDE.md); the shape of one
audited round-trip is below.

**1. Point your MCP client at MEHO.** Drop this into your repo as
`.mcp.json` (full example, including the `mcp-remote` stdio variant, in
[`mcp.json.example`](./examples/r4-local-claude/mcp.json.example)).
This fixed token **ends after 5 minutes**. Every call then fails until
you make a new token and restart the client. For a login that renews
itself, run `mcp-remote` in login mode instead, as described on the
[Other MCP clients](./docs-site/clients/mcp-remote-shim.md#connect-with-a-login-that-renews-itself)
page:

```json
{
  "mcpServers": {
    "meho": {
      "type": "http",
      "url": "https://meho.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${MEHO_MCP_TOKEN}"
      }
    }
  }
}
```

The token comes from `meho login https://meho.example.com` (Keycloak
device-code flow: the CLI prints an address and a short code, and you
enter the code in a browser on any device) — the agent never sees a
backend credential.

**2. Ask the agent to do something.** In your Claude Code session:

> what's interesting on the MEHO backplane right now?

The session calls the `search_memory` tool over MCP. MEHO authorises the
call against your role, runs it, and reduces the result before the agent
ever sees it. A call that reaches a backend system, through
`call_operation`, runs under a just-in-time credential.

**3. The operation leaves an audit trail.** Every `tools/call` lands one
immutable audit row, attributed to *your* Keycloak `sub` — and emits a
broadcast event other watchers can see:

```bash
meho audit query --op-id search_memory --limit 1 --json \
  | jq '.rows[0] | {principal_sub, op_id, ts}'
# -> {"principal_sub": "<your-keycloak-sub>", "op_id": "search_memory", ...}
```

The same identity model, RBAC, and audit trail apply whether the caller
is your local Claude session or a 24/7 hosted triage agent — there are
no parallel auth boundaries to learn.

## Architecture

```mermaid
flowchart LR
    A["MCP clients<br/>(Claude Code · Cursor · Cline · custom)"]
    subgraph MEHO["MEHO backplane"]
        direction TB
        P["policy gate"]
        T["token exchange<br/>(Keycloak → Vault)"]
        R["server-side reduce"]
        AU["audit (Postgres)"]
        B["broadcast (Valkey)"]
    end
    I["Infrastructure<br/>(Kubernetes · vCenter/VCF · NSX · cloud · appliances · secrets)"]

    A -->|"MCP over OIDC"| MEHO
    P --> T --> R
    R --> AU
    R --> B
    MEHO -->|"governed operation"| I
```

MEHO ships as five operator-facing artefacts:

- **Backplane** — Python / FastAPI service that brokers MCP operations
  against infrastructure. Receives short-lived Keycloak-issued OIDC
  tokens, exchanges them with Vault for backend credentials, executes
  policy-gated operations, writes audit rows to PostgreSQL, and
  broadcasts activity to Valkey. Container image at
  `ghcr.io/evoila/meho`. Codebase walkthrough:
  [`docs/codebase/backend.md`](./docs/codebase/backend.md).
- **Helm chart** — `meho-chart` published as an OCI artefact at
  `ghcr.io/evoila/meho-chart`. Renders the Deployment, Service, Ingress,
  NetworkPolicy, pre-install migration Job, the bundled subcharts
  (PostgreSQL, Keycloak, OpenBao, the Valkey broadcast store and an
  optional Valkey result cache), and the typed `values.schema.json` contract that rejects
  misconfigured installs at `helm install` / `helm upgrade` /
  `helm template`. Chart walkthrough:
  [`docs/codebase/devops.md`](./docs/codebase/devops.md).
- **Operator CLI** — `meho` Go binary (cobra) with about 50 top-level
  commands spanning auth (`login`, `status`, `version`), the operation surface
  (`operation`, `connector`, `targets`, `audit`, `broadcast`,
  `retrieval`, `kb`, `runbook`, and `remember` / `recall` for memory),
  checks (`sensor`, `dashboard`), agents + scheduling (`agent`,
  `agent-principal`, `approvals`, `scheduler`), per-vendor connector
  aliases (`k8s`, `vault`, `harbor`, `keycloak`, `argocd`, `gcloud`,
  `bind9`, `pfsense`, and more; the `vmware` and `nsx` aliases need the
  enterprise pack on the server), and admin/migration
  tooling (`admin`, `migrate`). Released as multi-platform archives
  (`linux/macOS/Windows × amd64/arm64`) on every `v*` tag, each individually
  cosign-signed. Full command reference:
  [`docs/codebase/cli.md`](./docs/codebase/cli.md).
- **Claude Desktop bundle** — `meho-claude-desktop-X.Y.Z.mcpb`, attached
  to every release. It connects Claude Desktop to MEHO. Setup:
  [`docs-site/clients/claude-desktop.md`](./docs-site/clients/claude-desktop.md).
- **Linux server download** — `meho-linux-X.Y.Z-amd64.tar`, attached to
  every release. It installs MEHO on a plain Linux server. This install
  is available, in testing.
- **VMware appliance** — `meho-appliance-X.Y.Z.ova`, a ready-made VM for
  vCenter. The OVA is too big for a GitHub release, so it is in a public
  Google Cloud Storage bucket. Available, in testing. See
  [Download](#download).

The agent runtime (Claude Code, Cursor, …) lives outside the deploy
contract — operators bring their own MCP client.

## Who it's for / not for

**MEHO is for you if:**

- You run AI agents (hosted or local MCP clients) that need to *act* on
  real infrastructure, not just read about it.
- You need every agent action policy-gated, credential-federated, and
  audited — for compliance, blast-radius control, or plain peace of mind.
- You operate Kubernetes, network appliances, cloud, or (with the
  enterprise pack) VMware/VCF, and want one governed seam in front of
  all of them.
- You want to bring your own agent runtime and keep your audit trail in
  systems you control (Postgres, your own Keycloak + Vault).

**MEHO is probably not for you if:**

- You want an agent *runtime* — MEHO governs agents, it doesn't run the
  model. Bring your own MCP client.
- You only need read-only chat over infrastructure with no write path,
  no per-action authorisation, and no audit requirement.
- You're looking for a hosted SaaS — MEHO is self-hosted (you run
  it in your own network; the chart brings PostgreSQL, Keycloak and
  OpenBao, or connects to yours).

## Download

Two install forms come as a download. Both need no internet on the
machine you install. Check every file with its signed checksum file
before you install: the guides show how.

| Install form | For | Download |
|---|---|---|
| **Form 1: VMware appliance (OVA)** | VMware vSphere and VMware Cloud Foundation | Newest appliance, v0.50.1: [OVA](https://storage.googleapis.com/meho-appliance-releases/0.50.1/meho-appliance-0.50.1.ova) (about 3 GB) · [OS updates](https://storage.googleapis.com/meho-appliance-releases/0.50.1/meho-appliance-0.50.1-os-packages.tar) · [SHA256SUMS](https://storage.googleapis.com/meho-appliance-releases/0.50.1/SHA256SUMS) · [signature](https://storage.googleapis.com/meho-appliance-releases/0.50.1/SHA256SUMS.cosign.bundle) |
| **Form 2: Linux server** | Hyper-V, cloud VMs, physical servers, sites with no internet | `meho-linux-X.Y.Z-amd64.tar` with `SHA256SUMS-linux` and its signature, on [the newest release](https://github.com/evoila/meho/releases/latest) |

Both forms are available and in testing. Use them for tests and pilots,
and talk to evoila before you run them in production.

- Guides: [Form 1: the VMware appliance](https://evoila.github.io/meho/latest/install/form-1-vmware-appliance/)
  and [Form 2: the Linux server](https://evoila.github.io/meho/latest/install/form-2-linux-server/).
- The notes of each [release](https://github.com/evoila/meho/releases)
  list its download links. The appliance is built and tested after the
  release, so the form-1 links come some hours later, and a release can
  have no appliance yet.

## Deploy

### Try it on your laptop (kind, about 30 minutes)

Start here. Follow
[Try MEHO on your laptop](docs-site/install/try-on-laptop.md) (also on
the [docs site](https://evoila.github.io/meho/latest/install/try-on-laptop/)
from the next release). You need Docker, kind,
kubectl and Helm on macOS or Linux, and an authenticator app on your
phone for the first login. No DNS name and no server. The page
has every command: a kind cluster, the ingress controller ingress-nginx,
a name in your hosts file, the install with the chart's own PostgreSQL,
Keycloak and OpenBao, the first login and `meho status`. Its values file
is [`deploy/values-examples/values-kind.yaml`](deploy/values-examples/values-kind.yaml).

For a consolidated, production-shaped deployment & upgrade guide
(cold-install prerequisites, Helm-4 server-side-apply upgrade caveats, and
the Vault vs GSM credential-backend variants), see
[`docs/deploying.md`](docs/deploying.md).

### Existing Kubernetes (built-in PostgreSQL, Keycloak and OpenBao by default)

The supported deploy shape today: a Kubernetes cluster (1.28 or newer)
with an ingress controller. Since v0.45.0 the chart brings its own
PostgreSQL, Keycloak and OpenBao and connects MEHO to them. To use your
own, set `corePostgres.enabled`, `coreKeycloak.enabled` or
`coreVault.enabled` to `false` and fill the matching values. A Linux
server install and the VMware appliance are available, in testing: see
[Download](#download).

```bash
helm upgrade --install meho oci://ghcr.io/evoila/meho-chart \
  --version <chart-version> \
  --namespace meho --create-namespace \
  -f values.yaml \
  --wait --wait-for-jobs --timeout 20m
```

The first start takes up to 15 minutes, so give Helm 20 minutes. The
step-by-step page is
[Form 3: your Kubernetes](docs-site/install/form-3-your-kubernetes.md).

With the built-in parts, your own `values.yaml` needs only the values listed
under [Helm chart values reference](#helm-chart-values-reference).
To bring your own parts, see
[`deploy/values-examples/values-example-lab.yaml`](./deploy/values-examples/values-example-lab.yaml)
for the shape your own `values.yaml` should follow and
[`deploy/values-examples/README.md`](./deploy/values-examples/README.md)
for the **External Secrets Operator (ESO) sync patterns** the chart
expects. Then you also need: Vault address + role, Keycloak issuer +
audience, Postgres credentials Secret (synced from Vault by ESO).

### Verify image + chart + CLI signatures

Every operator-facing artefact is cosign keyless-signed under the
workflow that produced it. There is no public key to distribute —
verification compares the Fulcio-issued certificate's `subject` against
a regex anchored on the source workflow's path and tag ref. A maliciously
re-tagged fork cannot produce a bundle that satisfies it.

```bash
# Container image (signed by .github/workflows/image.yml on push)
cosign verify ghcr.io/evoila/meho:<tag> \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/image\.yml@refs/(heads/main|tags/v.+)$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'

# Helm chart (signed by .github/workflows/chart.yml on every chart push)
cosign verify ghcr.io/evoila/meho-chart:<version> \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/chart\.yml@refs/(heads/main|tags/v.+)$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'

# CLI release tarball (signed by .github/workflows/cli-release.yml on v* tags)
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/cli-release\.yml@refs/tags/v.+$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  --bundle meho_<version>_linux_amd64.tar.gz.cosign.bundle \
  meho_<version>_linux_amd64.tar.gz
```

That single block is the whole story for the common case. The full
recipes — CLI tarball install + the two-step `SHA256SUMS` trust chain,
plus chart and image specifics — live in
[`cli/README.md`](./cli/README.md#verify-signatures) (CLI) and
[`docs/codebase/devops.md`](./docs/codebase/devops.md) (chart + image).

## Container image

The backplane is published to GitHub Container Registry as a multi-arch
manifest (`linux/amd64` + `linux/arm64`):

```bash
# Pin to an immutable commit-sha tag (recommended for deploys):
docker pull ghcr.io/evoila/meho:sha-<40-char-git-sha>

# Latest tip of main (moving target — use for development only):
docker pull ghcr.io/evoila/meho:main

# Tagged release:
docker pull ghcr.io/evoila/meho:v<x.y.z>
```

**No `:latest` tag is ever published.** `:main` is a moving alias for
the latest main-branch build and is intended for **dev only** (the
`docker pull` recipe above). Operators deploying MEHO must pin to an
immutable `:sha-<...>` or `:v<x.y.z>` reference — `:main` is not a
deploy target. Every image is cosign-signed using the same keyless flow
described above.

## Helm chart values reference

The deploy contract lives at [`deploy/charts/meho/`](./deploy/charts/meho/).
The chart's default file,
[`deploy/charts/meho/values.yaml`](./deploy/charts/meho/values.yaml),
ships safe-by-default — every field the backplane cannot
start without is **blank** and the bundled
[`values.schema.json`](./deploy/charts/meho/values.schema.json) (JSON
Schema draft-07) rejects empty required values at `helm install` /
`helm upgrade` / `helm template` time with a clear path. Unknown keys at
any level fail with `additional properties '<name>' not allowed`.

Install with the command shown under [Existing Kubernetes](#existing-kubernetes-built-in-postgresql-keycloak-and-openbao-by-default)
above. **Required values** (must be set or the install stops):
`image.tag`, `ingress.host`, `coreKeycloak.hostname` and
`coreKeycloak.firstTenantId` with the built-in parts. With your own
parts, set instead `postgres.credentialsSecret`, `vault.address`,
`keycloak.issuer`, the three `config.*` mirrors, and the three
`networkPolicy.*CIDR` egress CIDRs (plus `image.tag`, `ingress.host`
and, while TLS is on, `ingress.tls.secretName`, the Secret that holds
the TLS certificate) — see the full
[operator-required and common-override tables](./docs/codebase/devops.md#full-values-reference)
in [`docs/codebase/devops.md`](./docs/codebase/devops.md), which also
covers the chart contract, probe semantics, NetworkPolicy posture,
install/upgrade flow, and verification commands.

## v0.2 upgrade prerequisites

The v0.2 backplane reads two new claims (`tenant_id` + `tenant_role`)
from every authenticated access token. v0.1 chassis-era tokens do not
carry those claims; operators upgrading from v0.1 to v0.2 must apply the
realm-side configuration that mints them, or every authenticated request
returns `401 missing_tenant_claim`.

The realm-side recipe (group attributes + User Attribute protocol
mappers, verification + troubleshooting) lives at
[`docs/cross-repo/keycloak-tenant-claims.md`](./docs/cross-repo/keycloak-tenant-claims.md).
Apply it against the realm whose issuer is configured as
`config.keycloakIssuerUrl` in the chart values (rendered into the
`KEYCLOAK_ISSUER_URL` env var on the backplane Deployment by
[`templates/configmap.yaml`](./deploy/charts/meho/templates/configmap.yaml))
**before** rolling the backplane image to a v0.2 tag.

## Documentation

Codebase walkthroughs:

- **Backend** — [`docs/codebase/backend.md`](./docs/codebase/backend.md)
- **CLI** — [`docs/codebase/cli.md`](./docs/codebase/cli.md)
- **Chart + deploy** — [`docs/codebase/devops.md`](./docs/codebase/devops.md)
- **Operator console — conventions** — [`docs/codebase/ui-conventions.md`](./docs/codebase/ui-conventions.md)
  (read before touching `/ui/*`; the chassis reference is [`docs/codebase/ui.md`](./docs/codebase/ui.md))

Architecture references live under
[`docs/architecture/`](./docs/architecture/) — topology, the operations
substrate, audit, MCP surface, and the connector catalog.

## Writing a connector package

A connector package adds a connector to MEHO from a repository of your own.
It imports MEHO only through the connector kit: one module, `meho_connector_kit`, with the names a package may use and its own version number.
Read [Write a connector package](https://evoila.github.io/meho/latest/extend/connector-kit/) ([source](./docs-site/extend/connector-kit.md)), and start from the template folder [`templates/connector-package/`](./templates/connector-package/).

## FAQ

**Do I need Vault + Keycloak to try it?**
No. The chart brings its own Keycloak and OpenBao (an open-source fork
of Vault). [Try it on your laptop](#try-it-on-your-laptop-kind-about-30-minutes)
uses them and ends with a working `meho login`.

**Is the agent runtime included?**
No — bring your own. MEHO governs what an agent is allowed to do; it does
not run the model. Point any MCP client (Claude Code, Cursor, Cline,
Continue, opencode, custom) at the backplane and operate under your own identity.

**Does MEHO replace Teleport / StrongDM?**
No. Those broker *human* sessions (SSH/DB/k8s). MEHO governs *agent*
actions per-call over MCP, through one narrow tool surface over many
vendors. See [How MEHO compares](#how-meho-compares).

**Where are the VMware connectors?**
In evoila's enterprise pack: an overlay image built on the public image
with the VMware, Fortinet and CrowdStrike connectors installed as
packages. The public repository
ships the backplane and the connectors for common products. See
[Why MEHO](#why-meho).

**Is there a hosted SaaS?**
No — MEHO is self-hosted. You run it in your own network; the chart
brings PostgreSQL, Keycloak and OpenBao, or connects to yours. Your
audit trail stays in systems you control.

## Community

Questions, ideas, and design discussion go to
[GitHub Discussions](https://github.com/evoila/meho/discussions). Bugs
and feature requests go to
[Issues](https://github.com/evoila/meho/issues). All participation is
governed by the [Code of Conduct](./CODE_OF_CONDUCT.md).

## Contributing

See [`CONTRIBUTING.md`](./CONTRIBUTING.md). Contributions require a
Developer Certificate of Origin sign-off (`git commit -s`) — there is
no CLA. Public from day 1: all MEHO code ships on `evoila/meho`, from
the first commit on.

## Security

Vulnerability reports: see [`SECURITY.md`](./SECURITY.md).

## Releasing

Maintainers: the release runbook (including one-time GHCR package
visibility setup) lives in [`docs/RELEASING.md`](./docs/RELEASING.md).

## Changelog

See [`CHANGELOG.md`](./CHANGELOG.md). Project-wide (image + chart + CLI
under one document) in [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
format. The top-level CHANGELOG is the authoritative source for the
narrative attached to every GitHub Release — the CLI release pipeline
extracts the matching section via `--release-notes` rather than
auto-generating from git log.

## License

[Apache License 2.0](./LICENSE). Inbound = outbound: every contribution
flows in under the same Apache 2.0 terms the project ships under, via
the Developer Certificate of Origin (DCO) sign-off on every commit
(`git commit -s`) — there is no separate CLA. See
[`CONTRIBUTING.md`](./CONTRIBUTING.md#developer-certificate-of-origin)
for the sign-off discipline.

## History

This repository was started on 2026-05-09 as a fresh start. The
earlier MEHO codebase is deprecated and kept for reference only.
