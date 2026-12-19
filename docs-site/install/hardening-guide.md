# Hardening guide for security teams

This page is for the security team that signs off a MEHO install. It
covers the five choices that decide how safe an install is:

1. which install form you run,
2. who can unseal (open) the password safe,
3. what agents may do on the first day,
4. which private networks MEHO may connect to,
5. how customers of a service provider stay apart.

Each section names the setting, its default, and the safe value, and
links to the page with the full steps. The [table at the
end](#every-setting-on-this-page) lists every setting on this page. A test
checks that each one is a real setting of this release.

MEHO is safe by default in most places. The steps below are the ones
where the default is not enough or where you must make a choice yourself.

## 1. Pick the install form

| | Form 1: VMware appliance | Form 2: Linux server | Form 3: your Kubernetes |
| --- | --- | --- | --- |
| Who keeps the operating system up to date | evoila, through MEHO releases | You | You (the cluster) |
| Firewall | Built in. Blocks traffic in, through and out of the machine. | Built in. Blocks traffic in. Traffic out is not filtered. | Your cluster. The chart ships a network rule (`networkPolicy.enabled`, on by default). |
| CIS hardening | Operating system and the built-in Kubernetes | The built-in Kubernetes | Your cluster |
| Where you change the settings | `sudo meho-host` | `sudo meho-host` | Your Helm values file |

- On forms 1 and 2, only ports 443 and 80 answer every address. SSH and
  ping answer only the admin network.
- On form 1, SSH takes only keys. On form 2, MEHO does not change how SSH
  logs in: turn off password logins on your Linux server yourself.
- On form 3, keep `networkPolicy.enabled: true`. Turn it off only when
  your cluster has a mesh rule that does the same.
- On form 3, deploy the image by its digest (`image.digest`) and check
  its signature before you install. See the
  [install trail, Step 3](index.md#step-3-install-the-chart).
- On form 3, set `config.forwardedAllowIps` to the address of your
  ingress controller only. Never the whole pod network, never `*`. Else
  any pod could fake the client address that MEHO logs. See
  [TLS and ingress](tls-ingress.md#reverse-proxy-trust-forwardedallowips).

Details: [Form 1](form-1-vmware-appliance.md#security),
[Form 2](form-2-linux-server.md#security),
[Form 3](form-3-your-kubernetes.md).

## 2. The password safe and its unseal key

MEHO keeps the passwords of the systems it manages in a password safe.
By default this is the built-in OpenBao (`coreVault.enabled: true`).
OpenBao locks itself ("seals") at every restart and needs its unseal
key to open again.

### Built-in OpenBao: pick who unseals it

| Mode | What happens after a restart | Good for |
| --- | --- | --- |
| **Self-unseal** (the default) | MEHO opens the safe by itself within seconds, with a copy of the key that it keeps next to the data. | Test installs, and installs where the disk and the namespace are well protected. |
| **Keyholder at boot** | The safe stays locked. MEHO waits until a person (a keyholder) types the key. | Production, when your security team does not want the key next to the data. |

In self-unseal mode, anyone who can read the namespace's Secrets, has
root on the machine, or copies the whole disk gets both the data and the
key. Keyholder mode removes that copy. The price: a person must unseal
the safe after every restart, and MEHO does nothing until then.

| Step | Forms 1 and 2 | Form 3 |
| --- | --- | --- |
| Switch to keyholder at boot | `sudo meho-host keyholder on` | Save the key, delete the Secret `<release>-core-vault-unseal`, restart OpenBao |
| Unseal after a restart | `sudo meho-host unseal` | `bao operator unseal` in the OpenBao pod |
| Switch back to self-unseal | `sudo meho-host keyholder off` | Create the Secret again, restart OpenBao |

To split the key among several people (for example any two of three),
switch to keyholder at boot first, then rotate the key with
`bao operator rotate-keys`. The full steps, and what to save before you
switch, are on [OpenBao unseal key: who keeps what](openbao-unseal-key.md).

Save the unseal key in your key store right after the install. Then
delete the one-time files with passwords and the key (see "Files with
secrets" for [Form 1](form-1-vmware-appliance.md#files-with-secrets) and
[Form 2](form-2-linux-server.md#files-with-secrets)).

### Your own Vault

You can use your own HashiCorp Vault instead (`coreVault.enabled: false`,
then `vault.address`, `config.vaultAddr` and `config.credentialBackend:
vault`). MEHO then holds no unseal key at all: your Vault team unseals
your Vault the way it always does, for example with a hardware key store
or a cloud key service.

Keep `VAULT_KV_TENANT_SCOPE_PREFIX` at its default
(`secret/tenants/{tenant_id}/`). It keeps each tenant's passwords in its
own folder, so one tenant can never read another's. Emptying it turns
that guard off. See
[Credential backends](credential-backends.md#vault).

## 3. Day one: agents may only read

Start with agents that can read and nothing more. Widen their rights step
by step later, when you trust what they do.

**An agent needs a grant for every call.** An agent with no matching
grant runs nothing, not even a read. This holds on every install, and no
setting turns it off. Releases 0.47 to 0.49 had a switch for it,
`AGENT_GRANT_REQUIRED`. Release 0.50 removed it. If your install
settings still set it, MEHO ignores it and logs a warning at start. Take
it out.

**Give each agent the smallest starting grant.** When you register an
agent, `--grants` picks its first grants:

```bash
# Read access to two named systems only.
meho agent-principal register report-reader \
  --grants read-targets --target cluster-a --target cluster-b
```

Use `read-targets` with the systems the agent needs, or `none`. Use
`read-everything` only when the agent must see every system of the
tenant, also systems added later. See
[Hosted agents](../guides/hosted-agents.md#starting-grants-pick-them-when-you-create-the-agent).

**Keep the outer limit at `safe`.** The install's policy file has an
outer limit for each kind of agent (`limits.personal_agent` and
`limits.service_agent`). Without a policy file, both are `safe`. Then:

| Risk level | What an agent's call does |
| --- | --- |
| `safe` (reads) | Runs at once. |
| `caution` | Waits until a person approves it. |
| `dangerous` | Waits until a person approves it. |
| `destructive` | Always waits until a person approves it. No setting changes that. |

So on day one, keep the default: import no install policy file that
raises the limits, and no tenant rule with `up_to` above `safe`. Check
what one call would do with `meho policy explain`. See
[The policy file](../guides/policy-file.md#the-outer-limit-for-agents).

**Keep the network checks closed.** The `net.*` checks (ping, port and
HTTP checks) are `safe`, so an agent can run them. While
`netdiag.probeAllowlist` is empty (the default), they reach nothing. Add
a range only when a check needs it.

**Never turn on test mode.** `config.yoloMode.enabled` must stay `false`
on any install that reaches real systems. Test mode lets one login
approve everything.

## 4. Narrow the private-address guard

MEHO refuses to connect to a private address: loopback, private ranges
such as `10.0.0.0/8`, link-local, and the cloud metadata address
`169.254.169.254`. This stops an attacker from pointing a target at
MEHO's own database or password safe and having MEHO send a password
there (a "server-side request forgery").

Most systems MEHO manages live on private addresses, so you name their
networks:

| Form | Setting |
| --- | --- |
| Forms 1 and 2 | `sudo meho-host target-networks 10.20.0.0/16,10.30.0.5:443` |
| Form 3 | `config.targetSsrfAllowlist` in the values file |

Rules for a narrow list:

- List only the management networks of the systems MEHO manages. Prefer
  small ranges and single addresses.
- An entry can end in a port (`10.30.0.5:443`). It then allows that
  system on that port only.
- Forms 1 and 2 take IPv4 ranges and addresses only. On form 3 an entry
  can also be a host name, with or without a port (`vc.example.com:443`).
- Never list `0.0.0.0/0`. Never list the pod or service networks of your
  cluster. On k3s, `10.0.0.0/8` holds both, so it is a bad value there.
- On form 3, put the pod and service networks in
  `config.targetSsrfProtectedRanges`. A host name on the list then can
  never lead MEHO to its own parts, even when its DNS record points there.
- Register targets by their full DNS name (`vc.example.com`), not a short
  name (`vc`). Inside the cluster a short name can point to a MEHO
  service.
- On form 3, the network rule must allow the traffic too
  (`networkPolicy.extraEgress`). A target needs both: the list says which
  addresses MEHO accepts, the network rule says what the pod may reach.

Details: [Form 2, the target networks](form-2-linux-server.md#the-target-networks),
[Form 3, private addresses](form-3-your-kubernetes.md#let-meho-accept-targets-on-private-addresses),
[Targets and secrets](../guides/targets-and-secrets.md).

## 5. Service providers: one install per customer

A service provider (MSP) that runs MEHO for several customers should give
**each customer its own install**, with one tenant in it.

MEHO can hold several tenants in one install. Each tenant has its own
logins, systems, passwords, policy and audit. But tenants in one install
still share some parts:

- the database, the password safe and the pods,
- the people who run the install (platform admins),
- the broadcast bus. A restart loses its unread messages for every tenant
  at once,
- the outer limits of the install's policy file.

Also, no service provider runs several customers in one install in
production yet. See
[Deployment shapes, multi-tenant MSP](../deployment-shapes.md#multi-tenant-msp-target-shape).

One install per customer gives each customer:

- its own password safe, with its own unseal key and its own keyholders,
- its own database, login realm and audit,
- its own network rule and its own private-address list,
- its own upgrade time.

Run each install in its own namespace (form 3) or on its own machine
(forms 1 and 2). Leave `coreKeycloak.tenants` empty, so the install has
one tenant.

### If you still put several customers in one install

- Keep `VAULT_KV_TENANT_SCOPE_PREFIX` at its default (see
  [section 2](#your-own-vault)).
- On your own Vault, give each tenant its own Vault login role with
  `VAULT_OIDC_ROLE_BY_TENANT`, and name the tenants that may use the
  shared role in `VAULT_OIDC_ROLE_TENANTS`.
- With gcloud targets, list each tenant's own Google service accounts in
  `GCLOUD_IMPERSONATION_BY_TENANT` (`<tenant-id>=<service-account>`). All
  tenants share MEHO's Google identity, so a target can act only as an
  account listed for its tenant. With the setting empty, every gcloud call
  is refused.
- Keep `config.kbSharedTenantIds` empty. Then no tenant can share
  knowledge entries with the others.
- Give each tenant its own network-check range with
  `netdiag.probeAllowlistTenants`. A tenant with an empty value
  (`<tenant-id>=`) can run no network check.
- Keep `config.mcpSessionStartLimitPerMinute` above zero. It limits the
  new agent sessions per tenant and minute, so one tenant cannot crowd
  out the others.

Settings with capital letters (for example `VAULT_OIDC_ROLE_BY_TENANT`)
are not chart keys. On form 3, set them with `extraEnv` in the values
file.

## Checklist

| Check | How |
| --- | --- |
| The unseal key is in your key store, and the one-time files are deleted | [Section 2](#2-the-password-safe-and-its-unseal-key) |
| In keyholder mode, a keyholder can unseal the safe | Restart OpenBao in a planned window. `/ready` says `vault: sealed` until a keyholder unseals it. |
| Each agent has the smallest grant it needs | `meho agent grant list` |
| Agents run only `safe` calls at once | `meho policy explain <connector-id> <op-id> --groups Operators --principal agent` |
| Test mode is off | `config.yoloMode.enabled: false` |
| The private-address list names only your management networks | `config.targetSsrfAllowlist`, or `meho-host target-networks` |
| The network checks reach only what they need | `netdiag.probeAllowlist` |
| Form 3: the network rule is on, and only your ingress is trusted | `networkPolicy.enabled`, `config.forwardedAllowIps` |
| Form 3: the image is pinned and its signature checked | `image.digest` |
| Each customer has its own install | [Section 5](#5-service-providers-one-install-per-customer) |

## Every setting on this page

| Setting | Where | Default | Safe value |
| --- | --- | --- | --- |
| `networkPolicy.enabled` | Chart | `true` | `true` |
| `networkPolicy.extraEgress` | Chart | empty | Only the networks MEHO must reach |
| `image.digest` | Chart | empty | The signed digest of the release |
| `config.forwardedAllowIps` | Chart | `127.0.0.1` | The address of your ingress controller |
| `coreVault.enabled` | Chart | `true` | `true`, or `false` with your own Vault |
| `vault.address` | Chart | empty | Your Vault, when `coreVault.enabled` is `false` |
| `config.vaultAddr` | Chart | empty | The same address as `vault.address` |
| `config.credentialBackend` | Chart | `vault` | `vault` |
| `VAULT_KV_TENANT_SCOPE_PREFIX` | `extraEnv` | `secret/tenants/{tenant_id}/` | The default |
| `VAULT_OIDC_ROLE_BY_TENANT` | `extraEnv` | empty | One role per tenant, on a shared install |
| `VAULT_OIDC_ROLE_TENANTS` | `extraEnv` | empty | The tenants that may use the shared role |
| `GCLOUD_IMPERSONATION_BY_TENANT` | `extraEnv` | empty (no gcloud call) | Each tenant's own Google service accounts |
| `config.yoloMode.enabled` | Chart | `false` | `false` |
| `netdiag.probeAllowlist` | Chart | empty (reaches nothing) | Only the ranges the checks need |
| `netdiag.probeAllowlistTenants` | Chart | empty | One range per tenant, on a shared install |
| `config.targetSsrfAllowlist` | Chart | empty (no private address) | Only your management networks |
| `config.targetSsrfProtectedRanges` | Chart | empty | The pod and service networks of the cluster |
| `coreKeycloak.tenants` | Chart | empty | Empty: one tenant per install |
| `config.kbSharedTenantIds` | Chart | empty | Empty |
| `config.mcpSessionStartLimitPerMinute` | Chart | `60` | Above zero |
| `AGENT_GRANT_REQUIRED` | Removed in 0.50 | none | Take it out of your settings |
