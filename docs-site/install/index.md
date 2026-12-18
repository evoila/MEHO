# The install trail

This page takes you from a bare Kubernetes cluster to a running MEHO
backplane and a successful `meho login`.

!!! note "Which page to read"

    The normal way is [form 3, your Kubernetes](form-3-your-kubernetes.md).
    [Part A — Standard install](#part-a-standard-install) of this page is
    the same install with more detail.

    Read [Part B — Bring your own parts](#part-b-bring-your-own-parts-expert-path)
    only if you want to use your own PostgreSQL, Keycloak, Vault or Google
    Secret Manager instead of the built-in ones.

The Helm chart brings its own PostgreSQL (the database, with pgvector),
Keycloak (the login server) and OpenBao (the password safe, an
open-source fork of Vault). This is the default since v0.45.0. The
chart connects MEHO to these parts by itself, and MEHO manages them.
This is the normal way to run MEHO.

!!! tip "Not sure this is the right way for you?"

    [Ways to install MEHO](ways-to-install.md) lists every way to
    install MEHO and helps you pick one.

## Part A — Standard install

One `helm install` installs MEHO, PostgreSQL, Keycloak and OpenBao, and
connects them. MEHO manages these parts. The chart makes every password
and key itself and keeps them in Kubernetes Secrets. The values file
needs only the hostname and an id for your first tenant.

**Company login.** People can log in with their company account:
Active Directory or LDAP, Microsoft Entra ID, authentik, or your own
Keycloak. All four connect *in front of* MEHO's Keycloak. MEHO still
trusts only its own Keycloak. Keycloak works as a broker: it sends
people on to the company login, then writes the MEHO token. See
[Company login with authentik](company-login-authentik.md) for how the
broker works, and [Company login](login/index.md) for each of the four
systems.

### What you need

| You bring | Requirements |
|---|---|
| **Kubernetes cluster** | Kubernetes 1.28 or newer, with an ingress controller (the examples use ingress-nginx) and a default storage class (the built-in parts keep their data on disks the cluster makes). [Helm](https://helm.sh/) 3.8 or newer on your workstation, so it can install from an OCI registry. The chart is tested with Helm 3.16.4. Helm 4 recommended — the [upgrades](upgrades.md) page's server-side-apply guidance assumes it. |
| **A DNS name + TLS story** | A hostname for the backplane (e.g. `meho.example.com`) and a certificate for it — public CA or internal CA both work; [TLS and ingress](tls-ingress.md) covers the differences. With the built-in parts, the chart can also make a self-signed certificate for you. |
| **A second platform admin** | Plan for a second platform admin. One platform admin is enough: as a platform admin you approve your own changes of rights, also in MEHO's own login realm. A second platform admin is good practice, in case the first one loses access, and for the one change only another person approves: a new password for your own login. MEHO refuses some changes in its own login realm completely. The approvals guide lists them. See [who approves a change of rights](../guides/approvals-and-break-glass.md#changes-of-rights-need-another-admin). |

Everything else — the activity-feed store (Valkey), database
migrations, the operations catalog — ships inside the Helm release.

With the default values, the whole release asks for 0.77 CPU and 2.2 GiB
of memory, may use up to 4.2 CPU and 5.1 GiB, and needs 20 GiB of disk.
Bigger estates need more. The web console is made for Chrome 111,
Safari 16.4 and Firefox 128 or newer. Details are in
[Install on your Kubernetes](form-3-your-kubernetes.md).

### Step 1 — Decide ingress, TLS, and trust

The backplane serves one hostname (set as `ingress.host`), and that
hostname does double duty: the chart **derives the MCP audience** —
the identifier every agent token must be issued for — from it. Getting
TLS trust right matters in three distinct places (the browser, the
backplane's own outbound connections, and your workstation).

**Read [TLS and ingress](tls-ingress.md)** — especially if you use
certificates from an internal CA (this also covers your own Keycloak,
Vault or PostgreSQL from Part B). If everything in your environment uses publicly-trusted
certificates, the defaults in Step 2 are all you need.

### Step 2 — Write your values file

Create `values.yaml`. The chart ships a typed schema: every field the
backplane cannot start without is blank by default and **rejected at
install time** with the exact failing field path — so a misconfigured
release fails at `helm install`, not as a crash-looping Pod at 2 a.m.

```yaml
image:
  # Pin an immutable tag: v<x.y.z> for a release (see
  # https://github.com/evoila/meho/releases), or sha-<git-sha> from CI.
  # :latest is never published; :main is a dev-only moving alias.
  tag: "<REPLACE: a release tag>"

ingress:
  enabled: true
  className: nginx
  host: meho.example.com          # drives the MCP audience — see Step 1
  tls:
    enabled: true
    # Empty: the install makes a self-signed certificate in the Secret
    # meho-core-tls. Or name your own TLS Secret here.
    secretName: ""

coreKeycloak:
  hostname: meho.example.com      # the same value as ingress.host
  # A UUID you pick once for your first tenant, and keep.
  # For example, make one with: uuidgen | tr 'A-Z' 'a-z'
  firstTenantId: "<REPLACE: a new UUID>"
```

That is all. Leave `postgres.credentialsSecret`, `vault.address`,
`config.vaultAddr`, `config.keycloakIssuerUrl` and `keycloak.issuer`
empty: the chart sets them. If you set them, Helm stops with an error
that names the key. The NetworkPolicy is on by default, and it reaches
the built-in parts without any address ranges from you.

#### Let MEHO reach the systems it manages

With `networkPolicy.enabled: true`, MEHO can only connect to PostgreSQL,
Vault and Keycloak (the built-in parts, or the three CIDRs of
[your own parts](#values-file-for-your-own-parts)), its
own stores, and DNS.
Everything else is blocked: vCenter, NSX, ESXi, SSH and WinRM hosts, and
the AI service. MEHO still reports ready, because its readiness check only
tests its own parts. So list those networks in `networkPolicy.extraEgress`.
Each item is a normal Kubernetes egress rule, and the chart adds it as
written.

Open only the networks and ports MEHO needs. Each rule you add lets MEHO
send traffic there.

```yaml
networkPolicy:
  extraEgress:
    # The systems MEHO manages. Replace the range with yours, and list
    # only the ports your connectors use.
    - to:
        - ipBlock:
            cidr: 192.0.2.0/24
      ports:
        - port: 443     # vCenter, NSX
          protocol: TCP
        - port: 22      # SSH
          protocol: TCP
        - port: 5985    # WinRM (HTTP)
          protocol: TCP
        - port: 5986    # WinRM (HTTPS)
          protocol: TCP
    # The AI service and other public APIs, on 443 only.
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
      ports:
        - port: 443
          protocol: TCP
```

!!! warning "The second rule is wide"

    This rule lets MEHO reach every public address on port 443. When you
    can, use your AI provider's address range or your outgoing proxy
    instead.

Every rule needs a `to` list. The chart refuses a rule without one,
because Kubernetes reads a rule with no `to` as "every destination". The
chart also refuses keys it does not know, so a typo such as `port:` for
`ports:` cannot remove the port limit.

#### Push services for approval notifications

Only when you turn on approval notifications (`webPush.enabled: true`,
off by default): MEHO sends each notification to the push service of the
browser maker of the person's phone or laptop. So MEHO needs outbound
HTTPS (TCP 443) to these hosts:

| Browser maker | Host | Used by |
|---|---|---|
| Apple | `*.push.apple.com` | Safari on iPhone, iPad and Mac |
| Google | `fcm.googleapis.com` | Chrome on Android, Mac and Windows |
| Microsoft | `*.notify.windows.com` | Edge on Windows |
| Mozilla | `updates.push.services.mozilla.com` | Firefox |

MEHO sends to no other host: it refuses a browser whose push address is
not on this list. The browser makers do not publish fixed address ranges
for these hosts. So allow the host names in your firewall or outgoing
proxy. MEHO uses the `HTTPS_PROXY` and `NO_PROXY` variables of its
container for these sends. In the Kubernetes network rules, the second
rule of the example above (public addresses on port 443) covers them.

What a notification carries, and what leaves your network:
[MEHO on your phone and laptop](../guides/phone-and-laptop.md#what-leaves-your-network).

### Step 3 — Install the chart

First choose the temporary password of the first Admin login, `admin`,
so you never have to read it back from the cluster. Use at least 16
characters, with no space at the start or the end. The prompt does not
show what you type:

```bash
kubectl get namespace meho >/dev/null 2>&1 || kubectl create namespace meho
printf 'Temporary password of admin (16 or more characters): '; IFS= read -rs ADMIN_PASSWORD; echo
printf '%s' "$ADMIN_PASSWORD" \
  | kubectl -n meho create secret generic meho-core-first-login \
      --from-literal=admin_username=admin --from-file=admin_password=/dev/stdin
unset ADMIN_PASSWORD
kubectl -n meho label secret meho-core-first-login meho.evoila.com/managed-by=core-bootstrap
```

The install keeps this Secret. At the first sign-in, the login system
asks for a new password and an authenticator code. If the password is
too short or has a space at an end, the install stops and says so. Then
delete the Secret, run this block again, and install again. If you skip
this block, the install makes a random password in the same Secret
(Step 5 says how to copy it).

The chart is published as an OCI artefact. Install:

```bash
helm upgrade --install meho oci://ghcr.io/evoila/meho-chart \
  --version <chart-version> \
  --namespace meho --create-namespace \
  -f values.yaml \
  --wait --wait-for-jobs --timeout 20m
```

The first start takes up to 15 minutes. Helm waits only 5 minutes by
default, so the command gives it 20.

Put the chart version in place of `<chart-version>`, for example `1.2.3`
(the release tag without the `v`). Find the newest with
`helm show chart oci://ghcr.io/evoila/meho-chart`. Always give the
version: without it, Helm uses the newest published chart.

!!! tip "Baseline: deploy by digest and verify the signature"

    Beyond pinning an immutable `image.tag`, the production baseline is to
    **deploy by digest and verify the signature before rollout**. Set
    `image.digest` (`sha256:…`) so the Deployment (and the byte-identical
    migration Job) render `repository@digest` — the exact, content-addressed
    digest the image pipeline scanned, promoted, and cosign-signed; a digest
    can never be re-pointed the way a tag can. `cosign verify` that digest
    against the keyless workflow identity before `helm upgrade`:

    ```bash
    DIGEST=sha256:<the digest you are pinning>
    cosign verify "ghcr.io/evoila/meho@${DIGEST}" \
      --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/image\.yml@.*$' \
      --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
    ```

    Ideally the same check is enforced at admission (a Sigstore
    policy-controller / Kyverno image-verification rule). The full
    verification recipes — image, chart, and CLI — are in the
    [repository README](https://github.com/evoila/meho#verify-image--chart--cli-signatures).

What happens, in order:

1. A setup Job makes every password and key once and keeps them in
   Secrets named `meho-core-*`. Every upgrade keeps them.
2. PostgreSQL, Keycloak and OpenBao start. Keycloak loads the realm
   `meho`. A second Job sets up OpenBao, and a third one makes the two
   first users in Keycloak.
3. MEHO runs its database migrations, then starts.

The **first start takes up to 15 minutes**. On an empty database, MEHO first registers the full operations catalog and builds
the search data for every operation, **before** the app starts
listening. The chart's startup probe allows 15 minutes for this, so a
Pod that is `Running` but not `Ready` for several minutes on the first
start is normal. Later starts take about 20 seconds.

The install notes (`helm status meho -n meho`) also print OpenBao's
unseal key Secret, `meho-core-vault-unseal`. Copy the key to your own
key store now; see
[OpenBao unseal key](openbao-unseal-key.md).

### Step 4 — Verify the backplane

```bash
# Rollout completes inside the startup budget.
kubectl -n meho rollout status deploy/meho --timeout=960s

# The runtime image is python:3.14-slim — it ships neither curl nor
# wget — so reach the Pod with a port-forward instead of `kubectl exec`.
kubectl -n meho port-forward deploy/meho 8000:8000 >/dev/null 2>&1 &
PF=$!

# kubectl binds the local port only after it has dialled the API server,
# so wait for the forward rather than racing it. Any HTTP answer counts,
# including the 503 that /ready returns while dependencies are still red.
for _ in $(seq 30); do
  curl -s -o /dev/null http://localhost:8000/healthz && break
  sleep 1
done

# Liveness endpoint answers.
curl -fsS http://localhost:8000/healthz

# Readiness includes live checks against Postgres, Keycloak, and the
# credential backend — all must be green. It answers 503 until they are,
# so read the body rather than failing on the status code.
curl -sS http://localhost:8000/ready | jq .

kill "$PF"

# From outside the cluster, through the Ingress:
curl -fsS https://meho.example.com/healthz
curl -fsS https://meho.example.com/api/v1/auth-config
# → {"keycloak_issuer": "...", "audience": "meho-backplane", "cli_client_id": "meho-cli",
#    "cli_approve_client_id": "meho-cli-approve"}
```

If `/healthz` is green but `/ready` returns 503 with its `keycloak`
check reading `jwks_fetch_failed: ConnectError` (or the credential
backend's check reading `unreachable: SSLError`), the backplane
does not trust the certificate that dependency presented — go back to
[TLS and ingress](tls-ingress.md#the-backplanes-own-trust-internal-ca-bundle).

### Step 5 — Install the CLI and log in

Download the `meho` CLI for your platform from the
[releases page](https://github.com/evoila/meho/releases) — a static
binary in a tarball, with checksums and signatures:

```bash
TAG=<the release tag matching your backplane, e.g. v0.25.0>
TARBALL=meho_${TAG#v}_linux_amd64.tar.gz   # or darwin_arm64, etc.
curl -LO https://github.com/evoila/meho/releases/download/${TAG}/${TARBALL}
curl -LO https://github.com/evoila/meho/releases/download/${TAG}/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
tar xzf ${TARBALL}
sudo install -m 0755 meho /usr/local/bin/meho
```

(Signature verification with cosign, and the full client-side setup
story including MCP clients, live in
[Connect clients](../clients/index.md).)

If your deployment's certificate chain comes from an internal CA,
install that CA into your workstation's **OS trust store** first — the
CLI verifies TLS against it, and on macOS it ignores the
`SSL_CERT_FILE` environment variable entirely. Details:
[TLS and ingress](tls-ingress.md#your-workstation-os-trust-store).
If the install made the self-signed certificate (an empty
`ingress.tls.secretName`), its CA is in the ConfigMap `meho-core-ca`,
key `ca.crt`. A CA certificate is not secret, so you need no right to
read Secrets:

```bash
kubectl -n meho get configmap meho-core-ca -o jsonpath='{.data.ca\.crt}' > meho-ca.crt
```

**Finish the first sign-in in a browser first.** Do this before you
run `meho login`. At the first sign-in, the login system (Keycloak) asks
the first admin for four more steps. They can take longer than the code
of `meho login` is valid (10 minutes).

Have this ready:

- **A one-time code app** on your phone, for example FreeOTP, Google
  Authenticator or Microsoft Authenticator.
- **The admin's login.** The install made one Admin login, `admin`
  (in `MEHO-Admins` and `MEHO-Platform-Admins`), with the temporary
  password you set in Step 3.
- **An email address, a first name and a last name** for the admin.
- **A safe place** for a new password and for twelve recovery codes,
  for example your own key store.

Only if you skipped the password block of Step 3: the install made a
random password in the Secret `meho-core-first-login`. Read the admin's
user name, and copy the password to the clipboard so it does not show on
screen:

```bash
kubectl -n meho get secret meho-core-first-login \
  -o jsonpath='{.data.admin_username}' | base64 -d; echo
# macOS
kubectl -n meho get secret meho-core-first-login \
  -o jsonpath='{.data.admin_password}' | base64 -d | pbcopy
# Linux with X11: ... | base64 -d | xclip -selection clipboard
# Linux with Wayland: ... | base64 -d | wl-copy
```

Do not run the password command without the last pipe.

Then:

1. Open the web console, `https://meho.example.com/ui/`, in a browser.
   If you left the web console off, open the account page of the login
   system instead: `https://meho.example.com/auth/realms/meho/account`.
   It asks for the same steps. Open the page only when the browser
   trusts the certificate of the install. For the self-signed
   certificate, add `meho-ca.crt` from above to the trust store of your
   system, as the documentation of your system says. If the browser
   shows a certificate warning, stop. Do not type the password.
2. Sign in with the user name and the temporary password.
3. **Set up the one-time code app.** Scan the QR code with the app and
   type the code that the app shows.
4. **Set a new password.** Keep it in your own key store.
5. **Fill in the profile:** email, first name and last name.
6. **Save the recovery codes.** Keycloak shows twelve recovery codes
   once. Save them in your safe place. Each works one time, instead of
   the code from the app.

Keycloak shows these pages in the order of its required actions
(in the Keycloak admin console: **Authentication**, then **Required
actions**). MEHO does not change that order. If someone changed it
there, the same pages come in another order.

The first sign-in is done, and the temporary password no longer works.
Clear the clipboard.

Then log in with the CLI. With that self-signed certificate, name the CA
with `--ca-file`; later commands against this backplane keep trusting it:

```bash
meho login https://meho.example.com --ca-file meho-ca.crt
```

With a certificate your workstation already trusts, leave `--ca-file`
out.

This runs the OAuth device-code flow. The CLI prints an address and a
short code. Open the address on any device with a browser, enter the
code, and sign in with the admin's user name, the new password and a
code from the app. No browser opens on the machine where the CLI runs,
and nothing comes back to it. The CLI then stores the resulting token in
your OS keyring. The code of the CLI is valid for 10 minutes. If it runs
out, run the whole command again, with the address:

```bash
meho login https://meho.example.com --ca-file meho-ca.crt
```

With a certificate your workstation already trusts, leave `--ca-file`
out here too.

Prove the whole chain end to end:

```bash
meho status
```

`meho status` calls `/api/v1/health` with the stored bearer token, so a
clean result proves the whole chain — CLI, token, ingress, backplane.

If login fails, the symptom almost always maps to a known
misconfiguration in the realm —
[Keycloak realm setup § If login fails](keycloak-realm.md#if-login-fails)
has the symptom-to-fix table.

**You now have a running, governed backplane and an authenticated
operator.**

## Part B — Bring your own parts (expert path)

Read this part only if you want to use a PostgreSQL, Keycloak or secret
store (HashiCorp Vault or Google Secret Manager) that you already run,
instead of the built-in one. This is not the normal way.

**How to use this part.** Do the steps for each part you bring, before
you install. Then follow [Part A](#part-a-standard-install) from Step 1.
In Part A, Step 2, use the
[values file for your own parts](#values-file-for-your-own-parts)
instead of the standard one.

### Which parts you can bring

- **Your own secret store.** Set `coreVault.enabled: false`. It works
  with the built-in PostgreSQL and Keycloak.
- **Your own PostgreSQL.** Set `corePostgres.enabled: false`. You can
  keep MEHO's Keycloak: it then needs its own database and login role
  on your PostgreSQL. See
  [Your own PostgreSQL with the built-in Keycloak](#your-own-postgresql-with-the-built-in-keycloak).
  The built-in OpenBao needs the built-in Keycloak. If you bring your
  own Keycloak (expert path, below), also bring your own secret store:
  set `coreKeycloak.enabled` and `coreVault.enabled` to `false`.

### What you need for your own parts

| You bring | Requirements |
|---|---|
| **PostgreSQL** | A reachable PostgreSQL server with the [pgvector](https://github.com/pgvector/pgvector) extension *available* (installed as a server package). See [Your own PostgreSQL](#your-own-postgresql). |
| **Keycloak** | A [Keycloak](https://www.keycloak.org/) where you have realm admin rights, to make MEHO's realm, clients and groups. See [Your own Keycloak](#your-own-keycloak). |
| **Credential backend** | HashiCorp Vault **or** access to Google Secret Manager. See [Your own Vault or Google Secret Manager](#your-own-vault-or-google-secret-manager). |

### The approval hand-off key

MEHO needs a key for a credential write that waits for approval, for
example `meho vault kv put`. The key is
`APPROVAL_HANDOFF_ENCRYPTION_KEY`. MEHO uses it to keep the value safe
while the write waits for a person to approve it. With no key, MEHO
refuses such a write at once.

- **A built-in part is on (the default install):** the install makes the
  key in the Secret `<release>-core-approval-handoff`. You have nothing
  to do.
- **No built-in part is on:** make the key yourself.

    1. Make a Fernet key:

        ```bash
        python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
        ```

    2. Store it in a Kubernetes Secret in the namespace of the release.
       The key name in the Secret is `approval_handoff_encryption_key`.
    3. Set `approvalHandoff.enabled: true` and
       `approvalHandoff.secretName: <your Secret>` in your values file.
       Then install or upgrade.

To check the state, read `features.approval_custody` on `GET /ready`.
With the metrics token on (`metricsAuth.enabled: true`, the default),
`/ready` shows the `features` block only to a caller that sends the
token as a bearer token. The chart keeps the token in the Secret
`<release>-metrics-auth`, under the key `token`. This command reads the
token and gives the header to curl on standard input (`-H @-`, curl
7.55.0 or newer), so the token is on no command line and in no shell
history:

```bash
kubectl -n <namespace> get secret <release>-metrics-auth -o jsonpath='{.data.token}' \
  | base64 -d | sed 's/^/Authorization: Bearer /' \
  | curl -s -H @- https://<your-backplane>/ready | jq .features.approval_custody
```

With `metricsAuth.enabled: false`, `/ready` shows the block to every
caller: `curl -s https://<your-backplane>/ready | jq .features.approval_custody`.
With your own Secret in `metricsAuth.existingSecret`, put that Secret's
name in the command, and the key in `metricsAuth.secretKey` in place of
`token`. When that key holds a dot (for example `metrics.token`), write each
dot as `\.` in the `jsonpath`: `{.data.metrics\.token}`. Without the `\`,
kubectl reads nothing.

### Your own PostgreSQL

Set `corePostgres.enabled: false`. Do both steps below. The built-in
PostgreSQL does them itself.

#### Pre-create the pgvector extension

MEHO's semantic search runs on pgvector, and the chart's pre-install
migration Job executes `CREATE EXTENSION IF NOT EXISTS vector` on
first boot. In stock PostgreSQL, `CREATE EXTENSION` requires a
**superuser** — and the database role you give MEHO should *not* be
one. So a cold install against a least-privilege role fails with:

```text
permission denied to create extension "vector"
HINT:  Must be superuser to create this extension.
```

The fix is a one-time, idempotent command run **as a superuser**
against MEHO's database, before the first install:

```bash
psql -d meho -c "CREATE EXTENSION IF NOT EXISTS vector;"
```

On [CloudNativePG](https://cloudnative-pg.io/), exec into the primary
Pod (its `postgres` container runs as the bootstrap superuser):

```bash
kubectl exec <cluster>-1 -n <namespace> -c postgres -- \
  psql -d meho -c "CREATE EXTENSION IF NOT EXISTS vector;"
```

or declare it at cluster-bootstrap time so it survives re-provisioning:

```yaml
spec:
  bootstrap:
    initdb:
      # postInitApplicationSQL, not postInitSQL: the latter runs against
      # the `postgres` database, so the extension would land in the wrong
      # one. This runs inside the application database MEHO uses.
      postInitApplicationSQL:
        - "CREATE EXTENSION IF NOT EXISTS vector;"
```

If the extension is already present (many managed PostgreSQL services
pre-enable it, and some run migrations as a privileged role), this
step is a no-op — run it anyway; it is safe.

!!! note "Why doesn't the chart automate this?"

    Deliberately. Automating it would require shipping a superuser
    credential to the migration Job, which is a worse trade than a
    one-time operator command. The full rationale is recorded in
    [`docs/decisions/pgvector-superuser-prerequisite.md`](https://github.com/evoila/meho/blob/main/docs/decisions/pgvector-superuser-prerequisite.md).

Verify:

```bash
psql -d meho -c "SELECT extname FROM pg_extension WHERE extname='vector';"
```

#### Provision the database credentials Secret

The chart never embeds credentials in values. It references a
Kubernetes Secret **by name**; the Secret must hold the full database
DSN at the key `url`, using the **async** driver prefix:

```bash
kubectl create namespace meho
```

Then make the Secret. The password you type is not shown:

```bash
{
  printf 'Database password: '; IFS= read -rs DB_PASSWORD; echo
  if [ -n "$DB_PASSWORD" ]; then
    printf 'postgresql+asyncpg://<user>:%s@<host>:5432/meho' "$DB_PASSWORD" \
      | kubectl create secret generic meho-postgres -n meho --from-file=url=/dev/stdin
  else
    echo 'No password was typed. Nothing was made.'
  fi
  unset DB_PASSWORD
}
```

`read` and `printf` are built into bash and zsh. They start no program,
so the password is in no process list and in no shell history. The same
idea holds for every secret in this guide: it comes from a file or from
standard input, never from an argument of a command.

Each such block is one command in braces (`{` to `}`). Paste the whole
block, then type the value. An empty value makes nothing.

Three things bite here if missed:

- The prefix must be `postgresql+asyncpg://`. A bare `postgresql://`
  DSN selects the synchronous driver and fails at connect time.
- The DSN is a URI, so reserved characters in the user or password
  (`@ : / ? # [ ] %` and friends) must be **percent-encoded**. Shell
  quoting protects them from the shell, not from the URI parser; an
  unencoded `@` in a password silently truncates the host.
- The key must be `url` — the Deployment reads `DATABASE_URL` from
  exactly that key.

In production you will usually not `kubectl create` this by hand:
the recommended pattern is syncing it from your secret store with
[External Secrets Operator](https://external-secrets.io/). The
manifests and the chart's optional ESO integration are documented in
the [values-examples deep-dive](https://github.com/evoila/meho/blob/main/deploy/values-examples/README.md)
— the trail continues the same either way, as long as the Secret
exists before you install.

**Optional: a second, narrower login for the running backplane.** The
login above owns the tables and runs the migrations. The running
backplane can use its own role instead. That role may read and write
every table, but on the audit log it may only add rows, read them and
empty the raw-payload column; it cannot change or delete audit rows.
Create the role as a superuser, give it `CONNECT`, and put its DSN in a
second Secret:

```sql
CREATE ROLE meho_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE meho TO meho_app;
```

Then set the password in `psql`. The command asks for it, so the
password is not in the SQL text and not in the server log:

```text
\password meho_app
```

```bash
{
  printf 'Password of meho_app: '; IFS= read -rs APP_PASSWORD; echo
  if [ -n "$APP_PASSWORD" ]; then
    printf 'postgresql+asyncpg://meho_app:%s@<host>:5432/meho' "$APP_PASSWORD" \
      | kubectl create secret generic meho-postgres-app -n meho --from-file=url=/dev/stdin
  else
    echo 'No password was typed. Nothing was made.'
  fi
  unset APP_PASSWORD
}
```

Then name both in the
[values file for your own parts](#values-file-for-your-own-parts):

```yaml
postgres:
  runtime:
    role: meho_app
    credentialsSecret: meho-postgres-app
```

Name both keys, or neither: the install stops when one is missing. The
migration Job grants the role its rights on every install and upgrade,
so create the role before the upgrade that first names it. The built-in
PostgreSQL of the chart does all of this on its own; leave both keys
empty there.

### Your own Vault or Google Secret Manager

Set `coreVault.enabled: false`. You need this section only with your
own store. With the built-in OpenBao, the chart sets up the password
safe and connects MEHO to it.

#### Choose your credential backend

MEHO fetches target credentials (the vCenter password, the appliance
API key) from a secret store at operation time — that store is the
**credential backend**, and the chart supports two: HashiCorp
**Vault** (the default) and **Google Secret Manager**.

**Read the [credential backends](credential-backends.md) decision page
now** — it states what each backend requires and an honest support
matrix of what works on each today. Come back with a decision; the
[values file for your own parts](#values-file-for-your-own-parts)
shows the values for both.

**Google Secret Manager.** For a Google Secret Manager deploy, set
`coreVault.enabled: false` (the chart refuses Google Secret Manager while the built-in OpenBao is
on), then replace the `vault` block and `config.vaultAddr` with the GSM
fields — the exact delta is on the
[credential backends](credential-backends.md#helm-values-per-backend)
page.

### Your own Keycloak

!!! warning "Your own Keycloak (expert path)"

    You can replace MEHO's Keycloak with your own
    (`coreKeycloak.enabled: false`, which also needs
    `coreVault.enabled: false`). This is not the normal way. It needs:

    - realm admin rights on your Keycloak, to make MEHO's realm,
      clients and groups by hand —
      [Keycloak realm setup](keycloak-realm.md) is the recipe;
    - a service account client for MEHO itself in that realm
      (values key `keycloakAdmin`), so MEHO can manage its agents and
      service accounts there.

    If you only want people to log in with their company account, you
    do not need this. Keep MEHO's Keycloak and connect your login in
    front of it: see [Company login with authentik](company-login-authentik.md).

#### Set up the Keycloak realm

MEHO authenticates every caller against Keycloak. The built-in Keycloak
(`coreKeycloak.enabled: true`, the default) makes the realm `meho` at
the first start, with everything listed below, and two first users. You
do this step only with your own Keycloak.

With your own Keycloak, before the backplane can be logged into, the
realm needs:

1. the **confidential `meho-backplane` client** — the resource-server
   identity MEHO validates tokens against;
2. a **public `meho-cli` client** with the device-code grant — what
   `meho login` uses;
3. a **public `meho-mcp`** client with authorization-code + PKCE —
   what browser-capable MCP clients use;
4. a **confidential `meho-web`** client for the web UI;
5. a **public `meho-cli-approve`** client with authorization-code +
   PKCE — what `meho approvals approve` uses for its browser sign-in;
6. eight **protocol mappers** and four **default client scopes** on the
   login clients, so issued tokens carry the claims MEHO validates;
7. three **groups** (`MEHO-Readers`, `MEHO-Operators`,
   `MEHO-Admins`) that give each
   person their tenant and role. The groups are the only source: no
   login client carries a fixed tenant or role;
8. a first **user** in `MEHO-Admins` and `MEHO-Platform-Admins`.

**Follow [Keycloak realm setup](keycloak-realm.md) now** — it is the
step-by-step recipe, including the non-obvious Keycloak 25+ `basic`
scope gotcha that otherwise costs hours. Come back when the realm
verification block at the end of that page passes.

!!! tip "People log in with their company account"

    To let people log in with their authentik account, and let their
    authentik group decide their MEHO role, follow
    [Company login with authentik](company-login-authentik.md) after
    the realm works. It also covers the built-in Keycloak of the chart.

Then let people log in with their company account (local users, Active
Directory / LDAP, Entra ID, authentik): see
[Company login](login/index.md).

**Who logs in with your own Keycloak.** The user you created in this
step. In Part A, Step 5, log in with that user.

### Your own PostgreSQL with the built-in Keycloak

Set `corePostgres.enabled: false` and keep `coreKeycloak.enabled: true`.
Fill `postgres.credentialsSecret` (and `networkPolicy.postgresCIDR`) as
for any own PostgreSQL. MEHO's Keycloak needs its own database and its
own login role on your server. Name the server in
`coreKeycloak.database.host`, then pick one of two ways.

**The chart creates them.** Give the chart a login that may create a
role and a database. A one-time Job uses it before Keycloak starts. It is
safe to run twice: it makes only what is missing. The Job sets the
password of the Keycloak role to the one in the Secret
`<release>-core-postgres-keycloak`, which the install makes by itself.

```bash
{
  printf 'Admin password: '; IFS= read -rs DB_ADMIN_PASSWORD; echo
  if [ -n "$DB_ADMIN_PASSWORD" ]; then
    printf '%s' "$DB_ADMIN_PASSWORD" \
      | kubectl create secret generic keycloak-db-admin \
          --from-literal=username=<admin-user> --from-file=password=/dev/stdin
  else
    echo 'No password was typed. Nothing was made.'
  fi
  unset DB_ADMIN_PASSWORD
}
```

```yaml
corePostgres:
  enabled: false
coreKeycloak:
  database:
    host: db.example.com
    create:
      enabled: true
      adminSecret:
        name: keycloak-db-admin
```

**You name them in values.** Your database team makes the database and
the role. Put the role's password in a Secret with the key `password`
(or name another key in `passwordSecret.key`; that works only for your
own Secret, because the Secret the install makes has the key `password`).

```yaml
corePostgres:
  enabled: false
coreKeycloak:
  database:
    host: db.example.com
    name: keycloak            # default
    user: keycloak            # default
    passwordSecret:
      name: keycloak-db-password
```

If the Keycloak role already exists, the Job sets its password again. This
can fail when the admin login is not allowed to manage that role. This is
the case on PostgreSQL 16 and later when another login made the role. The
Job then stops with an error. Fix it in one of two ways: give the admin
login the rights to manage the role, or make the role yourself and use the
"You name them in values" way.

Both ways accept `coreKeycloak.database.port` (default `5432`) and
`coreKeycloak.database.sslMode` (`require`, `verify-full` and so on) for
a TLS connection. With `verify-ca` or `verify-full`, Keycloak and the Job
check the server's certificate against a CA certificate you give them.
Put the CA certificate (PEM) in a ConfigMap and name it:

```bash
kubectl create configmap postgres-ca --from-file=ca.crt=<path to the CA file>
```

```yaml
coreKeycloak:
  database:
    sslMode: verify-full
    caBundle:
      configMapName: postgres-ca
      key: ca.crt               # default
```

Without a host, or without a password Secret or an admin Secret, Helm
stops with a message that names the key. So does a `verify-ca` or
`verify-full` mode without the CA ConfigMap. These keys work only with
your own PostgreSQL. Moving the data of an existing install from the
built-in PostgreSQL to yours is not covered here.

### Values file for your own parts

!!! warning "This example also replaces MEHO's Keycloak"

    This example turns off all three built-in parts, so it uses your own
    Keycloak. That is the expert path: read
    [Your own Keycloak](#your-own-keycloak)
    first. With only your own secret store, start from the standard
    values file in [Part A, Step 2](#step-2-write-your-values-file) and set `coreVault.enabled: false` (see the Google
    Secret Manager note above for the values that change).

The first three keys turn the built-in parts off. The rest points MEHO
at your own services. Without the first three keys, Helm stops with an
error.

```yaml
corePostgres:
  enabled: false
coreKeycloak:
  enabled: false
coreVault:
  enabled: false

image:
  # Pin an immutable tag: v<x.y.z> for a release (see
  # https://github.com/evoila/meho/releases), or sha-<git-sha> from CI.
  # :latest is never published; :main is a dev-only moving alias.
  tag: "<REPLACE: a release tag>"

ingress:
  enabled: true
  className: nginx
  host: meho.example.com          # drives the MCP audience — see Part A, Step 1
  tls:
    enabled: true
    secretName: meho-tls

keycloak:
  issuer: "https://keycloak.example.com/realms/<realm>"
  audience: meho-backplane

config:
  keycloakCliClientId: meho-cli   # the public client from the realm setup
  vaultAddr: https://vault.example.com

postgres:
  host: postgres.example.com
  port: 5432
  database: meho
  credentialsSecret: meho-postgres   # the Secret from Your own PostgreSQL

vault:
  address: https://vault.example.com
  authMethod: oidc
  role: meho-mcp                  # Vault JWT role bound to the realm above
  paths:
    kv: secret/meho

keycloak:
  issuer: "https://keycloak.example.com/realms/<realm>"
  audience: meho-backplane

networkPolicy:
  # Staged deliberately: off for the first install, on once the backplane
  # is green. The CIDRs below are placeholders, and if they do not match
  # where your dependencies actually resolve, the Pod cannot reach them
  # and /ready stays red — a failure that looks exactly like a credential
  # or TLS problem. To turn it on afterwards: replace all three CIDRs
  # with the real addresses, set enabled: true, and re-run the same
  # `helm upgrade` from Part A, Step 3.
  enabled: false
  ingressControllerNamespace: ingress-nginx
  # Egress allow-list: the CIDRs your Postgres / Vault / Keycloak
  # actually resolve to. For in-cluster Services, recover them with:
  #   kubectl get endpoints <svc> -n <ns> -o jsonpath='{.subsets[].addresses[].ip}'
  # For anything outside the cluster, use the address your DNS name
  # resolves to.
  postgresCIDR: "10.0.1.0/24"   # REPLACE
  vaultCIDR: "10.0.2.0/24"      # REPLACE
  keycloakCIDR: "10.0.3.0/24"   # REPLACE
```

!!! warning "Baseline: `networkPolicy.enabled: true` for any multi-tenant or production install"

    Staging `networkPolicy.enabled: false` above is a first-install
    convenience — it keeps a bring-up from failing on a CIDR typo before the
    backplane is even green. The **secure baseline is default-deny network
    isolation on** (`enabled: true`), and leaving it off past bring-up is a
    documented downgrade, not a default. Turning it on makes the schema
    *require* the three egress CIDRs, so it refuses to ship a wide subnet by
    accident — replace the placeholder CIDRs above with the real addresses
    your Postgres / Vault / Keycloak resolve to, set `enabled: true`, and
    re-run the same `helm upgrade` from Part A, Step 3. The broadcast subchart
    renders its own ingress NetworkPolicy and Valkey auth alongside.
    The CIDRs are needed only for the parts you bring yourself. The
    policy reaches the built-in parts by their pods.

**Vault or Keycloak behind your ingress.** Kubernetes does not define
whether a network rule is checked before or after the cluster redirects a
connection. On Calico and Canal with kube-proxy (RKE2's default), it is
checked *after*. So when `vault.example.com` points at your ingress load
balancer, the connection is redirected to an ingress Pod on that Pod's
own port (8443 for Traefik), and the Vault rule on port 8200 never
matches. Add a rule for the ingress Pods and their port:

```yaml
networkPolicy:
  extraEgress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: traefik
          podSelector:
            matchLabels:
              app.kubernetes.io/name: traefik
      ports:
        - port: 8443
          protocol: TCP
```

Check the `targetPort` of your ingress Service. For ingress-nginx it is
usually 443.

The same applies to any rule: name the real Pod or address and its port,
not the load balancer address.

Notes for your own parts:

- Set the Keycloak issuer and audience once, in `keycloak.issuer` and
  `keycloak.audience`. `config.keycloakIssuerUrl` and
  `config.keycloakAudience` are optional overrides that win when set.
- `config.vaultAddr` mirrors `vault.address` — the config block is what
  the backplane process reads; the two must agree.
- If your Vault, Keycloak, or PostgreSQL use internal-CA certificates,
  add the trust-bundle `extraVolumes` / `extraEnv` block from
  [TLS and ingress](tls-ingress.md#the-backplanes-own-trust-internal-ca-bundle).
- The full annotated values reference lives in the
  [example values files](https://github.com/evoila/meho/tree/main/deploy/values-examples)
  and the chart's own
  [`values.yaml`](https://github.com/evoila/meho/blob/main/deploy/charts/meho/values.yaml).

### What the install does with your own parts

In Part A, Step 3, the install runs in this order:

1. A **pre-install migration Job** runs all database migrations before
   any application Pod exists. If a migration fails, the release fails
   — an unmigrated Pod never takes traffic. Failed Jobs stick around
   for ten minutes, so `kubectl logs job/<name> -n meho` shows why.
   This is where the [pgvector step](#pre-create-the-pgvector-extension)
   is enforced.
2. The Deployment rolls out.

The first start takes up to 15 minutes here too, as in
[Part A, Step 3](#step-3-install-the-chart).

## Where next

- **[Connect clients](../clients/index.md)** — wire up MCP clients
  (Claude Desktop, Claude Code) and the rest of the CLI story.
- **[Do real work](../guides/index.md)** — register targets and
  secrets, run first operations.
- **[Company login with authentik](company-login-authentik.md)** — let
  people log in with their company account and MFA.
- **[Upgrades](upgrades.md)** — how `helm upgrade` behaves, the Helm 4
  field-ownership caveat, and per-version upgrade notes. Backup/restore
  and observability guides land with MEHO's disaster-recovery work.
