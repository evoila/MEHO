# The `meho` CLI

New here? Start with the [laptop guide](../install/laptop-tools.md).

The `meho` CLI is a single static Go binary and the **starting point**
for connecting to a backplane. It runs on a VPN-connected workstation,
verifies TLS against your operating system's trust store, and
authenticates with the OAuth 2.0 device-code flow. The CLI prints an
address and a short code. You open the address on any device with a
browser. So it works on private networks and on machines with no
browser, because nothing comes back to the CLI.

Install it and log in before wiring any MCP client. You register
targets and secrets with the CLI, the operator console or REST. The
default agent surface has no tool for this, so a useful agent session
depends on this step having happened first.

## Install the signed binary

Releases ship as four platform tarballs (Linux and macOS), two Windows
zip files, and a `SHA256SUMS` file at the
[releases page](https://github.com/evoila/meho/releases). Each artefact
carries a matching `.cosign.bundle` sigstore bundle — signed keyless
via [cosign](https://docs.sigstore.dev/) (the GitHub Actions OIDC token
is exchanged at Fulcio for a short-lived signing cert), so there is no
public key to distribute. The canonical operator recipe is in the
[CLI README § Verify signatures](https://github.com/evoila/meho/blob/main/cli/README.md#verify-signatures).

Download the tarball and its checksums file:

```bash
TAG=<the release tag matching your backplane, e.g. v0.27.0>
TARBALL=meho_${TAG#v}_linux_amd64.tar.gz   # or darwin_arm64, linux_arm64, darwin_amd64
BASE=https://github.com/evoila/meho/releases/download/${TAG}

curl -LO ${BASE}/${TARBALL}
curl -LO ${BASE}/${TARBALL}.cosign.bundle
curl -LO ${BASE}/SHA256SUMS
curl -LO ${BASE}/SHA256SUMS.cosign.bundle
```

Verify the signatures with [cosign](https://docs.sigstore.dev/), then
the checksums. The identity regex pins the signer to this repo's
release workflow on a tag ref, so a bundle produced anywhere else fails
the check:

```bash
IDENTITY='^https://github\.com/evoila/meho/\.github/workflows/cli-release\.yml@refs/tags/v.+$'
ISSUER='https://token.actions.githubusercontent.com'

# Verify the checksums file's signature once...
cosign verify-blob \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  --bundle SHA256SUMS.cosign.bundle \
  SHA256SUMS

# ...then trust every tarball it covers via the checksums.
sha256sum -c SHA256SUMS --ignore-missing
```

Unpack and install:

```bash
tar xzf ${TARBALL}
sudo install -m 0755 meho /usr/local/bin/meho
meho version
```

### Windows

Windows has two zip files: `meho_<version>_windows_amd64.zip` (Intel and
AMD) and `meho_<version>_windows_arm64.zip` (ARM). Use PowerShell. This
example uses the amd64 file.

```powershell
$Tag = "<the release tag matching your backplane, e.g. v0.27.0>"
$Zip = "meho_$($Tag.TrimStart('v'))_windows_amd64.zip"   # or windows_arm64.zip
$Base = "https://github.com/evoila/meho/releases/download/$Tag"

Invoke-WebRequest "$Base/$Zip" -OutFile $Zip
Invoke-WebRequest "$Base/$Zip.cosign.bundle" -OutFile "$Zip.cosign.bundle"
Invoke-WebRequest "$Base/SHA256SUMS" -OutFile SHA256SUMS
Invoke-WebRequest "$Base/SHA256SUMS.cosign.bundle" -OutFile SHA256SUMS.cosign.bundle
```

Check the signature of the checksums file with
[cosign](https://docs.sigstore.dev/). It uses the same identity and
issuer as above:

```powershell
cosign verify-blob `
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/cli-release\.yml@refs/tags/v.+$' `
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' `
  --bundle SHA256SUMS.cosign.bundle `
  SHA256SUMS
```

Then check the hash of the zip file against the line in `SHA256SUMS`.
Both values must be the same:

```powershell
(Get-FileHash -Algorithm SHA256 $Zip).Hash.ToLower()
(Select-String -Path SHA256SUMS -Pattern ([regex]::Escape($Zip))).Line.Split(' ')[0]
```

Unzip, put `meho.exe` in a folder on your user PATH, and run it. The
steps below use `%LOCALAPPDATA%\Programs\meho`. Open a new terminal
afterwards, so it picks up the new PATH.

```powershell
$Dir = "$env:LOCALAPPDATA\Programs\meho"
Expand-Archive -Path $Zip -DestinationPath $Dir -Force
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($UserPath -split ';') -notcontains $Dir) {
  [Environment]::SetEnvironmentVariable("Path", "$UserPath;$Dir", "User")
}
& "$Dir\meho.exe" version
```

## Keep the CLI in step with the backplane

Use a CLI release that is close to the backplane's version:

- **Supported:** the same minor version as the backplane, or one minor
  version older. For backplane `0.35.x`, use CLI `v0.35.x` or `v0.34.x`.
- `meho login` and `meho status` check this. When the versions are too
  far apart they print one line on stderr, for example:

  ```text
  warning: CLI v0.12.0 vs backplane 0.35.12 — this CLI is too old for this backplane. Upgrade: https://github.com/evoila/meho/releases/tag/v0.35.12
  ```

- A much older CLI can also show
  `backplane returned OperationResult.status "…", which this CLI (…) does not know`.
  This does not mean the operation failed. It may have run, or it may
  be waiting for approval. Check with `meho approvals list` before you
  run it again.

To upgrade, repeat the download, verify, and install steps
[above](#install-the-signed-binary) with `TAG` set to the backplane's
version (the tag in the warning). Then check the result:

```bash
meho version
meho status
```

## Trust the deployment's CA

Skip this if your backplane and Keycloak present publicly-trusted
certificates.

If they are signed by an **internal CA**, install that CA into your
workstation's **operating-system trust store** first. The CLI is a Go
binary — on macOS it reads the system keychain and **ignores the
`SSL_CERT_FILE` environment variable entirely**, so the env-var trick
that works on the backplane does not carry over here. The per-platform
commands are on
[TLS and ingress § Your workstation](../install/tls-ingress.md#your-workstation-os-trust-store).

Verify from a fresh shell before logging in — `meho login` contacts
**both** the backplane and Keycloak:

```bash
curl -sf https://meho.example.com/healthz
curl -sf https://keycloak.example.com/realms/<realm>/.well-known/openid-configuration
```

## Log in

```bash
meho login https://meho.example.com
```

If the certificate comes from a private CA that is not in your OS trust
store, add `--ca-file <pem>`. Later commands against this backplane keep
trusting that CA; commands against another backplane do not.

This runs the device-code flow: the CLI discovers the realm and the
public `meho-cli` client id from the backplane's
`/api/v1/auth-config` endpoint, and prints an address and a short code.
Open the address on any device with a browser, enter the code, and sign
in as a realm user. No browser opens on the machine where the CLI runs,
and nothing comes back to it. The CLI waits, then stores the resulting
token in your OS keyring (Keychain / Secret Service / Wincred).

`meho approvals approve` is different. It opens a browser sign-in on
the same machine, for the approval only. When a request needs a passkey
touch, it prints a touch link and a QR code instead and waits
([details](../guides/approvals-and-break-glass.md#when-the-approve-needs-your-passkey)).

The CLI also writes the backplane URL to `~/.config/meho/config.json`
(`$XDG_CONFIG_HOME/meho/config.json` when set) so later subcommands do
not need the URL re-typed. That file holds **only** the backplane URL —
no secret; the token lives in the keyring, or in a `0600`-mode
`credentials.json` sibling on headless hosts where no keyring is
available.
If `meho login` cannot read that file (for example it is not valid
JSON), it prints a warning and leaves the file as it is. The login
itself still works.
To repair such a file, fix or delete it, then run `meho login` again.

### Several logins at once (profiles)

One person sometimes needs two identities, for example one that starts
a write and one that approves it. Give each identity a profile name:

```bash
meho login https://meho.example.com --profile initiator
meho login https://meho.example.com --profile approver
meho --profile approver status      # or: export MEHO_PROFILE=approver
```

Each profile keeps its own login, so switching needs no new login.
`--profile` beats `MEHO_PROFILE`. Without either, the CLI uses the
default login. This replaces using one `XDG_CONFIG_HOME` for each
identity. All profiles share the saved backplane URL, so a login with
another URL changes it for every profile (the login prints one line
when it does). The browser sign-in of `meho approvals approve` and
`meho approvals runs approve` decides who approves; it does not use the
profile. Every other approvals command uses the stored login of the
active profile: `list`, `show`, `reject`, `withdraw`, `result`,
`mark-checked`, `runs list`, `runs show` and `runs revoke`. A reject
needs no new sign-in, so it is decided as the profile's identity.

### How long the login lasts

`meho login` asks for a long login by default (the OIDC scope
`offline_access`). The CLI renews it by itself, so you log in once. On
MEHO's built-in login server it ends after 48 hours without use, or
after 7 days at most. Then run `meho login` again.

- `meho login --offline=false` asks for a short login instead. It ends
  at the realm's SSO Session Idle limit: 1 hour on a realm the MEHO
  chart created new.
  A realm made by hand starts with Keycloak's default of 30 minutes.
  An older realm keeps the limit it already has: ask your admin.
- If the login server does not offer the long login (an older realm),
  `meho login` logs in without it and prints one line that says so. Ask
  your admin to fix the realm: see
  [How long each login lasts](../install/keycloak-realm.md#how-long-each-login-lasts).
- The long login is stored like the token: in the OS keyring, or in the
  `0600` file. Treat it as a secret.

Two useful overrides:

- `meho login --client-id <id>` / `--issuer <url>` skip or override the
  auto-discovered values — handy when a realm publishes several CLI
  clients (`meho-cli-prod`, `meho-cli-staging`).
- `MEHO_KEYRING_DISABLE=1 meho login …` forces the file backend even
  where a keyring exists (see
  [reading the raw token](#reading-the-raw-token)).

Prove the whole chain end to end:

```bash
meho status
```

`meho status` calls `/api/v1/health` with the stored token, so a clean
result confirms CLI, token, ingress, and backplane all agree.

If your login has several tenants, choose the one you work in with
`meho tenants use <name>`. Without a name, `meho tenants use` lists your
tenants. See [Current tenant](../reference/cli.md#current-tenant).

## Known walls

`meho doctor` checks this machine and names the layer that fails. See
[Start with `meho doctor`](troubleshooting.md#start-with-meho-doctor).

These issues account for most first-login failures:

- **Internal-CA trust.** `meho login` dying at its discovery probe with
  `x509: certificate signed by unknown authority` means the
  deployment's CA is not in your OS trust store — redo
  [Trust the deployment's CA](#trust-the-deployments-ca). This is the
  workstation twin of the backplane's own internal-CA trust problem.
- **Split DNS.** If the backplane's hostname resolves to different
  addresses inside and outside the VPN, a login started off-VPN (or
  during a VPN-idle DNS flap) can blackhole the first lookup. Confirm
  the host resolves to its internal address from the machine you are
  logging in from; a temporary `/etc/hosts` pin to the internal VIP is
  a reliable workaround while you sort DNS out. When only the Keycloak
  host does not resolve, `meho login --resolve <host>:<port>:<ip>` pins
  it for the login alone. TLS still checks the real host name.
- **Identity provider address.** `meho login` uses the identity
  provider only over `https://` (plain `http://` only on `localhost`).
  This also holds when the identity provider answers with a redirect:
  the CLI follows it only to an `https://` address. The `issuer` in
  its discovery document must be the realm address
  MEHO gave, for example `https://<keycloak-host>/realms/<realm>`. If
  `meho login` says the issuer is not the realm, set
  `KEYCLOAK_ISSUER_URL` (or `config.keycloakIssuerUrl` in the chart)
  to the exact `issuer` value of the realm.

For realm-side login failures (`unauthorized_client`,
`invalid_audience`, the `missing_sub` / `basic`-scope trap), the
symptom-to-fix table is
[Keycloak realm setup § If login fails](../install/keycloak-realm.md#if-login-fails),
and the deeper cross-wall walk is the
[troubleshooting page](troubleshooting.md).

## Reading the raw token

`meho status` never prints the bearer token. When you need the raw JWT
(to decode its claims, or to give it to a shim — see
[Other MCP clients](mcp-remote-shim.md)), log in with `--print-token`.
The CLI then writes only the access token to standard output, and every
other line to standard error:

```bash
TOKEN=$(meho login --print-token https://meho.example.com)
```

The value is a live bearer token. Never log it or paste it into a shared
channel. It ends after 5 minutes.

To read the token of an existing login without a new login, force the
file backend at login and read the token from `credentials.json`:

```bash
MEHO_KEYRING_DISABLE=1 meho login https://meho.example.com

# The file holds one entry per backplane; select the one you logged
# into (extracting .entries[] unfiltered would print every backplane's
# token):
jq -r --arg url "https://meho.example.com" \
  '.entries[] | select(.backplane_url == $url) | .access_token' \
  "${XDG_CONFIG_HOME:-$HOME/.config}/meho/credentials.json"
```

## Where next

- **[Register targets and secrets](../guides/targets-and-secrets.md)** —
  the first real work, and why the CLI had to come first.
- **[Connect an MCP client](index.md#the-mcp-client-matrix)** — add
  Claude Desktop, Claude Code, or another client on top of the working
  CLI.
