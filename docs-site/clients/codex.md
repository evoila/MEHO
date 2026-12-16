# Codex

New here? Start with the [laptop guide](../install/laptop-tools.md).

Codex can talk to MEHO's `/mcp` address directly. You do not need a local
helper program. The Codex desktop app, the command line and the IDE
extension read the same config file, so you set it up once.

Codex must run on a machine **on the internal network / VPN**. MEHO is
internal-only, and nothing is exposed to the internet.

!!! note "Tested end to end"

    Tested on 2026-11-23 with Codex CLI 0.171.0 on macOS and MEHO 0.48.0:
    the login, a long-lasting login, reads, a change that waits for
    approval, and a customer CA file on a machine whose system also trusts that CA.

## Before you start

- Trust your deployment's CA (certificate authority) first. If your
  deployment uses an internal CA, follow
  [Before you start: trust your deployment's CA](claude-code.md#before-you-start-trust-your-deployments-ca).
  Codex reads the root CA file from its own setting, see
  [Customer certificates](#customer-certificates).
- The realm needs the public `meho-mcp` login client. See
  [Keycloak realm setup](../install/keycloak-realm.md).
- Install the `meho` CLI and log in once, as described in
  [the CLI page](cli.md). It is the fastest way to prove that the realm,
  the certificate and the login work.

## Configure the server

Codex reads MCP servers from `~/.codex/config.toml`, in a
`[mcp_servers.<name>]` table. Add a `meho` server. Use your own host in
place of `meho.example.com`:

```toml
[mcp_servers.meho]
url = "https://meho.example.com/mcp"

[mcp_servers.meho.oauth]
client_id = "meho-mcp"
callback_port = 8457
```

- **`client_id = "meho-mcp"`** names the pre-registered public client.
  Codex then skips automatic client registration, which the login server
  (Keycloak) blocks. See wall W1 on the
  [troubleshooting page](troubleshooting.md).
- **`callback_port`** fixes the port that Codex listens on for the login
  answer. Without it, Codex picks a random port each time. Pick any free
  port; `8457` is only an example.

## One-time realm redirect URI

Codex waits for the login answer on `127.0.0.1`, at the path `/callback`
plus an id that it builds from the server address. The `meho-mcp` client
already allows any loopback port (`http://127.0.0.1:*` and
`http://localhost:*`). So you do not need to change the realm for Codex.

If your realm admin has removed those wildcard addresses, add the loopback
address of your fixed port to the `meho-mcp` client instead:

```
http://127.0.0.1:8457/callback*
```

## Log in

```bash
codex mcp login meho
```

Codex opens a browser. Sign in with your normal MEHO account. When the
browser says the login is done, go back to Codex.

If the login stops with an error such as `invalid_redirect_uri` or
`client not found`, see [troubleshooting](troubleshooting.md).

## How long the login lasts

Codex asks for `mcp:read`, `mcp:execute` and `offline_access`. With
`offline_access`, the login server gives Codex a long login that renews
itself. With MEHO's built-in login setup, the login ends at the first of
two limits:

- **48 hours without use.** Each time Codex renews its login, these 48 hours start again.
- **7 days at most.** A renewal does not move this limit. So after 7
  days, Codex asks you to log in again, even if you use MEHO every day.
  This is expected: run `codex mcp login meho`.

See [How long each login lasts](../install/keycloak-realm.md#how-long-each-login-lasts)
and [How long an MCP login lasts](../install/keycloak-realm.md#how-long-an-mcp-login-lasts).

If Codex asks you to log in again before one of these limits, run
`codex mcp login meho`, and tell your MEHO team.

## Customer certificates

If your deployment uses an internal CA, point Codex at the root CA file.
Codex reads a PEM file from `CODEX_CA_CERTIFICATE`. It uses `SSL_CERT_FILE`
as a fallback:

```bash
export CODEX_CA_CERTIFICATE="$HOME/internal-ca.pem"
codex mcp login meho
```

Codex adds this file to the CAs that the system already trusts. It does
not replace them. If the file is missing or holds no certificate, Codex
stops with a clear error.

Set the variable in the shell that starts Codex. Get the root CA file from
the person who deployed MEHO, and check its fingerprint before you trust
it, as described in the Claude Code page linked above.

## Check the connection

In Codex, ask it to call two tools:

1. `meho_status` shows that MEHO is up and which tenant you work in.
2. `list_targets` shows the targets that an operator has registered.

If both answer, the connection works. Then try `search_operations` and one
read with `call_operation`. Which tools an agent session can see is
explained in [MCP surface and scopes](mcp-surface-and-scopes.md).

## Approvals still apply

Every call from Codex uses your login token, so MEHO's approval rules
apply. Safe operations run at once. An operation with a higher risk level
waits until a person approves it in the operator console or the
CLI. An agent cannot approve its own work. The tool-approval settings
inside Codex do not replace this.

When a change waits, Codex gets the status `awaiting_approval` and a
request id. Give that id to the person who approves.

Codex also asks you itself before each `call_operation`, because that
tool can change things. In the Codex window, allow the call. In a run
without a person, such as `codex exec`, Codex blocks the call with "MCP
tool call requires approval, but approval policy is never". To let
`call_operation` through there, set its approval mode in
`~/.codex/config.toml`:

```toml
[mcp_servers.meho.tools.call_operation]
approval_mode = "approve"
```

MEHO's own approval rules still apply to every call that comes through.

## If the direct login does not work

Use the [`mcp-remote` shim](claude-desktop.md) as a local stdio server in
Codex. The shim runs the login for the client. The setup is the same as
for Claude Desktop. If Codex runs on a machine with no browser, use
[the steps for a machine without a browser](mcp-remote-shim.md#a-machine-without-a-browser-for-example-an-agent-on-a-jump-host).
The static-token variant on the
[other clients page](mcp-remote-shim.md#the-static-token-last-resort) is a
last resort, because its token ends after 5 minutes.
