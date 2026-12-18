<!--
SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 evoila Group
-->

# Live security check of a release candidate

`scripts/acceptance/live_security_check.py` probes a running test install
of form 2 (Linux server) or form 3 (your Kubernetes) from the network, the
way an attacker would. Run it against every release candidate.

It needs Python 3.12 or newer and the `openssl` tool, which offers the
old TLS versions and weak ciphers (Python's own TLS setup stays at its safe
defaults). Without `openssl` those lines are `[skip]`. With `--nuclei` it also runs
[nuclei](https://github.com/projectdiscovery/nuclei), which must then be
on `PATH`.

## What it checks

| Check | Passes when |
| --- | --- |
| `ports` | Only 80 and 443 answer (more with `--allow-port`, for example 22 when you scan from the admin network). 443 answers. Port 80 answers only with a redirect to `https://` on the same host and port, with no user name in the address. |
| `tls` | The default handshake is TLS 1.2 or 1.3 and the certificate checks out (`--cacert` for an internal CA). TLS 1.0, TLS 1.1 and the cipher groups aNULL, eNULL, EXPORT, RC4, DES, 3DES and MD5 are refused. |
| `headers` | The login page sends `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY` and `Strict-Transport-Security` with a `max-age` of 180 days or more. MEHO sends the first two; HSTS is the proxy's job ([TLS and ingress](../../docs-site/install/tls-ingress.md)). |
| `cookies` | Every cookie the login page sets is `Secure`, `HttpOnly` and `SameSite=Lax` or `Strict` (`SameSite=None` fails). |
| `csrf` | A console write without a session is refused or sent to the login page. With `LSC_UI_SESSION`: a write from another site, and a write without its CSRF token, get 403. The write goes to a path no route serves, so nothing changes even when the check fails. |
| `lockdown` | `/docs`, `/redoc`, `/openapi.json` and the RBAC test routes (`/api/v1/rbac-test/*`) answer 404. `/metrics` answers 401 without its token and with a wrong one. `/ready` shows no `features` block without the token. |
| `forwarded` | A fake `X-Forwarded-Host`, `X-Forwarded-Proto` or `Forwarded` header never shows up in the redirect of `/ui/` or of the login, and no `http://` address shows up in it either, even URL-encoded inside `redirect_uri`. A missing redirect fails. |
| `rbac` | For each tenant-admin route: the tenant admin gets 200 first (else the refusals prove nothing and the line fails), a call without a login gets 401, and the reader gets 403. The tenant admin naming a second tenant they are not a member of (`Meho-Tenant` header) gets 403 or 404; this line fails when the admin's own call did not answer 200. |
| `nuclei` | With `--nuclei`: nuclei finds nothing of medium or higher in the `misconfig`, `exposure`, `debug` and `default-login` templates. |

Each line is `[ok]`, `[FAIL]` or `[skip]`. A probe with no clear answer (a
timeout, a reset, a body that is not JSON) is `[FAIL]`. `[skip]` is used
only for a check whose input you did not give, and for a TLS probe that
the TLS library of your machine cannot offer (a modern OpenSSL cannot
offer RC4, for example). Skipped lines are in the evidence file, so a
reviewer sees what was not proven.

Exit code: 0 with no `[FAIL]`, 1 with at least one, 2 for a usage error.

## How to run it

Set the logins in the environment. The script never prints them and
never writes them to the evidence file.

| Setting | What it is |
| --- | --- |
| `LSC_ADMIN_TOKEN` | Bearer token of a tenant admin of the tenant under test. Not a platform admin: a platform admin counts as tenant admin in every tenant, so the second-tenant check would prove nothing. |
| `LSC_READER_TOKEN` | Bearer token of a reader of the same tenant. Must be a different login. |
| `LSC_OTHER_TENANT` | Name of a second tenant that the admin is not a member of. |
| `LSC_UI_SESSION` | Optional. The value of the `__Host-meho_session` cookie of a signed-in console session. |

```bash
python3 scripts/acceptance/live_security_check.py \
  --url https://meho.example.test \
  --form 2 \
  --cacert ca.pem \
  --nuclei \
  --evidence live-security-check.json
```

The evidence file holds the address, the form, the version that
`/version` reports, the start and end time, the verdict, the counts and
one entry per line. Attach it to the test run of the release candidate.
