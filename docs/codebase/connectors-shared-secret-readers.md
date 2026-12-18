# Connector caches: one Vault read per caller (`SecretReaders`)

## Overview

`backend/src/meho_backplane/connectors/_shared/secret_readers.py` holds
one small class, `SecretReaders`. Every connector cache uses it to decide
who may use a cached entry.

A connector keeps a credential, a login token or a client per target, so
the target's secret is read from Vault once and not on every call. That
read is what checks the caller: Vault answers under the caller's own
login. `SecretReaders` keeps that check when the cache is warm:

- A cached entry is handed to a caller only after that caller's own Vault
  read of the target's secret passed once in this process.
- The first caller's read fills the cache. Every later caller reads the
  secret once too, under their own login, and then uses the cached entry.
- A read counts for the exact secret reference the target held at the
  read. When the target's `secret_ref` changes, every caller reads the new
  secret once, also a caller whose read of the old reference ends after the
  change.
- The cached entry is kept per secret reference too
  (`target_secret_cache_key`, or `credential_cache_key` for login tokens).
  A call uses only an entry made from the secret reference its own target
  names, so a call that started before the reference changed never uses a
  login made from the new secret.
- A refused read raises, and the caller is not recorded. So Vault's answer
  reaches every caller, also when the cache is warm.
- The vendor still sees one login per credential. A new caller gets the
  cached token after their read, without a second vendor login. This
  matters because some vendors allow only one active session per user
  (see `connectors-shared-vault-creds.md § Connector cache keys`).

Callers are told apart by their kind and their `operator.sub`
(`caller_id`):

- A person is one caller (kind `operator`).
- The check runner (the background job that runs Sensors) has its own
  token and Vault role, but it may run a Sensor under the `sub` of the
  person who made it. So its kind (`check-runner`, from
  `operator.check_runner_dispatch`) is part of the key: it never counts
  as that person and reads the secret with its own Vault login.
- The synthesised system operator (operator-less probes) is never
  recorded. It runs the loader every time, as before. On a live Vault that
  read fails closed, because its placeholder token is not a valid login.

The SSH connection pool (`connectors/adapters/ssh.py`) does not use this
class. It holds open, logged-in sessions, so it keeps one connection per
caller and target instead (see `docs/architecture/connector-auth.md`).

## Key types

- **`caller_id(operator) -> (kind, sub)`** — who the operator is for a
  secret read: `("check-runner", sub)` for the check runner, else
  `("operator", sub)`.
- **`SecretReaders(*, ttl_seconds=900, clock=time.monotonic)`** — the
  callers who have read a target's secret in this process, in the last
  `ttl_seconds` (`DEFAULT_READ_TTL_SECONDS`, 15 minutes). Keyed on the
  tenant-unique target key (`target_cache_key`), the target's `secret_ref`
  and `caller_id`. A `ttl_seconds` that is not a finite number more than
  `0` (for example `0`, `NaN`, infinity or a `bool`) raises `ValueError`.
  - `has_read(target, operator) -> bool` — whether the caller has read
    the target's present secret reference in the last `ttl_seconds`. An
    older read is dropped and counts as no read. Always `False` for the
    system operator.
  - `record(target, operator)` — remember a passed read. Call it right
    after the loader returned. The system operator is not recorded. It
    drops the reads of the target that are too old, so the list holds only
    the callers of the last `ttl_seconds`.
  - `ensure_read(target, operator, read)` — run `read` (the connector's
    credential loader, bound to the target and the operator) once for a
    caller who has not read yet, then record them. The result of `read`
    is not needed: the cache already holds the entry.
  - `forget(target)` — forget every reader of the target, for every secret
    reference it had. Called from `invalidate_credentials`, so a target
    change makes every caller read the new secret.
  - `clear()` — forget everything. Called from `aclose`.
  - `callers(target)` — the `(kind, sub)` pairs recorded for the target's
    present secret reference (for tests).

Every method is synchronous apart from `ensure_read`, and none of them
awaits while it changes state, so a connector calls them under its own
cache lock without a second lock.

- **`BaseTokenCache[S, T]`** (`_shared/token_cache.py`, also in the
  connector kit) — the token cache a connector uses instead of its own
  dict, lock and `SecretReaders`. One entry per target and secret
  reference (`target_secret_cache_key`).
  - `get(target, operator, *, read_secret, login) -> T` — `read_secret`
    reads the secret under the caller's own login, `login` makes a token
    from it. A kept token is handed out after the caller's read passed in
    the last `reader_ttl_seconds`. With none kept, both run and the token
    is kept. An error of either raises, and nothing is kept for the caller.
    The caller counts as a reader only after `login` passed, so a failed
    login leaves no read behind.
  - A caller without a token of their own (empty `raw_jwt`) gets
    `OperatorTokenRequiredError` before the cache is looked at, also when
    a token is kept.
  - A probe (the system operator) runs `read_secret` and `login` every
    time. Its token is never kept, and it never gets a caller's token, so
    a probe and a caller never share a vendor login.
  - `forget(target)` drops every token and read of the target (after the
    vendor refused the token, or the target changed); `clear()` drops all.
    Both wait for a login in progress, so they never miss its token.
  - The kit's `BaseTokenCache` takes a `kit.Target` and reads the
    target's tenant and id itself. A target without them raises
    `TypeError`, like `kit.target_cache_key`.

## Control flow

Two shapes cover every cache.

A **credential cache** (the secret itself, used on every request):

```python
cached = self._creds_cache.get(cache_key)
if cached is not None and self._readers.has_read(target, operator):
    return cached
raw = await self._credentials_loader(target, operator)   # Vault, under the caller
self._creds_cache[cache_key] = raw
self._readers.record(target, operator)
return raw
```

A **token or session cache** (a vendor login minted from the secret):

```python
cached = self._session_tokens.get(cache_key)
if cached is not None:
    await self._readers.ensure_read(
        target, operator, lambda: self._credentials_loader(target, operator)
    )
    return cached                      # the shared login, after the caller's own read
creds = await self._credentials_loader(target, operator)
self._readers.record(target, operator)
... log in, cache the token ...
```

A connector with both caches lets the credential cache do the read: on a
token hit it calls its own `_load_credentials(target, operator)`, which
returns at once for a caller who has read and runs the loader for anyone
else.

`invalidate_credentials(target)` drops the cached entries of the target
and calls `forget(target)`. The dispatcher calls that hook after a failed
login, and the target update route calls it after a target change
(`operations/_handler_resolve.py`, `forget_target_in_connectors`).

## The caches that use it

| Connector | Cache | Key |
| --- | --- | --- |
| Shared helper `CredentialsCache` (`_shared/vcf_auth.py`; no connector in this repo uses it, a connector package can) | `_cache` | target |
| Harbor, Argo CD, Hetzner Robot, RabbitMQ | `_creds_cache` | target |
| Proxmox | `_creds_cache` (the ticket cache follows it) | target / credential |
| Kubernetes | `_api_clients`, `_ws_api_clients` | target |
| GitHub | `_installation_tokens`, `_pat_tokens` | target |
| Keycloak | `_admin_tokens` | target |
| Profiled (ingested) connectors | `_session_tokens` | credential |
| Azure, Entra ID | `_credentials`, `_tokens` | target + secret (tokens: also login + scope) |
| FreeIPA | `_sessions` | credential |
| phpIPAM | `_credentials`, `_tokens` | credential / target + secret |

The VMware connectors are not in this repo
([decision](../decisions/2026-10-28-own-connectors-leave-the-public-tree.md)),
so their caches are not listed here.

Not in the list, on purpose:

- The HTTP client pool (`adapters/http.py`, `_clients`) holds no
  credential. Auth headers are set per request.
- Google Cloud (`gcloud`) reads the target's secret on every call before
  its token cache, so every caller is checked on every call already.
- The SSH connection pool keeps one connection per caller and target.

### Who uses the SSH connection pool

The pool lives on `SshConnector` (`connectors/adapters/ssh.py`). Its key
is the target, the target's secret reference, the kind of caller, the
caller's `sub`, and the time the target's connection settings last
changed (`connection_changed_at`, else `updated_at`). So a call uses only
a connection opened with the secret reference and the other connection
values its own target holds. When the pool keeps a connection with a
newer change time, it closes every connection of the same target with an
older one, for every caller. A call that holds older values does not log
in then: it fails with `SshTargetChangedError`. The pool remembers the
newest change time of each target also after its connections are dropped.
MEHO checks the change time before the secret read, again after it,
again right before each connection attempt (also the attempt to the next
address after a failed one), and again after the login. Only a login
that is already inside the SSH connect when a newer connection is kept
runs to its end; MEHO then closes it, and the pool keeps nothing from
it. These use it:

- **The nine connectors that subclass `SshConnector`**: `bind9`, `hyperv`,
  `linux`, `msad`, `pfsense`, `rke2`, `windows_dns`, `winsrv`, `wsfc`.
  Their operations call `_run_command` (or `_connect`), so they share
  one pool per connector instance.
- **`connectors/_shared/pwsh.py`**: the PowerShell helper that the Windows
  connectors use. It runs its script through the connector's `_run_command`.
- **`connectors/bind9/topology.py`**: reads the BIND files through
  `_run_command`.
- **`connectors/linux/_sudo.py`, `connectors/rke2/_sudo.py` and the bind9
  sudo path**: run sudo commands on the pooled connection with `run_capped`.

These do not use the pool. `ops_firewall_rollback.py` (linux) opens its
own connection with `_dial`, so the rollback does not depend on a pooled
login. `net.ssh_keyscan` only reads host keys and does not log in.

## Dependencies

- `connectors/_shared/cache_key.py` — `target_cache_key`.
- `connectors/_shared/system_operator.py` — `is_system_operator`.

## Known issues

- A read counts for `ttl_seconds` (15 minutes by default). A caller whose
  Vault access is taken away after their read keeps using the cached entry
  for up to that time; then their next read is refused and they get
  nothing.
- The connectors in the table above keep their own caches. Moving them to
  `BaseTokenCache` is follow-up work, one connector per change.
- One list per connector instance and process. A deployment with several
  processes keeps one list per process, like the caches it guards.

## References

- `docs/architecture/connector-auth.md`, § "Cache scoping under
  `shared_service_account`".
- `docs/codebase/connectors-shared-vault-creds.md`, § "Connector cache
  keys" and § "Who may use a cached entry".
- Tests: `backend/tests/test_secret_readers.py`,
  `backend/tests/test_token_cache.py`,
  `backend/tests/test_connector_caches_read_per_caller.py`.
