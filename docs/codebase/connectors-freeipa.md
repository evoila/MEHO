<!--
SPDX-License-Identifier: Apache-2.0
Copyright (c) 2026 evoila Group
-->

# FreeIPA connector (`connectors/freeipa`)

## Overview

The FreeIPA connector reads and changes a Red Hat Identity Management (IdM)
server. IdM is Red Hat's build of FreeIPA. One target is one IPA server.

- Connector ID: `freeipa-jsonrpc-4.x` (product `freeipa`), plus a wildcard
  row, so every `freeipa` target finds it. The supported range is FreeIPA
  `>=4.9,<5.0` (Red Hat Enterprise Linux 8 and later).
- FreeIPA has no OpenAPI description. Its API is JSON-RPC, so the connector
  has typed (hand-written) operations only. Nothing is ingested.
- Forty-three operations. Seventeen read (`safe`, no approval). Twenty-six
  change something, and each change waits until a second person approves:
  - seven change host groups, their members, automember rules and hosts;
  - eleven change sudo commands, sudo rules, access rules (HBAC) and
    password policies;
  - eight change users, user groups and role members.
- No operation takes or returns a password. One makes a password:
  `freeipa.host.create` adds a host with a one-time join password, writes it
  straight to Vault and returns only where it is (see "A new host with a
  one-time join password").

Code: [`backend/src/meho_backplane/connectors/freeipa/`](../../backend/src/meho_backplane/connectors/freeipa/).
Onboarding for operators: [`docs/cross-repo/freeipa-onboarding.md`](../cross-repo/freeipa-onboarding.md).

## Registering targets

```bash
meho targets add <ipa-target-name> --product freeipa --host <ipa-server-name> \
  --secret-ref <vault-path-of-the-ipa-login> --tls-ca-pin "$(cat ca.crt)"
```

- `host` is the IPA server's host name. FreeIPA refuses a request whose
  `Referer` header does not name the server's own host name (HTTP 400). When
  `host` is an IP address or an alias, set `tls_server_name` to the server's
  host name. MEHO then uses it for the `Referer`, for the certificate check
  and as the HTTP `Host` of every request, because FreeIPA answers a request
  with a foreign `Host` with a redirect to its own name. The connection still
  goes to `host`.
- `tls_ca_pin` holds the IPA CA (`/etc/ipa/ca.crt` on the server). IPA signs
  its web certificate with its own CA.
- The Vault secret holds `username` and `password` of an IPA user.
- Only `auth_model=shared_service_account` (or unset) is accepted. Other
  modes raise `NotImplementedError`.

## Key types

| Type | Module | Role |
| --- | --- | --- |
| `FreeipaConnector` | `connector.py` | Login, session cache, `call()`, fingerprint, the handler methods of the reads and host writes |
| `FreeipaAccessWriteOps` | `access_writes.py` | The handler methods of the sudo, access rule and password policy writes; `FreeipaConnector` inherits them |
| `FreeipaIdentityWriteOps` | `identity_writes.py` | The handler methods of the user, group and role writes, and their previews; `FreeipaConnector` inherits them |
| `FreeipaAnswer` | `rpc.py` | A successful answer: `result`, `principal`, `server_version` |
| `FreeipaCommandError` | `rpc.py` | The server answered a command with `error`, or a write did not do all of its change (`NotDone`); names the command, error and text |
| `FreeipaRequestRefusedError` | `connector.py` | HTTP 400; the message names the `Referer` rule |
| `FreeipaTypedOp` | `_op_common.py` | Metadata of one operation, as the registrar passes it on |
| `FreeipaTargetLike` | `session.py` | The target fields the connector reads |

## Control flow

### Registration

`connectors/freeipa/__init__.py` registers the connector twice (versioned and
wildcard) and queues `register_freeipa_typed_operations`. At start-up the
registrar stores every operation of `FREEIPA_TYPED_OPS` with
`source_kind="typed"`.

### Login and session

1. The first call for a credential reads `username` and `password` from Vault
   under the caller's identity (`load_basic_credentials`).
2. `POST /ipa/session/login_password` with the form fields `user` and
   `password`, `Referer: https://<server name>/ipa` and `Accept: text/plain`
   (and `Host: <tls_server_name>` when the target sets it).
   This login runs on the pooled HTTP client directly, so the flight
   recorder never records it.
3. The answer sets the session cookies. The connector keeps them and sends
   them as one `Cookie` header on every call. Every call builds the
   `Referer` (and the `Host`) from its own target, so two targets that share
   one session each send their own.
4. The session is cached per credential (`credential_cache_key`: tenant,
   secret and host). The cache is read without a lock. A login takes the
   lock of its own credential only, so a login that hangs for one IPA server
   never holds up a call for another credential or another tenant. A cached
   session goes to a caller only after that caller's own Vault read of the
   target's secret passed once in this process (`SecretReaders`, see
   [connectors-shared-secret-readers.md](connectors-shared-secret-readers.md)).
   A caller whose read is refused gets no session. `invalidate_credentials`
   drops the session and forgets who has read the secret, after a failed
   login or a target change. A call as MEHO's system identity never reads a
   cached session.
5. A refused login answers 401 and names the reason in
   `X-IPA-Rejection-Reason` (for example `invalid-password`,
   `password-expired`, `user-locked`). The error message carries the reason,
   cut to 200 characters. A reason that repeats the password, as is or
   encoded, is left out. The login answer is read through the shared
   response byte cap; a larger answer fails the login.
   A 400 at login raises `FreeipaRequestRefusedError`.

### One command

`FreeipaConnector.call(target, operator, command, args, options)`:

1. Builds `{"method": command, "params": [args, options], "id": 0}`. Options
   with value `None` are left out. `version` is always `2.257`, the API
   version the connector was written for. The server checks only the major
   part (`2`), so an older 4.x server accepts it too.
2. Sends it with `_post_json` (no retry, recorded by the flight recorder with
   the shared redaction; the `Cookie` header is not stored).
3. A 400 raises `FreeipaRequestRefusedError`. Every other HTTP error goes to
   the dispatcher as it is. On a 401 (an expired session) the dispatcher
   calls `invalidate_session(target, rejected=<request>)` and runs the call
   once more. The session is dropped only when the rejected request sent it,
   and the pooled client's cookie jar is cleared.
4. `unwrap_answer` raises `FreeipaCommandError` when `error` is set (FreeIPA
   still answers HTTP 200 then). Otherwise it returns the decoded `result`,
   the `principal` and the server `version`.
5. `decode_values` turns FreeIPA's tagged values into text:
   `{"__datetime__": "20261029120000Z"}` becomes `"2026-10-29T12:00:00Z"`,
   `{"__dns_name__": "x."}` becomes `"x."`. `__base64__` values stay as they are.

### Version

`fingerprint()` runs `ping`. Its summary is `IPA server version <v>. API
version <v>`. `version` is the server version; `extras` holds `api_version`
and `principal`. A failure gives `reachable=False` with the error. A 401 drops
the session first. `probe()` uses the same read.

### The reads

Bodies are in `reads.py`, metadata in `ops_directory.py` and `ops_access.py`.
A list read returns `{rows, total, truncated}` and sends `sizelimit` (default
100, at most 2,000). A read of one object returns `{entry}`. Rows and entries
keep FreeIPA's own attribute names; most values are lists. Members are in
keys named `<attribute>_<object type>`, for example `member_host`.

| Operation | Command | Group | Parameters |
| --- | --- | --- | --- |
| `freeipa.about` | `ping` | `server` | none |
| `freeipa.host.list` | `host_find` | `hosts` | `text`, `hostgroup` (sent as `in_hostgroup`), `limit` |
| `freeipa.host.show` | `host_show` | `hosts` | `fqdn` |
| `freeipa.hostgroup.list` | `hostgroup_find` | `hosts` | `text`, `limit` |
| `freeipa.hostgroup.show` | `hostgroup_show` | `hosts` | `name` |
| `freeipa.user.list` | `user_find` | `identity` | `text`, `limit` (active users only) |
| `freeipa.user.show` | `user_show` | `identity` | `uid` |
| `freeipa.group.list` | `group_find` | `identity` | `text`, `limit` |
| `freeipa.group.show` | `group_show` | `identity` | `name` |
| `freeipa.role.list` | `role_find` | `identity` | `text`, `limit` |
| `freeipa.role.show` | `role_show` | `identity` | `name` |
| `freeipa.pwpolicy.show` | `pwpolicy_show` | `identity` | `group` (none: the global policy) |
| `freeipa.sudorule.list` | `sudorule_find` | `access` | `text`, `limit` |
| `freeipa.sudorule.show` | `sudorule_show` | `access` | `name` |
| `freeipa.hbacrule.list` | `hbacrule_find` | `access` | `text`, `limit` |
| `freeipa.hbacrule.show` | `hbacrule_show` | `access` | `name` |
| `freeipa.hbac.test` | `hbactest` | `access` | `user`, `host` (sent as `targethost`), `service`, `rules` |

`freeipa.hbac.test` returns `{granted, matched, notmatched, warnings, errors}`.
`granted` is FreeIPA's `value`. FreeIPA's `warning` and `error` lists are
renamed, so they cannot be mistaken for a failed call.

`freeipa.pwpolicy.show` carries the tag `pwpolicy`, not `password`. A tag
with a secret word such as `password` makes MEHO treat the op as one that
sends a secret, and then MEHO hides FreeIPA's error text. This read sends
only a group name, so its errors (such as `NotFound`) stay visible.

### The host writes

Bodies are in `writes.py`, metadata in `ops_host_writes.py`. All six are in
the `hosts` group and carry the tag `write`. Every write has
`requires_approval: true`: the dispatcher runs the body only after a second
person approved. A change and a delete are `dangerous`.
`_op_common.write_op` builds the metadata of every write.

| Operation | Command | Risk level | Parameters | Returns |
| --- | --- | --- | --- | --- |
| `freeipa.hostgroup.create` | `hostgroup_add` | `dangerous` | `name`, `description` | `{entry}` |
| `freeipa.hostgroup.member.add` | `hostgroup_add_member` | `dangerous` | `name`, `hosts` (sent as `host`), `hostgroups` (sent as `hostgroup`); at least one of the two | `{entry, completed}` |
| `freeipa.automember.rule.create` | `automember_add` with `type=hostgroup` | `dangerous` | `hostgroup`, `description` | `{entry}` |
| `freeipa.automember.condition.add` | `automember_add_condition` with `type=hostgroup` | `dangerous` | `hostgroup`, `key`, `inclusive_regex`, `exclusive_regex` (sent as `automemberinclusiveregex`, `automemberexclusiveregex`); at least one of the two | `{entry, completed}` |
| `freeipa.host.delete` | `host_del` | `dangerous` | `fqdn`, `updatedns` (default false) | `{deleted, warnings}` |
| `freeipa.hostgroup.delete` | `hostgroup_del` | `dangerous` | `name` | `{deleted, warnings}` |

- Adding a member never creates a host. A host must exist in FreeIPA first.
- FreeIPA names an automember rule after the host group it fills, so the
  parameter is `hostgroup`. A rule acts on hosts that are added after it.
- A delete sends one name and no `continue`, so a missing object is
  FreeIPA's `NotFound` error. `warnings` holds FreeIPA's messages, for
  example that `updatedns` found no DNS records to remove.
- FreeIPA itself refuses to delete an IPA server or the host group
  `ipaservers`. A host delete also deletes the host's services and revokes
  its certificates.

### A new host with a one-time join password

`freeipa.host.create` adds a host so that a new machine can join the domain
once, and nobody sees the join password. The body and the approval preview
are in `host_create.py`, the metadata in `ops_host_create.py`, the op class
in `op_classes.py`.

| Operation | Command | Risk level | Parameters | Returns |
| --- | --- | --- | --- | --- |
| `freeipa.host.create` | `host_add` with `random=true` | `dangerous` | `host` (a fully qualified DNS name), `description`, `force` (default false) | `{host, created, otp_ref, vault_version}` |

- **Record.** `requires_approval: true`. The op class is `credential_mint`
  (declared in `op_classes.py`), so the credential kind is `mint`: no grant
  or run approval covers the call, and a person approves each one. It
  carries `changes_rights` (it makes a login for a machine), and declares
  `effect=change`, `deletes=false`, `cannot_be_undone=false` (a host delete
  takes it back), `runs_caller_code=false`, `turns_off_safeguard=false` and
  `interrupts_service=false`.
- **The password.** FreeIPA makes the one-time password and returns it in
  `randompassword` of the new entry. The body removes `randompassword` and
  `userpassword` from the answer at once and writes the password to Vault
  (`vault_client_for_operator`, `create_or_update_secret`), as
  `rke2.token.rotate` does:

  | | |
  | --- | --- |
  | Mount | `secret` |
  | Path | `tenants/<tenant_id>/freeipa/<IPA target id>/join/<host>` |
  | Field | `otp` |

  The target is named by its id, so two targets never share a path. The
  host name is in lower case, as FreeIPA stores it. Its schema allows only a
  DNS name, so the path has no `#`, `%`, `.` or `..` part, which
  `secret_env` would refuse.
- **Whose Vault login writes.** The write uses the Vault login of whoever
  runs the approved call: the person who runs it from an approval surface
  (console, CLI or API), or the asking agent on its own resume
  (`docs/codebase/approvals.md`). That login needs `create` and `update` on
  the path; `update` matters when a secret was at the path before, for
  example after the soft delete of an earlier join. The write runs through
  `to_thread_checked`, so a login that was blocked while the call ran cannot
  send it.
- **Before `host_add`** (`_check_reference`), the path must be one that
  `secret_env` reads from Vault on this install. A path without a store name
  is read from the install's default store, so that store must be Vault
  (`split_credential_ref`); then the path gets the tenant check that
  `secret_env` runs (`check_param_secret_ref`). When either fails (another
  `VAULT_KV_TENANT_SCOPE_PREFIX`, or `CREDENTIAL_BACKEND=gsm`, also when
  `GSM_PARAM_ALLOWED_PROJECTS` lists `tenants`), the call stops with
  `vault_credentials_read_error`, and nothing changes in FreeIPA or Vault.
- **The answer.** `otp_ref` is `<path>#otp`: the form `secret_env` of
  `linux.script.run` takes. It is never the password. It goes to whoever
  runs the approved call. The stored result of the approval request keeps no
  answer of a `credential_mint` call. A requester whose call another person
  ran asks that person for `otp_ref` and `vault_version` and uses only
  these. Without that answer the outcome is unknown, and nothing is
  deleted. A time in `vault.kv.versions` cannot tell which request wrote a
  version: with `delete_version_after` set, a good write has a
  `deletion_time` in the future.
- **When `host_add` fails** (for example `DuplicateEntry`: the host exists
  already, or `DNSNotARecordError`: the name is not in DNS and `force` is
  false), the call fails with FreeIPA's error, and MEHO does not log in to
  Vault.
- **When the Vault write fails** after the host was added, the answer says
  so: `created: true`, `otp_ref: null`, `vault_version: null`, `vault_error`
  (the class name of the error, never its text) and `next_step` (delete the
  host with `freeipa.host.delete`, then try again). The password is never
  returned as a fallback. A log line `freeipa_join_password_not_stored`
  names the target, the host and the error class.
- **No trace holds it.** The flight recorder records FreeIPA's answer before
  the body sees it. The op class `credential_mint` makes the recorder leave
  out both bodies of this call. On top of that, the connector's
  `trace_response_body` masks `randompassword` and `userpassword` in every
  FreeIPA answer it records: the shared trace scrub does not count these
  names as secret names. Other answers are recorded as before.
- **The approval card** shows `{host, force, vault_mount, vault_path,
  note}`, plus `description` when it is given. The note says: "The password
  goes to Vault. The answer holds only its path." The preview reads only the
  parameters, the target's id and the requester's tenant (an approved call
  runs in the same tenant), so it needs no live connector.

The join. A person runs the reviewed script
`connectors/freeipa/scripts/join-client.sh` on the new machine with one
approved `linux.script.run`:

1. `secret_env` `{"IPA_OTP": "<otp_ref>"}`: MEHO reads the password from
   Vault at run time and sends it to the script over standard input, never
   on MEHO's command line, the approval card or the audit row.
2. `env`: `IPA_SERVER`, `IPA_DOMAIN`, `IPA_REALM` and `IPA_HOSTNAME`. The
   `linux.script.run` card shows every `env` value to a person, so the
   approver sees which IPA server gets the password. (`arguments` would
   show only their size.)
3. `use_sudo: true`, `script_ref` (the script's path in this repository)
   and `expected_sha256` (its SHA-256). The card then shows that the script
   matches the reviewed copy. The hash is on the onboarding page.

The script stops with exit code 2 when one of the four values or the
password is missing or empty. Otherwise it runs `ipa-client-install
--unattended --password "$IPA_OTP" --server … --domain … --realm …
--hostname …` with no standard
input, keeps its output, replaces the password in it with `<hidden>` (a bash
replacement, so the value is on no other command line), prints it, and ends
with the installer's exit code (0 joined, 3 already joined). The password is
on the installer's command line for the few seconds of the join; the owner
accepted this for one-time passwords (decision of 1 December 2026 on #5358).
FreeIPA 4.13 overwrites it with `X` in its own process list, keeps it out of
its log, and passes it on to `ipa-join -w` for the join. The script needs a
`linux.script.run` with `use_sudo`, because `ipa-client-install` runs as
root. The steps for a person are in
[`docs/cross-repo/freeipa-onboarding.md`](../cross-repo/freeipa-onboarding.md).

### The user, group and role writes

The bodies are methods of `FreeipaIdentityWriteOps` in `identity_writes.py`;
`FreeipaConnector` inherits them. The metadata is in
`ops_identity_writes.py`. All eight are in the `identity` group and wait
for approval. Adding role members is `dangerous`: a
member of a role gets all of its rights. This follows the
proposal of Task #5360; a person may change it.

| Operation | Command | Risk level | Parameters | Returns |
| --- | --- | --- | --- | --- |
| `freeipa.user.create` | `user_add` | `dangerous` | `login`, `first_name` (sent as `givenname`), `last_name` (sent as `sn`), `mail` | `{entry}` |
| `freeipa.user.password_expiry.set` | `user_mod` | `dangerous` | `login`, `expires` (sent as `krbpasswordexpiration`) | `{entry}` |
| `freeipa.user.disable` | `user_disable` | `dangerous` | `login` | `{disabled}` |
| `freeipa.group.create` | `group_add` | `dangerous` | `name`, `description` | `{entry}` |
| `freeipa.group.member.add` | `group_add_member` | `dangerous` | `name`, `users` (sent as `user`), `groups` (sent as `group`); at least one of the two | `{entry, completed}` |
| `freeipa.role.member.add` | `role_add_member` | `dangerous` | `name`, `users`, `groups`, `hosts`, `hostgroups` (sent as `user`, `group`, `host`, `hostgroup`); at least one | `{entry, completed}` |
| `freeipa.user.delete` | `user_del` | `dangerous` | `login` | `{deleted, warnings}` |
| `freeipa.role.delete` | `role_del` | `dangerous` | `name` | `{deleted, warnings}` |

- No parameter holds a password, and the parameter schemas refuse any other
  parameter, so `password`, `userpassword` and `random` are refused before
  any call. `user_add` is sent with neither `userpassword` nor `random`: the
  new user has no password until an administrator sets one. The ops carry no
  tag `password`, because it would hide FreeIPA's error text.
- `expires` is a UTC time such as `2030-01-01T00:00:00Z`. The body sends it
  in FreeIPA's date form (`{"__datetime__": "20300101000000Z"}`) and refuses
  a time that is not in the future, before any call. A password that an
  administrator sets runs out at once; a past date would do the same.
- Adding a member never creates a user, group or host. A member that does
  not exist is in `failed`, so the call fails and names it (see below).
- A delete sends one name, no `continue` and no `preserve`, so the user is
  deleted for good, and a missing object is FreeIPA's `NotFound` error. The
  delete bodies share `run_delete` in `_write_common.py` with the host
  deletes. FreeIPA itself refuses to delete the last administrator.
- `user_disable` fails with FreeIPA's error when the user is disabled
  already.

### The sudo, access rule and password policy writes

The bodies are methods of `FreeipaAccessWriteOps` in `access_writes.py`;
`FreeipaConnector` inherits them, so the dispatcher binds each one to the
live connector. The metadata is in `ops_access_writes.py`. All eleven are
`dangerous` and wait for approval. The password policy
write is in the `identity` group, next to its read; the others are in the
`access` group.

| Operation | Command | Parameters | Returns |
| --- | --- | --- | --- |
| `freeipa.sudocmd.create` | `sudocmd_add` | `command` (the full path of the program), `description` | `{entry}` |
| `freeipa.sudorule.create` | `sudorule_add` | `name`, `description` | `{entry}` |
| `freeipa.sudorule.user.add` | `sudorule_add_user` | `name`, `users` (sent as `user`), `groups` (sent as `group`); at least one of the two | `{entry, completed, external}` |
| `freeipa.sudorule.host.add` | `sudorule_add_host` | `name`, `hosts` (sent as `host`), `hostgroups` (sent as `hostgroup`); at least one of the two | `{entry, completed, external}` |
| `freeipa.sudorule.command.add` | `sudorule_add_allow_command` | `name`, `commands` (sent as `sudocmd`) | `{entry, completed}` |
| `freeipa.hbacrule.create` | `hbacrule_add` | `name`, `description` | `{entry}` |
| `freeipa.hbacrule.user.add` | `hbacrule_add_user` | `name`, `users`, `groups`; at least one of the two | `{entry, completed}` |
| `freeipa.hbacrule.host.add` | `hbacrule_add_host` | `name`, `hosts`, `hostgroups`; at least one of the two | `{entry, completed}` |
| `freeipa.hbacrule.service.add` | `hbacrule_add_service` | `name`, `services` (sent as `hbacsvc`), `service_groups` (sent as `hbacsvcgroup`); at least one of the two | `{entry, completed}` |
| `freeipa.hbacrule.disable` | `hbacrule_disable` | `name` | `{disabled}` |
| `freeipa.pwpolicy.set` | `pwpolicy_mod` | `group` (none or `global_policy`: the global policy) and at least one setting | `{entry}` |

- A new sudo rule or access rule is enabled but empty, so it allows nothing
  until it gets members. A sudo rule's commands run as root.
- `sudorule_add_allow_command` takes only the paths of sudo command objects,
  so `freeipa.sudocmd.create` comes first.
- A sudo rule keeps a user, group or host name that FreeIPA does not know as
  an external name (`externaluser`, `externalhost`), and FreeIPA counts it
  as added. That is how a sudo rule names a local user. The sudo bodies
  return these names in `external`, so a typo is visible. FreeIPA keeps
  the name in lower case. A group also counts when it is kept with sudo's
  group prefix (`%<group>`), for example a group from a trusted domain.
  Users and groups are matched separately. An access rule has no external
  names: an unknown name is in `failed`.
- `hbacrule_disable` answers `result: true` also for a rule that was
  disabled already.
- `freeipa.pwpolicy.set` sends only the settings given:

  | Parameter | `pwpolicy_mod` option |
  | --- | --- |
  | `max_life_days` | `krbmaxpwdlife` |
  | `min_life_hours` | `krbminpwdlife` |
  | `history_size` | `krbpwdhistorylength` |
  | `min_classes` | `krbpwdmindiffchars` |
  | `min_length` | `krbpwdminlength` |
  | `max_failures` | `krbpwdmaxfailure` |
  | `failure_reset_seconds` | `krbpwdfailurecountinterval` |
  | `lockout_seconds` | `krbpwdlockoutduration` |
  | `priority` | `cospriority` (only with `group`; the schema refuses it without) |

  FreeIPA answers `EmptyModlist` when the policy has these values already,
  and `NotFound` when the group has no policy of its own. The op has no tag
  `password`: with it, MEHO would treat the op as one that sends a secret
  and hide FreeIPA's error text.

#### A change that did not happen is never "ok"

FreeIPA answers many writes with success and lists what it could not do in
`failed`. Every write checks it with `check_done` in `_write_common.py`:

- `hostgroup_add_member` and the sudo rule and access rule add-member
  commands list each member with FreeIPA's reason, by attribute and object
  type:
  `{"member": {"host": [["web99.example.test", "no such entry"]]}}`. A host
  that is already a member is listed too (`This entry is already a member`).
- `automember_add_condition` lists conditions under
  `{"failed": {"automemberinclusiveregex": [...]}}`. A condition that the
  rule already has is not listed; FreeIPA only counts it as not added.
- A delete lists names under `result.failed`.

When `failed` has an entry, or when FreeIPA's `completed` count is lower than
the number of members or conditions sent, the write raises
`FreeipaCommandError` with the name `NotDone`. The message says how many
changes FreeIPA made and names each one it did not make, with FreeIPA's
reason. So the dispatcher answers with an error and the audit row says
`error`, also when FreeIPA made part of the change.

#### The approval previews

`writes.py` registers a preview builder for `freeipa.host.delete`
(`register_preview_builder`). When the call waits for approval, the builder
runs `host_show` with the requester's login and stores
`{host, hostgroups, indirect_hostgroups, updatedns}` in the approval
request, so the approver sees which host groups the host leaves. When
`host_show` fails (for example `NotFound`), the request still waits, and the
approval request says the preview is unavailable and why. Without a live
connector (`preview_operation`) the builder declines.

`host_create.py` registers the preview of `freeipa.host.create`:
`{host, force, vault_mount, vault_path, note}`, plus `description` when it
is given (see "A new host with a one-time join password"). It calls no
vendor system. The op class `credential_mint` turns off the generic echo of
the parameters, so this builder is all the approver sees of the call.

`access_writes.py` registers two more:

- `freeipa.hbacrule.disable` stores `{rule}`. For `allow_all` (in any
  case), FreeIPA's default rule that lets every user use every service on
  every host, it runs `hbacrule_find` with `ipaenabledflag=true`,
  `pkey_only` and `sizelimit` 2,000, and stores
  `{rule, warning, other_enabled_rules, truncated}`. The warning says that
  only the other enabled rules let users in after the change; when there is
  none, it says that no IPA user can log in to any host that uses IPA. For
  `allow_all` the builder declines without a live connector, and a failed
  read gives the "preview unavailable" marker, as for a host delete.
- `freeipa.pwpolicy.set` stores `{policy, changes}`. For the global policy,
  `policy` is `global_policy` and a `warning` says that the policy applies
  to every user whose groups have no policy of their own. The global policy
  is the one without `group`, and also with `group` `global_policy` in any
  case: FreeIPA builds the policy's LDAP name from the group name, and that
  name is the global policy. It reads only the parameters, so it needs no
  live connector.

`identity_writes.py` registers three more. Each runs a `*_show` command with
the requester's login, and declines without a live connector:

- `freeipa.user.delete` stores `{user, groups, indirect_groups, roles}`
  (`user_show`), so the approver sees what the user leaves.
- `freeipa.role.delete` stores `{role, privileges, members}` (`role_show`).
  `members` holds `users`, `groups`, `hosts` and `hostgroups`.
- `freeipa.role.member.add` stores `{role, privileges, new_members}`
  (`role_show`), so the approver sees which rights the new members get.

When the read fails (for example `NotFound`), the request still waits, and
the approval request says the preview is unavailable and why.

The other writes show the generic echo of their parameters.

## Dependencies

- `adapters/http.py` (`HttpConnector`): pooled client, address checks, TLS
  pin, `_post_json`, flight recorder.
- `_shared/vault_creds.py` (`load_basic_credentials`), `_shared/cache_key.py`,
  `_shared/rejected_token.py`, `_shared/vcf_auth.py`
  (`session_establish_auth_error`, `is_acceptable_auth_model`).
- `operations/typed_register.py` (`register_typed_operation`).

## Tests

- `backend/tests/test_connectors_freeipa.py`: login, headers, session reuse,
  re-login after 401, one lock per credential, error messages, system
  identity, fingerprint, probe, registration, no password or session cookie
  in results and traces.
- `backend/tests/test_connectors_freeipa_rpc.py`: the wire helpers (request
  body, answer, value decoding, `ping` summary).
- `backend/tests/test_connectors_freeipa_reads.py`: every read's command,
  arguments, options and answer shape; invalid parameters are refused before
  any call.
- `backend/tests/test_connectors_freeipa_writes.py`: every host write waits
  for approval; the host delete preview; each write's command, arguments,
  options and answer shape after approval; `failed` entries and a low
  `completed` count fail the call and are named; invalid parameters are
  refused before any call.
- `backend/tests/test_connectors_freeipa_host_create.py`: the record of
  `freeipa.host.create` (op class, credential kind, facts); the approval
  card; the password goes to Vault at the tenant path and is in neither the
  result, the logs, the audit row nor the trace, also when the Vault write
  fails; a FreeIPA error writes nothing to Vault; two targets with alike
  names get two paths; a path that `secret_env` would refuse stops the call
  before any change; `otp_ref` is a reference `secret_env` takes; the trace
  mask; and the join script (its hash on the onboarding page, the three
  places that use the password, no print of it, the documented call passes
  the `linux.script.run` checks and its card shows the IPA server, and runs
  with a fake installer, also with each value empty).
- `backend/tests/test_connectors_freeipa_access_writes.py`: the same for the
  sudo, access rule and password policy writes, plus the external names of
  a sudo rule, the `allow_all` preview with and without other enabled
  rules, and the global password policy warning.
- `backend/tests/test_connectors_freeipa_identity_writes.py`: the same for the
  user, group and role writes, plus the three previews and their failed
  reads, an expiry date in the past, and a password parameter that is refused
  and never shown.
- `backend/tests/test_connectors_freeipa_spec_reconcile.py`: the command
  names against FreeIPA's `API.txt` (skips until the file is on the spec
  shelf; see `docs/decisions/spec-reconcile-guards-standard.md`).
- Shared fixtures: `backend/tests/_freeipa_fixtures.py`.

## Known issues

- No live proof yet. The lab proofs of the reads (#5357), of the host
  writes (#5359), of the sudo, access rule and password policy writes
  (#5361), of the user, group and role writes (#5360) and of the host with
  a one-time join password (#5358) run on a lab IdM server. The proof of
  #5360 also checks which attributes `user_mod` returns for the expiry
  date. The proof of #5358 also checks that the join password is not in
  `/var/log/ipaclient-install.log` on the new machine.
- There is no operation that makes a new one-time password for a host that
  exists already (`host_mod --random`).
- The Vault path of the join password uses the default tenant layout
  `tenants/<tenant_id>/`, like `rke2.token.rotate`. On an install with
  another `VAULT_KV_TENANT_SCOPE_PREFIX`, or with `CREDENTIAL_BACKEND=gsm`,
  `freeipa.host.create` stops before any change (see "Before `host_add`").
- The text of the `hosts` group does not name `freeipa.host.create` yet: a
  change to text the AI already reads waits for a switch
  (`docs/codebase/backend.md`). The operation's own summary and
  description say what it does.
- There are no writes that remove a member from a group or a role, enable a
  disabled user again, or change a user's other attributes.
- There are no writes that remove a member from a sudo rule or an access
  rule, enable a rule again, or delete one. To undo a typo in `external`,
  use the `ipa` command on the server for now.
- `freeipa.pwpolicy.set` covers the Kerberos settings and `priority`. The
  password quality settings of FreeIPA 4.9 and later (`maxrepeat`,
  `maxsequence`, `dictcheck`, `usercheck`, the credits) and the grace
  login limit are not offered yet. It cannot make a new group policy
  (`pwpolicy_add`).
- There is no read of automember rules yet. An agent sees a rule's
  conditions only in the answer of `freeipa.automember.condition.add`.
- Adding a host that is already a member fails, because FreeIPA lists it in
  `failed`. The message names it with FreeIPA's reason.
- FreeIPA's answer to an expired session is a 401 by its source code
  (`ipaserver/rpcserver.py`, `need_login`). The lab proof is still to
  confirm it.
- A target that points at a load balancer in front of several IPA servers
  fails the `Referer` check: each server accepts only its own host name.
  Use one target per server.
- The reads return FreeIPA's default attributes, not `--all`. An attribute
  that FreeIPA shows only with `--all` is not shown yet.

## What a target needs

`FreeipaConnector` declares what a target of this product needs. The core only reads it; no login code changed.

- Default port: 443.
- Extra settings: `scheme` (optional choice, `https` or `http`, default `https`). The HTTP client reads it to build the address it sends the login and the calls to.
- Login: One way, `password`: `username` and `password`, read by `load_basic_credentials` for the JSON-RPC login. The `Referer` host comes from the target's own `tls_server_name` column, so it is not an extra setting.
- Test read: `freeipa.about` (a `safe` read that needs no input).

The declaration is on this class only. See [connector-target-form.md](connector-target-form.md).

## References

- FreeIPA JSON-RPC usage: `doc/api/jsonrpc_usage.md` in
  [`freeipa/freeipa`](https://github.com/freeipa/freeipa), release 4.13.4.
- FreeIPA `API.txt`, release 4.13.4 (506 commands, API version 2.257).
- Initiative #4772, Tasks #5357 (reads), #5359 (host writes), #5361
  (sudo, access rule and password policy writes), #5360 (user, group and
  role writes) and #5358 (a host with a one-time join password).
- `ipa-client-install(1)` and `ipaclient/install/client.py` in
  [`freeipa/freeipa`](https://github.com/freeipa/freeipa), release 4.13.4:
  `--password` without `--principal` is a one-time (bulk) password; exit
  code 3 means the machine is joined already.
