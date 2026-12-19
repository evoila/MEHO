# Write a connector package

A connector package adds a connector to MEHO from a repository of your
own. You write the connector against the **connector kit**: one small
Python module with the MEHO names a package may use. MEHO then runs the
package's operations like the ones it ships itself.

This page is for people who write a connector. If you run MEHO and want
to use connectors, start with [Do real work](../guides/index.md).

!!! note "Words used on this page"

    - **Wheel:** a built Python package file (`.whl`).
    - **Connector package:** a wheel that adds one or more connector
      folders under `meho_backplane/connectors/`.
    - **Connector kit:** the module `meho_connector_kit`, from the package
      `meho-connector-kit`. It holds the MEHO names a package may import.
    - **Kit version:** the version of `meho-connector-kit`, for example
      1.0. It is not the MEHO release number.
    - **Range:** the kit versions your package fits, for example
      `>=1.0,<2`.
    - **Overlay image:** a new image built from the public MEHO image,
      with connector packages added.

## 1. What you build

You build a wheel with one folder under `meho_backplane/connectors/`, for
example `meho_backplane/connectors/example_widget/`. The wheel has no
other files. The folder holds:

- the connector class, which talks to the vendor's API;
- the operations: hand-written functions that MEHO runs when an agent or
  a person calls them.

MEHO runs your operations the same way as its own. Each call goes through
MEHO's policy check, waits for a person's approval when it must, is
written to the audit log, has secret values removed from its answer, and
gets a result handle (a link to the stored result) when the answer is a
long list. Your code does none of this.

There are two ways to bring a package into MEHO:

- **Tier 1: your own image.** You build an overlay image for your own
  install. evoila does not sign it.
- **Tier 2: an image evoila signs.** Only for evoila's own packages. A
  person reviews each package version before evoila signs the image.

## 2. Start from the template folder

The template folder is
[`templates/connector-package/`](https://github.com/evoila/meho/tree/main/templates/connector-package)
in the MEHO repository. It holds a small working sample connector, its
tests and its `pyproject.toml`.

1. Copy the folder into a repository of your own.
2. Rename the made-up names: the package name `example-connectors`, the
   folder `example_widget`, the product `example` and the
   implementation id `example-widget`.
3. Replace the made-up widget API with the API of your product.

## 3. The connector kit

Your package imports MEHO only through one module:

```python
import meho_connector_kit as kit
```

The kit version this page describes: **1.19**.

The names below are the promise. Every other MEHO module is private. It
can change in any MEHO release, without notice. A module whose path has a
part that starts with an underscore is private by its name too.

| Group | Name | What a package uses it for |
|---|---|---|
| Register | `register_connector_v2` | Register the connector class under its product, version and implementation id. |
| Register | `register_typed_op_registrar` | Queue the function that registers your operations when MEHO starts. |
| Register | `register_typed_operation` | Register one operation: the shape of its inputs and its answer, its risk level, whether it waits for approval, and its texts for agents. |
| Register | `register_connector_catalog` | Bring the catalog rows of your package: for a product and version, the vendor API file MEHO can load, the ingest profile, and the safety overlay for the operations made from that file. |
| Register | `register_retired_operations` | List the operations a later version of your package removed, so MEHO deletes their stored rows at start. |
| Register | `RetiredOp` | One entry of that list: product, version, implementation id and operation id. |
| Register | `CALLER_ADDRESS_MARKER` | The schema keyword `x-meho-caller-address`. Put `CALLER_ADDRESS_MARKER: True` on each input that holds an address MEHO connects to. See "An input that holds an address" below. |
| Register | `SWITCH_MARKER` | The schema keyword `x-meho-switch`. Put `SWITCH_MARKER: FILE_REF_PARAMS_SWITCH` on an input that stays hidden until a MEHO switch is on. While the switch is off, MEHO shows no trace of the input and refuses a call that gives it, like any unknown input. |
| Register | `FILE_REF_PARAMS_SWITCH` | The name of the switch for the file inputs. It is the only switch name MEHO knows today. A keyword with another name stops the operation from registering. |
| Register | `EmbeddingService` | The type of the `embedding_service` value that MEHO hands to your registering function. Pass it on unchanged. |
| Connector | `Connector` | The base class of every connector. |
| Connector | `HttpConnector` | The base class for an HTTP API. It brings MEHO's checks for TLS (secure, encrypted connections), addresses, redirects and answer size. |
| Connector | `Target` | The target fields a connector may read. |
| Connector | `TargetField` | One extra setting of a target, for `target_fields`. Needs kit 1.6 or higher. |
| Connector | `CredentialWay` | One way to log in, with the fields of its secret, for `credential_ways`. Needs kit 1.6 or higher. |
| Connector | `CredentialField` | One field of the secret of a `CredentialWay`. Needs kit 1.6 or higher. |
| Answers | `FingerprintResult` | The answer of `fingerprint`: the detected product and version. |
| Answers | `ProbeResult` | The answer of `probe`: can MEHO reach the target. |
| Answers | `OperationResult` | The answer of `execute`. |
| Answers | `AuthModel` | How a target logs in. |
| Errors | `ConnectorUpstreamError` | The vendor answered with an error status. |
| Errors | `ConnectorAuthError` | The vendor refused the credential. |
| Errors | `AUTH_REASON_MISSING_RIGHT` | The `reason` of a `ConnectorAuthError` at sign-in when the vendor accepted the credential, but the account lacks a right. Needs kit 1.11 or higher. |
| Errors | `ConnectorOwnMessage` | Mark an error type whose message the connector wrote itself, so MEHO shows it also for an operation that sends a secret. |
| Errors | `CredentialsReadError` | MEHO could not read the target's secret. |
| Errors | `VaultCredentialsReadError` | MEHO could not read the target's secret from Vault. |
| Errors | `VaultClientError` | MEHO could not log in to Vault for the caller. |
| Errors | `OperatorTokenRequiredError` | A call needs a person's sign-in and has none. Raise it when your connector needs the target's secret and the caller is MEHO's own caller, for example a scheduled run. It is a `VaultCredentialsReadError`, for any secret store. Needs kit 1.14 or higher: `meho-connector-kit>=1.14,<2`. |
| Caller | `Operator` | The person or agent who called. Pass it on. |
| Caller | `synthesise_system_operator` | MEHO's own caller, for checks that run without a person. |
| Caller | `is_system_operator` | Check if the caller is MEHO's own caller. |
| Secrets | `load_vault_secret_data` | Read the target's secret from Vault, as the caller. |
| Secrets | `load_param_secret_data` | Read a secret that an operation input names, after MEHO checks that the caller may name it. |
| Secrets | `strip_credential_value` | Clean a secret value, for example remove a new line at the end. |
| Secrets | `is_acceptable_auth_model` | Check that the target uses the shared service account login. |
| Secrets | `target_cache_key` | A cache key for one target that keeps tenants apart. |
| Approvals | `PreviewContext` | What a preview gets: the target, the caller, the inputs and the connector. |
| Approvals | `PreviewBuilder` | The type of a preview: it shows a person what a change will do, while the change waits for approval. |
| Approvals | `register_preview_builder` | Register a preview for one operation. |
| Approvals | `PermissionPreflight` | The type of a check that runs while a change waits: may the caller make it? |
| Approvals | `register_permission_preflight` | Register such a check for one operation. |
| Approvals | `declare_op_classes` | Declare the exact class of an operation whose op id does not tell it: a read whose answer holds a secret (`credential_read`), a change that makes a new credential (`credential_mint`), a change that sets a password, key, token or certificate (`credential_write`), a call that carries or sends a secret but writes none (`credential_use`), or a change whose op id ends in no write word (`write`). Call it at import. Needs kit 1.18 or higher. |
| Approvals | `declare_per_call_approval` | Mark the operations that a person approves call by call, for example one that adds a member to a directory group. No standing grant and no run approval covers them. Call it at import. Needs kit 1.18 or higher. |
| Approvals | `declare_root_shell` | Mark the operations that change a host by running a command or script as root, for example over SSH with `sudo`. A run approval of an automation run never covers them: a person approves each call. |
| Requests | `build_http_client` | Build an `httpx.AsyncClient` that checks the caller's block before each request. The one way your package builds an `httpx` client. See "A client your package builds" below. Needs kit 1.12 or higher. |
| Requests | `check_before_send` | The check of a caller's block right before a request goes out. Call it right before each call of a client that is not `httpx`. See "A client your package builds" below. Needs kit 1.8 or higher. |
| Requests | `PrincipalBlockedStepError` | The refusal that `check_before_send` raises when the caller is blocked. Let it pass: do not retry it and do not turn it into a vendor error. Needs kit 1.8 or higher. |
| Requests | `require_authenticated_tls` | Check that a target is reached over HTTPS with a checked certificate, before you read its secret. It returns an `AuthenticatedTls`. See "HTTPS before the credential" below. Needs kit 1.19 or higher. |
| Requests | `AuthenticatedTls` | The answer of `require_authenticated_tls`: an SSL context that checks the certificate, and the name the certificate must match. Needs kit 1.19 or higher. |
| Requests | `InsecureTransportError` | The refusal of `require_authenticated_tls`: the target would send its secret in plain text or without a certificate check. Let it pass. Needs kit 1.19 or higher. |
| Requests | `login_request` | Name the requests sent inside it as a login, so they follow a redirect on the same address. See "Logins and redirects" below. Needs kit 1.13 or higher. |
| Requests | `send_login_request` | Send one login request for a target through the client of `HttpConnector`, named as a login. See "Logins and redirects" below. Needs kit 1.13 or higher. |
| Audit | `compute_audit_digest_hash` | A hash made with a secret key of MEHO, for a value that lands in an audit or approval row. |

Inside seven classes, the kit also promises some parts:

- `HttpConnector`: `__init__`, `auth_headers`, `aclose`,
  `trace_response_body`, `_get_json` and `_post_json`. The last two
  start with an underscore, but your subclass calls them, so they are part
  of the kit.
- `PreviewContext`: `target`, `operator`, `params`, `connector_instance`
  and `connector_id`.
- `Target`: `name`, `host`, `extras`, `auth_model`, `verify_tls` and
  `secret_ref`. Any other field of a target is private.
- `TargetField`: `key`, `label`, `help`, `required`, `kind`, `choices`
  and `default`.
- `CredentialWay`: `key`, `label` and `fields`.
- `CredentialField`: `name`, `label`, `help`, `required`, `hidden` and
  `multiline`.
- `AuthenticatedTls`: `ssl_context` and `server_name`.

For every other class, the kit promises only the name.

## 4. Write the connector

The connector is a subclass of `kit.HttpConnector` (for an HTTP API) or
of `kit.Connector`. It sets `product`, `version` and `impl_id`, and has
`fingerprint` and `probe`. You do not write `execute`: MEHO runs the
operations you register, not `execute`.

- **The target.** Read only the six fields of `kit.Target`. Put settings
  that only your connector needs in `extras`.
- **A failed `fingerprint`.** When it cannot detect the system, return a
  `FingerprintResult` with `reachable=False` and set `reason` to one of
  `address_refused`, `name_unresolved`, `connect_failed`, `auth_failed`,
  `access_denied`, `tls_failed` or `other`. Pick it from the class of the error, never from
  its text. Put only the error's class name and the reason into
  `extras["error"]`, never the text of the system. The "Test connection"
  card shows the reason. The answer of `targets.probe` holds it only when
  the switch `TARGETS_PROBE_REASON` is on. A result with no `reason` shows
  as "could not reach the system". An error your `fingerprint` lets out
  gets a reason from its class; MEHO stores it as `reachable=False` only
  when the switch `TARGETS_PROBE_REASON` is on, else it answers the error
  and keeps the stored result.
- **What `fingerprint` may catch.** Catch only the errors of your call to
  the system. An error that leaves `kit.load_vault_secret_data` is MEHO's
  own: MEHO could not read the target's secret. Let it out of
  `fingerprint`. The sample connector reads the secret once, before its
  `try`, for this reason. MEHO then answers the error and keeps the stored
  result. When you catch it anyway and return `reachable=False`, MEHO does
  the same: it does not store your result, and it answers that it could
  not read the secret. A result with `reachable=True` is stored as usual.
  When a later read of the same secret in the same `fingerprint` works (a
  retry), also under its other name (with or without `vault:`, or a
  Google path with or without `/versions/latest`), the failed read no
  longer counts. A good read of another secret
  does not change this.
- **A failed sign-in at the system is the system's result.** When your
  `auth_headers` also signs in at the system (for example to get a
  session ticket), a refused sign-in there is not a failed secret read.
  Return it as `reachable=False` with `reason="auth_failed"`. MEHO stores
  it.
- **Secrets.** Read the target's secret with `kit.load_vault_secret_data`.
  It reads as the caller, so MEHO's rules for who may read what still
  hold. Never write a secret into an answer, an error text or a log line.
- **Errors.** Raise `kit.ConnectorUpstreamError` when the vendor answers
  with an error, and `kit.ConnectorAuthError` when it refuses the
  credential. When the sign-in fails because the vendor accepted the
  credential but the account lacks a right, pass
  `reason=kit.AUTH_REASON_MISSING_RIGHT`. MEHO then tells the reader to
  give the account the missing right, not that the credential was
  refused. This needs kit 1.11 or higher: `meho-connector-kit>=1.11,<2`.
  A failed read must never look like an empty answer.
  For an operation that sends a secret, MEHO hides every error text,
  because vendor text may hold the secret. When your error message is a
  fixed sentence you wrote yourself, add `kit.ConnectorOwnMessage` as a
  base class of the error type, and MEHO shows the message. Never put
  vendor text, a call input or a secret into such a message. A package
  that uses `kit.ConnectorOwnMessage` needs kit 1.4 or higher:
  `meho-connector-kit>=1.4,<2`.
- **Version range.** Set `supported_version_range` (for example
  `">=1.0,<2.0"`) to the product versions the connector is built for. When no
  range applies, for example for a cloud API with no product version, leave
  it out and set `version_range_reason` to one plain sentence. The template
  has a test, `tests/test_version_range.py`, that fails when a connector has
  neither.
- **Other product names.** When people know the product by other names,
  list them in `product_aliases`, for example `("vcenter", "vsphere")`.
  With the switch `CONNECTOR_LIST_PRODUCT_ALIASES` on, a `product` filter
  of `meho_connector_list` also finds your connector by these names.
- **What a target needs.** A connector can declare four optional
  attributes: `default_port`, `target_fields` (the extra settings of a
  target), `credential_ways` (the ways to log in and the fields of the
  secret) and `test_operation` (one safe read that needs no input). MEHO
  checks them at start. The console reads them from
  `GET /api/v1/connectors/target-form?product=<product>`. A connector that
  declares nothing passes the start check, and the route shows the four as
  `null`. The test read is an operation that a registrar of the
  connector itself writes at start (a typed or multi-step operation). A
  read from an imported API spec cannot be declared: a class that declares
  one stops the start with a message that names the class. Build the
  entries with
  `kit.TargetField`, `kit.CredentialWay` and `kit.CredentialField`
  (kit 1.6 or higher).
- **Caches.** Key a cache you keep across calls, for example a login
  token, with `kit.target_cache_key(target)`.
- **Clients your package builds.** Every client your package builds itself
  checks the caller's block before each request. See
  [A client your package builds](#a-client-your-package-builds).

**Logins and redirects.** MEHO's client (the one of `HttpConnector`)
follows a redirect only on the same scheme, host and port. A read (GET,
HEAD, OPTIONS) and a login follow such a redirect. A connector of MEHO
itself gives every other request the change rule: MEHO sends it at most
twice, and a second time only after a `307` or `308` to the same path with
the same query. Every other redirect after a change ends the call.

Your package gets the change rule when its connector class declares
`names_its_logins = True`. Set it only when MEHO can tell each of your
logins. A login that you send inside `auth_headers` is named already. Send
every other login with `kit.send_login_request`, as in this example:

```python
class WidgetConnector(kit.HttpConnector):
    names_its_logins = True

    async def _log_in(self, target: kit.Target) -> str:
        resp = await kit.send_login_request(
            self, target, "POST", "/api/session", json={"user": "..."}
        )
        resp.raise_for_status()
        return resp.json()["token"]
```

Check the answer before you read it. A redirect that MEHO does not follow,
for example a `307` to another host, comes back as the answer when the
setting `REDIRECT_ON_CHANGE_RESULT` is off (the default); when it is on,
MEHO ends the login itself with a login error.

`kit.send_login_request` sends the request on the client of
`HttpConnector`, inside `kit.login_request`. A login that your package
sends on a client it builds itself works as before: the rule above is the
rule of MEHO's client. A request through `_get_json` or `_post_json` is
part of an operation, never a login, also inside a
`with kit.login_request():` block.

The TLS setting of a target holds only for the target's own host and port.
A login request to a path on the target, or to a full address with the
target's host and port, uses the target's `verify_tls`, CA pin and TLS
server name. An `https` request to any other host, for example a sign-in
host, is sent with the normal certificate check of MEHO's trust store, the
same check as for a target with `verify_tls` on and no CA pin. A
sub-domain or another port counts as another host. This holds for
`kit.send_login_request` and for a full address that you pass to
`_get_json` or `_post_json`.

Without `names_its_logins`, every request of your package keeps the rule
of a read, so a login that is not named still follows a redirect on the
same address. With it, such a login gets the change rule and can end on a
redirect. A package that uses `kit.login_request` needs kit 1.13 or
higher: `meho-connector-kit>=1.13,<2`.

The steps, with code, are in
[connector-packages.md, "Writing the connector"](https://github.com/evoila/meho/blob/main/docs/codebase/connector-packages.md#writing-the-connector).
More to read:

- secrets:
  [connectors-shared-vault-creds.md](https://github.com/evoila/meho/blob/main/docs/codebase/connectors-shared-vault-creds.md);
- error texts:
  [error-message-shape.md](https://github.com/evoila/meho/blob/main/docs/codebase/error-message-shape.md).

### A client your package builds

MEHO checks the caller's block right before each request that a client
sends. A client that MEHO builds (the one of `HttpConnector`) needs nothing.
For a client your package builds itself:

- **`httpx`: use `kit.build_http_client(...)`.** It returns an
  `httpx.AsyncClient` with `kit.check_before_send` as its last request hook.
  It takes the options of `httpx.AsyncClient`, for example `base_url`,
  `timeout`, `verify`, `auth`, `event_hooks` and `follow_redirects`. It
  follows no redirects unless you ask; when it does, the check runs before
  each redirect hop too. As a transport it takes only
  `httpx.AsyncHTTPTransport(retries=0)` and `httpx.MockTransport`. It
  refuses every other transport as one that retries by itself
  (`httpx.AsyncHTTPTransport(retries=3)`, or a transport of another class),
  because such a retry goes out without the check. A transport class with
  its own send method (`handle_async_request`) is refused too. To retry, send the
  request again through the client.
  Needs kit 1.12 or higher: `meho-connector-kit>=1.12,<2`.
- **The template's test** `tests/test_httpx_clients_have_the_check.py`
  reports every other way to build an `httpx` client: `httpx.AsyncClient`
  or `httpx.Client` under any import name, a class that inherits from one of
  them, the request functions such as `httpx.get`, and a transport that
  retries by itself. It follows a name into the other files of the package,
  through a second name (`h = httpx`), and through `getattr`,
  `importlib.import_module` and `__import__`. When the name in such a call
  is not a fixed text, the test reports the call.
- **A blocking library.** A file that must use the blocking `httpx.Client`
  goes into `EXCEPTIONS` in that test, with one line that says where it calls
  `await kit.check_before_send()`. The test prints the list. An entry leaves
  out only the `httpx.Client` of that file: every other client in it is still
  reported.
- **A client that is not `httpx`** (a vendor library, a database driver, an
  SSH connection) calls `await kit.check_before_send()` right before each
  call that sends something. A library that runs in a thread
  (`asyncio.to_thread`) is checked in the event loop, right before the
  thread starts. Turn off the redirects that such a library follows by
  itself. The template's test cannot see these clients: cover them with a
  test that runs them.

Outside a running call the check does nothing.

### HTTPS before the credential

A client your package builds sends the target's secret. Call
`kit.require_authenticated_tls(target)` first, before
`kit.load_vault_secret_data`. It reads no secret and opens no connection.
It raises `kit.InsecureTransportError` when:

- the target is set to plain HTTP (`extras.scheme` is not `https`);
- the target turns the certificate check off (`verify_tls` is not `true`);
- the host or the TLS server name is not a bare host name or IP address
  (it holds a scheme, a port, a path, a user name, a query, a space or a
  sign that is not ASCII);
- the port is set but is not a whole number from 1 to 65535;
- the CA pin is not text or not a PEM certificate bundle.

There is no switch to turn the check off. Otherwise you get an
`AuthenticatedTls`. Its `ssl_context` checks the certificate chain and
the host name. A CA pin on the target (`tls_ca_pin`) adds the pinned CA to
the system trust store; it turns no check off. `server_name` is the name
the certificate must match: the target's TLS server name
(`tls_server_name`) when it is set, else its host. So a target reached by
IP address keeps its host name check:

```python
async def auth_headers(self, target: kit.Target, operator: kit.Operator) -> dict[str, str]:
    tls = kit.require_authenticated_tls(target)
    data = await kit.load_vault_secret_data(target, operator)
    async with kit.build_http_client(
        base_url=f"https://{target.host}", verify=tls.ssl_context
    ) as client:
        resp = await client.post(
            "/api/login",
            json={"user": data["username"], "password": data["password"]},
            extensions={"sni_hostname": tls.server_name},
        )
    ...
```

Needs kit 1.19 or higher: `meho-connector-kit>=1.19,<2`.

## 5. Add operations

Your folder's `__init__.py` calls `kit.register_typed_op_registrar` with
one function. MEHO runs that function when it starts. The function calls
`kit.register_typed_operation` once for each operation. Do not register
the operations when the folder is imported: the import must stay quick
and must not touch the database.

The inputs of `register_typed_operation`:

- **Where it belongs:** `product`, `version`, `impl_id` and `op_id`, for
  example `example.widget.list`.
- **What runs:** `handler`, an async function or an async method of your
  connector class. It gets the caller, the target and the inputs, and
  returns plain data (a dict).
- **Shapes:** `parameter_schema` and `response_schema`, as JSON Schema.
- **Risk level:** `safety_level` is `safe`, `caution`, `dangerous` or
  `destructive`. Every operation that is not `safe` must set
  `requires_approval=True`: MEHO then waits until a person approves the
  call.
- **What a call does that is hard to undo** (kit 1.7 or higher):
  - `hard_to_undo` is `"deletes"`, `"stops"` or `"overwrites"` when a
    call can delete, stop or overwrite something, and no later call of
    your connector brings it back. Leave it out (`None`) otherwise. MEHO
    refuses any other word.
    MEHO leaves an operation out at registration when a mark in its code
    is not allowed: a mark that does not fit its risk level, or a delete
    with no `cannot_be_undone` answer. The log line names it. Every other operation
    registers, and the start goes on. For example, an operation with
    `hard_to_undo` on a `safe` level is left out: look for the log line
    `operation_left_out`. MEHO writes and deletes no row for it, and a
    call answers `operation_left_out`. Every other check of the operation
    still runs. When you fix the mark, the next start uses the operation
    again, with the settings an operator stored on it.
  - `changes_rights=True` when a call gives or takes rights, a login or
    an access policy in the target system, `False` when it does not. The
    default is `False`. MEHO
    leaves an operation that sets `changes_rights` at the risk level
    `safe` out at registration, and the log line names it. Every other
    operation registers.

  MEHO stores both on the operation. Set them from what the call does,
  not from its name.
- **Does a call read or change, and does it delete** (kit 1.9 or higher):
  - `effect` is `"read"` or `"change"`. `read` means that with any
    parameters the call changes nothing in the target system and nothing
    in MEHO's stores. MEHO's own record of the call (audit row, stored
    result, cache) does not count. Anything else is `change`. MEHO
    refuses any other word.
  - `deletes` is `True` when the call removes an object, an entry or a
    membership, in the target system or in a MEHO store, and `False`
    when it does not.

  Both are optional: leave one out (`None`) and it is "not declared".
  MEHO stores both on the operation.
- **Four more yes/no facts** (kit 1.10 or higher). Each is `True`,
  `False`, or left out (`None`, "not declared"). MEHO refuses any other
  value.
  - `cannot_be_undone`: after the call, no later call of your connector
    brings the old state back with nothing lost (an overwrite that keeps
    no copy, a wipe, a delete that loses data).
  - `runs_caller_code`: a parameter is code, a command or a query that
    the target runs as given (a shell command, a script, SQL). A host or
    web address is not code.
  - `turns_off_safeguard`: the call can turn off a protection, such as
    logging, audit, a backup, a lock or a password rule. Who may reach
    what is not a safeguard here (that is `changes_rights`).
  - `interrupts_service`: the call stops, restarts or moves running work,
    and a later call of your connector brings it back.

- **Credential and address** (kit 1.16 or higher). Both are optional:
  leave one out (`None`) and it is "not declared".
  - `credential`: the kind of credential a call handles. `"read"`: the
    answer can hold a secret value. `"mint"`: the call makes a new
    credential and returns it. `"write"`: it sets or stores a password,
    key, token or certificate. `"use"`: the request carries a secret, or
    MEHO sends a stored secret, but nothing is written. `"none"`: no
    credential. MEHO refuses any other word. The operation's name never
    decides it.
  - `caller_address`: `True` when a parameter is a host or a web address
    that MEHO or the target connects to. Mark that parameter with
    `x-meho-caller-address` too (below). A marked parameter makes a
    declared `False` count as `True`. Left out, `caller_address` stays
    "not declared", also with the mark, and every call of a marked
    operation still waits for a person.

  An operation with `deletes=True` must also set `cannot_be_undone` to
  `True` or `False`. Without it, MEHO leaves the operation out at
  registration, and the log line names it. MEHO stores all four on the
  operation.
- **MEHO checks the level against the facts.** MEHO turns the facts into
  the lowest risk level the operation may have. A pack operation that
  leaves out a fact keeps its level and its approval mark. MEHO writes one
  warning at registration, `operation_facts_warning`, that names the
  missing facts. The level does not change. A pack operation that declares
  all nine facts (`effect`, `credential`, `changes_rights`,
  `caller_address`, `deletes`, `cannot_be_undone`, `runs_caller_code`,
  `turns_off_safeguard`, `interrupts_service`) but has a level below what
  the facts give also keeps its level, with the same warning. Declare all
  nine facts, and a level at or above what they give.
  A level above what the facts give stays, with the warning
  `operation_level_above_table`. The optional `level_reason` (kit 1.15 or
  higher, one line of text) says why; the warning shows it.
- **Texts for agents:** `summary`, `description`, `group_key`,
  `when_to_use` and `llm_instructions`. An agent picks your operation
  from these texts, so write them with care.
- `embedding_service`: pass on the value MEHO hands to your function.
- **Tags:** add the tag `no-trace-body` to an operation whose request
  body must not be kept in the trace (for example an operation that runs
  code with given inputs). It changes nothing else: not the risk level,
  not the approval, and not the error text of the vendor.

**An input that holds an address.** Some operations connect to an
address the caller gives: a URL, a host name, or a host and port. The
connection can come from MEHO, or from the target for MEHO (for example a
ping that a firewall sends). Mark each such input in `parameter_schema`
with `kit.CALLER_ADDRESS_MARKER: True`, also when it sits inside a nested
object or a list:

```python
"properties": {
    "url": {"type": "string", kit.CALLER_ADDRESS_MARKER: True, "description": "..."},
}
```

MEHO then runs the operation at risk level `caution` or higher, and it
waits until a person approves each call. This holds whatever
`safety_level` you set, and an operator override cannot turn the approval
off. Set `safety_level="caution"` (or higher) and `requires_approval=True`
yourself too, so your code says what MEHO does. Do not mark an input
that only stores or names an address and never connects to it, for
example a host name written into an inventory record. MEHO's sensors run
only `safe` operations, so a sensor cannot use a marked operation.

**An input that waits behind a switch.** Some inputs ship before MEHO
shows them to agents. Mark such an input with
`kit.SWITCH_MARKER: kit.FILE_REF_PARAMS_SWITCH`. While the switch is off,
MEHO leaves the input out of every place that shows the operation and
refuses a call that gives it, like any unknown input. When the switch is
on, the input shows and works as usual. Any other switch name, or the
keyword on something that is not an input (for example on `items`),
stops the operation from registering. This needs kit 1.5 or higher:
`meho-connector-kit>=1.5,<2`.

**A preview for a change.** Register a preview with
`kit.register_preview_builder`. It shows the person who approves what the
change will do. Every `destructive` operation needs one.

When your preview gives the "what else is affected" block (the
`blast_radius` key with `object`, `children` and `irreversibility`), say so
when you register it: `kit.register_preview_builder(op_id, builder,
blast_radius=True)` (kit 1.17 or higher). The default is `False`. Set it
only when the preview gives the block for every call. MEHO reads this mark,
never the answer of one call. Since release 0.50, the decision of every call reads it
through MEHO's level code:

- An operation registered below `destructive` that cannot be undone
  (`cannot_be_undone=True`) has the level `destructive` with a marked
  preview. Without the mark it has the level `dangerous`, and every call of
  it waits for a person.
- An operation registered as `destructive` stays `destructive`, with or
  without the mark.
- Another rule can still raise the level, for example a change of rights
  inside MEHO.

A package built for an older kit keeps working: it gets the default.

**A multi-step operation.** The kit has no names for multi-step
operations yet. A package that registers one with MEHO's own modules must
declare the steps of each multi-step operation that changes something:
call `register_governed_subops` with every step the operation may run,
or `declare_no_governed_subops` when it makes its change without a step
that MEHO checks on its own (both in
`meho_backplane.operations.governed_subops`). MEHO checks an agent's
grants for each listed step before the call starts. When an operation
declares neither, MEHO refuses an agent's call of it with
`agent_steps_not_declared`. Check
this in your package's own CI: after your operations are registered,
`composites_without_declared_steps(op_ids)` from the same module must
return an empty list for the ids of your multi-step operations that
change something.

What MEHO does for you, so you do not:

- the policy check and the approval wait
  ([approvals.md](https://github.com/evoila/meho/blob/main/docs/codebase/approvals.md));
- the audit row;
- removing secret values from the answer;
- result handles for long lists
  ([jsonflux.md](https://github.com/evoila/meho/blob/main/docs/codebase/jsonflux.md)).

**Catalog rows.** MEHO can also make operations from a vendor's API file
(an OpenAPI file). The catalog says, per product and version, which file
to load, how to log in (the ingest profile), and which of the operations
made from the file need a higher risk level or an approval (the safety
overlay). Your package can bring such rows. Put a `catalog.yaml` with the
same shape as MEHO's own
[`catalog.yaml`](https://github.com/evoila/meho/blob/main/backend/src/meho_backplane/operations/ingest/catalog.yaml)
in your connector folder, next to the API file and the profile it names,
and call `kit.register_connector_catalog(__name__)` from the folder's
`__init__.py`. MEHO reads the rows when it starts and checks them like its
own. A row for a product and version that MEHO already has stops the
start. The details are in
[connector-packages.md, "Bring catalog rows"](https://github.com/evoila/meho/blob/main/docs/codebase/connector-packages.md#bring-catalog-rows).

**Remove an operation.** When a new version of your package drops an
operation, MEHO still has its stored row from the older version. Agents
would still find it, and every call would fail. So list it in the
folder's `__init__.py`:

```python
kit.register_retired_operations(
    __name__,
    [kit.RetiredOp("example", "1.x", "example-widget", "example.widget.old_report")],
)
```

At start, MEHO deletes each listed row that your package wrote, and logs
`dead_handler_op_retired` once for each row it deletes. It never deletes a row of MEHO itself or
of another package. Keep each entry in later versions, because an
install can skip a version. Never use a listed operation id again. A row
whose code is gone and that no list names stays, and MEHO logs
`dead_handler_op_kept` for it: during an upgrade, an older MEHO server
can share the database with a newer one.

## 6. Say which MEHO releases fit

Your package names the kit versions it fits, in its `pyproject.toml`:

```toml
[project]
name = "example-connectors"
version = "0.1.0"
dependencies = ["meho-connector-kit>=1.0,<2"]
```

`>=1.0,<2` means kit version 1.0 or later, but before 2. Use the kit
version of the oldest MEHO release you test against as the lower end.

**The kit version of a MEHO release** is in
`backend/connector-kit/pyproject.toml` at the release tag. You can also
read it from the image:

```bash
docker run --rm --entrypoint python ghcr.io/evoila/meho:v<x.y.z> \
  -c "from importlib.metadata import version; print(version('meho-connector-kit'))"
```

**When the range does not fit**, the overlay build stops. It installs the
wheels without any package index, against the kit of the base image, so a
package that does not fit the kit cannot be installed.

The kit is never published on a public package index. It ships only with
MEHO's own image and its source code.

## 7. Test

Test against the MEHO release you build for:

1. Check out MEHO at the tag of that release.
2. Copy your connector folder into
   `backend/src/meho_backplane/connectors/` of the checkout, and your
   tests next to it.
3. In `backend/`, run `uv sync`, then your tests and MEHO's operation
   contract check:

   ```bash
   uv run pytest tests/cross/test_operation_contracts.py
   ```

   The contract check reads every operation MEHO registers at start and
   checks its texts, its schemas, its risk level and its approval
   setting. It calls no vendor system.

Your tests may use MEHO's own test setup inside the checkout. That setup
is not part of the kit: it can change in any release.

From MEHO 0.50.0, a test that looks up its own target (with
`resolve_target`) binds the view of its own operator around that lookup,
with `caller_view(operator)` from `meho_backplane.targets.caller_view`.
Without it the lookup raises `NoTargetViewError`. Bind it around your own
lookup only, never around the call of your operation: MEHO's dispatcher
binds the caller's view for the handler. The test helpers of the template
folder show both.

## 8. Build an image

**Tier 1.** Build an overlay image from the public MEHO image, pinned by
its digest, with the script `deploy/connector-overlay/build.sh`. The
build checks every wheel, installs it, and refuses a wheel that changes a
file of the public image. The steps are in
[connector-packages.md, "Tier 1: your own image"](https://github.com/evoila/meho/blob/main/docs/codebase/connector-packages.md#tier-1-your-own-image).

**Tier 2.** A person reviews each package version with a checklist and
writes a review record. Only then does evoila build and sign the image.
The steps are in
[connector-packages.md, "Tier 2: an image evoila signs"](https://github.com/evoila/meho/blob/main/docs/codebase/connector-packages.md#tier-2-an-image-evoila-signs).

## 9. When the kit changes

The kit version has two numbers:

- the **first** number goes up when a name is removed, or its inputs
  change in a way that can break a package: a new input that can be given
  by its place, a new input with no default, a changed default, type or
  meaning of an input that exists, a new input on a function with a `**`
  input, or any other change of the name (for example its answer type).
  Your package may break. Read the notes and change your code;
- the **second** number goes up when names are only added, a name is
  marked as old, or a function only gets new inputs that are given only by
  name (after the `*` or after a `*args` input) and have a default. A
  function with no such input before may get the `*` together with the
  new inputs. Your package keeps working.

When the kit changed, the MEHO release notes
([CHANGELOG](https://github.com/evoila/meho/blob/main/CHANGELOG.md)) have
a section `Connector kit`. It names the new kit version. For a change in
the first number, each line says the smallest change a package must make.

A name is never removed at once. First it is marked as old, on this page
and in the release notes, with what to use instead. It may go in a later
kit version.

The full rules are in
[connector-packages.md, "The connector kit"](https://github.com/evoila/meho/blob/main/docs/codebase/connector-packages.md#the-connector-kit).
