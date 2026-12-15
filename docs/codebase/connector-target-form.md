# Connector target form declarations

## Overview

A connector class can say what a target of its product needs. It declares
four optional class attributes on `Connector`
(`backend/src/meho_backplane/connectors/base.py`). The core only reads them.
It does not change how a connector logs in. The console uses them to build
the target form and the credential form.

| Attribute | Meaning |
|---|---|
| `default_port` | The usual port of the product, or `None`. |
| `target_fields` | The extra settings of a target (keys in its `extras`), or `None`. |
| `credential_ways` | The ways to log in and the fields of the secret for each. `None` means not declared. An empty tuple means "declared: no credential needed". |
| `test_operation` | The op id of one `safe` read that needs no input beyond the target. `None` means not declared. |

The test read is an operation that a registrar of the connector itself
writes at start (a typed or multi-step operation). A read from an imported
API spec cannot be declared: a class that declares one stops the start with
a message that names the class.

A class that sets none of them passes the start check, and the route
answers `null` for all four.

Declared today: the Linux SSH connector (`LinuxSshConnector`, two ways: key
and password; both also take the known hosts text), Harbor (one way: user name and password) and Kubernetes (one
way: kubeconfig). Nothing is declared on the shared `SshConnector` class.

The host, directory and database connectors declare them too: `rke2`, `bind9`,
`pfsense`, `freeipa`, `msad`, `winsrv`, `windows_dns`, `wsfc`, `hyperv`,
`mongodb`, `mssql` and `postgres`. The SSH ways come from
`backend/src/meho_backplane/connectors/adapters/ssh_target_form.py`. The new test
`test_connector_declarations_hosts.py` fails when a connector class in these
folders has no `credential_ways`.

The 14 API connector folders that `_FOLDERS` in `backend/tests/test_connector_declarations_api.py` lists declare the four attributes too.

## Key types

All in `backend/src/meho_backplane/connectors/target_form.py`. They are
frozen dataclasses. A connector package imports `TargetField`,
`CredentialField` and `CredentialWay` from `meho_connector_kit` (kit 1.6 or
higher).

- `TargetField`: `key`, `label`, `help`, `required`, `kind` (`text`,
  `number`, `boolean` or `choice`), `choices`, `default`.
- `CredentialField`: `name` (the field name in the secret), `label`, `help`,
  `required` (default yes), `hidden` (default yes), `multiline` (for a key or
  a kubeconfig).
- `CredentialWay`: `key`, `label`, `fields`.
- `ConnectorDeclarationError`: raised for a broken declaration. The message
  names the connector class.

Names are 1 to 200 characters, the same rule as the names in a secret field
map.

## Control flow

1. At start, `operation_catalog_write` writes the operation rows. Then
   `assert_connector_declarations_valid`
   (`backend/src/meho_backplane/operations/connector_declaration_check.py`)
   runs in the same transaction, before the release stamp.
2. For every registered class (once, also when it has two registry keys) it
   checks the shape: a blank name, a name twice in one way, a way key twice, a
   target field key twice, a `choice` with no choices, a port outside 1 to
   65535.
3. For a class with a `test_operation` it checks the facts of the code. A
   registrar of the same product, version and implementation must write the
   operation in this start, and the registrar's own definition must give it
   risk level `safe`. Its built-in row must still exist after the retire
   step of the same start. With the test-only registrar snapshot
   (`test_amortize_typed_op_registrars`), a missing row is allowed. While
   the registrars run, `operation_catalog_write`
   collects the risk level each one gives (`collect_code_safety_levels`). A
   call with no input (`{}`) must pass the same parameter check a real call
   runs: the schema as calls see it (with its `oneOf` and `anyOf` rules),
   checked by `validate_params`, then the op's own params check. So a read
   that needs one of two inputs fails the start too.
4. A failure of step 2 or 3 raises `ConnectorDeclarationError`. The start
   fails and the transaction rolls back, like any other start-up
   registration failure.
5. A value that lives only in the database never stops the start: a stored
   risk level other than `safe` on the row, the row's turned-off mark
   (`is_enabled` false), or an override (install or tenant) that raises the
   risk level or makes the operation wait for approval. For each such value
   MEHO logs one warning line, `connector_test_operation_not_ready`, with the
   connector class, the op id and the stored value. Then it starts.
6. When registration leaves the test read out in this start, because a mark
   in its code is not allowed (a mark that does not fit its risk level, or a
   delete with no `cannot_be_undone` answer; `operation_left_out`, see
   `policy-classification.md`), the start goes on. MEHO logs one more line,
   `connector_test_read_left_out`, with the connector class, its product,
   version, implementation, connector package (if any) and the op id. That
   connector has no test read now. A test read that no registrar writes and
   that MEHO did not leave out (for example a typo in the op id) still
   fails step 3.

The route `GET /api/v1/connectors/target-form?product=<product>[&target=<name>]`
(`backend/src/meho_backplane/api/v1/connectors_target_form.py`) returns the
declarations of every class of one product, each with its `impl_id`, version
and version range. Role: operator. It answers 404 with a plain message for an
unknown product. The caller sees every hand-written class, because it is
installed with MEHO. A class made by an import counts only when the caller may
see that connector (`connector_triples_visible_to` in
`operations/_lookup.py`): the import is built in, or it belongs to the
caller's tenant. A connector that another tenant imported answers 404.

The route names the test read each class declares in `test_operation`. For a
class with a test read it also answers `test_operation_run`: whether the
caller can run that read now, with no wait. MEHO decides this with the same
steps a real call of the read takes for the same caller, in the same order
(`operations/run_now_check.py`, `run_now`):

1. The call's own target lookup (`_resolve_target_or_error`), when the query
   `target` names a target of the caller's tenant. The answer is then for a
   call of the read on that target. Without `target`, the answer is for a
   call with no target. A grant that covers only one target does not cover
   a call with no target.
2. The call's own row lookup and target checks, as the preview runs them
   with no audit row (`_resolve_descriptor` in `_request_preview.py`). The
   row lookup knows the tenant's own on/off setting of a built-in
   operation, the tenant's own rows of the connector, and the final risk
   level and approval flag (stored values, overrides of the install and of
   the caller's tenant, and the floors; no classification entry counts). Then, in the call's order: the check that the read
   needs a target, the connector list of a hosted agent, the fit of target
   and connector, the version range, and the catalog choice.
3. The call's own parameter check (`_params_error`) on that row, with no
   input (`{}`).
4. The call's own policy gate (`governance_and_gate`, asked with
   `decide_only`: it writes no audit row, no approval request and no grant
   use).

The answer does not cover the rate limit, the limit of calls at the same
time, or the audit-row check, because these change from moment to moment.

The route keeps no copy of this rule. `stored_state_problems` is used only by
the start check, for its warning lines.

When MEHO leaves the test read out at registration, the connector starts
without a test read: the route answers `test_operation: null` and
`test_operation_run: null` for that class, whatever row is stored under
that key (an imported row under the key still decides its own calls).

`test_operation_run` is `null` when the class has no test read.
Otherwise it has `can_run`, `code` and `reason`. When the caller can run the
read, `code` and `reason` are `null`. When not, `code` is one of these, and
`reason` is the one fixed sentence of the code:

| `code` | Meaning |
|---|---|
| `not_enabled` | The read is turned off for the caller's tenant, or the tenant's own rows of the connector do not have it. A call is refused. |
| `fails_input_check` | A call of the read with no input fails the call's parameter check, for example a tenant's own row of the read needs an input. A call is refused. |
| `waits_for_approval` | A call of the read waits for a person to approve it: its risk level is above `safe`, or it needs approval. |
| `needs_preview` | A call of the read would wait for approval, but its risk level is `destructive`, so it needs a preview first. A call without one is refused. |
| `not_allowed` | The caller may not run the read, for example an agent login with no grant for it while the agent grant setting is on. |
| `no_target` | The `target` name matches no target of the caller's tenant. |
| `ambiguous_target` | The `target` name matches more than one target of the caller's tenant. |
| `target_required` | A call of the read needs a target (for example its handler is a method of the connector), and no `target` was given. A call is refused. |
| `connector_not_allowed` | The caller is a hosted agent whose connector list does not hold the connector of the target. A call is refused. |
| `target_connector_mismatch` | The `target` belongs to another connector. A call is refused. |
| `version_not_served` | No version of the connector serves the version of the `target`. A call is refused. |
| `cannot_run` | A call is refused for another reason before the policy gate. |

The answer shows no stored value: no risk level text from a row, no override
reason, no tenant id and no reason string from the gate. The console button
shows the fixed sentence.

The answer holds what the classes declare: names,
labels, help texts, kinds, choices and the declared defaults of target
settings. A credential field has no default and no example value. The
route never reads the secret store and never returns a value of any
secret. The router is included before the `/{connector_id}` routes of the
ingest router, so `target-form` is not read as a connector id.

## Dependencies

- `connectors/registry.py` for the registered classes
  (`connectors_for_tenant` for the route).
- `operations/_validate.py` and `operations/switch_params.py` for the
  parameter check of the test read.
- `operations/_lookup.py` and `operations/_request_preview.py` for the row
  lookup and the policy gate that `run_now` asks.
- The `endpoint_descriptor` rows written by the typed-operation registrars.
- `cli/api/openapi.json` and the generated CLI client change with the route.

## Writing a declaration

```python
from meho_connector_kit import Connector, CredentialField, CredentialWay


class MyConnector(Connector):
    product = "my-product"
    credential_ways = (
        CredentialWay(
            key="basic",
            label="User name and password",
            fields=(
                CredentialField(name="username", label="User name", hidden=False),
                CredentialField(name="password", label="Password"),
            ),
        ),
    )
    test_operation = "my-product.project.list"
```

Use field names that the connector really reads from its secret. Pick a test
read that needs the login, so it proves the login works.

## Profiled generic connectors

A connector made from a profile (`ProfiledRestConnector`) has no class file. The
class is made at start by `synthesise_profiled_class`, and it gets one way to log
in from the profile: `credential_ways_from_auth` in `connectors/target_form.py`
turns `auth.secret_fields` into the fields of that way, with the auth scheme as
the way key. Two cases never stop the start:

- A name listed twice in `auth.secret_fields` becomes one field (the first one).
- A name that is blank or longer than 200 characters leaves the class "not
  declared" (`credential_ways` is `None`), and the start logs one warning.

The field of a `static_header` login is the token, so it is always hidden,
whatever its name. For the other schemes, `username` and `client_id` are shown
as plain text. It declares no test read: the start check accepts only a read that a
registrar of the connector writes, and an imported API read is not one. A bare
generic connector (`GenericRestConnector`) stays not declared.

## References

- `backend/tests/test_connector_target_form.py`
- `backend/tests/test_connector_target_form_run_now.py` (each case also makes the real call)
- `docs/codebase/targets.md`
- `docs/codebase/api-shape-conventions.md`
