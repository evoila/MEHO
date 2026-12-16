# A connector package: the template

This folder is a working start for a MEHO connector package. A connector
package is a wheel (a built Python package file) that adds one connector to
MEHO. MEHO runs its operations with the same policy, approvals, audit,
secret removal and result handles as its own connectors.

The folder holds a made-up connector for a made-up "widget" API. It
imports MEHO only through the connector kit, the module
`meho_connector_kit`. Every other MEHO module is private and can change in
any MEHO release.

## Start

1. Copy this folder into a repository of your own.
2. Rename the made-up names:

   | Made-up name | Where |
   |---|---|
   | `example-connectors` (the wheel's name) | `pyproject.toml` |
   | `example_widget` (the folder) | the folder name, `pyproject.toml`, `PACKAGE` in `tests/test_kit_imports.py`, `tests/test_version_range.py` and `tests/test_httpx_clients_have_the_check.py`, the imports in `tests/test_example_widget.py` |
   | `example`, `example-widget`, `1.x` (product, implementation id, version) | `connector.py`. The product must be the first part of the implementation id. The connector id is `<implementation id>-<version>`, here `example-widget-1.x`. |
   | `ExampleWidgetConnector` | `connector.py`, `operations.py`, `__init__.py`, the tests |
   | `example.widget.list`, `example.widget.rename` (operation ids) | `operations.py` |

3. Change the calls in `connector.py` to the API of your system, and the
   operations and their texts in `operations.py`.

## The files

```text
pyproject.toml             the wheel: name, version, kit range, the one folder it holds
meho_backplane/connectors/example_widget/
  __init__.py              registers the connector, its operations and its preview
  connector.py             ExampleWidgetConnector, an HttpConnector
  operations.py            the two operations and their texts
tests/
  test_example_widget.py   both operations through MEHO, against a fake widget API
  test_kit_imports.py      the package imports MEHO only through the kit
  test_version_range.py    each connector has a version range, or says why not
  test_httpx_clients_have_the_check.py
                           every httpx client of the package comes from kit.build_http_client
```

The two operations:

- `example.widget.list` is a safe read. It reads every page of the list.
  MEHO turns a long list into a result handle (a link to the stored
  result) by itself.
- `example.widget.rename` is a change. MEHO waits until a person approves
  it. While it waits, the preview shows the person the widget's current
  name and the new name. The widget is found by its id, so the approved
  call changes the widget the person saw.

The connector reads its token with `load_vault_secret_data`, as the
caller. It never puts the token into an answer or an error.

## The kit range

`pyproject.toml` says which kit versions the package fits:
`dependencies = ["meho-connector-kit>=1.16,<2"]`. The sample declares the
nine facts of each operation, so it needs kit 1.16 or higher. The kit has
its own version. It is not the MEHO release number. A package that uses
`effect` or `deletes` needs kit 1.9 or higher: set
`meho-connector-kit>=1.9,<2` in `pyproject.toml`. A package that uses
`cannot_be_undone`, `runs_caller_code`, `turns_off_safeguard` or
`interrupts_service` needs kit 1.10 or higher: set
`meho-connector-kit>=1.10,<2`. A package that uses
`AUTH_REASON_MISSING_RIGHT` needs kit 1.11 or higher: set
`meho-connector-kit>=1.11,<2`. A package that uses `build_http_client` needs
kit 1.12 or higher: set `meho-connector-kit>=1.12,<2`. A package that uses
`OperatorTokenRequiredError` needs kit 1.14 or higher: set
`meho-connector-kit>=1.14,<2`. A package that uses `credential` or
`caller_address` needs kit 1.16 or higher: set
`meho-connector-kit>=1.16,<2`.

- The first number goes up when a change can break a package: a name
  is removed, a function gets a new input that can be given by its place
  or has no default, an input that exists changes (its default, type or
  meaning), a function with a `**` input gets a new input, or the name
  changes in another way (for example its answer type).
- The second number goes up when names are only added, a name is marked
  as old, or a function only gets new inputs that are given only by name
  (after the `*` or after a `*args` input) and have a default. A function
  with no such input before may get the `*` together with the new inputs.

The kit names and the kit version of a MEHO release are in
`backend/connector-kit/` of that release. The kit is not on a public
package index: it ships only with MEHO.

## Logins and redirects

MEHO's client follows a redirect only on the same scheme, host and port.
A read and a login follow it. Set `names_its_logins = True` on your
connector class, and MEHO gives every other request the change rule: it
sends a change at most twice, and a second time only after a `307` or
`308` to the same path. Set it only when MEHO can tell each of your
logins: a login inside `auth_headers` is named already, and every other
login is sent with `kit.send_login_request`. This needs kit 1.13 or
higher: `meho-connector-kit>=1.13,<2`. The steps are in
[Write a connector package](../../docs-site/extend/connector-kit.md),
"Logins and redirects".

## Tier 1 and tier 2

- **Tier 1, open source.** You build connectors against the kit and add
  them to your own build of MEHO, at your own risk. Your package imports
  MEHO only through the kit, like this template.
- **Tier 2, the appliance.** Only evoila's own connectors ship in the
  appliance. A person reviews each wheel, and evoila signs the image.

## Test against the MEHO release you build for

The tests run inside a MEHO checkout, at the release tag you build for:

```bash
git clone https://github.com/evoila/meho.git
cd meho
git checkout <release-tag>
cd backend
uv sync --locked --all-groups
cp -r <your-repo>/meho_backplane/connectors/example_widget src/meho_backplane/connectors/
cp -r <your-repo>/tests tests/example_widget
uv run pytest tests/example_widget tests/cross/test_operation_contracts.py
```

- `tests/test_example_widget.py` runs both operations through MEHO. It may
  use MEHO's own test helpers: they carry no promise, so check them against
  each new release.

From MEHO release 0.50.0, every read of a target needs a view of the
targets: which targets the caller may see. MEHO's own ways in (`dispatch`,
`call_operation`, `preview_operation`, the MCP tools, REST and the web
console) bind one. A test that looks up its own target with
`resolve_target` (or `resolve_target_by_id`) is no way in, so it binds the
view of its own operator around that lookup, as `_call` and `_target` in
`tests/test_example_widget.py` do:

```python
from meho_backplane.targets.caller_view import caller_view

with caller_view(operator):
    target = await resolve_target(session, tenant_id, name)
```

Without it the lookup raises `NoTargetViewError`. In a pack copied from an
older template, add these lines to each test helper that looks up a target
itself, and build for MEHO 0.50.0 or later. A pack test never binds the view
around the call of the handler itself, only around its own lookup:
`dispatch` binds the caller's view for the handler, so a handler that reads
a target outside it fails its test.
- `tests/test_kit_imports.py` fails when a file of the package imports a
  MEHO module other than the kit or the package's own folder.
- `tests/test_version_range.py` fails when a connector class of the package
  has no `supported_version_range` and no `version_range_reason`. Without a
  range, MEHO picks the connector for every version of the product.
- `tests/test_httpx_clients_have_the_check.py` fails when a file of the
  package builds an `httpx` client another way than
  `kit.build_http_client`. It follows each name through the imports, the
  other files of the package, a second name, `getattr` and
  `importlib.import_module`.
- `tests/cross/test_operation_contracts.py` is MEHO's check of the operation
  texts and schemas. Run it with the package's folder in the checkout.

Then build the wheel and run the wheel checks of the overlay build:

```bash
uv build --wheel --out-dir dist <your-repo>
python3 -I -S ../deploy/connector-overlay/overlay_check.py check-wheels --connectors dist
```

To build an image with your package, use
`deploy/connector-overlay/build.sh`. See
[`docs/codebase/connector-packages.md`](../../docs/codebase/connector-packages.md),
"Building an overlay image".

In this repository, the CI job "Connector package template" runs these
steps against the code of each pull request. So a change to the kit that
breaks this template fails in the same pull request.

## More to read

- [`docs/codebase/connector-packages.md`](../../docs/codebase/connector-packages.md):
  how MEHO checks connector folders, the connector kit, the overlay build
  and the review.
- [`docs/decisions/2026-11-01-connector-kit.md`](../../docs/decisions/2026-11-01-connector-kit.md):
  why the kit is one module with its own version.
