# Connector packages — the start-up check of connector folders

## Overview

MEHO finds its connectors by walking one folder at start:
`meho_backplane/connectors/`. It imports every subpackage there, and each
subpackage registers its connector and its operations.

A connector package from another repository is a wheel (a built Python
package file) that adds one or more folders to `connectors/`. An overlay
image (a new image built from the public MEHO image) installs such wheels.

Before MEHO imports any connector, it checks every subpackage folder. The
check runs in the `__init__` of the `connectors` package itself. Python
runs that file before any module inside `connectors/`, no matter who
imports it. So the check also runs when a route module in `main.py`
imports one connector directly, which happens long before the server's
start-up steps.

The code of the check lives outside the `connectors/` folder, in
`meho_backplane/connector_packages.py`. Python prefers a folder over a
module file of the same name. If the check were a module inside
`connectors/`, a folder added there with the same name would be imported
in its place, and the planted code would run before any check. A folder
under `connectors/` cannot take the place of a module of `meho_backplane`
itself.

The rules:

- A folder is allowed when all its files were installed by the
  `meho-backplane` distribution. The folder came with MEHO.
- A folder is also allowed when it is named in the allowlist file and all
  its files were installed by the distribution that the allowlist names.
- Any other folder stops the start with `connector_package_not_allowed` and
  the folder name. Nothing is imported, not even the built-in folders.
- Each listed package must name a range of connector kit versions, and the
  kit in the image must fit it. Otherwise the start stops with
  `connector_package_kit_mismatch` (see "The kit range at start").

The plain public image has no allowlist file. There, only the built-in
folders are allowed, and MEHO starts as before.

## The allowlist file

Path: `/app/connector-packages.json`. The overlay image build writes it.

```json
{
  "packages": [
    {
      "name": "example-connectors",
      "version": "1.2.0",
      "wheel_digest": "sha256:<hex of the wheel file>",
      "folders": ["example_widget"]
    }
  ]
}
```

- `name` and `version`: the installed distribution. The version must match
  the installed version exactly.
- `wheel_digest`: the digest of the wheel the build installed. The start
  does not check it; it is shown in the start log line.
- `folders`: the folders the package adds under `connectors/`.

The start stops with `connector_package_list_invalid` when:

- the file is not valid JSON or has missing or unknown fields,
- two entries name the same folder,
- a listed package is not installed, or its version is different.

A listed folder whose files were not all installed by its package stops the
start with `connector_package_not_allowed`.

### The kit range at start

For each listed package, before MEHO looks at its folders, the start reads
the package's kit range and the kit version of the image:

- The range comes from the package's installed metadata: its
  `Requires-Dist` values, read with `importlib.metadata`. A value counts
  when it names `meho-connector-kit` with a version range, and has no link
  and no environment marker (a marker can switch it off). Several such
  values all apply.
- The kit version is the installed version of `meho-connector-kit`.
- The `packaging` library compares them.

A package with no range, or with a range that the kit does not fit, stops
the start with `connector_package_kit_mismatch`. The message names the
package, its range and the kit version of the image. Nothing is imported.
An image without the kit stops the same way.

The overlay build already refuses both cases (see "What the build checks").
So this stop only happens with an image made in another way. The plain
public image has no allowlist file, so this check does not run there.

## How "installed by" is checked

- Every installed distribution has a file list (`RECORD` in its
  `.dist-info` folder). MEHO reads it with `importlib.metadata`.
- For a folder, every file on disk must be in that list. `__pycache__`
  folders are skipped, because Python writes them at run time.
- So a file added later to a built-in folder also stops the start.
- A symbolic link anywhere in a folder, or a folder that is itself a link,
  stops the start. A wheel cannot contain links, and a link can point at
  files that are not in the list and that the walk would not see.

A source checkout set up with `uv sync` is an editable install. Its file
list does not name the source files. For it, every folder inside the
checkout counts as built in. The start log line then says
`source_checkout=True`. The MEHO image installs MEHO from a wheel, not as an
editable install, so the full check applies there.

## Writing the connector

A connector package is normal MEHO connector code in its own folder. It
works the same way as a built-in typed connector (one with hand-written
operations). The phpIPAM connector is a small, complete example:
`backend/src/meho_backplane/connectors/phpipam/`.

For a working start, copy the folder
[`templates/connector-package/`](../../templates/connector-package/README.md).
It holds a made-up connector package that imports MEHO only through the
connector kit, with its tests, and its README says what to rename. The CI
job "Connector package template" (`.github/workflows/ci.yml`) copies the
sample into the checkout, runs its tests and the operation contract check,
and runs the overlay wheel checks on its wheel. It runs on every pull
request that is not docs-only, so a kit change that breaks the sample fails
in the same pull request. From MEHO 0.50.0, a package test that looks up its
own target binds the view of its operator around that lookup only, as
the template's test helpers do (see its README).

The folder's `__init__.py` can do five things when MEHO imports it. The
first two are always needed:

1. **Register the connector class** with `register_connector_v2` from the
   connector kit (`meho_connector_kit`). The class is a subclass of the
   kit's `Connector`, or of its `HttpConnector` for an HTTP API. It sets
   `product`, `version` and `impl_id`, and has `fingerprint` and `probe`.
   It needs no `execute` (see "`Connector.execute`" below).
2. **Queue the registering function** with the kit's
   `register_typed_op_registrar`. Do not register the
   operations at import: the import must stay quick and must not touch the
   database.
3. **Register the approval previews**, if a change shows a person what it
   will do while it waits for approval. phpIPAM does this by importing its
   `writes` module.
4. **Declare the op classes**, if an operation needs an exact class for
   the broadcast feed, the approval queue and the flight recorder: a read
   whose answer holds a secret (`credential_read`), a change that makes
   a new credential (`credential_mint`), a change that sets, changes or
   stores a password, key, token or certificate (`credential_write`), a
   call that carries or sends a secret but writes and makes no credential
   (`credential_use`), or a change whose op id does not end in a write
   word (`write`). A `credential_use` operation does not count as a
   write for the announce gate, the announce reminder and the target
   activity warning. An operation that changes the target keeps a class
   that counts as a write (`write`, `credential_write` or
   `credential_mint`) and is not declared `credential_use`. The package
   does this in its own `op_classes.py`, imported from `__init__.py`:

   ```python
   # meho_backplane/connectors/example_widget/op_classes.py
   from meho_connector_kit import declare_op_classes

   declare_op_classes(credential_write=("example.widget.set_password",))
   ```

   `classify_op` in `broadcast/events.py` reads these declarations
   first. Core code lists no operation of a connector package. See
   [broadcast.md](broadcast.md), "Where an exact class comes from".
5. **Bring catalog rows**, if MEHO should make operations from the
   vendor's API file for the package's products. See "Bring catalog
   rows" below.

Nothing else runs at import. Other code that runs at import is a reason to
refuse the package in the review (see "The review checklist").

At start, after every folder is imported, MEHO runs each queued function.
It calls the kit's `register_typed_operation` once per operation. That
call stores the operation as a row, with its input and answer schemas, its
risk level (`safety_level`), whether it waits for approval
(`requires_approval`), its group and its texts for agents. It is safe to
run twice: MEHO runs it at every start.

```python
# meho_backplane/connectors/example_widget/__init__.py
import meho_connector_kit as kit

from meho_backplane.connectors.example_widget.connector import ExampleWidgetConnector
from meho_backplane.connectors.example_widget.operations import register_widget_operations

kit.register_connector_v2(
    product="example",
    version="1.x",
    impl_id="example-widget",
    cls=ExampleWidgetConnector,
)
kit.register_typed_op_registrar(register_widget_operations)
```

```python
# meho_backplane/connectors/example_widget/operations.py
async def register_widget_operations(*, embedding_service=None) -> None:
    import meho_connector_kit as kit

    from meho_backplane.connectors.example_widget.connector import ExampleWidgetConnector

    await kit.register_typed_operation(
        product=ExampleWidgetConnector.product,
        version=ExampleWidgetConnector.version,
        impl_id=ExampleWidgetConnector.impl_id,
        op_id="example.widget.list",
        handler=ExampleWidgetConnector.widget_list,
        summary="List the widgets.",
        description="...",
        parameter_schema={"type": "object", "properties": {}},
        response_schema={"type": "object"},
        group_key="widgets",
        when_to_use="...",
        safety_level="safe",
        embedding_service=embedding_service,
    )
```

Rules the code checks at start:

- `product` must be the first part of `impl_id` (`example` in
  `example-widget`). Otherwise the start stops. The connector id is
  `<impl_id>-<version>`, here `example-widget-1.x`.
- A handler is an async method of the connector class (passed as
  `ExampleWidgetConnector.widget_list`) or a module-level async function.
  It takes `operator`, `target` and `params` and returns a dict. A lambda
  or a nested function is refused.
- Keep every handler inside the package's own folder. MEHO records the
  package of an operation from the place of its handler (see "When a
  package is removed").
- Mark every input that holds an address MEHO connects to (a URL, a host
  name, a host and port) with the kit's `CALLER_ADDRESS_MARKER`
  (`x-meho-caller-address: true`) in its parameter schema. MEHO then runs
  the operation at `caution` or higher, and it waits for a person's
  approval. The operation contract check fails when an input looks like
  an address and has no marker.
- Call the kit's `declare_per_call_approval(op_ids)` at import for
  every operation whose call gives rights, for example one that adds a
  member to a directory group. Each call then waits for its own
  approval. A generic op id names its connector with `product` and
  `impl_id`.
- Call the kit's `declare_root_shell(op_ids)` at import for every
  operation that changes a host by running a command or script as root
  (for example over SSH with `sudo`). A run approval never covers such
  an operation: a person approves each call (see
  [run-approvals.md](run-approvals.md)).

MEHO does the rest for every operation: policy, approvals, audit, removal
of secrets from results, and a result handle (a link to the stored result)
for a long list. The handler returns plain data.

Before you build, run MEHO's operation contract check
(`backend/tests/cross/test_operation_contracts.py`) with the package's folder in
a MEHO checkout. The review for tier 2 asks for it too.

### Bring catalog rows

MEHO's connector catalog (`operations/ingest/catalog.yaml`, see
[spec-ingestion.md](spec-ingestion.md)) has one row per product and
version. A row says which vendor API file MEHO loads for
`meho connector ingest --catalog <product>/<version>`, the ingest profile
(how MEHO logs in and pages), and the safety overlay: the operations made
from the file that get a higher risk level or an approval, for example a
read whose answer holds credentials.

A package brings such rows itself. It is the only way: the public catalog
has no row for a product whose connector is not in the public tree.

1. Put a YAML file with the same `entries` shape as `catalog.yaml` in the
   connector folder, for example `catalog.yaml`. The `spec_resource` and
   `profile_resource` of each row name files in the same folder, so give
   the API file and the profile different names
   (`example.spec.yaml`, `example.profile.yaml`).
2. In the folder's `__init__.py`, call
   `register_connector_catalog(__name__)` from the kit. The one optional
   input is the file name, when it is not `catalog.yaml`. The call reads
   nothing.

   ```python
   # meho_backplane/connectors/example_widget/__init__.py
   import meho_connector_kit as kit

   kit.register_connector_catalog(__name__)
   ```

3. When MEHO starts, it reads the file with its own `catalog.yaml`
   (`load_catalog()` in `operations/ingest/catalog.py`) and runs the same
   checks on the rows: the schema, the registry check of each
   `(product, version, impl_id)`, and a dry run of the API file and the
   profile. A wrong file, a missing file, or a row for a product and
   version that the catalog already has stops the start with a
   `CatalogError` that names the package.

From then on the rows work like built-in rows: they are in
`GET /api/v1/connectors/catalog` and `meho connector catalog list`,
`ingest --catalog` loads the package's API file, and an ingest of the
product applies the safety overlay (`safety_overlay_for()`). Each row
says which package brought it (`ConnectorSpecEntry.source_package`);
`load_entry_spec()` and `load_entry_profile()` read a row's files from
the right place for either kind of row. When the package is removed,
its rows are gone at the next start. The stored operations keep the
risk level of their last ingest, as always.

Ingested operations run on a hand-written class only when the class
allows it. Set `accepts_ingested_operations = True` on each connector
class that serves the operations ingested from its catalog. Without it,
MEHO refuses the ingest of the API file under the class's name, and
refuses each ingested operation whose target resolves to the class
([spec-ingestion.md](spec-ingestion.md), "Which connector class ingested
operations run on"). Set it only on a class whose login and checks fit
any operation of the API file: an ingested operation runs none of the
checks of the class's hand-written operations.

A test for a package checks that the rows are there, for example that
`safety_overlay_for(product, version)` is not empty after the folder is
imported. `backend/tests/test_connector_package_catalog.py` does this
with a made-up package.

**Which MEHO modules a package may import.** Only the connector kit,
`meho_connector_kit` (see "The connector kit" below). Every other MEHO
module can change in any release. The page for connector authors in the
docs site, [`docs-site/extend/connector-kit.md`](../../docs-site/extend/connector-kit.md)
("Write a connector package"), lists every kit name.

More to read:

- [`docs/architecture/operations-substrate.md`](../architecture/operations-substrate.md):
  the operation table, the registry and how a call runs.
- [`docs/architecture/connectors.md`](../architecture/connectors.md): the
  `Connector` base class, fingerprint and probe.
- [`connectors-shared-vault-creds.md`](connectors-shared-vault-creds.md):
  how a connector reads the target's secret.
- [`connectors-shared-url-safety.md`](connectors-shared-url-safety.md):
  how a connector checks a value before it goes into a vendor URL path.

## Building an overlay image

An overlay image is the public MEHO image plus one or more connector
packages. The build lives in `deploy/connector-overlay/`:

- `Dockerfile` — two stages. The first stage checks and installs the
  wheels. The final stage starts again from the public image and copies in
  only the new files and the allowlist file.
- `overlay_check.py` — the checks. It uses only the Python standard library.
- `build.sh` — makes the build context and runs `docker buildx build`.
- `example/` — a small made-up connector package. CI builds an image from
  it (`.github/workflows/connector-overlay.yml`).

### What a connector package looks like

A connector package is a wheel whose files sit only in its own folders
under `meho_backplane/connectors/`, plus its `.dist-info` folder. It must
not ship `meho_backplane/__init__.py` or `meho_backplane/connectors/__init__.py`.
See `deploy/connector-overlay/example/pyproject.toml` for a working setup.
The libraries it needs come as extra wheels.

### What the build checks

The checks run in the first stage, with the system Python in isolated mode
and without the `site` module (`python3 -I -S`). So a `.pth` file in the
environment cannot run code in the checks.

1. **Before install**, for every wheel file:
   - each file in the wheel must be in its `RECORD` with the right sha256,
     and the reverse. A changed wheel is refused.
   - no start-up hook: no `.pth` file, and no module or package named
     `sitecustomize` or `usercustomize` in any form Python can import
     (a `.py` file, a compiled `.pyc` file, an extension module such as
     `.so`, or a folder). Python would run these before MEHO starts.
   - no compiled-file cache (`__pycache__` folder) above the wheel's own
     folder: not at the top of `site-packages`, not in `meho_backplane/`,
     and not directly in `connectors/`. Python can load a compiled file
     from such a cache instead of the source next to it, so a cache there
     could replace code of the public image. A cache inside the wheel's
     own folder is fine.
   - a connector wheel has files only in `meho_backplane/connectors/<folder>/`.
     Any other file, for example in MEHO's core files, is refused.
   - an extra wheel has no files in `meho_backplane/`, and no files for the
     `scripts`, `data` or `headers` parts of a wheel.
   - two connector wheels may not add the same folder.
   - a connector wheel must say which versions of the connector kit it fits:
     a `Requires-Dist` on `meho-connector-kit` with a version range, with no
     link and no environment marker. A wheel without one is refused, and the
     message names the package. Extra wheels need no kit range.
2. **Snapshot**: the build records every file of `/app/.venv` and the version
   of every installed library. The public image installs exactly the
   versions of its lock file (`uv sync --locked`), so these versions are the
   lock to check against.
3. **Install**: `uv pip install --offline --no-index --no-build` from the two
   local folders. No package index is used, and nothing is built from source.
   The kit is already installed in the public image, so uv checks each
   package's kit range against it. A range that the kit does not fit stops
   the install with `No solution found`. `overlay_check.py` adds no code for
   this. A unit test and the CI job (`.github/workflows/connector-overlay.yml`)
   check it with the uv version that the Dockerfile pins.
4. **After install**, against the snapshot:
   - every library keeps its version. Otherwise the build stops and names
     each library, for example `fakelib 1.0 -> 2.0`.
   - no file of the public image changed or went away.
   - every new file is in a new folder: a new top-level package, a listed
     connector folder that the public image does not have, or a new file in
     `bin/`. A new file in a folder of the public image is refused.
   - no new module or package has the name of one the public image already
     has. Python imports a package folder before a module file of the same
     name, so a connector folder `registry/` would take the place of MEHO's
     `connectors/registry.py`, and an extra wheel's folder `foo/` would take
     the place of a base library's `foo.py`. Both are refused. The same
     checks apply to start-up hooks and to compiled-file caches after
     install: a new `__pycache__` folder next to modules of the public
     image is refused, even when a connector wheel names it as its folder.
   - each connector package is installed, with its folders.
5. **Output**: the new files are copied to an output folder, and the
   allowlist file `/app/connector-packages.json` is written there. For each
   connector wheel it lists the package name and version (from the wheel),
   the sha256 of the wheel file, and its folders.

uv, pip and the wheel files are not in the final image.

### Tier 1: your own image

Anyone can build an overlay image for their own install. evoila does not
sign it, and the appliance does not accept it.

1. Put your connector wheels in one folder and the extra wheels they need
   in another. Get them from your private package repository first; the
   build uses no package index.
2. Pick the public image by its digest:

   ```bash
   docker buildx imagetools inspect ghcr.io/evoila/meho:v<x.y.z>
   ```

3. Build:

   ```bash
   deploy/connector-overlay/build.sh \
     --base ghcr.io/evoila/meho@sha256:<digest> \
     --connectors ./wheels/connectors --deps ./wheels/deps \
     --tag registry.example.com/meho-overlay:<x.y.z>-1 \
     --platform linux/amd64 --push
   ```

   Without `--push`, the image is loaded into the local Docker (one
   platform only).
4. Deploy it with the chart: set `image.repository`, `image.tag` and
   `image.digest` to your image.

### Try your image on a local kind cluster

To test before you push anywhere, load the image into a
[kind](https://kind.sigs.k8s.io/) cluster:

1. Build without `--push`, with a tag that is not `latest`. The image goes
   into the local Docker.
2. Make the cluster with Step 1 of
   [Try MEHO on your laptop](../../docs-site/install/try-on-laptop.md)
   (cluster name `meho`). Then copy the image into the cluster's nodes:

   ```bash
   kind load docker-image meho-overlay:dev-1 --name meho
   ```

3. Put these chart values into your values file, in place of the release
   tag. Do not pass a tag on the `helm` command line: it would win over
   the file.

   ```yaml
   image:
     repository: meho-overlay
     tag: dev-1
     digest: ""         # the image is in no registry, so it has no digest
     pullPolicy: Never  # use the loaded image; never try to pull it
   ```

4. Install MEHO with real login, policy and Vault. Go on with Step 2 of
   [Try MEHO on your laptop](../../docs-site/install/try-on-laptop.md),
   in the same cluster, with the `image` block of step 3 in its
   `values-kind.yaml` and without `--set image.tag=...` on the install
   command.
5. Check that `GET /version` lists your package under `connector_packages`.

A test vendor often has no TLS and sits on a private address:

- A vendor that answers on plain HTTP needs `extras.scheme: http` on its
  target. The default is `https`.
- A vendor on a private address needs that address or range in
  `config.targetSsrfAllowlist`. MEHO refuses private addresses by default
  ([`target-ssrf-guard.md`](target-ssrf-guard.md)).

### Tier 2: an image evoila signs

Only evoila's own connector packages go into an image that evoila signs.
In the appliance, connector code runs inside the server process, with all
of the server's rights. So a person reviews each package version as
carefully as MEHO's own code, and the review is recorded. An approval by a
bot does not count.

1. A person reviews the wheel with the checklist below and adds a review
   record for it (see "The review record").
2. Run the same build in evoila's CI, with `--push --sign --reviews <folder>`.
   Before the build starts, `build.sh` checks that each connector wheel has
   a review record for its exact name, version and wheel digest. Without
   one, it stops with a message that names the package. `--sign` runs
   `cosign sign --yes <image>@<digest>` on the pushed digest. In GitHub
   Actions this is keyless signing with the workflow's identity, the same
   way the public image is signed (`image.yml`). The job needs
   `id-token: write`.

   The overlay build signs with a key when one is given. Use
   `--sign-key <key>` in place of `--sign`. `<key>` is a key file or
   another key reference that cosign accepts. cosign reads the password
   of a key file from the `COSIGN_PASSWORD` environment variable.
   `--sign-key` needs `--push` and `--reviews`, the same as `--sign`. It
   runs this on the pushed digest:

   ```bash
   cosign sign --yes --key <key> --tlog-upload=false --use-signing-config=false <image>@<digest>
   ```

   The signature goes to the registry, next to the image. It does not go
   to a transparency log (a public list of signatures). This was tested
   with cosign 3.0.6, the version that the cosign installer pinned in
   this repo's workflows installs.
3. Check the signature before deploying:

   ```bash
   cosign verify <image>@<digest> \
     --certificate-identity-regexp '^https://github.com/<org>/<repo>/' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```

   For an image signed with a key, check it with the public key. Turn the
   log check off, because the signature has no log entry:

   ```bash
   cosign verify --key <public key> --insecure-ignore-tlog=true <image>@<digest>
   ```

4. Deploy by digest, as for tier 1.

#### The review checklist

The reviewer checks each point and confirms it in the record. The key in
brackets is the name of the point in the record.

- Every operation passes the operation contract check
  (`backend/tests/cross/test_operation_contracts.py`). (`operation_contracts`)
- The risk levels and approval flags fit what each operation does. A write
  is not marked as a safe read. (`risk_levels`)
- Secrets are removed from results, from errors and from test captures.
  (`secrets_removed`)
- The code calls only the target's own address, and no other host.
  (`target_address_only`)
- The licences of the package and of all its dependencies fit.
  (`licences`)
- The package has no start-up hooks: no `.pth` file, no `sitecustomize`
  or `usercustomize`, and no code that runs at import beyond registering
  its operations, its previews and its op classes. (`no_startup_hooks`)

#### The review record

A review record is one JSON file for one package version. It lives in the
release repository, in the folder that CI passes to `--reviews`. The
reviewer adds it with a signed-off commit (`git commit -s`), so the
history of the release repository also names the reviewer.

```json
{
  "name": "example-connectors",
  "version": "1.2.0",
  "wheel_digest": "sha256:<64 hex>",
  "reviewer": "Jane Example",
  "date": "2026-10-30",
  "checklist": {
    "operation_contracts": true,
    "risk_levels": true,
    "secrets_removed": true,
    "target_address_only": true,
    "licences": true,
    "no_startup_hooks": true
  }
}
```

- `wheel_digest` is the sha256 of the wheel file, the same value as in the
  allowlist file: `sha256sum <wheel>`, with `sha256:` in front.
- The check (`overlay_check.py check-reviews`) stops when:
  - no record has the wheel's name and version;
  - the record has another wheel digest. A changed wheel needs a new
    review, even with the same version;
  - a field is missing, the date is not `YYYY-MM-DD`, or a checklist
    point is not `true`;
  - the reviewer name ends in `[bot]`.
- Any record file in the folder that cannot be read also stops the check.
- `--reviews` without `--sign` or `--sign-key` runs the same check as a
  dry run.

## Control flow

1. Some code imports `meho_backplane.connectors` or any module under it.
   Python runs `connectors/__init__.py` first.
2. The first thing that file does is call `check_connector_folders()` in
   `meho_backplane/connector_packages.py`. It lists the subpackage folders with
   `pkgutil.iter_modules`, sorted by name, reads the allowlist file,
   checks each listed package, then checks each folder.
3. An unknown folder raises `ConnectorPackageError`. The import of
   `meho_backplane.connectors` fails, so no connector module can load.
   For the server this means `meho_backplane.main` does not even import.
4. On success, one log line, `connector_packages_allowed`, lists the
   allowed packages (name, version, wheel digest, folders).
5. Later, `_eager_import_connectors()` in `connectors/registry.py` imports
   every subpackage so each one registers. It does not check again.

The check is in the package `__init__`, and not in the start-up steps of
the server, because `main.py` imports connector code through its route
modules (for example the Vault and mail connectors) before those steps run.
The server start, the satellite runner start, the OpenAPI schema build and
the topology scope-repair tool all import the package, so all of them are
covered.

## Where operators see the installed packages

The start-up check keeps the packages it accepted. MEHO reads the
allowlist file only once, at start. `installed_connector_packages()` in
`connector_packages.py` returns that list, and these places show it:

- `GET /version` (no login needed): `connector_packages`, next to
  `git_sha`, `build_date` and `chart_version`.
- `GET /api/v1/health` and the MCP tool `meho_status`:
  `connector_packages`.
- `meho version` (when a backplane is known) and `meho status`: a
  `Connector packages:` line, with one line per package.
- The console dashboard: the "Connector packages" row in the Deploy
  card, under the deployed version.

Each entry has the name, version, wheel digest and folders, as in the
allowlist file. For the plain public image the list is empty, and the CLI
and the console say "none".

The package list also counts in two other places:

- **Approvals.** A waiting approval stores the running release, and that
  release includes a short digest of the installed connector packages. A
  new, updated or removed package ends waiting requests with reason
  `release_changed`. See [approvals.md](approvals.md).
- **Satellite runners.** A runner sends the digest of its own package set.
  MEHO gives a runner only the work items of a package it has with the same
  digest, and the runner refuses an item whose package set differs. See
  [satellite-runner.md](satellite-runner.md), "Connector package set
  check".
## When a package is removed

Each operation row records the package that wrote it, in the column
`endpoint_descriptor.owner_package`. `NULL` means the op is built into
MEHO (ingested ops are `NULL` too).

- At start, the `connectors` package records the allowed packages and
  their folders (`record_installed_connector_packages`).
- When a registrar writes a typed or composite op, MEHO looks at the
  op's `handler_ref`. If it lies in a folder of an installed package
  (`meho_backplane.connectors.<folder>....`), the row gets that package's
  name. Otherwise the row gets `NULL`. Every start writes it again.
- A row whose package is not installed is hidden. `search_operations`
  (also its exact-op mode), `list_operation_groups` and the descriptor
  lookup do not see it. A group that holds only such rows is hidden too.
- A call or a preview of such an op answers
  `connector_package_not_installed`, with the package name in
  `extras.package`. This holds only for an op that is on for the
  caller's tenant. An op that an operator turned off answers
  `unknown_op`, as it does with the package installed.
- The connector list (`GET /api/v1/connectors`, the MCP tool
  `meho_connector_list` and `meho connector list`) does not count such
  rows, and does not count a group that holds only such rows. When no
  row of a connector is left, the connector stays in the list with
  `state="package_not_installed"`, zero counts and
  `dispatchable=false`. Its `next_step` names the package. The MCP
  short row shows `status="package_not_installed"`, and the CLI table
  shows `no-package`.
- When search finds no enabled op and all rows of the connector come
  from such a package, the result has `outcome="package_not_installed"`,
  also when the operator had turned every op off before. The advisory
  names the package and says to install it again. A connector with a
  built-in row left gets `zero_enabled_operations` as before.
- Nothing is deleted or changed. When the package is installed again,
  the rows are visible again. An op the operator turned off stays off.
  But the start writes the texts from code again: an operator's own
  description (`custom_description`) and agent instructions
  (`llm_instructions`) do not come back (#5321). The same happens to
  every typed op at every start.
- When the package registers its ops again, it can raise an op's risk
  level or turn on its approval requirement, but never lower them. A
  stricter value saved on the row, for example one an operator set,
  stays. To lower it, the operator edits the op.

"Installed" is per MEHO process. Two servers with different images can
share one database: each one hides only the rows of the packages it does
not have.

On a Linux server and the appliance, an update with a download that does
not have an installed package stops before it changes anything, unless
the person runs it with `--confirm-connector-removal`
([linux-server-install.md](linux-server-install.md#the-connector-packages)).

### Rows with no package name

A row written by an image that had a connector built in has no package
name (`owner_package` is `NULL`). When a later image does not have that
code, the package rule above lets the row pass. So MEHO also checks the
code itself (`operations/_code_presence.py`, #5585). The code of a
connector is missing when all of these are true:

- it has a visible typed or composite row with no package name;
- it has no visible row of an installed package;
- none of the handlers (`handler_ref`) of those rows imports;
- no connector class resolves for its product and version.

Then:

- The connector list shows it with `state="code_not_installed"`, zero
  counts and `dispatchable=false`. Its `next_step` says that the code of
  the connector is not in this MEHO. The row has no package name, so the
  text names no package. The MCP short row shows
  `status="code_not_installed"`, and the CLI table shows `no-code`.
- `search_operations` (also its exact-op mode) returns no hits and
  `outcome="code_not_installed"`. `list_operation_groups` returns no
  group.
- A call or a preview answers `connector_code_not_installed`, with the
  connector id in `extras.connector_id`, in place of
  `handler_unreachable`. The descriptor lookup does not find the rows.
- Nothing is deleted or written. When the code is back, the same rows
  work again, with the operator's settings.

Not hit: a family with no class whose handlers import (`net.*`,
`secret.*`), a connector with a class, and a connector where at least
one handler imports. In the last case only the op whose handler is
missing fails, with `handler_unreachable`: during an upgrade, two
releases can share one database (`operations/dead_handler_sweep.py`).

Like "installed", this is worked out per MEHO process and never stored
on a row. Whether a handler imports is kept for the life of the process
(`handler_imports`), so a check does not import every handler on every
call. The usual check reads one row: a handler that imports ends it.

Limit: an op of a package whose handler lives outside the package's own
folders (for example in a built-in shared module) is recorded as built
in.

### When a package version removes an op

The rows above stay when the whole package is gone. When a new version of
a package drops one op, its row from the older version stays too: no
registrar writes it again, and its handler does not import. A package
cannot add to the core's `RETIRED_OPS` list
(`operations/dead_handler_sweep.py`). So it lists such ops itself, from
the `__init__` of its connector folder:

```python
import meho_connector_kit as kit

kit.register_retired_operations(
    __name__,
    [kit.RetiredOp("example", "1.x", "example-widget", "example.widget.old_report")],
)
```

- At start, after every registrar ran, the sweep deletes each listed
  built-in (`tenant_id IS NULL`) typed or composite row whose
  `owner_package` is the listing package. It logs `dead_handler_op_retired`
  once per row, with `owner_package`.
- A listed entry that names a row of the core (`owner_package` `NULL`) or
  of another package deletes nothing. A listing from a folder that is not
  part of an installed package deletes nothing and logs
  `package_retired_ops_ignored`.
- A row that no list names is kept, as for the core
  (`dead_handler_op_kept`).
- The same promise as for `RETIRED_OPS`: a listed `op_id` is never used
  again, and an entry stays in later versions of the package.

`backend/tests/test_package_retired_ops.py` covers these cases.

## The connector kit

A connector package imports MEHO only through one module:
`meho_connector_kit`, from the package `meho-connector-kit`. The names in
its `__all__` are the promise to package authors. Every other MEHO module is
private to the core and can change in any release. The design is in
[the decision record](../decisions/2026-11-01-connector-kit.md).

Where it lives and how it ships:

- The code is in `backend/connector-kit/`: `pyproject.toml` and the module
  `meho_connector_kit/__init__.py`. The module imports the names from the
  core modules and adds one of its own: `Target`, a typed class with the six
  target fields a connector may read (`name`, `host`, `extras`,
  `auth_model`, `verify_tls`, `secret_ref`). The fields are read-only. A
  `Target` fits every kit function that takes a target. The kit's
  `target_cache_key` takes a `Target` and makes the key from the target's
  tenant and row id inside the core, so those two fields stay private.
- The image build makes the kit's wheel next to MEHO's own
  (`backend/Dockerfile`, stage `wheelbuilder`), installs both, and checks
  that every kit name imports.
- In a checkout, `uv sync` installs the kit as an editable package (it is in
  the `dev` group of `backend/pyproject.toml`).
- The kit is never published on a public package index. It has no
  dependencies of its own: it only works next to MEHO.

The kit has its own version, starting at 1.0. It is not the MEHO release
number. A package states the kit versions it fits in its `pyproject.toml`,
for example `dependencies = ["meho-connector-kit>=1.0,<2"]`. The overlay
build refuses a connector package without a range, and uv refuses a range
that the kit in the image does not fit. MEHO checks the range again at
start (see "The kit range at start").

- The **first** number goes up when a name is removed, or its inputs
  change in a way that can break a package: a new input that can be given
  by its place, a new input with no default, a changed default, type or
  meaning of an input that exists, a new input on a function with a `**`
  input, or any other change of the name (for example its answer type).
  A package may break.
- The **second** number goes up when names are only added, a name is
  marked as old, or a function only gets new inputs that are given only by
  name (after the `*` or after a `*args` input) and have a default. A
  function with no such input before may get the `*` together with the
  new inputs. A package keeps working.

The kit also has `check_before_send` and `PrincipalBlockedStepError` (kit
1.8), and `build_http_client` (kit 1.12). `check_before_send` is the check of
the caller's block that the core's own clients run before each request
(`auth/principal_block.py`); it also notes that the call sends a request.
`build_http_client` (`connectors/_shared/http_client.py`) returns an
`httpx.AsyncClient` with that check as its last request hook, and refuses a
transport that retries by itself. It is the one way a package builds an
`httpx` client. The template's `tests/test_httpx_clients_have_the_check.py`
reports every other way, by what each name means: in the file's imports, in
the other files of the package, through a second name, and through
`getattr`, `importlib.import_module` and `__import__`. The
rules for a package, also for blocking and non-`httpx` clients, are in
[Write a connector package, "A client your package builds"](../../docs-site/extend/connector-kit.md#a-client-your-package-builds).

The kit also has `login_request` (kit 1.13), from
`connectors/_shared/login_mark.py`. A request that the code sends inside it,
straight on the pooled client of `HttpConnector`, is a login: it follows a
redirect on the same origin. A connector package gets the change rule for its
other requests that are not reads only when its class declares
`names_its_logins = True` (`HttpConnector.uses_change_rule`). It may declare it
when every login is sent inside `auth_headers` or inside `login_request`. A
package sends its own login with `send_login_request` (kit 1.13, in the kit
module): it sends one request on the pooled client inside `login_request`, so a
package never calls the private `_http_client`. The docs page for package authors explains it ("Logins and redirects"), and
`tests/test_connector_kit_login_request.py` checks it with a made-up package.

The kit also has `OperatorTokenRequiredError` (kit 1.14), from
`connectors/_shared/vault_creds.py`. A package raises it when a call needs a
person's sign-in to read the target's secret and has none, for any secret
store. It is a subclass of `VaultCredentialsReadError`. The scheduled topology
run counts it as a skipped target, not a failure (see `topology.md`).

`register_typed_operation` in the kit takes the optional `level_reason`
(kit 1.15): one line that says why a level is above the rule table. A pack
operation that leaves out a fact keeps its level and its approval mark.
MEHO writes one warning at registration, `operation_facts_warning`, that
names the missing facts. The level does not change. A pack level below the
table, with all nine facts declared, also stays, with the same warning. A
pack operation is never left out by these checks
(`policy-classification.md`, "Registration checks the level").

From kit 1.16 it also takes `credential` (`none`, `read`, `mint`, `write`
or `use`) and `caller_address`. Both are optional and given only by name,
so the kit version goes up by its second number. A pack operation that
leaves `credential` or `caller_address` out gets the same warning, and
keeps its level and its approval mark. `changes_rights` keeps the default
`False` of the released kit: the kit's `register_typed_operation` passes
it on to the core. Only the core's own function, which the built-in
operations call, has the default `None` ("not declared"), so a built-in
operation that leaves it out is left out at registration.

`level_in_force` (`policy/level.py`) reads an empty `changes_rights` of a
pack operation as yes for the high-risk raise. A change of rights in a
target system adds no wait by itself. Since release 0.50 the decision of every
call uses it (`decide_call`). A pack operation that leaves out a fact is
an open row: no agent rule counts for it, and its approval mark, a
credential class, an address parameter or the root shell mark make it at
least `dangerous`.

From kit 1.17 `register_preview_builder` takes the optional
`blast_radius` (given only by name, default `False`). A package sets it to
`True` when its preview gives the "what else is affected" block
(`BLAST_RADIUS_KEY` in `operations/_preview.py`) for every call. The level
code asks `has_blast_radius_preview(op_id)`; the input of a call never sets
it. A pack operation that declares `cannot_be_undone=True` and registers
below `destructive` is `destructive` in force with the mark, and
`dangerous` with every call waiting for a person without it
(`policy-classification.md`, "The blast-radius mark of a preview"). No
decision of MEHO reads it in this version.

From kit 1.18 the kit has `declare_op_classes` and
`declare_per_call_approval`: the same functions as in `op_classes.py`,
so a package declares the class and the per-call mark of its operations
without an import of a core module. The kit does not have
`declare_no_secret_value`, `declare_credential_capable`,
`declare_credential_capable_match` or `declare_credential_check`: only
connectors inside this repository call them today. A package that needs
one asks for it in a kit change of its own.

From kit 1.19 the kit has `require_authenticated_tls`, `AuthenticatedTls`
and `InsecureTransportError` (`connectors/_shared/authenticated_tls.py`).
A package calls `require_authenticated_tls(target)` before it reads the
target's secret. It refuses a target set to `extras.scheme=http`, a
`verify_tls` that is not exactly `True`, a host or TLS server name that is
not a bare host name or IP address (checked against an allowlist of DNS
label signs), a port outside 1 to 65535, and a CA pin that is not a PEM
bundle. It has
no switch to turn it off. Otherwise it returns an SSL context with
`CERT_REQUIRED` and the host name check on (the certifi or `SSL_CERT_FILE`
store, plus the CA pin through `_build_ca_pinned_ssl_context` of the HTTP
adapter), and the name the certificate must match (`tls_server_name`, else
the host). `HttpConnector` does not call it yet: it still honours
`verify_tls=false` and `extras.scheme=http` for the targets that use them.

For three classes, the kit also promises some of their insides:
`HttpConnector` (`__init__`, `auth_headers`, `aclose`,
`trace_response_body`, `_get_json`, `_post_json`), `PreviewContext`
(`target`, `operator`, `params`, `connector_instance`, `connector_id`) and
`Target` (its six fields). The list is `_PROMISED_PARTS` in the kit module.
For every other class the kit promises only the name.

### How a kit change is noticed

1. **The list file.** `backend/connector-kit/kit-names.json` lists every
   kit name: whether it is a class or a function, its inputs with their
   types and defaults, its answer type, and the promised parts of a class.
   It also holds the kit version.
2. **The test.** `backend/tests/test_connector_kit.py` builds the same list
   from the code and fails when the two differ. The message names each
   change, says which number of the kit version must go up, and names the
   command. The test also checks that the kit version is the same in the
   list file, the kit's `pyproject.toml` and `backend/uv.lock`, and that
   both kinds of target MEHO hands a connector (the database row in
   `db/models/tenancy.py` and the read model in `targets/schemas.py`) still have
   every field of `Target`. It also runs mypy on a small connector written
   only with the kit's types, so the kit's types keep fitting each other,
   and checks that reading a private target field is a type error.
3. **The command.** In `backend/`, run
   `uv run python -m scripts.write_connector_kit_names`, then `uv lock`.
   The command writes the list file again, raises the right number of the
   kit version, and writes the version into the kit's `pyproject.toml`.
   The first number goes up when a name is removed, or its inputs change
   in a way that can break a package: a new input that can be given by its
   place, a new input with no default, a changed default, type or meaning
   of an input that exists, a new input on a function with a `**` input,
   or any other change of the name (for example its answer type). The
   second number goes up when names are only added, a name is marked as
   old, or a function only gets new inputs that are given only by name
   (after the `*` or after a `*args` input) and have a default. A function
   with no such input before may get the `*` together with the new inputs.
   `scripts/release/check_connector_kit_release.py` uses the same rule.
4. **The owner.** `.github/CODEOWNERS` names the kit owner for
   `backend/connector-kit/`, so the pull request asks the kit owner to
   review the changed list file. It is a required review only when the
   rules of `main` ask for a code owner's review.
5. **The release.** Step 2 of [RELEASING.md](../RELEASING.md) runs
   `scripts/release/check_connector_kit_release.py`. When the kit changed
   since the last release tag, the release notes need a `### Connector kit`
   section that names the new kit version, and the kit version must have
   gone up far enough. Pull requests add no CHANGELOG lines; the release
   pull request writes this section.

### Old names

A name is not removed at once. First it is marked as old: add it to
`_OLD_NAMES` in the kit module, with what to use instead, and run the
command. The list file then says `"old"` for that name, and the second
number goes up. In a later kit version the name may go: the command and
the test refuse to remove a name that the list file did not mark as old.

### `is_session_expired`

A connector whose product ends a login session with a status other than 401
(for example 403 with a body of its own) can add the method
`is_session_expired(self, response: httpx.Response) -> bool`. It needs no kit
name: the dispatcher finds it by name, as it finds `invalidate_session`.

What the method must return:

- `True` only when the status and the body together say that the login
  session ended. The dispatcher asks only for a 4xx answer. Say yes only
  when the product refused the call before it ran: a repeat of a call that
  already ran could make the change twice.
- `False` for a wrong password or a locked account. Those are not "the
  session ended": a new sign-in cannot fix them, and more tries can lock the
  account. Report them from the sign-in as a `ConnectorAuthError` instead.
- `False` for a real 403 (missing rights). A raise counts as `False`.

What the dispatcher does on `True`:

- It calls `invalidate_session`, so the next call signs in again.
- It repeats the call once only when that cannot send a change twice: the
  operation's risk level is `safe`, or it is an ingested operation with one
  request. A typed write, a multi-step operation and a call that runs after
  a person's approval are not sent again, unless they are `safe`. The caller then gets
  `connector_auth_failed` that says the change may or may not have been made,
  stored as an unknown outcome (`execution_outcome: uncertain`).
- Before MEHO sends an approved change, it calls `invalidate_session(target)`
  once, so the change starts with a fresh login. The hook must accept the
  target alone; `rejected` is optional.
- The audit row of the call has `session_relogin` (true whenever MEHO dropped
  the kept login), `session_resent` (true only when MEHO sent the operation
  again), `result_unknown` (true when MEHO did not send it again: the change
  may or may not have been made) and `session_relogin_status`.
- A method that answers something other than `True` or `False`, or that
  raises, counts as "no". MEHO writes one warning log line for it.
- It never repeats twice. If the sign-in is refused, the caller gets
  `connector_auth_failed` that says the product refused the sign-in. If the
  same answer comes back, the text says the product took the new sign-in and
  still ended the session.
- The connector needs `invalidate_session` as well; without it the hook is not
  asked. Details: `docs/architecture/connector-auth.md`.

### `Connector.execute`

MEHO never calls `Connector.execute`. The dispatcher runs the handler that
`register_typed_operation` recorded. So `execute` has a default that raises
`NotImplementedError` with a message to use a registered operation, and a
connector package does not write its own.

## Key types

- `ConnectorPackageError` — raised when the start must stop. The message
  starts with the error code.
- `ConnectorPackage` — one entry of the allowlist file. `GET /version` and
  `GET /api/v1/health` use the same model for their `connector_packages`
  list.
- `installed_connector_packages()` — the packages the start-up check
  accepted.
- `installed_connector_package_names()`, `connector_package_of()` — the
  installed package names, and the package that owns a module path.
- `installed_owner_clause()`, `package_visible_group_clause()` in
  `operations/_lookup.py` — the filters that hide a removed package's
  rows and groups.
- `CONNECTOR_PACKAGES_FILE`, `BUILTIN_DISTRIBUTION` — the file path and
  the built-in distribution name.
- `register_connector_catalog()`, `load_entry_spec()`,
  `load_entry_profile()` and `ConnectorSpecEntry.source_package` in
  `operations/ingest/catalog.py` — the catalog rows a package brings, and
  where their files are read from.

## Secrets in an operation's answer

MEHO hides the value of every secret-named field (`password`, `token`,
`api_key`, `client_secret`, ...) in the answer of every operation, in the
sample rows and in the rows stored behind a result handle. This holds for
a package's operations as for the built-in ones; a package needs no code
of its own for it. MEHO shows the values only in the web console, to a
signed-in person; a call with `reveal_secret: true` from anywhere else is
refused and does not run. The audit row stores a keyed
fingerprint in place of each hidden value.

A field whose name looks like a secret but whose value is not one, for
example the date `password_expires_at` or the count `secret_id_ttl`, is
hidden too unless the package declares it. The registrar calls
`register_plain_fields(op_id, names)` from `meho_backplane.operations`,
once per operation, next to the operation's registration. A field that is
not declared stays hidden, so a forgotten declaration never shows a secret.
Details: `docs/codebase/redaction.md`, "Secret-named fields in every
answer".

## Record a live test

`docs/compatibility/live-tests.yaml` says which connector versions were
tested on a real system. It is one small file for every connector family.

- **Levels.** `read`: a read operation ran through MEHO against a real
  system of that version. `change`: a change operation ran, with approval.
  A `change` test also counts as a `read` test, so the file keeps only the
  highest level for each product version.
- **What a row means.** A connector id with tests was tested live. A
  connector id with `tests: []` is built (code and CI tests only), not yet
  tested live. A connector id that is not in the file is not yet recorded.
- **Who adds a row.** The person who ran the live test opens a pull request
  that adds one entry (product version, level, date, MEHO release). The pull
  request says where the evidence is kept.
- **No lab names or host names.** No IP address, no host name and no URL
  anywhere in the file.
- **The checks.** `backend/scripts/validate_live_tests.py` checks the file
  (level, date, MEHO release in `CHANGELOG.md`, one entry for each
  connector id and product version, no lab details). A product version is
  digits and dots, with an optional suffix like `2.7.2-RELEASE`. A connector
  id listed twice is refused, also when YAML would keep only the last one.
  `backend/tests/test_live_tests_record.py` checks that every connector id
  exists in the registry or in the enterprise pack list. The VCF manifest
  (`vcf-api-contract-manifest.yaml`) accepts a `live-verified` row only when
  this file has a test for that component at that version.

## Connector guides

A connector folder can hold how-to pages for agents in `guides/*.md`.
The code is `meho_backplane/connectors/guides.py`. This first part only
reads and checks the files; nothing shows them to agents yet.

Each file starts with a YAML front block between two `---` lines, then a
Markdown body:

```markdown
---
id: vmware.host.safe-evacuate
title: Move all VMs off a host before maintenance
when_to_use: A host must go into maintenance mode.
applies_to:
  - connector: vmware
    versions: ">=8.0,<10.0"
operations:
  - vmware.host.list
---
Run `vmware.host.list` first.
```

- All five keys are required, and no other key is allowed.
- `id` is a dotted lowercase name and is unique across all guides.
- `versions` is a PEP 440 version range, or `"*"` for any version. Quote
  the `*`: bare, YAML reads it as an alias and the file is refused.
- A file that holds what looks like a secret is refused (the same check as
  for knowledge pages, `kb/secret_check.py`).
- A guide file is at most 64 KiB and its front block at most 8 KiB. The
  front block may not use YAML anchors, aliases, merge keys or a key
  twice, and its nesting and number of values are capped.
- A link (symlink) is refused: a connector folder, a `guides` folder or a
  guide file must be the real thing. So is a special file, such as a pipe.
- A folder or file that cannot be read (for example, no read right) is
  refused too. It is not treated as empty.

`discover_connector_guides` walks every package folder (one with an
`__init__.py`) under `connectors/`, the same folders the start-up check
looks at. A package's folders sit there too and pass the start-up check
first, so the walk finds built-in and package guides alike and imports no
code. One bad file stops the load with `GuideError`; nothing is skipped.

`filter_guides_for_estate` keeps the guides whose connectors are all
installed and where at least one detected version fits a range. Several
`applies_to` rows for one connector are alternatives. A target with an
unknown version fits only `"*"`.

`validate_guide_operations` returns each op ID in `operations`, or in a
body code span that starts with a connector or op prefix the guide names,
that is missing from the operation catalog.

## Known limits

- Code that Python runs before MEHO starts, for example from a `.pth` file
  in an installed package, is not covered by this check. The overlay image
  build refuses such files (see "What the build checks").
- Plain modules (single `.py` files) directly in `connectors/` are not
  imported by the walk, so the check does not look at them.
- The check does not stop public code from importing a connector folder
  that left this repository in a package. A separate test does:
  `backend/tests/cross/test_split_ready_imports.py` reads every public module.
  It fails when a module imports one of those folders, or when such a
  folder comes back.
- MEHO must be installed, as a wheel or as an editable install of the same
  checkout. A bare source tree on `PYTHONPATH` that borrows another
  checkout's install has no file list and is outside that checkout, so
  every folder is refused and nothing imports.

## References

- `backend/src/meho_backplane/connector_packages.py`
- `backend/src/meho_backplane/connectors/registry.py`
- `backend/src/meho_backplane/operations/typed_register.py`
- `backend/src/meho_backplane/connectors/phpipam/` — a small typed connector to copy from
- `backend/tests/cross/test_connector_packages.py`
- `backend/tests/test_connector_package_owner.py`
- `backend/tests/test_connector_package_catalog.py` — the catalog rows a
  package brings
- `backend/connector-kit/`, `backend/scripts/write_connector_kit_names.py`,
  `backend/tests/test_connector_kit.py` and
  `scripts/release/check_connector_kit_release.py` — the connector kit
- `deploy/connector-overlay/` and `backend/tests/test_connector_overlay_build.py`
- `backend/tests/test_connector_overlay_review.py` — the review record
  check and `build.sh --sign` and `--sign-key`
- Wheel file format (`RECORD`, `.data` folder):
  https://packaging.python.org/en/latest/specifications/binary-distribution-format/
- `uv pip install`: https://docs.astral.sh/uv/reference/cli/#uv-pip-install
- Version ranges and `Requires-Dist`:
  https://packaging.python.org/en/latest/specifications/version-specifiers/ and
  https://packaging.python.org/en/latest/specifications/core-metadata/#requires-dist-multiple-use
- cosign signing: https://docs.sigstore.dev/cosign/signing/signing_with_containers/
- Python `importlib.metadata`:
  https://docs.python.org/3/library/importlib.metadata.html
- Installed file list (`RECORD`):
  https://packaging.python.org/en/latest/specifications/recording-installed-packages/
- Editable install marker (`direct_url.json`):
  https://packaging.python.org/en/latest/specifications/direct-url-data-structure/
