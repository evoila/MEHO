# How code is organised so pull requests do not conflict

Many pull requests are open at the same time. Two of them conflict when
both add a line at the same place, usually at the end of one shared list.
These rules stop that.

1. **One feature, one new file.** A new operation, or a small group of
   operations of one feature, goes in a new module. The module holds the
   rows (id, schemas, risk level, group, guidance), the handler and the
   preview. Adding a feature adds files. It adds no lines to a file that
   every feature edits.
2. **The package collects its modules at start-up.** The package finds its
   feature modules with `pkgutil`, as `connectors/registry.py` does. It
   reads the rows of each module and sorts them by id. There is no central
   list of modules, rows, imports or `__all__` names that each new feature
   must extend.
3. **What belongs to an operation is a field on its row.** For example its
   child calls, its preview builder, its version limits and its class (such
   as "credential write"). Never a side list in another file, keyed by
   operation id.
4. **Tests check rules, not copies.** A test reads the registry and checks
   rules: ids are unique, handlers exist, groups are known, the risk level
   fits the approval flag, examples are valid. A test never keeps a
   hand-written list of every operation, a copy of the registry or a count
   of operations. A feature's own test may pin its own rows.
5. **When a list is really needed, use one small file per entry or per
   feature, in one folder,** and read the folder. Example: the vendor API
   files that CI must find.
6. **Never merge a generated file by hand.** After you merge main, run the
   generator again. Example:
   `cd cli && make snapshot-openapi && make generate && make cli-docs`.
7. **Docs do not list or count operations.** Readers get the list from
   `list_operation_groups` and `search_operations`.
8. **Group texts stay hand-written.** They are text for the model. A new
   group adds its own entry. A new operation in an existing group changes
   nothing there.
9. **A migration takes its number last.** Merge main first, then take the
   next free number. The "Migration chain (single head)" check tells you
   when a number is taken.
10. **Old shared lists only get shorter.** A CI check,
    `backend/tests/test_shared_lists_only_shrink.py`, pins the length of
    each old shared list. If your change makes one longer, the check fails
    and says where the entry goes instead. If your change makes one
    shorter, lower its pin in the same pull request. When a list is gone,
    remove its row.

## Upgrade rows

Almost every pull request that changes behaviour adds a row to the upgrade
tables. Do not edit the tables. Add one file per row:
`docs/upgrade-rows/<version>/<short-name>.md`, with a `## Note` and an
`## Action` section of one line each (see `docs/upgrade-rows/README.md`).
A link in a row must be a full `https://` address, because the same row
goes into both tables.
`mkdocs build` adds the rows to the end of the table in
`docs-site/install/upgrades.md`. The release pull request runs
`python3 scripts/ci/upgrade_rows.py --write`, which adds the rows of the
release to the end of the table in `docs/deploying.md`. The checks are in
`scripts/ci/upgrade_rows.py`. The docs build and
`backend/tests/test_upgrade_rows.py` both run them. They fail on:

- a broken row file, or a file outside a version folder;
- a conflict marker line, a row with the wrong number of columns, or a
  doubled row in either table;
- a row added to either table by hand (the older rows are frozen, see
  `FROZEN_ROWS`);
- a row of the newest release (a `## [X.Y.Z]` heading in `CHANGELOG.md`)
  that is missing in `docs/deploying.md`;
- a new row in the folder of a version that was released before.

Why not a `merge=union` line in `.gitattributes`? It works with a local
`git merge`. But GitHub does not read `.gitattributes` merge rules when it
merges on its servers (the update button, the merge queue), so the conflict
would stay there. Reference:
<https://github.com/orgs/community/discussions/9288>.

**A new test file:** run the two list tests before you push:
`cd backend && uv run pytest -o tmp_path_retention_policy=failed
tests/test_outside_backend_tests.py tests/test_unit_connector_select.py`.
The first needs no list edit: it works the files out by itself. The
second fails when your file walks a folder tree (`rglob`, `os.walk`), and
says which line to add to which list.

**Before you open a pull request:** merge main into your branch and run the
tests again. Then check: does your change add a line to a file that other
features also edit? If yes, move that part into your own module.

## Where tests go

The unit tests are in `backend/tests/`. Most files sit flat in that
folder. Two kinds of tests have their own folder:

- **A test of one connector** goes in `backend/tests/connectors/<name>/`,
  with that connector's test helpers. Such a test uses only that
  connector. The folder name is the name of the connector folder in
  `backend/src/meho_backplane/connectors/`. The connectors get their
  folders step by step. Until a connector has its folder, its tests stay
  flat, named `test_connectors_<name>_*.py`.
- **A test that looks at many parts at once** goes in
  `backend/tests/cross/`. For example: a test that starts the whole app,
  reads every module or every connector, or checks a rule for every
  registered operation. These are exactly the files in `CONTRACT_TESTS`
  (`backend/tests/_unit_connector_select.py`). When you add a file there,
  add it to that list too. The short CI run for a change to one connector
  always runs this list.
- **Every other test** stays flat in `backend/tests/` for now.

The core packages (for example policy, audit or the API) get no test
folders yet. Most core tests send a request through the app, and one
request runs sign-in, policy, audit and broadcast code. So a core test
uses many packages at once. Core packages get folders only after the
tests that send a request are split from the tests of plain functions.

Rules that CI checks:

- Each unit test file name is used once under `backend/tests/`
  (`test_unit_test_file_names_are_unique` in
  `backend/tests/test_unit_test_map.py`). When a test file moves to another
  folder, the CI test picker finds it by its name.
- `folder_problems` in `backend/tests/_unit_connector_select.py` checks the
  folders: `tests/cross/`, `tests/connectors/` and each
  `tests/connectors/<name>/` have an `__init__.py`; `tests/cross/` holds exactly
  the `CONTRACT_TESTS` files; a connector test folder is named after a
  connector that no code outside the connector folders uses; and a file in
  a connector test folder uses no other connector.
- When you move a test file, also change its path in
  `backend/tests/_unit_shard_durations.json`, so the CI shards stay even.

Three tests in `backend/tests/cross/` fail CI when new code skips a safety
rule. Each one names what to fix:

- `test_route_rights_declared.py`: every route signs the caller in and
  runs a rights check, or is on a reviewed list with the reason. A REST
  route that approves, rejects, decides or raises rights also refuses an
  agent login. A check that only refuses an agent login is no rights
  check: a person with the read-only role passes it.
- `test_redaction_exceptions_reviewed.py`: every field a connector shows
  in full although its name looks like a secret
  (`register_plain_fields`), and every credential read that runs at once
  without approval (`declare_no_secret_value`), is on a reviewed list.
- `test_connector_cache_keys_tenant_scoped.py`: every dict a connector
  class keeps is keyed with the tenant (`target_cache_key`,
  `target_secret_cache_key` or `credential_cache_key`), or is on a list
  with the reason. A value read from a cache, or a parameter typed `str`,
  does not count as a tenant key.

## Examples in this repo

- **Kubernetes typed operations.** Each `ops_<feature>.py` module in
  `connectors/kubernetes/` exports `OPS`. `collect_ops` in `ops.py` finds
  the modules with `pkgutil` and collects their rows, sorted by op id. The
  guard test `test_connectors_k8s_ops_collect.py` fails when a module's
  rows are not collected.
- **Operation classes.** Each connector declares the class of its own
  operations (for example "credential write") in its own package, in
  `connectors/<name>/op_classes.py`. The core file `broadcast/events.py`
  lists no operation of another connector.
- **Migration numbers.** `scripts/ci/check_migration_heads.py` runs as the
  "Migration chain (single head)" check. Its message says which number to
  take next.
