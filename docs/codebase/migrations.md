# Alembic migrations

## Overview

MEHO uses [Alembic](https://alembic.sqlalchemy.org/) for database schema
management. Migrations live in `backend/alembic/versions/` as numbered Python
files (`0001_*.py`, `0002_*.py`, …). The chain runs against both SQLite
(development and unit tests) and PostgreSQL (staging and production).

The Alembic environment (`backend/alembic/env.py`) uses an async cookbook so
migrations run via the same `asyncio`-aware engine the application uses. Each
migration file's `upgrade()` and `downgrade()` functions run synchronously:
through `AsyncConnection.run_sync`, inside an `asyncio.run()` call in `env.py`
for a plain `alembic upgrade`, or on the connection that the migration runner
(`meho_backplane.db.migrate`) hands over. Do not `await` in migration
bodies; use synchronous SQLAlchemy Core (`op.get_bind()` / `bind.execute()`).

## File naming

```
<sequence>_<slug>.py
```

Sequence is zero-padded to four digits (`0001`, `0018`, …). The slug is
lower-case with underscores. Every new migration increments the sequence by one.

## Module names in `__all__` (#5683)

Every new migration lists its module names in `__all__`. The template
`backend/alembic/script.py.mako` writes this block:

```python
__all__ = [
    "branch_labels",
    "depends_on",
    "down_revision",
    "downgrade",
    "revision",
    "upgrade",
]
```

Why: Alembic reads `revision`, `down_revision`, `branch_labels` and
`depends_on` from the module itself. Nothing in the file uses them, so the
code-quality check (the CodeQL rule `py/unused-global-variable`) opened four
"Unused global variable" review threads on every pull request with a new
migration. The rule skips names that the module exports. A name in
`__all__` counts as exported. Without `__all__`, only names set with a plain
`=` count, and the template sets these names with a type annotation
(`revision: str = ...`), so they did not count.

Rules for the block:

- Use a plain `__all__ = [...]`, with no type annotation. The check does not
  read `__all__: list[str] = [...]`.
- Use a list of string literals, not a tuple. With a tuple the rule turns off
  for the whole file.
- Copy the block into a migration you write by hand.

`backend/tests/migrations/test_alembic_migration_exports.py` checks the
template and every migration after `0134`. Migrations up to `0134` are older
than the rule and stay as they are.

## UUID binding convention

**The most important rule for data migrations.**

SQLAlchemy's `Uuid(as_uuid=True)` column type (the project-wide default for
every UUID primary key and UUID foreign key) stores values differently per
dialect:

| Dialect    | Storage format         | Example                                |
|------------|------------------------|----------------------------------------|
| PostgreSQL | Native `uuid` type     | `fc8c7b96-89f9-4d0d-b164-7f3e8f29bd8d` |
| SQLite     | `CHAR(32)` hex string  | `fc8c7b9689f94d0db1647f3e8f29bd8d`      |

SQLite's bind processor calls `value.hex` — the 32-character hex form without
dashes. A data migration that writes `str(uuid_value)` (the 36-character
canonical dashed form) stores a string the ORM's FK lookup never matches,
because the ORM issues `WHERE id = <value.hex>` against SQLite rows.

**Always use `value.hex` on SQLite, not `str(uuid_value)`.**

### Canonical pattern

Every data migration that writes a UUID bind parameter must detect the dialect
and pass the right form:

```python
def _uuid_param(value: uuid.UUID, *, is_postgres: bool) -> object:
    """Return the correct bind type for a UUID on each dialect.

    On PostgreSQL the asyncpg driver accepts ``uuid.UUID`` objects
    directly.  On SQLite the stdlib sqlite3 driver does not register a
    UUID adapter, so pass the 32-char hex string (``value.hex``) to
    match the ``Uuid(as_uuid=True)`` bind processor's output.
    """
    return value if is_postgres else value.hex
```

Detect the dialect inside `upgrade()`:

```python
def upgrade() -> None:
    bind = op.get_bind()
    is_postgres: bool = bind.dialect.name == "postgresql"
    tenant_id = uuid.uuid4()
    bind.execute(
        sa.text("INSERT INTO tenant (id, slug) VALUES (:id, :slug)"),
        {"id": _uuid_param(tenant_id, is_postgres=is_postgres), "slug": "rdc-internal"},
    )
```

### Why `value.hex` not `str(value)`

`str(uuid.UUID(...))` produces the 36-char dashed form (`fc8c7b96-89f9-...`).
SQLAlchemy's bind processor for `Uuid(as_uuid=True)` on SQLite calls
`value.hex`, yielding the 32-char compact form (`fc8c7b9689f9...`). When a
migration stores the dashed form in a `CHAR(32)` column, ORM-issued FK joins
compare `fc8c7b96-89f9-4d0d-b164-7f3e8f29bd8d` against
`fc8c7b9689f94d0db1647f3e8f29bd8d` — bytewise mismatch, silently no rows
found.

This caused 88 cascading test failures in PR #1045 (G7.1-T5). The fix was a
one-line change in `0018_seed_rdc_internal_conventions.py`.

### Reading UUIDs back from the DB

SQLite via aiosqlite returns UUID-column values as plain strings (the `CHAR(32)`
storage value). PostgreSQL returns `uuid.UUID` objects. Normalise before
passing back as bind params:

```python
def _coerce_uuid(value: object) -> uuid.UUID:
    if isinstance(value, uuid.UUID):
        return value
    return uuid.UUID(str(value))  # str() here is safe: converting a str to UUID object
```

The `uuid.UUID(str(value))` call accepts both the 32-char hex and the 36-char
dashed forms and returns a proper `uuid.UUID` object; the returned object is
then passed to `_uuid_param` to get the dialect-correct bind value.

### Drift guard

`backend/tests/migrations/test_alembic_uuid_param_consistency.py` contains an AST-based
scanner that runs on every CI push and fails when any migration uses
`str(<uuid-ish>)` as a dict value in a bind parameter context. It also
contains a parametrised audit that checks each migration file individually
for granular CI failure attribution.

## Migration types

### Schema migrations (DDL-only)

The common case: `op.create_table()`, `op.add_column()`, `op.create_index()`,
`op.create_foreign_key()`. No data operations, no UUID bind params.

### Data migrations (seed / backfill)

Migrations that INSERT, UPDATE, or DELETE rows. Rules:

1. **Self-contained.** Do not import ORM models — models can change; the
   migration must be a frozen snapshot of the schema at the revision's
   point in time. Use `sa.table()` / `sa.column()` to reflect tables.
2. **Parameterised SQL.** Use `sa.text("... :param ...")` with named bind
   parameters — never f-string interpolation.
3. **UUID bind convention.** Use `_uuid_param(value, is_postgres=is_postgres)`
   (see above).
4. **Timestamps.** `now()` is PG-only. For SQLite, pass a Python
   `datetime.now(UTC).isoformat()` string as a bind parameter.
5. **Idempotent.** `ON CONFLICT DO NOTHING` / `ON CONFLICT DO UPDATE` so a
   re-run on an already-migrated DB is a no-op.
6. **Reversible — or a documented no-op.** Seed migrations undo their data in
   `downgrade()` (delete seeded rows by a stable discriminant such as
   `actor_sub` or slug) without touching rows the operator authored
   independently. Backfill-rewrite migrations (`0011`, `0038`) instead ship a
   **documented no-op** `downgrade()` when the pre-upgrade value carries no
   operator-recoverable state (restoring it would need a copy column, and the
   restored value serves no one). The no-op must say *why* in its docstring —
   explicit refusal beats silent partial recovery.
7. **Guard natural-key rewrites against collisions.** An UPDATE that rewrites
   part of a unique key (e.g. `0038` rewriting `product`) must carry a
   correlated `NOT EXISTS` twin check on the target key, or a row inserted
   under the new spelling after the fix-forward release will make the
   migration Job die with `IntegrityError` mid-deploy. Skip-and-leave beats
   delete: the skipped row stays in its pre-migration state, and destructive
   cleanup remains operator-driven.

### Constraint enforcement via triggers (Postgres-only)

Some invariants belong at the datastore, not in application code — the load-bearing
example is `audit_log` being **append-only** (CLAUDE.md postulate 7 / v0.1-spec
section 6). Migration `0100` installs a `BEFORE UPDATE OR DELETE ... FOR EACH ROW`
trigger (`audit_log_append_only`, calling `audit_log_reject_mutation()`) that
`RAISE`s on a direct `UPDATE` / `DELETE`, while `INSERT` / `SELECT` stay untouched.
Migration `0136` uses the same pattern for `instance_settings_revision`
(trigger `instance_settings_revision_append_only`; see `settings.md`).

What the trigger does and does not stop:

- It fires for every role. It stops mistakes, and roles that have no ownership,
  `TRIGGER` or `TRUNCATE` right on the table.
- It does not stop the table owner or a superuser. They can disable the trigger,
  replace the function, or `TRUNCATE` the table. So the running backplane should
  not be the owner: see "The runtime role" below. With one login for everything
  (the default for a bring-your-own PostgreSQL), the app login owns `audit_log`.
- It does not stop a role with the `TRUNCATE` right (row triggers do not fire on
  `TRUNCATE`), or a role with the `TRIGGER` right. Such a role can add its own
  trigger, which can change a row after the guard has allowed the update, or run
  code as the role that writes the next audit row.
- So treat `TRIGGER` and `TRUNCATE` on `audit_log` like ownership: do not grant
  them (`GRANT ALL` includes both). All of this was already true with `0100`.

Migration `0103` replaces the function to allow **one** kind of `UPDATE`: the
weekly `raw_payload` age-off (`meho_backplane.audit_retention`). What the guard
accepts today:

| Statement | Result |
|---|---|
| `INSERT`, `SELECT` | allowed (the trigger does not fire) |
| `UPDATE` that sets `raw_payload` from a value to SQL `NULL` and leaves every other column value unchanged, byte for byte | allowed, on any row of any age, for any role with `UPDATE`. The same value written again is allowed too, even when the disk holds it in another form (for example with other compression) |
| `UPDATE` that changes any other column, even together with `raw_payload = NULL`. This includes a value that only means the same (`json` key order or spaces, `1` vs `1.0`, SQL `NULL` vs JSON `null`) | rejected |
| `UPDATE` that sets `raw_payload` to a value (including the JSON literal `'null'`), or touches a row whose `raw_payload` is already `NULL` | rejected |
| `DELETE` | rejected, always |

How the `0103` check works:

- It compares `NEW` with `OLD` (with `raw_payload` set to `NULL`) using `*=`
  (`record_image_eq`). That operator compares every column value byte for byte.
- It never parses `json`. So a value that `jsonb` cannot hold (such as
  `\u0000`) does not break the age-off.
- A column added later is covered without a new migration. One exception: a
  `STORED` generated column is still empty in `NEW` when a `BEFORE` trigger runs,
  so it would make the age-off fail until the function is changed.
- The function pins `search_path = pg_catalog, pg_temp` and writes its operators
  as `OPERATOR(pg_catalog.=)` and `OPERATOR(pg_catalog.*=)`. So a caller cannot
  change the check by putting its own functions or operators (for example a fake
  `to_jsonb(audit_log)`) on its `search_path`.
- At the end, `0103` checks that the trigger really calls the new function (the
  new body and the pinned `search_path`). The `CREATE OR REPLACE FUNCTION` has no
  schema name, so with an unexpected `search_path` it could make a second, unused
  function in another schema. Then the migration fails instead of reporting
  success.

A rejected write raises the same text as before: `audit_log is append-only:
<UPDATE|DELETE> is not permitted (governance invariant, v0.1-spec section 6)`.
Before `0103`, the age-off `UPDATE` was rejected too, so `raw_payload` was never
emptied on PostgreSQL. The testcontainers tests in
`tests/migrations/test_migration_0103_audit_log_raw_payload_ageoff.py` run the real
age-off tick on PostgreSQL and pin every row of this table.

### The runtime role (the login of the running backplane)

The trigger stops writes; ownership and the `TRUNCATE` and `TRIGGER` rights get
around it. So the running backplane can log in with a second, narrower role,
apart from the owner login that runs the migrations
(`backend/src/meho_backplane/db/runtime_role.py`):

- **Who creates it.** The built-in PostgreSQL of the chart creates the role
  `meho_app` from its SQL file (`charts/postgres`, together with the Secret
  `<release>-core-postgres-meho-app` the secrets Job makes), with `LOGIN`, no
  superuser, no ownership, and `CONNECT` on `meho`. With your own PostgreSQL you
  create it the same way and name it in `postgres.runtime.role` and its DSN
  Secret in `postgres.runtime.credentialsSecret` (both keys, or neither;
  the chart schema stops an install with one of them):

  ```sql
  CREATE ROLE meho_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '<password>';
  GRANT CONNECT ON DATABASE meho TO meho_app;
  ```

- **Who grants its rights.** The migration runner, as the owner, after every
  `alembic upgrade head` (step 5 below). The chart passes the name as
  `DATABASE_RUNTIME_ROLE` to the migration container. The role gets `SELECT`,
  `INSERT`, `UPDATE` and `DELETE` on every table of `public` and the use of every
  sequence, also as the defaults for tables a later migration creates. On
  `audit_log` it gets only `SELECT`, `INSERT` and `UPDATE` of the column
  `raw_payload` (the weekly age-off). No `DELETE`, `TRUNCATE` or `TRIGGER`, and
  as a non-owner it cannot disable the trigger or drop the table.
- **Which login does what.** The backplane container reads `DATABASE_URL` from
  the runtime Secret; the hook Job and the `migrate` init container keep the
  owner login. Both empty (`postgres.runtime.*`) means one login for everything,
  as before.
- **What still needs the owner login.** The topology scope cut-over
  (`python -m meho_backplane.topology.scope_repair cutover`, see
  `docs/codebase/topology.md`) drops and creates an index and makes a column
  required. That is owner work, so run that command with the owner login
  (`DATABASE_URL` from `postgres.credentialsSecret`), not with the runtime login
  of the backplane pod. With the runtime login it stops before it changes
  anything (`must be owner of table graph_node`).
- **Tests.** `tests/migrations/test_migrate_runtime_role.py` runs the runner as
  a non-superuser owner on PostgreSQL and checks what the role can and cannot
  do; `tests/test_chart_runtime_database_login.py` pins the render in each mode.

Rules for this kind of migration:

1. **Postgres-only, dialect-guarded.** plpgsql trigger DDL is not portable to the
   SQLite dev/test lane. Guard the body with an early return so `upgrade()` and
   `downgrade()` are a clean no-op off PostgreSQL:

   ```python
   bind = op.get_bind()
   if bind.dialect.name != "postgresql":
       return
   ```

   The unit lanes assert the app-level convention (no code path mutates the row,
   except the `raw_payload` age-off);
   the trigger is the production-datastore backstop, exercised by the
   testcontainers slices in `tests/migrations/test_migration_rollback.py` and
   `tests/migrations/test_migration_0103_audit_log_raw_payload_ageoff.py`. A code
   path that writes to a guarded table needs a test on PostgreSQL: the SQLite lane
   has no trigger and passes even when the datastore would reject the write.
2. **Additive and forward-compatible.** `CREATE TRIGGER` / `CREATE OR REPLACE
   FUNCTION` are not on the compat guard's banned list, and they keep the rollback
   contract: an older image against the newer schema only ever `INSERT`s the row it
   already knew how to write, so the trigger never fires on the hot path.
3. **Reversible.** `downgrade()` drops the trigger then the function (reverse of
   create order), also Postgres-guarded. A migration that only changes the function
   (like `0103`) restores the previous function in `downgrade()` instead.
   `CREATE OR REPLACE FUNCTION` resets every setting it does not name, so the
   restored function also loses a pinned `search_path`.
4. **Pin the function's `search_path`.** A trigger function that is not
   `SECURITY DEFINER` runs with the caller's `search_path`. Add
   `SET search_path = pg_catalog, pg_temp` and write operators and types with the
   `pg_catalog` schema, so a caller cannot swap in its own functions or operators.

## One chain, one head (the single-head check, #4204)

The app expects exactly one newest migration (one "head").
`backend/src/meho_backplane/db/migrations.py` calls `get_current_head()`,
and that raises when two migrations share the same parent. Two pull
requests made at the same time often take the same next number and the
same `down_revision`. Git sees no conflict, because the file names
differ. Without a guard the clash shows up only in the merge queue, where
every database-backed job fails with hundreds of `Multiple head
revisions` errors.

`scripts/ci/check_migration_heads.py` finds the clash first. It reads
`revision` and `down_revision` from every file in
`backend/alembic/versions/` with the `ast` module. No database, no
Alembic install, well under a minute. It fails when:

- two files use the same `revision`,
- a `down_revision` names a revision that does not exist,
- more than one revision is a head.

`.github/workflows/migration-heads.yml` runs it as the check
**Migration chain (single head)**:

- on every pull request (no path filter, so the check can be required),
- in every merge-queue run (`merge_group`),
- on a push to `main` that changes a migration. That run first checks
  `main` itself. Then `scripts/ci/recheck_migration_prs.py` runs the
  check again for every open pull request that adds a migration, against
  the new `main`, and posts the result as a fresh check run on the pull
  request's head commit under the same check name. A branch that is
  behind `main` turns red before it can enter the merge queue.

The re-check works for every pull request: from a branch in this repo or
from a fork, with or without the workflow file on the branch. It runs
from a checkout of `main` on a GitHub-hosted runner. It fetches the pull
request's head commit, copies only `backend/alembic/versions/` out of it,
and reads those files. No code from the pull request runs. It reads the
whole list of open pull requests, page by page, and every page of a pull
request's changed files, so no pull request is too old or too big to be
re-checked. A pull request whose head moved since the listing is
skipped; its new head has its own pull request run. A pull request whose
list of changed files cannot be read, whose fetch fails or takes too
long, or whose migration files cannot be unpacked (for example a link
that points outside the work directory) is reported and skipped; the
other pull requests still get their result.

### What to do when the check fails

The "What to do" line of the check output says what to change. Example:

```
Migration chain check FAILED:
  - revision 0108 is used by 2 files: 0108_add_claims.py, 0108_add_scope.py
What to do: main is at 0108. Rename your migration to 0109 and set down_revision to '0108'.
Rule: each pull request with a migration must take the next free number and set down_revision to the newest migration on main. If the merge queue refuses your pull request, wait until the other migration is on main or its pull request has left the queue, then merge main and take the next free number again.
```

1. Rename your migration file to the number the message gives
   (`0109_<slug>.py`) and set `revision` to that number.
2. Set `down_revision` to the number `main` is at.
3. Update the `Revision ID:` and `Revises:` lines in the docstring.
4. Push. The check runs again on the pull request.

If the message says only "Set down_revision ... to ...", your numbers are
already right and only the named parent links are stale. If a migration on `main`
merges after you fixed it, the check runs again on your branch by itself
and tells you if you need to move once more.

Run it locally before you push (from the repo root):

```bash
python3 scripts/ci/check_migration_heads.py
```

To see the result as the check will see it after a merge with `main`,
pass `main`'s copy of the directory:

```bash
git fetch origin main
rm -rf /tmp/main-versions && mkdir -p /tmp/main-versions
git archive origin/main backend/alembic/versions | tar -x -C /tmp/main-versions
python3 scripts/ci/check_migration_heads.py --main /tmp/main-versions/backend/alembic/versions
```

Tests: `backend/tests/migrations/test_migration_heads.py` covers one head,
two heads, two files with the same number, a stale parent, a branch that
adds several migrations, two pull requests in one merge-queue run that
each add a migration on the same parent, and compares the script's heads with Alembic's
own `ScriptDirectory.get_heads()` on the real tree.
`backend/tests/migrations/test_recheck_migration_prs.py` covers the
re-check: a fork pull request and a branch without the workflow file both
get a check run on their head commit, a migration after the first 100
changed files is still found, and a pull request whose head moved, whose
files cannot be read, or that cannot be fetched or unpacked is reported
and skipped while the next one still gets its result.

### Two pull requests with a migration

Two pull requests can each add a migration with the same number, or with
the same `down_revision`. Each one alone passes its own check. Together
they give `main` two heads.

The merge queue stops this. A merge-queue run tests the tree that holds
`main` plus every pull request ahead of it in the queue. The check
**Migration chain (single head)** runs there too (`merge_group` in
`.github/workflows/migration-heads.yml`), and it is a required check. So
the second pull request fails its merge-queue run and leaves the queue.
`main` never gets the second head.

What each author does:

1. In the last push before you add the pull request to the merge queue,
   take the next free number, and set `down_revision` to the newest
   migration on `main`.
2. If the merge queue refuses the pull request with "Migration chain
   check FAILED", another migration got in first. The file names in the
   message show the other migration. If that migration is not on `main`
   yet, wait until it is on `main` or its pull request has left the
   queue. Then merge `main` into your branch, take the next free number,
   set `down_revision` to the newest migration on `main`, push, and add
   the pull request to the queue again.

Never build on a migration that is only in the merge queue. Only main counts.

In the merge queue, the "What to do" line can name a migration of a pull
request ahead of yours as if it were yours. The "Rule" line under it is
true in every case.

## Additive-only constraint

Migrations in `upgrade()` must be additive: `create_table`, `add_column`,
`create_index`, `create_foreign_key`, or data backfills. Destructive DDL
(`drop_column`, `drop_table`, `rename_table`, `alter_column nullable=False`,
raw `DROP …` / `RENAME …` / `SET NOT NULL` SQL) is forbidden in `upgrade()`.

The CI script `scripts/ci/check_migration_compat.py` enforces this at the AST
level. Production **never** runs `alembic downgrade` — rollback is
image-revert plus forward-compatible schema discipline (`helm rollback`
contract, Goal #11 DoD). The additive-only rule is what makes that safe: any
older image can read any newer schema. See the rollback contract below.

### Index rebuilds are permitted

`op.drop_index(...)` is **not** on the banned list, and rebuilding an index
(`drop_index` then `create_index`, e.g. to add or change a partial `WHERE`
predicate that neither PostgreSQL nor SQLite can alter in place) is an allowed
`upgrade()` operation. It removes no data and no column, and it stays
forward-compatible: an older image running against the rebuilt index sees the
same name and columns and enforces at least the same or a superset of what it
expects. Migration `0072` is the reference — it converts the full unique
`targets_tenant_name_idx` into a partial `UNIQUE (tenant_id, name) WHERE
deleted_at IS NULL` so soft-delete tombstones stop blocking name re-use
(#2874); an older image still 409s on a live duplicate and merely also
tolerates an insert over a tombstone. A rebuild whose new predicate is
*stricter* than the old one is not automatically safe — verify the existing
data satisfies it (or backfill first), exactly as a new `create_index` on a
populated table would.

## Where the migration runs (#5233)

One runner applies the migrations in every install:
`python -m meho_backplane.db.migrate`
(`backend/src/meho_backplane/db/migrate.py`). It runs `alembic upgrade head`
and has no flags. The chart starts it in one of two places:

| Install | Where the runner runs | Why |
|---|---|---|
| Bring your own PostgreSQL (`corePostgres.enabled: false`) | The `pre-install,pre-upgrade` hook Job `<release>-meho-migrate` (`deploy/charts/meho/templates/migration-job.yaml`), before the Deployment is created or rolled. | The database exists before `helm install`. This render does not change (`backend/tests/test_chart_bring_your_own_render.py`). |
| Built-in PostgreSQL (`corePostgres.enabled: true`) | The `migrate` init container of every backplane pod (`deploy/charts/meho/templates/deployment.yaml`). The hook Job is not rendered. | Helm runs hooks before it creates the release objects, and the built-in database is one of them. A hook would wait for a database that does not exist yet, so one `helm install` could never finish. |

An init container runs to the end before the pod's main container starts.
It uses the same image (with the digest pin), command, environment,
security context, volumes and `migrationJob.resources` as the Job;
`backend/tests/test_chart_migrate_init_container.py` compares the two.

Before it connects, the runner runs the backplane's start step for removed
install variables (`check_removed_variables`, see
[policy.md](policy.md)). A variable that would stop the backplane stops the
run with `migration_failed: RemovedVariableError: ...` and exit `1`, so the
database is not migrated for an install that would then not start.

The runner then does five steps on one database connection:

1. **Wait for the database.** In the pod, the built-in database starts at
   the same time as MEHO. The runner tries to connect every 2 seconds, for
   at most `MIGRATION_DB_WAIT_SECONDS` (default 300, the start-up budget of
   the built-in PostgreSQL). It prints `migration_db_waiting: <ExcClass>;
   waited <n> s of <limit> s` about every 15 seconds and
   `migration_db_ready: after <n> s` when it connects. After the limit it
   fails with `migration_failed: DatabaseNotReadyError: ...`. A server that
   answers but refuses the login or does not know the database (SQLSTATE
   class 28 or 3D) fails at once, because waiting does not fix a wrong
   password. The wait does not rely on the pod's restart back-off, which can
   grow to 5 minutes.
2. **Take the migration lock.** Every replica runs the init container, and
   two can start at once. The runner holds a session-level PostgreSQL
   advisory lock, key `MIGRATION_LOCK_KEY` (`0x4D45484F4D494752`, ASCII
   "MEHOMIGR"), on the same connection that runs the migrations. A second
   runner prints `migration_lock_waiting`, waits with `pg_advisory_lock`,
   then finds the schema at head and changes nothing. The lock is released
   in a `finally`, and the server also releases it when the connection
   closes. The runner commits right after it takes the lock: a session-level
   lock outlives the transaction, and Alembic must find the connection
   outside a transaction, or it treats it as the caller's transaction and
   never commits the migrations.
3. **Leave a newer database alone.** See the rollback contract below. When
   the database is at a revision this image does not know, the runner prints
   `migration_skipped: ...` and exits `0`.
4. **Upgrade.** The connection goes to Alembic in
   `Config.attributes["connection"]` (Alembic cookbook, "Programmatic API use
   (connection sharing) With Asyncio"); `backend/alembic/env.py` uses it
   instead of opening its own. A plain `alembic upgrade head` from the
   command line still opens its own connection and takes no lock.
5. **Give the runtime role its rights.** When `DATABASE_RUNTIME_ROLE` is set
   (see "The runtime role" above), the runner waits for that role to exist,
   for at most `MIGRATION_DB_WAIT_SECONDS` (it prints
   `migration_runtime_role_waiting` meanwhile; with the built-in PostgreSQL
   the reconcile sidecar creates the role a moment after the server
   answers), then grants it its rights in one transaction and prints
   `migration_runtime_role_granted: <role>`. A role that never appears fails
   the run with `migration_failed: RuntimeRoleMissingError: ...` after the
   schema upgrade went through. A name that is not a plain lower-case
   identifier fails the run before it connects. The step also runs after a
   skipped upgrade (step 3), and it is safe to run twice. Off PostgreSQL it
   prints `migration_runtime_role_skipped`.

Exit codes stay `0` (success, also a skipped run) and `1` (any failure),
with the line `migration_failed: <ExcClass>: <msg>` on stderr.

**What a failed migration does.** With the hook Job, Helm fails the release
at the hook step, also without `--wait`. With the init container, the
container exits `1` and the kubelet restarts it with back-off. The pod never
gets Ready, so `helm install --wait` or `helm upgrade --wait` fails at its
timeout. On an upgrade with the chart's default `Recreate` strategy
(#5024) the old pod has already stopped, so MEHO is down until
`helm rollback` (see `docs/acceptance/rollback.md`). Only with
`updateStrategy.type: RollingUpdate` do the old pods keep serving. Without
`--wait`, Helm reports success and only the pod status
shows the failure: install the built-in core with `--wait`. The form-2
installer does (`deploy/linux-server/lib/core.sh`, `install_core`). To read
the error: `kubectl logs <pod> -c migrate` (add `--previous` after a
restart).

**A lock that stays held.** The server releases the lock when the holding
connection ends. If the node of a migrating pod dies without closing its
connection, PostgreSQL notices this only through TCP keepalive, and the
next runner waits until then. `SELECT pid FROM pg_locks WHERE locktype =
'advisory' AND granted AND classid = 1296386127 AND objid = 1296648018`
shows the holder; `pg_terminate_backend(pid)` ends it.

Tests: `backend/tests/migrations/test_migrate_runner.py` (the wait, its time
limit, a refused login, the lock with real processes against PostgreSQL, the
skip on a newer database) and `test_migrate_runtime_role.py` (step 5).

## Rollback contract (readiness ↔ migrations, #1607)

The chart applies migrations before the new code serves: from a
`helm.sh/hook: pre-install,pre-upgrade` Job when the install brings its own
PostgreSQL, or from the `migrate` init container of each new backplane pod
with the built-in PostgreSQL (see "Where the migration runs" above). Helm's
`helm rollback` / `--atomic` reverts **manifests only** — a committed
migration survives (documented Helm limitation; hook resources are not
tracked as part of the release, and an init container's work is not a
manifest). After any rollback across a migration the database is therefore
*ahead* of the running image, by design.

With the init container, every pod of the older release also runs the
runner when it starts, for example after `helm rollback`. Alembic would fail
there with `Can't locate revision identified by '<newer>'`, and the older
pods could never start. So the runner checks first: when the database's
revision does not resolve in this image's `versions/` directory (the same
check as the readiness probe, `revision_known` in
`backend/src/meho_backplane/db/migrations.py`), it leaves the database alone
and exits `0`. The hook Job runs the same runner, so a `helm upgrade` to an
older chart version also passes the migration step instead of failing on the
unknown revision.

Two enforced invariants make that state safe instead of an outage (and
one more rule for data an older build must not act on, below):

1. **Additive-only `upgrade()`** (above, CI-gated by
   `scripts/ci/check_migration_compat.py` via `migration-compat.yml`) — the
   older code never depends on schema objects the newer migration removed,
   because nothing is removed.
2. **DB-ahead-tolerant readiness** — `db_migration_probe`
   (`backend/src/meho_backplane/db/migrations.py`) reports `ok=True` with
   detail `current=<newer> head=<older> db_ahead=true` when the DB's
   revision does not resolve in the image's `versions/` directory (only a
   newer release's migration can have stamped it). A revision the image
   *does* know that differs from head means the DB is **behind** — that
   still fails readiness, as does a fresh unmigrated DB.

**Data an older build must not use (#4622).** A rollback replaces the
program, not the database, so a table a newer build writes stays in place
and an older build reads whatever tables it knows. Where that would change
a safety decision, the newer build keeps the data in a table of its own
that older builds never read. The first case: the delete grants of the
old sandbox mode were kept in `sandbox_delete_grant` (migration `0115`), not in
`service_principal_grant`. So after a rollback to a build from before
sandbox mode, **an older build sees no delete grant**, and every delete
and every delete step waits for a person again. The same holds while old
and new builds run side by side during an update. The stored mode in
`sandbox_mode_state` and the audit column `audit_log.sandbox_mode`
(database default `false`) are additive, so an older build still starts
and writes audit rows against the newer schema; its rows carry the mark
`false`. The current build makes no delete grant and reads or writes
neither `sandbox_delete_grant` nor `sandbox_mode_state`. Its audit column
`audit_log.sandbox_mode` records whether test mode (`YOLO_MODE`) was on,
in the rows it writes. No database step changes a stored row, so a row
written by an older release still says whether sandbox mode was on.

Migration `0122` adds `operation_catalog_state`: one row that names the
release whose start last wrote the built-in operation rows. The start
writes it in the same transaction as the operation rows (#5019). An older
build never reads it, so it changes nothing after a rollback; the next
start of a build that knows the table writes it again.

Migration `0182` adds `embedding_state`: one row with the model that made
the stored vectors. The upgrade writes the model the install runs
(`RETRIEVAL_EMBEDDING_MODEL`, or the shipped default) and embeds nothing.
An older build never reads it, so a rollback is safe.

Before #1607 the probe demanded strict `current == head` equality, which
poisoned the deploy lifecycle twice over (live 2026-06-08, v0.12.0): the
moment the pre-upgrade Job committed `0037`, the *still-running* prior pods
flipped NotReady (their head was `0036`), and after `--atomic` rolled the
failed release back, the restored pods could never become Ready either —
the service could move neither forward nor back without manual `alembic`.

**Why not a `pre-rollback` downgrade hook** (the textbook Helm answer):
Helm renders rollback hooks from the *previous* release's stored manifests
(`pkg/action/rollback.go` builds the target release with
`Hooks: previousRelease.Hooks`), i.e. the **old image** — which does not
ship the newer migration scripts. `alembic downgrade` must load the script
of every revision it walks down through, so it dies with `Can't locate
revision identified by '0037'` (verified against Alembic 1.18.4) and the
failed hook would block the rollback outright. Even if the scripts were
available, an unattended downgrade is destructive: `0037`'s `downgrade()`
drops `doc_collections`, destroying anything written during the
failed-release window. Automatic downgrades stay banned.

**Trade-offs, accepted in #1607:**

- The probe no longer flags "DB at a revision this image does not know" as
  a failure, so a corrupted or foreign `alembic_version` value passes
  readiness. The dangerous direction (DB behind the code — expected tables
  or columns missing) still fails closed, and the tolerated state stays
  visible on `/ready` as `db_ahead=true`, and in `meho status` /
  `meho_status` as a database revision newer than the one this version
  expects (`db.revision` vs `db.head` on `/api/v1/health`, #4830).
- The tolerance ships *in the image being rolled back to*. Rolling back to
  a pre-tolerance image (strict-equality probe) across a migration still
  bricks readiness — recover by rolling forward.

`downgrade()` bodies remain **mandatory and real** (see `0037`): they are
the development-time symmetry check and the *manual*, operator-driven
escape hatch — never part of the automated deploy lifecycle.

What re-arms the trap: a migration that smuggles destructive DDL past the
compat gate, or a readiness check that reintroduces strict revision
equality. Both are CI/test-pinned (`test_migration_compat.py`,
`test_alembic_probe.py`).

## Testing a migration (the saved databases, #5295)

Tests for one migration live in `backend/tests/migrations/`. Most of them
start from a database at some revision (often the one just before the
migration under test), add rows, and then run the step they check.

Do not build that start point with `command.upgrade(cfg, "<rev>")` on an
empty file. That replays every migration from the first one, in every test,
and it made the migrations job run close to its time limit. Use the
`copy_migrated_db` fixture from `backend/tests/migrations/conftest.py`
instead:

```python
def test_backfill(
    alembic_cfg: tuple[Config, str],
    copy_migrated_db: Callable[[Config, str], None],
) -> None:
    cfg, sync_url = alembic_cfg
    copy_migrated_db(cfg, _DOWN_REVISION)  # a copy of a saved database
    _insert_old_row(sync_url)
    command.upgrade(cfg, _REVISION)  # runs only the step under test
```

How it works:

- The fixture builds a SQLite file at each revision a test asks for, once
  per test session, and keeps it. A file is built from the saved file of
  the nearest earlier revision, so the chain is replayed at most once.
- Each test gets its own byte copy, so no test sees another test's data.
  The copy fails if the test's file already holds data.
- A migration whose code reads `starting_heads` (today only `0115`) acts
  differently when the database is created from empty in the same run. The
  builder never steps over such a migration from a saved file. So every saved
  file is the same as a database built from empty in one upgrade.
- A test that checks what happens on a database created from empty keeps a
  plain `command.upgrade(cfg, ...)` call (for example the "new database" test
  of `0115`).
- The PostgreSQL container tests (`test_migration_rollback.py`,
  `test_migration_0103_audit_log_raw_payload_ageoff.py`) do not use it.

## Async and sync engine interaction

`backend/alembic/env.py` provides an async runner that wraps `upgrade()` and
`downgrade()` in `asyncio.run()`. Tests that call `alembic.command.upgrade()`
must therefore be synchronous (`def test_...`, not `async def test_...`) to
avoid "event loop already running" errors.

## References

- Task #1607: pre-upgrade hook ↔ auto-rollback trap; db-ahead-tolerant
  readiness probe (G0.22, 2026-06-08 outage).
- Task #5233: the migration as an init container with the built-in
  PostgreSQL; the database wait, the advisory lock and the skip on a newer
  database.
- Alembic cookbook, "Programmatic API use (connection sharing) With
  Asyncio": <https://alembic.sqlalchemy.org/en/latest/cookbook.html>.
- PostgreSQL advisory locks (session level, released at session end):
  <https://www.postgresql.org/docs/current/explicit-locking.html#ADVISORY-LOCKS>
  and <https://www.postgresql.org/docs/current/functions-admin.html#FUNCTIONS-ADVISORY-LOCKS>.
- Kubernetes init containers:
  <https://kubernetes.io/docs/concepts/workloads/pods/init-containers/>.
- Helm chart hooks (hook resources unmanaged by the release):
  <https://helm.sh/docs/topics/charts_hooks/>; `--atomic` rolls back
  manifests only, not hook side effects:
  <https://github.com/helm/helm/issues/7158>.
- PR #1045: the UUID `str()` vs `.hex` incident (G7.1-T5).
- Task #1095: UUID audit + drift-guard (G0.11 CI hardening).
- `backend/alembic/versions/0018_seed_rdc_internal_conventions.py`: the
  canonical data-migration reference implementation with `_uuid_param` and
  `_coerce_uuid` helpers.
- `backend/alembic/versions/0038_backfill_endpoint_descriptor_product_splits.py`:
  the canonical collision-guarded backfill-rewrite (correlated `NOT EXISTS`
  twin check on a partial-unique natural key, documented no-op downgrade).
- `backend/tests/migrations/conftest.py`: the `copy_migrated_db` fixture (saved databases per revision, #5295).
- `backend/tests/migrations/test_alembic_uuid_param_consistency.py`: drift-guard test.
- `backend/tests/migrations/test_alembic_migration_exports.py`: `__all__` check for new migrations (#5683).
- CodeQL rule `py/unused-global-variable`: <https://github.com/github/codeql/blob/main/python/ql/src/Variables/UnusedModuleVariable.ql>.
- `backend/tests/migrations/test_alembic_seed_rdc_conventions.py`: 0018 behavioural tests.
- `backend/tests/migrations/test_migration_compat.py`: additive-only CI guard tests.
- `backend/tests/migrations/test_migration_heads.py`: single-head CI guard tests (#4204).
- `backend/tests/migrations/test_recheck_migration_prs.py`: re-check of open migration pull requests after `main` moved (#4204).
