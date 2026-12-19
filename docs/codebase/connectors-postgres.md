# Connector: postgres (PostgreSQL 15–18, read-only)

## Overview

The `postgres` connector is MEHO's **first wire-protocol (non-HTTP) connector**.
It subclasses the generic `Connector` ABC (not `HttpConnector`) and drives an
`asyncpg` client over the PostgreSQL frontend/backend protocol v3 (default port
5432), under the `(product="postgres", version="16", impl_id="postgres-wire")`
registry triple plus the `("postgres", "", "")` wildcard fallback. It brings a
self-hosted PostgreSQL instance inside the MEHO dispatch → policy-gate → audit
seam, so an operator can triage "why did this query break / why is this table
bloated" through the same governed surface every other connector uses (#2236,
under Initiative #2228). It establishes the DB-connector shape the mongodb
sibling (#2237) reuses for a different wire driver.

The connector is **read-only, doubly enforced**: every session is opened with
`default_transaction_read_only=on` and a `statement_timeout` (server-enforced),
and the free-form `postgres.query` op additionally runs its statement through a
first-keyword allowlist and a deny list of server admin functions before it
reaches the wire, and refuses to run as a superuser role unless the target
allows it. Auth is **optional** — a trust-auth instance (no `secret_ref`)
connects with no password.

Source: `backend/src/meho_backplane/connectors/postgres/`.

## Key types

- **`PostgresConnector`** (`connector.py`) — `Connector` subclass. Class
  attributes: `product="postgres"`, `version="16"`, `impl_id="postgres-wire"`,
  `supported_version_range=">=15,<19"`, `priority=1` (outranks a
  `GenericRestConnector` auto-shim). Owns the connect/close lifecycle
  (`_connection` async context manager), `fingerprint`, `probe`, the eight op
  handlers, `register_operations`, and the `execute` dispatcher shim.
- **`PostgresOp`** (`ops.py`) — frozen dataclass carrying one op's registration
  metadata. `PG_OPS` is the tuple the registrar walks;
  `PG_WHEN_TO_USE_BY_GROUP` supplies the per-group `when_to_use` blurb.
- **`connect_read_only` / `assert_read_only_sql` / `PostgresReadOnlyError`**
  (`session.py`) — the wire-session factory (server-enforced read-only +
  statement timeout + the optional-auth branch) and the pure first-keyword
  gate + its violation type.
- **`assert_no_admin_functions` / `assert_not_superuser` /
  `PostgresSuperuserError`** (`query_guard.py`) — the two extra guards of
  `postgres.query`: the deny list of server admin functions
  (`DENIED_FUNCTIONS` + `DENIED_FUNCTION_PREFIXES`) and the superuser refusal
  with its target flag `extras["allow_superuser_query"]`.
- **`queries.py`** — the SQL text, row-shaping, and the `_jsonable` normaliser
  that coerces asyncpg's rich types (`datetime`, `Decimal`, `UUID`, `inet`,
  `bytes`) to JSON-serialisable primitives.

## Control flow

### Registration (two-phase, mirrors loki/pfsense)

- **Import time** — `postgres/__init__.py` calls `register_connector_v2` twice
  (versioned triple + wildcard). `_eager_import_connectors` discovers the
  subpackage by directory name. The `product="postgres"` token enters the
  `TargetCreate.product` OpenAPI enum via `registered_product_tokens()`
  (regenerated CLI snapshot at `cli/api/openapi.json`).
- **Lifespan** — `register_postgres_typed_operations` (queued via
  `register_typed_op_registrar`) delegates to
  `PostgresConnector.register_operations`, which upserts the eight descriptors
  into `endpoint_descriptor`. Idempotent across restarts.

### Dispatch

An op dispatches through `meho_backplane.operations.dispatch`, which resolves
the connector, runs the policy gate, validates params, and invokes the bound
handler `(operator, target, params)`. Each handler opens a read-only connection
via `self._connection(...)` (which delegates to `connect_read_only`), runs one
query function from `queries.py`, shapes the rows, and closes the connection.

Ops:

| op | reads | notes |
|----|-------|-------|
| `postgres.databases` | `pg_database` + `pg_database_size` | non-template dbs, owner, encoding, size |
| `postgres.schemas` | `pg_namespace` | user schemas (system + `information_schema` excluded) |
| `postgres.tables` | `pg_stat_user_tables` + size helpers | vacuum/analyze stats + total/table/index bytes |
| `postgres.indexes` | `pg_stat_user_indexes` + `pg_relation_size` | scan counters + index size |
| `postgres.activity` | `pg_stat_activity` | sessions; **query text omitted** (may hold literal secrets); `complete: false` when some sessions are hidden from the login |
| `postgres.settings` | `pg_settings` | curated set by default; `names` filter overrides; names with no row are listed in `missing` |
| `postgres.replication` | `pg_stat_replication` + `pg_stat_wal_receiver` + `pg_is_in_recovery()` / `pg_last_xact_replay_timestamp()` | physical streaming replication health + standby lag; symmetric (standbys on the primary, `wal_receiver` on the standby); LSNs cast to canonical `X/Y` text, `*_lag` as float seconds; **`conninfo` omitted** (holds the primary DSN) |
| `postgres.query` | any read-only statement | first-keyword allowlisted + admin functions denied + no superuser role + server read-only; row-capped |

Schemas/tables/indexes/query accept an optional `database` param (catalog stats
are per-database); tables/indexes accept an optional `schema` filter.

### Read-only enforcement (double)

1. **Server-enforced** — `connect_read_only` sets
   `server_settings={"default_transaction_read_only": "on"}` as a startup
   parameter, so every implicit single-statement transaction on the connection
   inherits it. A write (including one attempted directly on the connection)
   is rejected by PostgreSQL with `ReadOnlySqlTransactionError` (SQLSTATE
   25006).
2. **First-keyword allowlist** — `assert_read_only_sql` (used by
   `postgres.query`) parses the first significant keyword (skipping leading
   comments and wrapping parens) and rejects anything not in
   `{SELECT, SHOW, EXPLAIN, WITH, TABLE, VALUES}` **before a connection is
   opened**. `WITH`/`EXPLAIN` are admitted at the keyword level; a
   data-modifying CTE or `EXPLAIN ANALYZE <write>` that slips past is still
   caught by the server-side backstop. Leading comments are skipped the way
   PostgreSQL reads them: block comments nest, so a `/*` inside a block
   comment opens one more level and the comment ends only when every level is
   closed. A block comment that never closes leaves no first word, and the
   statement is refused.

The two defences are independent: the allowlist is a fast, transport-free
filter; the session flag is the authoritative backstop for the whole session
(not just the free-form op).

### Length of the `sql` text

The `sql` parameter of `postgres.query` holds at most `MAX_SQL_LENGTH`
characters (1,048,576, in `session.py`). The parameter schema carries it as
`maxLength`, so the dispatcher answers `invalid_params` for a longer text
before the policy check: no connection is opened and no approval request is
stored. A real read query is a few kilobytes, so the limit only stops texts
no query needs.

`run_query` runs the first-keyword gate and the admin function deny list in
a worker thread (`asyncio.to_thread`). So the event loop keeps serving other
calls while the two checks read the text.

### Statement timeout

Every session also sets `statement_timeout` as a startup parameter
(`DEFAULT_STATEMENT_TIMEOUT_MS`, 30 seconds, in `session.py`). PostgreSQL ends
a statement that runs longer, so one slow query cannot hold a backend open
for the curated ops or for `postgres.query`. The value is fixed; a target
cannot raise it.

### Extra guards of `postgres.query` (`query_guard.py`)

A read-only transaction stops writes to tables, but PostgreSQL still allows
some server admin functions inside it, and what they do depends on the login
role's rights. So the free-form op adds two checks:

1. **Admin function deny list** — `assert_no_admin_functions` runs after the
   first-keyword gate and before a connection is opened. It lower-cases every
   identifier-like word in the raw statement text and refuses the statement
   when a word is in `DENIED_FUNCTIONS` (server signalling such as
   `pg_terminate_backend` / `pg_reload_conf`, `set_config`, server file access
   such as `pg_read_file` / `lo_export`, backup and WAL control such as
   `pg_switch_wal`, recovery control such as `pg_promote`, replication slot
   and origin functions, statistics resets, `pg_notify`, and the built-ins
   that run a SQL string given as an argument: `ts_stat`, `ts_rewrite`,
   `connectby`) or starts with a prefix in `DENIED_FUNCTION_PREFIXES`
   (`pg_ls_`, `pg_logical_slot_`, `pg_stat_reset`, `pg_sleep`, `dblink`,
   `postgres_fdw_`, `query_to_xml`, `cursor_to_xml`, `crosstab`). The names
   are pinned to the PostgreSQL 16 pages "System Administration Functions",
   "XML Functions" (mapping tables to XML), "Text Search Functions" and the
   `tablefunc` extension. The SQL-running functions are on the list because
   a statement could build a denied name from string pieces (`'pg_' ||
   'terminate_backend(...)'`), which the word scan cannot see, and hand it
   to such a function; the server would join and run it. The scan does not
   strip comments or string literals first, so an unclosed quote cannot
   hide a later call; a false hit (a column named `pg_sleep`) only gives a
   clear refusal. Unicode-escaped identifiers (`U&"..."`) are refused as a
   whole. The prefixes cover no catalog view or role name
   (`pg_file_settings`, `pg_replication_origin_status`, `pg_read_all_data`,
   `table_to_xml` stay allowed).
2. **No superuser role** — `assert_not_superuser` runs on the open connection
   before the statement. It reads `pg_roles.rolsuper` for `current_user` and
   lets the query run only on a clear `false`; a `true`, a missing row or an
   odd value refuses with `PostgresSuperuserError`. A target that sets
   `extras["allow_superuser_query"]` to the boolean `true` skips the check
   (an operator's explicit choice for a lab or dev instance). The curated
   ops are not affected: their SQL is fixed catalog reads, so they still run
   as any role, including the trust-auth default `postgres`.

Both errors are `ValueError` subclasses, so the dispatcher renders the
message under `connector_error` and the caller sees which name or role was
refused.

### Auth (optional)

`connect_read_only` branches on `target.secret_ref`:

- **`None`** — trust-auth. Connects as `DEFAULT_TRUST_USER` (`"postgres"`) with
  no password (`pg_hba.conf` `trust`/`peer`, or a dev port-forward). This is
  the net-new "execute without a `secret_ref`" branch — every other execute
  path fails closed on an unresolved credential.
- **set** — resolves `{username, password}` via `load_basic_credentials`
  (operator-context Vault read). The password flows only into the asyncpg
  connect params; it never enters a log line or an `OperationResult`. A
  credentialled target reached without an authenticated operator (the
  operator-less `execute` shim / `probe`) fails closed inside the loader.

### Address check at connect time

`connect_read_only` hands the dial to `connect_checked`
(`connectors/_shared/dial_guard.py`). It checks the target address again
with the same rules and allowlist as when the target is saved. A host name
is looked up once, and asyncpg dials only the checked addresses, one after
the other until one connects. A host name that does not resolve is refused,
unless the exact name is on the allowlist. The refusal is a `ValueError`,
so it shows as a normal connector error. `fingerprint()` and `probe()`
report it as `auth_failed`, because both map every `ValueError` to that
reason.

### Fingerprint / probe

`fingerprint()` connects to the default maintenance database and reads
`server_version`, `pg_is_in_recovery()`, `server_encoding`, `data_checksums`,
and per-database sizes; any connect/credential failure maps to
`reachable=False` with the error under `extras` (never raises). The
`extras["error"]` value and the paired `postgres_fingerprint_unreachable`
warning log carry only the exception type name plus the probe's `reason`
(the list every connector kind shares, see `docs/codebase/targets.md`, "Why a
probe failed"; only an asyncpg login error is `auth_failed`, the address
rule's errors and a credential MEHO could not read are not), never `str(exc)` — asyncpg's auth rejection echoes the connecting
username, so the raw driver message must not reach either surface (#3297;
redaction seam `connectors/_shared/fingerprint.py`). `probe()` is a
`SELECT 1` handshake carrying no operator, so its failure reasons are
`auth_failed` (bad/unresolvable credential — a credentialled target on the
operator-less probe path resolves here), `tcp_unreachable` (`OSError`), and
`connect_failed` (other `PostgresError`).

## Dependencies

- `asyncpg` (already a backend dependency for the SQLAlchemy engine; used
  directly by a connector for the first time here) — the wire client.
- `_shared/vault_creds.py` — `load_basic_credentials` for the optional
  operator-context credential read.
- `_shared/dial_guard.py` — `connect_checked` for the connect-time address
  check.
- `operations/typed_register.py` — `register_typed_operation` and the registrar
  queue.
- `operations.dispatch` — the `execute` shim delegates to it.

## Known issues / scope

- **Lower bound is PostgreSQL 15.** The range follows the releases the vendor
  still supports (see "Supported versions"). `postgres.replication` reads
  `pg_stat_wal_receiver.written_lsn` / `flushed_lsn`, which every release in
  the range has.
- **A user-defined function is not inspected.** The deny list matches names
  in the statement text. A function a database owner wrote that calls an
  admin function inside is not seen; what it can do is bounded by the login
  role's rights, which is why `postgres.query` refuses a superuser role.
- **TLS is not yet wired.** `connect_read_only` passes no `ssl` argument, so it
  connects unencrypted (fine for a trust-auth port-forward or an in-cluster
  instance). A `verify_tls` / SNI-aware SSL path is a follow-up when a
  TLS-required target is registered.
- `postgres.activity` deliberately omits the in-flight `query` text (it can
  contain literal credential values); state/wait/timing columns are returned.
  A login without `pg_read_all_stats` sees other roles' sessions with no
  state, wait or timing. The server compares the query text with
  `<insufficient privilege>` and sends back only the `details_hidden` flag;
  the answer counts those rows in `hidden_sessions` and sets `complete: false`,
  so "no idle-in-transaction session" is never read from a partial list.
- `postgres.settings` lists every asked name with no row in `missing` and sets
  `complete: false`. `pg_settings` leaves out a name it does not know and a
  setting the login may not read, so a gap is not proof the setting is unset.
- `fingerprint()` treats a missing fingerprint row as a broken answer
  (`reachable: false`), never a reachable server with no version.
- Catalog stats are per-database — pass `database` to inspect a database other
  than the default `postgres`.

## What a target needs

`PostgresConnector` declares what a target of this product needs. The core only reads it; no login code changed.

- Default port: 5432.
- Extra settings: `allow_superuser_query`, an optional yes/no setting (default no). `postgres.query` refuses a superuser login unless it is on.
- Login: One way, `password`: `username` and `password`. A target with no secret connects as the trust-login role with no password.
- Test read: `postgres.databases` (a `safe` read that needs no input).

The declaration is on this class only. See [connector-target-form.md](connector-target-form.md).

## References

- asyncpg: <https://magicstack.github.io/asyncpg/current/>
- Read-only transactions:
  <https://www.postgresql.org/docs/current/sql-set-transaction.html>
- Monitoring stats (`pg_stat_activity` / `pg_stat_user_tables` /
  `pg_stat_user_indexes` / `pg_stat_replication` / `pg_stat_wal_receiver`):
  <https://www.postgresql.org/docs/current/monitoring-stats.html>
- Recovery information functions (`pg_is_in_recovery` /
  `pg_last_xact_replay_timestamp`, NULL outside recovery) and the admin
  function families on the deny list:
  <https://www.postgresql.org/docs/16/functions-admin.html>
- SQL-running built-ins on the deny list: `query_to_xml` family
  (<https://www.postgresql.org/docs/16/functions-xml.html>), `ts_stat` /
  `ts_rewrite` (<https://www.postgresql.org/docs/16/functions-textsearch.html>),
  `crosstab` / `connectby` (<https://www.postgresql.org/docs/16/tablefunc.html>)
- `statement_timeout`:
  <https://www.postgresql.org/docs/16/runtime-config-client.html>
- `pg_roles.rolsuper`: <https://www.postgresql.org/docs/16/view-pg-roles.html>
- Sibling read-only connector: `docs/codebase/connectors-loki.md`.
- Task #2236; Initiative #2228 (data-tier + hypervisor connector coverage);
  establishes the DB-connector shape for mongodb (#2237).

## Supported versions

The range is `>=15,<19`: the PostgreSQL releases the vendor still supports.
CI runs the container tests on PostgreSQL 16, 17 and 18
(`backend/tests/integration/test_connectors_postgres_container.py`). A target
detected as PostgreSQL 13 or 14 is not picked; the error names the range.
`strict_version_range = True` makes the fallback registration `("postgres",
"", "")` check the range too. It still serves a target whose version is not
known yet, and a probe still finds the connector.
The probe stores `server_version` as PostgreSQL reports it, which can carry
the distribution's build text (`13.16 (Debian 13.16-1.pgdg120+1)`). The
resolver checks the range against the leading number (`13.16`).
