# `cli/` — meho operator CLI

> Durable map of the Go CLI module. Update in lock-step with code
> changes; stale entries are bugs.

## Overview

`cli/` houses the `meho` operator binary — a single static Go
executable that operators (and dogfooding install scripts) point at
the backplane to perform the three Goal #11 v0.1 operations: `login`,
`status`, `version`. The module is independent from the Python
backplane (`backend/`); the two communicate exclusively over the
backplane's HTTP/JSON API, with the OpenAPI spec at the seam.

As of G2.6-T5 the v0.1 trio is wired (`version`, `login`, `status`)
and the multi-platform release pipeline ships every `v*` tag as
four tarballs (Linux, macOS), two Windows zip files + `SHA256SUMS` to
GitHub Releases via GoReleaser. Each archive and `SHA256SUMS` ships with a matching `.cosign.bundle`
sigstore bundle (signature + Fulcio cert + Rekor proof) under the
ADR 0006 identity-claim format. Server-driven subcommand discovery
runs at every startup (empty manifest in v0.1; populated by
post-Goal-2 backplanes without a CLI binary release). Manifest
commands may carry a `maturity` tier from the backplane's
feature-maturity registry (#2674); the CLI renders "(beta)" /
"(experimental)" after the short description in help output, and an
absent or unrecognized tier renders no label — version skew in
either direction degrades to unlabelled help (#2676).

The v0.2 substrate adds several statically-registered subcommand
trees alongside the discovery surface. All follow the same pattern:
a per-package `NewRootCmd()` returns a cobra parent that holds
per-verb subcommands; the parents register before the dynamic
discovery hook so backplane manifests cannot shadow built-in verb
names.

- `meho retrieval ...` — retrieval usage telemetry. It ships one
  verb, `usage`.
- `meho operation ...` — dispatcher meta-tools
  (`groups`, `search`, `call`, `preview`, `result-query`, `subops`).
- `meho connector ...` — spec-ingestion + review
  workflow (`ingest`, `ingest-status`, `list`, `catalog`, `review`,
  `groups`, `edit-group`, `edit-op`, `confirm-group`, `overrides`, `remove-override`,
  `enable`, `enable-reads` (always refused), `disable`, `delete`,
  `tenant-setting`).
- `meho audit ...` (G8.1-T3 #467) — audit-log query surface
  (`query`, `recent`, `show`, `who-touched`, `my-recent`) wrapping
  the four `/api/v1/audit/*` routes shipped by G8.1-T2 (#466). G8.2-T5
  (#1013) adds `replay <session-id>` — an ASCII parent/child session
  tree over `GET /api/v1/audit/sessions/{id}/replay` (`--json`,
  `--max-depth`; a 413 `session_too_large` redirects to
  `query --session-id`) — plus a `--session-id` filter on `query`.
  `reflex` reads the reflex-adoption numbers from
  `GET /api/v1/audit/reflex`.
  `count` (#4983) counts the rows that match the `query` filters, per
  event class, in one call (`POST /api/v1/audit/class-counts`).
  #4855 adds `trace list` (the operation runs that still have a stored
  flight-recorder trace, via `query` with `has_trace=true`, audit id
  first) and `trace show <audit-id>` (one trace over
  `GET /api/v1/audit/{audit_id}/trace`; headers and bodies only in
  `--json`).
  #5238 shows the tenant: the `query` / `recent` / `who-touched` /
  `my-recent` and `trace list` tables have a `TENANT` column (the
  tenant name, else the tenant id), each `replay` tree line ends with
  `tenant=<name or id>`, `show` prints a `tenant_name:` line under
  `tenant_id:`, and `--json` carries `tenant_id` and `tenant_name` as
  the backend sends them.
- `meho kb ...` (G4.1-T4 #418) — knowledge-base operator surface
  (`ingest`, `search`, `list`, `show`, `add`, `delete`) wrapping
  the five `/api/v1/kb*` routes shipped by G4.1-T2 (#416) plus the
  `/api/v1/retrieve` route (G0.4-T5 #262, `source="kb"` scoped)
  for the search verb.
- `meho conventions ...` (G7.1-T3 #315) — tenant-conventions
  operator surface (`list`, `show`, `create`, `edit`, `delete`,
  `history`) wrapping the six `/api/v1/conventions*` routes
  shipped by G7.1-T2 (#314). `edit` ships in two modes: flag-driven
  PATCH (scripting path) and `$EDITOR` interactive (operator
  conversational-edit path; fetches current body, opens
  $EDITOR/$VISUAL/vi on a `.md` tempfile, submits saved content as
  a `body`-only PATCH). `history` renders unified-diff per row
  (body_before → body_after); `--json` exposes raw history rows
  for `jq`/`diff -u` pipelines. The dropped-slug warning the issue
  body expected on `list` lives behind a T4 API surface that hasn't
  shipped yet; the verb is structurally ready.
- `meho remember / recall / forget / list / promote` — memory
  operator surface, registered as **top-level** verbs (no `memory`
  parent — per consumer-needs.md §G5's ergonomic shape:
  `meho remember "note"` rather than `meho memory remember "note"`).
  Wraps the four `/api/v1/memory*` routes shipped by G5.1-T2 (#422)
  plus `POST /api/v1/memory/search` (#3741, the same
  `MemoryService.search_memories` call MCP `search_memory` makes) for
  `meho recall --query`. `meho promote` calls
  `POST /api/v1/memory/{scope}/{slug}/promote`. Five scopes: `user` /
  `user-tenant` / `user-target` / `tenant` / `target`. The two
  target-scoped values require `--target NAME`; the CLI rejects a
  missing `--target` client-side before the round-trip.
- `meho migrate ...` (G5.3 #608–#612) — laptop-local memory migration
  surface. T1 (#608) ships the `migrate` parent + `memory` subcommand
  skeleton. T2 (#609) adds the frontmatter scanner + scope-suggestion
  table. T3 (#610) adds the machine-local detector. T4 (#611) wires the
  interactive `huh` picker, `--dry-run` (JSON envelopes), and
  `--non-interactive` (user/feedback only) paths. T5 (#612) adds the
  real HTTP submission layer (POST `/api/v1/memory`), post-login nudge,
  marker file, and `docs/cli/memory-migration.md`. Depends on
  `charm.land/huh/v2` (MIT).
- `meho runbook ...` (G12.5-T1 #1318, G12.5-T2 #1319) — eleven-verb
  runbook surface:
  - **Template side** (T1, six verbs): `list-templates`,
    `show-template`, `draft-template`, `edit-template`,
    `publish-template`, `deprecate-template` wrap the six
    `/api/v1/runbooks/templates*` routes shipped by G12.2-T3 (#1297).
    The two non-trivial verbs (`draft-template` / `edit-template`)
    accept `--from <file.yaml>` and run a local pre-flight (slug
    regex, step-id uniqueness + grammar, step / verify type
    allowlists, substitution allowlist over every string) that
    mirrors the backend's
    `_validate_step_ids_unique_and_substitutions_allowlisted` in
    `backend/src/meho_backplane/runbooks/schemas.py`. Pre-flight is a
    UX layer — the backend re-validates authoritatively at the wire.
    Read verbs are operator-level (with the tenant_admin /
    post-completion carve-out on `show-template`, implemented
    backend-side per #1309); write verbs require tenant_admin.
  - **Run side** (T2, five verbs): `start`, `next`, `abort`,
    `reassign`, `runs` wrap the five `/api/v1/runbooks/runs*` routes
    shipped by G12.3-T5 (#1311). `start` and `next` are the
    human-surface end of the substrate opacity contract (#1313,
    #1301): they render exactly one step body at a time, never the
    full template, never future steps. The renderer reads only
    fields under a narrow `stepBodyDTO` projection, so even a
    hypothetical backend bug leaking other step ids into the response
    envelope cannot reach the operator's terminal (regression-tested
    in `start_test.go` / `next_test.go`'s opacity tests). `next`
    carries the load-bearing interactive prompt: when the operator
    omits `--verify-response yes|no|escalate` and the substrate
    surfaces 422 `VerifyResponseRequiredError`, the CLI prompts on
    stdin and re-issues the call with the answer (error-as-control-
    flow per the issue's decision tree). `abort` follows the
    `meho kb delete` pattern for the missing-`--reason` case: prompts
    on a TTY, exits 1 with a useful message on non-TTY. Role-scoping
    is server-side: an OPERATOR caller never sees other operators'
    runs even with `--assignee` set; the CLI sends whatever flags the
    caller supplied and renders what the backend returns.
  - Both halves share the chassis (`runbook.go`, `yaml.go`): the
    `newAuthedClient` / `retryOn401` / `renderRequestError` /
    `renderHTTPStatus` helpers, the 1 MiB response-body cap, and the
    FastAPI HTTPException detail decoder. The run-side verbs read the
    raw response bytes for the **200/201 discriminated-union body**
    (kind=current_step | completed) — the codegen lifts that into a
    struct with an unexported `union json.RawMessage` field, so
    `decodeNextStepResponse` re-reads the kind discriminator off the
    raw bytes regardless. `start.go`'s `postStartRun` keeps the
    `rawNextResponse` shim for that; `next.go`'s `postNext` now uses
    the generated typed client (`...WithResponse`) directly, reading
    `resp.Body` for the union render and the typed `resp.JSON422` for
    the verify-prompt probe. The 422 bodies are now the OpenAPI
    `HTTPValidationError` list shape (#1364), so the typed parser
    deserializes them cleanly instead of rejecting the legacy
    `{"detail": "<string>"}` body.
  - T3 (#1320) ships [`docs/cli/runbook.md`](../cli/runbook.md) — the
    operator-facing CLI reference for the eleven-verb tree (synopsis +
    role gate + exit codes per verb, three worked transcripts —
    execution / authoring / escalation, the YAML template body schema,
    and the explicit "no skip, no force-advance" CLI contract).

## Module layout

```text
cli/
├── go.mod                  # github.com/evoila/meho/cli; Go version set by its `go` directive.
├── Makefile                # build / test / lint / install / generate / snapshot / release.
├── .golangci.yml           # linter config (rationale below).
├── .goreleaser.yaml        # GoReleaser v2 release config (rationale: § Release pipeline).
├── .gitignore              # bin/, dist/, LICENSE-copy, coverage artefacts.
├── README.md               # user-facing quickstart.
├── api/
│   ├── openapi.json        # OpenAPI 3.0 snapshot — input to oapi-codegen.
│   ├── oapi.config.yaml    # oapi-codegen v2 generation config.
│   └── snapshot-openapi.py # FastAPI → 3.0-downgrade helper.
├── cmd/
│   ├── docgen/             # writes the CLI reference page `docs-site/reference/cli.md` (`make cli-docs`).
│   └── meho/
│       └── main.go         # entry point; honours output.ExitCoder.
└── internal/
    ├── api/
    │   ├── client.gen.go      # generated typed client (oapi-codegen v2.5).
    │   ├── client.go          # auth-aware wrapper; NewAuthedClient + GetHealth.
    │   ├── redirect.go        # redirect rule of the MEHO API client: the Authorization header goes only to the scheme, host and port of the first request.
    │   ├── validation_error.go # HTTPValidationError.UnmarshalJSON: a 422 `detail` may be a string or a list (#5134).
    │   ├── workref.go         # Meho-Work-Ref header + MEHO_WORK_REF env names, work-ref shape check, context helpers (#3804).
    │   ├── tenant.go          # Meho-Tenant header + MEHO_TENANT env names, context helpers (#5241).
    │   └── refresh.go         # lazy 401-retry refresh via x/oauth2.
    ├── auth/
    │   ├── devicecode.go      # OAuth 2.0 device-code flow + OIDC discovery.
    │   ├── devicecode_test.go # httptest-driven flow + discovery tests.
    │   ├── endpointurl.go     # discovery document checks: issuer is the realm, addresses use https (http only to loopback); redirect check for every identity provider request (WithRedirectCheck); IsLoopbackHost.
    │   ├── endpointurl_test.go # issuer, scheme, loopback and redirect tests; the sign-in opens only web links.
    │   ├── resolver.go        # --resolve host:port:ip parsing + pinned-dial http.Client (split-DNS escape hatch, #2107).
    │   ├── resolver_test.go   # parse matrix + pinned-dial proof + AC#2 device-auth-POST honours-pin test.
    │   ├── store.go           # TokenStore interface + keyring/file backends.
    │   ├── store_test.go      # file-fallback round-trip + 0600-mode test.
    │   ├── config.go          # config file ($XDG/meho/config.json): backplane URL + the tenant from `meho tenants use` (#5241).
    │   └── config_test.go     # roundtrip + 0600/0700 mode test.
    ├── privatefile/
    │   ├── privatefile.go     # Write / WriteIn: the one way the CLI writes a private file (new file, then rename).
    │   ├── lock.go            # Lock: one meho command at a time reads, changes and writes a file (lock file <path>.lock).
    │   ├── lock_other.go      # Linux and macOS: flock on the lock file, which has mode 0600.
    │   ├── lock_windows.go    # Windows: LockFileEx on the lock file, which has the owner-only access list.
    │   ├── create_other.go    # Linux and macOS: the file is made with mode 0600.
    │   └── create_windows.go  # Windows: the file is made with one access entry, full rights for the current user, and no entries from its folder.
    ├── cmd/
    │   ├── root.go            # cobra root + dynamic-discovery hook + global --work-ref pre-run (#3804).
    │   ├── tenant_header.go   # root pre-run that picks the tenant (MEHO_TENANT, else the stored choice) for the Meho-Tenant header (#5241).
    │   ├── root_test.go       # built-in command surface + dynamic-graft test.
    │   ├── version.go         # `meho version` subcommand.
    │   ├── version_test.go    # output-contract test.
    │   ├── login.go           # `meho login` subcommand + auth-config discovery + --resolve split-DNS pin (#2107) + config persistence + post-login memory-migration nudge (T5 #612).
    │   ├── login_test.go      # override-resolution + help-flag + --resolve help/hint (#2107) + post-login nudge tests.
    │   ├── status.go          # `meho status` subcommand + --json + URL resolver + printVersionSkew (shared with login, #3871).
    │   ├── status_test.go     # happy/JSON/no-creds/unreachable/401/redaction tests.
    │   ├── doctor.go          # `meho doctor` (#3666) — command, report model, redaction, exit codes.
    │   ├── doctor_offline.go  # offline layer: binary, config, credential store, plugin shim/lock/cache, plugin settings, CA bundle.
    │   ├── doctor_online.go   # authenticated layer: DNS, token + refresh, MCP handshake, working-surface compare.
    │   ├── doctor_keycloak_realm.go # authenticated layer: warns about Keycloak targets MEHO refuses (GET /api/v1/targets/checks/keycloak-realm; all tenants for a platform admin).
    │   ├── doctor_server.go   # server layer (#4740): runs `meho-host check --json` as root on a form-2 server.
    │   ├── doctor_test.go     # offline, credential-store, redaction, and httptest MCP-stub tests.
    │   ├── doctor_server_test.go # server layer with a fake meho-host: root, not root, laptop, bad answers, time limit.
    │   ├── audit/            # G8.1-T3 #467 — `meho audit …` verb tree.
    │   │   ├── audit.go          # NewRootCmd + shared typed-client helpers (G0.12-T5 #1263).
    │   │   ├── query.go          # `meho audit query` (POST /api/v1/audit/query).
    │   │   ├── count.go          # `meho audit count` (#4983; POST /api/v1/audit/class-counts) — the query filters without --limit / --cursor; work-ref filter is --filter-work-ref; prints the counted window.
    │   │   ├── recent.go         # `meho audit recent` — shortcut for `query --since 24h`.
    │   │   ├── show.go           # `meho audit show <audit-id>` (GET /api/v1/audit/show/{id}).
    │   │   ├── who_touched.go    # `meho audit who-touched <target>` (GET /api/v1/audit/who-touched/{target}).
    │   │   ├── my_recent.go      # `meho audit my-recent` (GET /api/v1/audit/my-recent).
    │   │   ├── replay.go         # `meho audit replay <session-id>` (GET /api/v1/audit/sessions/{id}/replay) — ASCII tree + 413 redirect.
    │   │   ├── trace.go          # `meho audit trace` group + `trace list` (#4855; POST /api/v1/audit/query with has_trace=true, audit id first).
    │   │   ├── trace_show.go     # `meho audit trace show <audit-id>` (GET /api/v1/audit/{id}/trace) — header + one line per span; no header/body values.
    │   │   ├── audit_test.go     # helper + URL-normalisation + register-all-verbs tests.
    │   │   ├── query_test.go     # body-marshal + render + 400-passthrough + --session-id tests.
    │   │   ├── count_test.go     # window + per-class render, wire filters, --json as it came, refused --since, flag names.
    │   │   ├── show_test.go      # path-escape + 404 / 422 surface + summary render tests.
    │   │   ├── replay_test.go    # tree render + --json + --max-depth fold + 413 redirect tests.
    │   │   ├── trace_test.go     # has_trace body + audit-id-first table + --json + 403 tests.
    │   │   ├── trace_show_test.go # span lines without header/body values + --json unchanged + no-trace exit 0 + 404 / 403 tests.
    │   │   ├── who_touched_test.go # query-param emit + table render tests.
    │   │   ├── my_recent_test.go # JWT-only-principal contract tests.
    │   │   └── recent_test.go    # since=24h binding + --json passthrough tests.
    │   ├── kb/               # G4.1-T4 #418 — `meho kb …` verb tree.
    │   │   ├── kb.go             # NewRootCmd + newAuthedClient / retryOn401 / renderHTTPStatus typed-client helpers (G0.12-T9 #1267) + body/metadata/confirm helpers.
    │   │   ├── ingest.go         # `meho kb ingest <directory> [--dry-run]` (POST /api/v1/kb/ingest).
    │   │   ├── search.go         # `meho kb search <query>` (POST /api/v1/retrieve, source="kb").
    │   │   ├── list.go           # `meho kb list [--filter --limit --offset]` (GET /api/v1/kb).
    │   │   ├── show.go           # `meho kb show <slug>` (GET /api/v1/kb/{slug}); body to stdout.
    │   │   ├── add.go            # `meho kb add <slug> --body @file|@-|text` (POST /api/v1/kb).
    │   │   ├── delete.go         # `meho kb delete <slug> [--confirm]` (DELETE /api/v1/kb/{slug}).
    │   │   ├── kb_test.go        # helpers + register-all-verbs + body/metadata/confirm contract tests.
    │   │   ├── ingest_test.go    # POST body + counter/conflict render + 400 directory_not_found tests.
    │   │   ├── search_test.go    # POST body (source pinned) + table render + nil-score safety tests.
    │   │   ├── list_test.go      # query-param emit + table render + limit-range gate tests.
    │   │   ├── show_test.go      # path-escape + Markdown body to stdout + 404 slug_not_found tests.
    │   │   ├── add_test.go       # body-from-file / @- / inline + metadata parse + 422 surface tests.
    │   │   └── delete_test.go    # confirm-prompt + idempotent-204 + --json envelope tests.
    │   ├── conventions/      # G7.1-T3 #315 — `meho conventions …` verb tree.
    │   │   ├── conventions.go    # NewRootCmd + shared HTTP/auth helpers + body/confirm helpers + $EDITOR seam (runEditor var).
    │   │   ├── list.go           # `meho conventions list [--kind K]` (GET /api/v1/conventions); table or --json.
    │   │   ├── show.go           # `meho conventions show <slug>` (GET /api/v1/conventions/{slug}); Markdown body to stdout.
    │   │   ├── create.go         # `meho conventions create --slug --kind --title --body @file [--priority]` (POST /api/v1/conventions).
    │   │   ├── edit.go           # `meho conventions edit <slug>` (PATCH /api/v1/conventions/{slug}); flag-driven OR $EDITOR interactive.
    │   │   ├── delete.go         # `meho conventions delete <slug> [--confirm]` (DELETE /api/v1/conventions/{slug}).
    │   │   ├── history.go        # `meho conventions history <slug> [--limit N]` (GET /api/v1/conventions/{slug}/history); unified-diff per row.
    │   │   ├── conventions_test.go # helpers + register-all-six-verbs + body/confirm/path-escape contract tests.
    │   │   └── crud_test.go      # per-verb HTTP-server tests: list table + JSON, show 404, create 409/422-over-budget, edit flag/$EDITOR modes + 422 inline surface, delete confirm/decline/404, history diffs + --limit + --json.
    │   ├── memory/           # G5.1-T4 #424 — top-level `meho remember/recall/forget/list/promote` (no parent).
    │   │   ├── memory.go         # Scope alias for api.MemoryScope + newAuthedClient/retryOn401/renderHTTPStatus typed-client helpers (G0.12-T10 #1268) + parseScope/parseTTL/parseTags/parseScopeSlugArg/loadBody/confirmPrompt.
    │   │   ├── remember.go       # `meho remember <body> [--scope --slug --target --tag --ttl --persist --json]` (POST /api/v1/memory). `--persist` (G5.2-T2 #624) sends explicit `expires_at: null` to opt out of the backend's default-7-day TTL on `memory-user` writes.
    │   │   ├── recall.go         # `meho recall <scope>/<slug>` or `meho recall --query` (GET /api/v1/memory/{scope}/{slug} or POST /api/v1/memory/search).
    │   │   ├── forget.go         # `meho forget <scope>/<slug> [--confirm --target --json]` (DELETE /api/v1/memory/{scope}/{slug}).
    │   │   ├── list.go           # `meho list [--scope --tag --slug-pattern --include-expired --limit --json]` (GET /api/v1/memory).
    │   │   └── memory_test.go    # parseScope/parseTTL/parseScopeSlugArg + verb-happy-path + 403/404/422 + decline + JSON envelope tests.
    │   ├── connector/         # G0.7-T5 #405 — `meho connector …` verb tree. G0.12-T7 #1265 migrated every verb onto the generated typed client (api.ClientWithResponses via api.AuthedClient + retryOn401); api.CatalogListResponse / api.ConnectorReviewPayload / api.IngestRequest / api.IngestResponse / api.EditGroupBody / api.EditOpBody are the single source of truth, no consumer-side struct duplicates.
    │   │   ├── connector.go      # NewRootCmd + newAuthedClient / retryOn401 / renderRequestError / renderHTTPStatus helpers.
    │   │   ├── ingest.go         # `meho connector ingest` (POST /api/v1/connectors/ingest). 202-aware since G0.22-T4 #1609: polls GET /ingest/jobs/{job_id} to a terminal status by default, `--no-wait` exits 0 with the job handle; 200 stays the legacy sync render. Owns the shared pollIngestJob loop + renderIngestTerminal lifecycle switch (succeeded/failed/degraded/undocumented) that ingest_status.go reuses. `--tenant-id` (#2209) selects the write scope: omitted leaves the body's tenant_id unset (built-in/global, the #2085 omit-equals-global contract); the operator's own tenant UUID makes the ingest tenant-curated. Converts a `file://` / `docs:` Swagger 2.0 spec to OpenAPI 3 before the upload (see swagger2.go); `--save-converted <file>` keeps the converted copy.
    │   │   ├── swagger2.go       # Local Swagger 2.0 → OpenAPI 3.0 conversion for `connector ingest` (#5028), via kin-openapi `openapi2conv`. Fetches nothing; refuses a `$ref` to another file or URL by name; prints a one-line summary per converted spec to stderr.
    │   │   ├── ingest_status.go  # `meho connector ingest-status <job-id> [--wait] [--json]` (#1621) — post-`--no-wait` poll/inspect verb. Snapshot by default (running → identity+lifecycle echo with the current phase, exit 0), `--wait` polls to terminal; terminal render + poll loop reuse ingest.go's renderIngestTerminal / pollIngestJob (no duplicated switch). Closes the PR #1618 loop the `--no-wait` hint now names.
    │   │   ├── list.go           # `meho connector list` (GET  /api/v1/connectors). List endpoint returns dict[str, list[dict]] (no response_model on the backend; per-row UUID serialisation), so a package-private listEntry decode lives here.
    │   │   ├── review.go         # `meho connector review <id>` (GET  /api/v1/connectors/{id}/review). `--prefer tenant|builtin|legacy` (#3799, #4889) is sent as `?prefer=` to pick a row when the id matches both a built-in and a tenant connector (`legacy` picks the tenant's old copy under a former product name); omitted, the 409 stays the default.
    │   │   ├── edit_group.go     # `meho connector edit-group <id> <key>` (PATCH groups/{key}).
    │   │   ├── edit_op.go        # `meho connector edit-op <id> <op>` (PATCH operations/{op}). `--safety` takes all four levels and can only raise the level; `--reason` goes to the audit row and is required to turn approval off (#4711); a reason that looks like a secret is refused and nothing is written. A `401` with `needs_fresh_sign_in` prints the server's message and says to run `meho login` again.
    │   │   ├── overrides.go      # `meho connector overrides [--reduced-approval]` (GET /api/v1/connectors/operation-overrides, #4711) — lists operator changes to risk levels and approval; `--reduced-approval` lists the operations running with approval turned off. The scope column shows the tenant id.
    │   │   ├── remove_override.go # `meho connector remove-override <id> <op> [--tenant <uuid>] [--reason <text>]` (DELETE /api/v1/connectors/{id}/operation-overrides/{op_id}, #4711) — asks to remove a change of the caller's own tenant, or the install-wide change; the removal waits until an admin approves it in the web console; ending approval needs platform_admin and a reason.
    │   │   ├── enable.go         # `meho connector enable <id>`  + shared transition factory + `disable` + `delete`.
    │   │   ├── confirm_group.go  # `meho connector confirm-group <id> <group> (--as-suggested | --file <answers.json>) [--prefer tenant|builtin]` (POST /{id}/groups/{group}/confirm-attributes, #7327) — a person confirms the nine attributes of every imported operation of the group; a file's answers go out as they are, so the backplane refuses a missing one. When the id matches more than one copy, the 409 text names the copies the backplane sent and offers `--prefer` only for a copy that can be confirmed.
    │   │   ├── groups.go        # `meho connector groups [connector_id] [--unconfirmed] [--json]` (GET /api/v1/connectors/imported-groups) — lists every group with imported operations: who confirmed it and when, the counts of imported, switched-on and empty-facts operations, and the product (it tells apart a tenant's old copy under a former product name); below the table, the imported operations in no group per connector.
    │   │   ├── enable_reads.go   # `meho connector enable-reads <id>` — refused by the CLI itself; it sends no request (an older backplane would still switch on the reads), shows the refusal text and exits non-zero.
    │   │   ├── disable.go        # `meho connector disable <id>` (constructor only; logic in enable.go).
    │   │   ├── delete.go         # `meho connector delete <id>` (DELETE /api/v1/connectors/{id}, #4889) — removes the connector's operations and groups from the operator's own tenant; the built-in copy stays. Constructor only; logic in enable.go. The verb the list `next_step` and the `connector_legacy_tenant_copy` message name.
    │   │   ├── delete_test.go    # `delete` wiring, 204 --json envelope, 404 render.
    │   │   ├── tenant_setting.go # `meho connector tenant-setting show|set|set-group` (#5029) — GET /{id}/tenant-settings, PUT /{id}/tenant-settings/operations/{op} and /groups/{key} with `--on|--off|--default`; turns built-in ops on or off for one tenant only. `--tenant-id` acts on another tenant (platform_admin). `review` prints the tenant setting in its `ten` column.
    │   │   ├── tenant_setting_test.go # wire body (`enabled` true/false/null), `?tenant_id`, both values in the render.
    │   │   ├── connector_test.go # pure-function + typed-client mocked HTTP contract tests.
    │   │   └── prefer_test.go    # `--prefer` on review + the 409 connector_scope_ambiguous CLI error (#3799).
    │   ├── operation/         # G0.6-T13 #481 — `meho operation …` meta-tool surface.
    │   │   ├── operation.go      # NewRootCmd + operationsAPI seam + apiResponseError sentinel + loadParamsFlag (G0.12-T2 #1260).
    │   │   ├── groups.go         # `meho operation groups` (GET /api/v1/operations/groups) — typed via api.GetGroupsApiV1OperationsGroupsGetParams.
    │   │   ├── search.go         # `meho operation search` (GET /api/v1/operations/search) — typed via api.GetSearchApiV1OperationsSearchGetParams. A 200 with the backplane's `status: "rate_limited"` envelope is rendered as unexpected_response (exit 4) with the wait, in both ranked and `--op-id` mode.
    │   │   ├── call.go           # `meho operation call`   (POST /api/v1/operations/call) — typed via api.CallOperationBody + FromCallOperationBodyTarget0.
    │   │   ├── run_status.go     # `meho operation run-status <run id> [--wait]` (GET /api/v1/operations/runs/{id}) — state, stored result, failure reason; the read side of `call --async`.
    │   │   ├── subops.go         # `meho operation subops` (#4983; GET /api/v1/operations/governed-subops) — child steps, risk level, grantable; the 404 `no_governed_subops` answer prints a plain note, exit 0.
    │   │   ├── operation_test.go # render + helper + sentinel tests.
    │   │   └── client_test.go    # G0.12-T2 #1260 — fakeOperationsClient mocks the operationsAPI seam; asserts typed request params + 401 refresh dance + error classification.
    │   ├── retrieval/         # `meho retrieval usage` and `meho retrieval picks`, on the generated `api.ClientWithResponses` (no consumer-side struct copies).
    │   │   ├── retrieval.go            # NewRootCmd + newAuthedClient + retryOn401 + renderRequestError/renderHTTPStatus + 1 MiB capRoundTripper.
    │   │   ├── retrieval_test.go       # renderer + 401-retry + oversized-response (M1) + nil-payload guard (M2-M6 pre-empt).
    │   │   ├── usage.go                # `meho retrieval usage` (GET /api/v1/retrieve/usage) — G4.3-T5b #464, typed client.
    │   │   ├── usage_test.go           # query-param + wire-shape + 403/400 routing + JSON200 nil-guard tests.
    │   │   ├── picks.go                # `meho retrieval picks` (GET /api/v1/retrieve/operation-picks) — #4750, typed client.
    │   │   └── picks_test.go           # query-param + 403/400 routing + bad tenant + JSON200 nil-guard tests.
    │   ├── migrate/           # G5.3 #608–#612 — `meho migrate …` laptop-local migration verb tree (Initiative #375). G0.12-T11 #1269 migrated to typed client.
    │   │   ├── migrate.go        # NewRootCmd + _ import charm.land/huh/v2.
    │   │   ├── memory.go         # `meho migrate memory` RunE — interactive picker / --dry-run / --non-interactive. Dry-run envelope is `api.RememberBody` directly (post-T11 #1269; no consumer-side dryRunEnvelope shadow).
    │   │   ├── memory_test.go    # --dry-run envelope, --non-interactive filter, machine-local skip, empty-dir guard, wire-body stability.
    │   │   ├── submit.go         # doSubmit + spinner + RememberApiV1MemoryPostWithResponse via api.AuthedClient + retryOn401 generic. G0.12-T11 #1269 dropped the in-package HTTP helper trio (doAuthedRequest/sendRequest/httpError) + the local `source_id`-in-body bug the typed RememberBody schema's `extra="forbid"` would have rejected on a real backend (httptest mock masked it). isTransient retry logic preserved.
    │   │   └── submit_test.go    # typed RememberBody body shape, same-slug rerun stable, no-source_id-on-wire, transient retry, summary line, --mark-migrated, 201-without-payload nil-guard, 401/403/422 classification, no-backplane → auth_expired.
    │   ├── runbook/           # G12.5-T1 #1318 (template verbs) + G12.5-T2 #1319 (run verbs) — `meho runbook …` eleven-verb tree. Initiative #1200; wraps the six /api/v1/runbooks/templates routes (G12.2-T3 #1297) + the five /api/v1/runbooks/runs routes (G12.3-T5 #1311).
    │   │   ├── runbook.go               # NewRootCmd + newAuthedClient / retryOn401 / renderRequestError / renderHTTPStatus typed-client helpers + path-escape / truncate helpers + stdinIsTTY seam (golang.org/x/term, overridable for tests).
    │   │   ├── yaml.go                  # YAML parsing + local pre-flight validators (slug regex, step-id grammar, step / verify type allowlists, substitution allowlist over every string). Mirrors `backend/src/meho_backplane/runbooks/schemas.py`'s `_validate_step_ids_unique_and_substitutions_allowlisted` + `validate_substitutions`.
    │   │   ├── list_templates.go        # `meho runbook list-templates` (GET /api/v1/runbooks/templates).
    │   │   ├── show_template.go         # `meho runbook show-template <slug>` (GET /api/v1/runbooks/templates/{slug}); heading + numbered step list + verify summary.
    │   │   ├── draft_template.go        # `meho runbook draft-template <slug> --from <file.yaml>` (POST /api/v1/runbooks/templates).
    │   │   ├── edit_template.go         # `meho runbook edit-template <slug> --from <file.yaml>` (PATCH /api/v1/runbooks/templates/{slug}); renders `forked_from` on the fork-on-edit path.
    │   │   ├── publish_template.go      # `meho runbook publish-template <slug> --version N` (POST /api/v1/runbooks/templates/{slug}/publish).
    │   │   ├── deprecate_template.go    # `meho runbook deprecate-template <slug> --version N` (POST /api/v1/runbooks/templates/{slug}/deprecate).
    │   │   ├── start.go                 # T2 — `meho runbook start <slug> --target T [--param k=v ...]` (POST /api/v1/runbooks/runs). Hosts the opacity rendering helpers (stepBodyDTO + decodeNextStepResponse + renderCurrentStep) that next.go also consumes. Reads the raw 201 discriminated-union body via the rawNextResponse shim (defined here) so decodeNextStepResponse can route on `kind` and retryOn401's generic still flows.
    │   │   ├── next.go                  # T2 — `meho runbook next <run_id> [--verify-response yes|no|escalate]` (POST /api/v1/runbooks/runs/{run_id}/next). Load-bearing: hosts the interactive verify-prompt loop, the buildNextRequestBody / makeConfirmVerifyResponse union builders, and renderNextResponse which routes between current_step and completed kinds. Uses the generated typed client directly (#1364): postNext returns the typed *...Response, renderNextResponse reads `resp.Body` for the 200 union render, and verifyResponseRequired reads the typed `resp.JSON422.Detail[0].Type == "verify_response_required"` discriminator to decide whether to prompt.
    │   │   ├── abort.go                 # T2 — `meho runbook abort <run_id> [--reason "<text>"]` (POST /api/v1/runbooks/runs/{run_id}/abort). When `--reason` is missing: prompts on TTY (stdinIsTTY); exits 1 with abortExitCode1 wrapper on non-TTY. Mirrors the `meho kb delete` confirm-prompt pattern.
    │   │   ├── reassign.go              # T2 — `meho runbook reassign <run_id> --to <sub>` (POST /api/v1/runbooks/runs/{run_id}/reassign). Tenant_admin-only at the route gate; thin HTTP wrapper.
    │   │   ├── runs.go                  # T2 — `meho runbook runs [--assignee] [--status] [--template-slug] [--limit]` (GET /api/v1/runbooks/runs). 7-column table (RUN_ID truncated to 8 chars; full UUIDs in --json). Pass-through filters — the backend enforces role-based scoping (OPERATOR sees own; TENANT_ADMIN sees all unless narrowed).
    │   │   ├── runbook_test.go          # helpers + register-all-eleven-verbs + URL-normalisation + body/role/path-escape contract tests + --help-mentions-all-verbs + OPACITY-language assertion.
    │   │   ├── yaml_test.go             # YAML parse error, pre-flight matrix (slug regex, dup step id, step/verify type allowlists, substitution allowlist incl. nested-param rejection), buildRunbookTemplateBody discriminator round-trip.
    │   │   ├── list_templates_test.go   # query-param emit (status/target_kind/limit) + 5-col table render + JSON envelope + 403/network error tests.
    │   │   ├── show_template_test.go    # version query + heading + step-list render + 404 / 403 (incl. post-completion exception) tests.
    │   │   ├── draft_template_test.go   # POST body shape + pre-flight short-circuits (bad slug, dup step id, disallowed substitution, bad YAML — all zero HTTP calls) + 403/409/422 surface tests.
    │   │   ├── edit_template_test.go    # PATCH body shape + draft-in-place vs fork-on-edit summary + 404 / 403 / 422 tests.
    │   │   ├── publish_template_test.go # POST body shape + 1-line confirmation + 404 / 403 / network-error tests.
    │   │   ├── deprecate_template_test.go # POST body shape + 1-line confirmation + 400 cannot-deprecate-draft + 403 tests.
    │   │   ├── start_test.go            # T2 — POST body + step body render + OPACITY regression (leaked future-step ids in wire JSON MUST NOT reach stdout) + operation_call verify hint render + --json envelope + 400/404/network + parseParamFlags matrix + decodeNextStepResponse routing.
    │   │   ├── next_test.go             # T2 — explicit --verify-response yes/no/escalate single POST + interactive 422-prompt-retry loop (incl. invalid-answer re-prompt + escalate) + OPACITY regression on the /next response + operation_call verify pass/fail + RunCompletedResponse render + 403 NotRunAssigneeError + 422-non-required (mismatch) doesn't enter prompt loop + --json + bad UUID + bad answer.
    │   │   ├── abort_test.go            # T2 — TTY-mock prompt-for-reason + non-TTY exit 1 + empty-prompted-reason exit 1 + 403 NotRunAssigneeError + 404 + --json + happy path with wire-body assertion.
    │   │   ├── reassign_test.go         # T2 — POST body + 403 (operator at admin gate) + 400 RunAlreadyTerminalError + 404 + bad UUID + empty --to + --json envelope.
    │   │   └── runs_test.go             # T2 — 7-column table render (incl. 8-char RUN_ID truncation) + JSON full-UUIDs + operator-omits-assignee-query + admin-with-assignee + empty list one-liner + 403 + bad --status / --limit + OPACITY (no leaked nested step body) + listRunsParams pointer-omission matrix.
    │   ├── vmware/            # G3.1-T7 #511 — `meho vmware …` alias verb tree (connector_id="vmware-rest-9.0" pre-baked).
    │   ├── vault/             # G3.3-T6 #550 — `meho vault …` alias verb tree (connector_id="vault-1.x" pre-baked).
    │   │   ├── vault.go          # NewRootCmd + ConnectorID const + per-package renderRequestError (auth-ladder + *dispatch.APIResponseError); transport now lives in `cli/internal/dispatch`.
    │   │   ├── dispatch.go       # Alias CallResult/callRequestBody to dispatch types + `var conn = dispatch.New(ConnectorID)` (transport owned by dispatch.Connector).
    │   │   ├── kv.go             # `meho vault kv read|list|put|versions|delete` (vault.kv.* ops).
    │   │   ├── sys.go            # `meho vault sys health|seal-status|mounts-list|auth-list` (vault.sys.* ops).
    │   │   ├── auth.go           # `meho vault auth userpass/approle list+read` (vault.auth.* ops).
    │   │   └── vault_test.go     # helpers + verb-tree wiring + flag→params wire-shape + e2e mocked-backplane tests.
    │   └── topology/          # `meho topology refresh/dependents/dependencies/path/annotate/unannotate/list-edges/timeline/diff/history/bulk-import` over the topology REST surface.
    │                          #   (the 5th G9.1-T6 verb, `meho targets discover`, lives in targets/discover.go.)
    ├── migrate/               # G5.3 — pure-logic helpers for the memory migration flow (Initiative #375).
    │   ├── doc.go                # package doc.
    │   ├── machinelocal.go       # DetectMachineLocal — heuristic detector for laptop-local content (#610).
    │   ├── machinelocal_test.go  # table-driven per-Category tests + truncation + seam coverage (#610).
    │   ├── marker.go             # G5.3-T5 #612 — TouchMarker / MarkerExists — XDG migration-complete marker file; full implementation.
    │   ├── marker_test.go        # touch + exists + idempotent + delete-re-enables + sanitizeDirName.
    │   ├── picker.go             # G5.3-T4 #611 — BuildForm (huh), SubmitPlan, FinalizeSkip, DefaultPlan, slugFromPath, SourceIDPrefix, scope/action builders.
    │   ├── picker_test.go        # slug, validateSlug, BuildForm structure, role-filtered scope options, FinalizeSkip, DefaultPlan.
    │   ├── scan.go               # G5.3-T2 #609 — ResolveSourceDir + ScanDir + MemoryFile (frontmatter parser + BodySHA256 + MachineLocalOptOut).
    │   ├── scan_test.go          # table-driven: well-formed/missing/malformed frontmatter, machine-local comment, BodySHA256 stability, ScanDir, ResolveSourceDir.
    │   ├── suggest.go            # G5.3-T2 #609 — SuggestScope table + exported Scope* constants.
    │   └── suggest_test.go       # full mapping table including tenantConfigured branch and unknown-type fallback.
    ├── discovery/
    │   ├── discovery.go       # /api/v1/commands manifest fetch + cobra graft + maturity help labels (#2676).
    │   └── discovery_test.go  # 200/404/transport/decode + collision + maturity-label tests.
    ├── netdiag/
    │   ├── netdiag.go         # shared DNS / TLS / unreachable classifier for client diagnostics (#3666).
    │   └── netdiag_test.go    # table tests + a real TLS failure.
    ├── output/
    │   ├── audit_receipt.go   # Meho-Audit-Id header reader + the `audit receipt: <id>` line (#4976).
    │   ├── format.go          # human + JSON formatters + structured exit codes.
    │   ├── tenant.go          # RenderError turns a tenant_not_chosen answer into the plain "pick one" message (#5241).
    │   └── format_test.go     # human/JSON/exit-code pinning.
    └── version/
        ├── version.go         # build-time identity (Version/Commit/Date).
        └── skew.go            # GET /version fetch + CLI/backplane version-gap warning (#3871).
```

The tree shows only part of `cli/internal/`. These packages are not
drawn in it:

- Shared code: `internal/backplane` (backplane URL resolution),
  `internal/dispatch` (the shared `call_operation` transport of the
  vendor verbs), `internal/typedops` (test helper that reads the
  backend typed-op lists), and `internal/cmd/workref`
  (the `--work-ref` flag).
- Command trees: `addon`, `admin`, `agent`, `agent-principal`,
  `approvals`, `automation`, `broadcast`, `dashboard`, `docs`,
  `event-source`, `runner-principal`, `scheduler`, `secret`,
  `sensor`, `service-principal`, `targets`, `tenants`.
- Vendor verb trees: `argocd`, `bind9`, `gcloud`, `harbor`,
  `hetzner-robot`, `holodeck`, `k8s`, `keycloak`, `nsx`, `pfsense`,
  `sddc-manager`, `vcf-automation`, `vcf-fleet`, `vcf-logs`,
  `vcf-operations`.

`internal/` enforces the Go-visibility seal: only packages under
`cli/` can import them. The split between `internal/cmd/` (cobra
wiring) and `internal/auth/` (flow + persistence) keeps the
cobra-aware code free of OAuth knowledge. `internal/api/`,
`internal/discovery/`, and `internal/output/` follow the same
pattern — each owns one well-defined concern (typed HTTP surface,
manifest discovery, formatted output discipline) and exposes a
small API to the cobra layer.

The `cmd/meho/main.go` entry point honours the `output.ExitCoder`
interface: any error returned from a subcommand's `RunE` that
satisfies `ExitCoder` (which is every `output.StructuredError`)
gets its `ExitCode()` propagated as the process exit code. Anything
else falls back to exit 1.

## Build flow

The Makefile is the single source of truth for build invocations:

| Target | What it does |
| --- | --- |
| `make build` | Compiles `bin/meho` with ldflags-injected version metadata. |
| `make test` | Runs `go test -race -cover ./...`. |
| `make lint` | Runs `golangci-lint run` against `.golangci.yml`. |
| `make tidy` | Synchronises `go.mod` / `go.sum` with imports. |
| `make install` | Installs into `$(go env GOBIN)` (or `$GOPATH/bin`). |
| `make clean` | Removes `dist/` and the meho binary (keeps `bin/oapi-codegen`). |
| `make tools` | Installs `bin/oapi-codegen` at the pinned v2.5.0. |
| `make generate` | Regenerates `internal/api/client.gen.go` from `api/openapi.json`. |
| `make cli-docs` | Regenerates `docs-site/reference/cli.md` from the command tree (`go run ./cmd/docgen`). |
| `make snapshot-openapi` | Re-snapshots `api/openapi.json` from the backplane's FastAPI app. |
| `make goreleaser` | Installs `bin/goreleaser` at the pinned v2.15.4. |
| `make release-check` | Runs `goreleaser check` against `.goreleaser.yaml` (config-only validation). |
| `make release-dry-run` | Runs `goreleaser release --snapshot --clean --skip=publish` for a local rehearsal (no push). |

Build-time identity injection follows the canonical Go pattern (the
one `kubectl`, `gh`, `argocd`, `flux` all use):

```bash
LDFLAGS="-X github.com/evoila/meho/cli/internal/version.Version=v0.1.0 \
         -X github.com/evoila/meho/cli/internal/version.Commit=abc1234 \
         -X github.com/evoila/meho/cli/internal/version.Date=2026-05-10T12:00:00Z"
go build -trimpath -ldflags "-s -w $LDFLAGS" -o bin/meho ./cmd/meho
```

The Makefile shells out to `git rev-parse --short HEAD` and `date -u`
for the `COMMIT` / `DATE` defaults, so a contributor running plain
`make build` still gets a binary that identifies itself with the
real commit it was produced from. Release builds (G2.6-T4) override
`VERSION` with the git tag form via GoReleaser's `{{.Tag}}` template;
see the **Release pipeline** section below for the full ldflags
binding rationale.

`-trimpath` strips the build-machine path prefix from the binary,
which is required for reproducible builds and avoids leaking the
build directory into stack traces. `-s -w` strips the symbol table
and DWARF debug info — Go's runtime still emits useful panics (it
uses PC-only stack walks).

## Login flow (`meho login <backplane-url>`)

The login subcommand authenticates the operator against the
backplane's configured Keycloak realm using the OAuth 2.0 Device
Authorization Grant (RFC 8628). End-to-end shape:

0. **Transport-security gate (arg parse).** The `<backplane-url>`
   argument is normalised through `backplane.NormaliseURLAllowHTTP`
   before any network call. `https://` is required by default: the
   access token minted below rides every subsequent request in an
   `Authorization` header, so a plaintext `http://` backplane would
   transmit it in the clear (OWASP TLS cheat sheet). Plaintext is
   permitted only for a **loopback** backplane
   (`localhost` / `127.0.0.0/8` / `::1`) and only when the operator
   passes `--insecure-allow-http`; `http://` to any routed host is
   rejected even with the flag, because the token would still cross
   the network unencrypted. The shared resolver
   `backplane.NormaliseURL` (run by every verb against the stored or
   `--backplane` URL) applies the same policy but tolerates loopback
   `http://` without the flag — a stored value can only have passed
   login's stricter gate, and a loopback connection never leaves the
   machine.
1. **Auth-config discovery.** The CLI calls
   `GET <backplane-url>/api/v1/auth-config` to learn the Keycloak
   realm issuer and the public device-code `client_id` to use. The
   response shape is
   `{"keycloak_issuer": "...", "audience": "...", "cli_client_id": "..."}`.
   * **Field mapping.** `keycloak_issuer` drives the OIDC issuer
     URL; `cli_client_id` drives the OAuth `client_id` for the
     device-code grant. `audience` is the **confidential**
     resource-server identifier the backplane validates inbound
     JWTs against — it is NOT used as `client_id` (Keycloak rejects
     device-code initiation against a confidential client with
     `401 unauthorized_client`). v0.3.1 shipped without
     `cli_client_id` and the CLI mis-mapped `audience` → `client_id`,
     which deadlocked `meho login` on its documented happy path
     (G0.9.1-T9, RDC Signal #16, 2026-05-21); v0.3.2 added the
     dedicated field and fixed the mapping.
   * **Absent / empty `cli_client_id`.** When the field is missing
     (older backplane) or empty (newer backplane without
     `KEYCLOAK_CLI_CLIENT_ID` wired), the CLI surfaces an
     actionable error naming the public-client requirement and the
     `--client-id` override rather than silently retrying with
     `audience`.
   * **Operator override.** Pass `--issuer` and `--client-id` to
     skip discovery entirely — useful when the backplane URL isn't
     reachable on the operator's network but the IdP is. A partial
     override (just one flag) still hits the backplane for the
     other half. TLS-discovery failures additionally point at the
     "install your deployment's root CA in your system trust store"
     remediation for internal-CA deployments.
   * **Split-DNS escape hatch (`--resolve`).** On operator
     workstations where the system resolver reaches the backplane
     host but returns NXDOMAIN for the Keycloak host — the normal
     VPN split-DNS topology, where the pushed DNS forwarder knows the
     backplane name but not the Keycloak name — `--resolve
     <host>:<port>:<ip>` pins that host to a known IP for the
     duration of the flow. The format and semantics mirror `curl
     --resolve` (repeatable; per-host:port). Implemented in
     `internal/auth/resolver.go`: `ParseResolveEntries` validates the
     `host:port:ip` triples (port must be strictly numeric, 1-65535 —
     named services like `https` are rejected loudly because the
     override map is keyed by the numeric dial address, so a named
     port would validate yet silently never fire; IP must be a
     literal address; the entry is front-split at the first two
     colons, so an IPv6-literal *host* is rejected with an explicit
     error; a malformed entry is a hard error, not a silent skip), and `HTTPClientWithOverrides` builds an `http.Client`
     whose cloned `http.DefaultTransport.DialContext` substitutes the
     pinned IP at connect time. The pin only rewrites the dialled
     address — net/http still derives the TLS SNI and `Host` header
     from the request URL's real hostname, so certificate validation
     is unchanged (this is exactly why `curl --resolve` is TLS-safe
     and an SNI-rewriting resolver hack is not). The same client is
     threaded through auth-config discovery, OIDC discovery, and the
     device-code/token endpoints, so the pin reaches every call site,
     not just discovery. When no `--resolve` is supplied the client is
     `http.DefaultClient` unchanged.
   * **Keycloak-resolution hint.** When OIDC discovery or the
     device-auth POST fails specifically because the Keycloak host
     doesn't resolve (`*net.DNSError`), `hintKeycloakResolution` in
     `login.go` rewraps the opaque "no such host" error into one that
     names the Keycloak host (distinct from the backplane-side
     auth-config failure, which is worded around `--issuer` /
     `--client-id`) and suggests the `--resolve` knob. Non-resolution
     errors (expired device code, access_denied, timeouts) pass
     through unchanged so the existing device-flow classification is
     preserved.
2. **OIDC discovery.** The CLI fetches
   `<issuer>/.well-known/openid-configuration` to learn the
   `device_authorization_endpoint` and `token_endpoint`. If the
   OIDC well-known isn't published, the CLI falls back to
   `<issuer>/.well-known/oauth-authorization-server`
   (RFC 8414 OAuth 2.0 Authorization Server Metadata).
   * **Document checks.** `FetchDiscovery` (`auth/endpointurl.go`)
     refuses a document whose `issuer` is not the realm address it
     was fetched from (a trailing slash is ignored; OpenID Connect
     Discovery §4.3, RFC 8414 §3.3). The issuer and the
     `device_authorization_endpoint`, `token_endpoint` and
     `authorization_endpoint` must use `https://`. Plain `http://` is
     accepted only for a loopback host (`localhost`, `127.0.0.0/8`,
     `::1`), the same rule as for the backplane URL. The discovery
     URL itself is checked with that rule before the request is sent.
     Token refresh and the approval sign-in load the document through
     the same function. `RunFreshSignIn` checks the
     `authorization_endpoint` again before it gives the link to the
     system browser opener.
   * **Redirects.** Every request to the identity provider (discovery,
     device-code request, token polling, the code exchange of the
     approval sign-in, token refresh) runs through a client from
     `WithRedirectCheck` (`auth/endpointurl.go`). It follows a
     redirect only to an `https://` address, or to `http://` on a
     loopback host, and checks the new address before the request
     goes there. Up to ten redirects are followed, as in `net/http`.
3. **Device-code initiation.** Using
   [`golang.org/x/oauth2`](https://pkg.go.dev/golang.org/x/oauth2)'s
   `Config.DeviceAuth`, the CLI POSTs `client_id` + `scope` (default
   `openid`) to the device-authorization endpoint and receives a
   `device_code`, `user_code`, `verification_uri`, and `interval`.
   `--offline` (on by default since #5516) appends the OIDC
   `offline_access` scope (ensuring `openid` alongside) so Keycloak
   mints a long-lived refresh token that survives the SSO idle timeout.
   `deviceLogin` in `cmd/login.go` does this. When the login server
   answers `invalid_scope` (a realm whose `meho-cli` does not offer the
   scope; `auth.IsInvalidScope` reads it from the error body), the CLI
   prints one line (`offlineFallbackNote`) to stderr and runs the
   device request again without the scope. The prompt appears only
   after a request is accepted, so the person sees one prompt. A scope
   the person named in `--scope` is never dropped. `--offline=false`
   asks for the short login.
4. **Prompt.** The CLI prints the verification URL and `user_code` to
   stdout (`stdoutPrompter`). The operator opens the URL on any device
   with a browser, enters the `user_code`, signs in, and approves the
   request. The CLI opens no browser, and the browser sends nothing back
   to the CLI: the CLI learns of the login only by polling (step 5).
   Under `--print-token`
   this prompt is written to stderr instead, so stdout stays reserved
   for the token — see step 7.
5. **Polling.** `auth.pollDeviceToken` (our own loop, not the oauth2
   package's `DeviceAccessToken`) asks the token endpoint again and
   again whether the person has approved. Each check is **one** form
   POST with `grant_type`, `device_code` and `client_id` in the body
   and no `Authorization` header (RFC 8628 §3.4; the CLI is a public
   client). The loop returns when the IdP issues a token, the code's
   lifetime ends, the operator denies the grant (`access_denied`), or
   the polling context is cancelled. The outer timeout is 10 minutes
   (`auth.PollTimeout`).

   The wait between checks follows RFC 8628 §3.5 and starts when an
   answer has arrived, so two checks never reach the server closer
   together than the wait:

   * The first wait is the IdP's `interval` (5 seconds when it sends
     none, §3.2). `authorization_pending` → check again after the wait.
   * `slow_down` → the wait grows by 5 seconds, for this check and all
     later ones. It never grows past 30 seconds (or past the IdP's own
     `interval`, if that is longer). The cap only stops an IdP that
     keeps answering `slow_down` from stretching the wait without end.
   * **Last check before the end.** The final check is meant to run
     2 seconds before the code's life (`expires_in`) ends. The regular
     cadence goes on only while another full wait still fits between
     the next check and that moment; otherwise the next check is the
     final one. The final check keeps the full wait to the check before
     it, even if that puts it inside the last 2 seconds: Keycloak
     answers `slow_down` to a check that comes sooner than `interval`
     after the previous one, and that answer would hide an approval.
     (The very first check has no such limit; the IdP has seen no
     request yet.) If the final check is still pending, or no check
     fits before the end any more, the login stops with "device code
     expired before authorisation", not with the 10-minute timeout
     message. Without `expires_in` the regular cadence continues until
     `PollTimeout`.
   * **The code's end is a deadline.** The sleeps and the token
     requests run on a context that ends with the code (as in the
     oauth2 package's own loop). An answer that stalls past the end
     stops the login with the "device code expired" message, not with
     the 10-minute one.
   * The "Waiting for authorisation…" line in step 4 also says how long
     the code is valid and until when (local time), when the IdP sent
     `expires_in`.

   Why our own loop (#4892), in two parts:

   1. Our `oauth2.Config` left `Endpoint.AuthStyle` at zero
      ("auto-detect"). The package then sent every token request twice —
      first with the client id in an `Authorization` header, then in the
      form body — and only remembered the working style after a success.
      Before the approval every answer is an error, so each check was two
      requests, the second one landed inside the IdP's `interval` and
      drew `slow_down`, the wait grew by 5 seconds at every check, and
      the code's last ~75 seconds were never checked. Pinning
      `oauth2.AuthStyleInParams` alone fixes this part; the refresh path
      (`api/refresh.go`) had the same cause and does exactly that.
   2. The package's `DeviceAccessToken` loop cannot make a last check
      just before the code's end, and it has no upper limit for the wait.
      Those two need our own loop. Do not go back to `DeviceAccessToken`
      with a pinned auth style: the double request would be gone, but
      the last check would be lost again.

   **Detached from ambient deadlines.** The interactive approval
   wait runs on a context built by `auth.NewDeviceFlowContext`,
   which deliberately drops the ambient `cmd.Context()` deadline
   while keeping context values (`oauth2.HTTPClient` etc.) and
   re-attaching `SIGINT` / `SIGTERM` cancellation. Rationale:
   non-interactive wrappers (CI steps, the Claude Code bash tool,
   `timeout 30s …` prefixes) often impose deadlines shorter than
   the device code's `expires_in`. Without the detachment, a
   wrapper-imposed deadline would propagate into the polling loop
   and surface as `context deadline exceeded` even though the
   device code was still valid (Initiative G0.9.1, Wall #4). Only
   the interactive wait detaches — the discovery and auth-config
   HTTP calls (steps 1–2) still honour `cmd.Context()`, so genuine
   network wedges fail fast.

   When the wait does time out, `classifyDeviceTokenError`
   distinguishes the culprit:

   * IdP-reported `expired_token` / `access_denied` → device-code-
     specific messages.
   * `PollTimeout` (10m) elapsed and the ambient parent context is
     ALSO past deadline → message names the wrapping timeout as
     the cause and points the operator at running outside the
     wrapper.
   * `PollTimeout` elapsed with a healthy parent → message says
     the operator didn't approve in 10 minutes.
   * `context.Canceled` → SIGINT / SIGTERM message.
6. **Persistence.** The access token plus issuer, client_id,
   refresh token (captured for v0.2), and id_token are persisted to
   a backend chosen at runtime — see below.
7. **Token print (`--print-token`).** After persistence, when the
   operator passed `--print-token`, the CLI writes the freshly minted
   access token — and nothing else — to stdout, followed by a single
   newline, then returns. Every other line the command emits (the
   device-code prompt, the success message, the migration nudge, the
   config-persist warning) is diverted to stderr for the whole run, so
   `TOKEN=$(meho login --print-token <url>)` captures exactly the
   bearer and `meho login --print-token <url> | wc -l` is `1`. This is
   the coherent home for raw-token retrieval — `meho status` redacts
   the token by design (see "Bearer redaction" below), so the flag
   lives on `login`, not `status`. Two helpers keep the contract
   auditable and unit-testable: `humanWriter` routes operator-facing
   chrome to stderr, and `printAccessToken` is the sole writer to
   stdout on this path. The value is a live credential, so `--help`
   carries a do-not-log caution and the flag is off by default.
   Precedent: `gcloud auth print-access-token`, `gh auth token`.

### Token storage

`internal/auth/store.go` defines a `TokenStore` interface with two
implementations. `NewTokenStore` picks the backend at runtime:

* **OS keyring (preferred).**
  [`github.com/zalando/go-keyring`](https://github.com/zalando/go-keyring)
  abstracts Keychain (macOS), Secret Service / D-Bus (Linux), and
  Wincred (Windows). Tokens land as a single JSON blob under the
  service name `meho` keyed by the canonicalised backplane URL.
  ADR 0004 locked this library over `99designs/keyring` on
  maintenance-cadence grounds (the 99designs project has had no
  releases since December 2022; zalando is actively maintained).
* **File fallback.** When the keyring is unreachable (headless CI
  runners, sshed hosts without a D-Bus session, operators who set
  the `MEHO_KEYRING_DISABLE` escape hatch), the CLI writes to
  `$XDG_CONFIG_HOME/meho/credentials.json` (default:
  `~/.config/meho/credentials.json`). The file is written by
  `privatefile.Write` (see "Private files" below), and its parent
  directory has mode `0700`. The write goes to a new file first and
  then replaces the old one, so a partial flush can never truncate
  existing credentials. A save or delete holds the lock of the file
  (`privatefile.Lock`) from the read to the write, so two commands
  that save a login at the same time both keep their login.

### Private files

Every file the CLI writes for one person only goes through
`internal/privatefile`: the token file, the config file, the
migration marker, `settings export --out`, `targets export --out`,
`dashboard export`, `policy export`, `sessions get`, the receipt of
`sessions push` (`meho-receipt.json`) and
`connector ingest --save-converted`.

- `privatefile.Write(path, data)` makes a new file with a random name
  next to `path`, writes and syncs the data, and renames the file over
  `path`. `privatefile.WriteIn(root, name, data)` does the same inside
  an `os.Root`, so every step stays inside that folder.
- The new file is owner-only from the moment it exists, before any
  data is in it. On Linux and macOS it has mode `0600` (set exactly,
  whatever the umask is). On Windows the CLI gives `NtCreateFile` a
  security descriptor: the current user is the owner, the access list
  has one entry with full rights for that user, and it is protected,
  so the file takes no entries from its folder.
- If the rights cannot be set, the write fails with an error and no
  new file is left behind. An existing file at `path` stays as it was.
- `path` must be a regular file, a link, or a missing name. An empty
  path, a path that ends with a separator, or a path that is another
  kind of file (a named pipe, or a device such as `/dev/stdout`) gives
  an error and nothing is changed. The export commands then say that
  leaving out `--out` (or `--output`) prints the file to standard output.
- A link at `path` is checked through to its target. The write goes on
  when the target does not exist. Any other failure of that check (for
  example a target in a folder the person may not search) gives an
  error, and the link stays as it is.
- `privatefile.Lock(path, wait)` takes the lock of `path`, for a
  command that reads a file, changes it and writes it again. The lock
  is on the lock file `<path>.lock`: `flock` on Linux and macOS,
  `LockFileEx` on Windows. The lock file holds no data, is made
  owner-only like a private file, and is not followed when it is a
  link. Both kinds of lock end with the process, so a command that
  stopped does not block the next one. A command that waits longer
  than `wait` gets an error that wraps `privatefile.ErrLocked`, and
  changes nothing. The credentials file and the config file use it,
  with a wait of five seconds; `auth.UpdateConfig` is the locked read,
  change and write of the config file (`meho login`, `meho tenants use`).
  When `meho login` waits longer than that for the credentials file, it
  stops with an error. When it waits longer for the config file, the
  token is already stored: the login prints a warning, leaves the config
  file as it is, and still ends with success.
- Files that are meant to be shared (for example `kb export`, mode
  `0644`) do not use it.
- The tests in `privatefile_windows_test.go` build only for Windows:
  they give a folder read rights for everyone and check that a written
  file names only the current user.
* **Profiles.** The global `--profile` flag (or `MEHO_PROFILE`; flag
  wins) picks a named login. `applyProfile` (`internal/cmd/profile.go`)
  puts the name on the command context; `auth.KeyForContext` turns it
  into the store key. The `default` profile uses the plain backplane
  URL key, so existing logins keep working. A named profile adds
  `#profile=<name>` to the service part of that key (the URL part
  stays the plain URL), so every profile has its own slot in the same
  keyring or the same credentials file. The suffix is not on the URL
  because a URL can hold a `#` itself; then two (URL, profile) pairs
  could share one slot. A profile with no
  login is not found; it never falls back to another profile.
  `applyProfile` also calls `output.SetLoginProfile`, and
  `RenderError` turns each `meho login` in an error hint into
  `meho --profile <name> login`, so following the hint fills the right
  profile. For the default profile the hint stays `meho login`, except
  when `MEHO_PROFILE` names another profile: then a plain `meho login`
  would fill that one, so the hint says `meho --profile default login`.
  `meho doctor` checks the profile on the context in both its offline
  and its online layer, so it never sends another profile's token. It
  reports a named profile as `Profile: <name>` (JSON: `profile`), and
  its hints follow the same rule. All profiles share the saved
  backplane URL; `meho login` prints one line when it replaces that URL
  (`saveLoginConfig`). It builds the line from the config it read under
  the lock, and prints it only after the write worked. Only a missing
  config file counts as an empty config: on any other read error the
  login prints a warning and leaves the file as it is, so its settings
  (tenant, CA file) are kept. The token is still stored. To repair such
  a file, the person fixes or deletes it, then runs `meho login` again;
  the hint of `meho tenants use` says the same (`configReadError`).

The escape hatch (`MEHO_KEYRING_DISABLE=1`) is documented for
shared dev hosts where the local keyring belongs to a different
session — set it before `meho login` to force the file backend
unconditionally. It is also surfaced in `meho login --help` so an
operator grepping the help output for "keyring" finds it without
reading the source.

### Auto-fallback on runtime size errors

macOS Keychain's legacy `kSecValueData` path caps a single value at
~4 KiB, and go-keyring's `add-generic-password` shell-out enforces
a hard 4096-byte command-line limit. A full OIDC token bundle
(access_token + refresh_token + id_token, JSON-wrapped, plus the
library's `go-keyring-base64:` chunk marker) regularly exceeds that
cap and surfaces as `keyring.ErrSetDataTooBig`. To keep `meho login`
working on macOS out of the box, `NewTokenStore` returns a
`fallbackStore` decorator that wraps the keyring backend with the
file backend as a secondary. On `Save`, if the keyring rejects the
payload with that specific sentinel (matched via `errors.Is`, not a
brittle string), the wrapper transparently writes to the file
backend and remembers that fact so `Describe()` — which the success
message prints — names the credentials file the operator can
actually inspect. Every other keyring failure (locked Keychain,
D-Bus unreachable, Wincred ACL denial) is left to surface unchanged
so unrelated outages don't silently route tokens to disk. On a
size fallback the wrapper also **evicts** any entry the keyring
still holds for the same `(service, user)` — a smaller earlier
login that fit under the cap — so it can't linger as a stale shadow
(#3320). The other way round, a keyring `Save` that works removes the
file entry for the same `(service, user)` that an earlier size fallback
left, so no stale refresh token stays in `credentials.json`. If that
file cleanup fails (rights, lock, broken JSON), `Save` returns an
error naming both stores, so the operator learns the old login is
still on disk. The keyring cleanup on a size fallback stays
best-effort.

An `offline_access` refresh token (from `meho login`, the default
since #5516) is not time-boxed and rides in the same bundle, so on macOS it makes
the ~4 KiB Keychain cap — and therefore the 0600 credentials-file
fallback above — the likely storage backend; the CLI's on-disk posture
then converges with gcloud's long-lived-refresh-token model. Keep the
credentials file 0600 and the per-client offline-session idle bound
tight.

`Load` **reconciles** the two backends rather than blindly trusting
the keyring (#3320). It reads both and returns the more usable
entry: the one that still carries a `refresh_token` wins (it's the
one the CLI can silently renew from), and when that doesn't decide
it, the more recently written entry (by the `saved_at` stamp) wins.
This is what stops a stale keyring entry left for the same
`(service, URL)` — e.g. one whose `refresh_token` is empty or already
consumed — from shadowing the fresh, refresh-token-bearing file token
and tripping the "no refresh_token present" guard. Entries for a
*different* backplane URL don't shadow it in the first place: the store
is keyed by `(service, URL)`, so `Load` only ever reads the current
URL's key — the reconciliation is defence-in-depth for the case where
the OS keyring hands back a mismatched-account blob. It also closes the
cross-invocation gap the old ErrTokenNotFound bridge
covered: when only one backend holds an entry, that entry is
returned. A non-not-found primary error (locked Keychain, D-Bus
unreachable, malformed entry) still surfaces unchanged, so a real
keyring outage isn't masked by a possibly-stale file entry.

`Delete` clears **both** backends so no copy can be stranded to
shadow a later login (#3320). It is idempotent per backend (absence
maps to nil), so the combined result is success unless both backends
returned a real error — in which case the primary's is surfaced; a
failure in one still lets the other removal stand.

A failed refresh never deletes or degrades the stored credential:
the still-valid refresh token is preserved and the command surfaces
a `meho login` prompt. When the IdP rejects the refresh as
`invalid_grant` (session expired / ended), `meho status` exits
`auth_expired` with a "session expired, rerun `meho login`" message
rather than the misleading `unreachable`;
when no refresh token is present, the remediation also names the
`MEHO_KEYRING_DISABLE=1` escape hatch for the keyring/file-mismatch
case.

### What's persisted

The on-disk JSON shape (file backend) and the value stored in the
keyring (single JSON blob) are identical, keyed via `(service,
user)` where `service` is the constant `meho` and `user` is the
canonicalised backplane URL. Field set:

* `backplane_url` — the URL the token authenticates against.
* `issuer` — the Keycloak realm URL.
* `client_id` — the OAuth client used for the flow.
* `access_token` — bearer token for the backplane.
* `refresh_token` — exchanged for a fresh access_token by
  `meho status` on a 401 response (T3). Captured at login time so
  the refresh path lands without a token-store schema migration.
* `id_token` — OIDC id_token, when issued.
* `token_type` — almost always `Bearer`.
* `expiry` — RFC3339 UTC expiration moment.
* `saved_at` — RFC3339 UTC moment the entry was last persisted.
  Stamped on every write so `Load` can reconcile a keyring/file
  split by recency (#3320). Backwards-compatible: an entry from a
  CLI that predates the field deserialises to the zero time, which
  sorts as oldest.

Field names are stable across CLI releases — renaming them would be
a wire-compat break for tokens persisted by older CLI versions.

### Backplane-URL config file (`config.json`)

The credentials store keys entries by `(service, user)` where
`user` is the backplane URL — fine for `meho login` (the operator
passes the URL on the command line), unworkable for `meho status`
(which has no URL to type). T3 introduces an unauthenticated
companion file at `$XDG_CONFIG_HOME/meho/config.json` carrying
the operator's preferred backplane URL:

```json
{ "backplane_url": "https://meho.example.test" }
```

After `meho tenants use <name>` (#5241) the file also holds the chosen
tenant. A login in one tenant never has the key:

```json
{
  "backplane_url": "https://meho.example.test",
  "tenant": { "id": "3f0c5a52-…", "name": "lab-b" }
}
```

`meho login` keeps the `tenant` key when it logs in to the same
backplane again (`configAfterLogin`), and drops it for another
backplane.

`meho login` writes this file at the end of a successful flow;
`meho status` reads it to learn which backplane to query. The file
contains no secrets, but it lives in the same directory as
`credentials.json` and inherits the `0600` / `0700` posture so a
single `chmod -R 0700 ~/.config/meho/` covers both files
identically.

Operators can override per invocation: `meho status --backplane <url>`
bypasses the config file. Useful for ad-hoc queries against a
second environment without re-running login.

`auth.LoadConfig` returns `auth.ErrConfigNotFound` when the file
doesn't exist, which the cobra command translates into a friendly
`auth_expired` error pointing at `meho login`.

## Status flow (`meho status`)

`meho status` exercises the entire backplane stack end-to-end: it
calls `GET /api/v1/health` with the stored bearer token, the
backplane validates the JWT against Keycloak, forwards it to Vault
via JWT/OIDC federation, reads a sentinel secret, probes the DB
migration state, and returns a structured response. The CLI
renders that response in one of two formats.

### What the human format prints (#4830)

One line per subsystem, in this order. The first three lines are the
v0.1 contract; the rest appear only when the backplane sends the
field, so a response from an older backplane prints as it always did.

| Line | Source field | Example |
|---|---|---|
| `Logged in as …` | `operator` | `Logged in as alice@example.com (sub: …)` |
| `Vault: …` | `vault` | `Vault: reachable, read OK (version=42)`. A `read_only` login reads the liveness route, so `meho status` prints no Vault line for it; the text `not checked (needs the operator role)` shows only in `meho doctor` |
| `DB: …` | `db` | `DB: migrated, revision 0115` |
| `Server time: …` | `server_time` | `Server time: 2026-10-31T14:34:28Z` — the server's time in UTC (#5504); also printed for a login that chose no tenant |
| `Readiness: …` | `readiness` | `Readiness: ready (keycloak, vault, db, broadcast, docs_backends ok)` |
| `Approvals: …` | `approvals` | `Approvals: you may approve your own changes (a change of rights only with a click in the web console; in MEHO's own login realm a change of rights needs a platform admin, who may approve one they asked for, also with a token or an agent; one that can change the approval sign-in never runs alone, also not for a platform admin); MEHO refuses a change that resets or sets the password of your own login; decisions on someone else's instruction are refused; approval key configured` (the first part follows your role in the current tenant; with no tenant or an unknown role it is neutral, and a login with several tenants that chose none gets the neutral line too; a Reader, who gets the liveness answer, sees `Approvals: you cannot run changes`; for an Operator, the text "a few operations, for example registering a target, need the Admin role: you cannot run them or approve them" is added only with the switch `MEHO_STATUS_ROLE_FLOOR_EXAMPLE=1`, which is off by default until it is measured in #7007) |
| `Features: …` | `features` | `Features: all configured` or `Features: not configured: agent_runtime (needs KEYCLOAK_ADMIN_CLIENT_ID)` |
| `Operation settings: written by release …` | `operation_catalog` | printed only when another release wrote the shared operation rows (#5019) |

The DB line (`formatDB` in `internal/output/format.go`) uses the
database revision and the revision this version expects, which the
backplane sends as values since #4830 (`db.revision`, `db.head`):

- `DB: migrated, revision 0115` — the database is at the expected revision.
- `DB: not migrated (database at 0114, this version expects 0115)` — the
  migration did not run.
- `DB: migrated, revision 0116 (newer than this version, which expects
  0115; normal after a rollback)` — the database is ahead; see
  `docs/codebase/migrations.md`, "Rollback contract".
- `DB: not migrated (check_failed: OperationalError)` — the probe could
  not read the database; the detail is the text `/ready` shows.

When readiness fails, the line becomes a header followed by one indented
line per failing check with its detail, and one `ok: …` line naming the
checks that passed. This is how an operator confirms an upgrade through
MEHO instead of a shell into the pod: the database revision, the
readiness checks and the approval key state all come from one
`meho status` call, and `--json` carries the same fields.

### Pipeline

1. **Resolve the backplane URL.** Override (`--backplane <url>`)
   first, otherwise read from `$XDG_CONFIG_HOME/meho/config.json`.
   Missing config → `auth_expired` with a `meho login <url>` hint.
2. **Build the AuthedClient.** `api.NewAuthedClient` loads the
   stored token via `auth.NewTokenStore`, wraps it in a
   `RequestEditorFn` that stamps `Authorization: Bearer <token>`
   on every outbound request, and assembles the generated
   `ClientWithResponses`. Token-not-found surfaces as
   `auth_expired`.
3. **Call the typed endpoint.** `AuthedClient.GetHealth(ctx)` is a
   small wrapper around the generated
   `AuthenticatedHealthApiV1HealthGetWithResponse` that adds a
   one-shot 401-retry refresh:
   * On 200, returns the typed `HealthResponse`.
   * On 401, attempts an `oauth2.TokenSource`-driven refresh
     using the persisted `refresh_token` + the issuer URL captured
     at login time. If refresh succeeds, retries the request once.
   * If refresh fails (no refresh_token, IdP rejected), surfaces
     `auth_expired`.
   * A 401 whose `detail` is `missing_tenant_claim` (bare, or with
     the explanation newer backplanes add) is checked first, by
     `noTenantMessage` (#3872). The login worked but the token has no
     tenant, so "run `meho login`" would be wrong. The CLI writes its
     own text: the person is in no MEHO role group, ask the admin, and
     the link to the guide `guides/tenant-bootstrap/`. Exit code stays
     2 (`auth_expired`).
4. **Check the version gap.** `printVersionSkew` reads the
   backplane's `GET /version` (3-second cap) and compares its
   `chart_version` with the CLI's build version
   (`internal/version/skew.go`). See
   [Version check](#version-check-login-and-status) below.
5. **Render output.** Default human format on stdout; `--json`
   emits the typed body as a single JSON document. Both formats
   write success output to stdout and errors to stderr.

The refresh exchange persists the new access_token (and rotated
refresh_token, if the IdP issued one) back to the token store on
a best-effort basis — a save failure doesn't break the in-flight
request, which already has the new bearer in its header.

### Output discipline (Goal #11 §5)

Output discipline is **mandatory**, not optional. The
dogfooding `install.sh` smoke test pipes `meho status --json`
through `jq` to verify the federation chain. Three rules govern
every output path:

1. **Success → stdout. Failure → stderr.** Operators redirect
   stdout to a file or pipe and expect it to be free of error
   noise; `2>/dev/null` should leave a working data stream behind.
2. **Default human format on stdout; `--json` swaps in a single
   JSON document.** The JSON path is parseable by `jq` end to end
   (one trailing newline, no log lines, no warnings on stdout).
3. **Errors are structured.** Every failure path produces an
   `output.StructuredError` with a stable string code
   (`auth_expired`, `unreachable`, `unexpected_response`) and a
   numeric exit code (2/3/4). On `--json` mode the error surfaces
   as a JSON envelope on stderr:

   ```json
   {"error": "auth_expired", "detail": "...", "exit_code": 2}
   ```

The exit codes are wire-contract — renumbering breaks consumers
that branch on them:

| Code | Meaning                                                         |
| ---- | --------------------------------------------------------------- |
| 0    | Success                                                         |
| 1    | Generic failure; also `usage_error` (unknown flag, wrong number of arguments) |
| 2    | `auth_expired`                                                  |
| 3    | `unreachable`                                                   |
| 4    | `unexpected_response`                                           |

The propagation path is `output.RenderError` → `silentError` →
`cmd.Execute` → `main.go` → `os.Exit(coder.ExitCode())`. cobra's
default error printer is bypassed via `SilenceErrors=true` on the
status subcommand so the JSON envelope doesn't double-render
alongside the text rendering of `.Error()`.

Most subcommands set `SilenceErrors=true`. cobra checks flags and the
argument count before `RunE` runs, so without help those errors would
print nothing. `internal/cmd/usage_errors.go` covers this for the whole
tree in one place: the root's flag error function (every child inherits
it) and a wrapper around every command's `Args` check both print a
`usage_error` through `output.RenderError`, exit code 1:

```text
meho: usage_error: unknown flag: --bogus (run 'meho targets list --help' for usage)
```

With `--json` on a command that has that flag, the same error uses the
JSON envelope. cobra stops parsing at an unknown flag, so the usage
error reads the raw command line up to `--` and the last `--json`
setting wins, as it does for a parsed flag. A word that is the value of
another flag of the command (`--query --json`) is skipped, so it does
not count as a setting. `usage_errors_test.go` walks every command and
checks that an unknown flag prints a message that names the flag. Missing
required flags (`MarkFlagRequired`) are not covered by this path yet.

`meho secret` has one sub-command, `move`. The group has `Args:
cobra.NoArgs` and a `RunE` that prints its help, so cobra checks its
arguments. A word that is no sub-command, for example the removed
`read`, gets the same `usage_error`, exit code 1, and nothing on stdout:

```text
meho: usage_error: unknown command "read" for "meho secret" (run 'meho secret --help' for usage)
```

Every form of the call gets this answer: with flags after the word
(for example `--field <name>`), with `--help` or `-h` before or after
the word, and with `meho help` in front. cobra answers `--help`
before it checks the arguments, and its help command prints the help of
the group. So `usage_errors.go` looks at the command line first
(`argCheckWinsOverHelpFlag`, `argCheckWinsOverHelpCommand`): when the
words after a command group fail the group's own argument check, that
error is the answer and no help is printed. This holds for every group
that has an argument check and a run function; today that is `meho
secret`. `meho secret --help`, `meho help secret` and `meho secret move
--help` print the help as before. `secret_read_removed_test.go` checks
each form.

### Server text on the terminal

Text that comes from the server can hold characters a terminal does not
print as text: ESC (cursor moves, line erases), CR, BEL, Unicode bidi
controls and other format characters. `output.SafeText`
(`internal/output/safetext.go`) shows each of them as a visible escape
(`\x1b`, `\x0d`, `\u202e`) and leaves other text as it is.
`output.SafeLines` does the same for each line of a block that spans
lines (indented JSON, an error message) and keeps the line breaks.

- The approval commands (`meho approvals show`, `list`, `approve`,
  `approve --work-ref ... --in-order`, `withdraw`) pass every
  server string through them. So the request the approver reads right
  before "Type yes" is the request the server holds: a subject or
  summary cannot overwrite the risk level line.
- `meho approvals approve <id>` with one id, for a request that runs a
  script, reads the request first and shows a short block on stderr (size,
  SHA-256, reviewed copy, check, where to read the script). It asks "Type
  yes, or the script's SHA-256, to approve." From a terminal `yes`
  approves; on a pipe only the matching SHA-256 approves. A wrapper script
  can run `printf '%s\n' "$REVIEWED_SHA256" | meho approvals approve <id>`.
  There is no `--yes` flag. A request that runs a script (operation
  `linux.script.run`, or a preview with a script) is approved on its own,
  with one id: with several ids and with `--in-order`, approve never asks
  about it and sends no decision for it, says to approve it with its id,
  and skips it or stops the run. With answers from a pipe, a run with
  several ids stops at the first request it cannot ask. An id given twice
  is refused. A
  request without a script and `reject` are unchanged (#6630).
- The audit commands (`meho audit show`, `query`, `recent`, `my-recent`,
  `who-touched`, `replay`, `trace show`) pass every server string of the
  human output through `SafeText`. A stored request path with control
  codes shows as visible escapes, so each field stays on its own line
  and reads as the server holds it.
- The commands that print text an agent or another member of the tenant
  wrote use them too: `meho status --watch` (every text field of a feed
  line, and the "unparseable event" line), `meho broadcast watch` (each
  line without `--json`), `meho kb show`, `kb list`, the hit table of
  `kb search` (its wiki hits print as they are), `meho conventions show`,
  `list`, `history`, `meho list`, `meho recall`
  (the body of one entry and the hit table), `meho runbook
  show-template`, and `meho runbook start` and `next` (the template
  slug, the step id, title and body, the op_id, the verify prompt and
  the "Run complete" lines). A body goes through `SafeLines`, so its
  line breaks stay; a tab in a body shows as `\x09`.
- `meho docs ask` uses its own helpers (`sanitizeText`, `sanitizeBlock`
  in `cmd/docs/ask.go`) for the answer and the sources.
- `output.RenderError` passes the human error line through `SafeLines`,
  so a server body in an error message is shown the same way. The
  `--json` paths are unchanged: JSON encoding already escapes control
  characters.
- The commands that print text from an API description, a target system
  or an uploaded session pass every server string through them too:
  `meho operation search` (the hit table and the `--op-id` contract),
  `meho operation groups`, `meho operation preview`, the failure text of
  `meho operation call` and of every vendor verb (`dispatch.WriteErrorTrailer`,
  `dispatch.RenderPreviewFailure`, the approval note and id of
  `WriteParkedHint`, the preview step of `meho keycloak ... delete` and
  the keycloak fallback result), the `meho audit trace` list, `meho targets describe`, and
  `meho sessions show` and `list`. The escape runs before a column is cut
  to its width. The `server_text_escape_test.go` file of each package
  lists these renderers and checks that ESC and BEL show as `\x1b` and
  `\x07`.
- `meho connector review` and `connector groups`, `meho docs search`
  and `docs read`, `meho targets probe`, `discover` and `list`, the
  human output of `meho operation result-query` (rows, and a `--path`
  read, also a text part), and `dispatch.PrintGeneric` (the default
  output of a vendor verb) escape server text the same way. The
  `truncate` helper of the connector, docs and targets packages escapes
  first, so every table cell they print is safe. JSON keeps C1
  characters (U+0080 to U+009F) and bidi controls as they are, so the
  pretty-printed JSON goes through `SafeLines` too. The tests also check
  the one-byte C1 form of ESC [ (U+009B) and the right-to-left override
  (U+202E). The connector kind, a target's sign-in model and who set
  its high-risk mark, the result handle id and the `audit receipt:`
  line are escaped too. `--json` and `targets discover --import-yaml`
  print the data unchanged.
- Commands not named here may print text from a server, a target or an
  API description as it is.

### Sensitive-data discipline

The bearer token is the only credential the CLI handles and it
**never** appears in operator-visible output. Three layered
defences enforce that:

1. **PrintHealth doesn't see the token.** The renderer takes only
   the typed `HealthResponse` (which contains no bearer); the
   bearer rides in the request header, not the response body.
2. **Error paths redact `eyJ`-prefixed substrings.** The `unreachable`
   path runs every wrapped error through `redactedError` before
   surfacing it, replacing any whitespace-bounded JWT-shaped
   field with `[redacted-token]`. The `eyJ` prefix is the base64-URL
   header every JWT emits — if a transport-layer library ever
   leaks the bearer into an error message (an http.Request URL with
   the token embedded, for instance), this scrub catches it.
3. **The output_test.go discipline test pins it.** A test seeds a
   stored token with the literal marker
   `eyJ.TEST-DUMMY-TOKEN-MARKER.SHOULD-NEVER-APPEAR`, runs the
   full status pipeline against a mock backplane, and asserts the
   marker does not appear in stdout or stderr regardless of
   `--verbose`. Any future regression that surfaces the bearer
   fails this test.

The same `eyJ` prefix matches access tokens, refresh tokens, and
id tokens alike, so the single redaction rule covers every
credential the CLI persists.

### Version check (`login` and `status`)

An old CLI against a newer backplane can misread new responses. For
example, a CLI from before the approval flow called a write that was
waiting for approval an "invalid" response. So `meho login` (after the
token is stored) and `meho status` (after the health call) compare
versions:

- The CLI reads `GET /version` on the backplane. The route needs no
  login. Only `chart_version` is used; `git_sha` cannot be compared
  with a CLI release.
- A CLI older than the backplane always gets a warning, even when it
  is only one minor or one patch version behind (`0.49.3` against
  `0.50.0`, or `0.35.11` against `0.35.12`). A newer CLI gets a
  warning only when its major or minor version differs.
- The warning is one line on **stderr**, for example `warning: CLI
  v0.49.3 vs backplane 0.50.0 — this CLI is older than the backplane.
  Upgrade the CLI: <release page for v0.50.0>`.
  The CLI and the backplane share release tags, so the backplane's
  version names the CLI release to install.
- No warning when the comparison makes no sense: a `dev` CLI build, a
  backplane without `chart_version`, or any version that is not a plain
  `X.Y.Z` release (a release candidate, a main-branch build such as
  `0.1.<YYYYMMDD>-<sha>` or `0.1.0-main-<sha>`, or a number too large
  to read).
- The check is best effort. A missing route, a timeout, or a bad body
  prints nothing and never changes the exit code. stdout is not
  touched, so `meho status --json` stays one JSON document.

A status the CLI does not know in an `OperationResult` gets the same
treatment: `dispatch.UnknownStatusError` (used by `dispatch.Render`
and `meho operation call`) says the backplane is
probably newer than the CLI, that the operation may have run or be
waiting for approval, and points at `meho status`. The exit code stays
`4` (`unexpected_response`) because the CLI cannot tell whether the
operation worked. The known statuses are `ok`, `error`, `denied`,
`rate_limited`, `not_found` and `awaiting_approval`; the last three
are the shared constants `dispatch.StatusRateLimited`,
`dispatch.StatusNotFound` and `dispatch.StatusAwaitingApproval`, and
all three lists name them so a new status is added in one place.

## Global work-ref (`--work-ref`, `MEHO_WORK_REF`, #3804)

A change-ticket reference links an audit row to the change that
allowed it. It can be any ticket id: a GitHub issue
(`gh:<owner>/<repo>#<n>`), a ServiceNow change (`CHG0012345`) or a
Jira key (`OPS-123`). The backplane audit middleware reads it
from the `Meho-Work-Ref` request header and writes it to
`audit_log.work_ref` on the row for that request (#1657). The CLI sets
that header from one place, so every verb gets it without its own flag.

- The root command has a persistent `--work-ref` flag. When the flag is
  not set, the CLI reads `MEHO_WORK_REF`. The flag wins.
- The root `PersistentPreRunE` (`applyWorkRef` in `root.go`) checks the
  value once with `api.ValidWorkRef`. It applies the same rule as the
  backplane (below): it refuses a blank value, a value over 256
  characters, and a value with a control character (also a tab or a line
  break), an invisible format character or a line or paragraph
  separator. Text that is not valid UTF-8 is refused too. Like the
  backplane, the CLI counts the length after it strips white space and
  makes the text NFC, so 130 decomposed letters (260 characters as typed)
  pass. The CLI also strips first and checks after, so a control
  character or a line or paragraph separator at the start or the end of
  the id (a tab, a line feed, U+001C to U+001F, U+0085, U+2028, U+2029) is
  stripped and accepted, as on the backplane. A given
  flag is always checked, so `--work-ref ""` is refused. An empty
  `MEHO_WORK_REF` means "not set". A bad value stops the command before
  any request leaves the CLI. A good value is cleaned with
  `api.CleanWorkRef` (it strips like Python's `str.strip` and makes the
  text NFC) and goes on the command context (`api.WithWorkRef`).
- One Unicode difference is left. The backplane uses Unicode 16.0. The
  CLI uses the Unicode 15.0 tables of the Go toolchain and of
  `golang.org/x/text` (Go 1.26 has no newer tables). Both refuse the same
  characters. But the NFC step joins 20 letter pairs of Unicode 16.0 only
  on the backplane. They are in the blocks Todhri (U+105D2, U+105DA),
  Tulu-Tigalari (U+11382, U+11384, U+1138B, U+11390, U+113C2), Gurung
  Khema (U+1611E to U+16129) and Kirat Rai (U+16D63, U+16D67, U+16D69).
  The CLI sends such an id in the form it was typed, and the backplane
  makes it NFC when it arrives. So the stored value is the same. The
  value that the CLI cleans before the send differs. Accept and refuse
  differ in one case only: near the 256-character limit. The CLI counts
  each of these pairs as two characters, and the backplane as one. So
  the CLI can refuse an id made of many such pairs that the backplane
  accepts (for example 130 pairs: 260 characters for the CLI, 130 for
  the backplane). Move the CLI to Unicode 16.0 tables when the Go
  toolchain has them.
- One case list, `testdata/work_ref_cases.json`, is read by the Go test
  (`TestValidWorkRef_SharedCases`) and by the Python test
  (`backend/tests/test_work_ref_rule.py`), so the two rules cannot drift.
- `meho operation call` has its own `--work-ref` flag, which goes into
  the request body. It is checked and trimmed the same way, so
  `--work-ref " CHG1 "` stores `CHG1`, like the global flag.
- The backplane rule for a ticket id (`meho_backplane/work_ref.py`):
  white space at both ends is removed; an empty value is refused; a
  control character (also NUL, a line break and a tab), an invisible
  format character (zero-width and direction marks) and a line or
  paragraph separator are refused; the text is at most 256 characters
  and is stored in Unicode form NFC. A value that breaks the rule is
  refused with a message that names the rule (HTTP 400 for the header,
  422 for a body, an invalid-params error for MCP). It is never cut or
  changed without a word, apart from the strip and NFC.
- The header carries the text as UTF-8. The backplane reads it as UTF-8
  (`decode_work_ref_header` in `operations/_audit.py`), so a non-ASCII
  ticket id such as `Änderung-7` lands on the audit row unchanged.
- Commands that send no backplane request skip the check:
  `help`, `completion` and its children, `__complete` /
  `__completeNoDesc` (shell completion), `version` and
  `doctor --no-network`. A bad `MEHO_WORK_REF` in the shell does not
  break them. An online `doctor` run sends an authenticated request to
  `/api/v1/health/live`, which the backplane audits, so it keeps the
  check and sends the header (also on its MCP handshake posts).
  `TestWorkRefHeaderOnOnlineDoctor` proves this through the real root
  command.
- The `AuthedClient` request editor calls `api.SetWorkRefHeader`, so
  every generated-client call made with `cmd.Context()` sends the
  header. The hand-rolled backplane requests (`targets add` / `import`,
  `event-source`, the broadcast feed, and the `status --watch` feed
  stream on every connect and reconnect) call the same helper next to
  their `Authorization` header. Keycloak admin calls, login, discovery
  and the version check do not send it.
- The backplane binds the header for the whole request, not only for
  the HTTP request row. So the rows the connector service writes
  inside the request (`meho_connector_edit_op`,
  `meho_connector_llm_grouping` for an ingest, enable / disable, ...)
  carry the same work-ref, and `meho audit query --filter-work-ref` finds
  them together with the request row. `backend/tests/
  test_audit_work_ref_control_plane.py` proves this round trip for
  `targets add`, `agent grant create`, `connector ingest` (sync and
  background job) and `connector edit-op`.
- The header works the same way on MCP (`POST /mcp`, #4256). The audit
  middleware writes no row of its own for `/mcp`, but it still reads the
  header first. So the MCP row and the dispatch row of each tool call
  carry it. A `work_ref` argument on `call_operation` still wins over the
  header. `backend/tests/test_mcp_work_ref_header.py` proves this.
- Some commands have their own local `--work-ref`: `operation call`,
  `scheduler create`, `runbook start`, `agent run` and
  `broadcast announce`. There it has the same meaning as the global
  flag: it tags the run with the reference. Cobra lets a local flag hide
  the parent's persistent flag, so only `MEHO_WORK_REF` reaches the
  header there.
- The six read commands that filter by reference (`audit query`,
  `approvals list`, `scheduler list`, `runbook runs`, `agent run-list`,
  `broadcast recent`) use `--filter-work-ref` for the filter (#4988).
  They have no local `--work-ref`, so the global flag tags their request
  like on every other command. Before #4988 their own `--work-ref`
  filtered the answer and hid the global flag, so
  `meho --work-ref X audit query ...` silently showed only the rows of
  ticket X. For one release, a `--work-ref` on these commands still
  filters too when `--filter-work-ref` is not given, and
  `workref.Filter` (`cli/internal/cmd/workref/`) prints one warning
  line on stderr that names `--filter-work-ref`.
- The CLI sends a filter value as typed and does not check it. The
  backplane checks it with the ticket id rule. It strips white space at
  both ends and makes the text NFC, so a value with a line break at the
  end still finds the ticket. A value that the rule refuses (only white
  space, a tab or an invisible character inside, or more than 256
  characters after stripping) gets HTTP 422 with a message that names
  the rule. The backplane matches the cleaned id and also the text
  exactly as typed. So a search finds the exact text stored before the
  rule, if that text follows the rule. An old id that breaks the rule
  (for example with a tab) can no longer be used as a filter; such rows
  still show in a list without a filter. An empty `--filter-work-ref=""`
  means no filter.
- While the old `--work-ref` still filters (no `--filter-work-ref`
  given), `applyWorkRef` does not check it and does not tag the request
  with it. When `--filter-work-ref` is given, also empty, `--work-ref`
  only tags, and a bad value is an error like on every other command.
  `MEHO_WORK_REF` never filters. `TestWorkRefFlagHasOneMeaning` walks
  the command tree and fails when a command adds its own `--work-ref`
  that is not a tag; `TestFilterWorkRefOnReadCommands` checks the
  header and the filter on the wire for all six commands.
- No PersistentPreRun hooks exist below the root. If one is added, it
  must call `applyRequestContext` too (cobra runs only the nearest hook).
  That root hook runs `applyWorkRef` and then `applyTenant`.

## Login session id (`Meho-Session-Id`)

`meho login` makes a random id for the login session
(`auth.NewSessionID`, a version-4 UUID) and stores it with the token
(`StoredToken.SessionID`). The CLI sends it in the `Meho-Session-Id`
header, next to `Meho-Work-Ref`, on every backplane request.

- The `AuthedClient` request editor calls `api.SetSessionIDHeader`. The
  hand-rolled backplane requests (`targets import`, `event-source`, the
  broadcast feed, the `status --watch` feed) call it next to their
  `Authorization` header, with `AuthedClient.SessionID`.
- A token refresh keeps the id. The next `meho login` makes a new one. A
  token stored by an older `meho` has no id, so the CLI sends no header
  until the next login.
- The backplane reads the header in the audit middleware
  (`audit.py`) and binds it for the whole request. It does not read it
  on `/mcp`, and it ignores a version-8 id, the shape of a signed MCP
  session id (B-031): the header is not signed, so it must not put rows
  in the MCP session of another person. It stores the id as
  `audit_log.agent_session_id` on the rows of the request, but only when
  no agent run or MCP session is bound. Such a row also gets
  `payload.session_from_client = true`. That key tells a CLI login
  session apart from an agent session. The reflex report, the learning
  numbers and the console's service badge and replay link use it, so
  they do not count a CLI call as an agent session. A header that is not
  a UUID is ignored.

## Command path (`Meho-Command`)

The root `PersistentPreRunE` (`applyCommand` in `tenant_header.go`) puts
the path of the running command, without the program name, into the
command context (`api.WithCommand`), for example `vmware vm list`. Only
command names go into it, never an argument or a flag. The request
editor and the hand-rolled requests send it in the `Meho-Command` header
(`api.SetCommandHeader`, next to `api.SetWorkRefHeader`).

The backplane reads it in the audit middleware. With the switch
`AUDIT_SESSION_LINKS` on, a row of a CLI login session stores it as
`payload.cli_command`. A command such as `meho vmware vm list` picks its
operation itself (`GET:/vcenter/vm`), so the command path is how an
uploaded agent session finds the audit rows of the commands it ran (see
`session-store.md`). A value that is not a command path is ignored.

## Current tenant (`meho tenants use`, `MEHO_TENANT`, #5241)

One login can list several tenants. The backplane works in one current
tenant per request, named by the `Meho-Tenant` header (a tenant name or
ID). With several tenants and no header it answers `400
tenant_not_chosen`; a tenant outside the login's list gets `403
tenant_not_member` (#5239, `docs/codebase/backend.md`). The admin guide
is `docs-site/guides/several-tenants.md`. The CLI side:

- `meho tenants use <name|id>` (`internal/cmd/tenants/use.go`) reads the
  person's tenants from `GET /api/v1/health` **without** the header (the
  backplane answers it with the list and does no tenant work), checks the
  argument against that list, and stores `{id, name}` in `config.json`.
  A login in one tenant is always in that tenant, and the deep check
  then needs the operator role; on a `403` the list is read from
  `GET /api/v1/health/live` instead (`AuthedClient.GetLiveness`), which
  every role may read and which carries the same tenant list. So a
  read_only login can list and choose its tenant, also when the stored
  tenant is one it has left.
  An unknown name exits 1 (`usage_error`) and lists the tenants with the
  role in each. A login without a tenant list has nothing to choose and
  gets the same exit code with a plain message.
- `meho tenants use` without a name lists the tenants and marks the one
  commands work in now. `--json` prints the `TenantEntry` rows.
- The root pre-run `applyTenant` (`internal/cmd/tenant_header.go`) puts
  the tenant into the command context: `MEHO_TENANT` when set, else the
  stored ID. The stored ID applies only to the backplane it was chosen
  on: a `--backplane` flag that names another backplane sends none. The
  commands that send no backplane request (help, completion, version,
  `doctor --no-network`) skip it.
- `api.SetTenantHeader` adds the header. The `AuthedClient` request
  editor calls it for every generated-client call, and the hand-rolled
  requests (`status --watch`, the online doctor, `event-source`,
  `targets import`, `broadcast watch`) call it next to
  `SetWorkRefHeader`. `api.WithTenant(ctx, "")` clears the tenant for
  one call.
- `output.RenderError` rewrites any error whose detail carries
  `tenant_not_chosen` to the code `tenant_not_chosen` and the message
  "You are in several tenants. Pick one with `meho tenants use <name>`."
  plus the tenant names. The exit code stays the one the command chose.
  Every command renders backplane errors through `RenderError`, so one
  place covers all of them.
- `meho status` prints the tenant list with the role in each and marks
  the current one (`formatTenants`, #5239). A stored tenant the person
  has left gives a `403 tenant_not_member`; status prints the
  backplane's reason and how to pick another tenant (exit 4). With the
  read_only role in the current tenant the deep check answers `403
  insufficient_role`; status then reads `GET /api/v1/health/live` and
  prints the identity, the tenants, the database state, the server's
  time in UTC (`server_time`, #5504) and a note that the other checks
  need the operator role (`output.PrintLiveness`, exit 0; `--json`
  prints the `LivenessResponse`). The deep check stays behind the
  operator role on the backplane.
- The stored login is unchanged: one token holds all of the person's
  tenants, so a switch needs no new login. There is no global
  `--tenant` flag: several commands already use `--tenant` for "a
  platform admin acts on another tenant". A platform admin who wants a
  tenant outside their list sets `MEHO_TENANT`; `meho tenants use`
  accepts only listed tenants.
- Tests: `internal/cmd/tenant_header_test.go` runs the real root command
  against a fake backplane with two tenants (read in one tenant, switch,
  read again with the same token), plus the unknown name, the list, the
  `MEHO_TENANT` override, another `--backplane`, a person in one
  tenant, a stale tenant on `meho status` and the switch away from it,
  `meho status` in a tenant with the read_only role, a read_only person
  in one tenant, and the login that keeps the choice. The fake backplane
  refuses the deep check for the read_only role, as the real one does.

## Settings file (`meho settings`, `meho targets export`, #4048)

`internal/cmd/settings/` holds `export`, `import` and `history`. The shape of the
file and the exit codes are in [`settings.md`](settings.md#command-line). Two
things are specific to the CLI:

- `import` decodes `POST /api/v1/settings/import` by hand: a refused apply sends
  the preview's body on 422, where the generated type expects FastAPI's
  validation error. `--json` prints the raw bytes. The values of the diff are
  decoded with `json.Number`, so a large integer prints exactly. The rows are
  the rows of the console page (`render.go`, tested against the same files in
  `testdata/` as the backend's `diff_rows`).
- `--out` of both exports goes through `privatefile.Write` (see "Private
  files"): a new owner-only file in the same folder, renamed over the old one.
- `targets export` imports this package and cuts `targets:` out of the settings
  export on YAML nodes, so key order and the quoting of `version: "8.0"` survive.
  An exported `version: null` and `extras: {}` read back through `targets import`.

`meho login --ca-file <pem>` calls `auth.TrustCAFile`, which swaps
`http.DefaultTransport` for a clone with the file added to the system roots.
Every request goes through that transport, also the Keycloak calls. The absolute
path is kept as `ca_file` in `config.json` next to the backplane it belongs to.
The root `PersistentPreRunE` first applies the profile (`--profile`,
`MEHO_PROFILE`), then trusts the CA again, only when the command works against
that backplane: a `--backplane` flag or a `meho login` naming another one does
not get the CA, because it could vouch for a server that then receives
credentials. `admin keycloak bootstrap-clients` takes its own server address and
never gets it; it has `--keycloak-ca-bundle`. The dynamic-command fetch runs before flags are parsed, so it gets
the CA on its own client (`discoveryClient`). A file that is gone only warns; the
request then fails on the certificate.

## Audit receipt on writes with no body (#4976)

Some write routes answer `204 No Content`. They have no body, so the
audit id cannot come back in a JSON field the way `operation call`
gets it. The backplane sends it in a response header instead:

- The audit middleware (`backend/src/meho_backplane/audit.py`) puts
  `Meho-Audit-Id: <id>` on every buffered response that has an audit
  record. The id is the first `operation_execution` row the request
  committed in the caller's name (for example the
  `meho_connector_edit_group` row). A call allowed by a standing grant
  saves an approval decision row before the operation runs; the header
  still names the execution row, the same row as the body's `audit_id`.
  When the request saved no execution row, it is the first other row it
  saved in the caller's name (for example a decision row). When it saved
  none, it is the request row the middleware wrote. A request with no record gets no header.
- `output.AuditIDFromResponse` reads the header. `output.WriteAuditReceipt`
  prints `audit receipt: <id>`. `dispatch.WriteAuditReceipt` calls it,
  so the line is the same for every command.

These commands print the line and put `audit_id` in their `--json`
output: `connector edit-group`, `connector enable`, `connector disable`,
`connector delete`, `sensor delete`, `dashboard delete`,
`conventions delete`, `scheduler cancel` and `topology unannotate`.
With an older backplane there is no header: the text output has no
receipt line and `audit_id` is `null`.

`meho audit query --audit-id <id>` returns the row the receipt names.
`backend/tests/cross/test_audit_wrapper_cutover.py` proves this with the
wrapper-row cutover on and off, and
`backend/tests/cross/test_api_v1_connectors_ingest.py` for `edit-group` and
`enable`.

## Doctor flow (`meho doctor`, #3666)

`meho doctor` checks the client setup on this machine and says which
layer fails. It only reports: it never logs in again, re-installs, or
edits a file.

### Offline layer (no network)

`runOfflineChecks` in `doctor_offline.go`. One check per line:

- **binary** — `os.Executable()` and the build version.
- **config** — parses the saved backplane URL (`config.json`) or
  `--backplane` with `normalizeBackplaneURL`. No call.
- **credential store** — mirrors `auth.NewTokenStore`. Four states:
  `keyring`, `file-forced` (`MEHO_KEYRING_DISABLE`), `file-fallback`
  (the keyring answers but the login sits in the 0600 file, usually
  because it was too big), and `keyring-unavailable` (any keyring error
  other than go-keyring's `ErrNotFound`). `ErrNotFound` means "the
  keyring works, nothing is stored", never "backend unavailable". When
  both stores hold a login, the doctor applies `auth.SecondaryWins`,
  the same rule the CLI's store applies on read (the entry with a
  refresh token wins, then the newer one), so it names the store the
  CLI really uses. The keyring value is parsed only for that rule and
  never reported; an entry that is not valid JSON is a failure. A
  credentials file that exists but cannot be read or parsed is a
  failure too, because the CLI's store returns that error from every
  read, so `meho login` would fail on it as well. The one exception
  mirrors the store: a usable keyring entry still counts, and the
  broken file is only a warning.
- **plugin shim** — finds the Claude Code plugin: `--plugin-root`, then
  `CLAUDE_PLUGIN_ROOT`, then a bounded search under `~/.claude/plugins`
  for `bin/meho-mcp-remote` next to a `package-lock.json`.
- **plugin settings** — where the shim reads its settings. It reads
  `plugin.env` (`MEHO_PLUGIN_CONFIG` or `$XDG_CONFIG_HOME/meho/plugin.env`)
  the same way the shim does: a value in the file wins over the
  environment. Reports the MCP URL, the scopes the shim will request
  (the default is read from the shim file itself, so it cannot drift),
  and warns when the plugin and the CLI point at different hosts.
- **vendored lock** — mirrors the shim's `cmp -s` test: the cached
  `package-lock.json` must match the plugin's committed one byte for
  byte, and the installed `mcp-remote` must match the version pinned in
  the lock. A matching lock makes the shim skip the install, so a
  missing or unreadable `node_modules/mcp-remote/package.json` is a
  failure with a hint to delete the cache directory.
- **cache** — `node_modules/mcp-remote` present in the cache dir.
- **CA bundle** — `MEHO_CA_CERT`, `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`
  must be readable PEM files with at least one certificate.

### Authenticated layer

`runAuthenticatedChecks` in `doctor_online.go`. It stops at the first
failed step. Every request has a 15 second timeout and the whole layer
a 60 second deadline, so a server that accepts the connection and then
stays silent ends as an `unreachable` failure in the report instead of
a hang. The root command also skips the dynamic command discovery
fetch for `meho doctor` (`invokesDoctor` in `root.go`): the doctor
makes exactly the calls it reports, and none with `--no-network`.

1. **dns** — resolves the backplane host (skipped for an IP).
2. **token** — `GET /api/v1/health/live` (no role gate, no Vault). On a
   401 it refreshes the token the normal way and tries once more. The
   request carries the global work-ref header when one is set, because
   the backplane audits this authenticated route.
3. **MCP handshake** — `initialize` → `notifications/initialized` →
   `resources/list` → `tools/list` → `tools/call meho_status` on
   `<backplane>/mcp`, with the same bearer. For a `read_only` login the
   Vault part of the `meho_status` answer is not checked, and the
   doctor prints `vault not checked (needs the operator role)`.
   Answers may be JSON or SSE.
   The `Mcp-Session-Id` from `initialize` is echoed and shown as a
   correlation id.
4. **working surface** — compares `surface_summary.listed_working_tools`
   from `meho_status` with the names the handshake listed. A tool the
   server lists for this session but the client did not see is a
   `surface_gap`.

### Server layer (form-2 server only, #4740)

`runServerChecks` in `doctor_server.go`. It runs last, after the
authenticated layer. It is the ADR 0007 amendment of 2026-10-16: the
checks of the built-in Kubernetes (RKE2) live in `meho-host check`, and
the doctor runs them on the server, so the CLI needs no Kubernetes
library.

- **No `/usr/local/sbin/meho-host`** (a laptop): no server layer and no
  line. The output is the same as before #4740. The path is the
  constant `mehoHostPath`; `install.sh` of install form 2 puts the file
  there.
- **`--no-network`**: one `skip` line. `meho-host check` asks the
  Kubernetes API, and the backplane runs in that same cluster.
- **Not root** (effective user id is not 0): one `warn` line with the
  hint "RKE2 checks need root: run `sudo meho doctor`". The doctor does
  not run `meho-host` and does not ask for a password.
- **Root**: runs `meho-host check --json` with a 60-second limit
  (`mehoHostTimeout`) and adds one line per check, in its order, after
  the doctor's own lines. `meho-host` exits 1 when a line is red. With
  valid JSON that is a normal answer: the lines decide, not the exit
  code.

The status words map one to one: `ok`, `warn` and `fail` (the words
`meho-host` uses), and `skip`. A line with another word becomes a
`fail` line that names the word. These answers become one `fail` line
named `meho-host check`, with a hint to run `sudo meho-host check`:
no output, output that is not valid JSON, an empty list, a command that
could not start, and the time limit. The detail names the exit status
and the first line of `meho-host`'s error output, where it prints its
own `[FAIL]` message.

`exec.CommandContext` stops only `meho-host` itself at the limit. A
`kubectl` or `rke2` that it started can keep the output pipe open, so
`Cmd.WaitDelay` (5 seconds) bounds the wait for the output after that.
Such a child process ends on its own; `kubectl` has a 10-second request
limit in `meho-host`.

The seams in `doctorDeps` are `stat` (the file check), `geteuid` (the
user id), `runCommand` (runs the command and returns its standard output
and standard error) and `serverTimeout`. The human output prints the
server lines after the summary of the authenticated layer (scopes,
working surface, session id). The JSON output has them at the end of
`checks`, with `"layer":"server"`.

Under `sudo`, the doctor runs as root. The offline and authenticated
layers then read the settings and the login that root sees, which are
usually not those of the admin's own user.

Failure classes: `dns`, `tls`, `unreachable` (from `internal/netdiag`),
`not_logged_in`, `refresh_rejected`, `no_refresh_token`, `unauthorized`,
`surface_gap`, `unexpected`. Exit codes follow the `meho status`
taxonomy: 2 login problem, 3 network problem, 4 unexpected answer or
surface gap, 1 an offline or server check failed, 0 no failure. The
first failed line decides, so a red server line gives 1 only when no
earlier line failed. Warning lines keep 0.

The scopes shown are the CLI login's scopes. A Claude client logs in on
its own through `mcp-remote` and can hold other scopes (for example
`mcp:admin`); `meho_status` called from that client shows those.

### Shared network classifier (`internal/netdiag`)

`netdiag.Classify(err)` walks the error chain and returns `dns`
(`*net.DNSError`), `tls` (x509 / `crypto/tls` errors), `unreachable`
(`*net.OpError`, timeouts), or `other`. `netdiag.Hint` gives a plain
next step. The first-start checks of `meho status` (#4042) are meant to
reuse this package so both commands name failures the same way.

### Redaction

`renderDoctor` passes every free-text field through `redactSensitive`
before printing, in human and JSON mode alike. It extends
`redactJWTLike`: it also removes `Authorization` / `Cookie` /
`Set-Cookie` header values, bearer values, OAuth parameters (`code=`,
`state=`, `redirect_uri=`, token parameters, and the same names as
JSON members such as `"access_token":"..."`, because a failed token
exchange echoes the response body), `Location` values, and the query
part of any URL. `TestDoctor_RedactsSecrets` plants each marker and
checks that none reaches the output; `TestDoctor_RefreshErrorBodyRedacted`
does the same through the real refresh path.

## Watch flow (`meho status --watch`, G6.1-T5)

`--watch` flips `meho status` from a one-shot health probe to a
long-lived SSE subscriber on the backplane's `/api/v1/feed` endpoint.
The renderer streams one line per broadcast event until the
operator hits Ctrl-C; filters (`--op-class`, `--principal`,
`--target`) forward to the SSE query string, and disconnects
retry with exponential backoff using `Last-Event-Id` for replay.

### Dispatch

`newStatusCmd`'s `RunE` checks the `--watch` flag and dispatches:

- `false` → `runOneShot` (the original `GET /api/v1/health` flow,
  extracted from the inline closure when T5 added the second arm).
- `true` → `runWatch` (the SSE subscriber in `status_watch.go`).

Both arms share the same bearer-token resolution path and the same
`--backplane` override, so the operator's expectation of "the URL
in `meho login`" stays consistent.

### Broadcast working-surface verbs (#3470)

`meho broadcast recent` reads a bounded, filterable history page through
`GET /api/v1/broadcast/recent`; the route uses the same archive reader
as `meho_broadcast_recent` and returns stored agent announcements only
(#3748). Without `--json`, `recent` prints one warning line first when
the answer carries a `gap` (archive retention removed announcements
the page would have shown), also when the page is empty; with `--json`
the `gap` object is part of the output. `meho broadcast announce
<activity>` posts to `/api/v1/broadcast/announce`, which rate-limits and
then uses the same durable-before-stream publisher as
`meho_broadcast_announce`. `meho broadcast watch` consumes the existing
authenticated `/api/v1/feed` SSE endpoint, so it inherits its tenant scope,
backlog prelude, and event format. All three accept `--backplane` and `--json`.

### SSE wire format

The backplane (`backend/src/meho_backplane/api/v1/feed.py`, G6.1-T4)
emits frames in the standard WHATWG `EventSource` shape:

```
event: broadcast
data: {"event_id":"...", "ts":"...", "principal_sub":"...", ...}
id: 1715600000000-0
<blank line>
```

Heartbeats (`: heartbeat\n\n`) keep the connection alive across
nginx/ALB idle timeouts and are dropped silently by the parser
(SSE comment lines, not events). Multi-line `data:` fields are
joined with `\n` before JSON parsing.

### Reconnect / backoff

`runWatch` retries on every recoverable failure (transport error,
unexpected EOF, scanner error) using the schedule from the T5 issue
body: **1s, 2s, 5s, 10s, 30s, then 30s indefinitely**. Each retry
carries `Last-Event-Id: <id>` with the last successfully-rendered
event id, so the backplane replays events the operator missed
during the gap (T4's iter-3 cursor-validation gate enforces the
ID shape — malformed ids return 400 and break the loop).

Non-recoverable HTTP responses (401 / 403 / 400 / other 5xx) do
NOT retry: the operator has to take action (`meho login` for 401,
ask for an operator-role grant for 403, file a bug for unexpected
status codes). Each surfaces via `output.RenderError` with its
own structured code:

- **401** → `auth_expired` (exit 2). Same code as the one-shot
  status path so the operator's mental model stays consistent.
- **403** → `insufficient_role` (exit 5). New code added in T5
  because re-running `meho login` won't help — the remedy is a
  tenant-admin role grant.
- **400** → `unexpected_response` (exit 4) with the body's detail
  string. The only realistic 400 today is an invalid SSE cursor
  the operator hand-edited in a wrapper script.

### Output discipline

Same Goal #11 §5 split as one-shot status:

- **Default human path**: one space-padded line per event
  (`<ts>  <principal>  <op_id>  <result_status>  <summary>`).
  Summary is `(aggregate-only)` for `credential_read` and
  `audit_query` op classes; otherwise `target=<name>` when the
  event carries a target; otherwise empty.
- **`--json`**: one raw JSON document per line — the SSE `data:`
  field byte-identical, with one trailing newline. `meho status
  --watch --json | jq` is the canonical agent-consumer shape.
- **Errors**: `RenderError` envelope to stderr; stdout stays clean
  on the JSON path so a consumer's `jq` doesn't choke on a
  half-event followed by an error blob.

The bearer token never reaches stdout/stderr — same `eyJ`-prefix
redaction stance applies, and the unit tests pin the marker.

### Test architecture

`status_watch_test.go` drives end-to-end coverage:

- An in-process `fakeFeed` httptest server records every received
  Authorization, Last-Event-Id, and query string and serves
  scripted SSE bodies. Frames are written ONCE across all
  connections combined so the reconnect-replay path doesn't loop
  forever (a naive "each connection writes all frames" model
  busy-loops because the cursor never advances past the same
  batch). The handler holds the connection open via
  `<-r.Context().Done()` after the scripted frames so the client's
  scanner sits in `Scan()` until the test cancels.
- Tests that assert on recorded requests run `runWatch` in a
  background goroutine and synchronise on `fakeFeed.waitForRequests`
  (block until N requests have landed, bounded by a generous
  timeout) before cancelling — never on a fixed `time.Sleep`. Gating
  on the observable event instead of wall-clock scheduling is what
  keeps the Go job green on slow CI runners; the joined `done`
  channel also gives the happens-before that lets the assertions read
  the captured `stdout`/`stderr` without racing the writer.
- A `fastBackoff` schedule (five 1 ms slots) collapses the
  production 1/2/5/10/30 s schedule so the suite runs in
  milliseconds.
- A `seedWatchCreds` helper writes a token + config to a
  `t.TempDir`-backed XDG home, mirroring the one-shot status
  tests' file-store discipline.

Body-shaping tests (parser, formatter, summariser, URL builder)
drive the pure helpers directly with table-driven cases; only the
end-to-end reconnect / 401 / 403 / Ctrl-C tests need the
`fakeFeed` server.

## Generated client (`internal/api/`)

`internal/api/client.gen.go` is produced by
[oapi-codegen v2.5](https://github.com/oapi-codegen/oapi-codegen)
from `cli/api/openapi.json` — a committed snapshot of the
backplane's OpenAPI document. v2.5 is the last v2.x release that
supports Go 1.22. The CLI module itself requires the Go version in
`cli/go.mod` (read it with `go mod edit -json cli/go.mod`). It is
raised when a Go release fixes a standard-library security problem.
The generator itself runs
on a newer Go toolchain (downloaded automatically by `go install`
when the host has Go 1.21+) so this is a build-time vs.
runtime split.

### Snapshot pipeline

The backplane is FastAPI; FastAPI emits OpenAPI 3.1 at runtime via
`/openapi.json`. oapi-codegen v2 doesn't yet support OpenAPI 3.1
(upstream issue 373) so the snapshot pipeline runs a 3.1 → 3.0
downgrade on the way out:

1. `make snapshot-openapi` shells `uv run python ../cli/api/snapshot-openapi.py`
   from `../backend/`.
2. The script imports `meho_backplane.main.app`, calls
   `app.openapi()` to get the 3.1 document, then applies two
   transforms:
   * Rewrites `"openapi": "3.1.x"` to `"openapi": "3.0.3"`.
   * Collapses `anyOf: [<schema>, {"type": "null"}]` (FastAPI's
     encoding for `Optional[T]`) to `{<schema>, "nullable": true}`
     (the 3.0 idiom).
3. The result lands at `cli/api/openapi.json`, committed.

Both transforms are lossless for v0.1's spec. If a richer 3.1
construct ever lands on the backplane (the `type: ["string","null"]`
array form, tuples via `prefixItems`, etc.), extend `snapshot-openapi.py`
alongside the change. The `CLI API snapshot freshness` CI job
re-snapshots and diffs against the committed copy (see "Known issues"
below).

### Generation

```bash
make tools          # installs bin/oapi-codegen v2.5.0
make generate       # regenerates internal/api/client.gen.go
```

The generated file is committed. Consumers building from source
don't need `oapi-codegen` installed; only contributors who touch
the API surface re-run `make generate`.

`cli/api/oapi.config.yaml` controls what gets generated:

* `package: api` — the generated file lands in `internal/api/`.
* `output: internal/api/client.gen.go` — single file.
* `generate.models: true` — typed Go structs for every schema.
* `generate.client: true` — both `Client` (per-operation methods
  returning `*http.Response`) and `ClientWithResponses` (per-operation
  methods returning typed `JSON200` / `JSON401` / `JSON422` fields).

### Auth-aware wrapper (`client.go`)

`api.NewAuthedClient(backplaneURL, opts)` wraps the generated
`ClientWithResponses` with:

* **Bearer injection.** A `WithRequestEditorFn` reads the current
  access_token from a `tokenBox` under a mutex on every outbound
  request and stamps `Authorization: Bearer <token>`.
* **Lazy 401-retry refresh.** `AuthedClient.GetHealth(ctx)` calls
  the generated endpoint; on 401, the `tokenBox.refresh(ctx)` path
  runs OIDC discovery against the issuer URL stored at login time,
  builds an `oauth2.Config` with the discovered `token_endpoint`,
  and exchanges the stored `refresh_token` for a fresh
  access/refresh pair. The bearer header swap-out happens atomically
  under the box's mutex; a concurrent invocation sees either the
  old or the new token, never a torn string.
* **Persistence.** On a successful refresh the new token is written
  back to the same `TokenStore` the CLI loaded it from
  (best-effort: a save failure doesn't break the in-flight request).
* **Redirects.** `NewAuthedClient` uses a copy of the given
  `http.Client` (`withSameAddressRedirects` in `redirect.go`). The
  `Authorization` header goes only to the scheme, host and port of
  the first request of a call. When a redirect goes to another
  scheme, host or port (also a sub-domain) and would carry the
  header, the call stops with an error that names both addresses.
  It does not go on without the token: that request would get a 401
  and start a token refresh that cannot help. A redirect to the same
  address keeps the token. A missing port counts as the default port
  of the scheme. The caller's own redirect policy runs after this
  check; without one, up to ten redirects are followed. Requests a
  command builds by hand on `HTTPClient()` follow the same rule.

The refresh path is exercised end to end in `status_test.go`'s
401 scenarios (the no-refresh-token branch surfaces `auth_expired`;
the present-refresh-token branch isn't yet exercised under unit
test because mocking Keycloak's well-known + token-exchange is
heavyweight — that path is covered by the G2.8 integration suite).

## Operation dispatch (`meho operation`, G0.6-T13 #481)

`cli/internal/cmd/operation/` registers the six cobra verbs that
wrap the operation meta-tool surface (`groups`, `search`, `call`,
`preview`, `result-query`, `subops`).
The verbs are operator-side parity for the agent-facing MCP tools
(`list_operation_groups`, `search_operations`, `call_operation`); the
agent and the operator hit the same dispatcher path. The earlier v1
chassis route `POST /api/v1/connectors/{product}/{op_id}` from G0.2-T6
(#245) was deprecated and removed by G0.6-T11 (#412) — two parallel
dispatch surfaces violated [CLAUDE.md](../../CLAUDE.md) postulate 5's
narrow-waist contract.

### Subcommands

- `meho operation groups <connector_id>` — calls
  `GET /api/v1/operations/groups`. Lists the enabled
  `OperationGroupSummary` rows for the connector with `operation_count`
  per group + a `when_to_use` blurb the agent consults to pick a group
  to search within. Unknown `connector_id` returns an empty `groups`
  list (operationally meaningful, never 404).
- `meho operation search <connector_id> <query> [--group K] [--limit N] [--scores]`
  — calls `GET /api/v1/operations/search`. Runs hybrid BM25 + cosine
  RRF over `endpoint_descriptor` rows scoped to the connector
  (optionally narrowed to one `group_key`) and renders the top hits
  with their `safety_level`. `--limit` is clamped by the API at 50.
  `--scores` shows the ranking score; the backplane sends it only to a
  `tenant_admin` (#3668). With `--op-id <op_id>` (no query needed) it
  prints that one operation's call contract instead: parameter
  schema, examples, target rule, result shape and retry rules.
- `meho operation call <connector_id> <op_id> --target <slug> [--params ...] [--work-ref <ticket>] [--preview-hash <hash>] [--async]`
  — calls `POST /api/v1/operations/call`. Invokes the G0.6 dispatcher
  end-to-end (parameter validation, policy gate, audit, JSONFlux,
  broadcast). The dispatcher always returns a structured
  `OperationResult` envelope; HTTP 200 carries both `status="ok"` and
  `status="error"` outcomes. The verb exits 1 on a non-ok envelope so
  shell pipelines see the gate-failed signal. `--preview-hash` threads
  the destructive-tier binding (#3197) into
  `CallOperationBody.preview_hash` (see below). `--async` sends
  `async: true`: the server answers HTTP 202 and a run id, and the verb
  prints the run id and the `run-status` command at once (`--json` prints
  the 202 answer as it is). Without the flag nothing changes.
- `meho operation run-status <run_id> [--wait] [--json]` — calls
  `GET /api/v1/operations/runs/{run_id}`, the read side of `call --async`.
  Prints the state while the run waits or runs, the stored result when it
  ended (same render and exit code as `call`; the run state `succeeded`
  only says a result was stored, the stored `status` decides), and the
  reason for a `failed`, `cancelled` or `uncertain` run (exit 1). An
  unknown run id is an error. `--wait` checks every few seconds
  (`wait_seconds=20` per short request) until the run ends.
- `meho operation preview <connector_id> <op_id> [--target <slug>] [--params ...]`
  — calls `POST /api/v1/operations/preview`, the read-only diagnosis
  sibling of `/call` (#1683) and the CLI twin of the MCP
  `preview_operation` tool. Resolves the SAME op + target + params a
  real call would and returns the literal would-be request
  (`method` / `resolved_path` / `query` / redacted `body`) plus a
  `preview_hash` **instead of dispatching** — nothing is sent and the
  operation does not run, so no audit row is written for it. The HTTP
  request itself is audited like any other request: by default it writes
  one request row (`http.post:/api/v1/operations/preview`); with
  `AUDIT_WRAPPER_ROWS_RETIRED=true` it writes none unless it is refused.
  The summary also prints the plan (`proposed_effect`)
  when the preview has one, or the `plan_note` when it does not (#4028). The `preview_hash` is the binding a
  `safety_level='destructive'` op requires (#3197): the dispatcher
  fail-closes a destructive `call` with `status=denied` /
  `error_code=preview_binding_required` unless it carries a
  `--preview-hash` from a prior preview of the identical
  `(connector_id, op_id, target, params)`. Without this verb the CLI
  had no way to obtain the hash, so the destructive tier was
  MCP-only. Whenever the op resolved, the human output also prints one
  plain line with the risk level and what MEHO would do with this call
  for this caller and target (#3973 / #4923) — for example "Risk level:
  dangerous. This call waits for approval." The level is the level in
  force of the call, from `safety_level`; when the operation is
  registered at another level (`registered_level`, #8077), the line
  names it too ("Risk level: dangerous (registered at caution)."). An
  older backplane sends no `registered_level`; the line then reads the
  level in force from `policy_reason`. The line names no approver:
  an admin may approve the own call and an Operator may not, and the
  preview answer does not say which. `--json` carries
  `safety_level`, `registered_level`, `requires_approval`,
  `policy_verdict` and `policy_reason`. The verb exits 1 on a non-ok
  envelope (`status="error"` for input faults, `status="unavailable"` for
  a typed/composite op with no literal HTTP request to preview).
- `meho operation result-query <handle_id> [--offset N] [--limit N] | [--where ...] [--select ...] [--group-by ...] [--aggregate ...] [--order-by ...] [--query-limit N] | [--path <pointer>]`
  — calls `POST /api/v1/operations/result-query`, the REST twin of the
  MCP `result_query` tool. It reads a stored result back by its handle
  id, in one of three modes (`cli/internal/cmd/operation/resultquery.go`):
  paging a rows handle (`--offset` / `--limit`), one relational query
  over a rows handle (`--where`, `--select`, `--group-by`, `--aggregate`,
  `--order-by`, `--query-limit`; #3366), or a path read (`--path`,
  #4888). `--path` takes an RFC 6901 JSON Pointer and sets `query.path`:
  `""` is the whole document, `/a/0/b` goes one step per `/`. It reads
  one value of a document handle, or a top-level field a rows handle
  left out of its inline summary (`omitted_scalar_count`). An array
  value pages with `--offset` / `--limit`. A text value comes back in
  parts (#4994): `--offset` and `--limit` count characters, and without
  `--limit` a part is as much text as fits the output budget. The CLI
  sends `limit` only when `--limit` was given, so the backplane picks
  the default for what is read. The CLI refuses `--path`
  together with any query flag before the call. The reply carries
  `path`, `value_type` and `value` (raw JSON) next to the paging fields,
  plus `returned_chars` and `total_chars` for a text value; the human
  render is one header line (handle, path, type) and the pretty-printed
  value, the item lines with the window for an array, or, for a text
  part, a header with the character window and the total, a note with
  the `--offset` to continue with when more follows, and the part as
  plain text.
  Paging a document handle without `--path` is a server 422; the CLI
  shows the server's message and adds the `--path` form that works
  (`resultquery_path.go`).
- `meho operation subops <op_id> [--connector <connector_id>]` (#4983)
  — calls `GET /api/v1/operations/governed-subops`. Prints one row per
  child step of a multi-step operation: the op id, the risk level
  (`unknown` when the step has no descriptor), and whether a standing
  grant may cover it, with the reason when not. `--connector` sends
  `connector_id`. When the op has no child steps, the route answers 404
  with `reason: no_governed_subops`; the command prints one plain line
  and exits 0. Any other 404 stays an error. `--json` prints the answer
  as it came (`subops.go`).

### Reserved flags (same shape across every verb)

- `--json` — emit the raw JSON envelope to stdout instead of the human
  render. Useful for piping into `jq` or capturing for diff.
- `--backplane <url>` — override the backplane URL (defaults to the URL
  recorded by `meho login`).
- `--params '<json>'` / `--params @<file>` (call + preview) — operation
  params. Inline JSON object or `@`-prefixed file path. The empty case
  (`--params` omitted) sends no `params` key on the wire — typed
  handlers that don't read params see an empty mapping at the
  validation layer.
- `--preview-hash <hash>` (call only) — the destructive-tier binding
  (#3197) from a prior `meho operation preview` of the identical
  `(connector_id, op_id, target, params)`. Threaded into
  `api.CallOperationBody.PreviewHash`; left nil when unset so a bare
  call is byte-identical to the pre-#3197 wire shape. Ignored by the
  dispatcher for every non-destructive op.
- Reduced set-shaped call results retain their envelope-level `handle` in both
  render modes. The human renderer labels it `result handle`; its
  `handle_id` is the UUID accepted by `meho operation result-query`. This is
  distinct from any `flight_recorder_trace_handle` in `extras`.
- `--work-ref <ticket>` (call only) — an external change-ticket reference for
  this dispatch, for example `gh:evoila/meho#13` or `CHG0012345`. The CLI
  refuses an empty or blank value, or one with a line break, before it sends the request,
  with the same check as the global flag. It puts a good value into
  `CallOperationBody.WorkRef`, so the dispatch's approval and audit rows keep
  their change-ticket link.

### HTTP shape

All three verbs route through `api.NewAuthedClient(...)` and call the
generated typed client directly (G0.12-T2 #1260 — Initiative #1118
CLI hygiene migration). Per-verb request helpers (`getGroups`,
`getSearch`, `postCall`) build the typed params/body structs
(`api.GetGroupsApiV1OperationsGroupsGetParams`,
`api.GetSearchApiV1OperationsSearchGetParams`,
`api.CallOperationBody`), invoke the `*WithResponse` methods on the
embedded `*api.ClientWithResponses`, run a one-shot 401-refresh dance
on the `*api.AuthedClient.Refresh` hook (mirroring
`AuthedClient.GetHealth`), and parse the 200 body into the
hand-written response struct. Non-2xx outcomes wrap as the local
`*apiResponseError` sentinel that `renderRequestError` extracts
(`errors.As`) to pick the right `output.RenderError` category
(401→`auth_expired`, other non-2xx→`unexpected_response`, transport
failures→`unreachable`).

Response models stay hand-typed (`GroupSummary` + `GroupsResponse`,
`SearchHit` + `SearchResponse`, `CallResult`) because the FastAPI
surface types these routes' responses as `dict[str, Any]`; the
generator therefore emits the response as
`*map[string]interface{}`, which doesn't expose the typed
`OperationGroupSummary` / `OperationSearchHit` / `OperationResult`
shapes the renderer needs. Promoting the FastAPI return to a typed
model so the generator picks it up is a separate backend Task
explicitly out of scope for the consumer-side Initiative #1118.

For `call`, the `target` field uses the bare-string oneOf shape
via `api.CallOperationBody_Target.FromCallOperationBodyTarget0`
(G0.13-T2 #1132 — the forward-preferred form that round-trips
through the `query_topology` / `query_audit` read surfaces). The
CLI never emits the dict shape — the `fqdn` override is an MCP-
handler use case, not an operator-CLI use case. When `--target` is
omitted, `body.Target = nil` so the wire emits `"target": null`,
which the dispatcher accepts for typed handlers that resolve their
own context.

The package-local `operationsAPI` interface in `operation.go`
defines the minimal slice of `api.ClientWithResponsesInterface` the
three verbs consume (three `*WithResponse` methods + `Refresh`) so
`client_test.go` can substitute a tiny `fakeOperationsClient`
without reaching for the full ~140-method generated interface.
`*api.AuthedClient` satisfies the seam directly: it embeds
`*ClientWithResponses` (which provides the three `*WithResponse`
calls) and defines `Refresh` of its own. The test fake records the
typed params/body each verb passes and pops canned responses from
per-verb queues to drive the 401-dance and error-classification
scenarios.

### Exit codes

- `0` — verb ran cleanly; for `call`, `status == "ok"`.
- `1` — `call` only: dispatcher returned `status == "error"`,
  `status == "denied"`, `status == "rate_limited"` or
  `status == "not_found"` (connector raised, schema validation
  rejected, policy denied, the caller is over its rate or concurrency
  limit, or the connector confirmed the object does not exist). The
  envelope is printed first; a `rate_limited` one shows
  `extras.retry_after_seconds`; a `not_found` one adds a
  `not found: <id>` line from `extras.resource_ids` (#4986). When the
  backplane committed an audit row, the text output ends with
  `audit receipt: <id>` on every status, not only on `ok` (#4833) —
  a failed call's row is the one that says why it failed; read it
  with `meho audit show <id>`. A null `audit_id` prints no line. A
  parked call (`awaiting_approval`, exit 0) shows the receipt too, after
  the parked hint: a multi-step operation that stops for approval
  already has its own audit row.
  Surfaced via the `errOpError` sentinel.
- `2` — `auth_expired` (no stored credentials, or refresh failed).
- `3` — `unreachable` (network / transport failure).
- `4` — `unexpected_response` (parse error, malformed JSON, or an
  `OperationResult.status` this CLI does not know — the message names
  a likely CLI/backplane version gap, see
  [Version check](#version-check-login-and-status)).

### MCP parity

The same handlers also back the MCP tools registered in
[backend/src/meho_backplane/mcp/tools/operations.py](../../backend/src/meho_backplane/mcp/tools/operations.py)
(`list_operation_groups`, `search_operations`, `call_operation`,
`preview_operation`). Agents call the MCP tools; operators call the CLI
verbs; both hit the same backend functions in
[backend/src/meho_backplane/operations/meta_tools.py](../../backend/src/meho_backplane/operations/meta_tools.py).
The CLI `operation preview` verb + `call --preview-hash` flag (#3293)
give operators the same destructive-tier preview/dispatch pair the MCP
`preview_operation` + `call_operation(preview_hash)` tools give agents.

A vendor verb can run the same two steps itself. The shared
`cli/internal/dispatch` core has `Connector.Preview` (posts to
`/api/v1/operations/preview`) and `Connector.CallWithPreviewHash` (a
`Call` that also sends `preview_hash`). The Keycloak delete verbs (#3944,
`meho keycloak user|group|client delete`; #3886, `meho keycloak realm
delete`) use them: without
`--preview-hash` the verb only previews and prints the hash (nothing is
deleted, nothing waits for approval); run again with `--preview-hash <hash>`
and the request waits for approval.

`Connector.PreviewAndCall` does both steps in one run: it previews, then
sends the call with the hash. If the preview is not `status=ok` with a
hash, it sends no call and returns the preview, and
`Connector.RenderPreviewFailure` prints why (exit 1).
`meho harbor robot delete` and `meho bind9 record remove` use it (#4014),
so each run ends in `awaiting_approval`. The escape-hatch verbs
`meho harbor operation call` and `meho vmware operation call` take a
`--preview-hash` flag with the same meaning as on `meho operation call`.
The fourth route `GET /api/v1/operations/{descriptor_id}` (tenant-
admin diagnostic for `llm_instructions` inspection) is deferred — the
G0.6-T13 DoD was "three CLI verbs", not four.

## Targets registry (`meho targets`, G0.3-T5 #256)

`cli/internal/cmd/targets/` registers the operator-facing verbs that
wrap the targets registry routes from G0.3-T3 (#254), the G0.3-T1.5
(#477) probe-persistence remediation, and the G9.1-T6 (#454) discover
verb. The verbs are the operator-side surface for the per-tenant
`targets` table — a fingerprinted catalog of vendor systems the
operator manages (vCenter hosts, Vault instances, k8s clusters, …)
that the G0.6 dispatcher resolves at `call` time. Registration and
updates flow through `meho targets import` (POST for new rows, PATCH
under `--update`) for bulk reconciliation, or through `meho targets
add` (Task #2862) for a single target without authoring a YAML file —
the earlier blanket deferral of a standalone `create` verb (#1574 /
#1559) is lifted for the single-target create case only. `meho targets
update` (Task #3854) changes one target through `PATCH
/api/v1/targets/{name}`, and `meho targets delete` (Task #3943)
removes one through `DELETE /api/v1/targets/{name}`.

### Subcommands

- `meho targets add <name> --product P --host H [optional flags]`
  (alias `create`) — calls `POST /api/v1/targets` to register one
  target, the single-target counterpart to `import`. `--product` and
  `--host` are required; `<name>` is the positional canonical name.
  The optional flags mirror the `TargetCreate` fields one-for-one
  (`--alias` repeatable, `--version`, `--port`, `--fqdn`,
  `--secret-ref`, `--auth-model`, `--verify-tls`, `--tls-ca-pin`,
  `--tls-server-name`, `--vpn-required`, `--preferred-impl`, `--note`)
  and are sent only when set, so the server's defaults apply to the rest — notably an
  omitted `--secret-ref` derives the per-tenant default credential path
  (#1723) rather than persisting "no credential". `--no-secret-ref`
  (Task #3854; cannot be combined with `--secret-ref`) sends an
  explicit `"secret_ref": null`, so the target is stored with no
  credential and dispatch takes the auth-optional path — the way to
  register a product that needs no login. `--extra key=value`
  (repeatable) seeds the `extras` map with string values, for example
  `--extra scheme=http` for a plain-HTTP Prometheus.
  `--secret-field <connector_field>=<source_field>` (repeatable) maps a
  field the connector reads to another key name in the secret; only the
  field names are stored. `tenant_id` is never
  sent; the backplane binds it from the operator's JWT. All validation
  stays server-side: an unknown product, an out-of-tenant `secret_ref`,
  or an SSRF-guarded host come back as a 422 whose body the CLI prints
  verbatim. On 201 the created row renders in the same shape as
  `describe` (`--json` for the raw `Target`). The verb reuses
  `import.go`'s `doAuthedRequest` POST plumbing, so a static-bearer
  escape hatch is deliberately **not** offered — auth stays interactive
  `meho login` only.
- `meho targets update <name, alias or id> [field flags] [--clear F]`
  (Task #3854) — calls `PATCH /api/v1/targets/{name}` (`TargetUpdate`)
  for one target. The field flags have the same names as `add`'s and
  are sent only when set, so every other column keeps its value.
  For example, `--vpn-required=false` clears the VPN flag, and an
  update without `--vpn-required` leaves it as it is (#5075).
  `--set-extra key=value`, `--set-extra-json key=<json>` and
  `--unset-extra key` (repeatable) change single keys of `extras` and
  keep the others: the CLI sends `extras_changes`, which the backplane
  merges when the change runs. They cannot be mixed with `--extra`.
  `--alias` replaces the whole alias list and `--extra key=value`
  replaces the whole `extras` map, matching the server's PATCH
  semantics. `--secret-field <connector_field>=<source_field>` adds or
  replaces one entry of the secret field map and keeps the others;
  `<connector_field>=` removes one entry. `--clear <field>` (repeatable) sends an explicit JSON null
  for a nullable column: `secret-ref`, `version`, `port`, `fqdn`,
  `tls-ca-pin`, `tls-server-name`, `preferred-impl`, `note`, and
  `secret-field` (removes the whole secret field map). The two
  collection columns are NOT NULL, so `--clear alias` sends
  `"aliases": []` and `--clear extra` sends `"extras": {}` instead of
  null; that is how an operator removes every alias or every extra.
  Three checks run before any request: at least one field must be
  given, `--clear` must name a field from that list, and one field
  cannot be both set and cleared (all exit 4). Server errors use the shared
  `renderHTTPStatus` ladder (404 near-misses, 409 ambiguous alias, 422
  body verbatim). Same `doAuthedRequest` plumbing as `add`.
- `meho targets delete <name-or-alias> [--force] [--confirm]`
  (Task #3943) — calls `DELETE /api/v1/targets/{name}` (`tenant_admin`).
  The server soft-deletes: it sets `deleted_at`, so the row stays and
  audit rows still point at it, but no read path or call finds it any
  more. The system itself and its Vault secret are not touched. Without
  `--confirm` the verb asks y/N on stdin first; closed stdin counts as
  no, and a decline exits 0 without a request (`--json` prints
  `{"name", "status": "declined", "force"}`). With `--json` the question
  goes to the terminal, not to stdout or stderr, so both streams hold
  only JSON; when a program pipes the answer in, no question is printed.
  When topology nodes
  (`graph_node` rows) still point at the target, the server answers 409
  `target_has_references` with the count; the CLI turns it into a plain
  message ("This target is linked from 3 topology nodes. The nodes
  stay, but they will point at a deleted target. Run again with --force
  to delete it anyway.", exit 4). `--force` sends `?force=true`; the
  nodes stay and keep the deleted target's id. Any other 409
  (ambiguous alias) and 404 near-misses go through the shared
  `renderHTTPStatus` ladder. Same `doAuthedRequest` plumbing as `add`.
- `meho targets list [--product P] [--limit N] [--cursor C]` — calls
  `GET /api/v1/targets`. Renders the operator's tenant-scoped targets
  as a `NAME / ALIASES / PRODUCT / HOST` table. Results are keyset-
  paginated by name; `--cursor <last-name-seen>` walks pages. `--limit`
  is capped at 500 by the API; the CLI fails fast at the boundary so
  operators see the constraint without a 422 round-trip.
- `meho targets describe <name, alias or id>` — calls
  `GET /api/v1/targets/{name}`. Renders the full `Target` read shape
  as a stable key-value summary including the post-#477 fields
  `fingerprint` (cached `FingerprintResult` from the last successful
  probe) and `preferred_impl_id` (operator override for the G0.6
  resolver's tie-break ladder). The server finds the target by name,
  alias or id (see [`targets.md`](targets.md)); a 404 surfaces the resolver's near-miss list
  so operators can correct a typo in one shot.
- `meho targets probe <name, alias or id>` — calls
  `POST /api/v1/targets/{name}/probe`. Backend invokes the registered
  `Connector.fingerprint(target)`, persists the `FingerprintResult` to
  `targets.fingerprint` (so the G0.6 resolver reads it without
  re-probing), and returns the envelope. On 501 (no connector
  registered for the target's product yet) the CLI appends a pointer
  to Goal G3 (per-product connectors) so operators know where the
  work tracks; the DB row is **not** touched and any previously-
  cached fingerprint survives. A connector that raises propagates as
  a 500 and stores nothing; with the switch `TARGETS_PROBE_REASON` on,
  an error of the target is a 200 with a stored "not reachable" result
  and its reason instead. An error of MEHO's own secret read is a 500
  in both states; per the #477 accepted
  trade-off the CLI surfaces the underlying detail rather than masking
  it as a graceful failure.
- `meho targets outside-folder [--tenant <id>]` — calls
  `GET /api/v1/targets/checks/outside-tenant-folder` and lists the targets whose
  secret path is outside the tenant's folder (tenant admin; a platform admin
  sees every tenant). For one member tenant: `meho tenants use <name>`, then
  `--tenant <its id>`. See `connectors-vault-tenant-scope.md`.
- `meho targets discover <product> [--seed-target <name>]` — calls
  `GET /api/v1/targets/discover` (G9.1-T6 #454, the verb #256
  explicitly deferred here). Iterates every connector registered for
  `<product>`, calling each connector's `list_candidates` hook, and
  renders the merged candidate `NAME / HOST / PORT / CONFIDENCE`
  table plus a `SKIPPED / REASON` table for connectors that
  contributed nothing. Read-only — it never creates `targets` rows;
  the operator reviews and runs `meho targets import`
  (one-shot auto-registration is not yet available). `--seed-target` scopes discovery
  to one already-registered target's reach; it is resolved
  tenant-scoped server-side, so a cross-tenant seed name 404s like a
  typo. `--import-yaml` prints the candidates as a file for
  `meho targets import` instead of the tables (skipped connectors go to
  stderr). Documented in depth under "Topology verbs" (the verb is part
  of G9.1-T6 and shares that initiative's contract).

### Reserved flags (same shape across the verbs)

- `--json` — emit the raw JSON envelope to stdout instead of the human
  render. Stable schemas: `add` → full `Target` (the created row);
  `list` → `[]TargetSummary`; `describe` →
  full `Target` (including `fingerprint` + `preferred_impl_id`);
  `probe` → `FingerprintResult`; `discover` →
  `DiscoverResult` (`discovered` + `skipped`).
- `--backplane <url>` — override the backplane URL (defaults to the
  URL recorded by `meho login`).

### HTTP shape + error envelopes

`list` / `describe` / `probe` / `discover` route through the
generated `api.ClientWithResponses` typed client (G0.12-T14 #1272),
wrapped by `api.AuthedClient` for the bearer + one-shot
401-refresh-retry. Each verb's runner reads the typed response
envelope's `JSON200`/`StatusCode()`/`Body` fields directly — no
hand-written `json.Unmarshal` step — so consumer-side struct drift
(the G0.12 root cause documented on Initiative #1118) can't recur.
The targets-specific error-classification ladder lives in
`renderHTTPStatus` (in `targets.go`): 404 carries the resolver's
structured `{"error": "no_target", "query": "...", "matches": [...]}`
envelope, 409 carries `ambiguous_target` with colliding names, and
501 carries the "no connector registered" detail.

`import` and `add` keep the untyped HTTP plumbing
(`doAuthedRequest` / `httpDoer` / local `httpError`) in `import.go`.
`import` needs it because the YAML-to-API mapping emits a sparse
`map[string]any` body to preserve the partial-PATCH + extras-spill
semantics — see the comment block on `httpDoer` for the rationale.
`add` reuses the same `doAuthedRequest` POST path and builds its body
as a `map[string]any` holding only the flags the operator set, so an
unset optional is omitted rather than sent as JSON null (load-bearing
for `secret_ref`, whose omitted-vs-null distinction the server keys on
via `model_fields_set`). Both route non-2xx responses through the
shared `renderHTTPStatus` ladder, so a 422 body reaches the operator
verbatim.

### Exit codes

- `0` — verb ran cleanly. `list` exits 0 on an empty tenant
  (operationally meaningful, never 404).
- `2` — `auth_expired` (no stored credentials, refresh exhausted, or
  401 after the one-shot retry).
- `3` — `unreachable` (network / transport failure before the
  backplane responded).
- `4` — `unexpected_response` (404 not-found, 409 ambiguous, 501
  no-connector, 500 connector exception, malformed JSON, etc.).
- `5` — `insufficient_role` (403 RBAC denial; backend's detail string
  names the required role).

### Out of scope (v0.2)

- Bulk delete. `meho targets delete` (Task #3943) removes one target
  per call; bulk reconciliation of updates stays with
  `meho targets import --update`.
- Auto-completion of target names. Operators type names; tab-completion
  would need a separate `cobra-complete`-style design pass.
- Client-side caching. Every CLI invocation hits the API fresh — the
  source of truth is the backplane, not a stale local copy.

## Vault alias verbs (`meho vault`, G3.3-T6 #550)

`cli/internal/cmd/vault/` registers the operator-facing alias verb
tree for the `vault-1.x` typed connector (Initiative #366). It is the
same pattern as the `vmware` tree (G3.1-T7 #511): a thin cobra layer
that pre-bakes one `connector_id` so operators don't type it on every
dispatch. Every verb POSTs to `POST /api/v1/operations/call` — the
same G0.6 dispatcher route the agent surface uses — so auth, policy,
audit, JSONFlux, and broadcast all run identically whether an agent
calls `call_operation` or an operator runs `meho vault …`. Per
[CLAUDE.md](../../CLAUDE.md) postulate 5 these alias verbs are
operator-only ergonomics and are **not** mirrored on the MCP surface.

`ConnectorID = "vault-1.x"` is the dispatcher's natural-key encoding
of `(product="vault", version="1.x", impl_id="vault")`, pinned by the
backend connector-id-parse contract test. A future re-versioning is a
single-line edit.

### Subcommands

- `meho vault kv read|list|put|versions|delete <mount> <path>` —
  the KV-v2 group (`vault.kv.*`, ops registered by G3.3-T1 #545). The
  `<mount> <path>` positional pair maps to `params.mount` /
  `params.path`; the CLI always sends `mount` explicitly so the
  operator's choice is authoritative (no client-side default that
  could drift from the handler's `"secret"`). `put` takes
  `--data '<json>'|@<file>` and an optional `--cas N`
  (check-and-set; only sent when explicitly passed). `delete` takes
  `--versions 3,4,5` (parsed client-side to `[]int` so a bad value is
  an argv error, not a backend schema-rejection round-trip). `read`
  returns the key names and the version of the secret. Every value is
  hidden as `[REDACTED:secret_value]`: MEHO shows a secret value only
  in the web console
  ([redaction.md](redaction.md#secret-named-fields-in-every-answer-reveal_secret-for-people-and-service-principals)).
- `meho vault sys health|seal-status|mounts-list|auth-list` — read-
  only diagnostics (`vault.sys.*`, G3.3-T2 #546). No args, no params.
- `meho vault auth userpass-list|userpass-read <user>|approle-list|approle-read <role>`
  — read-only identity browse (`vault.auth.*`, G3.3-T3 #547). The
  `read` verbs map their single positional to the op's schema key
  (`username` for userpass, `role_name` for approle).

### Reserved flags (same shape across every verb)

- `--target <slug>` — the Vault target the dispatcher resolves
  server-side (sent as `{"name": "<slug>"}`; absent → `null` on the
  wire).
- `--json` — emit the raw `OperationResult` envelope instead of the
  human render.
- `--backplane <url>` — override the backplane URL (defaults to the
  URL recorded by `meho login`).

### Output discipline

Vault payloads (secret data, metadata, version maps, mount maps) are
nested JSON the operator reads as a tree, so every verb uses the
generic indented-JSON renderer rather than a per-shape table — a
per-op table buys little over the dump while risking contract-drift
panics. Set-shaped responses (`vault kv list`,
`vault auth userpass-list`, …) arrive **already reduced** to the
JSONFlux summary and sample by the dispatcher, plus a top-level
`handle`. The shared `dispatch.Render` keeps it for every vendor verb:
the human render ends with `result handle: <handle_id>` and the
`meho operation result-query <handle_id>` command, and `--json` prints
the whole envelope, including `handle`, `audit_id` and `delivery`
(#4659). When `delivery` is `partial` or `unavailable`, the human
render also says the operation already ran and must not be run again.
Operators read the full result with `meho operation result-query`.

### HTTP shape + exit codes

Identical to the `meho operation` surface (the verbs are pre-scoped
wrappers over the same route): the shared `cli/internal/dispatch`
package owns the authed transport (lazy `*api.AuthedClient` over the
generated typed `*WithResponse` helpers) including the one-shot
401-refresh-retry; `CallResult` / `CallRequestBody` are exported
from the dispatch package and aliased verbatim in each vendor's
`dispatch.go` so the per-verb pretty-printers continue referencing the
unqualified names. After G0.12-T16 #1274 the 15 vendor dirs (`vault`,
`vmware`, `harbor`, `nsx`, `hetzner-robot`, `holodeck`, `pfsense`,
`gcloud`, `bind9`, `k8s`, `sddc-manager`, `vcf-automation`, `vcf-fleet`,
`vcf-logs`, `vcf-operations`) share **one** transport implementation
instead of byte-near-identical `doAuthedRequest` / `sendRequest` /
`httpError` trios. Exit codes: `0` status=ok, `1`
status=error/denied/rate_limited/not_found (via the `errOpError` sentinel re-exported from
`dispatch.ErrOpError`), `2` auth_expired, `3` unreachable,
`4` unexpected_response.

The failure render is shared too: every vendor package's
`printErrorTrailer` delegates to `dispatch.WriteErrorTrailer`, which
prints the connector error, the `extras` blob, then
`audit receipt: <id>` when the envelope carried an `audit_id` (#4833).
`dispatch.CallResult` keeps `audit_id` for that, so a vendor verb's
`--json` output carries the key as well (null when the backplane
committed no row). The vendor `CallResult` still drops `handle` and
`delivery`; restoring those is #4659.

### Typed op_id repoint contract (typed connectors, #2942)

Typed connectors (nsx, sddc-manager, vcf-automation, vcf-fleet,
vcf-operations, …) resolve only their dotted typed op_ids on a
zero-catalog boot — a vendor verb left dispatching a legacy ingested
`METHOD:/path` op_id after its backend read went typed is a dead end
for operators even though the agent/backend path works (#2355 did the
initial 19-verb sweep; #2942 closed the residual gap and added the
recurrence guard). The contract for every future typed read op:

1. **Repoint the CLI verb** that covers the read to the dotted typed
   op_id (dispatch call + printer constant), aligning params to the
   typed op's `parameter_schema`.
2. **Pin it** in the connector's
   `cli/internal/cmd/<vendor>/typed_opid_dispatch_test.go`:
   - `typedDispatchCases` — every verb whose backend read is typed,
     asserted to put the dotted op_id on the wire;
   - `ingestedDispatchCases` — every verb that legitimately stays on
     an ingested op_id (no typed counterpart), with the reason in a
     comment;
   - `typedOpCLICoverage` — classifies **every** backend typed op_id
     (CLI verb or agent-surface-only).
3. The guard's `TestBackendTypedOpsAreClassified` reconciles
   `typedOpCLICoverage` against the backend registry
   (`backend/src/meho_backplane/connectors/<name>/`, parsed by
   `cli/internal/typedops`), so a typed op shipped without a CLI
   repoint decision **fails CI** instead of silently stranding the
   verb.

## Topology verbs (`meho topology`, G9.1-T6 #454 + G9.2-T6 #599)

`cli/internal/cmd/topology/` registers eleven operator-facing topology
verbs that wrap the topology REST surface. One more topology
verb, `meho targets discover`, lives under the `meho targets`
parent (`cli/internal/cmd/targets/discover.go`) because the backend
registers `GET /api/v1/targets/discover` on the targets router, under
the canonical `/api/v1/targets` prefix.

### Subcommands (G9.1 read/traversal — #454)

- `meho topology refresh <target>` — `POST
  /api/v1/topology/refresh/<target>`. Rediscovers one target's
  topology and reconciles it into the graph; renders the per-target
  `nodes: +A -R ~U` / `edges: +A -R ~U` count summary. The backend
  resolves `<target>` tenant-scoped, so a cross-tenant target 404s
  identically to a typo (cross-tenant refresh is impossible by
  construction).
- `meho topology dependents <name|alias> [--depth N] [--kind K]
  [--node-kind K] [--include-stale=false]` —
  `GET /api/v1/topology/dependents/<name>`.
  Reverse closure ("what depends on me" — the blast-radius verb
  consumer-needs.md L258 specifies, run *before* a destructive op).
  Renders a depth-ordered `DEPTH / KIND / NAME / VIA / PARENT` table
  (#2538: PARENT is the node this row hangs off, resolved to its name
  from the closure itself; `--json` carries the raw `parent_node_id`
  / `via_edge_id` fields); the anchor is row 0 (empty VIA/PARENT) so
  an operator distinguishes "exists, no dependents" (one row) from
  "not in this tenant" (zero rows). `--include-stale=false` restricts
  the walk to live rows (default keeps soft-deleted rows reachable,
  last-refresh-wins).
- `meho topology dependencies <name|alias> [--depth N] [--kind K]
  [--node-kind K] [--include-stale=false]` —
  `GET /api/v1/topology/dependencies/<name>`.
  Forward closure ("what I depend on") — the mirror of `dependents`,
  same table shape and contract, opposite walk direction.
- `meho topology path <from> <to> [--max-hops N] [--from-kind K]
  [--to-kind K] [--include-stale=false]` —
  `GET /api/v1/topology/path?from=A&to=B`. Shortest
  unweighted path rendered as a `kind/name -> … (N hops)` chain, or
  the no-path line when unreachable / an endpoint is missing /
  cross-tenant (all the same `null` answer, exit 0, never an error).

### Subcommands (G9.2 curated-edge write + listing — #599)

- `meho topology annotate <from> <kind> <to> [--note "..."]
  [--evidence-url URL] [--from-kind K] [--to-kind K]` — `POST
  /api/v1/topology/edges`. Asserts a curated cross-system edge.
  Idempotent (server-side upsert). `--help` inlines the closed
  10-kind vocabulary table (§12 of Initiative #364) so operators
  discover valid `<kind>` values without leaving the CLI.
  `--evidence-url` is kebab-case on the CLI but maps to the wire
  field `evidence_url` (snake_case per `_AnnotateEdgeRequest`).
  Requires `tenant_admin`; a 403 renders the backend's role hint
  with exit class `insufficient_role`.
- `meho topology unannotate <edge-id> | <from> <kind> <to>
  [--from-kind K] [--to-kind K]` — `DELETE
  /api/v1/topology/edges/<edge_id>`. The tuple form is **client-
  side**: a `GET /api/v1/topology/edges?from=&kind=&to=&source=
  curated` resolves the unique curated edge, then `DELETE` removes
  it by id. T5's DELETE is id-only (no tuple-form route), so the
  resolution must happen here. The route's typed 409 (auto-row
  deletion refused; §3 of Initiative #364) is rendered with the
  server's `detail.message` verbatim — the annotate-over-auto
  remediation guidance, not a raw HTTP dump. Requires `tenant_admin`.
- `meho topology list-edges [--kind K] [--source curated|auto]
  [--from N] [--to N] [--conflicts] [--limit N] [--offset N]` —
  `GET /api/v1/topology/edges`. Flat filterable listing of the
  tenant's edges. `--source` maps directly to the `graph_edge.source`
  column literal; `--conflicts` surfaces the §6 conflict-detector
  recoverability listing only. Default output is an aligned
  `KIND / SOURCE / FROM / TO / LAST_SEEN` table; `--json` emits the
  raw `[]Edge` envelope so consumers can pipe ids into the
  `unannotate <edge-id>` form. Role: `operator`.

### Subcommands (graph history and bulk edges)

- `meho topology timeline` — `GET /api/v1/topology/timeline`. The
  tenant's timeline of graph changes.
- `meho topology diff <ts1> <ts2>` — `GET /api/v1/topology/diff`. The
  graph changes between two timestamps.
- `meho topology history <node-name|alias>` —
  `GET /api/v1/topology/history/<name>`. The history of one node.
- `meho topology bulk-import <file>` — `POST
  /api/v1/topology/edges/bulk`. Annotates a list of curated edges from
  one file in a single transaction.

Run `meho topology <verb> --help` for their flags.

### Flag → query-param mapping

The route exposes `kind` (anchor `(tenant_id, kind, name)` pin) and
`kind_filter` (walk-edge filter) as two distinct params. Per the #454
spec `--kind <edge_kind>` is the **edge** filter, so `--kind` maps to
`kind_filter`; the separate `--node-kind` flag maps to `kind` and is
the remedy the 409 `ambiguous_node` render points at ("re-run with
--node-kind …"). `path` maps `--from-kind`/`--to-kind` →
`from_kind`/`to_kind` and `--max-hops` → `max_hops`. `--depth`
(1..64) and `--max-hops` (1..32) mirror the API's `Query(le=…)`
ceilings and fail fast client-side (no 422 round-trip), the same
discipline `meho targets list --limit` applies.

### Reserved flags (every verb)

- `--json` — emit the raw envelope to stdout instead of the human
  render. Stable schemas (all are now the generated typed shapes
  per G0.12-T15 #1273): `refresh` → `api.RefreshResult`;
  `dependents`/`dependencies` → `[]api.TopologyNode`; `path` →
  `api.TopologyPath` or literal `null` (the unreachable answer,
  emitted verbatim so jq consumers see one contract); `annotate` →
  `api.TopologyEdge` (the 201 response shape); `unannotate` →
  `{"deleted": "<edge_id>"}` on success; `list-edges` →
  `[]api.TopologyEdge`.
- `--backplane <url>` — override the backplane URL (defaults to the
  URL `meho login` recorded).

### HTTP shape + exit codes

G0.12-T15 #1273 migrated the verb tree off the hand-rolled
`doAuthedRequest` + duplicated-struct pattern to the generated
`api.ClientWithResponses` typed surface. Every verb's request helper
now goes through the package-local `newAuthedClient` (which installs
the 1 MiB transport-layer response-body cap via a `capRoundTripper`
HTTP-client wrapper — the T12 #1270 inline-cap pattern, kept local
to this verb tree until the cap settles into
`api.AuthedClientOptions`) and the generic `retryOn401[R]` helper
(one-shot bearer refresh on 401, transparent to the caller). The
response is the generated `*WithResponse` envelope; the verb branches
on `resp.StatusCode()`, forwards 4xx/5xx bodies to
`renderHTTPStatus`, and consumes `resp.JSON200` / `resp.JSON201`
directly.

`renderHTTPStatus` carries the topology-specific 409
`ambiguous_node` classifier (names the colliding kinds + the
`--node-kind` remedy) and reuses the resolver's structured 404
near-miss formatter for `refresh`. The 409 auto-row-deletion 409 on
`unannotate` is intercepted by `renderUnannotateDeleteError` so the
operator sees the server's `detail.message` verbatim (the
annotate-over-auto remediation guidance) rather than a raw HTTP
dump.

Exit codes: `0` ok (including empty closure / no drift / no path —
all operationally meaningful, never 404), `2` auth_expired, `3`
unreachable, `4` unexpected_response (404 / 409 / malformed body /
cap-fired transport), `5` insufficient_role (403; backend names the
required role).

## Server-driven discovery (`internal/discovery/`)

Goal #11 §5 mandates server-driven `--help`: adding an operation to
the backplane shouldn't require a new CLI binary release. v0.1
ships the scaffold; v0.2+ populates it.

### Pipeline

1. `cmd.newRootCmd` registers built-in subcommands (`version`,
   `login`, `status`) first, then calls
   `registerDynamicSubcommands(root)`.
2. The function loads `auth.LoadConfig` to discover the operator's
   preferred backplane URL. Missing config → no fetch.
3. `discovery.Fetch(ctx, http.DefaultClient, backplaneURL)` GETs
   `/api/v1/commands` under a 5-second timeout cap.
4. Every failure mode — transport error, non-2xx response — yields
   an empty manifest, **not** an error. Operators offline, behind a
   broken VPN, or against a v0.1 backplane (which returns 404 for
   `/api/v1/commands`) all see "no dynamic commands" silently.
5. On a 2xx response with a decodable body,
   `discovery.Register(root, manifest)` grafts each manifest entry
   onto the cobra tree as a dynamic subcommand. Each leaf
   subcommand's `RunE` is a v0.1 placeholder that prints
   "operation not yet implemented locally; upgrade the meho CLI"
   — the v0.1 backplane never populates the manifest, so this only
   fires for forward-rolled scenarios.

### Manifest shape

```json
{
  "commands": [
    {
      "name": "k8s",
      "short": "Kubernetes operations",
      "subcommands": [
        { "name": "list", "short": "List managed clusters" }
      ]
    }
  ]
}
```

Field names are stable across CLI releases. v0.2 adds `usage`,
`flags`, and `args` descriptors so dynamic commands can replay
the operator's intent server-side; v0.1 CLIs running against v0.2
backplanes ignore the new fields gracefully (`encoding/json`'s
default unknown-key behaviour).

### Collision protection

`discovery.Register` refuses to graft a manifest command whose
name matches an already-registered built-in (`login`, `status`,
`version`). A misconfigured backplane that advertised
`{"name": "login"}` would otherwise shadow the real login
subcommand — a security footgun in the making. The collision
error surfaces as a stderr warning during startup; the rest of the
manifest still registers.

### Test-only seam

`cmd.setDynamicRegistrar(fn)` is the test-only override of the
registrar. Tests use it to inject synthetic manifests
deterministically without standing up a real backplane HTTP
server. `root_test.go` exercises the mock-`k8s`-manifest scenario
the issue body's acceptance criterion calls for.

### v0.1 limitations

* No caching. Every CLI invocation fetches the manifest, which
  costs one round-trip per `meho` call. v0.2 adds a TTL cache at
  `~/.meho/commands-cache.json` (per the issue body's deferred
  scope).
* No shell completion driven by the manifest. cobra's static
  completion still works for the built-in commands; dynamic
  completion is a v0.2 enhancement.
* No backplane endpoint yet. `/api/v1/commands` is a coordination
  point with G2.2/G2.7 — until it ships, every fetch falls back
  to the empty-manifest path.

## Lint configuration rationale

`.golangci.yml` is a golangci-lint v2 config (`version: "2"`,
`linters.default: none`). It enables six linters (`errcheck`,
`govet`, `ineffassign`, `staticcheck`, `unused`, `revive`) and two
formatters (`gofmt`, `goimports`, under `formatters.enable`). The
`gosimple` checks are part of `staticcheck` in v2.

Choices deliberately omitted:

* **`gochecknoglobals`** — the build-time identity vars in
  `internal/version` are intentionally package-level; ldflags can
  only inject into globals.
* **`exhaustruct`** — cobra command literals omit dozens of optional
  fields by design; enforcing exhaustive initialisation would force
  noise without catching real bugs.
* **`wrapcheck` / `err113`** — CLI exit-status handling routinely
  returns sentinel errors from third-party packages unmodified;
  wrapping every error would be cargo-culted hygiene without
  improving operator output.
* **`gocyclo` / `cyclop`** — premature at the scaffold stage; will
  be revisited when subcommand RunE functions grow real branches.

The `linters.exclusions.rules` block relaxes `errcheck` and `revive` on
`_test.go` files only — test code routinely uses blank identifiers
and dot imports in ways production code shouldn't.

## Release pipeline

Release builds are driven by [GoReleaser](https://goreleaser.com/)
v2 configured at `cli/.goreleaser.yaml`, executed by
`.github/workflows/cli-release.yml`. The pipeline trades the
hand-rolled GitHub Actions matrix that `gh release create` would
require for GoReleaser's single-config model — the same shape `gh`,
`argocd`, and `flux` all use. Cosign keyless signing (ADR 0006)
attaches a sigstore bundle to every release artefact in the same
GoReleaser invocation; the `signs:` block runs after `archives:`
and `checksum:`, so the same single workflow produces both the
artefacts and the signatures atomically.

The same workflow does two more things after GoReleaser:

- It builds the Claude Desktop `.mcpb` bundle, writes and signs its
  `SHA256SUMS-mcpb` file, and attaches both to the release (see
  [claude-desktop-mcpb.md](claude-desktop-mcpb.md)).
- Its second job calls `linux-download.yml`, which builds the one
  download of install form 2 (`meho-linux-<version>-amd64.tar`) and
  attaches it to the same release.

### Trigger surface

The workflow runs only on `v*` tag push. Goal #11's release
contract is explicit that the tag is the authoritative version
stamp — a push to main without a tag has no semver to bake into
the binary or the tarball file name, so we don't run. The
`concurrency` group is keyed on `github.ref` so a fast-follow
re-tag (force-pushed `v0.1.0-rc.1` during validation, for
instance) cancels its predecessor cleanly.

Permissions follow the per-job least-privilege posture the rest of
the workflows use (chart.yml, image.yml):

* Workflow-default `contents: read` — just enough to checkout.
* `release` job elevates to `contents: write` (GitHub Release
  creation) + `id-token: write` (cosign keyless OIDC; cosign
  exchanges this token at Fulcio for a ~10-minute x509 cert bound
  to the workflow identity).

Only the release job carries the elevated scopes — the
workflow-default `contents: read` stays as the floor.

### Build matrix

GoReleaser's `builds` block expands the 2×2 target matrix on a
single x86_64 runner — Go's cross-compilation is built-in, so the
darwin/* and arm64 targets are first-class without QEMU or a
multi-arch runner pool. Every target uses:

* `CGO_ENABLED=0` — pure-Go static binary; no glibc dep, single
  tarball ships unmodified to any operator's machine.
* `-trimpath` + `-s -w` — same flags `cli/Makefile`'s release path
  uses (strips build-machine path prefix + symbol table + DWARF
  debug info).
* `mod_timestamp: {{ .CommitTimestamp }}` — pins file modification
  times inside the tarball to the commit author date, so a rebuild
  of the same tag produces a byte-identical binary. Required for
  cosign attestation where the signed digest must match between
  independent builds; the `signs:` block (see below) hashes the
  artefact content, so a non-reproducible build would break
  signature verification on the second run.
* `ldflags -X github.com/evoila/meho/cli/internal/version.{Version,Commit,Date}` —
  feeds `internal/version/version.go`. Bindings:
  - `Version → {{.Tag}}` (preserves the leading `v` per Goal #11
    acceptance criterion; GoReleaser's default `{{.Version}}` strips
    it for the file-name slot).
  - `Commit → {{.Commit}}` (full SHA on a release binary; the
    Makefile's `make build` path uses the short form for dev).
  - `Date → {{.CommitDate}}` (commit author date, not build wall
    clock — required for reproducibility).

### Archive layout

Each `<os>/<arch>` target produces one tarball. Windows targets
(`windows/amd64`, `windows/arm64`) produce a `.zip` file instead
(one `format_overrides` entry), with `meho.exe` in place of `meho`:

```text
meho_<version-no-leading-v>_<os>_<arch>.tar.gz
├── meho           # the static binary
├── LICENSE        # top-level Apache 2.0 (copied into cli/ by the
│                  # before-hook; cli/.gitignore excludes the copy
│                  # from git — source of truth stays at repo root)
└── README.md      # the cli/ user-facing README
```

GoReleaser's archive globs forbid `..` path traversal by design (a
defence against pulling arbitrary host files into release tarballs),
which is why the top-level `LICENSE` is hoisted into `cli/` via a
`before:` hook (`sh -c 'cp ../LICENSE LICENSE'`) before the archive
step runs. The copy is gitignored; the source of truth remains the
repo-root `LICENSE`.

The combined `SHA256SUMS` file is produced by
`checksum: name_template: 'SHA256SUMS'`. Operators verify with:

```bash
sha256sum -c SHA256SUMS
```

### Tag → version slot

GoReleaser strips the leading `v` from the git tag for the
file-name version slot (per the `{{ .Version }}` template
default — semver body convention), so `v0.1.0` produces
`meho_0.1.0_linux_amd64.tar.gz`. The binary's `meho version`
output preserves the full tag form (`v0.1.0`) via the
`{{ .Tag }}` binding documented above. Both forms exist for a
reason: file names benefit from the strict-semver shape that some
package managers expect (homebrew-releaser is the v0.2 driver here);
runtime identity benefits from human readability (`v` prefix).

### Release notes

The top-level `CHANGELOG.md` (Keep a Changelog format) is the
authoritative source of release-note text. The workflow's
`Extract release notes from CHANGELOG.md` step pulls the section
matching the current tag's version (`## [0.1.0]`) — with
`## [Unreleased]` as a fallback for pre-release tags — into
`$RUNNER_TEMP/release-notes.md`, then passes the path via
`--release-notes` to GoReleaser. GoReleaser uses the file content
verbatim as the GitHub Release body, overriding its built-in
`changelog:` git-log generation. A section with only blank lines
counts as empty.

For a pre-release tag (the tag has a `-`, like `v1.0.0-rc.1`) the step
does two more things:

- It puts a short header on top of the notes. The header says this is
  a release candidate for `v1.0.0`, and that the notes list all changes
  since the last final tag (found with `git describe --tags --abbrev=0
  --exclude='v*-rc.*'`).
- It fails when both sections are empty. A final tag only warns and
  lets GoReleaser fall back to the git log; an rc must not, because a
  new rc is cheap to cut after the CHANGELOG is fixed.

`cli/.goreleaser.yaml` keeps the `changelog: use: git` block as a
fallback for snapshot builds (`make release-dry-run` doesn't pass
`--release-notes`). The `groups` block there maps Conventional
Commits prefixes to release-note sections (`feat:` → Features,
`fix:` → Fixes, everything else → Other) — matches the allowed
prefix set in `.pre-commit-config.yaml`. Dependabot churn
(`chore(deps): Bump …`) and merge commits are filtered out so the
fallback release notes stay readable too.

The CHANGELOG.md discipline (one bullet per merged PR, ticket+PR
links, Keep-a-Changelog categories — see the "How entries are
added" section in CHANGELOG.md itself) means the release body is
deterministic and reviewable in a PR before a tag is cut, rather
than reconstructed at tag time from commit messages.

### Cosign signing (ADR 0006)

GoReleaser's `signs:` block runs after `archives:` and `checksum:`,
so the `artifacts: all` glob covers every file destined for the
GitHub Release — the four tarballs, the two Windows zips **and** the combined `SHA256SUMS`
file. Per artefact, cosign produces a single `.cosign.bundle` JSON
file containing the signature, the Fulcio-issued certificate, and
the Rekor transparency-log inclusion proof; the bundle file is
uploaded to the Release alongside its artefact:

```yaml
signs:
  - id: cosign
    artifacts: all
    cmd: cosign
    signature: "${artifact}.cosign.bundle"
    args:
      - sign-blob
      - --yes
      - --bundle=${signature}
      - ${artifact}
    output: true
```

The `--bundle` flag writes the modern sigstore-bundle format (single
JSON file); `cosign verify-blob --bundle <file>` is mutually exclusive
with the legacy `--signature` + `--certificate` flag pair per the
sigstore.dev docs. flux and recent argocd releases attach bundles by
the same shape.

> **ADR 0006 deviation — bundle vs. legacy two-file form.** ADR
> 0006's original G2.6 Implications block prescribed the legacy
> `--output-signature` + `--output-certificate` two-file form.
> The CLI release pipeline adopts the modern `--bundle` form
> instead — it's current sigstore best practice, what flux and
> recent argocd ship, and `cosign verify-blob --bundle` is
> mutually exclusive with the legacy flag pair so a single recipe
> covers all operators. The same evolution happened at
> `chart.yml` (PR #173) and `image.yml` (PR #165); a follow-up
> ADR amendment will record this across all three pipelines.

> **ADR 0006 deviation — per-workflow split vs. single release.yml.**
> ADR 0006 originally sketched a single `release.yml` covering
> image + chart + CLI. The implemented architecture splits these
> into three independent workflows (`image.yml`, `chart.yml`,
> `cli-release.yml`) because each artefact has a distinct trigger
> surface, permission set, and runner profile — putting them
> behind one workflow would make `permissions:` either
> over-broad or littered with per-step elevation. The per-workflow
> split is now the canonical pattern; the identity-claim regex
> shape stays uniform so operators learn one verification recipe.

The cosign-installer GitHub Action (`sigstore/cosign-installer@<sha>`,
pinned in `cli-release.yml` to the same v4.1.2 SHA `chart.yml` uses)
puts a cosign binary on PATH before the GoReleaser step. v4.x of the
installer dropped pre-2.0 cosign support; v3.x of cosign has
keyless-by-default semantics — no `COSIGN_EXPERIMENTAL=1` needed.

#### Identity claim (locked by ADR 0006)

The cert Fulcio issues binds to the workflow file path + ref of the
run that minted the OIDC token. Operators verify against:

```text
^https://github\.com/evoila/meho/\.github/workflows/cli-release\.yml@refs/tags/v.+$
```

The anchor on `cli-release.yml` and the `refs/tags/v` prefix rejects
bundles produced by a fork's workflow or by a non-tag push. The same
regex shape (only the workflow basename changes) is used at
`chart.yml` (chart signing) and `image.yml` (image signing) per
ADR 0006 — operators have one identity-claim format to learn, three
artefact types to apply it to.

#### Two-step trust chain

`SHA256SUMS` is itself signed, which lets operators verify once and
trust a whole release worth of tarballs without re-running cosign
per file:

1. `cosign verify-blob --bundle SHA256SUMS.cosign.bundle SHA256SUMS`
2. `sha256sum -c SHA256SUMS` against whichever tarballs they
   actually downloaded.

The order matters — verifying the signature on `SHA256SUMS` first
proves the checksums come from the workflow identity; verifying
checksums after that proves the tarballs match what was signed.
Reversing the order would let an attacker swap tarballs without
breaking the (still-valid) signature on the original `SHA256SUMS`.

The full operator-side recipe lives at
[`cli/README.md`](../../cli/README.md#verify-signatures) and at the
top-level [`README.md`](../../README.md#verifying-cli-release-artefacts).

#### Snapshot builds skip signing

`make release-dry-run` shells `goreleaser release --snapshot --clean
--skip=publish,sign`. Per `goreleaser release --help`, `--snapshot`
alone implies only `--skip=announce,publish,validate` — it does NOT
skip the `signs:` block. We pass `--skip=sign` explicitly so the
dry-run completes on a dev machine without cosign on PATH (and
without the `id-token: write` permission that's only available in a
real CI run). Snapshot builds therefore produce only the archives (four tarballs, two zips) +
`SHA256SUMS` under `cli/dist/`; the `.cosign.bundle` files are a
tag-push-only artefact, produced by the CI workflow which omits
`--skip=sign`.

### Windows check

After the `release` job, the `windows-check` job of `cli-release.yml`
runs on GitHub-hosted runners (`windows-latest` for amd64,
`windows-11-arm` for arm64). It downloads the zip and `SHA256SUMS` from
the Release, checks the hash, unzips, and runs `meho.exe version`. It
fails unless the output names the release tag. If the organisation does
not allow the `windows-11-arm` runner, set the repository variable
`MEHO_WINDOWS_ARM_CHECK` to `skip`. Then only amd64 is checked, and the
`windows-arm-skipped` job writes in the summary that a person must check
the arm64 zip by hand. The `Go build (Windows)`
step in `ci.yml` builds `./...` for both Windows targets on every pull
request. The Go tests are not run on Windows (they do not compile there
yet).

### Draft mode

`release: draft: true` creates the GitHub Release as a draft. A
maintainer flips it to public via the GitHub UI after verifying
the four tarballs + matching `.cosign.bundle` files are present
and `meho version` reports the expected tag. The conservative
posture stays for the first few public releases — once the full
pipeline (signing + verification + anonymous-pull) is proven end
to end and dogfooding catches any regressions, the draft flag
becomes a one-line edit.

`release: prerelease: auto` flips the GitHub "pre-release" flag
based on whether the tag contains a semver pre-release identifier
(per https://semver.org). `v0.1.0-rc.1` → pre-release;
`v0.1.0` → stable.

### Local dry-run

`make release-dry-run` runs `goreleaser release --snapshot --clean
--skip=publish,sign` against the local checkout. Snapshot mode
synthesises a `0.0.1-snapshot` version so the run works on any
branch without needing a real `v*` tag in git; `--skip=publish`
keeps the GitHub Release / Homebrew tap publishers off so an
operator can't accidentally push to upstream from their laptop; and
`--skip=sign` keeps the cosign `signs:` block from firing locally
(it requires cosign on PATH and `id-token: write` — neither
available outside CI). The output lands at `cli/dist/`, gitignored.

`make release-check` runs `goreleaser check` for config-only
validation — useful as a fast feedback loop when editing
`.goreleaser.yaml` without producing artefacts.

Both targets install GoReleaser into `cli/bin/` on first run
(pinned to v2.15.4 for developer reproducibility). The GHA workflow
uses `goreleaser/goreleaser-action@<sha>` with the same exact pin
(`version: 'v2.15.4'`), so the CI release pipeline and the local
dry-run build artefacts with the identical GoReleaser build. Bump
the workflow pin and `cli/Makefile`'s `GORELEASER_VERSION` together.

### Reproducible-build limits

Within-tarball reproducibility is exact: the same tag produces
byte-identical binaries across rebuilds (`mod_timestamp` +
`CommitDate` ldflag + `-trimpath`). The gzip wrapper around each
tarball has its own embedded mtime that varies between runs — the
binary's content is identical, the gzip stream is not.

Cosign signs the gzip stream the workflow actually uploads (the
`signs:` block runs against the file on disk under `cli/dist/`),
not the inner binary. A second tag-push of the exact same tag
would therefore produce a different `.tar.gz` digest and a
non-matching signature — but signatures aren't compared between
runs; each is verified independently against the cert's Fulcio
identity claim and the Rekor inclusion proof. The reproducibility
that matters for the trust chain is the **binary**'s content (so
operators can re-build from source and verify nothing was tampered
with via `make build`); GoReleaser's gzip-stream non-determinism
doesn't undermine that.

## Dependencies

Direct:

* `github.com/spf13/cobra` — CLI framework, per ADR 0004.
* `github.com/zalando/go-keyring` — cross-platform OS keyring,
  chosen over `99designs/keyring` (which ADR 0004 rejected on
  maintenance-cadence grounds — last release December 2022).
* `golang.org/x/oauth2` — supplies `Config.DeviceAuth` to start the
  RFC 8628 device-code flow (the token polling is our own loop, see
  "Login flow" step 5), plus `Config.TokenSource` for the T3 refresh
  path. Pinned at
  `v0.27.0`; the Go 1.22 minimum constraint that previously blocked
  upgrades is lifted now that the module requires a recent Go.
* `github.com/oapi-codegen/runtime` — runtime helpers the generated
  client uses (JSON merging for `oneOf` unions, parameter styling
  per RFC 6570). Pinned at `v1.1.1`; the Go 1.22 compatibility
  constraint that blocked upgrades is lifted now that the module
  requires a recent Go — upgrade tracked as a follow-up.

Build-time tool (not in `go.mod`; installed under `bin/` via
`make tools`):

* `github.com/oapi-codegen/oapi-codegen/v2` — the OpenAPI → Go
  client generator itself. Pinned at `v2.5.0`, the last v2.x
  release whose module go directive was compatible with Go 1.22;
  now that the module requires a recent Go, a newer v2.x may be
  used — upgrade tracked as a follow-up. `make tools` runs
  `go install …@v2.5.0` with
  `GOBIN=$PWD/bin`; the generator itself executes on a Go 1.24+
  toolchain that Go downloads automatically (the `go install`
  command honours the dep's `go` directive).

Indirect transitive deps tracked via `go mod tidy` in `go.sum`. The
project keeps the dep graph small — every transitive import is one
more thing supply-chain scanning has to vouch for, and operators
have to trust to run `meho login` against their secrets.

## Admin Keycloak bootstrap (`meho admin keycloak bootstrap-clients`, G0.9.1-T11 #791)

`cli/internal/cmd/admin/keycloak/` registers the install-time
realm-provisioning verb that closes the v0.3.1 dogfood's deepest
deployer friction: a working `meho-cli` device-code client + the
public MCP browser-flow client + the **8 protocol mappers + 4 default
client scopes + three MEHO role groups + `MEHO-Platform-Admins` + admin
user** that together let
`meho login` and the MCP onramp authenticate without 4 sequential
walls of opaque `invalid_token` / `unauthorized_client` errors. The
verb encodes the 5-step recipe documented in
[`deploy/values-examples/README.md`](../../deploy/values-examples/README.md)
§ Auth onramp recipe — that doc remains the manual path for realms
where the admin API isn't reachable; this verb is the automation when
it is.

Unlike the rest of the CLI tree (which dispatches through the
backplane via the G0.6 dispatcher route), `meho admin keycloak`
talks **directly** to a Keycloak admin REST API using operator
credentials. The verb is a one-shot install-time helper, not an
agent-facing operation, and is **not** mirrored on the MCP surface.

### Subcommands

- `meho admin keycloak bootstrap-clients` — idempotently reconcile a
  realm against the recipe:
  1. Public device-code client (default name `meho-cli`,
     `publicClient=true`, `oauth2DeviceAuthorizationGrantEnabled=true`).
     The standard flow is on too, with the one redirect URI
     `http://127.0.0.1:*`: older CLI versions use it for the fresh
     browser sign-in an approval needs (#3979). The client requires no
     PKCE method: CLI versions before 0.44.0 send no PKCE at the
     device login, and Keycloak checks PKCE there too, so a required
     method would refuse their `meho login`. The run sends `pkce.code.challenge.method` as an
     empty value, so Keycloak drops the `S256` that a run of 0.40.0,
     0.41.0 or 0.42.0 set. Implicit, password and service-account flows
     stay off.
     Next to it, the public approval sign-in client (default name
     `meho-cli-approve`, `--cli-approve-client-id`; it must match the
     chart's `config.keycloakCliApproveClientId`). It gets the same
     mappers except `meho-mcp-audience` and the same 4 default scopes,
     and it uses its own login flow `meho approval sign-in level` (password
     form, then the one-time code when the person has one; it gives the
     approval level `meho-approve`), which the verb makes when it is
     missing, with the level step's settings and the level name in the
     realm's `acr.loa.map` (`bootstrap.go`, step 3a; `flows.go`).
     `meho approvals approve` asks for that level with
     `acr_values=meho-approve` (`internal/auth/freshsignin.go`).
  2. Public authorization-code+PKCE MCP client (default name
     `meho-mcp`, `standardFlowEnabled=true`,
     `pkce.code.challenge.method=S256`, default redirect URIs for the
     loopback callbacks `http://localhost:*` + `http://127.0.0.1:*`
     that `mcp-remote` and Claude Code listen on — Keycloak matches
     redirect hosts literally, so both loopback forms are listed).
  3. 8 protocol mappers, installed on **both** public clients:
     `audience-meho-backplane`, `meho-mcp-audience`, `groups-claim`,
     four stock User Attribute mappers
     (`oidc-usermodel-attribute-mapper`) — `tenant-id`, `tenant-role`,
     `approver` and `platform-admin` — that read the `tenant_id`,
     `tenant_role`, `approver` and `platform_admin` attributes of the
     person's group (`aggregate.attrs=false`, `multivalued=false`;
     `approver` and `platform_admin` are `boolean` claims), and
     `meho-tenants` (`tenantsMapper` in `tenants.go`), which lists the
     `meho_tenant` value of every group of the person in the
     `meho_tenants` claim (`aggregate.attrs=true`, `multivalued=true`). No mapper carries a fixed value
     ([`docs/decisions/login-role-groups.md`](../decisions/login-role-groups.md),
     #4590). The names `tenant-id` / `tenant-role` are the names the
     older fixed-value mappers had, so a run on an older realm updates
     them in place (Keycloak's mapper PUT replaces the type and config)
     and prints `[updated] mapper tenant-id (replaced
     oidc-hardcoded-claim-mapper with oidc-usermodel-attribute-mapper)`.
     Every mapper spells out all four token toggles (ID token, access
     token, userinfo, introspection), because Keycloak's GET fills an
     unset toggle with its default and the mapper would otherwise never
     match on a re-run.
  4. 4 default client scopes (`basic`, `roles`, `web-origins`,
     `acr`) explicitly assigned to **both** public clients. The
     `basic` scope is load-bearing — Keycloak 25+ moved the `sub`
     claim mapper into it, and clients created via the admin API do
     **not** auto-inherit the realm's default-default scopes, so an
     explicit assignment is the only way to guarantee `sub` lands in
     the access token (RFC 9068 §2.2.1 requires it).
  5. The three MEHO role groups (`roleGroups` in `bootstrap.go`):
     `MEHO-Readers` (`read_only`), `MEHO-Operators` (`operator`) and
     `MEHO-Admins` (`tenant_admin`). Each carries
     `tenant_id` from `--tenant-id` (default the all-zero UUID) and
     `meho_tenant` = `<tenant-id>:<tenant-name>:<Role>` (`--tenant-name`,
     default `main`). Also `MEHO-Platform-Admins` (`platform_admin=true`)
     and, with `--add-tenant <name>`, the three groups
     `MEHO-<name>-<Role>` of one more tenant, which carry only
     `meho_tenant` (`extraTenantGroups` in `tenants.go`). The tenant's
     UUID comes from `--add-tenant-id`, else from the `meho_tenant` value
     its groups already carry, else a new one that the summary prints.
     The UUID is stored in its standard form (lowercase, with dashes)
     whatever form the flag used, so the `meho_tenant` value keeps its
     three colon-separated parts. The first tenant's `meho_tenant` uses
     the standard form of `--tenant-id` in the same way, while its
     `tenant_id` attribute keeps the flag's text as given.
     Names are checked before any Keycloak call: lowercase letters,
     digits and dashes, not `sa` / `platform` / `ci`, and not the first
     tenant's name or id. Each group spec names the keys the command owns
     (`groupSpec.Owned`); only those are set or removed. The
     groups are created even with `--skip-user-provisioning`, because
     they carry the tenant and the role. Then an admin user joined to
     `MEHO-Admins` and `MEHO-Platform-Admins`, with a password set via
     `/users/{id}/reset-password` (skipped with
     `--skip-user-provisioning`). `--tenant-role` and
     `--admin-group-name` were removed in #4590; passing either fails
     with cobra's `unknown flag` error before any Keycloak call.
  6. Optional client scope `offline_access`. Attached to the MCP
     client (`meho-mcp`) as **optional** (not default — only flows
     that ask for a refresh token mint one); this closes the W7 wall
     of `deploy/values-examples/README.md` (#912). The CLI device-code
     client (`meho-cli`) gets the same optional scope by default
     (#5516): `--cli-offline-access` (default 48h = 172800s) assigns
     `offline_access` as optional AND sets the per-client
     `client.offline.session.idle.timeout` attribute so an idle offline
     token expires fast. `--cli-offline-access=0` leaves the CLI client
     without it, and removes it (scope and attribute) from a client an
     earlier run set up. `meho login` asks for the scope by default.
     The MCP client always gets `client.offline.session.idle.timeout`
     (default 48h = 172800s, change it with
     `--mcp-offline-session-idle=<seconds>`, #4001). Without it an MCP
     login would last up to the realm's Offline Session Idle (30 days
     by default). The attribute is part of the desired client shape,
     so a re-run sets it on an existing `meho-mcp` client too.
  7. The MEHO MCP client scopes `mcp:read`, `mcp:execute` and
     `mcp:admin` (#4002). Keycloak does not ship them, so the verb
     creates each as a realm client scope (`POST /client-scopes`,
     `include.in.token.scope=true`, no mappers) when it is missing,
     then attaches all three to `meho-mcp` as **optional**. The Claude
     Code plugin and the Claude Desktop bundle ask for
     `mcp:read mcp:execute` by default and add `mcp:admin` for the
     operator tools; Keycloak refuses a login that asks for a scope the
     client does not offer (`invalid_scope`). An existing scope with the
     same name is left as it is. `meho-cli` does not get them.
     `backend/tests/integration/test_keycloak_bootstrap_mcp_login.py`
     proves the login against a real Keycloak (empty realm → this verb
     → browser login with and without `mcp:admin`).

### Idempotency

Every step does a "does this exist?" check before mutating:

- Clients: `GET /clients?clientId=<id>`; on miss, POST to create; on
  hit, compare each field the desired shape sets (`clientChanges` in
  `client_diff.go`) and PUT only when one differs. Keycloak sets each
  field the PUT sends and keeps each field it leaves out and each
  attribute it does not name; the redirect URIs and web origins are
  always sent, so they are replaced. The PUT does not change scope
  assignments. The event names each changed field with the old and
  the new value.
- Mappers: `GET /clients/{uuid}/protocol-mappers/models`; missing
  mapper → POST; existing-but-different → PUT (the event names each
  changed config key, `mapperChanges`); existing-and-equal → skip.
- Default scopes: `GET /clients/{uuid}/default-client-scopes`;
  missing scope → PUT; already present → skip.
- Realm client scopes (`mcp:*`): `GET /client-scopes`; missing by
  name → POST; present → skip (never updated).
- Optional scopes: `GET /clients/{uuid}/optional-client-scopes`;
  missing scope → PUT; already present → skip. Only applied to the
  MCP client (the CLI client's optional-scope set is left untouched
  for the RFC 8628 rationale above).
- Role groups: `GET /groups?search=<name>` (filtered client-side to
  exact match; the search answer has no attributes); missing → POST
  with the attributes; present → `GET /groups/{id}` and compare the
  three owned attributes (`tenant_id`, `tenant_role`, `approver`).
  Different → `PUT /groups/{id}` with the full attribute map (Keycloak
  replaces the whole map, so other attributes are carried over, and so
  is the group description); equal → skip. `approver` is removed from
  each of these groups that has it. Old groups such as
  `meho-admins` are never touched.
- User: `GET /users?exact=true&username=<name>`; missing → POST then
  `PUT /users/{id}/reset-password`; existing → skip the password
  reset (silent password rotation on a re-run is strictly worse than
  a "set it once at create time" rule — see the per-finding rationale
  in `reconcileUser`). Not yet in `MEHO-Admins` → join it (printed as
  `[updated] user …`).

A clean re-run prints `[skip]` for every client, mapper, scope, group
and the user, and exits 0.

The verb is for a new realm. On a realm that already works it
overwrites what an admin changed on the three clients and the eight
mappers, so the docs send people to `keycloak.client.update` there.

### Dry run

`--dry-run` logs in and runs the same steps against the realm, but the
admin client's HTTP transport (`dryRunTransport` in `dryrun.go`) sends
only reads (GET). It answers every other request itself: a create gets
201 with the id `dry-run-new`, an update or delete gets 204, and a read
below a `dry-run-new` id gets an empty list. So no write can leave the
process, also not one a later change adds. A later read does not see
what the dry run would create, so two steps carry it along: the
`mcp:*` client scopes the run would create are taken as present when
the optional scopes of the MCP client are assigned, and the approval
login flow is checked for extra steps as a real run leaves it (the
steps it would add, with their requirement). A flow the dry run would
create stops early, since it cannot be read back. A group update
names each attribute it changes with the old and the new value, also
one it removes (`approver: [true] -> (removed)`). The events are
printed with `[would create]`, `[would update]`, `[would add]` and
`[would remove]`, and the summary ends with "Nothing was changed".

### Refusals

The verb refuses operator-friendly mistakes at the validation
boundary:

- `--cli-client-id meho-backplane` (or `--mcp-client-id
  meho-backplane`) → refuses with a one-line explanation that
  `meho-backplane` is the confidential resource-server client and is
  out of scope.
- `--mcp-resource-uri` with a trailing slash → refuses, because the
  backplane normalises `MCP_RESOURCE_URI` server-side and the
  audience claim in the token must match the no-slash form.
- `--skip-user-provisioning` omitted but `--admin-user-username` /
  password unset → refuses with the specific missing-flag name.

### Secret handling

Two passwords flow through the verb: the **master-realm admin
password** (used to mint the admin token via the password grant
against the built-in `admin-cli` client) and the **new admin user's
password**. Both are read from env vars (`KEYCLOAK_ADMIN_PASSWORD` /
`KEYCLOAK_ADMIN_USER_PASSWORD`) or stdin; neither is ever accepted
via a command-line flag, so neither lands in shell history, `ps`
output, or process supervisor logs. The pattern mirrors the
reference shell script's mode-600 tempfile dance, adapted for Go's
stdin reader.

Prefer a **scoped provisioning identity** over the master-realm
`admin` user where the deployment supports it: a service account
granted only the `realm-management` client roles this verb needs
(`manage-clients`, `manage-users`, `query-groups`) has a far smaller
blast radius than the master-admin credential if it is ever exposed.
The verb accepts any admin-capable identity via `--admin-username`;
the master realm is only the default, not a requirement.

### HTTP client

Stdlib `net/http` + `encoding/json` — no Keycloak Go SDK in
`go.mod`. The admin verb's surface area is small (clients +
protocol-mappers + client-scopes + users + groups, all under
`/admin/realms/{realm}/...`); pulling in a generated SDK for that is
a bad supply-chain tradeoff. The same discipline as the rest of the
CLI: every transitive import has to justify its place in `go.sum`.

**TLS trust (F08 / #270).** The default uses the system trust store via
`http.DefaultTransport`. For a realm fronted by an internal CA, prefer
`--keycloak-ca-bundle <realm-ca.pem>`: it loads that bundle into the
client's `tls.Config.RootCAs` (`newCABundleTLSConfig`) with certificate-
chain **and** hostname verification left on, so the master-realm
admin-password grant and every subsequent Bearer-token request run over
verified TLS. `--insecure-skip-tls-verify` remains as a last-resort
escape hatch that flips `tls.Config.InsecureSkipVerify` (turning both
checks off) — it now prints a loud stderr warning naming the exposed
admin password + token, and is **mutually exclusive** with
`--keycloak-ca-bundle` (passing both is refused at the validation
boundary). The blanket-skip flag sends the admin credentials over an
unverified connection, so a CA-bundle pin is the correct choice whenever
the CA cert is available.

**HTTPS only, no redirects.** `--keycloak-base-url` must be `https://`
(`checkKeycloakBaseURL` in `baseurl.go`, run in `validate()` before
any request). A plain `http://` URL is taken only with
`--insecure-allow-http` and only when the host is this machine
(`localhost`, `127.0.0.0/8`, `::1`) — the same rule `meho login` uses
for the backplane URL. `Bootstrap` also wraps its HTTP client with
`withoutRedirects`: any 3xx answer stops the run with a fixed error,
because a 307/308 would resend the admin password form to the redirect
target. The error names neither the redirect target nor the answer
body (an error from `CheckRedirect` would carry the raw `Location`
URL, so the 3xx is caught in the transport instead).

### Tests

`bootstrap_test.go` drives a fake Keycloak (`httptest.Server` +
in-memory state maps) through these scenarios, among others:

- Fresh realm: every resource created, mapper + scope counts match
  the recipe (8 mappers, 4 default scopes, 2 clients, 3 groups with
  their attributes plus `MEHO-Platform-Admins`, 1 user in `MEHO-Admins`
  and `MEHO-Platform-Admins`).
- `tenants_test.go`: `--add-tenant` makes three groups with only
  `meho_tenant`, a second run changes nothing, a missing id is made once
  and read back, a one-tenant realm gains `meho_tenant`, and bad tenant
  flags stop before any Keycloak call.
- Idempotent re-run: zero new POSTs and zero mapper / group /
  membership PUTs against the same realm; password reset called
  exactly once across two runs.
- Upgrade: a realm with the older fixed-value `tenant-id` /
  `tenant-role` mappers and a `meho-admins` group ends with only User
  Attribute mappers, the three groups, the admin user also in
  `MEHO-Admins`, the old group left in place; a second run changes
  nothing.
- Changed group attributes are set back; other attributes stay;
  `approver` is removed from a non-approver group.
- `--tenant-role` / `--admin-group-name` stop with `unknown flag`.
- Confidential-client refusal: `--cli-client-id meho-backplane`
  errors at the validation boundary.
- Trailing-slash refusal: `--mcp-resource-uri .../mcp/` errors with
  a "trailing slash" message naming the recipe rule.
- Dry run (`bootstrap_dryrun_test.go`): no write reaches the realm and
  the stored realm stays the same, on a fresh realm, on a realm an
  admin tuned (the events name the redirect URI, front-channel logout
  and mapper changes with old and new values), and on a half-made
  login flow. A real re-run on a matching realm sends no client PUT.
- Skip-user-provisioning: 2 clients land, 5 groups, 0 users.
- `baseurl_test.go`: `http://` to a routed host is refused even with
  `--insecure-allow-http`, loopback `http://` needs the flag, and a
  301/302/307/308 on the admin login or on a later admin API call
  stops the run with no request to the redirect target and no
  password or `Location` secret in the output.
- Mandatory-flag validation: missing `--keycloak-base-url`,
  `--realm`, etc. each surface a flag-specific error.
- Mapper-shape parity with the reference shell script:
  `audience-meho-backplane` carries `included.client.audience=
  meho-backplane`; `meho-mcp-audience` carries `included.custom.
  audience=<uri>`; `tenant-id` / `tenant-role` / `approver` are
  `oidc-usermodel-attribute-mapper` with no `claim.value`;
  `groups-claim` is `oidc-group-membership-mapper` with
  `claim.name=groups`.

The unit suite proves the orchestrator's interaction shape.
`backend/tests/integration/test_keycloak_bootstrap_mcp_login.py`
proves the realm semantics against a real Keycloak 26.0 in CI: a
person in each of the three groups gets the right `tenant_id` /
`tenant_role` and no `approver`, both in the token Keycloak builds for `meho-cli` and through a real
`meho-mcp` login checked by the backplane's JWT code; a person in no
group gets `401 missing_tenant_claim`; and an older realm with
fixed-value mappers is upgraded, with a second run changing nothing.

## Known issues / forward-compat scaffolding

* `meho version` prints the CLI line first. When a backplane is
  known (`--backplane`, or the URL the last `meho login` stored), it
  also reads the public `GET /version` (3-second cap, no login, no
  work reference because the route is not audited) and prints a
  `backplane <release> (commit …, built …) at <url>` line and the
  connector packages the image carries (#5036): `Connector packages:
  none`, or one line per package with its version and wheel digest.
  If the backplane cannot be reached, one warning line goes to stderr
  and the command still exits 0. With no known backplane the output is
  the single CLI line, as before. `meho status` prints the same list
  from `GET /api/v1/health` (`output.FormatConnectorPackages`).
* Persistent `--config` and `-v/--verbose` flags are registered on
  the root command but not yet consumed; reserved for v0.2.
* The auth-config endpoint at `/api/v1/auth-config` shipped in v0.3.1
  (issuer + audience) and was completed in v0.3.2 (G0.9.1-T9) with
  the `cli_client_id` field that drives the CLI's device-code
  `client_id`. Operators on a backplane older than v0.3.2 (or one
  where `KEYCLOAK_CLI_CLIENT_ID` was never wired) get an actionable
  public-client error from `meho login` and the `--issuer`/
  `--client-id` overrides as the documented escape hatch.
* The `/api/v1/commands` discovery endpoint doesn't exist on the
  backplane yet (G2.2 coordination, identical to `/api/v1/auth-config`).
  The CLI's discovery fetch degrades to "no extra commands"
  silently until G2.2 lands the endpoint.
* CI checks the OpenAPI snapshot. The `CLI API snapshot freshness`
  job in `.github/workflows/ci.yml` runs `make snapshot-openapi`,
  `make generate` and `make cli-docs`, and fails when
  `cli/api/openapi.json`, `cli/internal/api/client.gen.go` or
  `docs-site/reference/cli.md` differ from the committed copy.
* The 401-refresh happy path isn't yet covered by a unit test —
  mocking Keycloak's well-known + token-exchange end to end is
  heavyweight, and the G2.8 integration suite covers it against a
  real Keycloak realm. The no-refresh-token branch (which surfaces
  `auth_expired` immediately) is unit-tested.
* Browser auto-launch (xdg-open / open) is deferred — v0.1 prints
  the URL and lets the operator copy-paste, matching how
  `gh auth login` behaves without `--web`.

## Targets registry (`meho targets`, G0.3 #224)

`cli/internal/cmd/targets/` registers cobra verbs for the G0.3
targets registry (Initiative #224). The v0.2 surface ships:

- `meho targets import <file>` — bulk-import a `targets.yaml` file.
  The other verbs are described in the first "Targets registry"
  section above.

### Import verb

`import.go` implements `meho targets import <file>` with the
flags called out in the issue body: `--update` (PATCH existing
targets instead of erroring), `--dry-run` (print the plan; one
listing `GET`, zero writes — #1785 made the preview existence-aware,
so it is read-only rather than offline), `--json` (structured plan
output), `--backplane` (override the configured backplane URL),
`--secret-field connector_field=source_field` (repeatable; adds the
pair to every target's secret field map).

**Each row waits for approval.** The import sends one `POST` or `PATCH`
per row with the person's token, so each row makes its own approval
request and the summary counts it as "waiting for approval" (see
[targets.md](targets.md)). The help text (`importManyRowsNote`) says
what to do with a large file: import it in the web console, where it is
written at once, or run it with `--work-ref`. Then a person goes
through all its rows with
`meho approvals approve --filter-work-ref <ref> --in-order`, which asks
for a yes at each row.

**Mapping rules.** The CLI parses the YAML as a generic
`map[string]any` per entry and partitions every key:

- **Known top-level columns** map 1:1 to the API's `TargetCreate` /
  `TargetUpdate` body fields: `name`, `aliases`, `product`, `host`,
  `port`, `fqdn`, `secret_ref`, `auth_model`, `vpn_required`,
  `notes`, `version`, `preferred_impl_id`, `verify_tls`, `tls_ca_pin`,
  `tls_server_name`, `flight_recorder_capture`. The list in
  `knownTopLevel` is the canonical reference; the
  Python-side mirror lives in
  `backend/tests/test_api_v1_targets_import.py:_KNOWN_TOP_LEVEL`,
  which pins the pre-#1774 core set the consumer fixture exercises
  (it carries none of the TLS columns, so the two sets agree on
  every key that fixture can produce).
- **`fingerprint`** is dropped silently with a warning log line.
  Server-managed per the G0.3-T1.5 (#477) amendment — the probe
  verb is the only legitimate writer, and the API rejects
  caller-supplied values with 422 via
  `model_config = ConfigDict(extra='forbid')`. Skipping at the CLI
  is friendlier than letting the import abort on a 422 the operator
  can't fix without editing the source YAML.
- **`preferred_impl_id`** is a real top-level column post-#477.
  Sent at the body root, not spilled into extras — the G0.6 #388
  resolver's tie-break ladder reads it.
- **`verify_tls` / `tls_ca_pin` / `tls_server_name`** are the
  per-target TLS columns (Initiative #1774's #1780 / #1784, plus
  #2002's SNI override). All three go at the body root. Spilling any
  of them into `extras` is silent misconfiguration: the typed column
  keeps its default, the import still prints "1 updated", and the
  operator only finds out at dispatch time — `tls_server_name`
  specifically surfaces as `connector_tls_verify_failed` /
  "IP address mismatch" on an appliance reached by IP whose leaf cert
  carries an FQDN-only SAN (#2643).
- **`version`** is the operator-asserted product version, the same
  column `meho targets add --version` writes (#3649). It goes at the
  body root on CREATE and PATCH. The resolver reads it before the
  first probe, and a versioned, profile-backed connector registers no
  wildcard entry, so a target without it can neither run an operation
  nor be probed. `parseTargetsYAML` rejects a non-string value
  (YAML reads an unquoted `8.0` as the number 8), so the file must
  quote it.
- **Every other key** spills into the `extras` JSONB column, and
  the import prints a warning for each one (`unknown field "<key>":
  not a target column, stored in extras`). Warnings show in the
  dry-run plan, in the `--json` plan's `warnings` list, and on stderr
  before a human-mode apply. Explicit `extras:` blocks in the YAML
  merge with spilled keys rather than overwriting them, and keys
  inside them get no warning — that is the way to store a free-form
  field on purpose.

**Idempotency.** The plan-build phase fetches
`GET /api/v1/targets` (paginated) and partitions every YAML entry
into `CREATE` (no existing match) vs `UPDATE` (name already exists
in tenant). Default mode aborts the whole import on the first
duplicate — operators have to re-run with `--update` to opt into
PATCH semantics. The plan is built before *any* write fires, so a
partial-conflict YAML never leaves the tenant half-imported.

`listExistingNames` decodes that listing into the generated
`api.TargetListResponse` (`{items, next_cursor}` per
`docs/codebase/api-shape-conventions.md` §2) and walks pages until
`next_cursor` is null. Both are load-bearing. The response type is
generated, so a future list-shape change fails `go build` here
instead of the operator's import; a decoder private to `import.go` is
exactly what #2338 could not see when it converged this route off the
bare array and swept the sibling verbs by type, and the import fake
minting its own bare-array body is why the suite stayed green while
`meho targets import` was hard-broken on every v0.21.0+ backplane
(#2577). Termination follows `next_cursor` rather than page length
because the route proves a further page by over-fetching `limit + 1`;
page length cannot decide an exact-multiple final page. The write
half of the verb deliberately stays untyped — see the sparse-PATCH
contract below.

**Sparse-PATCH contract.** The PATCH body for each updated entry
is sparse: only keys present in the YAML appear, with `name` and
`product` stripped (immutable post-create). This is load-bearing —
without it the route handler's
`updates = body.model_dump(exclude_unset=True); for k, v in updates: setattr(t, k, v)`
loop combined with Pydantic v2's "explicit null counts as set"
semantics is PUT-shaped, not PATCH-shaped, and would wipe every
column the YAML omits on every `--update` run. PR #362's review on
issue #257 (2026-05-14) surfaced this bug in an earlier draft; the
`entryToUpdateBody` helper is the fix.

### HTTP shape

The verb routes through `api.NewAuthedClient` for bearer injection
+ 401-refresh-retry, same as `meho status` and `meho operation
call`. The shared `doAuthedRequest` helper inside `import.go` is
adapted to an `httpDoer` function-shape so unit tests can drive
the plan / execute path against an in-process `fakeDoer` without
the auth/token-store machinery (which is independently covered by
`cli/internal/auth`'s own tests).

The helper is private to `import.go`; `cmd/event-source` keeps its
own copy.

### Tests

- `import_test.go` — Go unit tests for the YAML parser, the
  mapping rules (top-level / extras spill / fingerprint skip /
  preferred_impl_id top-level), the sparse-PATCH body shape, the
  plan partitioning logic, and the dry-run code path.
- `backend/tests/test_api_v1_targets_import.py` — Python
  integration tests against `/api/v1/targets` exercising the
  CREATE / PATCH semantics the CLI relies on. The
  real-`targets.yaml` round-trip test replays every conformant
  entry from a pinned snapshot of a real lab `targets.yaml` file
  (24 entries; SHA pinned in the test module).

### Out-of-scope

- Export (`meho targets export > file.yaml`) — v0.2.next polish.
- Bulk delete via YAML — explicit out-of-scope on the issue.
- Cross-tenant migration — operators import into their JWT's tenant.
- Watching `targets.yaml` for changes — out-of-scope.
- Schema validation against a Pydantic-equivalent on the CLI side —
  CLI does minimal local validation (`name`, `product`, `host` are
  required); the API does the strict validation and errors
  propagate.

## References

* Parent Goal: #11
* Parent Initiative: G2.6 #42
* Stack ADR (locked): #13
* Cosign keyless ADR (locked): #15 — same identity-claim format used by image (`image.yml`) and chart (`chart.yml`) signing.
* cobra docs: https://github.com/spf13/cobra
* zalando/go-keyring: https://github.com/zalando/go-keyring
* golang.org/x/oauth2 device flow: https://pkg.go.dev/golang.org/x/oauth2#Config.DeviceAuth
* RFC 8628 — Device Authorization Grant: https://datatracker.ietf.org/doc/html/rfc8628
* golangci-lint config reference: https://golangci-lint.run/
* GoReleaser `signs:` block: https://goreleaser.com/customization/sign/
* cosign sign-blob: https://docs.sigstore.dev/cosign/signing/signing_with_blobs/
* cosign verify (incl. verify-blob): https://docs.sigstore.dev/cosign/verifying/verify/
* Empirical comparables for the scaffold + signed-release pattern:
  `gh` (GitHub CLI), `argocd`, `flux`. All use cobra +
  ldflags-injected version, all ship single static binaries, and
  flux + recent argocd releases attach sigstore bundles by the same
  shape this Task wires.
