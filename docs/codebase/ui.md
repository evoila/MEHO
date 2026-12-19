# `ui/` — Operator-console chassis

> Looking for the rules rather than the mechanism? [`ui-conventions.md`](./ui-conventions.md) is the short list of
> things not to get wrong when working on the console. This document is the
> reference for how the chassis works.

Initiative [#337](https://github.com/evoila/meho/issues/337) (G10.0
Frontend chassis) introduces a server-rendered web UI inside the
backplane FastAPI process at `/ui/*`. This doc covers the **chassis**
that Task [#863](https://github.com/evoila/meho/issues/863) (G10.0-T2)
landed — module layout, template-rendering shape, Tailwind 4 build
pipeline, vendored JS assets — plus the **session storage** that Task
[#864](https://github.com/evoila/meho/issues/864) (G10.0-T3) layered on
top, the **BFF auth flow** that Task
[#865](https://github.com/evoila/meho/issues/865) (G10.0-T4) added,
and the **FastAPI integration + dashboard + CSRF + surface stubs**
that Task [#866](https://github.com/evoila/meho/issues/866) (G10.0-T5)
wires into `main.py`. All four chassis Tasks have landed; the surface
Initiatives G10.1–G10.5 fill in the per-surface views the stubs
placeholder.

## Overview

Goal G10 ([#336](https://github.com/evoila/meho/issues/336)) ships an
Operator Console as a third operator surface alongside the
`meho` CLI and the MCP server. The console is server-rendered with
HTMX + Jinja2 + Tailwind 4 + DaisyUI 5 + Alpine.js (+ Cytoscape.js
island for topology) — a stack picked to add zero new toolchains, no
`node_modules` in CI, no separate deploy artifact. The backplane
FastAPI process serves `/ui/*` from the same uvicorn workers that
already serve `/api/v1/*` and `/mcp`.

Locked decisions:

- [#9 frontend stack](../decisions/locked-decisions.md) — HTMX 2 + Jinja2
  + Tailwind 4 + DaisyUI 5 + Alpine.js + Cytoscape.js.
- [#10 deploy shape](../decisions/locked-decisions.md) — server-rendered
  from the existing FastAPI backplane at `/ui/*`; tiny static
  CSS+JS bundle at `/ui/static/*`. No second image, no separate
  ingress, no parallel CI job.
- [#11 auth](../decisions/locked-decisions.md) — Backend-for-Frontend
  (BFF) with `HttpOnly; Secure; SameSite=Strict` session cookie;
  tokens stay server-side.

## Where each surface is described

This page covers the chassis and many surfaces. Some surfaces have their
own page:

| Surface | Described in |
| --- | --- |
| `/ui/approvals` | [`approvals.md`](approvals.md) |
| `/ui/approvals/{id}/touch`, `/ui/approvals/{id}/touch/start`, `/ui/approvals/{id}/touch/finish` | "Passkey touch routes" below, and "Passkey touch in the console" in [`approvals.md`](approvals.md) |
| `/ui/audit` | [`audit_query.md`](audit_query.md) and "Tenant on the audit and approvals pages" below |
| `/ui/scheduler` | [`scheduler.md`](scheduler.md) |
| `/ui/runners` | [`satellite-runner.md`](satellite-runner.md) |
| `/ui/automation`, `/ui/pairing` | [`addon-pairing.md`](addon-pairing.md) |
| `/ui/connectors/overrides` | [`spec-ingestion.md`](spec-ingestion.md) |
| `/ui/policy/classify` | [`policy-classification.md`](policy-classification.md) |
| `/ui/policy` (menu entry "Policy", on every install) | read only: the two fixed rules (`FIXED_RULES` in `policy/fixed_rules.py`) and the risk-level edits (the rows of `/ui/connectors/overrides`), for a tenant admin; `ui/routes/policy/` |
| `/ui/keycloak` | [`ui-keycloak-console.md`](ui-keycloak-console.md) |
| `/ui/agents/{name}/run` | [`ui-agent-run-console.md`](ui-agent-run-console.md) |
| `/ui/sensors` | the `meho_backplane.ui.routes` row of "Key types" below, and [`sensor.md`](sensor.md) |
| `/ui/checks`, `/ui/conventions`, `/ui/operations`, `/ui/connectors/registry` (menu entry "Connectors") | the `meho_backplane.ui.routes` row of "Key types" below |
| `/ui/event-sources` | no section yet (`ui/routes/event_source/`) |
| `/ui/settings` | [`settings.md`](settings.md#the-settings-file-page-of-the-web-console) |
| `/ui/secret-values/{id}` | "Secret values: one page and a fresh sign-in" below, and [`approvals.md`](approvals.md) |

## List-surface detail-navigation convention (#2463)

Every `/ui/*` **page-nav list surface** (a table or card grid whose rows
navigate to a full-page detail view) offers the same detail-nav
affordance pair, so an operator never has to guess whether a cell is
clickable:

- **Visible identity link.** Where the row has a natural identity cell
  (slug / name / key / run_id), that cell is an `<a>` to the detail page
  styled `link link-primary` — visibly coloured, **not** `link
  link-hover` (which renders as plain text until hover, hiding the
  affordance). Conforming exemplars: `kb/_results.html`,
  `runbooks/_list.html`.
- **View button.** A trailing actions column carries an
  `<a class="btn btn-ghost btn-xs" aria-label="View …">View</a>` to the
  same detail URL — in `card-actions` for card grids (e.g.
  `memory/_cards.html`), rendered for **all** roles, never inside a
  `can_write` guard.

Sanctioned exceptions:

- **Button-only, no identity column.** `/ui/scheduler` and
  `/ui/agents/grants` carry no natural identity cell (the id lives only
  in `data-*` attributes and the View href); their View button alone
  satisfies the convention. Do **not** add a synthetic UUID column.
- **Drawer lists.** Surfaces whose row detail opens an in-page drawer
  rather than a full page (topology, audit, approvals history,
  operations, connector registry Review, keycloak clients) converge on
  an explicit button and are out of this convention's scope.
- **Broadcast wall.** `broadcast/_event_row.html`'s whole-row click is a
  deliberate wall-monitor idiom and stays.

## Key types

| Module | Purpose |
| ------ | ------- |
| `meho_backplane.ui.paths` | Resolves `templates/`, `static/src/`, `static/dist/` directories at runtime. Source-tree dev and image deploy both work via `Path(__file__).resolve().parent`. |
| `meho_backplane.ui.templating` | Jinja2 `Environment` factory with `FileSystemLoader`, `select_autoescape`, `StrictUndefined`, and the `app_version` global pre-bound from `meho_backplane.version.deployed_version_label()` -- the deployed-build label (`v<MEHO_VERSION>` stamped into a tagged image, else `v<CHART_VERSION>` when the chart calver names the image's commit, else 12-char `GIT_SHA` truncation, else `unknown`; a git-checkout chart's `0.2.0` placeholder is never shown, #8359) read from the same env vars `GET /version` reports, bound once at env construction because the values are process-immutable (#1698). Routes must not pass their own `app_version` context key -- render context shadows env globals. `get_templates()` registers `_ui_session_context_processor` so every render sees a `session_tenant` dict ({id, slug, name, can_switch}, or None on unauthenticated auth surfaces) -- G0.15-T9 #1217 -- and the live `ready` verdict for the footer pill, read from `request.state.ui_ready` (stashed by the session middleware from `health.ui_readiness_verdict`, the stale-while-revalidate hot-path accessor that never sweeps probes on the request path); G10.7-T1 #1776. Context processors run *after* the route context and `update` over it, so the injected `ready` wins over any per-route literal. The env also binds the `surface_maturity` global (#2677) — see `meho_backplane.ui.maturity` below — and the `connector_packages` global (#5036), a function the dashboard's Deploy card calls to list the installed connector packages under the deployed version. |
| `meho_backplane.ui.maturity` | Area-header maturity chips (#2677): `SURFACE_FEATURE` maps every sidebar surface key (`active_surface`) onto its canonical `FEATURE_MATURITY` key (docs/codebase/feature-maturity.md), and `surface_maturity()` — bound as a Jinja env global — resolves the Beta / Experimental chip the shared `_maturity_badge.html` include renders inside each area landing `<h1>`. GA and unmapped surfaces (dashboard, account) resolve to `None` → no chip. Templates hardcode no tier, so a registry retier propagates to every header with zero template edits; `tests/test_ui_maturity_badge.py` pins the mapping against `base.html`'s `nav_surfaces` and derives all chip expectations from the registry. The chip links the docs-site maturity-index page (generated by #2678; stub target until it lands). |
| `meho_backplane.ui.routes` | Aggregate `APIRouter`. `build_router()` aggregates the dashboard (`GET /ui/`), the real broadcast routes (`GET /ui/broadcast` + `/ui/broadcast/stream`, G10.1-T1 #867), the real topology routes (`GET /ui/topology` + node detail, G10.5-T1), the real memory + connectors routes (G10.4-T1 / G10.3-T1), the real KB routes (`GET /ui/kb` + search + detail + preview, G10.2-T1), the real docs-corpus routes (`GET /ui/corpus` + `POST /ui/corpus/search` -- collection picker, default-if-one, + ask-the-corpus over the reused `search_docs` / `doc_collections` backends, G10.7-T1 #1777 -- plus the admin Collections lifecycle table `GET /ui/corpus/collections` + register modal `GET`/`POST /ui/corpus/collections/register`, rendered as a second tab on `/ui/corpus` rather than a 9th sidebar entry; the table lists the tenant's FULL registry NOT the entitlement-filtered search catalogue -- admins manage rows they may not personally hold `meho-docs:<key>` for -- and the register submit calls the in-process `create_doc_collection` service, catching `DocCollectionConflictError`->409 / `DocCollectionBackendTypeError`->422 explicitly since neither subclasses `ValueError`; the literal `/register` route registers ahead of the `/{collection_key}` param route, G10.10-T1 #1882 -- plus the per-collection **detail** + lifecycle surface `GET /ui/corpus/collections/{collection_key}` + `POST .../{collection_key}/probe` + `GET`/`POST .../{collection_key}/disable` + `POST .../{collection_key}/enable`: the detail page renders the full `DocCollection` read shape via `project_doc_collection` (the server-side-only `backend{type, ref}` rendered ONLY for a `tenant_admin` via `resolve_role_probe`, never the `ref` value for a plain operator), the re-probe calls the in-process `probe_collection` inside the route's `get_session` transaction and swaps the readiness card `#collection-readiness-card` on success / a `CorpusUnavailable`->503 alert leaving the row status unchanged (success-only write-back) / a `DocCollectionStateError`->409 alert, the slow-probe button carries `hx-disabled-elt`+`hx-indicator`, and enable/disable call the in-process `set_collection_enabled` (idempotent no-op, `DocCollectionStateError`->`409 invalid_collection_transition` legible alert) with disable fronted by an availability-destructive confirm modal and enable a plain button; the action sub-routes' extra literal segment + the literal `/register` route (included before this detail router) keep the bare `{collection_key}` GET from binding a literal as a key, G10.10-T2 #1883 -- plus the internal cited-source **view** route `GET /ui/corpus/chunks/{collection_key}/{chunk_id}`: the consistent view-source affordance for a citation whose source normalizes to an opaque `meho://docs/<collection>/<chunk_id>` ref (#132, no public URL). Before this, a `meho://`-ref citation on the search/ask cards was plain non-clickable text -- a dead end; now `_cited_chunks` (the ONE seam the retrieve, ask-success, and ask-fail-open paths all flow through, so Retrieve + Ask render the identical affordance for the identical doc) derives a `view_href` for a `meho://`-ref citation and the shared `chunk_cards` macro click-throughs the title to this internal detail view, while a public-URL citation keeps its outbound link (#1919 AC 2 unregressed) and a genuine no-source citation stays plain text. The `view_href` derivation lives in the UI layer (`routes._internal_chunk_href`), NOT in the shared `citation_links` resolver, so no `/ui` route shows up in the MCP / REST `ask_docs` citation payload. The detail route is read-only (a GET -- no CSRF): it resolves `collection_key` tenant-first (404 on unknown / cross-tenant via `resolve_doc_collection`), entitlement-gates on the same `meho-docs:<key>` capability the search path enforces (403 naming the missing capability + identity -- the T2 #1802 diagnostic shape), and renders the chunk's identity + provenance (its stable `meho://` ref + a link onward to the collection detail). It does NOT re-fetch the chunk body: the backend-agnostic `SearchBackend` interface has no fetch-by-id seam (`search`/`probe` only) and the retrieved body is already on the card -- a per-chunk re-fetch is a forward arm for when the interface grows a get-by-id method (mirrors the `stored_object` proxy forward arm in `citation_links`); the literal `chunks` segment + `{chunk_id:path}` converter (a chunk id can carry a `/`) keep the route unambiguous, G0.33-#2495 #2462; for a collection whose backend offers read, #3948 adds `POST` on the same path: a result card whose chunk carries a `read_handle` shows a "Read around this hit" form that posts the handle in the form body (never the URL) with the `csrf_token` form field, and the page then also renders the text around the hit through the shared `docs_search.read_docs` service -- HTML-escaped, with a "Show more" form for the `next` cursor and one neutral note for every read refusal after the `GET` view's 404 / 403 checks (an unknown collection is 404; a collection the person is not entitled to is 403); the `GET` view stays provenance-only), the real runbooks routes (G10.6-T1 #1382), and the real approvals routes (`GET /ui/approvals/badge` + `GET /ui/approvals` panel + `GET /ui/approvals/{id}` detail modal + `POST .../approve` + `POST .../reject` -- the bell/badge + approve/deny modal over a session BFF that calls the `approval_queue` service in-process, G10.7-T3 #1778), and the real scheduler routes (`GET /ui/scheduler` list + `GET /ui/scheduler/{id}` detail + `GET`/`POST /ui/scheduler/create` create modal + live `POST /ui/scheduler/validate-cron` cron preview + `GET`/`POST /ui/scheduler/{id}/cancel` terminal-confirm cancel -- the trigger control plane over a session BFF that calls `SchedulerAdminService` in-process; reads `operator`, writes `tenant_admin`, cancel fronted by a strong native-`<dialog>` confirm since it is terminal, G10.8-T6 #1826), the real agents routes (`/ui/agents` definitions list + detail + tenant_admin CRUD, G10.8-T1 #1825), the real agent-runs routes (`GET /ui/agents/runs` cross-agent run list + `GET /ui/agents/runs/{handle}` per-run detail/poll, operator-read, G10.8-T3 #1830), the real conventions routes (`GET /ui/conventions` kind-tabbed (operational / workflow / reference) summary table + an **always-on preamble token-budget banner** that surfaces the otherwise-silent overflow drop -- estimated/`DEFAULT_MAX_PREAMBLE_TOKENS` token math + every `dropped_slug` rendered in red with "agents never see this rule" copy, reflecting the full operational set regardless of the active kind tab -- + `GET /ui/conventions/{slug}` full-body detail rendered through the sanitised `render_markdown`; operator-read, calling the shared in-process `ConventionsService` (`list_conventions` / `get_convention`) so the budget arithmetic + `priority DESC, created_at ASC` ordering match the REST surface and T4's MCP preamble packer exactly; the literal `/ui/conventions` list route registers ahead of `/ui/conventions/{slug}` so T2's static-prefix write routes (`/create` + `/preview`) drop in without binding a literal as a slug, G10.12-T1 #1895), and the real operations launcher routes (`GET /ui/operations` picker + group browse + `GET /ui/operations/search` debounced hybrid search + `GET /ui/operations/descriptor/{id}` read-only detail drawer + `POST /ui/operations/preview` -- the in-drawer read-only request **preview** that renders the literal would-be HTTP request (`method` / `resolved_path` / `query` / `redacted_body`) for an HTTP-ingested op WITHOUT dispatching it, CSRF double-submit gated, calling `preview_operation` in-process; the in-envelope `status="error"`/`"unavailable"` faults render inline at HTTP 200 while the meta-tool's missing-target-name `ValueError` maps to an inline 400 -- `GET /ui/operations/run/{id}` + `POST /ui/operations/call` -- the confirm-gated **run** action (G10.9-T3 #1881): the run-confirm modal renders an unmissable `safety_level` / `requires_approval` banner over the target / params / optional `work_ref` inputs, and the CSRF-bound confirm POST calls `call_operation` in-process and renders the `OperationResult` envelope inline (`ok` shows the result or, on out-of-band spill, the `ResultHandle` metadata rather than a blob; `error`/`denied` shows `extras.error_code`; **`awaiting_approval`** shows the parked-request banner with `extras["approval_request_id"]` and a deep-link to `/ui/approvals/{id}` so a governed write is never a silent success). Run is operator-tier; the policy gate (not RBAC) moves a `requires_approval` op to `awaiting_approval`. A `destructive` op (#5015) gets a red banner and a preview step inside the run form: the Preview button posts the form to `POST /ui/operations/preview`, the preview fragment carries a hidden `preview_hash` input, and the Run sends it to `POST /ui/operations/call` so the op can wait for approval (the dispatcher refuses a destructive call without a matching hash, #3197); editing the target or params aborts a preview still in flight and clears the shown preview -- a session BFF over the `list_operation_groups` / `search_operations` / `describe_descriptor` / `preview_operation` / `call_operation` meta-tools called in-process; operator-read for browse/preview/run (no `tenant_admin` step), with the per-op `llm_instructions` prompt rendered only for `tenant_admin`, G10.9-T1 #1879 / T2 #1880 / T3 #1881), and the real Vault KV-browser routes (`GET /ui/vault` full-page browser + `GET /ui/vault/list` + `GET /ui/vault/read` + `GET /ui/vault/versions` -- the read-only secrets console, its own `vault` sidebar entry ("Vault"): a connector/target picker + a mount/path picker DEFAULTED to the operator's tenant prefix (`secret` mount + `tenants/<tenant_id>` path) so the default-on per-tenant guard's common case never trips, plus three independent HTMX swap regions. All four routes are GET (no CSRF gate -- the write surfaces T2/T3 add are the POSTs) and need the `operator` role (`require_ui_operator`; a `read_only` session gets `403 operator_required`); each dispatches one vault KV op IN-PROCESS via `call_operation` -- the SAME BFF pattern `/ui/operations` uses, because the Bearer-gated `POST /api/v1/operations/call` cannot be authed by a session cookie. The connector_id is `vault-1.x` (the `<impl_id>-<version>` id), sourced from `list_ingested_connectors` (`state == "ingested"`, vault product) NOT a hard-coded literal that drifts on a re-version; the bare slug `vault` is never emitted (it 404s through `parse_connector_id`), and a deploy with no ingested vault connector renders a "no Vault connector" hint, not a dead-end form. `list` renders child key NAMES only (Vault never returns values through the list endpoint), handling the set-shaped JSONFlux spill (`handle is not None`) as handle metadata + an out-of-band note rather than a huge blob -- mirroring the operations launcher's handle branch. `read` is the one deliberate, scoped un-redaction: the secret values reach the browser reveal-on-click (Alpine `x-data` toggle) + copy-without-logging (`navigator.clipboard` reads the in-memory value, no network/log round trip), but the BFF route logs ONLY op-id / status / handle-presence, NEVER the envelope `result` -- the dispatcher's audit/broadcast path already redacts the connector boundary (`vault.kv.read` is `credential_read`, aggregate-only on the feed; the audit row's visible `payload` carries op-id/params_hash/result_status, value-free, while the verbatim `raw_payload` is the redaction engine's re-derivation source governed by `redaction_manifest`). `versions` renders per-version metadata (created / deleted / destroyed), never values. A path outside `secret/tenants/{tenant_id}/` raises `VaultTenantScopeError` before any Vault round-trip; the dispatcher wraps it as `status="error"` with `extras.exception_class == "VaultTenantScopeError"`, rendered as a clear "outside your tenant scope" message, not a raw 403 envelope nor a 4xx (the structured fault rides on a 200). Read-only operator-tier; the routes are in two modules: `GET /ui/vault/read` (the value read) is in `ui/routes/vault/value_read.py` (`build_vault_value_read_router`), and the page, `list` and `versions` are in `ui/routes/vault/routes.py` (`build_vault_router`); the literal `list`/`read`/`versions` segments register before any future `{param}` route on the router, G10.18-T1 #1956) -- plus the Vault **status** view (`GET /ui/vault/status` seal/health/mounts panel + `GET /ui/vault/auth` auth-methods glance): the read-only diagnostics surface of the secrets console, reached from the KV browser's header "Status" link (it SHARES the `vault` sidebar entry, NOT a second top-level nav surface). `status` is content-negotiated on `HX-Request` (the same `_is_htmx` discipline the operations launcher uses): a normal navigation renders the full page (`extends base.html`, `active_surface="vault"`) with the seal/health/mounts panel server-rendered inline (populated on first paint, not blank-then-fetch) + an auth region that auto-loads its partial on `load`; an HTMX fetch (the Refresh button) renders only the `_status.html` partial. It dispatches three `vault.sys.*` reads -- `vault.sys.seal_status` (seal state + unseal progress t-of-n), `vault.sys.health` (reachable/sealed/serving + version, sharing the readiness-probe classifier), and `vault.sys.mounts.list` (the enabled secret backends) -- CONCURRENTLY via `asyncio.gather`, so one slow/unreachable read degrades a single card (via the shared `vault_envelope_error` macro) without blanking the panel; the mounts card additionally handles the set-shaped JSONFlux spill (`handle is not None`) as handle metadata, not a blob. `auth` dispatches `vault.sys.auth.list` and renders the enabled auth-method mount-paths ('token/', 'userpass/', ...) + their types -- method NAMES and config metadata ONLY, never a credential (the endpoint returns no values), with the same handle branch. Both routes dispatch IN-PROCESS via `call_operation` (the same BFF pattern as T1 / `/ui/operations`, reusing T1's `_resolve_operator` / `_vault_connector_id` helpers so the surfaces share one identity + connector-id + redaction code path); the `connector_id` is `vault-1.x` sourced from `list_ingested_connectors` (NEVER the bare slug `vault`, which 404s through `parse_connector_id`), and a deploy with no ingested vault connector renders a "no Vault connector" hint, not a dead panel. The four `vault.sys.*` reads are `safety_level="safe"`/operator-tier, so both GETs need the `operator` role (`require_ui_operator`) and no tenant_admin step and need no CSRF gate (reads only); the route module logs only op-id/connector-id/status/handle-presence, never the envelope `result` (the same redaction discipline T1 holds -- defence in depth, since these sys reads carry no secret payload). The literal `status`/`auth` segments are distinct from the T1 `list`/`read`/`versions` literals and the bare `/ui/vault` index, and `build_vault_status_router` is included immediately after `build_vault_router` (ahead of the stubs aggregate); there is no `{param}` route on the vault surface, so the first-match-wins lookup is unambiguous, G10.18-T3 #1958), and the real connector-**registry** routes (`GET /ui/connectors/registry` role-scoped list -- DISTINCT from the `/ui/connectors` **targets** list: it lists the ingested/typed/composite connectors via the in-process `list_ingested_connectors` (operator-scoped visibility: built-ins + the caller's tenant, never cross-tenant), with a `?status=staged|enabled|disabled|all` enum filter (the `all` sentinel, never `value=""`, since the `ConnectorStatusFilter` enum 422s out-of-range) + a `?product=` exact-match dropdown computed in the handler from the returned rows + a `?kind=typed|ingested-shim|profiled|profiled-but-unreviewed|all` authoring-mode enum filter (`_KindFilter`, `all` sentinel never `value=""`, narrowed in-process since `kind` is not a `list_ingested_connectors` argument) feeding a per-row **kind chip** projected from `ConnectorListItem.kind`/`dispatchable` (#1979) -- typed/profiled = dispatchable, ingested-shim = bare non-dispatchable shim, profiled-but-unreviewed = profile-backed-but-not-review-cleared (display-only, #1980); surfaced as its own `connectors-registry` sidebar entry ("Connectors") -- plus the confirm-gated per-row actions `POST /ui/connectors/registry/{connector_id}/enable|disable` + `DELETE /ui/connectors/registry/{connector_id}` which call the shipped REST `enable_endpoint`/`disable_endpoint`/`delete_endpoint` in-process (the `forms_router` pattern -- UI + REST share one validation + state-machine + audit path); read = `operator`, checked by `require_ui_operator` (a `read_only` session gets 403); `resolve_role_probe` only hides the write controls from non-admins, writes = `tenant_admin` via `resolve_operator_or_403`; every loosening verb (enable / disable) is fronted by a confirm modal naming the projected blast radius and delete is type-to-confirm surfacing the `enabled_operations_deleted` advisory; a `409 connector_scope_ambiguous` (the `candidates[]` envelope) or `InvalidStateTransitionError` `409` from the in-process handler renders an inline error panel against the row rather than a 5xx, and a successful verb re-renders the affected row via `hx-swap-oob` (a delete returns an empty OOB stub that removes the row); `{connector_id}` is the slash-free `<impl_id>-<version>` string so a plain `{connector_id}` param suffices (no `:path` converter), G10.13-T1 #1885) -- plus the connector-**ingest** modal + async job-poll (`GET`/`POST /ui/connectors/registry/ingest` + `GET /ui/connectors/registry/ingest/jobs/{job_id}`): the tenant_admin-only Ingest on-ramp (soft-hidden from operators) that parses a vendor OpenAPI spec into the registry from the web. The modal offers two mutually-exclusive `IngestRequest` shapes -- **catalog** (a dropdown read in-process from `catalog_endpoint`, each option marked **ships local spec/profile -- no upload** + `data-ships-local` when the `ConnectorSpecEntry` carries a MEHO-authored `spec_resource`/`profile_resource` shipped as package data, #1975/#1976/#1980, so a `--catalog` ingest of that row is self-contained) and **explicit quadruple** (`product`/`version`/`impl_id` + one-or-more `https://` `specs[].uri` rows; inline byte upload stays CLI-only) -- with a Dry-run toggle and a **Write scope** select (#2209) riding both modes: `global` (default, the omit-equals-global REST contract per #2085 -- `tenant_id` left unset) or `tenant` (a tenant-curated ingest); the form posts only the discriminator and the handler derives the UUID from the authenticated operator, never from the client; the submit builds exactly one shape (a handler pre-check renders a friendly inline error rather than the raw `catalog_entry_conflict`/underspecified 422) and calls `ingest_endpoint` **in-process** (the `forms_router` pattern, never the Bearer route), branching on the response: a dry-run renders the sync parse counts and writes nothing, a real ingest kicks the async job and seeds a self-polling `_ingest_job_status.html` fragment. The poll route calls `get_ingest_job_endpoint` in-process and self-polls via `hx-trigger="every Ns"` while `running`, dropping the directive on a terminal status (the htmx "stop returning the polling element" idiom, modelled on `agents/runs/_status_panel.html`); a `degraded` job shows the counts **and** the `ingested_not_dispatchable` reason (never a bare success), and a **404 after a pod restart** (jobs are process-local) renders a "job lost -- re-check the registry list" panel that **stops polling** rather than spinning forever. The catalog-resolution 422s (with `available_entries[]`), the explicit-shape 422s, the 400 spec-parse family, and `503 LlmClientUnavailable` all render as actionable inline panels via the T1 shape-generic `_registry_error.html` renderer; all three routes are `tenant_admin`-gated via `resolve_operator_or_403`, the submit is CSRF double-submit gated, and the route registration lives in `ingest_router.py` (the `forms.py`/`forms_router.py` render-vs-routes split), G10.13-T2 #1886) -- plus the connector-**review** drawer (`GET /ui/connectors/registry/{connector_id}/review` + `.../review/groups/{group_key}` + `POST .../review/groups/{group_key}/confirm-attributes` + `PATCH .../operations/{op_id:path}`): the per-op curation surface the registry row's "Review" button (operator-readable) opens. The drawer GET calls `get_review_endpoint` in-process (operator-read) and renders the `ConnectorReviewPayload` as a **collapsed per-group `<details>` accordion** (name / `review_status` / `op_count`), the drawer header carrying an authoring-mode **kind badge** projected from `ConnectorReviewPayload.kind`/`dispatchable` (#1979/#1971) that badges a profiled-but-unreviewed connector distinctly ("profiled -- staged", #1980; display-only) -- the **big-payload guard**: a thousands-op connector does NOT render its per-op rows on first paint, each group body lazy-loads via `hx-get=".../review/groups/{group_key}"` with `hx-get` + `hx-trigger="toggle[this.open], meho:review-groups-confirmed[this.open] from:body"` on the `<details>` element itself (the browser sends `toggle` to the `<details>` only, never to a child; the body loads each time the group opens, and an open group loads again after a bulk confirmation stored; `hx-target="find [data-group-body]"` puts the rows into the inner body). The group-body GET renders one group's ops; each op row carries inline controls (`safety_level` select / `requires_approval` + `is_enabled` toggles / `custom_description` field) that `PATCH .../operations/{op_id:path}` and re-render just that row (`hx-target="closest [data-review-op-row]"` + `hx-swap="outerHTML"`; never an `#id` built from the op id, because an op id with dots such as `vault.kv.read` would read as CSS classes), calling `edit_op_endpoint` in-process (the `forms_router` pattern, never the Bearer route). The **`{op_id:path}` converter is load-bearing** -- the natural key `f"{method}:{path}"` (e.g. `GET:/api/vcenter/cluster`) contains slashes, so it round-trips intact; it is the ONLY `:path` param in the connectors surface (`connector_id` / `group_key` are slash-free plain params). An `is_enabled=true` edit returning the `unreplaced_auto_shim` advisory renders it inline on the row (the edit still landed -- warnings never block); every loosening edit (enable / drop approval / relax safety) is confirm-gated (`hx-confirm`) while tightening edits apply directly. Read = `operator` via `resolve_role_probe` (per-op edit controls soft-hidden from non-admins, read-only badges shown instead), the PATCH = `tenant_admin` via `resolve_operator_or_403` + CSRF double-submit gated; a `409 connector_scope_ambiguous` (the `candidates[]` envelope) / `404` / `400` renders the shared `_registry_error.html` inline panel, not a 5xx; a refused edit (400, or the 403 for a tenant admin turning approval off) keeps its status and carries the `Meho-Review-Edit-Refused` header, and `static/src/app/review-op-edit-refused.js` (loaded on the registry page) swaps only that answer into the row's `data-review-op-error` slot, because htmx does not swap a 4xx answer by itself; the render-vs-routes split lives in `review_drawer.py` / `review_router.py`, G10.13-T3 #1887; the group body also shows who confirmed the attributes of the group's imported operations and when, or "Not confirmed", MEHO's suggestion per imported operation ("Suggested: read"), and for an admin one "Confirm as suggested" button -- `POST .../review/groups/{group_key}/confirm-attributes` in `review_attributes.py` needs a fresh sign-in (`console_run_auth`, the console check of a direct change); without one it answers a "Sign in again" panel and writes nothing, and with one it calls `confirm_group_attributes_endpoint` in-process and renders the group body again; the panel of a confirmation that stored nothing answers `200` with `HX-Retarget` to the result slot next to the button, because htmx does not swap a 4xx answer, #7327; and the "not confirmed" table that confirms many groups in one step -- the drawer loads `GET .../review/waiting-groups` after it opens (`review_bulk.py`, template `_review_bulk_confirm.html`): one row per group of the connector that still waits, for the product the drawer shows, with its operations, how many are switched on, and what "as suggested" stores in counts (read, change, delete, credential, address from the caller), groups with a delete, a credential or an address from the caller first; counts, suggestions and check values come from one read (`ReviewService.waiting_groups`); an Admin or a platform admin gets tick boxes, "select all" and one button that names the totals, except that a group with an operation whose suggestion has no delete answer has no tick box, its row says it needs a new import of the API file or the person's own answers, and a line above the table counts such groups (`static/src/app/review-bulk-confirm.js`, loaded with `defer` from the registry page); `POST .../review/confirm-groups` needs the CSRF token and a fresh sign-in and calls `ReviewService.confirm_groups_as_suggested`, which stores every ticked group in one transaction or nothing, with one audit row per group carrying `bulk: true`; the last line of the table, "Operations in no group", holds the imported operations of the connector that are in no group while one of them has an empty fact (`ingest/ungrouped_confirm.py`); opening it loads its operations (`GET .../review/ungrouped`, template `_review_ungrouped_ops.html`), and its tick box sends its check value as `ungrouped` in the same click, which stores their facts with one audit row for the line; each tick box sends `<check value>:<group key>`, and a group that changed since the page was built refuses the whole step (another copy of the connector, a group that is gone, an operation that joined or left, was switched on or off, or has another suggestion, or a new mark); a refusal is a `200` panel with `HX-Retarget` to `find [data-bulk-confirm-result]`; both confirm routes check the drawer's read role first and show a refusal that tells about the connector only to a person who may open the drawer, anyone else gets `403 operator_required`; a stored single confirmation fires `meho:review-group-confirmed` (`HX-Trigger`), on which the table loads again, and a stored bulk step fires `meho:review-groups-confirmed`, on which the open group details load again; the route reads the ticked groups from the form and takes no `resolve_role_probe` dependency, whose optional `session_ctx` FastAPI would read as the body; there is no REST route, CLI command or MCP tool for this step), and the real audit-query forensic console routes (`GET /ui/audit` filter form + first result page + `GET /ui/audit/results` filter-submit + forward-cursor "Load more" fragment -- the entry surface over unbounded `audit_log` history, surfaced as its own `audit` sidebar entry ("Audit"): a filter form (target / principal / op_id glob / op_class dropdown / result_status / `since`/`until` duration text / work_ref) over the in-process `audit_query.query_audit` substrate, dispatched with `tenant_id` from the validated session only (never a query param) so a foreign-tenant row can never surface; reuses the broadcast `OP_CLASS_BADGE_CLASSES`/`OP_CLASS_FILTER_OPTIONS` palette so audit rows colour-code identically to live-feed rows -- no duplicated colour map. Forward-only pager: the substrate cursor is forward-only (`AuditQueryResult.next_cursor`), so "Load more" threads the opaque `next_cursor` (distinct from the approvals surface's offset+over-fetch-one pager) and re-renders the pager OOB to advance it; there is no back button (paging back is re-run from page 1). Error mapping mirrors the REST route, never 5xx-ing on operator input: `InvalidCursorError`->reset to page 1 (treat a tampered/expired cursor as "start over"), `DurationParseError`->inline `since`/`until` field error, `UnsupportedFilterError`->inline error. One-click pivots per row: who-touched (a `target`-bound query) + by-work-ref (a `work_ref`-bound query), plus a **replay** deep-link to the T3 `/ui/audit/sessions/{session_id}/replay` surface that is `TENANT_ADMIN`-only (the replay route is `tenant_admin`-gated #1844) -- rendered enabled only via the `runbooks/routes.py` `_resolve_role` fail-soft role lift, disabled-with-tooltip for a plain operator; the literal `/ui/audit/results` route registers ahead of the `/ui/audit` page route (and any future `{param}` route T2/T3 add) so the literal segment is never bound as a slug; operator-read, G10.15-T1 #1944 -- plus the row **detail drawer** + **my-recent** quick view (`GET /ui/audit/show/{audit_id}` drawer fragment + `GET /ui/audit/my-recent`): the drawer resolves one row in-process tenant-scoped (the shared `fetch_audit_row`, a missing/cross-tenant id -> the `_drawer_not_found.html` fragment at **404**, never 403/200 -- the same never-reveal posture the REST `show` route holds) and reuses the broadcast `ui.routes.broadcast.aggregate_gate` (`AGGREGATE_ONLY_OP_CLASSES` + `is_aggregate_only`, the SAME `{credential_read, credential_mint, audit_query}` set the broadcast event drawer enforces -- the gate was lifted into the shared `aggregate_gate` module so there is NO second copy of the op-class set; a sensitive op or a `broadcast_detail_effective="aggregate"` row renders the 🔒 placeholder and NO payload, otherwise strips `INTERNAL_PAYLOAD_KEYS` and renders the request payload), and surfaces lineage deep-links (a `TENANT_ADMIN`-gated replay link to the T3 `/ui/audit/sessions/{id}/replay` surface -- disabled-with-tooltip for an operator via the `_resolve_role` fail-soft lift -- and a parent-row deep-link that re-opens the drawer on `parent_audit_id`). The page route accepts a `?audit_id=` deep-link that pre-renders the drawer into the `#audit-drawer` slot (a bad id degrades to "no open drawer", never a page 404), and every result/my-recent row carries a "details" affordance that `hx-get`s the drawer. `my-recent` binds `principal_sub=session.operator_sub` (exact match on the user id -- OPERATOR-self-scoped: a peer operator's rows are never reachable, #4668) over a fixed 24h window, rendered through the SAME `_results_rows.html` partial so each row opens the drawer; the literal `/ui/audit/my-recent` registers BEFORE `/ui/audit/show/{audit_id}` so it is never bound as an `audit_id` slug, G10.15-T2 #1945) -- plus the **session replay tree** (`GET /ui/audit/sessions/{session_id}/replay`): the `TENANT_ADMIN`-gated forensic surface that reconstructs one agent session's chronological parent/child lineage as a nested tree. Replaying an arbitrary session reconstructs another principal's full trace, so it is the ONE audit surface that is admin-only on read (matching the REST replay route's `_require_tenant_admin` gate #1844 + the MCP `meho_audit_replay` posture): the role is lifted via the same fail-soft `_resolve_role`, and a `read_only`/`operator` (or any failed lift) renders the `_replay_forbidden.html` fragment at **403** ("session replay is a tenant-admin forensic action"), never the tree. The tree is built **in-process** reusing the SAME count-first 413 guard the REST route runs -- the backend `_count_session_rows` runs a cheap tenant-scoped `count(*)` over the session anchor BEFORE any tree is built, and only when the count is within the backend `_REPLAY_ROW_CAP` (imported from `api/v1/audit.py`, single-sourced -- NOT a duplicate `10000` literal) does `audit_query.replay_session` materialize the `ReplayNode` forest. **Over-cap fallback**: when the count exceeds the cap the recursive build is skipped entirely and `_replay_over_cap.html` renders the over-cap notice + a one-click pivot to the T1 flat query pre-filtered by `agent_session_id` (`/ui/audit?agent_session_id=<id>` -- the same redirect the CLI turns the 413 into), never an enormous tree. The forest renders via `_replay_tree.html` (Jinja `{% for ... recursive %}` over `depth`+`children`); each node reuses the T1/T2 row look (the broadcast op_class badge palette) and its "details" affordance `hx-get`s the **T2 drawer** (`/ui/audit/show/{id}` into `#audit-drawer`), so the per-node aggregate-only 🔒 gate applies on click (a `credential_read`/`audit_query` node never shows its payload). An unknown/foreign/empty session renders the empty state (`root=[]`), **never a 404** (the never-reveal posture). `tenant_id` derives from the validated session only; the distinct `/ui/audit/sessions/` prefix + the trailing literal `/replay` segment make `{session_id}` the second path segment so it can never bind as a `show/{audit_id}` slug or shadow `my-recent`, G10.15-T3 #1946), and the real account surface routes (`GET /ui/account` whoami page, open to every signed-in role (also `read_only`) + `POST /ui/account/sessions/revoke-others` + `POST /ui/account/sessions/revoke` -- the self-service identity + active-session surface reached from the sidebar account chip, NOT a sidebar entry: the page renders `operator_sub` + the `session_tenant` chip shape + the **live** `tenant_role` lifted through the connectors `_lift_operator` JWT re-verify path (so a same-session demotion shows; fail-soft to `unknown` on a JWKS hiccup, never 5xx) + the current session `expires_at`, plus the caller's own active-session list (`list_active_sessions`) with a "This device" badge on the current row. The list, and both revokes, are scoped by the person (`operator_sub`) only, in every tenant: a tenant switch keeps the same `web_session` row, so a session of the same person in another tenant is listed with its tenant and is signed out by `revoke-others` (`revoke_other_sessions`), which spares only the current session. The page holds no session id (the session id is the session cookie value): each row is named by its session ref (`ui/auth/session_ref.py::session_ref`, the first 12 hex characters of an HMAC-SHA256 of the id keyed with `UI_SESSION_ENCRYPTION_KEY`), and the single revoke takes it as the `session_ref` form field (`hx-vals`), never in the URL. The route looks the ref up only among the caller's own active sessions BEFORE calling the ownership-blind `revoke_session`; an unknown, missing or another person's ref answers 404. Self-revoke of the current session returns an `HX-Redirect` to `/ui/auth/login` (the self-logout footgun -- the "This device" confirm modal carries an explicit warning); CSRF double-submit gated, G10.11-T1 #1892). Console log lines name a session by the same `session_ref` field, never by its id, so log lines of one session still match each other and the Account page row, and the real satellite-runner fleet route (`GET /ui/runners` -- the read-only fleet page for Initiative #2415's push-only runner gateway, its own `runners` sidebar entry ("Runners"): one row per registered runner principal via the in-process `RunnerPrincipalService.list_` (the SAME accessor the Bearer `GET /api/v1/runner-principals` route uses, `include_revoked=True` so a decommissioned runner still renders) joined to the per-runner `runner_assignments.stale_at` dead-man marker via `gateway/repository.py::get_stale_markers`, projected to a derived liveness badge -- `revoked` (neutral) / dead-man `unknown` (reusing the checks five-state `state_badge_class("unknown")` ghost badge, #2506) / `live` -- plus a relative `last_seen_at`; liveness is rendered from persisted state, NEVER recomputed client-side. The single GET serves the full page on a normal navigation and the `runners/_table_rows.html` fragment on `HX-Request` (the 30s auto-refresh poll), the same `_is_htmx` discipline the checks / operations surfaces use. Both reads are tenant-scoped from the validated session (no query param carries a tenant id, so a foreign tenant's runners never render); read-only operator-tier -- register / revoke stay on `meho runner-principal` (#2502), so no CSRF gate and no write controls. One literal route, no `{param}` sub-path, included before the stubs aggregate so its concrete path wins the first-match-wins lookup, I2415-T2589 #2589), and the real Sensor-registry route (`GET /ui/sensors` -- the read-only registry page for Initiative #2416's check layer, its own `sensors` sidebar entry ("Sensors"): one row per registered Sensor via the in-process `SensorAdminService.list_` (the SAME accessor the Bearer `GET /api/v1/sensors` route uses, carrying the same `status` / `cadence_kind` filters) projected via `sensors/views.py::project_sensor_to_row` to the identity (`name` / `connector_id` / `op_id`), a rendered cadence label, and the latest-result projection -- `last_state` reuses the checks five-state `state_badge_class` badge (#2506, no new state vocabulary), plus `last_value` / relative `last_evaluated_at` / `state_since`. Closes the #2416 gap where a registered-but-uncomposed Sensor was invisible (only `/ui/checks` Dashboard members rendered). The `status` (active / paused) + `cadence_kind` (interval / cron) filters are DaisyUI selects that `hx-get` the route and outerHTML-swap only `#sensors-table-body`, round-tripping via query params (`hx-push-url`) so the filtered view is shareable and clamped server-side to the closed vocab (a stale param renders unfiltered, never 422); the table arms the same 30s auto-refresh poll as checks / runners, carrying the active filters via `hx-include`. Reachable from the `/ui/checks` header link. Tenant-scoped from the validated session (no query param carries a tenant id); read-only operator-tier -- create / delete stay on `meho sensor` (#2503), no per-Sensor detail (no REST GET-by-id, by design), so no CSRF gate and no write controls. One literal route, no `{param}` sub-path, included before the stubs aggregate so its concrete path wins the first-match-wins lookup, I2416-T2591 #2591). All surfaces now ship real routers, so the stubs aggregate is empty; real routers are still included **before** the stubs so their concrete paths win the first-match-wins lookup (the literal `/ui/approvals/badge` is registered ahead of the `/ui/approvals/{request_id}` slug for the same reason; the scheduler router registers its literal `/ui/scheduler/create` + `/ui/scheduler/validate-cron` ahead of the `/ui/scheduler/{trigger_id}` detail slug; the agent-runs router is included ahead of the agents router so `/ui/agents/runs` is not captured by `/ui/agents/{name}`; the connector-registry list + per-row action routers are included ahead of the connectors detail router so the literal `/ui/connectors/registry` is not captured as `/ui/connectors/{name}`, and the connector-ingest router is included ahead of BOTH the per-row action router (so the literal `/ui/connectors/registry/ingest` is not captured as `/ui/connectors/registry/{connector_id}`) and the detail router (so it is not captured as `/ui/connectors/{name}`); the connector-review router is likewise included ahead of the detail router so its `/ui/connectors/registry/{connector_id}/review*` + `/operations/{op_id:path}` routes are not captured as `/ui/connectors/{name}` (each carries a literal segment after `{connector_id}` so it is unambiguous against the `.../{connector_id}/enable` action siblings, and the per-op route is further `PATCH`-method-distinct); the operations launcher's `{param}` routes sit under the distinct `/ui/operations/descriptor/` + `/ui/operations/run/` prefixes so the literal `/ui/operations/search` never binds as a descriptor id, and the literal `/ui/operations/preview` + `/ui/operations/call` are `POST`s so they cannot collide with the GET slug routes). |
| `meho_backplane.ui.query_filters` | Shared empty-string→`None` coercion for HTMX filter `<select>` query params (#1963). The list-view filter selects render an "All" `<option value="">`; HTMX submits that empty value verbatim, which fails a `Literal[...] \| None` / `StrEnum \| None` `Query` and 422s — and HTMX won't swap a 4xx, so the filter silently no-ops. `EMPTY_STR_TO_NONE` (a `pydantic.BeforeValidator`) maps `""→None` **before** the literal/enum check, so "All"/cleared returns 200 unfiltered while an out-of-vocabulary value (`?status=bogus`) still 422s. Apply it as `status: Annotated[_Filter \| None, EMPTY_STR_TO_NONE, Query()] = None` — the `Query()` MUST live **inside** `Annotated` (not as the `= Query(default=None)` default): with `from __future__ import annotations` in force across the route modules, FastAPI only recovers the `BeforeValidator` from a stringised annotation when `Query()` is an `Annotated` member. Wired on the runbook-runs / runbook-catalog / scheduler / agent-runs / topology table filters. The alternative encoding — an in-vocabulary `all` sentinel enum member (`value="all"`, never `value=""`), as the connector-registry `ConnectorStatusFilter` uses — sidesteps the same trap without this validator. `str \| None` filter params don't need it (empty string is a valid `str`). |
| `meho_backplane.ui.csrf` | T5 (#866) double-submit-cookie CSRF middleware on state-changing `/ui/*` requests (POST/PATCH/PUT/DELETE). Signed-double-submit per OWASP -- the token is `hmac_sha256(session_secret, session_id || nonce) + "." + nonce`, and (Task #2345) the nonce is *derived deterministically from the session* rather than freshly random, so the token is **session-stable**: re-minting on any render returns the identical value and it only changes when the session rotates at an auth boundary. That removes the rotate-on-render vs reuse-the-live-cookie drift that used to 403 the 3rd write of a session. The cookie is JS-readable (`meho_csrf`) so HTMX can echo it in `X-CSRF-Token`. Mismatch / missing token / forged signature -> 403. Read-only methods + out-of-prefix paths pass through. |
| `meho_backplane.ui.security_headers` | Pure-ASGI `UIFramingHeadersMiddleware` (clickjacking-defence hardening, #101 row L12). Stamps every `/ui/*` response with `Content-Security-Policy: frame-ancestors 'none'` + `X-Frame-Options: DENY` (the two OWASP-recommended anti-framing headers; both are sent for defence-in-depth + legacy-browser support). Registered outside every other middleware except `RequestBodyLimitMiddleware` in `main.py` so the headers land even on `UISessionMiddleware`'s 302-to-login -- a framed login page is itself a clickjacking surface. `/ui/`-scoped by construction: out-of-prefix `/api/*` / `/mcp` JSON responses pass through unstamped. The CSP is `frame-ancestors`-only -- deliberately NOT a full content-security policy (broadening to `script-src`/`style-src` would risk breaking the HTMX + Alpine + inline-script render). Uses `MutableHeaders(scope=message).setdefault(...)` on `http.response.start` (Starlette's own header-stamping recipe) so a route that ever sets its own `frame-ancestors` CSP keeps its value. |
| `meho_backplane.ui.auth` | BFF auth subpackage. T3 (#864) landed `session_store` (encrypted token custody + RFC 9700 refresh-token rotation); T4 (#865) lands `/ui/auth/{login,callback,logout}` + session middleware; G0.25 (#1694) wires the rotation primitive into the request path (`refresh` + `errors` modules). |
| `meho_backplane.ui.auth.session_store` | Fernet-encrypted server-side session storage. `create_session`, `load_session`, `load_session_for_update` (side-effect-free `SELECT ... FOR UPDATE` variant for the refresh path, G0.25 #1694), `revoke_session`, `rotate_refresh` against the `web_session` Postgres table. `rotate_refresh` optionally extends `expires_at` by a refreshed token's lifetime (`new_lifetime=`), monotonic and clamped to `created_at + ui_session_absolute_lifetime_seconds`, and accepts a caller-supplied clock (`now=`, default wall clock) so a caller that pre-checks `expires_at` (the inline refresh path) shares one reading with the internal replay gate -- two independent clock reads would leave a microsecond gap where the gate's "expired" branch self-deadlocks on the caller's own row lock. Replay of a used refresh token revokes the session and writes a `ui.session.refresh_replay` audit row on a dedicated transaction so the security signal survives caller rollback. `list_active_sessions(operator_sub)` returns the person's live sessions in every tenant (own `operator_sub`, `revoked_at IS NULL`, `expires_at > now()`, ordered `last_seen_at DESC`) as token-free `ActiveSessionRow` projections (the Fernet ciphertext columns are never read for a metadata listing) and `revoke_other_sessions(operator_sub, keep_session_id)` soft-deletes every active session of the person, in every tenant, except the current one -- both back the Account surface (G10.11-T1 #1892) and take `operator_sub` from the validated session context, never a form field. |
| `meho_backplane.ui.auth.flow` | OAuth 2.1 + PKCE client primitives layered on authlib's `AsyncOAuth2Client`. `build_authorization_request` mints the Keycloak redirect URL (S256 PKCE + RFC 8707 `resource` parameter; with `fresh_sign_in=True` also `prompt=login` and `max_age=0`, so Keycloak asks for the credentials again also in a remembered browser), mints a second per-flow `browser_binding` secret (login-CSRF defence, F10 #272), and registers the verifier + binding + `return_to` in a server-side `PKCEVerifierStore`; it returns `(url, state, browser_binding)`. `exchange_code_for_tokens` pops the pending flow, **rejects it (`browser_binding_mismatch`) when the callback's replayed binding is missing or does not match — before the token exchange** (constant-time `hmac.compare_digest`), then exchanges code+verifier at the token endpoint. `resolve_oidc_endpoints` caches the discovery doc on the same TTL the JWKS cache uses. |
| `meho_backplane.ui.auth.routes` | FastAPI `APIRouter` for `/ui/auth/{login,callback,logout}`. `build_router()` returns the router for T5 to mount. Login sets the short-lived `browser_binding` cookie (`login_binding_cookie_name(state)` = `meho_ob_<sha256(state)[:32]>`; `HttpOnly; Secure; SameSite=Lax; Path=/ui/auth; Max-Age=<flow TTL>`) — `Lax`, not `Strict`, so it survives the cross-site top-level callback navigation from a separately hosted Keycloak; the per-`state` name lets concurrent logins from one browser bind independently. Callback reads that cookie, passes it to `exchange_code_for_tokens` for the binding check, verifies the access token through the chassis JWT chain (`verify_jwt_for_audience`) so the BFF inherits issuer / audience / sub / tenant_id / tenant_role checks, sets `__Host-meho_session` (`HttpOnly; Secure; SameSite=Strict; Path=/`, no `Domain`), and clears the single-use binding cookie on success. `GET /ui/auth/logout` changes nothing: it shows a small "Sign out" page (`auth/sign_out.html`) whose button posts the CSRF token, and sets the matching `meho_csrf` cookie; with no session cookie it 302s to `/ui/auth/login`. `POST /ui/auth/logout` (CSRF-checked like every `/ui/*` POST) revokes the session, clears the cookie, and 303s to Keycloak's `end_session_endpoint` (best-effort -- a missing endpoint falls back to a local `/ui/auth/login` redirect). So a link or image on another site cannot sign a person out. |
| `meho_backplane.ui.auth.middleware` | Pure-ASGI `UISessionMiddleware` for `/ui/*`. Loads operator identity from the session cookie on every request; 302s to login on missing/expired session (an htmx request gets `204` + `HX-Redirect` instead, with `return_to` taken from `HX-Current-URL`, the page and not the fragment; when the browser still sent a session cookie the login URL also carries `reason=session_ended`, #5518). Skips `/ui/static/*` (chassis assets) and `/ui/auth/*` (the BFF surfaces themselves). Per-request `UISessionContext` (frozen dataclass: `session_id`, `operator_sub`, `tenant_id`, plus `tenant_slug` + `tenant_name` populated from a same-transaction `tenant` PK lookup added by G0.15-T9 #1217) lands on `request.state.ui_session`; route handlers read it via `Depends(require_ui_session)`. Two role gates sit on top and share one load, verify and refresh chain (`_require_ui_role`): `require_ui_operator` (the `operator` floor; `read_only` gets `403 operator_required` on a read page and `403 insufficient_role` with the plain sentence on a change) and `require_ui_admin` (the `tenant_admin` floor). Both load + verify the stored access token through `meho_backplane.ui.auth.refresh`, so expired tokens silently refresh instead of 401ing (G0.25 #1694). `require_ui_read_operator` (`ui/routes/operator_read.py`) runs `require_ui_operator` and then returns a reader `Operator`. Most console pages, reads included, need the `operator` role, like their REST twins; a `read_only` session can open only the dashboard, account, tenant, memory, automation and approvals pages. After every successful row load the middleware also runs the drift-gated read-path revalidation (`meho_backplane.ui.auth.revalidation.revalidate_read_session`): past `ui_session_read_revalidation_seconds` (default 300; `0` = every request) without a validation, the stored token is re-presented to the JWKS-cached JWT chain -- an in-memory check on a cache hit, moving on to one reactive refresh only once the token is past `exp` -- and a terminal failure collapses to the same redirect-to-login as a missing session. This bounds IdP revocation / role-demotion lag on read renders to ~(access-token TTL + threshold) instead of the 10 h absolute session lifetime; the anchor is a process-local last-validated map (not `last_seen_at`, which active sessions bump every request, so a gap-based gate would never fire for exactly the sessions that matter). |
| `meho_backplane.ui.auth.refresh` | Inline token-refresh lifecycle (G0.25 #1694). `load_fresh_session` (proactive: refresh when the row is within 60 s of `expires_at`), `verify_access_token_with_refresh` (reactive: refresh once on the JWT chain's `token_expired`, re-verify), both funnelling into `refresh_session_tokens` -- the `SELECT ... FOR UPDATE`-serialised chokepoint that POSTs the RFC 6749 § 6 refresh grant (single attempt, 5 s timeout) and rotates the row via `rotate_refresh` (RFC 9700 § 4.14). Concurrent refreshes: first wins; the loser observes the rotated pair under the lock and skips its network call. Failures log `ui_auth_token_refresh_failed` (reason: `invalid_grant` / `network_error` / `timeout` / `malformed_response`) and raise `401 session_expired`; successes log `ui_auth_token_refresh_succeeded` (session_id, old/new expires_at, time_cost_ms). No token material in logs. The refresh performs zero `Set-Cookie` operations -- `meho_session` and `meho_csrf` stay byte-identical, so in-flight pages and their CSRF tokens survive a rotation (no #1706-class cookie desync). The seam serves **token-presenting** dependencies: `require_ui_admin` and `require_ui_operator` (both through `_require_ui_role`), the session middleware's drift-gated read-path revalidation (`meho_backplane.ui.auth.revalidation`), plus (G10.x #121) every per-route operator lift that re-verifies the stored access token to surface `tenant_role` / `sub` — `agents.operator`, `connectors.operator` (and the topology write gates that reuse its `lift_operator_from_session`), `memory.operator`, and the `kb` / `runbooks` / `operations` / `audit` / `keycloak` / `vault` route resolvers. Each calls `load_fresh_session` then `verify_access_token_with_refresh` (mirroring the `approvals` / `corpus` / `retrieval` precedent) rather than bare `load_session` + `verify_jwt_for_audience`, so no token-consuming `/ui/*` route 401s on an expired-but-refreshable token. The soft-fail role probes (`runbooks` / `audit` `_resolve_role`, the `agents` / `connectors` `resolve_role_probe`) keep their `try/except` → "no role" floor: a terminal `session_expired` from an unavailable refresh is absorbed there, never a 5xx. The dashboard tray is a recent-operations card that `recent-ops-refresh.js` reloads every 5 seconds. The broadcast stream `/ui/broadcast/stream` needs the `operator` role (`require_ui_operator`). |
| `meho_backplane.ui.auth.errors` | App-level `HTTPException` handler registered in `main.py` for the whole app (G0.25 #1694). Intercepts three recoverable shapes, for htmx requests and HTML navigations (`Accept: text/html`): (1) `401 session_expired` on `/ui/*` (G0.25 #1694) -> `302 /ui/auth/login?return_to=<path>&reason=session_ended` + `meho_session` cookie clear; an htmx request (`HX-Request: true`) gets the middleware's htmx answer instead, `204` + `HX-Redirect` to the same login URL with `return_to` from `HX-Current-URL` (#5518); (2) `400 authorization_state_expired` or `400 authorization_failed` on `/ui/*` (G0.29 #2089) -- a sign-in or passkey-touch link that cannot finish, raised by the login callback, the approval sign-in callback and the touch "finish" steps -> for a page load only (`is_document_navigation`), a `400` recovery page `auth/callback_failed.html` that says nothing was approved, with **Sign in again** (`/ui/auth/login`) and **Back to Approvals** (`/ui/approvals`) buttons; a page, not a redirect, because the installed console app has no address bar (no cookie touched); (3) `409 tenant_removed` on `/ui/*` (the token does not allow the session's tenant any more) -> `303 /ui/tenant?notice=removed`, or `204` + `HX-Redirect` for htmx. Non-HTML callers on either shape keep the structured JSON body (the `session_expired` case also clears the dead cookie). Every other HTTPException -- including the callback's token-endpoint `502` -- delegates byte-for-byte to FastAPI's stock `http_exception_handler`, so `/api/*` 401 codes and the non-recoverable callback errors are untouched. |

The Jinja2 `Environment` is a module-level singleton (constructed on
first `get_jinja_env()` call); the template cache it holds is keyed
by filename so a `uvicorn --reload` cycle picks up template edits
without an explicit cache flush.

## Build pipeline

Two artifacts ship in the backend image:

1. **Vendored JS** — `htmx.min.js`, `sse.min.js`, `alpine.min.js`,
   `cytoscape.min.js` with its layout plugins, and
   `codemirror-bundle.min.js`, plus the DaisyUI 5 `daisyui.js` plugin
   loaded by the Tailwind CLI.
   Committed to git under
   `backend/src/meho_backplane/ui/static/src/vendor/` with pinned
   SHA256s recorded in
   [`VENDOR.md`](../../backend/src/meho_backplane/ui/static/src/vendor/VENDOR.md).
   No build step; the files ship verbatim into the image as package
   data.
2. **Compiled CSS** — `static/dist/tailwind.css`, produced at image
   build time by the **Tailwind 4 standalone CLI binary**. The
   Dockerfile downloads the CLI by URL with a SHA256 check (mirroring
   the `kubeconform` install pattern in
   [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)).
   The download has a 30-second socket time limit, a 120-second limit on
   each whole try, and up to five tries, so a stalled or very slow
   connection fails the build in minutes instead of hanging until the CI
   job limit (#4167). The step selects the right arch by
   `$TARGETPLATFORM`, then runs:

   ```bash
   tailwindcss \
     -i "${UI_SP}/static/src/styles.css" \
     -o "${UI_SP}/static/dist/tailwind.css" \
     --minify
   ```

   `UI_SP` is the `meho_backplane/ui` folder of the installed package in
   `/app/.venv`.

   The class scan is driven by explicit `@source` directives in
   `styles.css` (`../../templates` + `./app`), not Tailwind 4's
   automatic content detection; no `tailwind.config.js` exists. The
   explicit sources are load-bearing: the CLI runs against the
   *installed* package tree in the runtime venv, whose `.venv` path is a
   dot-directory automatic detection skips, and that detection is rooted
   at the CLI's cwd (the image `WORKDIR`), not at `styles.css`. Relying
   on it shipped a utilities-less bundle once the image stopped copying
   the source tree to the build cwd (#3627). The Dockerfile step then
   asserts the compiled output clears a **60 KB size floor** (the #3647
   empty bundle was ~35 KB, a healthy one ~150 KB) **and** carries
   several distinct console selectors (`.btn`, `.card`, `.drawer`,
   `bg-base`, `badge-error`) — the class checks, not the coarse floor,
   are the load-bearing guard, since a scan that reaches no templates
   emits zero of them (#3828). `grep`-ing a single class alone could not
   catch a partial scan. DaisyUI is loaded via
   `@plugin "./vendor/daisyui.js"` in `styles.css` itself.

   `static/dist/` is `.gitignore`'d — only built artifacts live
   there.

### Local dev workflow

To open the console with a login, use `backend/dev/run.sh`, as described
in [Run the web console](../../backend/README.md#run-the-web-console).
It runs the two commands below for you, migrates the database first and
adds a dev login. The app started below has no dev login: `/ui/` pages
send you to the Keycloak login, which fails with
`ui_oauth_not_configured` unless a Keycloak client is set up.

The same standalone CLI runs locally in watch mode alongside
`uvicorn --reload`. The commands use the binary that
[Run the web console](../../backend/README.md#what-you-need) downloads
into `backend/dev/bin/`; a `tailwindcss` from Homebrew does not work here.
Started this way, nothing migrates the database: after a pull with new
migrations, run `uv run alembic upgrade head` in `backend/` first.

```bash
# Terminal 1 -- watch + recompile on template edits
backend/dev/bin/tailwindcss \
  -i backend/src/meho_backplane/ui/static/src/styles.css \
  -o backend/src/meho_backplane/ui/static/dist/tailwind.css \
  --watch

# Terminal 2 -- backplane in reload mode
cd backend && uv run uvicorn meho_backplane.main:app --reload
```

The watcher writes to the same `static/dist/` path the image build
populates; no `npm` / `pnpm` / `node` enters this loop. The Tailwind
download (~38 MB binary) is the one-time cost.

## Session storage (Task #864)

The BFF (Backend-for-Frontend) shape locked by
[decision #11](../decisions/locked-decisions.md) keeps tokens
server-side. Task #864 ships the storage substrate the
upcoming T4 login flow writes to:

- **`web_session` Postgres table** — migration
  [`0013_create_web_session.py`](../../backend/alembic/versions/0013_create_web_session.py).
  Columns: `id` (UUID PK, the cookie value the browser holds),
  `operator_sub` (Keycloak `sub` claim), `tenant_id`,
  `created_at`, `expires_at`, `access_token` (bytea, Fernet
  ciphertext), `refresh_token` (bytea, Fernet ciphertext),
  `last_seen_at`, `revoked_at` (nullable; non-null = soft-deleted),
  since migration `0133` (#5240) `tenant_chosen` and
  `can_switch_tenant` (see "Current tenant, picker and switch"),
  since migration `0176` (#6282) `approval_token` (bytea, Fernet
  ciphertext, nullable), and since migration `0192`
  `display_name` (see "Person's name on the session" below).
  Indexes on `operator_sub` and `expires_at` (future
  bulk-revoke / idle-sweep surfaces).
- **Person's name on the session** — `display_name` holds
  the `name` claim of the access token the login callback verified
  (`Operator.name`), for the console's user menu. What is stored and
  why:
  - **Encrypted like the tokens.** Fernet ciphertext under
    `UI_SESSION_ENCRYPTION_KEY`, the same key and envelope as
    `access_token`. The name is already inside `access_token` on the
    same row, so the column shows nothing a leaked row did not: with
    the key, the token already gave the name; without it, both are
    ciphertext. A plain-text column would have let a database dump
    without the key show names, so it is not plain text.
  - **Only the `name` claim.** No fallback to `preferred_username`
    or `email`: those are login identifiers, not names. `NULL` when
    the token had no `name` claim.
  - **Written at login only.** A token refresh keeps the stored
    name. A person renamed in Keycloak sees the new name after the
    next sign-in. Sessions from before migration `0192` have no name
    until the person signs in again.
  - **Kept as long as the tokens.** Nothing deletes `web_session`
    rows today (`revoked_at` is a soft delete; the `expires_at` index
    is for a future sweep). The name lives and goes with the tokens
    it came from; that sweep will remove both.
  - **Never the `sub` in its place.** With no name, pages that name
    the signed-in person show a neutral label (the user menu: a
    person icon and "Account"), never the `sub` or letters
    taken from it.
- **ORM model** — [`WebSession` in
  `db/models/principals.py`](../../backend/src/meho_backplane/db/models/principals.py).
  Mirrors the column shape; no helper methods (write-once /
  read-mostly).
- **Encryption** — every token write goes through one
  [`cryptography.fernet.Fernet`](https://cryptography.io/en/latest/fernet/)
  instance constructed from `UI_SESSION_ENCRYPTION_KEY` (URL-safe
  base64-encoded 32-byte key). Production deploys render this from
  Vault into the pod environment by the same chain that lands
  `DATABASE_URL` / Keycloak client secrets. Empty value =
  fail-fast: any session-store call raises
  `EncryptionKeyMissingError`. The key is process-wide
  (one-key-per-deploy in v0.2); rotation is a future Initiative
  (every active session becomes un-decryptable on rotation).
- **Refresh-token rotation** — `rotate_refresh` implements the
  [RFC 9700 § 4.14](https://datatracker.ietf.org/doc/rfc9700/)
  one-time-use contract. The happy path swaps both columns to
  fresh ciphertext on the caller's session; the replay path
  (mismatched / already-revoked / expired / missing session)
  revokes the row and writes a `ui.session.refresh_replay`
  `audit_log` row on a **dedicated session** so the security
  signal commits independently of the caller's transaction. The
  raised `RefreshReplayError` carries the revoked session id +
  the freshly-written audit row id so the caller (T4 refresh
  handler) can map both into the 401 + cookie-clear response.

T4 (#865) builds the login / callback / logout flow + the BFF
middleware on top of this substrate; T3 ships storage only.

## Login flow (Task #865)

The BFF login flow is OAuth 2.1 Authorization Code + PKCE against
the `meho-web` confidential Keycloak client (see
[`docs/cross-repo/keycloak-web-client.md`](../cross-repo/keycloak-web-client.md)).
Tokens stay server-side; the browser holds only the opaque
`__Host-meho_session` cookie.

The session cookie (`meho_backplane.ui.auth.session_cookie`):

- The name has the `__Host-` prefix. A browser keeps such a cookie only
  when it is set with `Secure`, with `Path=/` and with no `Domain`. So
  only the MEHO host can set it, and no other host under the same parent
  domain.
- `read_session_cookie(scope)` is the one reader. The session
  middleware, the CSRF middleware and logout all use it. A request that
  carries the cookie more than once counts as a request with no session:
  the middleware sends it to the login, the CSRF check answers `403
  no_session`, and logout revokes no row.
- A browser that sends only a cookie named `meho_session` has no
  session and signs in once.

Round-trip shape:

1. **Operator hits a `/ui/*` page unauthenticated.** The
   `UISessionMiddleware` finds no usable session and 302s to
   `/ui/auth/login?return_to=<original-path>`.
   `_safe_return_to` in `ui/auth/routes.py` checks the value. It is the
   one check for the console login and the approval sign-in. It uses
   the address only when its path is a plain path under `/ui/`: no `.`
   or `..` part, no empty part, no part that starts or ends with a
   space, no backslash, no character of the Unicode groups Other
   (control, format, unassigned and the like) or Separator
   except a plain space (also after one percent-decoding), every `%`
   followed by two hex digits, and no percent-encoded slash,
   backslash, dot or percent sign. Nothing is
   trimmed. The query is kept as it is and is not checked; a fragment
   is dropped. Any other value becomes `/ui/`.
2. **`/ui/auth/login`.** `build_authorization_request` generates a
   per-flow PKCE `code_verifier` **and an independent per-flow
   `browser_binding` secret** (login-CSRF defence, F10 #272), asks
   authlib to build the authorization URL (carries `code_challenge`,
   `code_challenge_method=S256`, and the RFC 8707 `resource` parameter
   set to `<backplane_url>/api`; with `?fresh_sign_in=1` also
   `prompt=login` and `max_age=0`, the login the approvals console
   links to when the session's sign-in is too old to approve), and
   registers the verifier +
   `browser_binding` + `return_to` in the `PKCEVerifierStore` keyed on
   `state`. The verifier and binding secret never leave the server
   except that the binding is *also* set as a short-lived `HttpOnly;
   Secure; SameSite=Lax` cookie on the initiating browser, scoped to
   `/ui/auth`, under a per-`state` name.
3. **Keycloak authenticates the operator.** Browser arrives at
   `/ui/auth/callback?code=...&state=...`.
4. **`/ui/auth/callback`.** `exchange_code_for_tokens` pops the
   pending flow from the store (single-use), then **rejects it before
   any token exchange when the browser did not replay the matching
   `browser_binding` cookie** (constant-time compare) — this is what
   defeats login CSRF, below. On a good binding it POSTs
   `code+code_verifier+client_secret` to Keycloak's token endpoint and
   returns the access + refresh tokens. The callback then validates the
   access token through the chassis JWT chain (`verify_jwt_for_audience`)
   so the BFF inherits issuer / audience / sub / tenant_id / tenant_role
   defences; on success it calls `create_session` to write the encrypted
   row, sets the `__Host-meho_session` cookie, and clears the now-consumed
   binding cookie.
5. **302 to the original `return_to`.** Operator lands on the page
   they were originally bounced from.

**A fresh sign-in in the console.** An approve in the console needs only
the session. These console steps need the session's own sign-in to be at
most `PER_ACTION_SIGN_IN_MAX_AGE_SECONDS` old (5 minutes by default):

- approving your own change of rights;
- approving a policy edit (`policy.op_edit`, `policy.op_remove_override`)
  that turns approval off or lowers a risk level;
- confirming a group of imported operations.

The check reads the sign-in time (`auth_time`) of the session's login, not
the `acr` mark (`auth/fresh_sign_in.py:has_fresh_sign_in`,
`ui/routes/approvals/sign_in.py`). When the sign-in is older, the console
shows "Sign in again" with the login link (`?fresh_sign_in=1`) and stores
nothing. Removing a block on your own login also checks the `acr` mark
([`principal-block.md`](principal-block.md)).

**The console approval sign-in (#6282).** The console's approval client
(`UI_KEYCLOAK_APPROVE_CLIENT_ID`, default `meho-web-approve`, the secret
of `meho-web`, bound to the approval sign-in flow) has its own sign-in.
`meho_backplane.ui.auth.approval_sign_in_routes` adds two
routes to the same router: `GET /ui/auth/approval-sign-in?return_to=…`
(needs a session; PKCE, `prompt=login`, `max_age=0`,
`acr_values=meho-approve`; the pending flow keeps the session id, so the
callback does not need the `SameSite=Strict` session cookie) and
`GET /ui/auth/approval-callback` (same `state` and binding-cookie checks,
code exchange with the approval client, JWT check, then the token is
kept Fernet-encrypted in `web_session.approval_token` only when `azp` is
the approval client and `sub` is the session's person). The Approve
button and the "Sign in again" panels link to the normal login with
`?fresh_sign_in=1` (`fresh_sign_in_url` in `ui/routes/approvals/sign_in.py`).
The normal login above does not change.

Expired-callback-state recovery (G0.29 #2089, Leg 1): the
authorization round-trip has a short window (the verifier-store TTL,
≤10 min). An operator who stepped away mid-login and completed the
Keycloak prompt after the window lapsed returns with a valid `code`
but a `state` whose verifier has expired. `exchange_code_for_tokens`
raises the recoverable class (`unknown_or_expired_state` /
`MismatchingStateError`), which the callback maps to a
`400 authorization_state_expired` -- a detail distinct from the
IdP-declined `authorization_failed`. For a page load the
`meho_backplane.ui.auth.errors` handler answers both codes with a
`400` recovery page (each with its own line, both saying nothing was
approved) and **Sign in again** / **Back to Approvals** buttons
instead of raw JSON; non-HTML / scripted callers keep the structured
body. The token-endpoint-unreachable `502` is not turned into that
page.

Per-flow state custody:

| What | Where | Lifetime |
| --- | --- | --- |
| `code_verifier` | Server-side `PKCEVerifierStore` keyed on `state` (`ui_pending_flows` table, Fernet-encrypted, row key is the SHA-256 of `state`) | One authorization round-trip (≤10 min) |
| `state` (CSRF) | On the IdP's authorization URL + echoed in callback | Same one round-trip |
| `browser_binding` (login-CSRF) | Server-side `PKCEVerifierStore` **and** a per-`state` browser cookie (`meho_ob_<hash>`, `HttpOnly` + `Secure` + `SameSite=Lax` + `Path=/ui/auth`) | Same one round-trip; cookie `Max-Age` = flow TTL; cleared on callback success |
| `__Host-meho_session` cookie | Browser, `HttpOnly` + `Secure` + `SameSite=Strict` | Session lifetime (seeded at login from access-token expiry minus 60s margin; extended by the sliding window and by every successful token refresh, both capped at `created_at + ui_session_absolute_lifetime_seconds`) |
| Access + refresh tokens | `web_session` row, Fernet-encrypted | Rotated in place on every silent refresh (#1694); the row -- and therefore the cookie value -- survives rotation unchanged |

The `code_verifier` deliberately does NOT live in a cookie -- a
verifier alongside the code on the redirect URI would defeat the
property PKCE protects (an attacker capturing one captures both).
Server-side custody is the whole point.

The pending flows (login, approval sign-in and passkey touch) live in the
`ui_pending_flows` table (migration `0213`), not in process memory, so
every backplane replica sees them: Keycloak may send the browser back to
any replica, and no sticky Ingress cookie is needed. The flow is
Fernet-encrypted with `UI_SESSION_ENCRYPTION_KEY`; the row key is the
SHA-256 of `state`. `pop` deletes and reads the row in one
`DELETE ... RETURNING`, so of two callbacks with the same `state` only one
gets the flow. A flow ends 10 minutes after it started (also after a
`put_back`); each new flow deletes the ended ones, and at most 10,000 flows
are kept (the oldest go first). A row that does not decrypt or has a wrong
shape counts as no flow (the callback answers `400`); a database error is
raised.

Login-CSRF browser binding (F10, #272): `state` + PKCE + the
server-side verifier map do not, by themselves, tie the flow to the
browser that started it. An attacker can authenticate their **own**
account, capture the resulting `code`+`state` callback URL, and induce
a victim to follow it; because the verifier map is keyed only on
`state` (which travels on that URL), the victim's browser would
complete the flow and receive a session for the **attacker's**
identity (login CSRF / session confusion -- the victim then works in
the wrong account). The fix binds each flow to its initiating
user-agent: login mints a second random `browser_binding` secret,
stores it in the pending flow, and hands it to the browser as the
short-lived cookie above; the callback must replay it, and
`exchange_code_for_tokens` rejects a missing or mismatched value
(constant-time `hmac.compare_digest`) **before the token exchange and
before any session is created**. The victim never holds the attacker's
binding cookie, so the induced callback fails closed. A binding
mismatch surfaces as the same recoverable `400
authorization_state_expired` as an expired `state` (it never
telegraphs the specific cause), so a page load still gets the
recovery page. The binding value is independent of `state`
(which is public on the URL) and is **not** the PKCE `code_verifier`,
so PKCE's server-only custody is intact. The cookie is `SameSite=Lax`,
not `Strict` like the session cookie, because the callback is a
top-level GET the IdP initiates -- cross-site for a separately hosted
Keycloak, where `Strict` would drop the cookie and break every login;
`Lax` is sent on exactly that top-level navigation and withheld from
every other cross-site context. Because the cookie name embeds a hash
of `state`, two concurrent logins from one browser bind independently
(neither clobbers the other's cookie), and each is single-use --
cleared on its own callback's success. This is distinct from the
post-session BFF read-revalidation of #149: that hardens an
**existing** session; this closes login CSRF **before** a session
exists.

Mid-session token refresh (G0.25 #1694): Keycloak's access token
(~5 min TTL) routinely dies long before the session row does --
the sliding extension keeps an active row alive for hours. When a
token-consuming dependency (`require_ui_admin`) finds the row near
expiry, or the JWT chain reports `token_expired`, the
`meho_backplane.ui.auth.refresh` module silently POSTs the RFC 6749
§ 6 refresh grant and rotates the row via `rotate_refresh`
(one-time-use, RFC 9700 § 4.14), serialised per session with
`SELECT ... FOR UPDATE`. The handler then runs against the fresh
token; the browser sees nothing. A failed refresh raises `401
session_expired`, which the `meho_backplane.ui.auth.errors` handler
maps to a `302 /ui/auth/login?return_to=<path>&reason=session_ended`
+ cookie clear for HTML requests, and to `204` + `HX-Redirect` (same
login URL, `return_to` = the page from `HX-Current-URL`) for htmx
requests (#5518). JSON callers keep the structured body -- never raw
JSON at a browser. The refresh path performs zero `Set-Cookie`
operations: `__Host-meho_session` (the row id) and `meho_csrf` (HMAC-keyed
on that id) are byte-identical before and after a rotation, so
already-rendered pages and their forms keep working -- the
cookie-rotation desync class #1706 diagnosed cannot occur here.

Session ended page (#5518): a login URL with `reason=session_ended`
does not go straight to Keycloak. `GET /ui/auth/login` then renders
`templates/auth/session_ended.html`: one plain line ("Your session
ended. Please sign in again.") and a "Sign in" button to
`/ui/auth/login?return_to=<same page>`. The button starts the normal
login, which lands the person back on the page they were on. The
reason is set by the refresh-failure handler above and by the session
middleware when the browser still sent a `__Host-meho_session` cookie but the
session is gone (1 hour without use, the 10-hour limit, revoked, or a
failed read-path revalidation). A first visit has no cookie and goes
straight to the login. Any other `reason` value is ignored.

Client-side session-expiry safety net (#122): a background htmx XHR
(the approvals badge poll, a form submit) that gets a `401` which the
server does not turn into an `HX-Redirect` (every `401` other than
`session_expired`) would be swallowed -- htmx 2.0.9's
default `responseHandling` classifies `[45]..` as
`{swap: false, error: true}`, so that 401 is a silent no-op: the target
container stays empty and the operator faces a dead control. The
app-shell script `static/src/app/session-expiry.js` closes that gap with
a single global `htmx:beforeOnLoad` listener on `<body>` (loaded from
`_head_assets.html` after `htmx.min.js`). htmx fires `htmx:beforeOnLoad`
for every response before any swap or redirect-header handling, and
`preventDefault()` there aborts htmx's entire response processing for
that request. The handler acts only on a `401` and on a `403` that
carries the `x-csrf-rejection-reason` header. A CSRF `403` gets a
"refresh the page and retry" banner with a reload button. A `401`
cancels the dead swap and reveals a fixed top banner ("Your session
expired -- please sign in again") with a link to
`/ui/auth/login?return_to=<encoded current path>` (matching the server
handler's `quote(full_path, safe="")` contract, accepted by the login
route's `_safe_return_to`). Every other status -- a `2xx` swap, a `422`
form-validation re-render, a role `403` without that header that a
form's `hx-on::response-error` handles -- returns early and flows through
untouched, so legitimate non-auth responses are never hijacked. The
banner is created once and reused, so a burst of failing background
polls cannot stack duplicates. This is the client-side recovery path
(Axis B); the refresh seam above reduces how *often* a 401 occurs
(Axis A).

Logout is a CSRF-checked `POST /ui/auth/logout`; `GET` only
shows the "Sign out" page with that form. The POST revokes the row,
clears the cookie, and 303s to Keycloak's
`end_session_endpoint` with `client_id` + `post_logout_redirect_uri`
pointing back to `/ui/auth/login`. The IdP-side hop is best-effort
-- the local session is already revoked when the redirect fires.
A revoked row never reaches the refresh path -- the middleware
bounces the next request to login before any token validation runs.

## Vendored asset versions

Current as of Task #863 (refresh procedure documented in
`VENDOR.md`):

| Library | Version |
| ------- | ------- |
| Tailwind CSS | 4.3.0 |
| DaisyUI | 5.5.20 |
| HTMX | 2.0.9 |
| htmx-ext-sse | 2.2.4 |
| Alpine.js | 3.15.12 |
| Cytoscape.js | 3.33.4 |

`htmx-ext-sse` (`sse.min.js`) is the SSE extension HTMX 2 split out of
core (HTMX 1 bundled it). It is loaded in `_head_assets.html` after
`htmx.min.js` and before `alpine.min.js` (script order matters — the
extension calls `htmx.defineExtension` at load). The broadcast live
feed and the agent run console need it: without it every `hx-ext="sse"`
wrapper is inert.

**Alpine component-registration ordering (#1692).** The vendored
Alpine CDN bundle auto-starts via `queueMicrotask(() =>
Alpine.start())` at the end of its own script task; the microtask
queue drains before the next deferred script executes, so any surface
script that registers components on `alpine:init` must appear BEFORE
`alpine.min.js` in document order (deferred scripts execute in
document order — the [Alpine extension
contract](https://alpinejs.dev/advanced/extending)). `base.html`
exposes a head-level `{% block component_scripts %}` rendered before
the `_head_assets.html` include for exactly this: the broadcast feed
and connectors detail pages inject their controller scripts there
(the standalone `wall.html` places the tag directly in its head). A
controller loaded from the body-end `{% block scripts %}` instead
registers its `alpine:init` listener after the event has fired —
`Alpine.data()` never runs and every `x-data` element referencing the
component renders dead (the v0.14.0 cycle-10 broadcast outage).
Plain-JS page scripts and heavy vendor bundles (Cytoscape, CodeMirror)
stay in the body-end block so they don't delay Alpine boot.

Every bump lands on its own `chore(ui): bump <library> to <version>`
PR so the supply-chain trail records each move (same discipline the
backplane Python base image already follows).

## Control flow (chassis)

`base.html` is the layout every page extends. Its structure (shortened):

```html
<html data-theme="evoila">
  <head>
    <script src="/ui/static/src/app/approvals-bell.js" defer>
    <script src="/ui/static/src/app/modal-dialogs.js" defer>
    {% block component_scripts %}{% endblock %}   <!-- Alpine.data() registrations; MUST precede alpine.min.js -->
    <!-- _head_assets.html include (shared with wall.html): -->
    <link href="/ui/static/dist/tailwind.css">
    <link href="/ui/static/brand/evoila-daisyui.css">  <!-- after the bundle: unlayered beats @layer base -->
    <link href="/ui/static/brand/evoila-tokens.css">
    <link href="/ui/static/brand/evoila-fonts.css">
    <script src="/ui/static/src/vendor/htmx.min.js" defer>
    <script src="/ui/static/src/app/csrf-token.js" defer>
    <script src="/ui/static/src/app/session-expiry.js" defer>
    <script src="/ui/static/src/app/page-tenant.js" defer>
    <script src="/ui/static/src/app/work-ref-refused.js" defer>   <!-- swaps in a refused ticket id search -->
    <script src="/ui/static/src/app/approval-step-refused.js" defer>   <!-- swaps in an approval step over its limit -->
    <script src="/ui/static/src/app/review-pick-copy.js" defer>   <!-- swaps in the "Pick a copy" dialog of the review drawer -->
    <script src="/ui/static/src/vendor/sse.min.js" defer>
    <script src="/ui/static/src/vendor/alpine.min.js" defer>
    <link href="/ui/static/shell/meho-topbar.css">  <!-- the top bar's own stylesheet, after the tokens -->
    <link href="/ui/static/shell/meho-error-bar.css">  <!-- the failed-update bar's, also after the tokens -->
    <script src="/ui/static/shell/js/meho-error-bar.js" defer>  <!-- says a failed update did not happen -->
  </head>
  <body data-meho-tenant="…">
    {{ top_bar("Operator Console", start=<menu button, lg:hidden>,
               notifications=approvals_bell("topbar"), user_name=…) }}
    <div class="drawer meho-console-drawer lg:drawer-open" x-data="{...}">
      <input id="meho-drawer-toggle" class="drawer-toggle">
      <div class="drawer-content">
        <main>{% block content %}{% endblock %}</main>
      </div>
      <aside class="drawer-side">
        <nav>…one link per entry of nav_surfaces…</nav>
        …tenant chip, {{ app_version }} and the ready/starting pill…
      </aside>
    </div>
  </body>
</html>
```

### The top bar

Every page that extends `base.html` starts with the MEHO family's shared
top bar: the `top_bar` macro from `meho_ui.shell` (meho-ui 0.10.0, its
`docs/components.md`, "The top bar"). It is the same bar automation and
Knowledge use. It shows, at every screen width:

- the MEHO logo and "Operator Console", linking to `/ui/`;
- the **approvals bell** in the bar's notification slot (see below);
- the **user menu**: the person's name and initials, with **Account**
  (`/ui/account`) and **Sign out** (`/ui/auth/logout`). The link opens the "Sign out"
  page; its button sends the CSRF-checked POST that ends the session.
  With no name it shows "Account" and a person glyph, never the `sub`.
  The bar computes the initials from the name itself: the first letters
  of the first two words ("Ada King Lovelace" is AK).
- below `lg` only, the **menu button** that opens the side menu, in the
  bar's `start` slot. It is the same `<label for="meho-drawer-toggle">`
  as before.

The bar renders what `base.html` hands it and reads nothing itself. No
app list is passed, so it shows no app switcher: how people move between
the apps is decided later.

**Its menus are native popovers** (`<button popovertarget>` and a
`[popover]` panel). Chrome 114 and Safari 17 were the first browsers to
support them, but the console supports Chrome 111 and Safari 16.4
(docs-site, "Install"). In those older browsers the closed panel would
always show and the name would do nothing. So
`static/src/app/topbar-popover-fallback.js` (loaded by `base.html`) opens
and closes the menus there: a click or Enter on the name opens the
panel, a second click, Escape or a click outside closes it, focus goes
back to the name on Escape, and the button's `aria-expanded` follows.
`styles.css` hides closed panels in those browsers, with an
`@supports not selector(:popover-open)` rule so no panel shows while the
page loads. Where popovers work, the script does nothing.
`tests/test_ui_topbar_popover_fallback_js.py` runs the script in Node
with and without popover support.

Its look is `meho-topbar.css`, plain CSS on the `--evoila-*` tokens,
served out of the installed meho-ui by the `/ui/static/shell` mount
(`ui.paths.shell_css_dir()`) and linked after `evoila-tokens.css`. Three
rules in `styles.css` place it in the layout: `.meho-console-topbar`
keeps the bar at the top of the window while the page scrolls; from `lg`
up the empty `start` slot is hidden; and `.meho-console-drawer` puts the
side menu under the bar (`top` and `height` from
`--meho-topbar-height`). Below `lg` the side menu still opens over the
whole page, bar included.

### The failed-update message bar

HTMX does not swap an error response. Its default response handling is
`{code: "[45]..", swap: false, error: true}`, so a 4xx or 5xx leaves the
target exactly as it was — no swap, no message, nothing. The control
looks like it did nothing, and the obvious response is to use it again,
which is the worst thing to do to a server that is already failing.

The bar says the action did not happen. It is the shared one, the same
the other two web interfaces load; its behaviour and full contract are
in the `meho-ui` package's `docs/components.md`. Here, three things
matter.

**It needs no markup.** `_head_assets.html` links
`meho-error-bar.css` after `evoila-tokens.css` (it reads every colour,
radius and focus value from those tokens) and loads
`meho-error-bar.js` with `defer`, after `htmx.min.js`. The script
listens for htmx's own error events, which bubble, so one copy covers
every element on every page. Nothing in the templates listens for those
events itself, and a test fails if one starts to.

**A new mount, before the stylesheet one.** `/ui/static/shell/js` serves
`ui.paths.shell_js_dir()`. The scripts are a sibling directory of the
stylesheets inside the package, so the broader `/ui/static/shell` prefix
also matches a script URL — and a Starlette mount miss does not fall
through to a later mount. Registered the other way round, every script
URL would be looked up inside `css/` and 404.

**A timer is not a person.** The console refreshes a dozen fragments on
a timer, and three more things poll without ever saying `every Ns`:
`recent-ops-refresh.js` on its two cards, and the shell's single
five-second timer in `approvals-bell.js`, which fires
`meho:approval-badge-poll`. The approvals badge listens for that event
directly, and `run-notices.js` listens for the same one and asks for
`GET /ui/runs/notices` with the notices box as its source. A bar for
each failed poll during an outage would bury an idle page in messages,
which is worse than the dead control this fixes. All of them carry
`data-meho-error-bar="off"` and go on reporting in place.

**Where the opt-out goes matters as much as whether it is there**, because
it reaches descendants. Two cards poll only while their run is live and
show their links only once polling has stopped, so the opt-out sits
*inside* the `{% if ... polling %}` branch: silent while it refreshes
itself, loud the moment there is something to click.

| Element | Polls while | Shows, once stopped |
| ------- | ----------- | ------------------- |
| `operations/_run_state.html` | `run.polling` | the approval links in `_result.html` |
| `approvals/_run_state.html` | `run.polling` | the waiting-request link |

**Two elements cannot have it both ways and stay loud.**
`memory/_cards.html` polls every 60s and holds the bulk form the whole
time; `approvals/_history_row.html` polls while its request is live and
shows its Review/View button either way. There is no branch to hang an
opt-out on without reaching a click, and a silenced click is the failure
this whole thing exists to end, so both keep the bar.

**The run-notices box is the same problem solved differently.** The
notices appended to it carry their own "View request" buttons, so the
opt-out cannot go on the box. Instead the poll asks from a hidden sibling,
`#meho-run-notices-poll`, which carries it: htmx reports the request's
*source* as `detail.elt`, so the timer is quiet while every click inside
the box still speaks. `run-notices.js` passes `source` and `target`
separately for exactly this reason.

### One message per failure

A page may answer a failed request itself — the memory create form does,
with a banner that names the status, sits beside the fields and keeps what
was typed, which is more use than the shared bar. It then has to hold the
bar back, and **the only thing that works is `data-meho-error-bar="off"`
on the form.**

Cancelling the event does not, and the reason is worth knowing because the
broken version looks right. htmx's `triggerEvent` dispatches an error
twice:

```js
let o = e.dispatchEvent(r);      // camelCase htmx:responseError, FIRST
const i = Bt(t);                 // the hyphenated name
if (o && i !== t) {              // only if the first was not cancelled
  const s = Xt(i, r.detail);     // a NEW event object
  o = o && e.dispatchEvent(s);   // htmx:response-error, second
}
```

An `hx-on::` attribute can only name the hyphenated one — HTML lowercases
attribute names, so the camelCase spelling cannot be written as an
attribute at all. A form cancelling its `hx-on::response-error` therefore
cancels the *second* object, after the bar has already acted on the first,
and the operator reads both messages. The attribute is read off the
requesting element and needs no event, so the dispatch order cannot
defeat it.

**An opt-out is blunt, so a page that takes one owes an answer for every
failure.** The attribute silences the bar for all of htmx's error events,
not only the one the page happens to handle. The memory form answers
three — `response-error`, `send-error` and `timeout` — because a kind it
did not answer would be a kind nobody answers: the operator clicks Create
while offline, nothing happens, and they click again. That is the dead
control this whole change exists to end, reintroduced in one element, and
it is invisible to every test that only reads markup. The three carry
different text: a connection that never arrived is not a server that did
not answer in time, and sending someone to check their network when the
server is simply slow wastes their time.

(`swapError` and `onLoadError` are not on that list: these forms post with
`hx-swap="none"`, so there is no swap to fail.)

**Two things that page then owes the operator**, and both were wrong
before they were right:

*Say who asked.* Not every request from inside a form is the form being
submitted — the memory body textarea posts a preview on every keystroke,
from inside the form, so its failures bubble to the same handlers. A
handler that does not read `detail.elt` reports a failed preview as a
failed save and tells the operator to retry a Create they have not
clicked.

*Keep the warning that matters in front of them.* The operator's text
survives a failed Create, so they carry on typing — and every keystroke
posts a preview from inside the form. Neither a failed preview nor the
`before-request` that precedes a successful one may clear or replace a
standing "the save was not confirmed" warning: that warning is the only
thing stopping a second Create, and losing it on the next keystroke is
quieter than any error. The form marks itself `data-create-unconfirmed`
after an unknown outcome and clears it only on a fresh submit, or when an
HTTP status says the server answered.

*Do not claim an outcome the page cannot know.* `POST /ui/memory/create`
persists and **then** answers — `remember` commits in
`memory/revisions.py`, and a later audit-write failure still returns 500.
So three failures leave the result genuinely unknown in the browser: a
send error, a timeout, **and a 5xx**. The memory may well exist.
"No changes were saved" is a claim the page cannot make there, and acting
on it — a second Create with the slug left blank, which auto-generates a
different one — writes a duplicate. Those two cases say the outcome is
unknown and point at the list instead. A **4xx** is the one that really
does know: the CSRF 403 is refused before the route runs and a 422 fails
validation before the write, so those messages stay as they are.

*Take a message down when it stops being true.* A recovered preview swaps
`#memory-create-preview`, which is outside the banner, so nothing else
clears it — the operator would read a fresh preview beside "the preview
could not be updated". The banner records whose message it is holding, and
a successful preview clears only its own. An unconfirmed-save warning is
untouched: the preview knows nothing about whether the memory exists.

The eight forms that swap their own 4xx body in with `hx-on::before-swap`
are fine for a different reason: each sets `event.detail.isError = false`,
which stops htmx firing the error event at all.

`tests/test_ui_error_bar.py` holds every half of this: each plain poll
must carry the opt-out; each conditional one must carry it inside the
branch and nowhere else, checked by rendering both states of the real
template; the timer-driven elements must carry it, and a third listener on
the timer event fails rather than quietly raising bars; the two loud
exceptions must still contain something driven by a click; a template that
answers for itself must hold the bar back by attribute, must answer every
kind of failure it thereby silences, and none may try to do it by
cancelling; and a `before-swap` handler that swaps a 4xx body
must clear `isError`.

`tests/test_ui_memory_create_error_js.py` runs the create form's **own
handler, lifted out of the template**, through those sequences: a lost
Create, then typing, then a failed preview. Reading the real code matters
here — a stand-in for its branching would agree with whatever the handler
decided.

`tests/test_ui_error_bar_js.py` runs the real `meho-error-bar.js` under
node against both of htmx's dispatches, and shows the difference directly:
with the attribute, one message; without it, two — even though the form
cancels.

**`session-expiry.js` does not collide with it.** It cancels at
`htmx:beforeOnLoad`, which stops htmx's response processing before any
error event fires, so a 401 or a CSRF 403 reaches its own banner and
never this bar.

The side menu keeps meho's own navigation: the surface links, the
tenant chip, the version and the readiness pill. The logo, the user menu
and the bell it used to carry are in the bar, so no control is on the
page twice. The phone-only navbar is gone: every page has one top bar.

The pages with their own `<html>` tag do not get the bar, as they never
had the console chrome: the tenant picker and its "Tenant not changed"
page (`tenant/choose.html`, `tenant/refused.html`, shown before a tenant
is chosen), the "session ended" page, the broadcast wall
(`broadcast/wall.html`) and the offline page of the installed app.

**The approvals count is live.** The bell's badge span
(`#topbar-approvals-badge`) `hx-get`s `/ui/approvals/badge` on `load`
(the first paint), on `meho:approval-badge-poll` (dispatched on `<body>`
every 5 seconds by the one `approvalsBell` timer in
`approvals-bell.js`, while the page is visible) and on
`meho:approval-bump` (after a decision). All three listen on `<body>`,
so moving the bell into the bar changed no wiring. A badge with only
`load` would paint once and then look exactly like "no new approvals";
`tests/test_ui_templates.py` pins all three triggers inside the bar's
slot.

Surface templates extend it via `{% extends "base.html" %}` and
override `{% block content %}` (and optionally `{% block page_title %}`).
HTMX partial responses don't extend `base.html`; they render the
fragment template directly.

The sidebar links come from the `nav_surfaces` list at the top of
`base.html`: 24 surfaces, from Broadcast to Audit. Every one has a real
route. No stub routes remain: `_SURFACE_STUBS` in `ui/routes/stubs.py`
is empty.

### Tenant chip (G0.15-T9 #1217)

The header's tenant chip used to render the stub literal
`tenant: (sign in to choose)` on a disabled `<select>` regardless of
whether the operator had a session — a leftover of the chassis
landing T5 (#866) ahead of the auto-select wiring. After #1217 the
chip's data source is the same `UISessionContext` the BFF middleware
attaches to `request.state.ui_session`: the JWT's `tenant_id` claim
is the operator's default tenant and is auto-selected at
session-create time by
[`_persist_session_from_tokens`](../../backend/src/meho_backplane/ui/auth/routes.py),
so the chip can always read it.

The plumbing is a Jinja2 context processor in
[`templating.py`](../../backend/src/meho_backplane/ui/templating.py),
`_ui_session_context_processor`, registered on the chassis
`Jinja2Templates` wrapper. The processor reads
`request.state.ui_session` and exposes a `session_tenant` template
variable (dict carrying `id` / `slug` / `name` / `can_switch`, or `None` on the
unauthenticated auth surfaces). `base.html` renders the chip
conditionally on `session_tenant is not none` and falls through
`name → slug → id` so a tenant row deleted out from under an active
session still produces a readable chip (the `web_session.tenant_id`
FK is intentionally soft; the chassis logs
`ui_session_tenant_row_missing` and serves the page).

That `name → slug → id` fall-through is a macro,
[`_tenant_label.html`](../../backend/src/meho_backplane/ui/templates/_tenant_label.html),
not a spelling each template repeats (#810). The dashboard header and
the broadcast feed subtitle printed the bare `tenant_id` until then —
a UUID says nothing about which tenant an operator is in, which is the
one thing on screen that matters when someone holds several tenants
and is about to run a write. Both now call the macro; the id stays in
`title=` so a support thread can still quote it.

The id also stays in the attributes that address the DOM —
`data-meho-tenant` on `<body>`, the per-tenant SSE bridge URL, the
`hx-*` targets. Those are read by the client JS and by routing, so
"show the name" applies to text only. `tests/test_ui_tenant_chip.py`
pins both halves: the name reaches the rendered text, and
`data-meho-tenant` still carries the UUID.

The processor also exposes `session_display_name` (the signed-in
person's name from the login token, see "Person's name on the
session"), `None` when there is no name or no session. The top bar's
user menu (`base.html`, see "The top bar") shows the name and its
initials, with an Account menu item linking to `/ui/account`
(G10.11-T1 #1892). It used to show the Keycloak `sub`; with no name it
now shows a person icon and "Account". The processor deliberately
exposes no `sub`: a page
that names the signed-in person must not fall back to an identifier.
The dashboard greeting and the "My recent activity" panel follow the
same rule; the account page shows the name and, in its own row
labelled "Subject ID", the `sub`. The user menu deliberately does **not** show the role
-- labelling it would cost a fresh JWT verify on every page render;
the live role is shown on `/ui/account` instead, where the route pays
that verify once.

The middleware itself
([`UISessionMiddleware`](../../backend/src/meho_backplane/ui/auth/middleware.py))
loads tenant slug + name in the same transaction as the session row
(a PK lookup on the tiny `tenant` table); both fields land on
`UISessionContext` so every render is IO-free at the processor seam.
With more than one tenant, or for a platform admin, the chip is a link
to the tenant picker (see "Current tenant, picker and switch" below);
otherwise it is a read-only label.

The chip is the visible face of a hard invariant: a console session
works in exactly one current tenant, stored on its `web_session` row,
and every tenant-scoped surface filters on `session_ctx.tenant_id` —
there is no query-param, referer, or instance-default tenant override
anywhere in `/ui/*`. Only the switch route changes the session's
tenant. That includes the approvals view: both the reads (bell count,
panel, history, detail modal) and the approve/reject **decision** POST
scope on the session tenant, so a cross-tenant request id is a 404 on
every one of them (`_load_for_tenant` in
[`operations/approval_queue.py`](../../backend/src/meho_backplane/operations/approval_queue.py)
maps a foreign id to `ApprovalNotFoundError` → 404, indistinguishable
from a missing row). An operator who signs in under one tenant therefore
cannot see or decide another tenant's approvals, and the header chip
always names the one tenant the page renders. `test_ui_approvals.py`
pins this end to end (read surfaces plus
`test_decide_cross_tenant_id_is_404_and_leaves_the_row_pending` for the
decision path).

The cascade symptoms the v0.7.0 dogfood flagged (`/ui/memory` showing
0 rows, `/ui/broadcast` empty despite live MCP activity) turned out
to be unrelated to the chip: the Memory and Broadcast routes already
scoped their queries by `session_ctx.tenant_id`. The chip's stub
placeholder was the only real defect; the empty-state observations
were a measurement artifact of the consumer running with seed data
that didn't match the active tenant. The `test_ui_tenant_chip.py`
suite pins the cascade contract (Memory and Broadcast surfaces both
render against the session tenant) as a regression guard.

### Current tenant, picker and switch (#5240)

One login can list several tenants (the `meho_tenants` claim). The web
session works in one of them at a time. Design:
`docs/decisions/2026-10-28-several-tenants-per-person.md`, section 2.
Admin guide: `docs-site/guides/several-tenants.md`.

**Where the tenant lives.** `web_session.tenant_id` is the session's
current tenant. Two columns (migration `0133`) go with it:

- `tenant_chosen` — `false` while a person with several tenants has not
  picked one after login.
- `can_switch_tenant` — `true` with more than one tenant, or for a
  platform admin. Only a hint for the sidebar; the switch checks the
  token itself.

**Every token check uses it.** `verify_access_token_with_refresh`
(`ui/auth/refresh.py`) passes the session's tenant to the shared tenant
choice of the REST and MCP paths
(`auth/current_tenant.py::select_current_tenant`), like a `Meho-Tenant`
header. So every lifted `Operator` (role probes, write gates, the
approvals and runbooks lifts) carries the role of the current tenant.
A session without a chosen tenant is checked with `allow_unchosen`.

Every gate that works in a tenant also passes `request_tenant`, the
tenant the session middleware loaded the request with
(`UISessionContext.tenant_id`). The gate loads the session row again;
when the row names another tenant by then (a switch in another browser
tab between the two loads), the check raises `TenantChangedError` (409,
"The tenant changed. Reload the page.", header `x-meho-tenant-changed`)
before any role is returned. So a write never runs in the old tenant
with the new tenant's role. Only the picker and the switch route check
without `request_tenant`.

**Login.** `_persist_session_from_tokens` checks the token with
`allow_unchosen=True`. With several tenants the row gets
`tenant_chosen=false` (and the first tenant as a placeholder), and the
callback redirects to `/ui/tenant`. With one tenant nothing changes.

**Picker and switch** (`ui/routes/tenant.py`, `ui/auth/tenant.py`):

- `GET /ui/tenant` — "Choose a tenant". A standalone page (no sidebar,
  no background requests). It lists the person's tenants with the role
  in each; a platform admin also sees every other existing tenant
  (role "Admin (platform admin)"). When the row still waits for the
  first choice but a refreshed token lists one tenant only, the page
  saves that tenant on the row first (`_settle_single_tenant`), so the
  dashboard link it then shows does not lead back to the picker.
- `POST /ui/tenant/switch` — a plain form with the CSRF token and the
  `tenant` field. It checks the token again (with a refresh on expiry),
  then once more with the wanted tenant. A tenant the token does not
  allow gives a 403 page and nothing changes. On success it writes the
  row, binds an audit row (`op_id` `meho.ui.tenant.switch`, payload
  `from_tenant_id`, `to_tenant_id`, `summary`, and `tenant_role_source`
  for a platform admin; the row lands in the new tenant) and redirects
  to the dashboard (`303 /ui/`).
- While `tenant_chosen` is false, `UISessionMiddleware` redirects every
  other `/ui/*` request to `/ui/tenant` (302, or 204 + `HX-Redirect`
  for htmx).

**Old browser tabs.** `base.html` puts the tenant a page was made for on
`<body data-meho-tenant>`. `static/src/app/page-tenant.js` sends it in
the `Meho-Tenant` header of every htmx request and as the hidden
`meho_tenant` field of every plain POST form (the run console's cancel
`fetch` sends the header too). `CSRFMiddleware` compares it with the
session's tenant, for read and write methods. A mismatch gives `409`
with `{"detail": "The tenant changed. Reload the page."}` and the header
`x-meho-tenant-changed`; nothing runs, and the script shows a reload
banner. A request without the marker passes, except a plain form: a
POST form whose token is in the form body, with no `Meho-Tenant` header,
must carry the `meho_tenant` field, or it gets the same `409`. The
switch route is not checked.

**Where a write comes from.** For POST, PUT, PATCH and DELETE under
`/ui/`, `CSRFMiddleware` also checks the browser's own origin headers,
before the token. `Sec-Fetch-Site` of `cross-site` or `same-site` gives
`403 csrf_token_invalid`. Without `Sec-Fetch-Site`, an `Origin` header
that is not MEHO's own origin gives the same `403`. With `BACKPLANE_URL`
set, MEHO's own origin has the scheme, host and port of `BACKPLANE_URL`
(a port that is not written is the default port of the scheme). With it
empty, the `Origin` must name the host and port of the request's `Host`
header, with no scheme check. There, a port that is not written, in the
`Origin` or in `Host`, is the default port of the `Origin`'s scheme. The log line `ui_csrf_rejected` of such a
refusal has an `origin_check` field that names the setting it was
compared with. A request with neither header
goes on to the token check. GET, HEAD and OPTIONS are not checked, so a
link from another site and the sign-in callback keep working.

The broadcast live feed connects with the browser's `EventSource`, which
sends no header. So the feed page puts the marker on the stream URL as
the `meho_tenant` query parameter (`_stream_url` in
`ui/routes/broadcast/feed.py`), and the middleware reads that parameter
too. An old tab's reconnect after a switch is refused the same way, and
the stream route never reads the parameter. The standalone wall page
carries `data-meho-tenant` like `base.html`. An `EventSource` reports no
status code, so on a stream error the feed controller calls
`mehoPageTenant.probeTenantChanged()` (one `HEAD` request for the page
with the header); a 409 shows the reload banner.

**Removed from a tenant.** At the next check of a refreshed token (the
drift-gated read revalidation in the middleware, or any route lift),
the shared choice answers `403 tenant_not_member` (or
`tenant_not_found`). `fall_back_after_removal` then moves the row to the
only tenant left (or back to "not chosen") and raises
`TenantRemovedError` (409 `tenant_removed`). The middleware and the
app-level handler in `ui/auth/errors.py` answer with a redirect to
`/ui/tenant?notice=removed`, where the picker says so in plain words.
When the middleware checks a token only because another route stored
it, it answers like the handler: `303` for a page load (`Accept:
text/html`), `204` + `HX-Redirect` for htmx, and the JSON `409
tenant_removed` for every other caller. The request does not run, so a
console write leaves no audit row (`test_ui_tenant_removed_console_writes.py`).
The shared role probes (`ui/roles.py`, the connectors, agents and
runbooks lifts, the account page) let this error through instead of
failing soft. Other fail-soft lifts may still render one page of the
old tenant before the next request moves on; that is the same read lag
the revalidation module accepts for a role change.

**Account page.** `/ui/account` lists the person's tenants with the role
in each (login group kind, or the role value for a token without a
list), marks the current one, and links to the picker when the person
can switch.

Tests: `tests/test_ui_tenant_switch.py`.

### The sidebar and the dashboard

`base.html` lists the console pages in `nav_surfaces`, one tuple
`(key, href, icon, label, section)` each. The sidebar shows two groups at
the top: everyday operations (Broadcast, Approvals, Audit, Grants) and
everyday infrastructure (Targets, Operations, Agents, Knowledge), under
Dashboard. Every other page sits in a closed **More & Admin** section,
grouped by `_secondary_sections` (Automation & Monitoring, Knowledge &
Memory, Platform & Admin); it opens by itself when the current page is
in it. Each `href` starts with `/ui/`, and the link writes that fixed
path in the template (`href="/ui/{{ href[4:] }}"`), so the variable
fills only the part after it. The dashboard's **Quick jump** grid
(`_SURFACE_TILES` in `ui/routes/dashboard.py`) shows eight shortcuts in
four columns and builds its links the same way.

### The Audit page: list rows and drawer

The Audit page (`audit/index.html`) has one filter row (operation,
target, principal, result) with time buttons 1h / 24h / 7d / 30d and a
"More" row for the other filters. A time button sets the Since field; the
highlighted button follows the Since value (Alpine `since`), after a
click and after a manual edit of the field. The form fetches the
`/ui/audit/results` fragment; that answer sends the full page address
(`/ui/audit?...` with the chosen filters) in `HX-Push-Url`, so a reload or
a shared link opens the same view with the toolbar. Each filter value
stays as the person sent it, spaces too, so a reload shows the same rows. "Load more"
(`partial=rows`) leaves the address as it is.

Each list row (`audit/_results_rows.html`) shows the result as a colour
badge, the time, the duration and a one-line summary. The summary uses
the drawer's own check (`resolve_row_op_class` and `is_aggregate_only`
in `ui/routes/broadcast/aggregate_gate.py`): a row whose payload the
drawer withholds shows no summary. A failed or refused row
(`result_status` `error` or `denied`) shows its stored error in red: the
dispatcher's `payload["error"]` (`error_code`, a refusal's
`reason_code`, and the message or `reason`), else the flat error keys. A
refusal reads `denied (role_insufficient): <reason>`, so a missing role
and a refused grant show different texts. On any other row a `reason` or `result_summary` is plain
text.

The row drawer (`audit/_drawer.html`) is a slide-over panel with the tabs
Overview, Trace and Raw payload. Its red error box follows the same rule:
only a failed or refused row whose payload it shows. The drawer is a
`role="dialog"` without `aria-modal`, because it does not move the focus
into itself. "Copy JSON" says "Copied" only after the clipboard write
succeeds, and "Copy failed" when it fails.

Each approval row (`approvals/_history_row.html`) names its target on
every tab, also after a single-row refresh. The route reads the names with
`resolve_target_names`, in the session's tenant only.

### Tenant on the audit and approvals pages (#5238)

One person can work in several tenants, so these pages name the tenant:

- **Audit list** (`audit/_results_rows.html`): each row starts with its
  tenant. The label comes from `AuditEntry.tenant_name` (joined from the
  `tenant` table, see [audit_query.md](audit_query.md)), with the tenant
  id as fallback (`_tenant_label` in `ui/routes/audit/routes.py`).
- **Session replay tree** (`audit/_replay_tree.html`, its own partial):
  each node shows the same tenant label, built by `_project_replay_node`
  from `ReplayNode.tenant_name` with the id as fallback.
- **Audit detail drawer** (`audit/_drawer.html`): a "Tenant" line. The
  drawer reads the row's tenant name from the `tenant` table, with the
  id as fallback.
- **Approvals page** (`approvals/index.html`): the heading text names
  the current tenant from `session_tenant` (`name → slug → id`).

The pages still show only the rows of the current tenant.

### Readiness pill (G10.7-T1 #1776)

`base.html`'s sidebar-footer pill colours `bg-success` / "ready" vs
`bg-warning` / "starting" off a `ready` template variable. Originally
only the dashboard computed it; every other `/ui/*` surface hardcoded
`ready=False` in its own context dict (~14 routes, several with a "the
dashboard owns readiness" comment), so the pill was stuck on yellow
"starting" on every page but the dashboard regardless of actual backend
health. The accurate `GET /ready` endpoint existed but the console
never consumed it.

The fix injects the live verdict into *every* render through the same
`_ui_session_context_processor` that surfaces the tenant chip. The
processor exposes a second variable, `ready`, read from
`request.state.ui_ready`. That value is read once per request by
`UISessionMiddleware` (`_stash_ui_readiness`) from
[`ui_readiness_verdict`](../../backend/src/meho_backplane/health.py) — the
*stale-while-revalidate* hot-path accessor over the same short-TTL
(`DEFAULT_READINESS_TTL_S`, 2 s) cache `readiness_snapshot` maintains. The
processor is synchronous (Starlette contract), so it cannot itself await a
probe sweep — computing the verdict in the async middleware and reading it
off `request.state` is the seam that bridges the two.

The accessor keeps the page-render hot path at "negligible cost" by
**never running a probe sweep on the request path**:

* **Cache present (any age).** Return the cached `ready` verdict
  immediately — stale is fine; the pill is an at-a-glance hint, not the
  kubernetes readiness contract. If the entry is older than the TTL,
  schedule a *single-flight* background refresh (`asyncio.create_task`,
  guarded by the `_readiness_refresh_task` handle so at most one runs at a
  time; the reference is retained on the module so the task isn't
  GC'd mid-flight, and its `finally` clears the handle) and serve the
  last-known value without awaiting it.
* **Cache absent (first-ever call).** Do *one* bounded sweep to warm the
  cache so a healthy backend renders green "ready" on first paint
  (preserving the original acceptance criteria). Concurrent first callers
  share that one sweep via the `_readiness_lock` single-flight. Unlike
  `readiness_snapshot`, the warm path caches **even a timeout** verdict so
  a cold-start black-holed probe can't make every subsequent request
  re-sweep; the TTL makes it self-healing (the next render past the window
  schedules a background refresh that picks up recovery).

So under any probe health the per-request cost is a dict read plus, at
most, scheduling one background task — never a serialised sweep.

Two properties make this correct:

* **Processor wins over route literals.** Starlette runs context
  processors *after* the route's own context dict and `dict.update`s
  their output over it
  (`starlette.templating.Jinja2Templates.TemplateResponse`), so the
  injected `ready` overrides any stray per-route value. The ~14
  `ready=False` literals were therefore dropped (they were dead once the
  processor owns the key); `StrictUndefined` still requires the key
  present, and the processor's `False` default ("starting") is the
  fail-safe for the auth/static surfaces where no session middleware
  runs and for any bare `Environment.render`.
* **Dashboard behaviour unchanged.** The dashboard still runs a *fresh*
  probe sweep (`readiness_snapshot(max_age_s=0)`) for its detailed
  readiness card, and writes that fresh verdict back to
  `request.state.ui_ready` so the processor re-injects the dashboard's
  own value rather than the (possibly staler) cached one — the footer
  pill and the dashboard card stay in lock-step.

**Why the decoupling, not just a bound (the #1776 CI-unit-lane overrun).**
The first cut at this feature awaited the probe sweep *inline* in
`_stash_ui_readiness` on every render, with a short `timeout_s`
(`_READINESS_TIMEOUT_S`, 1 s) to keep a hung dependency from blocking the
page. That stopped the event-loop *hang* but not the overrun. In CI the 5
real network probes (`keycloak`, `vault`, `db`, `broadcast`,
`docs_backends`, registered in `main.py`) leak into the process-global
registry — `conftest.py` has no global probe isolation and several
suites register them without clearing — and those endpoints are
black-holed. `readiness_snapshot` deliberately **does not cache** a
timed-out sweep (a transient stall must not pin "starting" on `/ready`
for the whole TTL), so every `/ui/*` request re-swept, serialised through
the readiness single-flight lock, orphaning a probe-worker thread each
time. Hundreds of UI tests x ~1 s serialised + thread accumulation
overran the unit lane's hard `timeout-minutes` job cap (it died at
~15 min on every full run); locally the connects fail fast with
`ECONNREFUSED`, which is why the local sweep passed. The accessor removes
the sweep from the request path entirely (stale-while-revalidate, above),
which is the actual fix; `test_ui_readiness_pill.py` pins it with a
deterministic regression test (a blocking sync probe + N=30 sequential
`/ui/memory` renders must stay well under N x the bound in wall-time and
sweep the probe only a small constant number of times — it FAILS on the
inline-sweep design at ≈ N x bound).

The bounded sweeps the accessor *does* run (the cold-cache warm and each
background refresh) go through `readiness_snapshot(max_age_s=0,
timeout_s=…)`, which wraps the sweep in `asyncio.wait_for`. That bound
only fires if the sweep yields to the loop: `wait_for` can cancel an
*awaiting* coroutine but cannot interrupt a **synchronous** call blocking
it — and several probes are `def` (the `docs_backends` probe, and the
Keycloak/Vault sync-client probes). `run_probes_async` closes that gap by
running sync probes via `asyncio.to_thread`, so the blocking call happens
on a worker thread and the loop stays free for `wait_for` to fire. On
timeout the orphaned thread is not killed — it drains harmlessly — and
single-flight (`_readiness_refresh_task` for background refreshes,
`_readiness_lock` for the cold warm) caps how many threads can ever be in
flight at once: one, not one per request.

`_stash_ui_readiness` still degrades to `False` ("starting") on any
exception out of the accessor and logs `ui_readiness_snapshot_failed`,
and an unbound `ui_ready` key falls back to "starting" in the processor —
the same fail-safe default.

`GET /ready` and the dashboard's fresh sweep (`max_age_s=0`,
`timeout_s=None`) are deliberately **not** routed through the accessor —
they call `readiness_snapshot` directly for a fresh, full-fidelity sweep
on every hit (the kubernetes readiness contract), and `/ready` keeps its
`features` block, which the UI verdict deliberately omits. The dashboard
still writes its own fresh verdict back to `request.state.ui_ready` so
the processor re-injects it, keeping the footer pill and the dashboard
card in lock-step. The `test_ui_readiness_pill.py` suite also pins the
cache semantics, the processor injection + fail-safe, and the end-to-end
pill state on a non-dashboard surface (`/ui/memory`) — including that
both a hung **async** probe and a blocking **sync** probe render
"starting" promptly rather than blocking the render.

## Installable app

A person can install the console as an app from the browser, on a phone
or on a Mac or Windows laptop. The app opens on the approvals page in its
own window. The pages stay server-built; there is no build step.

The pieces, all plain static files under `ui/static/src/`:

| File | What it does |
|---|---|
| `pwa/manifest.webmanifest` | The web app manifest: name, icons, start page `/ui/approvals`, scope `/ui/`, `display: standalone`, brand colours. Served as `application/manifest+json`. |
| `brand/icon-192.png`, `brand/icon-512.png`, `brand/icon-maskable-512.png`, `brand/apple-touch-icon.png` | App icons, drawn from `brand/favicon.svg`. The maskable icon keeps the mark inside the safe area Android may crop to; the 180 px touch icon is for iPhone and iPad. |
| `app/service-worker.js` | The service worker (a script the browser runs in the background). |
| `app/pwa-register.js` | Registers the worker with scope `/ui/`. |
| `pwa/offline.html` | Shown when MEHO cannot be reached: "Connect to the VPN and try again." |

`_head_assets.html` links the manifest and the touch icon and loads
`pwa-register.js`, so every console page and the wall page carry them.
The account page has a short "Install MEHO as an app" card with the steps
for each browser.

Rules of the service worker:

- It caches **only** the app shell: the fixed `SHELL_URLS` list (icons,
  CSS, fonts, the theme script, the manifest, the offline page). That list
  is the whole allow-list. It never writes a console page (approvals,
  broadcast or any other), an `/api` answer, or a URL with a query to the
  cache.
- A page always comes from MEHO. When MEHO cannot be reached, the worker
  answers with the offline page, so the app never shows an old approval
  list.
- Shell files come from MEHO first (so a release shows at once); the
  cached copy is used only when MEHO cannot be reached.
- Every other request is left to the browser.

Why the worker file sits under `/ui/static/`: that path is the one the
session check lets through, and the browser fetches the worker without a
session. A worker may only control pages under its own folder, so the
static mount (`static_files.py`) sends `Service-Worker-Allowed: /ui/` with
this one file.

Change a file in `SHELL_URLS`? Nothing to do: shell files are loaded from
MEHO first. Change the list itself or the caching rules? Raise the
version in `CACHE_NAME`; the next activate deletes the old cache.

Tests: `tests/test_ui_pwa.py` checks the served types, the manifest and
icons, the offline page, and runs the worker in `node` against fake
browser objects to prove approvals, broadcast and `/api` are never
cached (skipped where `node` is missing).

Installing needs HTTPS (or `localhost`). Opening the app needs the same
network access as the console, for example the VPN.

## Operations page: Run answers at once (#5111)

Pressing Run in the operations Run dialog (`POST /ui/operations/call`) no
longer waits for the whole operation. The route starts a background run and
answers within about a second (the same pattern as the console approve,
[`approvals.md`](approvals.md)). The details are in
[`async-governed-dispatch.md`](async-governed-dispatch.md), "The console Run
button answers at once".

- `ui/routes/operations/run_view.py` turns a stored run into the view state
  (`running`, `finished`, `failed`, `uncertain`, `cancelled`, `no_result`).
- `ui/templates/operations/_run_state.html` draws it into
  `#operations-run-result-region`. While the run goes on it asks
  `GET /ui/operations/runs/{run_id}` every 3 seconds (`hx-trigger="every 3s"`,
  `outerHTML`) and carries `data-run-lock` and `data-meho-watch-run`. A final
  view has neither of the `hx-*` attributes, so the asking stops.
- `ui/static/src/app/operation-run-lock.js` (loaded by `base.html`) keeps the
  Run button disabled while the region holds a `data-run-lock` element,
  stops a second Run meanwhile, and lets a 400 form error (HTML) replace
  the result view, also while the view asks again.
- The result, error and approval link use the unchanged
  `operations/_result.html`. A call with `reveal_secret: true` still runs
  inline.
- Tests: `backend/tests/test_ui_operations_background_run.py`.

## Secret values: one page and a fresh sign-in

The web console is the one place where MEHO shows a secret value.

- **The value page.** `/ui/secret-values/{request_id}`
  (`ui/routes/secret_values/routes.py`, templates in
  `ui/templates/secret_values/`) shows the value of an approved request
  with `reveal_secret`, for every operation. Only the person who asked
  opens it; another person, another tenant, or a request without
  `reveal_secret` gets a `404`. `GET` shows the request and the next step,
  never a value. The "Show value" button sends `POST` to the same address
  (CSRF-checked), which runs the request once through
  `fetch_approved_reveal` and swaps the value into `#secret-value-region`.
  A Vault read shows the Vault view; any other operation shows its answer
  as JSON. The Vault view's "Show value" link and the approval page (for
  the person who asked, once the request is approved) open this page.
- **The fresh sign-in.** MEHO shows a value only when the person's second
  sign-in is at most 300 seconds old
  (`ui/routes/secret_values/sign_in.py`, `has_fresh_secret_sign_in`). The
  second sign-in is the console's approval sign-in
  (`/ui/auth/approval-sign-in`, `ui/auth/approval_sign_in_routes.py`); the
  proof is the `auth_time` of its token on the session row. MEHO checks it
  in the request that shows the value, not when the page opens, and it
  checks it twice. The first check runs ahead of the read, so a sign-in
  that is already too old uses up no value. The `released` audit row and the
  later checks go through one helper (`write_secret_value_row`, the same
  on all three pages). MEHO loads the sign-in first; each later check is a
  clock compare that opens no database session. MEHO writes the `released`
  row, checks the sign-in, and commits. When the sign-in is too old by
  then, the `released` row rolls back and the one row says `refused` /
  `sign_in_too_old_during_read`. After the commit MEHO reads the row back:
  no value goes out without a stored `released` row. Then the helper sets
  the deadline of the answer (`answer_deadline.py`), with the page's
  "sign in again" answer as its stand-in. The last check runs in one
  place: the audit middleware's send function, as its very last step,
  after the request's own audit row. When the sign-in is too old by then,
  the value is not sent: the stand-in goes out, and it first appends a
  second row for the same try (the same `try_id`): `refused` /
  `sign_in_too_old_after_write`. The check runs again right before the
  body goes on, the last point in the audit middleware: when the sign-in
  got too old after the headers went out, the body stays in MEHO, the
  same row is written, and the connection ends without the value. The
  middlewares outside the audit middleware pass the body on; none of
  them logs or stores it. Each request starts with its own empty deadline, and the
  middleware clears it when the request ends. The production app sends
  all three pages through this middleware. The audit
  table is append-only, so this second row is the correction of the
  first. When the sign-in got too old during the read or the audit
  write, nothing is shown and the page shows the link to sign in again. On the value page
  it also says that the approval of the request was used, so the person
  sends a new request. One fresh sign-in
  covers every value opened inside the 300 seconds. When it is older, the
  page shows the notice `secret_values/_sign_in_needed.html`: no value,
  and a link to sign in again that comes back to the same page.
- **The console's own direct runs.** The Vault read (`GET /ui/vault/read`,
  `ui/routes/vault/value_read.py`)
  and a call with `reveal_secret` on the Operations page
  (`POST /ui/operations/call`) use the same check before they run. Without
  it nothing runs and the result shows the same notice. Opening the Vault
  read address as a whole page (a browser navigation, not an htmx request)
  is no try: the route answers with a redirect (`303`) to `/ui/vault`
  before anything runs. No read runs and no row is written. On the Operations
  page the sign-in comes back to
  `/ui/operations?connector_id=<id>&op=<op_id>&target=<name>`
  (`operations_page_path`): that address opens the run window of the
  operation with the target filled in. It never holds a parameter value.
- **Not kept.** Every answer with a value says `Cache-Control: no-store`
  and `Pragma: no-cache` (`no_store.py`). MEHO stores no copy. The page
  part that shows a value has `hx-history="false"`: `vault/_secret.html`,
  `secret_values/_value.html`, and `operations/_result.html` when the
  result holds a value. On the Operations and Vault pages every view of
  an answer that the dispatcher marked has it, also the error views. htmx (2.0.9) then saves no page-history copy of
  the page in the browser's storage. There is no browser test for this;
  the tests check the mark in each answer that shows a value.
- **Audit.** A `secret_value.web_console` row has
  `shown_in: "web_console"`, the operation, the target and the request id.
  It carries the name of the person who tried in `principal_name`, so an
  audit search by the name finds it. All fields:
  [`audit_query.md`](audit_query.md).
  It says what MEHO did, never what was in the answer: no value and no
  field name ([`approvals.md`](approvals.md)). On the value page each try
  writes exactly one row, in one place, after the outcome is known; only
  `sign_in_too_old_after_write` adds a second row to the same try. A field
  that the connector marks as caller-only (for example the one-time
  `handoff_token` of `secret.handoff.export`) counts as a hidden field:
  the page shows it only with a stored `released` row. The value page
  shows no field of a result unless its stored row says `released`. On the
  Vault and Operations pages a try refused for the sign-in writes one row,
  and so does each answer that the dispatcher marked as holding secret
  values (`no_store.py`): the row follows that mark, not the shape of the
  result, so a marked answer of a run that ended with an error is
  `released` too. On the Vault page and the Operations page, a run whose
  answer has no mark writes one row too, with the outcome `failed`. Its
  reason comes from the run status only; no code looks inside the result:
  - `ok`: `run_ok_nothing_released` (for example an operation that makes a credential);
  - `error`, and every other status: `run_error`. A target that does not
    resolve is an `error`; a target of another tenant gets the same answer
    and the same row as an unknown target;
  - `denied`: `run_denied`;
  - `awaiting_approval`: `run_awaiting_approval`.

  On these two pages a try starts in the route body, after MEHO loaded the
  person of the session. From there on, every try writes exactly one row,
  in one place, after the outcome is known (`DirectTry` in
  `ui/routes/secret_values/audit.py`; the route bodies have the shape of
  the value page). A try that stops before the run writes its row too:
  - no Vault connector (Vault page): `failed` / `no_connector`;
  - the route refuses the request (Operations page: a ticket id that is too
    long, which keeps its `422` answer): `refused` / `request_refused`;
  - an exception in the route body: `failed` / `error`. The reason is set
    only after the answer is built, so a try that stops on an exception
    never says `released`.
  - a request that is cancelled before its answer is built, for example
    when the server stops during the read: `failed` / `error` too.

  A client that drops the connection inside the route is no such stop. The
  server does not cancel the request, so the route runs to its end and
  writes the row of its outcome.

  A request that is refused before the route body (no session, the role
  check, the CSRF check, a field that the framework refuses) is no try.
  The request's own audit row covers it.

  `outcome` is `released`, `refused` or `failed`.
  `released` means that MEHO built the answer with the secret values put back and let it go to the browser; the row is written before the answer leaves, so it does not say that the browser got it.
  `reason` says why no value was released (`REASONS` in
  `ui/routes/secret_values/audit.py`):

  | `reason` | `outcome` | When |
  |---|---|---|
  | `sign_in_too_old` | `refused` | The second sign-in is too old when the try starts. |
  | `sign_in_too_old_during_read` | `refused` | The sign-in got too old during the read or the audit write; on the value page the approval is used. |
  | `sign_in_too_old_after_write` | `refused` | The second row of a try: the sign-in got too old after the `released` row was stored, and the value was not sent. |
  | `not_found` | `refused` | No such request in the person's tenant. A request of another tenant gets the same answer and the same row. |
  | `not_request_owner` | `refused` | Another person asked for the value. |
  | `not_a_reveal`, `not_approved`, `already_used`, `window_passed`, `params_changed`, `connector_not_allowed` | `refused` | The one-time fetch refused. |
  | `console_only` | `refused` | The one-time fetch refused the caller: a service login. The approval is not used. |
  | `agent_refused` | `refused` | The one-time fetch refused the caller: an agent. The approval is not used. |
  | `run_denied`, `run_awaiting_approval` | `refused` | The run ended with this status and no value. On the Vault and Operations pages the outcome is `failed`. |
  | `run_error` | `failed` | The run ended with an error. |
  | `run_ok_nothing_released` | `failed` | Vault and Operations pages: the run ended `ok`, and MEHO put no secret value back into its answer. |
  | `no_value` | `failed` | The run ended `ok` with no hidden field that has a value (for `vault.kv.read`, `version` never counts as such a field), for example an empty Vault secret (`{"data": {}}`) or a deleted Vault version (`{"data": null, "version": 3}`). The value page shows no field of the result and says that the request has no hidden value. |
  | `no_connector` | `failed` | Vault page: no Vault connector is ingested, so no read ran. The row has no `connector_id`. |
  | `request_refused` | `refused` | Operations page: the route refused the request before the run, for example a ticket id that is too long. The answer is a `422`. |
  | `error` | `failed` | The try stopped on an error, for example a database error. On the Vault and Operations pages: any exception in the route body. `not_found` comes only from a lookup that answered "no such request". |
- Tests: `backend/tests/test_ui_secret_values.py`,
  `backend/tests/test_ui_secret_values_no_data.py`,
  `backend/tests/test_ui_secret_values_person_name.py` (a search by the
  person's name finds the row),
  `backend/tests/test_ui_vault.py`,
  `backend/tests/test_ui_vault_value_read.py` (a cancelled read, a read
  whose client drops the connection, the `303` in the published API
  file, and the upgrade row of the two reasons),
  `backend/tests/test_ui_operations.py`.

## Passkey touch routes

With `APPROVAL_PRESENCE_TOUCH=observe`, the approve of a `dangerous` or
`destructive` request in the approval window of the console goes through
a passkey touch (`ui/routes/approvals/touch.py`, `touch_return.py`,
`touch_result.py`). The in-order approve of a change ticket
(`/ui/approvals/in-order`) runs no touch in this step, and its audit row
has no `presence_observe`. So an approve with no `presence_observe` is
either "Approve without a passkey" or an in-order approve.
With `APPROVAL_PRESENCE_TOUCH=required` (#6216) only a good touch
approves such a request: the card has no "Approve without a passkey",
and the plain approve and the in-order list refuse it.
The full description is in [`approvals.md`](approvals.md), "Passkey
touch in the console" and "Passkey touch required".

The console counts each click on Approve, Deny and "Approve group in
order" for the person, whatever the setting says, and each touch start
that is ready to go to Keycloak (`ui/routes/approvals/step_limit.py`). A
click is counted before its form is read. A step over its limit changes
nothing: the window of the step comes back with one sentence, HTTP 429
and `Retry-After`, and shows again what the person typed. The in-order
window marks a step that joined the change ticket in the meantime as new
and keeps no yes. A refused touch start is kept with its own reason, for
the audit row of a later approve without a passkey. The script
`approval-step-refused.js` puts that answer into the page. A plain form
post gets a full page with the sentence. See
[`approvals.md`](approvals.md), "Limits on approval steps per person".

All touch routes need the `operator` role (`require_ui_operator`). A
`read_only` session gets `403`, as on every console page that is not a
read page for that role. The return from Keycloak checks the role too.
With the setting `off`, no touch starts and none is accepted.

The reason a person typed travels in the form body of a POST, never in
the address of a request. The same holds for every text a person types
in the approval window (`tests/test_ui_approvals_reason_in_body.py`).
Each form that sends such a text sets `hx-post` for the page script and
`method="post"` for the browser. So the text is in the request body also
when the browser sends the form itself. The same test reads every
console template and fails on an approval form with a reason or a note
and no `method="post"`.

- `POST /ui/approvals/{id}/touch`: the step from the approval window to
  the touch card. It checks the session, the role and the CSRF token,
  takes the typed reason from the form body, makes a touch challenge and
  renders the touch card (`approvals/_touch.html`) into the window. The
  card keeps the reason in a hidden form field for the next POST.
- `GET /ui/approvals/{id}/touch`: the result page
  (`approvals/touch.html`). It makes no challenge. The result page shows
  the stored status of the request and the touch that the audit row of
  the approve recorded. It takes nothing from the address.
- `POST /ui/approvals/{id}/touch/start`: checks the session, the role and
  the CSRF token like every other console POST that changes something, then sends the browser to
  Keycloak. For an htmx request the answer is `204` with `HX-Redirect`,
  so the browser loads the Keycloak page as a full page; else it is a
  `303`.
- `GET /ui/auth/callback`: Keycloak sends the browser back here after a
  login and after a touch. The route reads the kind from the stored flow
  of the `state`. A touch never makes or replaces a console session.
  After a touch this request saves no decision: the browser leaves the
  `SameSite=Strict` session cookie out here, so the request cannot prove
  which session the browser has. It checks the touch, keeps the result
  with the flow, and answers with a small page
  (`approvals/touch_return.html`) that makes the browser load the next
  route by itself.
- `GET /ui/approvals/{id}/touch/finish?state=...`: a request of the
  console itself, so it carries the session cookie. It saves the
  decision only when that session is the one that started the touch.
  Another session gets `403` and nothing is saved. An approve that MEHO
  refuses shows the result page with the HTTP status of the refusal
  (`401`, `403` or `409`), so the audit keeps it as a refusal. The flow
  can be used once, and only by the browser that started it. The browser-binding
  cookie of a touch flow has the path `/ui` (a login keeps `/ui/auth`),
  so the browser sends it on this route too.

## Texts about a call that waits name no approver

One approve rule decides who may approve (`policy/approve_rule.py`): an
Operator approves up to `dangerous` and an Admin every level, also their
own request. So a text of the console that every caller reads says only
that the call waits for approval. It does not say "a second person" or
"another admin".

`backend/tests/test_ui_texts_name_no_second_approver.py` reads every
template, the console's own JavaScript and every Python file under `ui/`
(texts, docstrings and comments). It fails on a sentence that names a
second person or another admin as the approver. The approve card may
still explain the words ("A second person means a second login"), and
the texts about removing a block may name another admin: they are not
about an approval. The command line has the same check for its help
texts (`cli/internal/cmd/approval_help_text_test.go`).

A Reader who tries to decide a request, or to mark one as checked, reads
only that the role is too low. The text names no approver flag: the
approve rule lets no Reader decide, also with the flag.

## Approval notifications

A person can switch on "Notify me about approvals in this browser" on the
account page. MEHO then stores that browser's push subscription, and sends
a message to it when a request waits for the person's approval. How the
messages are sent: [approvals.md, "Notifications"](approvals.md#notifications).

**Off by default.** The admin turns the feature on for the whole site with
the setting `WEB_PUSH_ENABLED` (chart value `webPush.enabled`). While it is
off:

- the account page shows no switch and loads no push script;
- every route under `/ui/account/push/` answers 404;
- the push key is not read.

The same holds while the setting is on but the push key is missing or not
valid. MEHO then logs `web_push_key_missing` or `web_push_key_unusable`
(never the key).

**The push key (VAPID).** A P-256 key pair that proves to the push services
that a message comes from this MEHO. The install makes the private key
once, in the Secret `<release>-core-web-push` (key `vapid_private_key`), in
the same way as the other server keys
([core-secrets.md](core-secrets.md)), and keeps it on every upgrade. The
chart passes it as `WEB_PUSH_VAPID_PRIVATE_KEY`. Without a built-in core
part, put your own key in a Secret and set `webPush.secretName`; the format
is the base64url form of the raw 32-byte private value. Make one with:

```bash
cd backend && uv run python -c "from meho_backplane.web_push.keys import new_private_key; print(new_private_key())"
```

The private key is never logged, never in an answer, and not in the repr of
the settings. The public key is public by design: each browser needs it to
subscribe, so the account page puts it in `data-vapid-public-key`.

**What happens when a person switches it on.** `app/push-subscribe.js`
asks the browser for permission, subscribes with the public key, and posts
the subscription (the push endpoint and its two keys `p256dh` and `auth`)
to `POST /ui/account/push/subscribe`. MEHO checks it
(`web_push/endpoints.py`):

- The endpoint is `https://` on port 443, without a user name, on a push
  service of a browser maker: `fcm.googleapis.com` (Google),
  `updates.push.services.mozilla.com` (Mozilla), a host under
  `.push.apple.com` (Apple) or under `.notify.windows.com` (Microsoft, for
  Edge on Windows). Anything else gets 422 with one sentence that does not
  quote the endpoint.
- `p256dh` is a P-256 public key (65 bytes) and `auth` is 16 bytes, both
  base64url.

MEHO stores the row in `push_subscription` (migration `0151`) for the
signed-in person and the current tenant, with the time, and with the
person's login facts there (migration `0161`: `tenant_role`, `approver`,
`self_approver`, `platform_admin` and `facts_read_at`, read from their
login). The person and the
tenant come from the session, never from the form. The endpoint names one
browser, so it is unique: switching on again replaces the row, and when
another person switches on the same browser, the browser moves to them. A
person keeps at most ten browsers; the oldest go first.

The save is one `INSERT ... ON CONFLICT (endpoint) DO UPDATE`, so two saves
of the same browser at the same time both succeed. When the database
refuses a write, the route answers 503 with one plain sentence. The store
raises `PushStoreError` without the database error attached, because that
error quotes the endpoint and the keys.

**What the switch shows.** The switch shows "on" only when MEHO has this
browser saved for the signed-in person, not only when the browser holds a
subscription. The script asks `POST /ui/account/push/status` (form field
`endpoint`; answer `{"on": true|false}`) when the page opens and again each
time the list below reloads. So the switch shows "off" after a "Remove" in
the list, and for a person who signs in on a browser that another person
switched on. When the answer is "on", MEHO also reads the login facts again
from the person's login, for their rows of the current tenant. MEHO does the
same at each console sign-in and tenant pick. So a changed login group
counts from the next sign-in or account page open. When MEHO cannot read the
login at that moment, it keeps the stored facts.

Switching off drops the subscription in the browser and posts
`POST /ui/account/push/unsubscribe`, which deletes the person's own row for
that endpoint.

**See and remove.** Below the switch, `GET /ui/account/push/subscriptions`
lists the person's browsers (the push service and the time, never the
endpoint or the keys). A `tenant_admin` also sees every subscription made
in the current tenant. `POST /ui/account/push/remove` (form field
`subscription_id`) deletes one row of the person, or, for a
`tenant_admin`, any row of the current tenant. Every other id is 404.

Every route is a console route: it needs the session and the CSRF token.
Logs name the person, the tenant, the row id and the push service, never
the endpoint or the keys.

Code: `web_push/` (`keys.py`, `endpoints.py`, `models.py`, `store.py`,
`recipients.py`, `encryption.py`, `send.py`), `ui/routes/account_push.py`,
`templates/account/_push.html` and `_push_subscriptions.html`, and the
`push` and `notificationclick` handlers in `app/service-worker.js`. Tests:
`tests/test_ui_account_push.py`, `tests/test_web_push_checks.py`,
`tests/test_web_push_send.py`, `tests/test_web_push_service_worker.py`.

On iPhone and iPad, web push works only in the installed app (iOS 16.4 and
newer), so the switch says to install MEHO first.

## Approval passkeys

The account page has an "Approval passkeys" card. A person adds a passkey
(Touch ID, Windows Hello, a phone or a security key) for the current tenant,
sees their passkeys (name, added date, last use) and removes one. A later
step asks for a touch of one of these passkeys right on the approvals page;
the touch check (`begin_assertion` / `verify_assertion`) is already in the
service and tested, but no page uses it yet.

**Routes** (console routes: session and CSRF token; the person and tenant
always come from the session):

| Route | What it does |
|---|---|
| `GET /ui/account/passkeys` | The list fragment. |
| `POST /ui/account/passkeys/register/options` | A new challenge; answers the options for `navigator.credentials.create()` as JSON. |
| `POST /ui/account/passkeys/register` | JSON `{"credential": ..., "label": "..."}`; 201 with the new id. |
| `DELETE /ui/account/passkeys/{passkey_id}` | Removes one of the person's passkeys in this tenant; any other id is 404. |

A refused answer is 422, an unknown passkey 404, and `BACKPLANE_URL` not set
(or plain `http` on a host other than `localhost`) or a database error 503,
each with one plain sentence; a database error never shows or logs the
database text, which can hold a challenge. The options answer carries
`Cache-Control: no-store`. The routes live under `/ui`, not `/api/v1`: the
browser does the passkey step with its console session, and `/api/v1` takes
bearer tokens only. They are not in the OpenAPI document.

**The checks** (`auth/webauthn_service.py`, using the `webauthn` library):

- The rp id is the host of `BACKPLANE_URL`; the origin is its scheme, host
  and port (without a default port such as `:443`, as the browser sends it).
  An answer for another origin or rp id is refused.
- User verification is required (the `UV` flag). An answer without it is
  refused, when adding and when touching.
- A challenge is for one person, one tenant and one purpose (`register` or
  `approve`), works for 5 minutes and only once. The first answer that names
  it marks it used in its own commit, before the signature is checked, so a
  replay is refused even after a failed try. An `approve` challenge carries
  the hash of what the approver saw (`binding_hash`); a touch counts only for
  that request.
- A credential id MEHO has already, for anyone in any tenant, is refused.
  The WebAuthn user handle is a hash of tenant and person, so the device never
  stores the login id and a passkey of one tenant never replaces one of
  another tenant on the same device.
- A signature counter that does not go up (when the device counts) is
  refused: the key may have been copied.
- At most 20 passkeys per person and tenant, so the list is always complete.
- At most 5 open challenges per person and tenant; a new one drops the oldest.

**Storage** (migration `0212`): `webauthn_credentials` holds only public data
(credential id, COSE public key, counter, transports, label, `aaguid`, added,
last used, removed). `webauthn_challenges` holds the challenges. Both models
live in `auth/webauthn_models.py`; `alembic/env.py` imports them, so they are
in the metadata Alembic sees. Adding and
removing write an `audit_log` row (`passkey.register`, `passkey.revoke`,
class `security_event`) in the same transaction as the change. Logs and audit
rows never hold the credential id, the key, a signature or a challenge.

Code: `auth/webauthn_service.py`, `auth/webauthn_models.py`,
`ui/routes/account_passkeys.py`, `templates/account/_passkeys.html` and
`_passkeys_list.html`, `app/passkey-register.js`. Tests:
`tests/test_auth_webauthn_service.py`, `tests/test_ui_account_passkeys.py`,
`tests/test_ui_passkey_register_js.py` (answers come from a made-up device
with a real key, `tests/_webauthn_soft_authenticator.py`).

The approvals page uses these passkeys for the touch right on the touch
card, with no trip to Keycloak: see "Passkey touch right on the approvals
page" in `approvals.md`. Code: `ui/routes/approvals/passkey_touch.py` and
`app/approval-passkey-touch.js` (loaded by `base.html`, since the approval
window opens on every page). Tests: `tests/test_ui_approvals_passkey_touch.py`
and `tests/test_ui_approval_passkey_touch_js.py`.

## Your tools: sign out one tool kind

With `MCP_CLIENT_PER_TOOL_KIND` on, each tool kind signs in with its own
Keycloak login client. The account page then has a card "Your tools". It
lists each tool kind with its login client and its last use:

| Tool kind | Login client | Sign-out button |
|---|---|---|
| Web console | `UI_KEYCLOAK_CLIENT_ID` | no: "Active sessions" signs out a browser |
| Command line | `KEYCLOAK_CLI_CLIENT_ID` | yes |
| Claude Code | `meho-mcp-code` | yes |
| Claude Desktop | `meho-mcp-desktop` | yes |
| Other MCP client | `meho-mcp` | yes |

A kind whose client id is not set is left out.

- **Last use** is the newest audit row of the person (every tenant) whose
  `client` block names that client, in the last 90 days. Audit rows name
  the client only while `AUDIT_CLIENT_IDENTITY` is on. `last_use_by_client`
  makes one read per tool kind, through the index
  `audit_log_operator_sub_client_azp_occurred_at_idx` (migration `0179`)
  on `(operator_sub, (payload -> 'client') ->> 'azp', occurred_at)`. So
  each read finds the newest row of that client directly, however many
  rows the person has (about 2 ms for all five reads with 3 million rows
  of one person on PostgreSQL 16). The query must use the same
  expression as the index: `AUDIT_LOG_CLIENT_AZP` in `db/models/audit.py`
  writes the JSON keys into the SQL text, so PostgreSQL also uses the
  index in a reused query plan. A tool with no such row shows "none in
  the last 90 days".
- **"Sign out this tool"** asks for a confirm, then posts
  `POST /ui/account/tools/sign-out` with the form field `tool` (the tool
  kind key, never a client id). With the Keycloak admin client (it needs
  the realm role `manage-users`), `end_tool_logins` ends both kinds of
  login of the person for that one client:
  - it reads the person's ordinary logins
    (`GET /admin/realms/{realm}/users/{user id}/sessions`) first, so a
    failed read changes nothing;
  - `DELETE .../users/{user id}/consents/{client id}` ends the consent
    and the offline login. MEHO's login clients ask for no consent, so
    this call leaves ordinary logins alone (404 when there is no offline
    login);
  - `DELETE /admin/realms/{realm}/sessions/{id}` ends each ordinary login
    that holds only this client.

  Keycloak ends an ordinary login only as a whole. A login that this
  client shares with another client (both signed in through one browser
  login) is kept, so the other tool keeps working. Then the tool can
  still renew through that login, so the result line is in the info
  style and starts with "Partly signed out". It names the other tool and
  says how to end the shared login in the Keycloak account page, or to
  ask an admin to end it in the Keycloak admin console. The user id is
  the person of the session, never a form field. `tests/integration/test_keycloak_tool_sign_out.py` checks against
  a real Keycloak that only the signed-out tool stops renewing.
- After at least one login ended, MEHO writes the audit row
  `auth.tool_sign_out` (method `INTERNAL`, status 200, payload
  `client_id`, `tool`, `outcome`, `offline_login_ended`,
  `sessions_ended`, `shared_with`). `outcome` is `signed_out`, or
  `partly_signed_out` when a shared login was kept. The row is written in
  the current tenant of the web session, but the sign-out ends the
  tool's logins of the person in the whole Keycloak realm: a login is
  per person, not per tenant. The outcomes are listed in
  [`../architecture/audit.md`](../architecture/audit.md#known-internal-path-values). A failed call (an error answer, no
  answer, no admin client) shows an error line and writes the same row
  with status 502, the `error` class name, and `outcome` `failed`. When
  the call failed after a login already ended
  (`ToolSignOutIncompleteError`), `outcome` is `partly_signed_out` and
  the row says what ended. A 403 from Keycloak
  (`KeycloakForbiddenError`) gets its own line: the admin client lacks
  `manage-users`. No login at all says "Nothing changed"; only shared
  logins says so too and names the other tools. Neither writes a row.
- Before each row, MEHO logs `tool_sign_out` with the person, the client
  and what ended, so the event is kept when the row cannot be written.
  When the write fails, `sign_out_tool` raises `ToolSignOutAuditError`
  and logs `tool_sign_out_audit_failed`. The card shows an error line,
  never "signed out": Keycloak may already have ended logins, but the
  sign-out has no audit row. After the sign-out, the route reads the last
  uses again. When that read fails too (the database is down), the route
  logs `ui_account_tools_last_use_read_failed` and still shows the card
  with its result line. Each row then says its last use is unknown.
- The tool's last access token works until it ends: the access token
  lifetime of the realm (about five and a half minutes on the built-in
  realm: 300 seconds plus 30 seconds leeway). The card says so. Signing out is not a
  block: the tool can sign in again, and with a signed-in browser that
  can happen without a question.
- With the switch off, the card is not shown and the route answers 404.

Code: `auth/tool_sign_out.py` (tool kinds, last use, the sign-out and the
audit row), `ui/routes/account_tools.py` (the route and the card rows),
`templates/account/_tools.html`. Tests: `tests/test_ui_account_tools.py`.

### An admin signs out a tool of another person

There is no console page for this. A tenant admin runs
`meho admin tools sign-out --user <name or id> --tool <kind>`. The verb
calls the typed operation `tools.sign_out` of the synthetic connector
`tools-admin-1.x` (`connectors/tools/ops.py`) through the normal
dispatch path:

- `caution` with `requires_approval`, a `tenant_admin` role floor, and a
  requester check: only a person asks, not an agent, a service login or
  a call on someone's behalf. Every call waits for approval. Every
  tenant admin may approve their own request, so no second person is
  needed.
- `tool` is one of the kinds above that have a sign-out button. Like the
  card, the operation refuses while `MCP_CLIENT_PER_TOOL_KIND` is off:
  the requester check refuses the call at once, before any approval
  request.
- `user` is found in MEHO's own sign-in realm through MEHO's Keycloak
  admin client, never a Keycloak target (`auth/realm_users.py`): by user
  id, else by exact username. The person must be in a role group of the
  caller's tenant: a group (or a parent group) whose `meho_tenant` or
  `tenant_id` attribute names the tenant. MEHO reads every page of the
  person's groups. A failed read is an error, never "not found".
- The approval card names the person by id (`user.id`). The approved run
  signs out that id and checks the tenant again; it never looks the name
  up again. A card without a person id is refused.
- The run calls the same `sign_out_tool`, with `for_user`. The audit row
  `auth.tool_sign_out` has the admin who ran the call (the approver) as
  `operator_sub`, and in the payload the admin who asked (`requested_by`,
  from the approval request) and `user_id` and `username` of the person. A failed Keycloak call is an
  error result and writes only the 502 row with `outcome` `failed`.

Tests: `tests/test_tools_sign_out_op.py`, `tests/test_realm_users.py`,
`cli/internal/cmd/admin/tools/tools_test.go`.

## Dependencies

- **`jinja2 >= 3.1.6`** — already a backplane dependency; no
  pyproject change.
- **`cryptography >= 50.0.0`** — already a backplane dependency (vendored
  for Vault TLS + JWT). T3 (#864) uses
  `cryptography.fernet.Fernet` for at-rest session-token
  encryption.
- **No new Python deps** for the chassis. T4 (#865) leans on the
  existing `authlib` dependency.
- **Tailwind standalone CLI** — runtime-of-image-build dependency
  only; never enters the running container or the wheel.

## FastAPI integration (Task #866)

T5 wires the chassis into the FastAPI app in
[`backend/src/meho_backplane/main.py`](../../backend/src/meho_backplane/main.py).
Five things land together:

1. **`RevalidateStaticFiles` mount** at `/ui/static` against the parent
   `ui/static/` tree, so the URLs `/ui/static/src/vendor/htmx.min.js`
   and `/ui/static/dist/tailwind.css` (referenced by `base.html`)
   resolve to the same mount. `check_dir=False` keeps the mount
   resilient on a fresh clone where `static/dist/` is empty; a
   request for the compiled stylesheet 404s until the operator runs
   the Tailwind build, which is the operator-facing remediation
   surfaced by this doc and by the lifespan log line. The lifespan
   startup also calls `ensure_static_dist_dir()` to create the
   directory so the mount construction never raises on a fresh
   clone. `RevalidateStaticFiles`
   ([`ui/static_files.py`](../../backend/src/meho_backplane/ui/static_files.py))
   is a thin `StaticFiles` subclass that stamps `Cache-Control:
   no-cache` on every asset: the console references these assets at
   stable, unversioned URLs whose content changes each release, and bare
   `StaticFiles` sends `ETag` + `Last-Modified` but no `Cache-Control`,
   so a browser may heuristically serve a stale copy after a roll (the
   "console lost its CSS after a deploy, a hard refresh fixes it"
   symptom, #3828). `no-cache` keeps the asset cacheable but forces an
   `If-None-Match` revalidation before reuse; the origin already answers
   a matching validator with `304 Not Modified`, so the body is re-sent
   only when it actually changed. HTML pages are already served
   `Cache-Control: no-store` by the routers, so only the static mount
   needed this.
2. **UI auth router** -- `/ui/auth/{login,callback,logout}`. Mounted
   via `build_router()` from `meho_backplane.ui.auth`. Reachable
   unauthenticated.
3. **UI surface router** -- aggregates the dashboard
   (`GET /ui/`) + every surface router. Mounted via
   `build_router()` from `meho_backplane.ui.routes`. Every route
   needs a session (`require_ui_session`). Most pages also need a
   role: they declare `require_ui_operator`, `require_ui_read_operator`
   or `require_ui_admin`, and each of these chains `require_ui_session`
   (see "RBAC gates" below).
4. **`UISessionMiddleware`** registered outside `CSRFMiddleware` and
   the request-context and audit middlewares. Only
   `FragmentNavigationMiddleware`, `UIFramingHeadersMiddleware` and
   `RequestBodyLimitMiddleware` sit outside it (`main.py`, the
   `add_middleware` calls). Out-of-prefix paths
   (`/api/*`, `/mcp/*`, `/healthz`, etc.) pass through untouched;
   `/ui/*` paths are gated by the session-cookie check, with
   `/ui/static/` and `/ui/auth/` exempted so the login flow + asset
   loads work for unauthenticated browsers. The JWT dependency on
   `/api/*` routes is untouched -- the session middleware short-
   circuits `/ui/*` BEFORE the JWT chain runs, satisfying the
   "session middleware before JWT" property the Initiative #337
   acceptance criterion #4 requires.
5. **`CSRFMiddleware`** registered just inside `UISessionMiddleware`.
   Guards state-changing `/ui/*` requests via the OWASP signed
   double-submit cookie pattern. Every authenticated render mints
   the token and sets the `meho_csrf` cookie with
   `SameSite=Strict; Secure; Path=/ui`; because the token is
   session-stable (#2345) the value is identical across renders, so
   a render can never rotate it out from under an open modal. HTMX
   surfaces echo the token in the `X-CSRF-Token` header via the
   `hx-headers` directive on the page `<body>`, and a global
   `htmx:configRequest` hook
   ([`csrf-token.js`](../../backend/src/meho_backplane/ui/static/src/app/csrf-token.js))
   re-reads the live cookie at request time and overrides the header
   so the double-submit pair is always in lockstep; classic HTML
   forms include the value in a `csrf_token` hidden field.

### CSRF requirement on every `/ui/*` state-changing POST (RESTRICTIONS)

**Every state-changing `/ui/*` request** (`POST` / `PATCH` / `PUT` /
`DELETE`) — including `POST /ui/runbooks/runs/<id>/abort`,
`POST /ui/runbooks/<slug>/publish`, `POST /ui/connectors/registry/...`, and
every other `/ui/*` write — **requires the double-submit CSRF token**:

* the `meho_csrf` cookie (minted + refreshed on every authenticated render),
  **and**
* an `X-CSRF-Token` request header (HTMX injects it from the page `<body>`'s
  `hx-headers`) **or** a `csrf_token` form field (classic-form fallback).

A request missing either half is rejected with **`403`**, body
`{"detail":"csrf_token_invalid"}`, and a machine-readable
`x-csrf-rejection-reason` response header (`missing_token` /
`value_mismatch` / `signature_invalid` / `no_session`). See
[`ui/csrf.py`](../../backend/src/meho_backplane/ui/csrf.py).

**`/api/v1/*` is exempt** — the CSRF middleware short-circuits on any path
outside the `/ui/` prefix (the Bearer-JWT surface has no ambient-cookie CSRF
vector to defend). That exemption is the source of a recurring
false-positive bug report: a **raw-curl repro that sends a Bearer JWT but no
`meho_csrf` cookie / `X-CSRF-Token` header** gets a `403` on
`POST /ui/runbooks/runs/<id>/abort` while the same call to
`POST /api/v1/runbooks/runs/<id>/abort` succeeds. The differential is the
CSRF gate, **not** an RBAC / opacity-floor difference — the `/ui` abort route
sits on the **same operator floor as REST** (`require_ui_operator`, passing
`caller_is_admin=probe.is_tenant_admin` to the service), and a genuine
assignee RBAC denial there renders an inline HTTP-**200** fragment, never a
`403` (see [`runbooks/driver.py`](../../backend/src/meho_backplane/ui/routes/runbooks/driver.py)).
So a `403` on a `/ui/*` write is a CSRF rejection (it carries the
`x-csrf-rejection-reason` header) or a role refusal (`detail` is
`insufficient_role` for a Reader, with the plain sentence in `message`, or
`tenant_admin_required`), never an assignee check.

**Known-repro pointer (for consumer bug reports):** a browser driving the run
through the driver page carries the cookie + header (both re-minted on every
fragment render), so the run-starter **can** abort their own run from the UI.
Reproduce against the **browser path**, not raw curl; a curl repro must set
both the `meho_csrf` cookie and the `X-CSRF-Token` header (or the
`csrf_token` form field) to clear the gate. Filed + resolved as
[`evoila/meho#2112`](https://github.com/evoila/meho/issues/2112). The
client-side [`session-expiry.js`](../../backend/src/meho_backplane/ui/static/src/app/session-expiry.js)
safety net surfaces a "session token expired — refresh the page and retry"
banner when a real browser hits this `403` (keyed on the
`x-csrf-rejection-reason` header), instead of leaving a dead control.

The dashboard view (`GET /ui/`, `ui/routes/dashboard.py`) shows:

* A grid of `card` tiles, one per entry of `_SURFACE_TILES` (10 today:
  Broadcast, Knowledge, Docs Corpus, Retrieval, Topology, Targets,
  Memory, Agents, Runbooks, Approvals), and a Deploy card with the
  deployed version, the installed connector packages and the
  ready/starting badge.
* A recent-operations tray (`_dashboard_recent_ops.html`): the newest
  50 `operation_execution` audit rows of the tenant, rendered on the
  server. `static/src/app/recent-ops-refresh.js` fetches the tray again
  from `GET /ui/dashboard/recent-operations` every 5 seconds while the
  page is visible. The tray needs the `operator` role; a `read_only`
  session sees a notice, and the fragment answers 403.
* A "Readiness checks" panel listing every registered probe with a
  green/orange pill matching `/ready`'s shape.

The stubs router (`ui/routes/stubs.py`) is empty: every surface has its
own router.

## KB read surface (G10.2-T1 #870)

`meho_backplane.ui.routes.kb` ships the read surface at `/ui/kb`:

- `GET /ui/kb` — entry list (empty query, paginated) or search results
  (non-empty query, HTMX fragment when `HX-Request: true`).
- `POST /ui/kb/search` — HTMX keyup-debounced search partial (returns
  `kb/_results.html` fragment).
- `GET /ui/kb/<slug>` — entry detail with server-side Markdown rendered
  via `markdown-it-py` (tables + strikethrough enabled) and pygments
  syntax highlight. 404 for missing or cross-tenant slugs.
- `GET /ui/kb/<slug>/preview` — hover-preview HTMX partial with
  query-term `<mark>` highlight markup.

**Dependencies added:** `markdown-it-py[linkify] >= 4.2.0`,
`pygments >= 2.18`, `python-multipart >= 0.0.32`.

The renderer singleton lives in `meho_backplane.ui.routes.kb.render`.
A module-level `threading.Lock` guards the shared `MarkdownIt` instance
(not thread-safe for concurrent `render()` calls). The pygments CSS is
generated once at module load and injected as an inline `<style>` block
in the entry-detail template. It is **one token set** under `.kb-code`
(pygments `default`, whose dark token colours read on the evoila theme's
light surface), with pygments' own opaque container background stripped
so the block sits on the live `var(--color-base-200)` surface the
template pins — rather than forcing a light background via the dead
DaisyUI 4 `--b2` variable (#2452).

It used to carry two sets, a dark one under `.kb-code` and a light
override under a `data-theme` scope, because the console had two themes.
With one theme the dark set could never be selected, so every KB page
shipped a stylesheet it could not use; it was dropped with the second
theme.

## KB editor modal + mobile reflow (G10.2-T3 #872)

T3 extends `meho_backplane.ui.routes.kb` with two write routes and
mobile-reflow CSS on the entry detail page:

- `POST /ui/kb/editor-preview` — HTMX live-preview partial. Accepts a
  `body` form field (max 65 536 bytes), renders it via `render_markdown`,
  returns the `kb/_editor_preview.html` fragment. Any `operator` or
  `tenant_admin` can call this (read-only Markdown transform on the kb
  surface's `require_ui_operator` floor).
- `POST /ui/kb/new` — editor save. Requires `tenant_admin` role (enforced
  by `_require_tenant_admin()`: loads the session with
  `load_fresh_session()`, checks the access token with
  `verify_access_token_with_refresh()`, checks
  `operator.effective_tenant_role == TenantRole.TENANT_ADMIN`, so a
  platform admin counts as one). An optional `tags` field takes
  comma-separated tags, stored as `metadata["tags"]`. On success returns
  HTTP 204 + `HX-Redirect: /ui/kb/<slug>`; on failure re-renders the
  `kb/_editor_modal.html` fragment with a 200 and an inline error banner
  (HTMX does not swap a 4xx answer).

**Editor modal** (`kb/_editor_modal.html`): DaisyUI `<dialog>` element
with a slug input, a CodeMirror 6 editor pane (`#kb-editor-cm`), a live
preview column (`#kb-editor-preview-content`), and a hidden textarea
(`#kb-editor-body`) that HTMX reads for the preview POST. Variables use
`| default('')` / `| default(none)` so the template is safe when
`{% include %}`'d from `index.html` without the editor-specific context
keys (Jinja2 StrictUndefined catches bare names; the `| default()`
filter intercepts the Undefined object before the strict check fires).

**CodeMirror 6** (`static/src/vendor/codemirror-bundle.min.js`): a
single-file IIFE bundle (SHA256 `a411a47c…`, 606 KB) built offline with
esbuild from `codemirror@6.0.1` + `@codemirror/lang-markdown@6.3.2`.
Exposes the `CM` global with `EditorView`, `EditorState`, `basicSetup`,
`markdown`, `keymap`, `defaultKeymap`, `historyKeymap`, `indentWithTab`.
Mounted via a `MutationObserver` on the `<dialog>` `open` attribute — the
editor is created on first modal open and reused across open/close cycles
so the operator's draft persists without a hidden-textarea seed.

**Mobile reflow** (`kb/detail.html` `{% block scripts %}`): CSS added to
`.kb-body` prevents horizontal page overflow at narrow widths:
`overflow-wrap: break-word`, `word-break: break-word`; code blocks cap at
`max-width: 100%` and scroll inside their own box; tables use
`display: block; overflow-x: auto`; images cap at `max-width: 100%`.

## KB upload surface (G10.2-T2 #871)

Task [#871](https://github.com/evoila/meho/issues/871) extends
`meho_backplane.ui.routes.kb` with the upload surface. All upload
routes require `tenant_admin` role enforced by the new
`require_ui_admin` dependency in `meho_backplane.ui.auth.middleware`.

### Routes

| Route | Renders |
| ----- | ------- |
| `GET /ui/kb/upload` | Upload page (`kb/upload.html`) with Alpine.js drag-and-drop zone. Mints a CSRF token and sets the `meho_csrf` cookie. `tenant_admin` required. |
| `POST /ui/kb/upload` | Single-file upload. Accepts one `.md` file (field `file`) via `multipart/form-data`. Optional `slug` field overrides the filename-derived slug. Calls `KbService.create_entry` (one entry per slug; the same body skips the embedding work). Returns `kb/_upload_progress.html` partial with `alert-success` or `alert-error`. |
| `POST /ui/kb/upload/bulk` | Bulk upload. Accepts multiple `.md` files under the `file` field. Processes each independently (partial failure allowed). Returns the same `kb/_upload_progress.html` partial with a per-file results table. |

**Route ordering:** `GET /ui/kb/upload` is registered before
`GET /ui/kb/{slug}` in `build_kb_router()` so FastAPI's first-match-wins
routing does not swallow the literal "upload" path segment as a slug.

### RBAC gates (`require_ui_admin`, `require_ui_operator`)

`UISessionContext` (the context returned by `require_ui_session`)
deliberately omits the tenant role to keep read-only routes free of
JWT-decode overhead. Two role-gated dependencies in
`meho_backplane.ui.auth.middleware` chain on top of it and share one
body (`_require_ui_role`):

- `require_ui_admin` — `tenant_admin` only; 403
  `detail="tenant_admin_required"` below that. Upload routes, template
  authoring, runbook reassign and the other admin writes use it.
- `require_ui_operator` — `operator` or `tenant_admin`; 403
  `detail="operator_required"` for `read_only` on a page that only reads
  (`GET`). On a route that asks for a change (any other method) a
  `read_only` session gets 403 `{"detail": "insufficient_role", "message":
  "<the sentence>"}`, the same answer as REST
  ([agent-permission-model.md](agent-permission-model.md#a-reader-cannot-ask-for-a-change-operationsrole_floorspy)).
  A `POST` form that only reads (the knowledge
  search and the editor preview, the corpus search, a docs text read, the
  retrieval pages) uses `require_ui_operator_read` and keeps
  `operator_required`. The operation preview uses `require_ui_any_role`:
  every role passes, and the policy gate decides. The call form
  `POST /ui/operations/call` uses `require_ui_call_role`: every role
  passes, except that a `read_only` session gets the code and the
  sentence for an operation that asks for a change. A Reader's read goes
  on, and the policy gate decides. The Run dialog's poll
  `GET /ui/operations/runs/{run_id}` uses `require_ui_any_role` too, so a
  Reader's read that takes longer than a second shows its result; only
  the person who started the run reads it, any other id is `404`. It is the
  console twin of
  the REST `require_role(TenantRole.OPERATOR)` floor. Every console route that
  queues an operation, or starts, advances or aborts a runbook
  run, declares it: `POST /ui/vault/put`, `/delete` and `/move`, `POST /ui/runbooks/runs`,
  `POST /ui/runbooks/runs/{run_id}/next` and `/abort`. So does every
  console page that reads through an operation or the audit log, because
  the REST route it mirrors has the same floor: the whole Vault console
  (`/ui/vault`, `/list`, `/read`, `/versions`, `/status`, `/auth` and the
  three write confirm modals), the Keycloak read pages (`/ui/keycloak`,
  `/clients/{client_uuid}`, `/users`), and the audit console (`/ui/audit`,
  `/results`, `/my-recent`, `/show/{audit_id}`; the replay tree keeps its
  own tenant_admin check). A `read_only` person gets `403
  operator_required` on these pages before any operation runs or any
  audit row is read. The same floor covers every console read page whose
  REST twin needs `operator`: event sources, conventions, knowledge
  (`/ui/kb`), agents and agent runs, agent principals, checks,
  connectors and the connector registry, the docs corpus, operations,
  pairing, runbooks and runbook runs, runners, scheduler, sensors,
  topology, retrieval (`/ui/retrieval` and its four POST tabs), and
  broadcast (`/ui/broadcast`, `/feed`, `/history`, `/stream`,
  `/event/{audit_id}`). The pages that hand a read service an
  `Operator` (event sources, conventions, agent runs) take it from
  `require_ui_read_operator` (`ui/routes/operator_read.py`), which
  chains `require_ui_operator`. `build_read_operator`
  (`ui/routes/memory/operator.py`) checks no role and serves memory
  reads only: their REST floor is `read_only`.
  A `read_only` session can open only the dashboard, its account and
  tenant pages, memory, automation and approvals (the approvals list is
  what a `read_only` approver needs). `tests/test_ui_operator_read_floor.py`
  pins this: it checks each operator page against the `require_role`
  floor of its REST twin, checks that the REST twin of each `read_only`
  page is open to `read_only`, and walks every console `GET` route with
  a `read_only` session, expecting `403` on every page that is not on
  the `read_only` list.

**One role for every console check.** Both gates, and every role check
inside a console page, read `Operator.effective_tenant_role`
(`auth/operator.py`): a platform admin counts as `tenant_admin` in every
tenant, whatever their role group there is. This holds for:

- the write pages and forms that lift the login themselves
  (`resolve_operator_or_403` in `ui/routes/connectors/operator.py` and
  `ui/routes/agents/operator.py`, `resolve_grants_admin_or_403`, and the
  checks of the Keycloak, knowledge and topology forms),
- the buttons of an Admin on the read pages (`OperatorRoleProbe`,
  `is_ui_tenant_admin` and `is_ui_operator` in `ui/roles.py`),
- the menu entry "Blocked people" (`is_menu_admin` in
  `ui/auth/revalidation.py`, and the sign-in in `ui/auth/routes.py`),
- the connector review (who opens the drawer, which copies the dialog
  "Pick a copy" lists, the tick boxes and the switches of a row),
- the runbook pages (whose runs the list shows, the row actions, the
  full template, and who ends a run of another person),
- the start of an agent run in the console. The run itself acts with the
  role of an agent run (`auth/delegation.py`).

The badge "role" of the account page shows this role too. The list of
tenants on the account page and in the tenant picker keeps the role
group of the person in each tenant. A machine login (agent, service or
runner) keeps its own role, also with the platform admin claim. A guard
test fails when console code reads the role group for a decision
(`tests/cross/test_role_checks_read_the_helper.py`).

Upload routes chain `require_ui_admin` on top:

1. Loads the session row with `load_fresh_session` (the stored tokens
   are Fernet-encrypted).
2. Checks the access token with `verify_access_token_with_refresh`.
   This calls `verify_jwt_for_audience`, refreshes an expired token
   once, checks the current tenant, and returns the `TenantRole`.
3. Compares rank against `TENANT_ADMIN`; raises HTTP 403 with
   `detail="tenant_admin_required"` if insufficient.
4. Returns the same `UISessionContext` so callers use `tenant_id` /
   `operator_sub` without a second dependency.

`operator` and `read_only` roles receive a 403, not a redirect (and
`read_only` gets the same 403 shape from `require_ui_operator`).
Unauthenticated requests still get the standard 302 → login from
`require_ui_session`.

### File validation

`_process_upload_files()` enforces the following per file before
calling `KbService.create_entry`:

- Extension must be `.md` (case-insensitive).
- Size cap: 512 KiB (`_MAX_UPLOAD_BYTES`). Enforced by reading only
  `_MAX_UPLOAD_BYTES + 1` bytes and checking the length.
- Content must decode as valid UTF-8.
- Slug derivation: strips `.md`, NFKD-normalises, lower-cases,
  replaces non-alphanumeric runs with hyphens, strips leading/trailing
  hyphens, caps at 200 chars (`_filename_to_slug()`).
- Slug is validated by `KbService.create_entry` (raises
  `InvalidKbSlugError` on invalid shape).

Errors are caught per-file; the list always has one entry per uploaded
file so the template renders every row.

### OOB live-list update

On success, `kb/_upload_progress.html` emits a bare `<tr
hx-swap-oob="afterbegin:#kb-results-body">` element for each
newly created entry. HTMX 2 picks this up and prepends the row into
the visible KB list table (`#kb-results-body` in `_results.html`)
without a page reload. If the operator navigated directly to
`/ui/kb/upload` (so the list table is not rendered), HTMX silently
ignores the OOB swap because the target element does not exist in the
active DOM.

### Idempotency

`KbService.create_entry` writes one entry per tenant and slug. Uploading
the same file again updates that entry; it does not make a second one.
When the body is the same, the body-hash check skips the embedding work.
The upload endpoint reports `status="success"` both times.

### Tests

`backend/tests/test_ui_kb_upload.py` covers: route-ordering regression,
auth boundary (unauthenticated → 302), RBAC (operator → 403), upload
page render, single-file success + OOB row, slug override, non-`.md`
rejection, oversized rejection, binary/non-UTF-8 rejection, invalid slug
override, bulk upload with partial failure, idempotent re-upload, and
CSRF enforcement.

The chassis smoke test
[`backend/tests/test_ui_chassis_smoke.py`](../../backend/tests/test_ui_chassis_smoke.py)
exercises every acceptance criterion: unauth dashboard -> 302
login, login -> 302 Keycloak, callback -> session row + 302 /ui/,
authenticated dashboard render (page title, five sidebar links, at
least six cards and the recent-operations tray), the tray's role gate,
CSRF rejection on missing/mismatched/forged tokens,
positive control on matched token, and middleware-order sanity
(/api/* passes through untouched).

## Broadcast surface (Tasks #867, #868, #869)

Initiative [#338](https://github.com/evoila/meho/issues/338) (G10.1
Activity broadcast UI), Task [#867](https://github.com/evoila/meho/issues/867)
(G10.1-T1) replaces the chassis stub at `/ui/broadcast` with the real
**live activity feed**: an SSE-streamed, reverse-chronological event
list with an empty state and a 1000-row in-DOM cap. Task
[#868](https://github.com/evoila/meho/issues/868) (G10.1-T2) adds the
**filter bar** (op_class / principal / target / op_id), the **event
detail drawer**, and the **PII 🔒 visualisation**. Task
[#869](https://github.com/evoila/meho/issues/869) (G10.1-T3) adds the
**wall-monitor mode** (`?wall=1`), the **Last-24h replay tab**, and the
**long-display session refresh** (a sliding-session extension) that
keeps a full-screen wall display from logging out mid-stream.

### Routes

| Route | Renders |
| ----- | ------- |
| `GET /ui/broadcast` | Full-page live-feed view (`broadcast/feed.html`, extends `base.html`). Sidebar active-state on Broadcast. Shows agent announcements only; the header says only trusted agents post and links the audit log. The Live tab opens with up to 50 recent announcements of the session tenant (see "Live preload" below). Accepts `?principal=&target=` so a copy-pasted filtered URL reproduces the view. `?wall=1` selects the no-chrome wall-monitor layout (`broadcast/wall.html`) instead. |
| `HEAD /ui/broadcast` | The tenant probe of `page-tenant.js`: `200` with no body for the current tenant, `409` from the tenant check for a changed one. Its own route, kept out of the API schema, so `GET` keeps its operation id. |
| `GET /ui/broadcast/feed` | Filtered feed **fragment** (`broadcast/_feed.html`) — the filter-bar submit target. Re-renders the feed with the active server-side filters baked into a fresh `sse-connect` URL and a fresh preload. Its `HX-Push-Url` header puts the full page address with the chosen filters (`/ui/broadcast?target=…&principal=…`) into the address bar, so a reload and the tenant probe use the page route. |
| `GET /ui/broadcast/stream` | SSE bridge behind `require_ui_operator` (`text/event-stream`). The feed view's `sse-connect` target. Accepts `principal` / `target` filters. |
| `GET /ui/broadcast/history` | Last-24h replay **fragment** (`broadcast/_history.html`) — the "Last 24h" tab's HTMX target. A finite read of the tenant's last-24h stored announcements seeded into the shared `broadcastFeed` controller. |
| `GET/POST /ui/broadcast/overrides`, `DELETE /ui/broadcast/overrides/{override_id}` | The Overrides tab (`ui/routes/broadcast/overrides.py`). A `tenant_admin` lists, creates and deletes broadcast override rules. For another role the list answers 403 with a gated view that shows no rules, and a create or delete answers 403. |

Every broadcast route above except the Overrides tab needs the `operator` role (`require_ui_operator`,
the floor of `GET /api/v1/broadcast/recent` and `GET /api/v1/feed`); a
`read_only` session gets `403 operator_required`.

### Why a UI-owned SSE bridge instead of subscribing to `/api/v1/feed`

The canonical per-tenant SSE feed is `GET /api/v1/feed` (G6.1-T4 #310),
which authenticates via the `Authorization: Bearer <jwt>` header. The
browser's `EventSource` — which the HTMX `sse` extension uses under the
hood — **cannot set custom request headers** (the WHATWG `EventSource`
constructor exposes only `withCredentials`); it sends cookies, not a
Bearer token. So pointing `sse-connect` at `/api/v1/feed` from a
logged-in operator's browser would be answered with a 401 and the SSE
state machine would tighten into a reconnect loop. (The chassis
dashboard's recent-activity snippet originally wired
`sse-connect="/api/v1/feed"` directly and was inert for exactly this
reason. The dashboard now shows a server-rendered recent-operations
tray instead.)

The broadcast view instead subscribes to `/ui/broadcast/stream`, a
UI-owned route under `/ui/` so the existing `UISessionMiddleware` gates
it with the BFF session cookie — the same auth boundary as every other
`/ui/*` page. The stream's tenant comes from the validated session
(`UISessionContext.tenant_id`), never a query parameter, so the
cross-tenant isolation guarantee is identical to `/api/v1/feed`. Both
routes stream deliberate agent announcements from the announcement
archive through the same generator,
`meho_backplane.api.v1.feed.announcement_feed_frames`, and pick the
start with the same `resolve_feed_start`: a `Last-Event-Id` checkpoint
of this tenant first, then `since`, else from now. A `Last-Event-Id`
that is not a checkpoint of this tenant is ignored, so the stream starts
fresh; a bad `since` is a 400. So a reconnect that started on either
surface resumes the same way.

### Live-streaming model (JSON feed → server-authored rows)

`/api/v1/feed` (and the bridge) stream `BroadcastEvent` **JSON** — the
same shape `meho status --watch` and the MCP resource consume, out of
scope to reshape into HTML frames. The HTMX `sse` extension would
otherwise swap that JSON in as raw text. Instead a hidden sink element
carries `sse-swap="broadcast"` (so the extension subscribes and owns
reconnect/backoff); the `broadcastFeed` Alpine controller hooks
`htmx:sse-before-message`, parses the JSON, `preventDefault()`s the raw
swap, and prepends the event to its bounded `events` array. Each event
renders through the server-authored `broadcast/_event_row.html` partial
via an Alpine `<template x-for>` — **server-side markup, client-side
data binding** (the only split the JSON feed allows). The op_class →
DaisyUI badge colour table is serialised server-side into the page so
the colour policy stays one auditable map.

### Templates + JS

| File | Purpose |
| ---- | ------- |
| `broadcast/feed.html` | Full-page view: header (who posts, where operations are recorded, Wall mode link), the Live / Last 24h / Overrides tabs, filter bar include, feed-fragment include. Loads the controller `<script src>` in the head-level `{% block component_scripts %}` so it executes before `alpine.min.js`. |
| `broadcast/_filter_bar.html` | The toolbar of the Live tab: a search box and phase pills (All, Start, Update, Completed) that filter the rows in the browser, and the target / principal controls that `hx-get` `/ui/broadcast/feed`. The search text and the phase live in the Alpine store `broadcastFilters`, outside the `#broadcast-feed` element that a target or principal change replaces, so the toolbar and the rows stay in step after a replace and after a tab switch. No operation filter. |
| `broadcast/_feed.html` | The swappable feed fragment: the preloaded rows as JSON in its `data-events` attribute, the SSE sink (with the filtered `sse-connect` URL), status bar, empty state, `<template x-for>`. Wraps the `broadcastFeed` Alpine controller (`useFilters: true` in the console, `false` on the wall). |
| `broadcast/_event_row.html` | Announcement row, full width: phase badge, agent, target and ticket badges that link to the audit log, the exact UTC time, and the announcement text (bound via `x-text`, three lines until opened). "Details" opens the full text, the metadata, audit links and a "Copy text" button on every screen width. The button says "Copied" only after the clipboard write succeeds, and "Copy failed" when it fails. No operation row and no drawer. |
| `broadcast/wall.html` | The no-chrome wall-monitor view (Task #869): a standalone document (not `extends base.html`) that drops the top bar / sidebar / filter bar and embeds `_feed.html` with `wall=True` (taller rows + auto-scroll). |
| `broadcast/_history.html` | The Last-24h replay fragment (Task #869): seeds the shared `broadcastFeed` controller with the stored announcements the `/ui/broadcast/history` route read from the archive, so the rows render through `_event_row.html`. No kind switch since #3762. |
| `static/src/app/broadcast-feed.js` | The `broadcastFilters` store and the `broadcastFeed` Alpine component (registered on `alpine:init`; loaded from the head-level `component_scripts` block — before `alpine.min.js`, or the registration is lost). External deferred script, not inline, to stay CSP-ready. Holds the seed from the `data-events` attribute (`JSON.parse`), the ordered insert and 1000-row trim, `visibleEvents` (announcements only, narrowed by the store when `opts.useFilters` is set), the timestamp / phase / targets / claim helpers, `copyText` (a promise that tells whether the write succeeded), and the `opts.autoScroll` wall-monitor behaviour. It adds no window listener. |

### Performance + empty state

* **1000-row cap** — `IN_DOM_ROW_CAP` is passed into the page; the
  controller inserts each event at its place and trims `events.length`
  to the cap so a sustained stream keeps the DOM bounded.
* **Order** — newest first, by `ts` and then by the row key. The preload
  and the stream use the same order: a stream row goes to its place, not
  always to the top, and a row that is already in the list is replaced by
  the newer copy.
* **Empty state** — shown while no row is visible: "No agent
  announcements match your filters yet.", or, when the search or phase
  hides every row, "No announcements match your search or phase filter."

### Live preload

`_fetch_live_seed` (`ui/routes/broadcast/feed.py`) reads the session
tenant's announcements of the retention window
(`BROADCAST_RETENTION_HOURS`) from the `agent_announcement` archive,
newest first (`created_at`, then `id`). The Principal filter is part of
the query; the Target filter runs on each row (an announcement names its
targets in `target` and `targets`). Both run before the 50-row cut, so the
rows of a rare target show too. A row that cannot be read is logged
(`ui_broadcast_live_seed_row_unreadable`) and left out. A database error
is logged (`ui_broadcast_live_seed_unavailable`) and gives an empty list;
the page opens and the stream fills it.

Before the rows, the preload gives a number to each row an older server
stored without one (`number_unnumbered_rows`, the archive reader's own
step), so such a row shows in the list and the stream does not send it a
second time. Then it reads the tenant's stream position (the
`seq` of the newest stored announcement, `archive_watermark`). The
`sse-connect` address carries its watch checkpoint as `since`, also when
no row matches the filters or a row read fails, so the stream replays
every announcement stored after that read. Every row read of the preload
takes only rows up to that position (`seq <= position`), so a row stored
between two reads does not move the list; the stream sends it. When the
position read fails, the address has no `since`; the stream then starts
with its own recent rows. On a reconnect the browser's `Last-Event-Id` wins. The wall
(`?wall=1`) uses the same Target and Principal filters for the preload
and the stream.

Each row names the agent that published (`owner_sub`, else
`principal_sub`), and no one else. The row does not say for whom the
agent acts: a stored row of a hosted run looks the same when a person
started the run and when the agent started it with its own login. So the
row has no "for" text, and the details block has no "Acts for" field.
This holds for every kind of run. The agent's badge is no
link: no Audit filter finds the rows of a hosted run's agent. Rows are ordered by the timestamp text with the seconds
fraction padded to six digits (a JavaScript `Date` keeps only three), and
by the row key only for equal times.

### Filters (Task #868, work item #3) — server-side three vs client-side op_id

The filter bar exposes four controls but they split across two layers:

* **op_class / principal / target — server-side.** These are the three
  filters the stream bridge (and `/api/v1/feed`) accept. The filter bar
  `hx-get`s `/ui/broadcast/feed` (`hx-include` carries the three values,
  `hx-target="#broadcast-feed"`, `hx-swap="outerHTML"`,
  `hx-push-url="true"`). The fragment route embeds them in a fresh
  `sse-connect="/ui/broadcast/stream?op_class=…&principal=…&target=…"`
  URL (built by `_stream_url`, `urlencode`-escaped). HTMX
  auto-processes the swapped fragment, so the `sse` extension tears down
  the prior subscription (the replaced node) and opens the filtered one
  — the **server** drops non-matching events before they reach the
  browser. Empty filters are omitted from the URL so "All" streams
  everything.
* **op_id — client-side.** The stream exposes no op_id parameter, and
  adding one would diverge the bridge from `/api/v1/feed` (out of
  scope). Instead the op_id input lives **outside** the swapped
  fragment, so the input **element** (and the operator's typed value)
  survives a server-filter re-render. The **active filtering**, though,
  lives in the `broadcastFeed` controller **inside** the swapped
  fragment: a server-side op_class/principal/target change `hx-get`s the
  fragment route **without** op_id (it is excluded from `hx-include`),
  re-mounts the controller, and seeds `opIdFilter` empty — so without
  more, the op_id filter would silently stop applying after every server
  re-render even though the input still shows the text. The controller
  closes that gap in its `init`: on every mount (initial load **and**
  each swap) it re-reads the live op_id input as the single source of
  truth, so the client-side narrowing keeps applying. On each debounced
  keystroke the input also dispatches a `broadcast-op-id-changed` window
  event the controller listens for
  (`x-on:broadcast-op-id-changed.window`) and recomputes `visibleEvents`
  — a case-insensitive substring filter over the already-streamed
  `events` — without touching the live SSE subscription. The op_id seed
  is also passed into the controller on render so a copy-pasted
  `?op_id=` URL narrows the view on first paint (the `init` read then
  reconciles it with the live input value).

The target dropdown is populated from the `targets` table scoped to the
session tenant (`feed._target_names`, capped at 500) — a tenant-A
operator can only filter by tenant-A targets.

### Event detail drawer (Task #868, work item #4) — keyed on audit_id

A feed-row click calls the controller's `openDrawer(ev)`, which
`htmx.ajax`-GETs the drawer fragment into `#event-drawer`. The path
parameter is the **audit id**, not the broadcast event id:

* The broadcast `event_id` identifies the announcement on the feed — it
  is not a column on `audit_log`.
* The canonical, queryable record is the `audit_log` row, keyed by
  `audit_log.id`, which every `BroadcastEvent` carries as `audit_id`.
  The drawer's full payload + `request_id` exist only there.

So the row builder reads `ev.audit_id` for the path and passes
`ev.event_id` as the `event_id` query param for display only. The route
resolves the row tenant-scoped (`audit_log.tenant_id =
session.tenant_id` as the first `WHERE` predicate; a cross-tenant id is
an opaque 404) and renders identity + metadata + the three identifiers
(audit_id / request_id / broadcast event_id). Alpine
`x-on:click.outside` (+ Escape + Close) dismisses the drawer; Alpine
only evaluates `.outside` while the element is visible, so the swap-in
click cannot immediately re-close it.

### PII discipline in the drawer (Task #868, work item #7)

The feed row's 🔒 marker keys off the **redacted** broadcast payload
(missing `params` ⇒ aggregate-only — the T1 signal). The drawer is the
sharper case: it reads the **unredacted** `audit_log` payload, so
rendering it raw for a `credential_read` op would defeat decision #3 on
click. The drawer therefore reproduces the publisher's verdict:

* When the audit row carries `payload["broadcast_detail_effective"]`
  (the G6.3 resolver's recorded `"full"` / `"aggregate"` decision —
  including any per-tenant override), the drawer honours it verbatim.
* Otherwise it classifies the op via `classify_op` against the op id
  (recovered from `payload["op_id"]`, falling back to the publisher's
  own `http.{method}:{path}` heuristic so the class matches) and treats
  the `credential_read` / `credential_mint` / `audit_query` classes as
  aggregate-only.

For an aggregate-only verdict the drawer never builds the payload view
at all — it renders the 🔒 placeholder. For the full-detail path it
strips the audit-only keys (`op_id`, `op_class`,
`broadcast_detail_origin`, `broadcast_detail_effective`) before the
`| tojson` dump so the drawer shows the request params only, never the
internal forensic metadata (`tenant_rule:<uuid>` origins stay
audit-side).

### Performance + empty state

* **1000-row cap** — `IN_DOM_ROW_CAP` is passed into the page; the
  controller inserts each event at its place, newest first, and trims
  `events.length` to the cap so a sustained stream keeps the DOM bounded.
* **Empty state** — shown while `visibleEvents` is empty (no rows yet,
  or the search or phase filter hides every row).

### Wall-monitor mode (Task #869, work item #5) — `?wall=1`

`GET /ui/broadcast?wall=1` selects `broadcast/wall.html` instead of
`broadcast/feed.html`. The wall view is a **standalone document** (not
`{% extends "base.html" %}`) so it drops the DaisyUI drawer shell —
no top bar, no sidebar, no filter bar — and maximises the feed for a
full-screen team-room monitor. It is opened in a new tab from the
in-chrome view's "Wall mode" button so the monitor can be cast
independently of the operator's working session.

The wall view embeds the **same** `broadcast/_feed.html` fragment with
`wall=True`, so it inherits the live SSE wiring, the `EventSource`
auto-reconnect + `Last-Event-Id` replay durability, and the 1000-row
in-DOM cap unchanged — only the chrome and the visual density differ.
`wall=True` flips the `broadcastFeed` controller's `autoScroll` on (it
scrolls the list to the top, where the newest event prepends, as events
arrive) and renders taller rows (`_event_row.html` reads the `wall`
flag). A clicked row still opens the T2 event-detail drawer, overlaid
as a right-hand panel on the wall layout.

### Long-display session refresh (Task #869, work item #5) — sliding session

The wall monitor runs for hours, but the BFF session row's `expires_at`
is set at login to roughly the access-token TTL (minutes to ~an hour).
The load-bearing failure this guards against: the browser `EventSource`
**permanently fails on a non-200 response** (WHATWG SSE spec) and does
not reconnect. So once the session lapses, the next SSE reconnect to
`/ui/broadcast/stream` is 302-redirected to login by
`UISessionMiddleware` — a non-200 — and the feed dies silently with no
recovery.

The fix is a **server-side sliding-session extension** in
`session_store.load_session`. Token refresh (`ui/auth/refresh.py`)
renews the access token, but it does not move the session row's
`expires_at`. On every active
`/ui/*` load (each SSE reconnect is one), when the row is within
`UI_SESSION_SLIDING_EXTENSION_SECONDS` of `expires_at`, the load pushes
`expires_at` out to `now + sliding_window` — bounded by an absolute
ceiling `created_at + UI_SESSION_ABSOLUTE_LIFETIME_SECONDS`. This is the
standard idle-vs-absolute session-timeout pairing (OWASP ASVS v4 §3.3):
the sliding window keeps an in-use display alive; the absolute cap
guarantees a daily re-auth even for a permanently-displayed monitor.
`sliding=0` disables the extension. The settings default to a 1h sliding
window and a 10h absolute cap (#5518), the same as the shipped realm's
`ssoSessionIdleTimeout` (3600) and `ssoSessionMaxLifespan` (36000): the
console session then ends together with the login server's session, not
after it with a renewal that can only fail. The mutation is server-side-controlled
(clock + config only, never client-supplied), so it runs safely on every
load.

### Last-24h replay pane (Task #869, work item #6) — `/ui/broadcast/history`

The in-chrome view carries a **Live / Last 24h / Overrides** tab strip. The Live tab
is the SSE feed; the "Last 24h" tab lazy-loads `/ui/broadcast/history`
the first time it is shown (`hx-trigger="intersect once"` fires the GET
when the initially-hidden pane scrolls into view).

The history route reads the tenant's newest stored announcements from
the `agent_announcement` archive (#3758) through
`broadcast.archive_reader.latest_announcements`: a **finite** read that
returns immediately (no streaming, no `while True`, so it cannot hang a
worker). The window is `now - retention_hours`
(`BROADCAST_RETENTION_HOURS`, default 24), bounded by the same 1000-row
in-DOM budget as the live feed, newest-first. Broadcast shows only
deliberate agent announcements, so the "Operations" filter shows
nothing; the audit console and `query_audit` are the record of
operations.

The route passes the events as the `history_events` list, which the
fragment renders through Jinja's `| tojson` filter into the single-quoted
`data-events` attribute of the pane. The **same** `broadcastFeed`
controller the live feed uses reads that attribute on `init` and
`JSON.parse`s it, so a history row renders through the same
`_event_row.html` partial — a history row is byte-identical to a live
row. The Live tab's search and phase do not apply to the history pane.
The history fetch is fail-soft: a database error returns an empty list
(the pane shows its empty state) rather than 500-ing the fragment.

**Why a single-quoted attribute.** Event fields (`activity`, `target`,
`principal_sub`) are written by agents. `tojson` writes `<` `>` `&` `'`
and U+2028/U+2029 as `\u` escapes but leaves `"` as is, so the JSON goes
into a single-quoted attribute, where a `"` in a field is plain text and
no field can end the attribute. No template variable sits inside a
`<script>` element.

**The `op_id` scalar sinks (follow-up to B1, same PR #1044).** Today the
Broadcast page has no `op_id` filter (#3762). The live feed's `x-data`
still uses a single-quoted attribute, and its only server value is
`autoScroll: {{ wall | tojson }}`, a boolean; no query parameter reaches
it. The history below explains why the attribute is single-quoted. The same
`tojson`-in-a-double-quoted-`x-data` class shipped on the live feed too:
`_feed.html`'s `opIdFilter: {{ op_id_filter | tojson }}` and
`_filter_bar.html`'s `x-data="{ opId: {{ op_id_filter | tojson }} }"`.
Both echo the reflected `op_id` query param (`GET /ui/broadcast` and
`GET /ui/broadcast/feed`), so a crafted link
(`/ui/broadcast?op_id=" autofocus onfocus=…`) is a **reflected** XSS in
the victim operator's session — not merely self-XSS. Because the seed
here is a flat options object (not the events array the history island
carries), the fix switches the `x-data` **attribute delimiter to single
quotes** rather than adding a second data island: `tojson` escapes `'` to
`'` (it never emits a raw single-quote) and escapes `<`/`>`/`&`, so a
single-quoted attribute is breakout-proof for any scalar while the
value's `"` bytes ride harmlessly inside it. The static config has no raw
`'` (`op_class_badge_json` is `json.dumps` output, double-quoted only), so
the delimiter is unambiguous, and behaviour is byte-identical. The
sibling `value="{{ op_id_filter }}"` is in an autoescaped attribute
(Jinja escapes `"` to `&#34;`) and was already safe. Regression tests in
`test_ui_broadcast_filters.py` drive both routes with a breakout `op_id`
and parse the response to assert no handler grafts onto an `x-data`
element.

**The runbook editor island (G2.x #100, Goal #87 security review).** The
runbook authoring editor (`runbooks/editor.html`) was the lone
data-bearing `x-data` that never received the PR #1044 hardening: it
interpolated `initialSteps: {{ initial_steps_json | safe }}` (the `safe`
filter disables autoescape entirely, and the upstream `json.dumps` leaves
`"` raw) plus `| tojson` scalars (`slug` / `title` / `description` /
`target_kind`) inside a **double-quoted** `x-data="…"`. Any runbook field
(`OperationCallStep`/`ManualStep` `title`/`body`, `RunbookTemplateBody`
`title`/`description`) containing a `"` broke out — a stored XSS on
`GET /ui/runbooks/{slug}/edit` and a reflected XSS on the
`POST /ui/runbooks/new` 422 re-render, both in an authenticated
`tenant_admin`'s session. The fix is the canonical one: single-quote the
attribute (`x-data='runbookEditor({…})'`) and render the step tree with
`{{ form_steps | tojson }}` over the raw list (`build_editor_context`
passes the raw list; the template does the `tojson`), so every field — `"` bytes included — stays
inert inside the value. This was the last `| safe` in an HTML-attribute
context under `ui/templates/`; the single-quoted `x-data` + `| tojson`
pair is now the canonical UI output-encoding rule for any template
binding untrusted data into Alpine. Regression coverage lives in
`test_ui_runbooks_editor.py` (stored + reflected paths), reusing the
`_assert_no_xss_breakout` parser harness from `test_ui_broadcast_filters.py`.

### Cross-tenant isolation

The page carries no tenant data beyond the operator's own identity; live
announcements arrive over the tenant-scoped bridge, which reads the
archive for `session.tenant_id`. The target dropdown and the event
drawer both scope to `session.tenant_id` at the SQL `WHERE` clause —
never a query parameter — so a tenant-A operator can never surface
tenant-B targets or audit rows. The history pane keys the same way: it
reads the archive for `session.tenant_id`, taken from the validated
session, never a query parameter — so a tenant-A operator's replay can
never surface tenant-B announcements. The wall view reuses the live feed
fragment, so it inherits the live bridge's tenant scoping unchanged. The
[T1 broadcast suite](../../backend/tests/test_ui_broadcast_feed.py) pins
that the stream reads the session tenant; the
[T2 filters suite](../../backend/tests/test_ui_broadcast_filters.py)
pins the dropdown + drawer tenant scoping; the
[T3 wall/replay suite](../../backend/tests/test_ui_broadcast_wall_replay.py)
pins the history pane's per-tenant archive read + the wall layout + the
sliding-session extension.

### The broadcast page on a phone (#6000)

The page works on a phone screen (about 390 px wide) and still looks the
same on a laptop:

* **Rows.** `broadcast/_event_row.html` is a full-width row on every
  screen width: the badges and the time wrap onto as many lines as they
  need, and the announcement text wraps instead of being cut. Newest
  announcements stay on top.
* **Filters.** Below `md` the two filters fold away behind a "Filters"
  button (Alpine `filtersOpen` on the form), so the newest announcements sit at
  the top of the screen. Without JavaScript the fields stay visible.
* **Details.** A tap on the announcement text (or on its "Details"
  button, which carries `aria-expanded`) folds out a details block under
  the row on every screen width: the full text, the UTC time, "Agent",
  targets, claim metadata and the audit links (`detailsOpen`, local to
  the row).
* **Sidebar.** `base.html` starts the sidebar closed on every page load
  below `lg`, so a phone shows the page and not the menu. Before, the
  saved open/closed choice (`meho.sidebar`, default open) opened the menu
  over the page on every load. From `lg` up the sidebar always shows
  (`lg:drawer-open`), so nothing changes there. This holds for every
  console page.

`test_ui_broadcast_phone_layout.py` pins the markup and script; the look
was checked in a real browser at 390 px and 1366 px wide.

### Known limits

* **op_id filtering is client-side only** — it narrows the in-DOM
  `events` (bounded by the 1000-row cap), not the server stream. An op
  that fired before the operator typed an op_id substring, and has since
  scrolled past the cap, is not retroactively matched. This is the
  intended scope (op_id is a live-narrowing convenience, not a history
  query — that is G8 audit-query territory).
* **Reconnect replay is exercised at the feed-endpoint layer** — the
  `Last-Event-Id` start resolver is reused from `/api/v1/feed` (covered
  by `test_api_v1_feed`); the UI suite asserts the bridge resumes from a
  checkpoint with its filters, starts fresh on a stale `Last-Event-Id`,
  and rejects a bad `since` with 400. A browser-level Playwright reconnect test is
  out of scope (the repo ships no Node/browser test harness).

## Topology surface (Task #880)

Initiative [#342](https://github.com/evoila/meho/issues/342) (G10.5
Topology UI), Task [#880](https://github.com/evoila/meho/issues/880)
(G10.5-T1) replaces the chassis stub at `/ui/topology` with the real
**tabular view** + **per-node detail drawer**.

### Routes

| Method | Path | Purpose |
| ------ | ---- | ------- |
| `GET` | `/ui/topology` | Full-page tabular surface. Accepts `?sort=`, `?direction=`, `?kind=`, `?q=` (name substring), and `?view=` (`table` or `graph`). Returns the full page on a normal browser navigation and the `_table_rows.html` fragment when the request carries `HX-Request: true` (HTMX sort / filter swap). |
| `GET` | `/ui/topology/node/{node_id}` | Per-node detail drawer fragment. Returns `_drawer.html` on a happy path; `_drawer_not_found.html` with HTTP 404 when the node id is unknown or belongs to another tenant. |

Both routes need the `operator` role (`require_ui_operator`, the same as
the REST topology reads). A `read_only` session gets `403 operator_required`.

### Module layout

| Module | Purpose |
| ------ | ------- |
| `meho_backplane.ui.routes.topology` | Aggregate router. `build_router()` includes the table, edges, batch, temporal and detail sub-routers, in that order (detail last, so the literal paths match before `node/{node_id}`); mounted **before** the chassis stubs in `meho_backplane.ui.routes.build_router` so the real route wins FastAPI's first-match-wins path lookup. |
| `meho_backplane.ui.routes.topology.table` | `GET /ui/topology` handler. Pulls the tenant inventory via `meho_backplane.topology.query.list_nodes` and branches on `HX-Request` to render either `topology/table.html` (full page) or `topology/_table_rows.html` (fragment). Sort + filter inputs are echoed back into the template context so the rendered HTML preserves operator selection. |
| `meho_backplane.ui.routes.topology.detail` | `GET /ui/topology/node/{node_id}` handler. Resolves the node tenant-scoped, then pulls incoming + outgoing edges via a SQLite-portable ORM query (the substrate `list_edges` uses PG-only `jsonb_typeof` for its conflict filter; the drawer doesn't need conflict info, so the local helper is the right factoring) and the recent `audit_log` rows for the node's `target_id`. |

### Substrate primitive

`meho_backplane.topology.query.list_nodes` was added by T1 as the
tenant-scoped paginated node listing every UI / CLI / MCP layer can
share. ORM-based (not raw `text()`) so the helper runs on SQLite (the
unit-test fixture) as well as Postgres (production). Closed sort-column
enum (`name | kind | first_seen | last_seen`) is the SQL-injection
guard -- the route layer validates the same set at the HTTP boundary,
but the substrate refuses defensively because a non-route caller (CLI /
MCP / REPL) may not have the same validation. Tenant scoping is
unconditional: every statement starts with
`WHERE graph_node.tenant_id = :tenant_id`; no filter combination
overrides it. Cross-tenant isolation is enforced at the SQL layer, not
the template.

### Templates

| Template | Purpose |
| -------- | ------- |
| `topology/table.html` | Full-page surface. Extends `base.html`; renders the filter bar + the sortable `<thead>` (via `{% include topology/_table_head.html %}`) + the multi-row checkbox `<tbody>` + the `#node-drawer` slot. Alpine.js holds the selection state (`x-data="{ selected: new Set() }"`) so a future bulk-action button reads selection without a template rewrite. |
| `topology/_table_head.html` | Sortable `<thead id="topology-table-head">` partial. Rendered in-place from `table.html` on the full page (`oob` false) and re-emitted **out-of-band** from `_table_rows.html` on every HTMX swap (`oob` true, wrapped in a `<template>` per the htmx table-element caveat). The OOB re-render refreshes the server-computed `next_dir` sort links + active-column arrow so the direction toggles back on repeated clicks (issue #140) — without it the swap replaced only the `<tbody>` and the head stayed frozen at the pre-click direction. |
| `topology/_table_rows.html` | `<tbody id="topology-table-body">` fragment swapped in by HTMX on a sort / filter change. Idempotent shape — re-rendered standalone on an HTMX request or included from the full page on a browser nav. On the standalone (`is_fragment`) render it also emits the OOB `_table_head.html` head alongside the body so the header sort state stays live. |
| `topology/_drawer.html` | Drawer fragment with node properties (id, kind, name, target_id, first_seen, last_seen, discovered_by, raw JSON), outgoing + incoming edges, recent operations on the node's target (empty for inner graph nodes with no `target_id`), and the "Show dependents" link handing off to T2/T3's graph view. |
| `topology/_drawer_not_found.html` | 404 drawer fragment for an unknown / cross-tenant node id. Same outer `aside#node-drawer` shape so the HTMX `outerHTML` swap remains semantically consistent. |

### Curated-edge writes (Task #1953)

Initiative [#1941](https://github.com/evoila/meho/issues/1941) (G10.17),
Task #1953 (T1) layers the curated-edge **annotate / unannotate** write
verbs onto the read-only drawer. The console face is an **in-process BFF**:
the `/api/v1/topology/edges` routes are Bearer-gated, so a session-cookie
browser cannot auth them; instead `meho_backplane.ui.routes.topology.edges`
adds `/ui/topology/edges*` sub-routes that are `require_ui_session` +
CSRF-gated and call the `meho_backplane.topology.annotate` **service**
(`annotate_edge` / `unannotate_edge`) directly — the same pattern the
approvals / connectors surfaces use. No new `/api/v1` route or service
function is introduced.

| Method | Path | Purpose |
| ------ | ---- | ------- |
| `GET` | `/ui/topology/edges/annotate` | Annotate-modal fragment. Mints + sets a fresh `meho_csrf` cookie so the POST carries a valid double-submit token. The literal `edges` / `annotate` segments register **before** `detail.py`'s `node/{node_id}` param route (first-match-wins). `tenant_admin`-gated. |
| `POST` | `/ui/topology/edges` | Annotate a curated edge in-process. Builds two `NodeRef(name, kind)` endpoints (never posts a raw `from` JSON key — `from` is a Python keyword) and calls `annotate_edge`. Renders the created edge inline + fires `HX-Trigger: meho:topology-edge-changed`. CSRF + `tenant_admin`. |
| `DELETE` | `/ui/topology/edges/{edge_id}` | Hard-delete a curated edge (confirm-gated via `hx-confirm`). Calls `unannotate_edge`; on success swaps the row out + fires the graph-refresh trigger. CSRF + `tenant_admin`. |

**RBAC tier split.** Curated-edge writes are `tenant_admin` at the REST
layer; the BFF mirrors this two ways. The drawer (`_drawer.html`)
**soft-hides** the annotate / per-edge-remove controls behind
`is_tenant_admin` (projected via `connectors.operator.resolve_role_probe`,
fail-soft); every write route additionally **hard-403s** a non-admin via
`_require_topology_admin` (mirrors `connectors.operator.resolve_operator_or_403`,
reusing the promoted `lift_operator_from_session` JWT-revalidation helper).
After the role check the gate asks for a person (`ensure_ui_human`): a
console session of a service or runner login gets 403
`human_principal_required`, the same as on the REST graph writes.
The same template serving both roles is the regression trap — the
soft-hidden button is UX only; a forged POST still 403s.

**Recoverable typed errors.** The service raises HTTP-agnostic `ValueError`
subclasses; the BFF maps each to a re-rendered fragment (mirroring the REST
status codes) rather than a dead 5xx:

* `AmbiguousNodeError` → re-render the annotate modal (`_annotate_modal.html`)
  with the candidate `kinds` listed (409) so the operator re-submits with a
  disambiguating `kind`.
* `NodeNotFoundError` (404) / `InvalidEdgeKindError` (422) → re-render the
  modal with a typed banner.
* `AutoEdgeDeletionError` → re-render `_edge_remove_error.html` with the
  recoverable "this is an auto edge; annotate over it first" banner (409,
  the §3 auto-edge no-op rule of Initiative #364). Auto edges resurrect on
  the next refresh, so a naive DELETE retry would confuse the operator.

**Graph reflects the write.** The annotate / unannotate responses fire
`HX-Trigger: meho:topology-edge-changed`; `_graph_data_island.html`'s
wrapper listens via `hx-trigger="… , meho:topology-edge-changed from:body"`
and re-pulls the graph JSON, so a just-written / removed edge shows without
a hard reload (in addition to the existing 30s poll).

**OpenAPI snapshot.** `/ui/*` routes DO register into the snapshot, so the
three new `/ui/topology/edges*` paths land in `cli/api/openapi.json` +
`cli/internal/api/client.gen.go` (regenerated via `cd cli && make
snapshot-openapi && make generate`; the "CLI API snapshot freshness" CI
lane enforces it).

### Bulk import, refresh and history views

Two more modules give the console the topology verbs of the CLI. Both
call the topology services in-process, like the edge writes above.

| Method | Path | Purpose |
| ------ | ---- | ------- |
| `GET` / `POST` | `/ui/topology/edges/bulk` | Paste or upload an `edges:` document, preview it, then apply it all or nothing (`topology.bulk_import.bulk_import_edges`). `tenant_admin`; the button shows only for a `tenant_admin`. |
| `POST` | `/ui/topology/refresh/{target_name}` | Find one target's topology again and merge it into the graph; the answer shows the counts. `operator`. |
| `GET` | `/ui/topology/timeline` | The change feed of the graph (`topology.query.query_timeline`). `operator`. |
| `GET` | `/ui/topology/history/{name}` | The history of one node (`query_history`). `operator`. |
| `GET` | `/ui/topology/diff` | The graph difference between two points in time (`query_diff`). `operator`. |

The first two are in `ui/routes/topology/batch.py` and are CSRF-gated.
The three reads are in `ui/routes/topology/temporal.py`; they bind the
audit class `audit_query`, the same as their REST routes.

### HTMX wiring

* **Sort + filter on `/ui/topology`** — the filter form uses
  `hx-get="/ui/topology"` + `hx-target="#topology-table-body"` +
  `hx-trigger="input changed delay:300ms from:find input, change from:find select"`
  so a typed search character or a dropdown change triggers a single
  debounced fetch returning only the `<tbody>` partial.
  `hx-push-url="true"` updates the browser URL so a copy/paste
  reproduces the filtered view. Column headers use the same shape:
  the `href` is the next sort URL the `next_direction_for` Jinja
  closure computes.
* **Row "view" buttons on each row** — `hx-get="/ui/topology/node/{id}"`
  + `hx-target="#node-drawer"` + `hx-swap="outerHTML"` swaps the
  drawer fragment in place without a full-page reload.
* **HX-Request header branch** — the table handler reads
  `request.headers["hx-request"]` to decide between the full page
  and the fragment template. Per the
  [HTMX 2 reference](https://htmx.org/reference/#request_headers),
  HTMX sets `HX-Request: true` on every fetch its directives drive.

### Cross-tenant isolation

Every UI route reads `tenant_id` from the session-bound
`UISessionContext`; no query parameter or path segment ever carries a
tenant id. The substrate `list_nodes` and the local detail-route helpers
all start with `WHERE graph_node.tenant_id = :tenant_id` or its edge /
audit-log counterpart. A cross-tenant node id surfaces as 404, never as
a render of the other tenant's data — the tenant boundary is opaque to
the caller. The
[chassis smoke suite](../../backend/tests/test_ui_chassis_smoke.py) and
the [topology suite](../../backend/tests/test_ui_topology_table.py)
pin both invariants.

### Known limits

* **Parents column is a placeholder** — T1 ships the column header +
  empty cell so the table reserves the space; the immediate-parent
  projection wires when the substrate helper grows a `parents`
  projection or T3's dependents overlay lands.
* **Multi-row select is client-side only** — Alpine.js holds the
  selection set. T1 doesn't ship a bulk-action endpoint; the selection
  state is exposed for a future button to consume.

## Topology graph view (Task #881)

Initiative [#342](https://github.com/evoila/meho/issues/342) (G10.5
Topology UI), Task [#881](https://github.com/evoila/meho/issues/881)
(G10.5-T2) layers an interactive Cytoscape.js graph view on top of the
same `/ui/topology` path via the `?view=graph` branch. The same
`GET /ui/topology` handler serves both surfaces; one of three response
shapes is selected per request:

| Query | Header | Response |
| ----- | ------ | -------- |
| `view=table` (default) | _none_ | `topology/table.html` full page |
| `view=table` (default) | `HX-Request: true` | `topology/_table_rows.html` fragment |
| `view=graph` | _none_ | `topology/graph.html` full page (Cytoscape island) |

The graph view does not have an HTMX-fragment variant — layout
switches happen client-side via `cy.layout({name}).run()`, and filter
changes round-trip to the server as a full-page navigation so the URL
captures the active mode for copy/paste.

### Module layout

| Module | Purpose |
| ------ | ------- |
| `meho_backplane.ui.routes.topology.table` | `GET /ui/topology` handler. Branches on `view=` and delegates the `graph` branch to `topology.graph.render_graph`; the `table` branch keeps the T1 tabular rendering. |
| `meho_backplane.ui.routes.topology.graph` | The `?view=graph` render. Pulls nodes via the substrate `list_nodes` capped at 500 (`GRAPH_NODE_CAP`) and edges via a local SQLite-portable ORM query (the substrate `list_edges` relies on PG `jsonb_typeof` for its conflict predicate; the graph view does not need conflict info, so the local helper is the right factoring). Emits node + edge JSON as a `<script type="application/json">` data island the `topology-graph.js` controller reads on init. |

### Vendored JS

The graph view adds four vendored files alongside the chassis bundle
(`htmx`, `sse`, `alpine`, `cytoscape`, `daisyui`). All four are
SHA256-pinned in
[`backend/src/meho_backplane/ui/static/src/vendor/VENDOR.md`](../../backend/src/meho_backplane/ui/static/src/vendor/VENDOR.md).

| File | Library | Version | Notes |
| ---- | ------- | ------- | ----- |
| `layout-base.js` | layout-base | 2.0.1 | Shared layout primitive; exposes `window.layoutBase`. |
| `cose-base.js` | cose-base | 2.2.0 | Consumes `layoutBase`, exposes `window.coseBase`. |
| `cytoscape-cose-bilkent.js` | cytoscape-cose-bilkent | 4.1.0 | Default organic layout. Consumes `coseBase`; exposes `window.cytoscapeCoseBilkent`. |
| `cytoscape-dagre.js` | cytoscape-dagre | 3.0.0 | Hierarchical layout; bundles dagre internally (the 2.x line required a separate `dagre` vendored file). |

Script load order in `graph.html` is **load-bearing** (the UMD
wrappers consume globals exposed by their predecessors):

```
cytoscape.min.js → layout-base.js → cose-base.js
                → cytoscape-cose-bilkent.js
                → cytoscape-dagre.js
                → topology-graph.js   (the per-page controller)
```

All carry `defer` so they execute in document order after the HTML is
parsed — the chassis CSP posture (zero inline JS) is unchanged.

### Controllers

| File | Purpose |
| ---- | ------- |
| `static/src/app/topology-graph.js` | Cytoscape init for the graph view. Registers the two layout plugins once (`cytoscape.use(...)`), reads the elements + selected-id data islands, mounts `<div id="cy">`, wires node-tap → HTMX drawer swap + URL sync, and drives the `cy.layout(...).run()` switcher off the `<select id="topology-graph-layout">` change event. |
| `static/src/app/topology-table.js` | Cross-link helper for the tabular view. On `DOMContentLoaded` it finds any `<tr data-selected="true">` row (rendered by `_table_rows.html` when the route received `?selected=<id>`), scrolls it into view, and applies a brief outline pulse so the operator's eye catches it. No-op when no row matches. |

### Cross-link contract (table ↔ graph)

The `?selected=<uuid>` query param round-trips selection between the
two surfaces.

* **Graph → table**: `cy.on('tap', 'node', ...)` opens the drawer
  (HTMX swap of `/ui/topology/node/<id>` into `#node-drawer`),
  `history.replaceState`s `?selected=<id>` into the URL, and updates
  the header's "Show in table" link `href` so a click takes the
  operator to `/ui/topology?view=table&selected=<id>`. The table page
  marks the matching row `data-selected="true"`, and
  `topology-table.js` scrolls + highlights it.
* **Table → graph**: each row carries a "Graph" link to
  `/ui/topology?view=graph&selected=<id>`. The graph route emits the
  id into `#topology-graph-selected`; `topology-graph.js` reads it,
  centers the matching node on the first `layoutstop`, selects it,
  and opens the same drawer. The `cy.one("layoutstop", ...)` cross-link
  listener is registered **before** the initial `cy.layout(...).run()`
  — the controller constructs Cytoscape *without* an inline `layout:`
  option and runs the layout explicitly afterwards. This ordering is
  load-bearing: an `animate:false` cose-bilkent pass emits `layoutstop`
  synchronously inside the `run()` turn, so a listener attached after
  the layout had already run (the pre-#142 shape, where `layout:` sat
  on the constructor) never fired and the arriving node was never
  selected/centered/opened. The "Show in table" header link is
  server-rendered with `&selected=<id>` on arrival, so it round-trips
  the selection back without waiting on the client.

Both directions preserve active filters (`kind`, `q`) so the toggle
keeps operator state.

### 500-node render cap

Per Initiative #342 work item #6 ("Performance discipline.
Cytoscape handles ~1k nodes; v0.2 caps frontend-side rendering at
500 nodes"), `graph.GRAPH_NODE_CAP = 500` and the route passes
`limit=GRAPH_NODE_CAP + 1` (501) into `list_nodes`. When more than 500
come back, it keeps the first 500 and shows a truncation banner ("Capped
at 500 -- narrow the filter or use the dependents query (T3) for larger
sets"). Larger sets reach the operator through the subgraph query
overlays (next section).

### Templates

| Template | Purpose |
| -------- | ------- |
| `topology/graph.html` | Full-page Cytoscape surface. Extends `base.html`; renders the view toggle, filter bar, status row + layout `<select>`, the `<div id="cy">` mount, the `#node-drawer` slot (shared with the table view), and two `<script type="application/json">` data islands carrying the elements + selected-id payloads. |

### Cross-tenant isolation

Same posture as the tabular surface: every read goes through
`list_nodes` (substrate-level `WHERE graph_node.tenant_id = :tenant_id`
first clause) plus a local `_fetch_edges_for_nodes` that joins both
endpoints with explicit `tenant_id` predicates (defence-in-depth
matching the T1 drawer's `_fetch_edges` shape). Cross-tenant nodes /
edges cannot surface even if a future invariant violation introduced
one.

## Known issues / open items

- **`static/dist/tailwind.css` is missing on first uvicorn start in
  a fresh clone**. T5 (#866) added `ensure_static_dist_dir()` in
  the lifespan so the mount starts cleanly, but
  the request for the compiled stylesheet still 404s until the
  operator runs `tailwindcss` once. Local dev must run
  `tailwindcss --watch` once before the rendered UI is fully styled.
- **Only a framing CSP so far**. `UIFramingHeadersMiddleware` sends
  `Content-Security-Policy: frame-ancestors 'none'` and nothing more;
  there is no `script-src` policy yet. The `<head>` avoids inline
  script so a future nonce-based CSP can land without template
  rewrites.
- **The themes come from the brand package.** The console has the evoila
  light and dark themes and follows the computer's setting unless a
  person picks Light or Dark in the top bar's user menu (meho-ui's
  `meho-theme.js`, served at `/ui/static/shell/js/`; see rule 4 in
  [`ui-conventions.md`](./ui-conventions.md)). The themes ship in
  `meho-ui` and are linked in
  `_head_assets.html` as three plain stylesheets (`evoila-daisyui.css`,
  `evoila-tokens.css`, `evoila-fonts.css`) served from the
  `/ui/static/brand` mount. They load *after* the compiled bundle on
  purpose: they are unlayered author rules, which beat DaisyUI's
  `@layer base` output, so the theme takes effect without the vendored
  plugin knowing about it — and needs no Tailwind processing, being
  variables rather than utilities. DaisyUI's built-in `light` is the
  plugin-level floor, so a variable the brand theme does not set fails
  light. `meho-dark`, `meho-light` and `theme.js` are gone, and
  `tests/test_ui_brand_theme.py` fails if any of them returns.

## Topology query overlays + 30s polling-refresh (Task #882)

Initiative [#342](https://github.com/evoila/meho/issues/342) (G10.5
Topology UI), Task [#882](https://github.com/evoila/meho/issues/882)
(G10.5-T3) layers dependents/dependencies subgraph + shortest-path
overlays on the existing `?view=graph` surface (T2 / #881) plus a
30-second HTMX polling refresh so the rendered view stays in sync
with the live graph without losing the operator's pan/zoom.

### URL contract (graph branch additions)

| Query | Render |
| --- | --- |
| `?view=graph&from=<name>[&from_kind=<kind>][&depth=N]` | Dependents subgraph rooted at `<name>` |
| `?view=graph&from=<name>&direction=dependencies[&from_kind=<kind>][&depth=N]` | Dependencies subgraph rooted at `<name>` |
| `?view=graph&from=A&to=B[&from_kind=...&to_kind=...&max_hops=N]` | Shortest path between `A` and `B` (highlighted edges) |

`depth` defaults to `3` (operator-friendly v0.2 value); `max_hops`
defaults to `8`. `direction` is dual-purpose by branch (sort
direction on the table, overlay direction on the graph) -- see
`backend/src/meho_backplane/ui/routes/topology/table.py` module
docstring for the resolution rules.

### Substrate split (UI-facing helpers, dialect-portable)

| Module | Responsibility |
| --- | --- |
| `meho_backplane.ui.routes.topology.queries` | `fetch_dependents_subgraph` / `fetch_dependencies_subgraph` -- bounded BFS over the closed neighbour set, returns `SubgraphResult(nodes, edges, truncated)`. Public `resolve_anchor` resolves `(tenant_id, name [, kind])` into a `GraphNode` row (raises `NodeNotFoundError` / `AmbiguousNodeError`). |
| `meho_backplane.ui.routes.topology.path_queries` | `fetch_path_subgraph` -- bidirectional BFS shortest-path. Returns `PathSubgraphResult(path_node_ids, nodes, edges, highlighted_edge_ids, total_hops)`. |
| `meho_backplane.ui.routes.topology.graph` | `render_graph` dispatcher: dispatches to `_render_full_inventory`, `_render_dependents_or_dependencies_overlay`, or `_render_path_overlay` based on `?from=` + `?to=` presence; serves either the full page or the HTMX data-island fragment (on `HX-Request`). |

The UI-facing helpers are intentionally separate from the substrate
`meho_backplane.topology.query.find_dependents` /
`find_dependencies` / `find_path` verbs:

1. **Dialect portability** -- the chassis unit-test fixture uses
   SQLite; the substrate verbs are PG-only (PG `WITH RECURSIVE ...
   CYCLE`). The UI helpers use plain SQLAlchemy ORM `select(...)`
   so the unit suite covers the route end-to-end.
2. **`tenant_id` + `db_session` shape** matches `list_nodes` rather
   than the substrate's `Operator` requirement.
3. **Subgraph emission** -- the substrate returns flat closure
   lists; Cytoscape needs the edges between visited nodes too.

The substrate verbs stay the source of truth for the REST + CLI +
MCP surfaces.

### Substrate-parity invariants

Every UI BFS module mirrors the substrate's edge-traversal
predicates so the same closure is reported on both surfaces:

* **Soft-delete (not filtered)** -- the BFS modules do *not* filter
  `last_seen`, matching the substrate traversal verbs
  (`_TRAVERSAL_SQL_REVERSE` / `_TRAVERSAL_SQL_FORWARD`), which with their
  default `include_stale=True` do not filter it either: a soft-deleted node stays reachable on both surfaces
  (last-refresh-wins; point-in-time visibility is the separate G9.3
  history/diff/timeline verbs, not a traversal filter). Regression
  test: `test_dependents_overlay_includes_soft_deleted_node`. (The
  *full-inventory* graph, table and drawer queries exclude soft-deleted
  rows. They mirror `list_nodes` / `list_edges`, which filter, not the
  traversal verbs.)
* **Superseded-edge exclusion** -- edges carrying
  `properties->>'superseded_by' IS NOT NULL` are dropped from
  both the dependents/dependencies BFS and the bidirectional
  path BFS. Mirrors Initiative #364 §6 / Task #595 on the
  substrate. The portable SQLAlchemy idiom uses
  `or_(GraphEdge.properties["superseded_by"].is_(None),
  GraphEdge.properties["superseded_by"] == JSON.NULL)` because
  PG returns SQL NULL on a missing JSON key while SQLite's JSON1
  returns the JSON NULL token. Regression tests:
  `test_dependents_overlay_excludes_superseded_edges` /
  `test_path_overlay_excludes_superseded_edges`.

A divergence here is a substrate-vs-UI bug: an operator who
curates supersede annotations on the substrate REST/CLI API would
see edges in the UI overlay that the API hides, with no way to
reconcile.

### Tenant-scoping defense in depth

Every overlay edge query enforces the tenant boundary at three
points: the edge row itself + both endpoint joins (aliased
`from_alias` / `to_alias` on `GraphNode`). Same posture
`...graph._fetch_edges_for_nodes` and `...detail._fetch_edges`
established for the existing surfaces. The cross-tenant isolation
acceptance criterion (`test_dependents_overlay_isolates_other_tenants_graph`,
`test_path_overlay_isolates_other_tenants_graph`) covers each
overlay flavour.

### 30s polling-refresh wiring

The graph view's data-island wrapper carries:

```html
<div id="topology-graph-data-wrapper"
     hx-get="{{ refresh_url }}"
     hx-trigger="every 30s, meho:topology-edge-changed from:body"
     hx-swap="outerHTML"
     hx-headers='{"X-CSRF-Token": "..."}'>
  <script type="application/json" id="topology-graph-data">[...]</script>
  <script type="application/json" id="topology-graph-selected">"..."</script>
  <script type="application/json" id="topology-graph-path-nodes">[...]</script>
</div>
```

On every 30s tick HTMX issues `GET /ui/topology?view=graph...`
with `HX-Request: true`; the route returns the
`topology/_graph_data_island.html` fragment only. The
`topology-graph.js` controller listens for `htmx:afterSwap` on the
wrapper, replaces the elements via `cy.batch(...)`, then re-runs
the active layout with `preserveViewport: true` (the second
argument to `layoutOptions(name, preserveViewport)`). Passing
`true` injects `fit: false` and `randomize: false` into the
layout options so:

* `cose-bilkent` does NOT zoom-to-fit on layout-stop (the default
  `fit: true` would override any synchronous pan/zoom restore and
  was the root cause of PR #1049's B2 finding); and
* node positions are NOT re-randomised every 30s, preserving the
  operator's mental map of the graph across refreshes.

Initial render and the user-driven layout-switcher pass
`preserveViewport: false` (re-fit + re-randomize) because both are
deliberate viewport-changing actions.

### Error surface

| Status | Reason | Template |
| --- | --- | --- |
| 404 | Unknown name (or kind-pinned anchor missing in this tenant) | `topology/_graph_overlay_error.html` (full page) / `topology/_graph_overlay_error_fragment.html` (HX-Request) |
| 409 | Ambiguous bare name resolves to multiple kinds | Same templates as 404 with a kind-disambiguation hint |

The error fragment keeps the polling trigger active so a transient
hard-delete + re-create recovers automatically on the next tick.

Both statuses are declared on the `GET /ui/topology`
`router.add_api_route(..., responses={404: ..., 409: ...})` so
the generated CLI client + downstream OpenAPI consumers see the
real response set rather than a 200/422-only contract. The
`direction` query param's OpenAPI schema carries
`pattern: ^(asc|desc|dependents|dependencies)$` (the union of
table-sort + graph-overlay values) so the same client generator
sees the dual-purpose contract instead of a free-form `string`.

### Tests

`backend/tests/test_ui_topology_queries.py` covers every acceptance
criterion: dependents/dependencies subgraph rendering,
depth-bounding, path overlay + highlighted edges (with ordered
path-id assertion), polling endpoint shape (HTMX fragment),
cross-tenant isolation (both overlay flavours), 404 unknown-name,
409 ambiguous-name, drawer cross-link to `?from=`, substrate-
parity superseded-edge exclusion on both overlay flavours, and
two source-anchored assertions on `topology-graph.js` (polling
viewport-preservation + `node.highlight` style rule). All pass
against the SQLite fixture.

## References

- v0.2 decisions [#9 / #10 / #11](../decisions/locked-decisions.md).
- HTMX 2 — https://htmx.org/
- HTMX `hx-trigger="every Ns"` — https://htmx.org/attributes/hx-trigger/
- HTMX `htmx:afterSwap` event — https://htmx.org/events/#htmx:afterSwap
- Jinja2 — https://jinja.palletsprojects.com/
- Tailwind CSS 4 — https://tailwindcss.com/blog/tailwindcss-v4
- Tailwind 4 standalone CLI install — https://tailwindcss.com/docs/installation
- DaisyUI 5 install — https://daisyui.com/docs/install/
- Alpine.js — https://alpinejs.dev/
- Cytoscape.js — https://js.cytoscape.org/
- Cytoscape `cy.pan` / `cy.zoom` — https://js.cytoscape.org/#cy.pan
- Cytoscape selector classes — https://js.cytoscape.org/#selectors/class
- FastAPI `StaticFiles` (consumed by T5) — https://fastapi.tiangolo.com/tutorial/static-files/
- markdown-it-py — https://markdown-it-py.readthedocs.io/en/latest/
- pygments `HtmlFormatter` — https://pygments.org/docs/formatters/

## Memory surface (Task #877)

Initiative [#341](https://github.com/evoila/meho/issues/341) (G10.4
Memory UI), Task [#877](https://github.com/evoila/meho/issues/877)
(G10.4-T1) replaces the chassis stub at `/ui/memory` with the real
**scope-aware list** + **per-memory detail/edit view** + **delete with
confirm modal** + **tag autocomplete**. Sibling Tasks T2
([#878](https://github.com/evoila/meho/issues/878)) and T3
([#879](https://github.com/evoila/meho/issues/879)) layer create+promote
and expiry-viz+bulk on top of the same router.

### Routes

| Method | Path | Purpose |
| ------ | ---- | ------- |
| `GET` | `/ui/memory` | List page or HTMX card-list fragment. Accepts `?scope=` (one of the five `MemoryScope` values or `"all"`) and `?tag=` (equal-match against `metadata.tags`). HTMX fragment when `HX-Request: true`. |
| `GET` | `/ui/memory/tags` | Tag-autocomplete datalist fragment. Returns `<option>` rows for the union of tags the operator can see, sorted, capped at 200. |
| `GET` | `/ui/memory/<scope>/<slug>` | Detail page (server-rendered Markdown body) or HTMX body fragment. |
| `GET` | `/ui/memory/<scope>/<slug>/edit` | HTMX edit-form fragment. 403 when RBAC denies the write. |
| `PATCH` | `/ui/memory/<scope>/<slug>` | Save the edited body (HTMX form post). Returns the re-rendered body view. CSRF-enforced. |
| `DELETE` | `/ui/memory/<scope>/<slug>` | Delete + re-render the card list with a flash banner. CSRF-enforced. |

### Module layout

* `backend/src/meho_backplane/ui/routes/memory/__init__.py` — exports
  `build_memory_router`.
* `backend/src/meho_backplane/ui/routes/memory/routes.py` — thin
  FastAPI handlers that resolve session + operator deps and delegate
  to the render helpers in `views`.
* `backend/src/meho_backplane/ui/routes/memory/views.py` — render
  functions + projection helpers (`render_index`, `render_detail`,
  `render_edit_form`, `patch_entry`, `delete_entry`, `render_tags`).
  Pulled out of `routes` so the render logic is unit-testable
  without an HTTP fixture and so each module fits the chassis-wide
  ~600-line cap.
* `backend/src/meho_backplane/ui/routes/memory/render.py` — Markdown
  → HTML renderer (`markdown-it-py` commonmark + `pygments`). Mirrors
  the precedent the KB UI sets in `kb/render.py`
  (G10.2-T1). The two modules are separate files.
* `backend/src/meho_backplane/ui/routes/memory/operator.py` —
  `resolve_ui_operator` FastAPI dependency that lifts a full
  `Operator` (carrying `tenant_role`) from the BFF session by
  re-verifying the stored access token. Used by every write handler.
  Read handlers use `build_read_operator` which synthesises an
  `OPERATOR`-role operator without a JWT round-trip (the read RBAC
  matrix only consults the per-row `user_sub`, never the role). It
  checks no role, so it serves memory reads only (REST floor
  `read_only`).
* `backend/src/meho_backplane/ui/templates/memory/` — Jinja2
  templates: `index.html` (full list page), `_cards.html` (HTMX list
  fragment), `detail.html` (full detail page), `_body_view.html` /
  `_body_edit.html` (HTMX swap targets on Edit / Save / Cancel),
  `_tags_options.html` (autocomplete datalist).

### Markdown rendering

`render_markdown` constructs a process-wide `MarkdownIt("commonmark",
{"html": False, "linkify": True, "highlight": _highlight_code})` and
enables `table`, `strikethrough` and `linkify`. The `html=False` override is
load-bearing — `markdown-it-py` 4.2.0's `commonmark` preset has
`html` defaulted to `True`, which would render raw `<script>` /
`<iframe>` in a memory body as live HTML. With `html=False`, raw HTML
is rendered as escaped text and Markdown structure (headings, links,
code blocks) still parses.

Code blocks pass through `pygments`'s `HtmlFormatter(nowrap=True,
cssclass="memory-code")` so each token is a bare `<span>` annotated
with a class; the highlight callback wraps the spans in
`<pre class="memory-code"><code class="language-{lang}">`. Unknown
languages fall back to `TextLexer` (no decoration) rather than
guessing.

`MarkdownIt.render` mutates internal parser state, so the singleton
is guarded by a `threading.Lock`. The lock-contention cost is
negligible compared to the surrounding DB read at realistic UI QPS.

### RBAC posture

Read paths (list / detail / tags) build a synthesised `Operator` with
`TenantRole.OPERATOR` and rely on `MemoryRbacResolver.can_read`'s
per-row `user_sub` gate for cross-user isolation. Write paths
(edit-form GET, PATCH, DELETE, create, promote, bulk) use
`resolve_ui_operator`. It checks the session's access token with
`verify_access_token_with_refresh` (which refreshes an expired token
once and then calls `verify_jwt_for_audience`) to produce a fully-validated `Operator` carrying the live `tenant_role`.
The matrix is re-checked at the service layer
(`MemoryService.remember` / `forget` call `can_write`); the
route-side check is for the UX "show / hide Edit button" decision
and a quick 403 on the edit-form GET so the operator doesn't load
the textarea for an action the save would reject anyway. The
edit-form GET surfaces RBAC denial as **403** (not 404, the read
posture) — mirroring `/api/v1/memory`'s write-side posture and
pinned by `test_edit_form_tenant_scoped_as_operator_returns_403`.

The 404-vs-403 collapse on detail / edit-form / PATCH / DELETE for
non-existent slugs is the info-leak avoidance the `/api/v1/memory`
surface holds: a caller cannot distinguish "no such memory" from
"you can't read it" by the response status. PATCH / DELETE on a
tenant-scoped row by an `operator` role do surface as 403 (the
matrix mismatch is honest feedback — the alternative would be a
silent no-op that audits worse).

### HTMX conventions

* `hx-get` for scope tabs + tag filter (idempotent reads).
* The tag datalist (`#memory-tag-options`) pins `hx-target="this"`,
  `hx-push-url="false"`, and `hx-include="none"` on its
  `hx-trigger="load"` options fetch. htmx resolves all three
  closest-wins up the ancestor chain, so without the local overrides
  the datalist inherits the filter form's `hx-target="#memory-cards"`
  (the `<option>` fragment replaces the card grid on page load,
  #1695), its `hx-push-url="true"` (the load-time fetch rewrites the
  browser URL to `/ui/memory/tags`, #2069), and its
  `hx-include="closest form"` (the fetch drags the `tag`/`scope`
  inputs into the query string, #2069).
* `hx-patch` for the edit-in-place save; the form's
  `id="memory-body"` is the swap target so Save replaces the form
  with the rendered body view in place.
* `hx-delete` for the delete-with-confirm-modal; the modal's
  Confirm button swaps the full `<body>` with the re-rendered list
  page (`hx-target="body" hx-push-url="/ui/memory"`) so the
  operator lands on the list with the deleted row absent.
* The page-level `hx-headers='{"X-CSRF-Token": "{{ csrf_token }}"}'`
  directive on `detail.html` echoes the chassis double-submit token
  on every HTMX request from that page; the index page sets the
  same directive so future state-changing actions on the list (T3's
  bulk delete) inherit the token without per-element wiring.
* `render_index` sets the `meho_csrf` cookie on the **full-page
  render only**, never on the HTMX card-list fragment (#1754). The
  `_cards.html` wrapper polls the same handler every 60s
  (`hx-trigger="every 60s"`); minting + `Set-Cookie`-ing a fresh
  token on each poll rotated the cookie out from under any open
  create modal, whose render-time echo (#1693) then failed the
  middleware's cookie/header match and 403'd the create POST. The
  poll now **reuses** the token carried by the request's existing
  `meho_csrf` cookie (validated via `verify_csrf_token`, so a
  tampered value is never echoed back) and leaves the cookie
  untouched, so the modal's token — and the cards fragment's own
  bulk-action echo — stay valid across polls. A fragment fetched
  with no prior cookie (defensive: no full-page load happened first)
  falls back to a fresh mint + `Set-Cookie`. This mirrors the
  inline-refresh path's zero-`Set-Cookie` posture (G0.25 #1694) that
  keeps in-flight pages' CSRF tokens stable across a token rotation.

### Tests

The full suite lives in
`backend/tests/test_ui_memory_list.py`. It pins:

* the auth boundary (unauthenticated requests 302 to the BFF login),
* the list view (empty inventory + populated cards with scope badge
  + 200-char preview + tag chips + scope tab + tag filter +
  `/ui/memory/tags` autocomplete),
* the detail view (Markdown → HTML rendering, raw `<script>` stripped
  to escaped text, 404 on missing slug, cross-user 404 on another
  operator's user-scoped slug, cross-tenant 404 on another tenant's
  tenant-scoped slug),
* the edit-in-place flow (textarea fragment renders for own
  user-scoped, 403 for tenant-scoped under `operator` role, textarea
  for tenant-scoped under `tenant_admin`, PATCH save persists +
  returns the rendered body view, empty body 422),
* the delete flow (DELETE removes the row + re-renders the empty
  list with a flash banner, 403 on tenant-scoped under `operator`,
  404 on missing slug),
* the stub-retirement (the chassis "Coming soon" stub no longer
  renders for `/ui/memory`).

The PATCH happy-path mocks `meho_backplane.retrieval.indexer.get_embedding_service`
because `MemoryService.remember`'s re-index path calls `encode_one`
on the new body. Read paths bypass embedding entirely.

## Memory create modal + scope-promotion (Task #878)

Initiative [#341](https://github.com/evoila/meho/issues/341) (G10.4
Memory UI), Task [#878](https://github.com/evoila/meho/issues/878)
(G10.4-T2) layers the **create modal** + the **scope-promotion flow**
onto the T1 router. The "+" button on `/ui/memory` opens an
HTMX-loaded `<dialog>` with an RBAC-filtered scope selector, slug
input (optional, auto-generated when blank), Markdown body
textarea + debounced server-side preview, expiry picker, and a
comma-separated tags input. Submit calls `MemoryService.remember`
and HTMX redirects back to the list. The detail-page Promote
button (rendered only when the source scope has at least one legal
ladder step) opens a second HTMX-loaded modal and submits through
the same G5.2 `MemoryService.promote` the REST surface uses; the
chassis `AuditMiddleware` writes one `memory.promote` audit row
per request because the handler binds `operator_sub` + `tenant_id`
+ `audit_op_id` + `audit_op_class` + `audit_scope` + `audit_slug`
+ `audit_promotion_target_scope` to the structlog contextvars
before calling the service.

### Routes

| Method | Path | Purpose |
| ------ | ---- | ------- |
| `GET` | `/ui/memory/create` | HTMX-loaded create modal fragment. Scope selector filtered to scopes the operator can write to via `MemoryRbacResolver.can_write`. |
| `POST` | `/ui/memory/create` | Submit handler. Form-encoded body shape mirrors `/api/v1/memory`'s `RememberBody`. Blank `expires_at` runs through the shared #624 default-TTL resolver (see "Default TTL on create" below). Returns 204 + `HX-Redirect: /ui/memory`. |
| `POST` | `/ui/memory/preview` | Debounced server-side Markdown preview. Returns the `_body_preview.html` fragment; same `<article>` shape `_body_view.html` uses on the detail page so styling matches. |
| `GET` | `/ui/memory/<scope>/<slug>/promote` | HTMX-loaded promote modal. Legal targets derived from `PROMOTE_TARGETS_BY_SOURCE`; terminal scopes (`tenant` / `target`) return 400. |
| `POST` | `/ui/memory/<scope>/<slug>/promote` | Submit handler. Calls G5.2's `MemoryService.promote`. Returns 204 + `HX-Redirect: /ui/memory/<target-scope>/<slug>`. |

### Module layout (additions to T1)

* `backend/src/meho_backplane/ui/routes/memory/create.py` —
  render + submit helpers for the create modal
  (`render_create_modal`, `render_body_preview`, `create_entry`).
  Split out of `views.py` so each module stays under the
  chassis-wide ~600-line cap.
* `backend/src/meho_backplane/ui/routes/memory/promote.py` —
  render + submit helpers for the scope-promotion modal
  (`render_promote_modal`, `promote_entry`, `_map_promote_error`).
  Sibling of `create.py`; both call into G5.2's `MemoryService`.
* `backend/src/meho_backplane/ui/routes/memory/_modal_shared.py` —
  shared helpers + constants for both modals: scope-selector
  vocabulary (`writable_scopes_for`, `scope_label`), the
  double-submit CSRF cookie set (`set_csrf_cookie`,
  `build_common_template_context`), the form-encoded tags parser
  (`parse_tags`), and the form-field sizing constants
  (`TAGS_MAX_LENGTH`, etc.).
* `backend/src/meho_backplane/ui/routes/memory/routes.py` — adds
  `_register_static_prefix_routes` which registers `/ui/memory/create`
  + `/ui/memory/preview` (+ T1's `/ui/memory/tags`) ahead of the
  parametrised `/ui/memory/{scope}/{slug}` routes. Registration
  order is load-bearing: a request to `/ui/memory/create` would
  otherwise be matched by `/ui/memory/{scope}/{slug}` with
  `scope="create"`, producing a 422 from the `MemoryScope` enum.
* `backend/src/meho_backplane/ui/templates/memory/_create_modal.html` —
  the HTMX-loaded create modal with the RBAC-filtered scope selector,
  Markdown textarea with debounced preview wiring, and a tiny inline
  script that toggles the `target_name` row visibility based on the
  selected scope. Empty-state renders an alert when
  `writable_scopes_for(operator)` is empty (read-only role).
* `backend/src/meho_backplane/ui/templates/memory/_promote_modal.html` —
  the HTMX-loaded promote modal. Legal targets are rendered as a
  `<select>`; the same inline-script pattern as the create modal
  toggles `target_name` when the selected target is
  target-flavoured.
* `backend/src/meho_backplane/ui/templates/memory/_body_preview.html` —
  Markdown-rendered preview fragment returned by `POST /ui/memory/preview`.
* `backend/src/meho_backplane/ui/templates/memory/index.html` — adds
  the "+" Create button (`hx-get="/ui/memory/create"`) and a stable
  `#memory-modal-container` mount point that persists across HTMX
  swaps.
* `backend/src/meho_backplane/ui/templates/memory/detail.html` — adds
  the Promote button (only rendered for non-terminal source scopes)
  and a second `#memory-modal-container` mount point.

### HTMX modal conventions

* Modals are loaded into a stable `#memory-modal-container` mount
  point via `hx-get` with `hx-target="#memory-modal-container"
  hx-swap="innerHTML"`. The inserted `<dialog class="modal">` is opened
  by the shared app-shell controller (`app/modal-dialogs.js`), which
  calls `showModal()` on `htmx:afterSwap`.
* Submit forms inside the modals use `hx-post` with `hx-target="this"
  hx-swap="none"` — the 204 + `HX-Redirect` response shape means
  HTMX navigates the whole page rather than swapping the form into a
  rendered fragment. Same convention T1's delete-confirm modal uses.
* Form encoding is `application/x-www-form-urlencoded`. The chassis
  `CSRFMiddleware` accepts the double-submit token from either the
  `X-CSRF-Token` header or the `csrf_token` form field. The create
  form declares its own `hx-headers` echo of the token its render
  minted (#1693): each modal GET re-mints + re-sets the `meho_csrf`
  cookie, so the token inherited from the page-level directive is
  stale by the time the operator submits. htmx 2 does inherit
  `hx-headers`, and a child declaration overrides a parent one
  (https://htmx.org/attributes/hx-headers/), so the form-level echo
  keeps the double-submit pair aligned — and the body textarea's
  debounced preview `hx-post` inherits the fresh token from the form.
  (The cookie-rotation half of the same desync class — a background
  list poll rotating the cookie *after* the modal renders — is fixed
  separately in `render_index`; see the T1 "HTMX conventions" note on
  #1754.)
* The create form surfaces a failed submit instead of dropping it.
  Because the form posts with `hx-swap="none"`, a non-2xx response —
  most importantly the chassis CSRF middleware's
  `403 {"detail":"csrf_token_invalid"}` — would otherwise be
  swallowed silently (the operator clicks Create and nothing visibly
  happens). The form carries
  `hx-on::response-error="window.memoryCreateShowError(this, event)"`
  (htmx 2.x double-colon shorthand for the `htmx:responseError`
  event) which un-hides an `alert alert-error` banner above the form
  fields with a status-tailored message read off
  `event.detail.xhr.status` — a 403 reads as an expired session
  token with a retry hint, a network error (`status === 0`) as a
  connectivity message, any other status surfaces the server's
  `detail` string. The form body is never swapped, so the operator's
  input survives for an immediate retry; `hx-on::before-request`
  hides the banner so a retry starts clean (#1754).
* `hx-trigger="keyup changed delay:300ms"` on the create modal's
  body textarea drives the debounced server-side preview — see
  https://htmx.org/attributes/hx-trigger/. `delay:300ms` matches
  the convention T1's tag-filter input uses for the list page's
  type-ahead.
* The create + promote modals each carry a tiny inline `<script>`
  that toggles the `target_name` field's visibility based on the
  selected scope. Pulled inline (not into a separate `<script src>`)
  because the modal is HTMX-injected and a fresh request for the
  external JS file would race the `<dialog>` insertion. The script
  reads the target-scoped scope values off a `data-target-scoped-values`
  attribute on the form so the enum is not re-hardcoded on the
  client.

### Default TTL on create (#1697)

The create submit handler routes the parsed `expires_at` form value
through the shared G5.2-T2 (#624) resolver
(`memory/ttl.py:resolve_default_expires_at`) before calling
`create_entry` — the same seam the REST `remember` route and the MCP
`add_to_memory` tool consume, so the form's "Leave blank to use the
scope's default TTL" hint is backed by the one canonical policy: a
blank picker on a `user`-scope create injects `now(UTC) +
Settings.memory_user_default_ttl_days` (default 7 days), non-`user`
scopes persist `expires_at = null`, and an explicit timestamp is
honoured verbatim.

The surface-native "field was set" discriminant is `expires_at is
not None` on the parsed form value: a blank
`<input type="datetime-local">` submits `expires_at=` (empty string),
and FastAPI coerces that to `None` exactly like an absent field
(verified against FastAPI 0.136.3). A browser form cannot express
the REST surface's explicit-`null` opt-out (the CLI `--persist`
shape), so set-vs-unset collapses to datetime-vs-`None` here. See
`docs/codebase/memory.md` ("Write path — default-TTL contract") for
the cross-surface discriminant table.

### Idempotency + audit trail

`MemoryService.promote` is idempotent (G5.2 contract): a re-promotion
to the same target returns the existing target row, no insert, no
`promote_target_conflict` 409. The UI mirrors that contract — a
double-click on Promote redirects to the same URL twice; the second
audit row reflects a successful repeat (status 204) and the row
count in the target scope stays at one.

The promote handler explicitly binds `operator_sub` + `tenant_id`
+ `audit_op_id="memory.promote"` + `audit_op_class="write"` +
`audit_scope` + `audit_slug` + `audit_promotion_target_scope` to the
structlog contextvars before calling the service so the chassis
`AuditMiddleware` writes the audit row with the canonical op id.
Without this binding the UI session middleware leaves the contextvars
unset and the chassis middleware skips the audit write — the T1 read
+ edit + delete handlers run without an audit row today for the same
reason. T2's create handler also binds `audit_op_id="memory.remember"`
+ `audit_op_class="write"` for parity with the `/api/v1/memory` POST
route, so any future audit-query consumer can correlate a UI-driven
write with the same op-id literal a CLI / MCP-driven write produces.

### Tests

The full suite lives in
`backend/tests/test_ui_memory_create_promote.py`. It pins:

* the create-modal render (RBAC-filtered scope selector for
  operator, tenant-admin sees TENANT, read-only sees the empty state),
* the create submit (persists the row + HX-Redirects to the list,
  blank slug auto-generates, tenant scope as operator 403s, empty
  body 422s, target-scoped without `target_name` 422s, missing CSRF
  cookie 403s, and the real modal cookie/header pair round-trips to
  204 — the #1693 desync regression),
* the create-submit default-TTL injection (#1697: blank `expires_at`
  on a USER-scope create persists `metadata.expires_at ≈ now + 7d`,
  blank on TENANT scope persists `null`, an explicit
  `datetime-local` timestamp persists verbatim — asserted off the
  persisted row's `doc_metadata`),
* the Markdown preview (renders Markdown to HTML, empty body returns
  the placeholder, raw `<script>` escapes),
* the promote-modal render (USER source lists USER_TENANT +
  USER_TARGET; terminal TENANT source 400s; cross-user 404),
* the promote submit (USER -> USER_TENANT persists the target +
  HX-Redirects to the new detail page; the chassis audit row commits
  with op id `memory.promote` and the right payload fields; re-promote
  is idempotent at the row count; operator -> TENANT 403s with
  `insufficient_promotion_authority`; tenant_admin USER_TENANT ->
  TENANT succeeds; cross-ladder USER -> TENANT 400s; cross-user 404;
  cross-tenant 404),
* the UI integration (list page renders the Create button + modal
  container; detail page renders the Promote button only for
  non-terminal source scopes).

The create + promote tests stub the embedding service for the same
reason the T1 PATCH test does — `index_document` (called by both
`MemoryService.remember` and `MemoryService.promote`) computes a
new embedding for the inserted row.

### Expiry visualisation + bulk actions (Task #879)

Initiative [#341](https://github.com/evoila/meho/issues/341) (G10.4
Memory UI), Task [#879](https://github.com/evoila/meho/issues/879)
(G10.4-T3) layers two surfaces on top of T1's list:

* **Server-rendered countdown badges** — every memory with
  `expires_at` shows an `"expires in 3d 4h"` cue, formatted by
  `bulk.format_countdown`. The cards block wrapper carries
  `hx-trigger="every 60s"` (mirrors topology graph's poll at #882's
  30-second cadence) so the badge re-renders without a client-side
  timer. The refresh URL preserves the active scope + tag so a poll
  mid-page-stay stays aligned with the operator's filter state.
* **Recently expired section** — expired-but-unswept rows render in a
  greyed `<ul>` below the active cards. The bucket is naturally
  bounded by the G5.2 sweeper window
  ([#623](https://github.com/evoila/meho/issues/623)) — between
  expiry and the next sweeper tick (default 24 h via
  `memory_expiry_tick_interval_seconds`), expired rows are still in
  the documents table. `MemoryService.list_memories` is called with
  `include_expired=True` and the partition runs in
  `bulk.partition_expired`.
* **Bulk select + actions** — writable cards carry a checkbox (form
  association via the HTML5 `form="memory-bulk-form"` attribute so
  the checkbox participates in the bulk form regardless of DOM
  nesting); the toolbar posts the selected `Document.id` UUIDs to
  `POST /ui/memory/bulk` via HTMX. Two actions: `delete` (calls
  `MemoryService.forget` per row) and `extend` (calls
  `MemoryService.remember` with the existing body + a fresh
  `expires_at = now + duration`; durations are pre-canned at 1d /
  7d / 30d to prevent "extend by 10 years" footguns).

#### Bulk RBAC posture

The route resolves IDs to entries via a tenant-scoped + `source='memory'`
filter so an operator can't smuggle a knowledge-base or audit-row UUID
through the form. Each row then passes `MemoryService.readable_entry`,
the owner rule of `read_by_id` (expired rows pass, so a recently
expired note can be extended). Another person's user-scoped note
counts as `missing` and is never acted on, also for a `tenant_admin`.
Per row, `MemoryRbacResolver.can_write` is re-checked
before dispatch; the service's own `can_write` re-check still runs
inside `forget` / `remember`. The route-side check exists so the
result counts (`succeeded` / `denied` / `missing`) are honest in the
flash banner.

The flash message follows the shape `"Bulk: N deleted, M denied
(RBAC), K not found."` with the denied / not-found terms suppressed
when their count is zero. Cross-tenant IDs fall silently into the
`missing` bucket — the row is real in another tenant, but invisible
to this operator.

#### Routes (T3 additions)

| Method | Path | Purpose |
| ------ | ---- | ------- |
| `POST` | `/ui/memory/bulk` | Bulk delete or bulk extend-expiry. Form fields: `action` (`delete` \| `extend`), `ids` (multi-value `Document.id`), `extend_duration` (one of `1d` / `7d` / `30d`, required when `action=extend`), `scope` + `tag` (echoed back so the post-bulk render preserves the operator's filter state). CSRF-enforced. Returns the re-rendered `_cards.html` partial with a flash banner. |

#### Files

* `backend/src/meho_backplane/ui/routes/memory/bulk.py` — countdown
  formatter, partition helper, form parsers, and `apply_bulk_action`.
  Pulled out of `views.py` so the T3 code lands in one cohesive
  module without growing the T1 render file past its cap.
* `backend/src/meho_backplane/ui/routes/memory/views.py` (extended) —
  `render_index` partitions the entries and passes the active +
  recently-expired buckets to the template; `render_bulk_action`
  dispatches the bulk handler.
* `backend/src/meho_backplane/ui/routes/memory/routes.py` (extended) —
  registers `POST /ui/memory/bulk` ahead of the parameterised
  PATCH/DELETE so the literal path segment is unambiguous.
* `backend/src/meho_backplane/ui/templates/memory/_cards.html`
  (extended) — countdown badge, checkbox column on writable rows,
  bulk-action toolbar, recently-expired section, and the
  `hx-trigger="every 60s"` poll attribute on the wrapper.
* `backend/tests/test_ui_memory_expiry_bulk.py` — countdown
  formatting, partition split, parser guards, badge + recently-
  expired rendering, bulk delete + extend, RBAC denial path,
  cross-tenant safety, CSRF gate.

## Connectors surface (Task #873)

Initiative #340 (G10.3 Connectors + Targets UI). Task #873 (T1)
ships the **read** surface — the targets list + per-target detail
page. T2 (#874) layers create / edit forms; T3 (#875) layers bulk
import. The connectors stub registered in T5 #866 is retired by
this task — the real router is included ahead of the chassis stubs
the same way broadcast / topology / memory retired theirs.

### Routes

| Method | Path | Purpose |
| ------ | ---- | ------- |
| `GET` | `/ui/connectors` | Sortable + filterable targets list. URL: `?sort=name|product|host|last_probed_at|status&dir=asc|desc&product=<slug>`. Full-page render or `_table_rows.html` fragment (HX-Request branch). Needs the `operator` role (`require_ui_operator`); a `read_only` session gets `403 operator_required`, the same floor as `GET /api/v1/targets`. |
| `GET` | `/ui/connectors/{name}` | Per-target detail. Renders properties + fingerprint card + recent-ops card (server-rendered from the audit log) + available-operations matrix. Alias-aware target resolution via `resolve_target`. Needs the `operator` role (`require_ui_operator`). |
| `GET` | `/ui/connectors/{name}/recent-operations` | The recent-ops card alone (newest 10 `operation_execution` audit rows). `recent-ops-refresh.js` fetches it every 5 seconds while the page is visible. Needs the `operator` role (`require_ui_operator`); a `read_only` session gets `403 operator_required`. If the role probe cannot complete, the fragment answers 403 with the notice card. |
| `GET` | `/ui/connectors/{name}/credential` | The credential card of the target page (`_credential_card.html`). The detail page loads it with `hx-trigger="load"`. Needs the `operator` role (`require_ui_operator`), like the target page; a `read_only` session gets 403. |
| `POST` | `/ui/connectors/{name}/credential` | Stores the credential: runs `vault.kv.put` in process with only the fields of the chosen way. Needs the `operator` role (`require_ui_operator`) and the CSRF token. Answers the card again: 200 with the result, 422 with field errors, 409 when the card has no form. |
| `POST` | `/ui/connectors/{name}/probe` | Re-probe action. Tenant_admin RBAC gated server-side (the template hides the button optimistically; the handler is the authority). Persists the new fingerprint and swaps the refreshed `_fingerprint_card.html` fragment. |
| `GET` | `/ui/connectors/create` | (T2 #874) HTMX-loaded create-target modal. Tenant_admin gated. Product `<select>` server-rendered from `registered_product_tokens()`; auth_model `<select>` from the `AuthModel` enum. |
| `POST` | `/ui/connectors/create` | (T2 #874) Create submit. Builds a `TargetCreate` and delegates to the REST `create_target` handler in-process. Success → 204 + `HX-Redirect: /ui/connectors/<name>` (the new target's own page; with a warning, the saved-with-warning modal leads there); validation failure → 422 + modal re-rendered with per-field errors. |
| `GET` | `/ui/connectors/{name}/edit` | (T2 #874) HTMX-loaded edit-target modal, pre-populated server-side from the resolved target. Tenant_admin gated; alias-aware 404 on cross-tenant. |
| `PATCH` | `/ui/connectors/{name}` | (T2 #874) Edit submit. Builds a `TargetUpdate` and delegates to the REST `update_target` handler in-process. Same success / failure shapes as create. |
| `GET` | `/ui/connectors/{name}/delete` | (G0.15-T10 #1218) HTMX-loaded delete-confirm modal. Tenant_admin gated; pre-checks the `graph_node.target_id` cascade count so the modal surfaces the impact and pre-sets `?force=true` on the submit URL when refs exist (mirrors the REST 409+force flow). |
| `POST` | `/ui/connectors/{name}/delete` | (G0.15-T10 #1218) Delete submit. Delegates to the REST `delete_target` handler in-process — same soft-delete (`deleted_at` stamp) + cascade-count + audit code path. Success → 204 + `HX-Redirect: /ui/connectors`. |
| `GET` | `/ui/connectors/import` | (T3 #875) Full bulk-import page: paste box + file upload. Tenant_admin gated. |
| `POST` | `/ui/connectors/import` | (T3 #875) Parse the pasted / uploaded `targets.yaml` (`yaml.safe_load`) and render the CREATE-vs-UPDATE preview table; parse errors render inline (422, no 500). Read-only — no writes. |
| `POST` | `/ui/connectors/import/confirm` | (T3 #875) Re-parse + re-classify against the tenant's current targets, validate the whole plan up front (schema-invalid entry → inline 422, no partial write), then apply it in-process via `create_target` (new) + `update_target` (existing); renders the result summary (N created, M updated). |

### Module layout

* `backend/src/meho_backplane/ui/routes/connectors/__init__.py` — the umbrella `build_router()`. It includes the list, forms, import, overrides, registry, ingest, review, credential, detail and probe routers. Literal paths register before `/ui/connectors/{name}`.
* `backend/src/meho_backplane/ui/routes/connectors/list_view.py` — the list handler. Sort enum, direction enum, status freshness classifier (24 h threshold), distinct-products query for the filter dropdown, Python-side re-sort layered on top of the SQL `ORDER BY` so status sorts honour the `never < stale < ok` ladder.
* `backend/src/meho_backplane/ui/routes/connectors/detail.py` — the detail handler. Resolves the target via `targets.resolver.resolve_target`, projects it via `_project_target` (shared with probe), resolves the connector via `resolve_connector_or_label` (the same helper `/api/v1/targets/{name}/probe` uses), loads the operations matrix grouped by `operation_group` with the same tenant scoping shape `list_operation_groups` uses, loads the last 10 audit rows for the target. The recent-ops card is rendered on the server; see "Recent-ops card refresh and role gate" below.
* `backend/src/meho_backplane/ui/routes/connectors/operator.py` — `resolve_role_probe` (gives `is_tenant_admin` and `is_operator`; on a short JWT problem it returns both as False so the page still renders, but a terminal `session_expired` and a tenant change are raised again) + `resolve_operator_or_403` (the rigorous write-gate dep used by the probe handler).
* `backend/src/meho_backplane/ui/routes/connectors/probe.py` — the re-probe POST handler. Uses the same `resolve_connector_or_label` path the REST `/api/v1/targets/{name}/probe` route uses so the two surfaces stay byte-compatible. Maps `no_connector` → 501 + alert fragment, `ambiguous_connector` → 409 + alert fragment.

### Credential card on the target page

A new target opens on its own page. The page has a "Credential" card, loaded from `GET /ui/connectors/{name}/credential`. The code is in `ui/routes/connectors/credential.py` (routes, render) and `credential_plan.py` (state, status read, form read). `static/src/app/credential-card.js` reads a picked file into a text area and shows the fields of the chosen way.

* **Path.** The card shows the target's own `secret_ref` on the mount `secret`. The person never types it.
* **Status.** `vault.kv.versions` (a `safe` read, no values) gives the version and the time. A path with no secret, or a current version that is destroyed or whose deletion time has passed, reads as "No credential is stored yet". A deletion that Vault has only scheduled for later still counts as stored. Any other failure reads as "MEHO cannot tell", never as "not stored". A path outside the tenant's folder shows the existing "Outside your tenant scope" text.
* **Form.** Built from the `credential_ways` the connector declares (`connectors/target_form.py`, read in process through `_classes_for`). When the target names a preferred implementation (`<impl_id>` or `<impl_id>-<version>`), only that class counts, also when it declares nothing. A way with no fields shows "This connector needs no credential" and no submit button. Hidden fields are password inputs, "several lines" fields are a hidden text area with a file pick button. Field names are `field__<way>__<field>`. Only the fields of the chosen way are read.
* **States without a form.** The card works out the store and the path first. The connector declares nothing: the Vault path and status, or the Google Secret Manager text, then "set up with the command line for now" and a guide link. The link goes to the Google Secret Manager section of the guide when the store is Google Secret Manager, else to the section that stores the credential through MEHO. It declares "no credential needed": a plain line. The install keeps credentials in Google Secret Manager (`gsm:` ref, or `CREDENTIAL_BACKEND=gsm` with a plain ref): the card reads the reference with the loader's parser (`_parse_gsm_ref`) and names the project and the secret to create by hand. When the parser refuses the reference (for example `tenants/<tenant>/<name>`), the card says it is not a Google Secret Manager path and asks to set it as `gsm:<project>/<secret>`, a form that works with either default store.
* **Submit.** The form has `method="post"` and the card address as its `action`, so a value never goes into the address, also without htmx. Each field is written under the name the target's `secret_field_map` points to, where the loader reads it. When two fields of the chosen way go to one stored name, also when one of them is left blank, the card answers 422 with an error that names the fields and that name, and sends no write. The write check of the Vault page (`_outside_tenant_scope`) runs next: a path outside the tenant folder shows the scope message, makes no approval request, and writes one `denied` audit row and one log line through `record_scope_refusal`, as the Vault page does. Then `_dispatch_write` of the Vault page runs `vault.kv.put`, so the write waits for approval as before. An Admin sees "Approve now", which opens the existing approval window. An Operator sees "This waits for approval." and a link to the request. "Check again" reads the card again.
* **Replaces the whole secret.** Above the submit button the card says that the write replaces the whole secret at the path: a field stored there now that is not in the write is gone in the new version. The approval window shows the same sentence for every `vault.kv.put` request. Both use the macro in `templates/vault/_kv_put_replaces.html`.
* **Refresh while the write waits.** After a submit that waits for approval, the card asks `GET /ui/connectors/{name}/credential?approval=<id>&seen=<state>` every 5 seconds, and at once on the `meho:approval-decided` browser event. `credential_follow.py` reads the approval request in the session's tenant and its run, the same way the approvals page does (`live_runs_for`). It never reads the params. The card follows only a request that writes the card's own mount and path. It takes them from the preview of the request (`proposed_effect["preview"]`), which holds no secret. While the state is the one the card shows (`waiting`; `approved` when the request is approved and its write has not started; `running` while the write runs), the answer is 204 and htmx keeps the card. When the state changed, the answer is the whole card: the new stored version and "Credential stored" after the write ran, or one sentence when the write failed, MEHO does not know if it ran, or the request was rejected, ran out of time or was taken back. These states have no poll, so the asking stops. An id that is not a `vault.kv.put` request of the tenant for the card's own mount and path gives the plain card: no outcome, no poll and no approve button. "Check again" sends the same address without `seen`, so it always gets the whole card.
* **No value leaves.** The form always comes back blank, also after a 422. Error texts name the field, never the value. No log line holds `params`. The audit row keeps only the hash, as for every `vault.kv.put`.

### High risk mark in the target edit window

The target edit window (`connectors/_edit_modal.html`) has a "High risk mark" part under the form. A plain target shows the button "Mark as high risk". A high-risk target shows who set the mark, a reason field and the button "Remove the mark". The code is in `ui/routes/connectors/high_risk.py`.

* **Routes.** `POST /ui/connectors/{name}/high-risk/mark` (form field `target_id`) and `POST /ui/connectors/{name}/high-risk/unmark` (form fields `target_id` and `reason`). The set is open to a tenant admin who is a person, like the edit window. The take-off is also open to a Platform Admin with a lower role in the tenant: that role does not limit a take-off.
* **Only the shown target.** Each form sends the id of the target the window shows (`target_id`). When the target that has the name now is another one (the shown one was deleted or renamed, and another took the name), nothing is asked, and the answer says to open the target again.
* **Same operation call.** A click finds the target by its name in the session's tenant (404 otherwise), previews `targets.mark_high_risk` or `targets.unmark_high_risk` with the target's id, and makes the call with the preview hash. Nothing changes at once: the call waits for approval like every other call of these operations.
* **Answer.** The fragment `connectors/_high_risk_result.html` is swapped in under the buttons: "Waiting for approval" with a link that loads the approval request into the approval dialog of the page (`hx-get` into `#meho-approvals-modal-container`, like the credential card), or one sentence with MEHO's reason when the policy gate or the operation refused (for example a take-off asked by an Admin who is no Platform Admin, or a take-off on one of MEHO's own components).
* **After a field error.** The window that is shown again after a 422 of the edit form leaves the part out: that render does not read the mark.

The rules of the two operations are in `docs/codebase/targets.md`, "Setting the mark and taking it off".

### Test connection on the target page

An Admin (a person, not a machine login) sees a "Test connection" card on the target page. `POST /ui/connectors/{name}/test-connection` runs three steps and shows each as ok, failed or not run. It stops at the first failed step. The code is in `ui/routes/connectors/connection_router.py` (route) and `connection_check.py` (the steps). The card is `templates/connectors/_test_connection.html`. Tests: `tests/test_ui_connectors_test_connection.py`.

1. **Credential.** A connector that declares "no credential needed" passes. A target with no secret path fails here. Otherwise MEHO sends the target's own `secret_ref` once more through `update_target`: connectors drop the logins they keep (`forget_target_in_connectors`), so the next sign-in reads the newest credential. The route locks the target row and reads it again first, so a secret path that another Admin saved meanwhile is not written back with the old value. Then `read_stored_status` runs `vault.kv.versions` (no value). A long version history comes back shortened, with a result handle; the details of the current version are then read from the stored result (`run_result_query` with a `path`). When that read fails, the step says MEHO could not read the details, never "no credential". No stored credential, a refused read and an unreadable store each have their own text. On Google Secret Manager the metadata read is skipped.
2. **Product and version.** `probe_and_store_fingerprint`, the same code as the REST probe and `targets.probe`. It stores the detected product and version. A probe that fails stores a `reason` (the list is in `docs/codebase/targets.md`, "Why a probe failed"), and the card shows one fixed text for each: `address_refused` and `name_unresolved` show "MEHO did not call the address." with the address rule's own text, kept from the failed try in the result's `refusal` (for a name that does not resolve: fix the DNS record or use an IP address); `connect_failed` says MEHO could not reach the system; `auth_failed` says the system refused the login; `access_denied` says the login works, but this account may not read what the probe reads; `tls_failed` says MEHO could not trust the certificate of the system; `other` says the probe of the system failed. A failed probe with no reason (a connector that sets none) shows the text of `connect_failed`. An error the connector lets out (one that v0.49.0 answered as an error) is not stored, as before this change; the card shows the reason that the shared net (`fingerprint_or_unreachable`) found for it. An error of MEHO's own secret store still answers HTTP 500; the card then picks the reason from the error's class the same way (`failure_reason`). The card never asks the address rule a second time and never reads an error name from a stored text. Other failures use plain words: a secret MEHO cannot read (the same text as a call), no connector for the product, a field map that points to a field the credential lacks. For that last one, the card names a missing field only when it is a source field of the target's own `secret_field_map`. Any other text in the error's list is left out; with no name left, the card says the sentence without names. Every text is fixed or built from MEHO's own data: the detail of an HTTP error and the raw text of the system are never shown. The probe's log line `probe_fingerprint_failed` has the exception class and a fixed reason, never the exception's text or stack trace.
3. **First read.** The connector's `test_operation` runs through `call_operation` with the target name, like the Operations page. It runs only when `lookup_descriptor` finds it for the tenant and its risk level for the tenant is `safe` with no approval. A row that changes something (`asks_for_change` in `operations/role_floors.py`, for example a write that its connector marks `safe`) never runs here: it is not the test read and it is not listed. A test read that MEHO left out at start counts as none, as in the target-form API. The answer uses the shared `operations/_result.html`, so a long answer is a result handle. Otherwise the page lists up to 25 reads that need no input (`safe_reads_without_input`, the same empty-call check that start-up uses). The list uses the same rules as the dispatcher's lookup (the tenant's own copy of a connector, the tenant's on/off setting, installed packages) and the tenant's risk level and approval (`effective_policy_map`). It reads the catalog in batches of 500 until the list is full. An op id longer than 512 characters, the limit of the form and of the Operations page, is not listed. The posted `op_id` runs only when it is on that list. An empty list shows "no read to test with"; steps 1 and 2 still count. The read writes the normal audit row.

Steps 1 and 2 run in one transaction that the route commits before step 3, so the read sees the stored product and version. No new MCP tool exists; the agent's `targets.probe` is unchanged.

### Connector resolution

The detail page's available-operations matrix and the re-probe action both consume `resolve_connector_or_label(target)` — the same helper the `/api/v1/targets/{name}/probe` REST route uses (G0.14-T1 #1142). The detail page then resolves the matching v2-registry entry to produce the canonical `"<impl_id>-<version>"` `connector_id` the operations meta-tool query reads (`list_operation_groups`'s shape). When the registry has the chosen class under multiple keys (the K8s pattern, both a v1 wildcard and a v2 versioned key), the detail page picks the versioned key — same precedence the G0.6 dispatcher's lookup uses.

### Recent-ops card refresh and role gate (#3758)

The recent-ops card is rendered on the server from the newest 10 `operation_execution` audit rows on the target. `recent-ops-refresh.js` swaps in a fresh copy from `GET /ui/connectors/{name}/recent-operations` every 5 seconds while the page is visible; the card shows when it was updated. There is no Broadcast subscription any more: Broadcast carries agent announcements only.

Audit rows need the `operator` role, the same minimum the audit API applies (`require_role(TenantRole.OPERATOR)` in `api/v1/audit.py`). The detail page and the fragment both need the `operator` role: `require_ui_operator` checks it first, and a `read_only` session gets `403 operator_required`. The handler also reads the role probe (`resolve_role_probe`, `is_operator`). If the probe cannot complete, the page shows the card with a notice and no refresh URL, and the fragment answers 403 with the same notice. The dashboard tray (`GET /ui/dashboard/recent-operations`) applies the same gate through `meho_backplane.ui.roles.is_ui_operator`.

### RBAC posture for re-probe

The re-probe button is rendered only when the page-load role probe returned `is_tenant_admin=True`. The button hides for operators who can't use it. The server-side authority is `resolve_operator_or_403` on the POST handler — a crafted POST hitting the endpoint with a stolen / forged form still hits the 403 gate. The probe handler also re-validates the target tenant-scoped via `resolve_target` so a cross-tenant target name never resolves on the write surface.

### Cross-tenant isolation

Every list / detail / probe path filters on `session_ctx.tenant_id`:

* List: `WHERE targets.tenant_id = :tenant_id` is the first clause in the substrate query.
* Detail: `resolve_target` raises 404 on a cross-tenant name.
* Probe: same `resolve_target` gate before the write.
* Recent ops: `WHERE audit_log.tenant_id = :tenant_id AND audit_log.target_id = :target_id` — defense in depth even though the soft-FK on `audit_log.target_id` makes a cross-tenant target_id structurally impossible. The query does not load `raw_payload`, the stored raw answer of each row (#6818); the card never shows it.
* Ops matrix: `(operation_group.tenant_id IS NULL OR operation_group.tenant_id = :tenant_id)` — same shape `list_operation_groups` uses for the agent surface.
* Recent-ops fragment: resolves the target name in the session's tenant (`resolve_target`, 404 on a cross-tenant name) after the role gate, so the fragment never shows another tenant's rows.

### Create / edit forms (Task #874)

T2 layers the **write** surface on the T1 read surface. The DaisyUI
modal forms HTMX-submit into the REST `POST` / `PATCH`
`/api/v1/targets` *handlers* in-process (`create_target` /
`update_target` imported directly), so the UI and REST surfaces share
one validation + product-registry-check + audit-binding code path —
the same posture T1's re-probe handler uses by sharing
`resolve_connector_or_label` with the REST probe route. The
form-field strings are fed into `TargetCreate` / `TargetUpdate`, so
Pydantic runs the identical coercion + validation the REST body runs
(port 1-65535, name `min_length=1`, `auth_model` enum membership).

* **Success** → the handler returns 204 + `HX-Redirect: /ui/connectors`
  (the canonical HTMX post-mutation navigation); the list re-renders
  with the new / edited row.
* **Validation failure** → the handler catches the `ValidationError`,
  projects it to a `{field → message}` map, and re-renders the modal
  fragment (422) with the messages under each field and the operator's
  typed values echoed back. The form targets the modal container
  (`hx-target="#connectors-modal-container"`, `hx-swap="innerHTML"`), so
  HTMX swaps in the re-rendered dialog and the typed values stay.

Client-side validation (HTML5 `required` / `minlength` / numeric
`min`/`max` with DaisyUI `input-error` styling) gives immediate
feedback; the server-side Pydantic pass is authoritative.

**What the connector declares (Task #6939).** When the person picks a
product, the form loads its field fragment into `#target-declared-fields`
(tenant admin + person, like the other form routes): the create form
`GET /ui/connectors/target-form/create/fields?product=...`, the edit form
`GET /ui/connectors/target-form/edit/<name>/fields?product=...`. The paths
have three or more parts after `/ui/connectors/`, so no target page path
matches them. A change of product or class sends only the product, the
class, the port and the declared port; no free-text field goes into the
URL. The fragment shows the connector's one-line `summary`, one
input for each `target_fields` entry (label, help text, a "required"
mark; a text, number, choice or boolean input by `kind`), and fills the
port from `default_port`. The port is filled only when it is empty or was
only the earlier declared port. Typing in the port input clears the hidden
`declared_port`, so a port the person typed stays, also when it equals a
declared port. Posted
values arrive as `extra__<key>`. `forms_declared.py` reads the
declarations (through the same class lookup as
`GET /api/v1/connectors/target-form`), checks them (a missing required
value, a number that is not whole, a choice not in the list give a 422
under that field, typed values kept) and merges them into `extras`
through `create_target` / `update_target`. On edit, the stored `extras`
fill the fields, and `extras` keys the connector does not declare stay.
The edit fragment reads the target (in the tenant of the session) and
fills each setting from the stored `extras` when nothing was typed, so a
switch of product or class and back keeps the stored values.
When the classes of a product declare different settings or ports, the
form adds a "Connector" select and stores the choice as
`preferred_impl_id`. Its option values are the versioned ids
(`<impl_id>-<version>`); a stored bare `impl_id` is read too, the same two
forms the connector resolver accepts; the settings shown are those of the chosen class. A
product that declares nothing shows the form as before. The Keycloak
realm keeps its own input; a declared `managed_realm` field is not shown
for Keycloak.

**Product dropdown source.** The create dropdown is rendered from
`registered_product_tokens()` — the canonical set `create_target`
validates `product` against — rather than from the raw
`GET /api/v1/connectors` ingest list, so a selectable product is
always an acceptable product (no dropdown / validator drift, no
surprise 422 on a product the operator could pick).

**RBAC posture.** All six routes in `forms_router.py` (create, edit and
delete, modal and submit) depend on `resolve_human_admin_or_403`: the
tenant_admin write-gate T1's probe uses (`resolve_operator_or_403`), then a
person check (`ensure_ui_human`). A non-admin GET (modal) or POST/PATCH
(submit) hits 403 server-side, and a console session of a service or
runner login gets 403 `human_principal_required`, the same as on the REST
target routes. The import routes in `import_router.py` use the same gate. The
list / detail templates additionally hide the "Create target" / "Edit"
buttons from non-admins (UX); the hide is not the security boundary.
Because the in-process REST handler's own `Depends(require_role(...))`
is not re-run on a direct function call, the 403 gate lives on the UI
route deps and the lifted `Operator` is passed into the handler so it
runs under the caller's tenant scope.

**Cross-tenant isolation.** The edit modal + PATCH resolve the target
via `resolve_target(db_session, session_ctx.tenant_id, name)` → 404 on
a cross-tenant or unknown name, so a tenant_admin in tenant B can
neither load nor PATCH tenant A's target. Create writes
`tenant_id = operator.tenant_id` (the REST handler never trusts a
body-supplied tenant).

**CSRF.** `POST` / `PATCH` under `/ui/` are gated by the chassis
`CSRFMiddleware` (signed double-submit) before the handler runs. The
modal form inherits the `X-CSRF-Token` header from the page-level
`hx-headers` directive; each modal render re-mints + re-sets the
`meho_csrf` cookie so the double-submit pair lines up.

### Detail page UX fixes (G0.15-T10 #1218 — v0.7.0 dogfood signal #6 closure follow-up)

Operator feedback flagged three UX clusters on the connector
detail surface that didn't exist when v0.7.0 cut:

1. **"Re-probe vs PATCH vs DELETE" verb confusion on the
   `no_connector` resolver verdict.** Two visually-identical cases —
   "fingerprint not cached yet" and "product slug doesn't match any
   registered connector" — both rendered the same "Re-probe" call-to-
   action, but only the first case is actually fixable by re-probing.
   Re-probing the second case dispatches through the same resolver
   with the same `(product, version)` tuple and fails the same way.
   The fix at `detail.py:_classify_no_connector_cause` classifies the
   verdict into `missing_fingerprint` (target's product **is**
   registered, but `fingerprint IS NULL` — Re-probe is the right verb)
   vs `product_mismatch` (target's product slug is **not** in the
   `registered_product_tokens()` set — Edit-product or Delete is the
   right verb). The template branches on the cause and surfaces the
   `valid_products` enum (the same source `TargetCreate.product`
   validates against — G0.14-T3 #1166) when the cause is
   `product_mismatch`, so the operator knows what values are
   acceptable for a PATCH.

2. **No Delete button on the detail page.** The REST DELETE shipped
   at v0.7.0 (G0.14-T4 #1145) but the UI didn't expose it; an
   operator hitting the unrecoverable `product_mismatch` case in
   cluster 1 had to drop into CLI / REST to recover. The fix adds a
   `Delete` button top-right of the detail page alongside `Edit`
   (tenant_admin-gated, same server-side `resolve_operator_or_403`
   posture as Edit + Re-probe). Clicking it loads a confirm modal
   (`_delete_modal.html`) via `GET /ui/connectors/{name}/delete` that
   pre-checks the `graph_node.target_id` cascade count. When the
   count is non-zero, the modal surfaces the impact ("N topology rows
   reference this target — they survive the delete with target_id =
   NULL per the ON DELETE SET NULL FK") and pre-sets `?force=true` on
   the submit URL so the typical confirmed-by-the-operator submit
   lands a clean 204 rather than the REST 409+force handshake. Submit
   delegates to `delete_target` in-process — same soft-delete
   (`deleted_at` stamp), same cascade-count, same audit row
   (`op_id='targets.delete'`) the REST surface writes.

3. **Connectors-vs-Targets taxonomic drift.** The listed entities are
   **targets** (per-tenant deployed instances), not **connectors**
   (typed connector classes like `k8s-1.x`, `vault-1.x`). The menu now
   says so: "Targets" links to `/ui/connectors` and "Connectors" links
   to `/ui/connectors/registry`. The web addresses and the menu keys
   (`connectors`, `connectors-registry`) did not change, so old links
   and the maturity badge keep working.

### Files

* `backend/src/meho_backplane/ui/routes/connectors/__init__.py` — umbrella router factory.
* `backend/src/meho_backplane/ui/routes/connectors/list_view.py` — list view handler + freshness classifier (T2 adds the `is_tenant_admin` role probe for the create button).
* `backend/src/meho_backplane/ui/routes/connectors/detail.py` — detail handler + connector_id resolution + ops matrix query + recent-ops query.
* `backend/src/meho_backplane/ui/routes/connectors/operator.py` — role-probe (read) + operator-403 (write).
* `backend/src/meho_backplane/ui/routes/connectors/probe.py` — re-probe POST handler.
* `backend/src/meho_backplane/ui/routes/connectors/forms.py` — (T2 #874) create / edit render + submit helpers; builds `TargetCreate` / `TargetUpdate`, delegates to the REST handlers, maps `ValidationError` to per-field form errors. (G0.15-T10 #1218) adds `render_delete_modal` + `submit_delete` helpers delegating to `delete_target`.
* `backend/src/meho_backplane/ui/routes/connectors/forms_router.py` — (T2 #874) create / edit route registration (thin FastAPI wrappers; tenant_admin-gated deps). (G0.15-T10 #1218) adds `GET`/`POST` `/ui/connectors/{name}/delete` routes.
* `backend/src/meho_backplane/ui/templates/connectors/_target_form_fields.html` — (T2 #874) shared form fields for both modals.
* `backend/src/meho_backplane/ui/templates/connectors/_create_modal.html` — (T2 #874) create modal.
* `backend/src/meho_backplane/ui/templates/connectors/_edit_modal.html` — (T2 #874) edit modal.
* `backend/src/meho_backplane/ui/templates/connectors/_delete_modal.html` — (G0.15-T10 #1218) delete-confirm modal; shows the cascade-count warning when `graph_node.target_id` references exist + pre-sets `?force=true` on the submit URL in that case.
* `backend/tests/test_ui_connectors_forms.py` — (T2 #874) create / edit form tests: modal render (admin) + 403 (operator), create success + Pydantic validation errors (port out of range, empty name), edit pre-population + PATCH, cross-tenant isolation, CSRF enforcement. (G0.15-T10 #1218) adds delete tests: modal render + cascade-count surface, RBAC + cross-tenant + CSRF gating, soft-delete on success, 409-without-force vs 204-with-force on a referenced target.
* `backend/src/meho_backplane/ui/templates/connectors/list.html` — full-page list template.
* `backend/src/meho_backplane/ui/templates/connectors/_table_rows.html` — list rows fragment (HTMX swap target).
* `backend/src/meho_backplane/ui/templates/connectors/detail.html` — full-page detail template.
* `backend/src/meho_backplane/ui/templates/connectors/_fingerprint_card.html` — fingerprint card (also returned by the re-probe POST).
* `backend/src/meho_backplane/ui/templates/connectors/_recent_ops.html` — recent-ops card (server-rendered; also the fragment response; notice shape for a session below `operator`).
* `backend/src/meho_backplane/ui/templates/connectors/_ops_matrix.html` — grouped operations matrix.
* `backend/src/meho_backplane/ui/templates/connectors/_probe_alert.html` — failure alert fragment (no_connector / ambiguous).
* `backend/src/meho_backplane/ui/static/src/app/recent-ops-refresh.js` — shared 5-second visible-page refresh for the connector card and the dashboard tray.
* `backend/tests/test_ui_connectors_view.py` — auth boundary, list (full + fragment + sort + filter + cross-tenant), detail (properties + alias + 404 + cross-tenant + recent ops + ops matrix + ambiguous / no-connector branches), fingerprint card (present / never), re-probe button visibility (operator vs tenant_admin), recent-ops refresh wiring + URL-encoding + in-handler role gate (the file relaxes the `operator` floor with `allow_ui_operator_role`; the real `read_only` 403 is in `test_ui_operator_read_floor.py`), re-probe (success + 403 operator + 501 no-connector + 404 unknown).

### Bulk import (Task #875)

T3 layers a **bulk `targets.yaml` import** surface on top of the T1 / T2
surfaces. The operator pastes or uploads a `targets.yaml`; the server
parses it, classifies every entry CREATE-vs-UPDATE against the caller's
tenant, and renders a preview table; on confirm the route applies the
plan **in-process** via the existing target CRUD handlers
(`create_target` for new names, `update_target` for existing ones).

**No `/api/v1/targets/import` endpoint exists.** This UI mirrors the
client-orchestrated CRUD the `meho targets import` CLI tool (G0.3-T6
#257, `cli/internal/cmd/targets/import.go`) performs: parse → list
existing names → classify CREATE vs UPDATE → POST new / PATCH existing.
The key-mapping + classification logic in `import_view.py` is a
server-side port of that CLI's `mapEntry` / `buildLivePlan`, so the web
import and the CLI import produce byte-identical writes for the same
YAML.

**Mapping rules (parity with `import.go`).**

* **Known top-level keys** — `name`, `aliases`, `product`, `host`,
  `port`, `fqdn`, `secret_ref`, `auth_model`, `vpn_required`, `notes`,
  `preferred_impl_id`, `extras` — map 1:1 to `TargetCreate` /
  `TargetUpdate` fields.
* **Unknown keys** spill into the `extras` JSONB column (merged with an
  explicit `extras:` block when one is present).
* **`fingerprint`** is server-managed (probe verb is the only writer;
  the write schemas reject it via `extra='forbid'`) → dropped with a
  preview warning.
* **CREATE vs UPDATE** is decided by an existing-name lookup scoped to
  the caller's tenant (excluding soft-deleted rows — the same filter the
  `/api/v1/targets` list route the CLI calls applies).
* On **UPDATE** the body is **sparse** (only YAML-present keys); `name`
  and `product` are stripped (the PATCH route rejects `name`; `product`
  is not patched on the CLI update path). The sparse shape means
  re-importing a YAML that omits some fields does not wipe those columns
  — the same load-bearing contract PR #362's review on #257 pinned.

**Stateless preview → confirm.** The server holds no plan between the
two requests: the preview echoes the submitted YAML into a hidden field
and the confirm route re-parses + re-classifies it. Re-classifying on
confirm keeps the server the source of truth — a target created between
preview and confirm is correctly PATCHed rather than re-CREATEd into a
409.

**RBAC + CSRF + isolation.** All three routes depend on
`resolve_human_admin_or_403` (tenant_admin only; operators 403 server-side;
a console session of a service or runner login gets 403
`human_principal_required`).
CSRF is enforced by the chassis `CSRFMiddleware` on the two `POST`
routes. Cross-tenant isolation is two-layer: the existing-name lookup
filters on `session_ctx.tenant_id`, and the in-process `create_target` /
`update_target` handlers write / resolve under `operator.tenant_id`, so
an import can only ever land in the caller's own tenant.

**Validate the whole plan before any write (no partial import).**
`build_plan` constructs *and* schema-validates every `TargetCreate` /
`TargetUpdate` body up front — before the confirm route's write loop
runs. A structurally-valid YAML carrying a schema-invalid value (a bad
`auth_model` enum, an out-of-range `port`, etc.) therefore fails the
*whole* plan (`ImportParseError`, rendered as the inline 422 fragment)
and writes nothing, rather than committing the rows ahead of the bad
entry and then 500-ing mid-loop. This mirrors the CLI's no-partial-write
contract (`import.go` builds the full plan before any API call fires).
The same pre-validation runs in `render_preview`, so the preview never
green-lights a plan the confirm step would reject.

**Errors render inline.** `yaml.safe_load` failures, a non-mapping root,
a missing / empty `targets:` list, per-entry required-field violations
(`name` / `product` / `host`), and Pydantic schema-validation failures
all render an inline error in the preview fragment with HTTP 422 — never
a 500.

#### Files (Task #875)

* `backend/src/meho_backplane/ui/routes/connectors/import_view.py` — parse (`yaml.safe_load`) + key-mapping + CREATE/UPDATE classification (port of `import.go`'s `mapEntry` / `buildLivePlan`) + up-front Pydantic body validation (whole plan validated before any write — no partial import) + render helpers + in-process confirm.
* `backend/src/meho_backplane/ui/routes/connectors/import_router.py` — thin FastAPI route wrappers (multipart paste + upload parse; tenant_admin-gated deps); registered before the detail route so the literal `/ui/connectors/import` paths win the first-match lookup over `/ui/connectors/{name}`.
* `backend/src/meho_backplane/ui/templates/connectors/import.html` — full-page paste-box + upload form.
* `backend/src/meho_backplane/ui/templates/connectors/_import_preview.html` — preview table fragment (CREATE/UPDATE badges + per-entry warnings + confirm form, or an inline parse error).
* `backend/src/meho_backplane/ui/templates/connectors/_import_result.html` — result summary fragment (N created, M updated).
* `backend/tests/test_ui_connectors_import.py` — the bulk-import tests.

## Agents surface (G10.8-T1 #1825)

Initiative [#1824](https://github.com/evoila/meho/issues/1824) (G10.8
Agents console). The console surface over the G11.1 agent-definition
layer (`api/v1/agents.py`, `agents/service.py`, `agents/schemas.py`).
Task #1825 stands up `/ui/agents` as a **top-level sidebar surface** and
the anchor scaffold subsequent agent-console Tasks hang off (run console
T2 #1829, run history T3 #1830, principals T4 #1831, grants T5 #1832).

`meho_backplane.ui.routes.agents` ships:

- `GET /ui/agents` — the per-tenant agent-definitions list. One handler
  serves both shapes (branch on `HX-Request`): the full `agents/index.html`
  page on a browser nav, the `agents/_cards.html` fragment on a re-render
  swap. One DaisyUI card per definition: name → detail link, `model_tier`
  badge, `enabled` pill, `identity_ref`, `turn_budget`, tool count,
  created-by, updated-at, and a **first-line-only** system-prompt summary.
  The sensitive `system_prompt` / `toolset` are never dumped here — only
  summarised — mirroring the audit trail keeping them out (`api/v1/agents.py`).
- `GET /ui/agents/{name}` — the per-agent detail page (or HTMX body
  fragment). Renders the full `AgentDefinitionRead`: metadata header, the
  read-only `system_prompt` in a monospace block, and `toolset` /
  `output_schema` as collapsible pretty-printed JSON. A non-existent /
  cross-tenant name → 404 (the service returns `None` for both — the
  existence-leak collapse the REST surface holds). A "Recent runs →" link
  in the breadcrumb row points at the runs list, and a Run button opens
  the run console at `/ui/agents/{name}/run` (see
  [`ui-agent-run-console.md`](ui-agent-run-console.md)).
- `POST/GET /ui/agents/create`, `GET /ui/agents/{name}/edit` +
  `PATCH /ui/agents/{name}` (edit),
  `POST /ui/agents/{name}/toggle` (enable/disable), `GET/POST
  /ui/agents/{name}/delete` — the write surface, **tenant_admin only**.

### RBAC posture

The role split mirrors the connectors surface (`connectors/operator.py`):

- **Read** (`require_ui_operator`): the `operator` and `tenant_admin`
  roles pass. A `read_only` session gets `403 operator_required`, the
  same floor as the REST agents routes. On top of that,
  `resolve_role_probe` fails *soft*: a JWT-validation hiccup gives a
  "no role" probe, not a 5xx. The probe's `is_tenant_admin` flag only
  hides the create / edit / toggle / delete controls from operators who
  cannot use them.
- **Write** (`resolve_operator_or_403`) — the *hard* gate: lifts the full
  `Operator` from the BFF session, re-validates the access token through
  the chassis JWT chain, and raises 403 for any non-`tenant_admin` caller.
  A crafted POST/PATCH that bypasses the hidden affordance still hits the
  403; the template hiding is never the security boundary.

The write handlers delegate to `AgentDefinitionService` **in-process**
(the same pattern the memory surface uses for `MemoryService`) rather than
to the REST routes, because the service is RBAC-free by design (the caller
gates the role) — so the UI write and the REST write share one validation
+ identity-ref-check + persist code path, and the 403 gate lives on the
UI route deps.

### Create / edit error surfacing

Both modals are HTMX-injected native `<dialog class="modal">` fragments
opened by the shared app-shell controller (`app/modal-dialogs.js`) on
`htmx:afterSwap` (#1803). The submit handler builds an
`AgentDefinitionCreate` / `AgentDefinitionUpdate` and persists via the
service; failures re-render the **same modal inline** (not a generic
error page) with per-field messages and the operator's typed values
echoed back. Every re-render answers 200, because HTMX does not swap a
4xx answer:

- Pydantic `ValidationError` (e.g. `turn_budget` outside 1..1000): the
  field error under the offending input.
- `AgentDefinitionExistsError` (duplicate `(tenant, name)`): a `name`
  field error.
- `AgentIdentityRefInvalidError` (unknown / revoked / cross-tenant
  `identity_ref`): an `identity_ref` field error.

The `identity_ref` field is **free-text** for this scaffold; the picker
over registered non-revoked principals (from `api/v1/agent_principals.py`)
is T4 (#1831). Until it lands, the free-text field with inline
surfacing is the accepted shape per the #1825 issue body.

### Files

* `backend/src/meho_backplane/ui/routes/agents/routes.py` — thin FastAPI
  route wrappers (path / method / dependency wiring); the static-prefix
  `/ui/agents/create` route registers before `/ui/agents/{name}`.
* `backend/src/meho_backplane/ui/routes/agents/views.py` — read renders
  (list + detail) + the row projections (system-prompt summary, tool
  count, pretty-printed JSON).
* `backend/src/meho_backplane/ui/routes/agents/forms.py` — write renders
  (create / edit / delete modal) + submit handlers (create / edit /
  toggle / delete), with the inline error mapping.
* `backend/src/meho_backplane/ui/routes/agents/operator.py` — the role
  lift: `resolve_role_probe` (soft, read) + `resolve_operator_or_403`
  (hard tenant_admin gate, write) + `resolve_human_admin_or_403`
  (tenant_admin and a person; principal register) +
  `resolve_run_operator_or_403` (operator floor; run console). The run
  console (`run.py`, `run_token.py`, `run_console.html` and its partials)
  is described in [`ui-agent-run-console.md`](ui-agent-run-console.md).
* `backend/src/meho_backplane/ui/templates/agents/index.html`,
  `_cards.html`, `detail.html`, `_detail_body.html`,
  `_agent_form_fields.html`, `_create_modal.html`, `_edit_modal.html`,
  `_delete_modal.html` — the surface templates.
* Nav + dashboard wiring: the `('agents', '/ui/agents', 'bot', 'Agents')`
  entry in `base.html`'s `nav_surfaces`, the `bot` icon in `_icons.html`,
  and the Agents tile in `dashboard.py`'s `_SURFACE_TILES`.

This surface ships no `api/v1` schema, but its `/ui/*` routes still
register into the app's route table, so the CLI OpenAPI snapshot
(`cli/api/openapi.json`) and the generated Go client
(`cli/internal/api/client.gen.go`) gain the new paths — re-snapshot +
re-generate (`cd cli && make snapshot-openapi && make generate`) when
adding or changing any `/ui/*` route, or the "CLI API snapshot freshness"
CI lane fails.

## Agent-runs surface (G10.8-T3 #1830)

Initiative [#1824](https://github.com/evoila/meho/issues/1824). The
read-only console face of the agent run-history read path
(`api/v1/agent_runs.py` — `GET /api/v1/agents/runs` +
`GET /api/v1/agents/runs/{handle}`): before this Task an operator could
see run history / poll a run's durable status only from the CLI / REST.
Hung off the `/ui/agents` scaffold (#1825) as a **Runs sub-tab** rather
than a new sidebar entry (`active_surface` stays `agents`); a
Definitions/Runs tab strip on the agents list and the runs list switches
between the two agents surfaces, and the agent detail page carries a
"Recent runs →" link.

`meho_backplane.ui.routes.agents.runs` ships:

- `GET /ui/agents/runs` — the cross-agent run list, newest-first. One
  handler serves both shapes (branch on `HX-Request`): the full
  `agents/runs/list.html` page on a browser nav, the
  `agents/runs/_table_rows.html` `<tbody>` fragment on a filter swap.
  Filters: `status` (the runtime `AgentRunStatus` `StrEnum` used directly
  as the `Query` type — an out-of-enum value 422s) + `work_ref` (whole
  ticket id). Both ride `hx-push-url` so the filtered view is bookmarkable.
  Columns: run-id prefix, status pill, agent name, trigger provenance,
  model + provider + tier, turns, work_ref chip, relative created,
  duration.
  An `awaiting_approval` row deep-links to `/ui/approvals` (T7).
- `GET /ui/agents/runs/{handle}` — the per-run detail. The status panel
  (`agents/runs/_status_panel.html`) **polls after the fact** (not the
  live SSE run console — that is the sibling #1829): while the run is
  non-terminal it carries `hx-get` + `hx-trigger="every Ns"` so HTMX
  re-fetches it on a timer; once the run is terminal (`succeeded` /
  `failed` / `cancelled`) the panel drops those directives so the
  load-poll cycle ends naturally (the
  [HTMX "stop returning the polling element"](https://htmx.org/docs/#polling)
  pattern — no JS, no `286`-response plumbing). Renders status, turns,
  provider + model, the pretty-printed `output` JSON, or the `error`
  reason on a failed run. A cross-tenant / absent handle → 404; a
  non-UUID handle → 422.

### RBAC posture + tenant scoping

Reads are **operator** (Initiative #1824: reads operator, writes
tenant_admin — there are no writes on this surface). The two reads call
the in-process `AgentInvoker` (`list_runs` / `poll`) — the same read path
the Bearer REST routes use — because a browser carrying only the BFF
session cookie cannot authenticate the Bearer route. The invoker takes a
full `Operator` and tenant-scopes every query on `operator.tenant_id`, so
`ui/routes/agents/runs/operator.py`'s `resolve_run_reader` takes the
tenant-scoped reader from `require_ui_read_operator`, which checks the
`operator` role first (the REST floor of `GET /api/v1/agents/runs`; a
`read_only` session gets `403 operator_required`). Tenant isolation is
the invoker's job. A
cross-tenant run is invisible on the list and 404 on the detail. The
surface never exposes `system_prompt` / `toolset` / approval params — the
invoker's summary + poll projections carry none of them.

### Agent ↔ run link

Each run row carries `agent_definition_id` and the definition's
`agent_name` (`AgentRunSummary` in `agent/invocation.py`). The name is
empty for an ad-hoc run or a deleted definition. The runs list shows it
in an Agent column, and the run detail shows it as a badge. The console
list filters only by `status` and `work_ref`; the REST list
(`GET /api/v1/agents/runs`) also takes `agent_name`. The agent detail
page's "Recent runs →" link opens the list with no filter.

### Files

* `backend/src/meho_backplane/ui/routes/agents/runs/list_view.py` — the
  list handler (full page + `<tbody>` fragment).
* `backend/src/meho_backplane/ui/routes/agents/runs/detail.py` — the
  detail handler (full page + self-polling status-panel fragment).
* `backend/src/meho_backplane/ui/routes/agents/runs/views.py` — the
  row-to-view projections + status-badge map + UTC coercion +
  terminal-status predicate (shared by both handlers).
* `backend/src/meho_backplane/ui/routes/agents/runs/operator.py` — the
  read-path `Operator` lift + the re-exported role probe.
* `backend/src/meho_backplane/ui/templates/agents/runs/list.html`,
  `_table_rows.html`, `detail.html`, `_status_panel.html`.

The `build_runs_router()` aggregate is included in `ui/routes/__init__`'s
`build_router()` **before** `build_agents_router()` so the literal
`/ui/agents/runs` + `/ui/agents/runs/{handle}` routes win the
first-match-wins lookup against the definition surface's
`/ui/agents/{name}` (which would otherwise bind `"runs"` as a name). Like
every `/ui/*` surface this changes the CLI OpenAPI snapshot — re-snapshot
+ re-generate when touching it.

## Agent principals surface (G10.8-T4 #1831)

Initiative [#1824](https://github.com/evoila/meho/issues/1824). The
agent-identity inventory and the **Keycloak kill switch**, hung off the
T1 agents scaffold as the `/ui/agents/principals` sub-surface. The console
over the G11.2 agent-principal lifecycle (`api/v1/agent_principals.py`,
`auth/agent_principals.py`, `auth/keycloak_admin.py`). Registered inside
`build_agents_router` **before** the `/ui/agents/{name}` read route so the
literal `principals` segment is not swallowed as an agent `{name}` (the
same first-match discipline `/ui/agents/create` follows).

`meho_backplane.ui.routes.agents.principals_*` ships:

- `GET /ui/agents/principals` — the per-tenant principals list (operator).
  One handler serves both shapes (branch on `HX-Request`): the full
  `agents/principals/index.html` page on a browser nav, the
  `agents/principals/_table.html` fragment on the `include_revoked` toggle
  swap. One row per principal: name, `keycloak_client_id`, a revoked /
  active pill, `owner_sub`, `created_by_sub`, `created_at`. The internal
  `keycloak_internal_id` is never surfaced. The `include_revoked` toggle
  flips the service query so revoked rows join the inventory for audit.
- `GET/POST /ui/agents/principals/register` — register a new principal
  (**tenant_admin**; the `POST` also needs a person: a session of an
  agent, service or runner login gets 403 `human_principal_required`). An upstream side-effecting op: the service creates a
  Keycloak client + writes its generated credential to Vault before the DB
  row lands. Failures re-render the modal inline (not a generic error):
  empty / bad-character `name` → 422 `name` field error; duplicate
  `(tenant, name)` → 409 `name` field error; **Keycloak unconfigured →
  503** banner carrying the gold-standard `KEYCLOAK_ADMIN_NOT_CONFIGURED_DETAIL`
  three-clause text; other Keycloak API failure → 502 `keycloak_admin_error`
  banner; Vault credential-write failure → 502 `scheduler_vault_write_error`
  banner, or — when the broker's `lookup-self` probe found the scheduler
  token itself dead rather than under-scoped (#2652) — the three-clause
  `scheduler_vault_token_invalid` banner naming the token re-mint. The
  actionable backend detail is rendered verbatim, never flattened to
  "something went wrong".
- `GET/POST /ui/agents/principals/{name}/revoke` — revoke = the **Keycloak
  kill switch** (**tenant_admin**, and only a person: a session of an agent,
  service or runner login gets 403 `human_principal_required` on the modal
  and on the submit): disables the Keycloak client, which
  blocks all new token grants for the identity (tokens already minted stay
  valid until their `exp`). It is terminal — there is no un-revoke. Because
  a too-easy kill switch is a footgun (#1831 risk note), the confirm modal
  demands a **type-to-confirm of the principal name**: an inline Alpine
  `x-data` gate keeps the destructive submit `:disabled` until the typed
  value equals the name, and the handler **re-checks the typed value
  server-side** (a crafted POST cannot skip the confirm — a mismatch
  re-renders the modal with a 422 banner and makes no service call). 404
  on an absent / cross-tenant / already-revoked name; Keycloak
  unconfigured / API failures render the same 503 / 502 actionable banners
  as register.

RBAC + service-delegation + CSRF posture matches the agent-definition
surface. Reads need the `operator` role (`require_ui_operator`; a
`read_only` session gets `403 operator_required`), and
`resolve_role_probe` is a soft UX hint. Writes need `tenant_admin`
(`resolve_operator_or_403`), and the register POST also needs a person
(`resolve_human_admin_or_403`), all from `agents/operator.py`; the write handlers call `AgentPrincipalService`
**in-process** (the same path the REST routes + the `meho agent-principal`
CLI use); `POST` is CSRF-double-submit-gated by the chassis
`CSRFMiddleware`, with each modal render re-minting + re-setting the
`meho_csrf` cookie.

### Files

* `backend/src/meho_backplane/ui/routes/agents/principals_views.py` — the
  read render (`render_principals_index`) + the row projection +
  `validate_principal_name` + `fetch_principal_or_404`.
* `backend/src/meho_backplane/ui/routes/agents/principals_forms.py` — the
  register + revoke modal renders + submit handlers, with the 503 / 502 /
  422 / 409 inline error mapping and the server-side type-to-confirm check.
* `backend/src/meho_backplane/ui/routes/agents/routes.py` —
  `_register_principals_routes`, wired into `build_agents_router` before
  the `/ui/agents/{name}` read route.
* `backend/src/meho_backplane/ui/templates/agents/principals/index.html`,
  `_table.html`, `_register_modal.html`, `_revoke_modal.html` — the
  surface templates. The principals surface keeps `active_surface="agents"`
  (it is a sub-surface; the sidebar highlights Agents) and is reached via a
  "Principals" link on the agents list header.

## Agent grants surface (G10.8-T5 #1832)

Initiative [#1824](https://github.com/evoila/meho/issues/1824) (G10.8
Agents console). The console surface over the G11.2 agent permission-grant
layer (`api/v1/agent_grants.py`, `agents/grants.py`,
`agents/grant_schemas.py`). Task #1832 layers `/ui/agents/grants` onto the
agents console (`/ui/agents`, #1825) as a **tenant_admin-only** governance
surface: which principal may run which op pattern with which verdict.

### RBAC — the whole surface is tenant_admin, reads included

Unlike the agent-definitions surface (where an `operator` can read and only
writes are admin-gated), **every** grants route — list, detail, create,
elevate, revoke — is `tenant_admin`. A grant listing reveals the tenant's
least-privilege posture, so it is governance data, not operator data. This
mirrors the REST surface (`api/v1/agent_grants.py`), whose every route
carries `require_role(TenantRole.TENANT_ADMIN)`. The gate is
`resolve_grants_admin_or_403` (`ui/routes/agents/grants/operator.py`),
which reuses the shared operator lift the agents console ships
(`ui/routes/agents/operator.py::_lift_operator`) and wires it onto the read
paths too; a non-admin caller gets a 403 the page cannot bypass. The
agents list links to `/ui/agents/grants` only for admins (a non-admin would
403 the route).

### Routes

`meho_backplane.ui.routes.agents.grants` ships:

- `GET /ui/agents/grants` — the per-tenant grants table (or the HTMX
  `_rows.html` tbody fragment on a filter swap). Filters: `principal_sub`
  (exact match) + `include_expired` (off by default, so expired elevations
  are hidden). The verdict renders as a colour-coded badge whose colour AND
  label both derive from the same verdict string
  (`views.verdict_badge_class`): `auto-execute` = `badge-success`,
  `needs-approval` = `badge-warning`, `deny` = `badge-error` — so a `deny`
  grant can never read as an allow. The expiry column distinguishes a
  permanent grant from a time-bounded elevation that auto-expires at T.
- `GET /ui/agents/grants/{grant_id}` — the per-grant detail page (or HTMX
  body fragment). An absent / malformed / cross-tenant id renders 404
  (existence-leak avoidance, mirroring the REST 404 collapse).
- `GET/POST /ui/agents/grants/create` — create a permanent or time-bounded
  grant. The `POST` here and on `elevate` also needs a person: a session of
  an agent, service or runner login gets 403 `human_principal_required`. The `verdict` `<select>` defaults to the conservative `deny`. A
  Pydantic `ValidationError` or a service `GrantValidationError` (past /
  naive `expires_at`, bad `target_scope` UUID, duplicate grant) re-renders
  the modal inline with the matching field error + 422.
- `GET/POST /ui/agents/grants/elevate` — create a time-bounded elevation;
  `expires_at` is **required** (the `AgentElevationCreate` schema makes the
  field non-optional, so an omitted value surfaces as the inline
  `expires_at` field error).
- `GET/POST /ui/agents/grants/{grant_id}/revoke` — revoke a grant. Revoke
  is destructive (it drops the principal's explicit permission), so a
  native-`<dialog>` confirm gates the submit. 204 + `HX-Redirect` on
  success; 404 on an absent / cross-tenant id.

All writes go through the chassis CSRF double-submit (`CSRFMiddleware` gates
every non-safe method under `/ui/`; each modal re-mints + re-sets the
`meho_csrf` cookie and echoes the matching `X-CSRF-Token` header). The
writes call `AgentGrantService` in-process so the UI and REST surfaces share
one validation + persist code path.

The `principal_sub` field is free-text for now (the picker over registered
principals is T4 #1831; until it lands a free-text field is the accepted
shape — the same precedent #1825 set for `identity_ref`). The grant service
does not validate `principal_sub` against registered principals, so a grant
may be issued ahead of a principal's first login — the UI mirrors that
backend contract.

### Routing order

`build_agent_grants_router()` is mounted **before** `build_agents_router()`
in `build_router()` so the literal `/ui/agents/grants` wins the
first-match-wins lookup against the agents surface's `/ui/agents/{name}`
(which would otherwise bind `name="grants"`). Inside the grants router the
literal `create` / `elevate` routes register before the `{grant_id}` detail
route for the same reason.

### Files

* `backend/src/meho_backplane/ui/routes/agents/grants/routes.py` — thin
  FastAPI handlers + the load-bearing registration order.
* `.../grants/views.py` — read renders (table + detail), row projections,
  the verdict-badge colour mapping, and the `grant_id` parse-or-404.
* `.../grants/forms.py` — write renders (create / elevate / revoke modals)
  + submit handlers; maps `GrantValidationError` messages to the offending
  field for inline surfacing.
* `.../grants/operator.py` — the all-paths `tenant_admin` gate.
* `backend/src/meho_backplane/ui/templates/agents/grants/index.html`,
  `_rows.html`, `detail.html`, `_detail_body.html`,
  `_grant_form_fields.html`, `_create_modal.html`, `_elevate_modal.html`,
  `_revoke_modal.html` — the surface templates.

As with the agent-definitions surface above, the `/ui/*` routes
appear in the CLI OpenAPI snapshot (`cli/api/openapi.json`) — the
FastAPI app the snapshot is generated from mounts the UI router, so a new
`/ui/agents/grants*` path lands in the snapshot and the typed Go client.
`cd cli && make snapshot-openapi && make generate` regenerates both after a
route change.

## Runbooks surface (G10.6)

Initiative [#1381](https://github.com/evoila/meho/issues/1381) (G10.6
Runbooks UI). The console surface over the G12.2 runbook template layer —
the catalog, the opacity-floor-aware detail view, the `tenant_admin`
authoring editor, and the publish / deprecate lifecycle controls.
Landed across three tasks: T1 (#1382) the read surface, T2 (#1383) the
authoring editor, T3 (#1384) the lifecycle controls. The surface consumes
the REST runbook-template layer (`/api/v1/runbooks/templates/*`,
`backend/src/meho_backplane/api/v1/runbook_templates.py`) through the same
`RunbookTemplateService` the REST routes and the `meho runbook` CLI use —
no parallel data path. The runbooks stub registered in the T5 #866
chassis is retired by this surface the same way broadcast / topology /
memory / connectors retired theirs (the real router is mounted ahead of
the stubs aggregate, first-match-wins).

### Routes

| Method | Path | Auth | Purpose |
| ------ | ---- | ---- | ------- |
| `GET` | `/ui/runbooks` | `require_ui_operator` | Catalog page. Lists the latest version of each template slug for the operator's tenant (slug / version / title / status / target_kind / edited_at) as DaisyUI rows with status badges. `HX-Request: true` returns only the `runbooks/_list.html` fragment; a direct navigation returns the full page. |
| `GET` | `/ui/runbooks/list` | `require_ui_operator` | HTMX filter partial. Same projection as the catalog, parameterised by the `status` (`draft` / `published` / `deprecated`, a closed `Literal`) and `target_kind` query params the filter controls carry. An out-of-vocab `status` trips a clean 422 at the query boundary. Registered **before** `/ui/runbooks/{slug}` so the literal `list` segment is not swallowed as a slug. |
| `GET` | `/ui/runbooks/{slug}` | `require_ui_operator` | Template detail. Renders title / description / target_kind / status + the ordered steps (`manual` vs `operation_call`, op_id / params) and verify gates (`confirm` prompt vs `operation_call` op_id / params / expect). Step bodies are server-rendered Markdown via the shared KB renderer. Opacity-floor-gated (see below). `?version=<n>` pins a specific version. |
| `GET` | `/ui/runbooks/new` | `require_ui_admin_person` | (T2 #1383) Blank-draft editor page. |
| `POST` | `/ui/runbooks/new` | `require_ui_admin_person` | (T2 #1383) Create a draft from the editor form (mirrors REST `POST /api/v1/runbooks/templates`). Success → 204 + `HX-Redirect: /ui/runbooks/<slug>`; a duplicate slug / invalid body re-renders the editor inline (422) preserving entered data. |
| `POST` | `/ui/runbooks/preview` | `require_ui_admin_person` | (T2 #1383) HTMX Markdown live-preview partial for one step's `body` (max 64 KiB), rendered via the shared KB renderer. |
| `GET` | `/ui/runbooks/{slug}/edit` | `require_ui_admin_person` | (T2 #1383) Editor pre-loaded with the template's latest version. Missing / cross-tenant slug → 404. |
| `POST` | `/ui/runbooks/{slug}/edit` | `require_ui_admin_person` | (T2 #1383) Edit-in-place (draft) / fork-on-edit (published → new draft), mirroring REST `PATCH`. The detail page surfaces how many runs are still pinned to the source version (the fork leaves them bound) via `count_in_flight_runs`. |
| `POST` | `/ui/runbooks/{slug}/publish` | `require_ui_admin_person` | (T3 #1384) Promote `(slug, version)` draft → published (mirrors REST publish: 200 idempotent / 400 not-draft / 404). The body carries the integer `version` (the slug is the URL's job) so a stale catalog row acts on the version it was rendered against, not the latest. |
| `POST` | `/ui/runbooks/{slug}/deprecate` | `require_ui_admin_person` | (T3 #1384) Retire `(slug, version)` published → deprecated (200 idempotent / 400 not-published / 404). Same version-in-body posture as publish. |
| `POST` | `/ui/runbooks/{slug}/discard` | `require_ui_admin_person` | (#2241) Delete an unpublished `(slug, version)` **draft** outright (mirrors REST discard). Success has no fragment to re-render (the row is gone) → empty `204` + `HX-Redirect: /ui/runbooks` back to the catalog. A non-draft version → 400 `TemplateNotDraftError` rendered as the inline `lifecycle_error` alert (a published / deprecated version is retired via `deprecate`, never discarded); a missing version → 404. Draft close-out only — Deprecate stays hidden on drafts (deprecate-on-draft is engine-illegal). |
| `GET` | `/ui/runbooks/runs` | `require_ui_operator` | (G10.11-T1 #1884) Runs list — the "Runs" sub-tab. Role-scoped + **service-enforced**: an `OPERATOR` only ever sees their own runs (the service forces `assignee=caller_sub` even on a forged `?assignee=`); a `TENANT_ADMIN` sees every tenant run and may filter by `assignee`. `status` (`in_progress` / `completed` / `abandoned`, a closed `Literal`) + admin-only `assignee` filters. `HX-Request: true` returns only the `runbooks/_runs_list.html` fragment. Each row links to the run driver. |
| `GET` | `/ui/runbooks/runs/start` | `require_ui_operator` | (G10.11-T1 #1884) HTMX start-run modal fragment. Pre-populates a `<datalist>` of the tenant's published template slugs (free text still allowed). Registered **before** `/ui/runbooks/runs/{run_id}` so the literal `start` segment is not swallowed by the `{run_id}` param route. CSRF re-mint + cookie refresh on render. |
| `POST` | `/ui/runbooks/runs` | `require_ui_operator` | (G10.11-T1 #1884) Start handler. Operator floor (the service auto-assigns the caller). Success → 204 + `HX-Redirect: /ui/runbooks/runs/{run_id}` (drops the operator into the driver). The typed start errors (`DeprecatedTemplateError` / `TemplateNotFoundError` / `MissingParamsError`) map to an inline modal `alert-error` (HTTP 200 fragment, not 500); a non-object `params` JSON → 422. |
| `GET` | `/ui/runbooks/runs/{run_id}` | `require_ui_operator` | (G10.11-T2 #1893) Run **driver** page. Calls the opacity-safe `RunbookRunService.get_current_step` (the SAME single-step `CurrentStepResponse` projection `start_run` / `next_step` return — never `template.steps`) + `get_run_assignee`. Renders run coordinates + `position` ("step n of total") + the **single current** `StepBody` (Markdown body via the shared KB renderer). `RunNotFoundError` → 404 page. Only the run's assignee or a `tenant_admin` sees the run (the run list's scope); anyone else gets the same 404 page. **Advance** shown ONLY when `session.operator_sub == assigned_to`; **Reassign** shown ONLY for a `tenant_admin` (soft probe). |
| `POST` | `/ui/runbooks/runs/{run_id}/next` | `require_ui_operator` | (G10.11-T2 #1893) Advance one step. Calls `next_step`; re-renders the step fragment from the returned `CurrentStepResponse` (or the completed banner on `RunCompletedResponse`). The assignee gate is **service-enforced, fail-closed**: a non-assignee (INCLUDING a `TENANT_ADMIN`) gets `NotRunAssigneeError` → an inline "reassigned away from you" message at HTTP 200 (never a 500). A `confirm` answered with anything but `yes` → step `failed` → `PreviousStepFailedError` → a dead-end banner (Advance hidden, only Abort forward). |
| `POST` | `/ui/runbooks/runs/{run_id}/abort` | `require_ui_operator` | (G10.11-T2 #1893) Abort with a **required** non-empty reason (`AbortRunRequest.reason` is `min_length=1`, persisted to the abort audit row). Empty reason guarded client-side (HTMX `required`) AND handled server-side (a tampered empty reason → inline alert, not 500) so the audit guarantee holds. `caller_is_admin = probe.is_tenant_admin` (service allows `{assignee, tenant_admin}`). Success → the abandoned banner. |
| `POST` | `/ui/runbooks/runs/{run_id}/reassign` | `require_ui_admin_person` | (G10.11-T2 #1893) Transfer ownership. **`require_ui_admin_person` hard gate** (a machine login gets 403 `human_principal_required` first) — an `OPERATOR` gets 403 at the dependency, before the body / service runs (the service itself does no role check; the gate is the sole authority). After the flip, the prior assignee's open page shows "reassigned away from you" on their next Advance. |

`require_ui_admin_person` (in `ui/auth/middleware.py`) checks for a person
before the role: a console session of a service, agent or runner login gets
403 `human_principal_required`, a person below `tenant_admin` gets 403
`tenant_admin_required`. Tests: `tests/test_ui_runbook_authoring_needs_a_person.py`.

**Route ordering.** The literal `list` / `new` / `preview` / `publish` /
`deprecate` / `discard` / `runs` / `runs/start` segments are registered
**before** `/ui/runbooks/{slug}` in `build_runbooks_router()` so FastAPI's
first-match-wins routing does not bind them to the slug path parameter. The
run-surface ordering is load-bearing in two places: `register_runs_routes`
(T1) registers the literal `/ui/runbooks/runs/start` **before**
`register_driver_routes` (T2) registers the `/ui/runbooks/runs/{run_id}`
param route, so `start` is not bound as a `run_id`; and both run-surface
registrations precede the `/ui/runbooks/{slug}` catch-all so `runs` is not
bound as a `slug`. The factory's call order is therefore: editor →
lifecycle → runs (T1) → driver (T2) → `{slug}`. A grep-proof test
(`test_route_ordering_start_before_run_id_before_slug` in
`test_ui_runbook_driver_opacity.py`) asserts the index ordering by building
the router.

### Module layout

* `backend/src/meho_backplane/ui/routes/runbooks/__init__.py` — exports the `build_runbooks_router` factory the umbrella `build_router()` mounts.
* `backend/src/meho_backplane/ui/routes/runbooks/routes.py` — the read surface (T1). The catalog + filter-fragment + opacity-floor detail handlers, the `_resolve_role` / `_is_admin` role-lift helpers, and the factory itself (which calls `register_editor_routes` → `register_lifecycle_routes` → `register_runs_routes` → `register_driver_routes` before the `{slug}` catch-all).
* `backend/src/meho_backplane/ui/routes/runbooks/editor.py` — the authoring form (de)serialisation + service calls (T2): `build_editor_context`, `handle_editor_submit`, `template_to_form_steps`, the CSRF cookie helper.
* `backend/src/meho_backplane/ui/routes/runbooks/editor_routes.py` — thin FastAPI wiring for the T2 editor routes (`require_ui_admin`-gated). Split from `editor.py` so neither file crosses the code-quality size gate.
* `backend/src/meho_backplane/ui/routes/runbooks/lifecycle.py` — the T3 publish / deprecate handlers and the draft discard handler + route wiring (`require_ui_admin`-gated). Maps the typed service errors (`TemplateNotDraftError` / `TemplateNotPublishedError`) to inline DaisyUI alerts, a missing version to 404, and a tampered `version` field to 422.
* `backend/src/meho_backplane/ui/routes/runbooks/runs.py` — the run-surface list + start modal + start handler (G10.11-T1 #1884), `register_runs_routes`. A pure UI/BFF build over `RunbookRunService` (`list_runs` / `start_run`); operator-floor reads with the visibility split service-enforced.
* `backend/src/meho_backplane/ui/routes/runbooks/driver.py` — the run-driver route wiring + action orchestration (G10.11-T2 #1893), `register_driver_routes`. Maps each service / engine outcome to an operator-facing fragment (`NotRunAssigneeError` → "reassigned away" inline; `PreviousStepFailedError` → dead-end banner; terminal / verify `ValueError`s → inline alert). The reassign route declares the `require_ui_admin` hard gate.
* `backend/src/meho_backplane/ui/routes/runbooks/driver_render.py` — the T2 driver's Jinja render primitives (`StepView`, `step_view`, `render_driver_page`, `render_not_found`, `render_step_fragment`) + the CSRF mint/cookie-refresh. Split from `driver.py` so neither file crosses the code-quality size gate. **Opacity**: every render surfaces only the one current step — there is no `template.steps` loop here.
* `backend/src/meho_backplane/ui/templates/runbooks/` — `index.html` (catalog page), `_list.html` (filter fragment), `detail.html` + `_detail_actions.html` (detail page + lifecycle action row), `editor.html` + `_step_fields.html` + `_editor_preview.html` (authoring editor), `_row_alert.html` (catalog row-action alert slot), `runs.html` + `_runs_list.html` + `_start_modal.html` + `_tabs.html` (T1 runs list + start modal + Templates/Runs sub-tab nav), `run_driver.html` + `_run_step.html` + `run_not_found.html` (T2 driver page + single-current-step fragment + 404 page).

### RBAC gating (`require_ui_operator` vs `require_ui_admin`)

The read routes and the run routes gate on `require_ui_operator`: the
`operator` and `tenant_admin` roles pass. A `read_only` session gets
`403 operator_required` on a read route and `403 insufficient_role` with
the plain sentence on a run route (start, next, abort). This matches the
REST runbook routes.
The write routes (author / edit / preview / publish / deprecate) chain
`require_ui_admin`, which loads the session with `load_fresh_session`,
checks the access token with `verify_access_token_with_refresh`, and raises HTTP 403
(`detail="tenant_admin_required"`) for `operator` / `read_only`. The
server is the single source of truth for the authoring privilege: the
client-side controls are hidden for non-admins optimistically, but a
forged POST still hits the 403 at the dependency before the handler body
runs. A forged POST missing the double-submit CSRF token is blocked
earlier still, by `CSRFMiddleware` (403 at the CSRF gate).

The detail render needs the admin-vs-operator distinction the opacity
floor turns on, even though its route only requires the `operator` role. It
resolves it via `_resolve_role` — the same access-token re-verification
`require_ui_admin` performs, but **fails soft**: any hiccup (the session
row vanished mid-request, JWKS transiently unreachable, a token/session
identity mismatch) returns `None`, and the caller treats the request as a
plain operator. The restricted-detail render is the safe default; an
unavailable role lift never 5xx-es the read surface. A dead session
(`session_expired`) and a changed or removed tenant are not softened:
they are raised again, so the browser logs in again. This mirrors
`connectors.operator.resolve_role_probe`.

### Opacity floor (restricted detail, not a raw 403)

The G12.3-T4 (#1309) carve-out the REST `show` route enforces is mirrored
on the console. A `tenant_admin` always sees the full steps. An
`operator` sees the full steps only when they have a `completed` or
`abandoned` run against the resolved `(slug, version)` — the
`RunbookRunService.can_show_template_post_completion` predicate. An
operator with no such run (or only an in-flight run) is **not** shown a
raw 403: the detail view renders the catalog-level summary (title /
description / target_kind / status / step count) plus a clear "step
details are restricted until you complete a run of this template" notice,
withholding the step internals. This matches the REST surface's
`403 detail="opacity_floor"` posture while keeping the console a navigable
page rather than an error.

A missing / cross-tenant slug collapses to that same restricted page for
an operator (anti-enumeration — existence never leaks via a status-code
differential), and to a 404 for an admin. The restricted placeholder
carries only the slug the operator typed and epoch-sentinel timestamps —
no real template metadata leaks.

### Editor step-body preview (dynamic HTMX processing)

Each step in the authoring editor (`editor.html` + `_step_fields.html`) is
rendered inside an Alpine `<template x-for="(step, idx) in steps">` loop, and
every step's Body textarea carries a debounced
`hx-post="/ui/runbooks/preview"` that swaps the sibling
`.runbook-step-preview` pane. htmx only binds `hx-*` attributes on DOM it
renders itself; a step cloned by Alpine's `x-for` (a `+ Add step` click, or
any step beyond the first on an edit) is inserted outside the htmx request
cycle, so its preview trigger never binds until the node is handed to
`htmx.process`. The `{% block scripts %}` init therefore runs a `rescan()`
(CodeMirror mount **plus** `htmx.process` on the form root) on first render,
on every `htmx:afterSettle`, and after each add/remove/reorder click.
Processing the form root is idempotent — htmx skips nodes it has already
initialised — so re-running it never double-binds the existing steps' preview
POSTs. Without this every step after the first was inert (#2174; the first
step worked only because it was present at htmx's initial page scan).

`hx-disabled-elt` is an **inherited** htmx attribute, so the form's
`x-bind:hx-disabled-elt="… ? 'find button[type=submit]' : null"` (which
disables the submit button while client-side validation fails) would leak into
each descendant preview POST — the textarea would resolve `find
button[type=submit]` against itself, match nothing, and log
`The selector "find button[type=submit]" on hx-disabled-elt returned no
matches!` once per preview POST. The form carries
`hx-disinherit="hx-disabled-elt"` to keep the value on its own submit while
stopping the leak into the per-step triggers.

### Lifecycle fragment + HTMX wiring

Each publish / deprecate action posts via HTMX. On the **detail** page it
targets `#runbook-lifecycle` and swaps the re-rendered
`runbooks/_detail_actions.html` fragment — which carries the action row
valid for the new state, an `hx-swap-oob` copy of the status badge (so the
header badge flips without a full-page reload), and an inline alert region
(a typed 400 renders as `alert-error`; an idempotent re-action just
refreshes the badge). On the **catalog** row the action targets a per-row
`#runbook-row-alert-…` slot and gets the minimal `_row_alert.html`
fragment instead (the detail-shaped action row + OOB badge would be
nonsense swapped into a list row); the handler branches on the
`HX-Target` header. The CSRF cookie is re-minted + refreshed on every
fragment render so the next action carries a token whose cookie still
matches — a missing refresh would 403 the second interaction at the
double-submit check.

### Cross-tenant isolation

Every handler derives tenant identity from `UISessionContext`; no query
parameter or form field overrides it. The `RunbookTemplateService` tenant
filter makes another tenant's row invisible, so a cross-tenant slug probe
surfaces as the restricted state (operator) or a 404 (admin / lifecycle /
editor) — the same anti-enumeration posture the `/api/v1/runbooks/templates`
surface uses.

### Tests

* `backend/tests/test_ui_runbooks_list.py` — the T1 read surface: auth boundary, catalog render + status badges, empty state, HTMX fragment branch, `status` / `target_kind` filters, the 422 on an out-of-vocab status, admin full-step detail (both step + verify kinds, Markdown-rendered), the opacity-floor branches (no run / in-progress run → restricted; completed run → full steps; missing slug → restricted for operator, 404 for admin), cross-tenant isolation, dashboard tile + sidebar link.
* `backend/tests/test_ui_runbooks_editor.py` — the T2 authoring editor: admin renders (new / edit), operator 403, draft create round-trip (both step + verify kinds), server-side validation re-renders (duplicate slug, bad step id, disallowed substitution) preserving entered data, fork-on-edit from published, in-place edit of a draft, the Markdown live-preview (admin-only).
* `backend/tests/test_ui_runbooks_lifecycle.py` — the T3 lifecycle controls: admin publish / deprecate flips status + swaps the OOB badge, operator forged POST → 403, missing-CSRF → 403, the typed-400 inline alerts (publishing a non-draft, deprecating a non-published version), idempotent re-actions, the catalog-row vs detail-page fragment branch, version-in-body targeting.
* `backend/tests/test_ui_runbooks_acceptance.py` — the **cross-cutting** end-to-end acceptance (T4 #1385): one test exercises the surface as a whole against a single app instance — operator browse (catalog + filters) → operator opacity-floor restricted-detail (not a raw 403) → `tenant_admin` author (draft) → publish → deprecate round-trip with status transitions read back through the read surface → operator blocked (403) from author / publish / deprecate → sidebar link + dashboard tile render. A companion test pins the post-completion operator crossing the floor (completed run → full steps).
* `backend/tests/test_ui_connectors_import.py` — `build_plan` mapping / classification unit tests (extras spill, explicit-extras merge, fingerprint drop, sparse UPDATE) + behavioural tests: auth / RBAC (403 operator, 403 missing CSRF), preview (paste + upload + parse error + missing-field error + schema-invalid-value inline error), confirm (in-process create + update, sparse PATCH preserves omitted columns, malformed-YAML no-write, schema-invalid entry 422 + zero writes), cross-tenant isolation (import lands in caller tenant only; same-name in another tenant does not flip CREATE→UPDATE).

## Retrieval diagnostics surface (G10.14-T1 #1888)

`meho_backplane.ui.routes.retrieval` ships the **anchor** surface for the
retrieval diagnostics & quality console at `/ui/retrieval` (Initiative #1840).
It is the operator-console face of the in-process hybrid retriever
(`meho_backplane.retrieval.retriever.retrieve`) the `POST /api/v1/retrieve`
route fronts: diagnosing "is retrieval returning what I expect?" previously
meant a Python REPL inside the cluster or a `curl` against the REST endpoint.

The page has two client-side tabs: **Diagnostics** (the default) and
**Usage Analytics**. Each tab posts to its own HTMX fragment route.
Retrieval quality is checked in CI (`scripts/ci/run_eval_gate.py`), not
on this page.

### Routes

* `GET /ui/retrieval` — the page. Renders the tabbed shell (a client-side
  Alpine `x-data="{ tab: 'diagnostics' }"` toggle; the Diagnostics tab is the
  default-active panel) with the Diagnostics query form (a `query` textarea, optional
  `source` / `kind` text inputs, a `limit` selector over `(5, 10, 20, 50)`) and
  an empty `#retrieval-diagnostics-results` region. Mints a CSRF token + sets
  the `meho_csrf` cookie, passes `active_surface="retrieval"` for the sidebar
  highlight.
* `POST /ui/retrieval/diagnostics` — the HTMX fragment. Reconstructs the
  session operator, binds the privacy `audit_*` contextvars, runs the in-process
  `retrieve` service, and swaps `retrieval/_diagnostics_results.html` (one card
  per hit) into `#retrieval-diagnostics-results`. An empty hit list renders a
  "no matches" state.
* `POST /ui/retrieval/usage` — runs `retrieval.usage.compute_usage` for the
  own tenant over a `since` window and swaps `retrieval/_usage_results.html`.
  A bad `since` renders an inline 400 card.

### Mirroring the docs-corpus console

The surface is a near-line-for-line mirror of `ui/routes/corpus/routes.py` (the
convention authority): the `_resolve_operator` seam (`load_fresh_session` +
`verify_access_token_with_refresh`) reconstructs the full `Operator` from the
BFF session (the `UISessionContext` carries only `operator_sub` / `tenant_id`,
not the `sub` the per-principal predicate needs); the `_set_csrf_cookie` +
`_resolve_fragment_csrf` pair implements the same reuse-live-token
double-submit pattern (the fragment swaps only the results region and leaves the
form in place, so it reuses the live cookie token rather than rotating a fresh
one out from under the un-swapped form — the #1754 desync class); the
`build_retrieval_router()` factory + module-level `Depends(require_ui_operator)`
closure follow the chassis convention. Like corpus, it routes **through the
in-process service**, not a self-HTTP call, keeping the audit binding in-process
and avoiding a network hop — there is no new `/api/v1` endpoint.

### Per-signal RRF breakdown (the load-bearing render)

Each `RetrievalHit` carries the full per-signal breakdown the substrate already
computes: `fused_score` (the RRF score the hits are sorted by), `bm25_score` /
`cosine_score` (`float | None`), and `bm25_rank` / `cosine_rank`
(`int | None`). A `None` rank means the document was **absent** from that
signal's top-`CANDIDATE_LIMIT` (50) candidate list. The diagnostics fragment
renders each hit's breakdown as a 2-row table (BM25 + Cosine); a `None` rank
renders the explicit `absent from this signal's top-50` marker, **not** a blank
cell, so an operator can tell "scored 0 in that signal" apart from "never
appeared in that signal". `query_duration_ms` is shown in the result heading.

### Audit / privacy binding (load-bearing)

The handler reproduces the `POST /api/v1/retrieve` audit binding before calling
`retrieve`: it binds `audit_query_hash` (the SHA-256 hex digest of the raw query
via the same `_compute_query_hash` encoding contract — **never** the raw query),
`audit_source`, `audit_kind` up-front and `audit_hit_count` after, so the
in-process `audit_log` row carries the privacy-preserving query trace even on a
mid-retrieval exception. The raw query and filter values are deliberately
ephemeral.

### Tenant scoping + RBAC

`operator` role minimum (the whole surface sits behind `require_ui_operator`,
**not** `require_ui_admin`, matching the OPERATOR floor the REST route carries;
a `read_only` session gets `403 operator_required`).
Both tabs are **own-tenant only**: tenant identity is derived from the
reconstructed operator's `tenant_id` and the per-principal isolation predicate
is bound from `operator.sub` (`principal_sub=`) — there is no `tenant_filter`. When Memory rows can be candidates (Source
is `memory` or empty) the handler also passes the Memory eligibility built by
`MemoryRbacResolver.eligibility()` (#3741), so the candidate SQL drops
memories the operator may not see, and expired ones, before ranking — the
same contract as `POST /api/v1/retrieve`. Other sources pass `None`. The
surface is read-only, so no confirm gates.

### Route ordering (two levels, both load-bearing)

* `build_router()` includes `build_retrieval_router()` alongside the other
  surface routers and **before** `build_stubs_router()`. The stubs router has
  no routes today (`_SURFACE_STUBS` is empty), but the order is kept so a
  future stub cannot shadow a real route.
* Inside `build_retrieval_router`, the literal `POST /ui/retrieval/diagnostics`
  is registered ahead of any `{param}` route (a NOTE comment pins the invariant
  mirroring `corpus/routes.py`). The Usage tab posts to its own literal
  route (`/usage`). No `{param}`
  route exists today, but the ordering is pinned for when one lands.

### Tests

* `backend/tests/test_ui_retrieval.py` — auth boundary (unauthenticated GET →
  login redirect, POST → 302/403), page render (Diagnostics tab active + empty
  results region + sidebar link + CSRF cookie/token), the per-signal breakdown
  (fused score + both signals' score/rank, and the explicit absent marker for a
  `None` rank), the no-matches state, the operator/tenant/filter forwarding
  (own-tenant `principal_sub`), the audit binding (query hash bound, raw query
  absent from every bound payload), CSRF (403 on missing header, live-cookie
  reuse without rotation, 401 propagation on a dead session), and the route
  ordering (retrieval include before stubs; literal diagnostics before any param
  route) + dashboard tile, plus the Usage tab and a check that only the
  Diagnostics and Usage tabs render.
  `tests/test_ui_operator_read_floor.py` checks the `read_only` 403.

### Honesty-gap badge contrast (#2460)

The Usage fragment renders the counted `/mcp` search-surface
labels (`mcp:search_knowledge` / `_memory` / `_operations`) as
`badge badge-ghost badge-outline` spans **inside** the `.alert.alert-info`
honesty-gap banner. In the DaisyUI 5 bundle `.badge-outline` and `.badge-ghost`
are mutually-exclusive style variants emitted in the same cascade layer:
`.badge-outline { color: var(--badge-color) }` wins by emission order, and with
no `badge-<color>` modifier `--badge-color` is unset, so `color` falls back to
inheritance. On a plain card that inherits `base-content` (readable), but inside
a coloured alert it inherits the alert's `*-content` token — near-black on
badge-ghost's `base-200` surface — so the badges vanished. `styles.css` carries an
unlayered `.alert .badge-ghost.badge-outline` rule (in the "Chrome + component
voice" block) that beats the layered DaisyUI declarations regardless of emission
order, pinning `base-content` on `base-200` so the labels read;
it is scoped to `.alert` so the ~15 on-card usages keep their inherited colour.

## Vault console — confirm-gated writes (G10.18-T2 #1957)

The mutating verbs over the T1 (#1956) read-only KV browser:
confirm-gated `vault.kv.put` (CAS-aware), `vault.kv.delete` (soft-delete
specific versions), and `secret.move` (references-not-values). These are the
highest-blast-radius actions the Vault console gains — every one is
`requires_approval=True`, so the gate is unmissable and the result render
surfaces the approval handoff rather than a silent success. BFF + template
assembly over the existing dispatcher; no new backend route, op, or
meta-tool.

### Module placement (separate from T1)

The write routes live in `ui/routes/vault/writes.py`
(`build_vault_writes_router`), a **separate module** from T1's
read-only GET browser. The browser is in two modules:
`ui/routes/vault/routes.py` (`build_vault_router`: the page, `list` and
`versions`) and `ui/routes/vault/value_read.py`
(`build_vault_value_read_router`: the value read, `GET /ui/vault/read`).
So the read / write surfaces — and the parallel T3 status view
(#1958) — evolve without serial-merge collisions on one shared file. The
write module **reuses** T1's `_resolve_operator` / `_vault_connector_id` /
`_default_path` (imported from `routes.py`) rather than re-deriving them, so
the load-bearing connector-id-shape invariant lives in one place. Both
routers are included ahead of the stubs aggregate in
`ui.routes.build_router` (`build_vault_router()` then
`build_vault_writes_router()`).

### Routes

* `GET /ui/vault/{put,delete,move}/confirm` — the unmissable
  destructive-confirm modal fragments, modelled on the operations Run modal
  (`operations/_run_modal.html`). Each renders a prominent `safety_level` /
  `requires_approval` banner (`put` = `caution`, `delete` / `move` =
  `dangerous`; all three `requires_approval`), the op-specific inputs, and a
  confirm button carrying its **own** `hx-headers` CSRF echo (HTMX does not
  inherit `hx-headers` to children). The GET mints a fresh CSRF token and
  re-sets the `meho_csrf` cookie (`set_csrf_cookie`) so the double-submit
  pair lines up after the HTMX swap rotated it (the #1693 / #1754
  cookie-desync class). The confirm button carries `hx-disabled-elt` so a
  high-impact write cannot be double-fired. Each form also has
  `method="post"` and an `action` of its POST route, so a plain submit
  without htmx sends the fields in the request body, never in the URL.
  Templates: `vault/_confirm_{put,delete,move}.html`.
* `POST /ui/vault/put` — dispatch `vault.kv.put` (`connector_id="vault-1.x"`,
  target + `{mount, path, data, cas?}`). The `cas` Check-And-Set guard rides
  in `params` **only when the operator set the field** (mirrors the CLI's
  `Changed("cas")` rule: a blank field is "flag absent" → write
  unconditionally, an explicit `cas=0` → write only if absent). The `data`
  JSON is parsed server-side; malformed input is an inline 400 form error,
  not a 422.
* `POST /ui/vault/delete` — dispatch `vault.kv.delete` with the
  comma-separated `versions` parsed into a non-empty list of positive ints.
* Put and delete run the handlers' write-scope check
  (`enforce_tenant_scope(..., read_only=False)`, a blank mount counts as
  `secret`) before they dispatch. A path outside `secret/tenants/{tenant_id}/`
  shows the "Outside your tenant scope" message at once (HTTP 200, the same
  `VaultTenantScopeError` envelope shape) and makes no approval request. The
  handlers keep their own check.
* `POST /ui/vault/move` — dispatch `secret.move` against the **separate**
  `secret-broker-1.x` connector with the schema's `from` / `to` references
  (+ optional `reason`). **Value-free**: no value input exists, no value
  reaches the dispatched params, and the render surfaces only the
  `{status, value_fingerprint, length}` confirmation — the no-`--value` invariant
  the CLI keeps.
* Each write that the page refuses for the tenant folder rule (put, delete,
  or a move with either reference outside the folder) still leaves a trace
  (`ui/routes/vault/scope_refusal.py`): one `denied` audit row
  (`event_class=policy_decision`, `path` = the op id, `status_code` 403,
  `payload.error.exception_class = "VaultTenantScopeError"`) and one
  `ui_vault_write_scope_refused` log line. Both name the login, the tenant,
  the operation and the time. Neither holds a path, a reference, the reason
  text or a secret value: the row's `params_hash` is the hash of empty
  params. The audit row is the record, like every other refused call; the
  log line carries the row id. The row is written also when the operation
  is turned off for the tenant, or when the tenant's own connector rows do
  not hold it: the row then names the operation from the tenant's own row or
  the built-in row, never from another tenant's row. When no row of the
  operation exists for the tenant, when the lookup of the operation fails,
  or when the audit insert fails, there is no row: the page still shows the
  scope message and the log line still runs, with `audit_id` empty. The write
  is refused in every case.

### Two connector ids (load-bearing)

`vault.kv.put` / `vault.kv.delete` dispatch `vault-1.x`; `secret.move`
dispatches `secret-broker-1.x` — a **different** connector. Both
`<impl_id>-<version>` ids are sourced from `list_ingested_connectors`
(`state == "ingested"`, filtering `product == "vault"` vs
`product == "secret"`) so a re-version flows through without a literal edit;
the bare slugs `vault` / `secret` are never emitted (they 404 through
`parse_connector_id`). `secret-broker` is a typed-op-only synthetic
connector (no `register_connector_v2`), so the dispatcher resolves it from
the registered `secret.move` op alone; the listing reports it ingested off
its DB-backed `operation_group` / `endpoint_descriptor` rows.

### CSRF (writes are gated; T1 reads are not)

T1's four GET reads are CSRF-free (the middleware only guards
state-changing methods). The write POSTs are gated by the `ui/csrf.py`
double-submit middleware, which verifies the `X-CSRF-Token` header (or
`csrf_token` form field) against the `meho_csrf` cookie HMAC **before** the
route runs — so a POST without the token is a 403 the route never sees. The
confirm GET mints + re-sets the cookie so the swapped-in confirm button's
`hx-headers` echo matches.

### awaiting_approval (the silent-success trap)

`call_operation` always returns a structured `OperationResult` envelope;
errors land inside it, not as HTTP 4xx. Because every write op is
`requires_approval=True`, a human OPERATOR running one is routed to the
approval queue (G11.7-T1 #1401), so the **common** return is
`status="awaiting_approval"` with `extras["approval_request_id"]`. The
shared result fragment (`vault/_write_result.html`) surfaces it as a banner
+ a deep-link into `/ui/approvals/{approval_request_id}` (the surface #1778
shipped, `hx-get` into `#meho-approvals-modal-container`), so the operator
never thinks the write silently no-op'd. The fragment's other branches:
the value-free `secret.move` `ok` render (status / value_fingerprint / length
only); the put / delete `ok` render (a plain success, no secret value); the
`error` / `denied` render via the shared `vault/_envelope_error.html` macro
(which carries the `VaultTenantScopeError` "outside your tenant scope"
friendly message — surfaced when an approved write re-dispatches against an
out-of-scope path — and the generic `extras.error_code`); and the inline
400 form-error / no-connector-hint branches.

### RBAC (operator tier; the gate is policy, not role)

The write verbs are OPERATOR-tier (like the operations Run surface) — there
is **no** `tenant_admin` hard-403 on the write POST. The confirm modals sit
on the same `require_ui_operator` floor as the POSTs and every other Vault
console page, so a `read_only` person never reaches a Vault form. Safety is enforced by
the confirm modal + the dispatcher's `policy_gate` → approval queue, not by
`TenantRole`; a role gate here would contradict the backend gate and the
operations console. Tenant scoping derives from `operator.tenant_id` only
(the session), never a form field. The tenant-scope guard
(`connectors/vault/tenant_scope.py`, default-on since v0.15.0 #1725) runs
**inside the connector handler**, so it trips on the executed (post-approval
re-dispatch) path, not on the initial parked dispatch.

### Redaction (top-sensitivity surface)

No secret value reaches a server log, audit row, telemetry frame, or
request-preview body. `vault.kv.put`'s `data` object is operator-supplied
secret material; the BFF logs only op-id / connector-id / status /
approval-id (`ui_vault_write_dispatch`), never the `params` or the envelope
`result`. `secret.move` is value-free by the connector's own contract; the
UI keeps that invariant by never offering a value field (a smuggled `value`
form field is dropped — the dispatched params carry only `from` / `to` /
`reason`).

### Entry points + route ordering

The T1 `vault/index.html` gains an additive "Write" action bar (Write /
Delete / Move buttons that `hx-get` the confirm modals into a stable
`#vault-write-modal-container`; the shared `app/modal-dialogs.js` controller
auto-opens the swapped-in `<dialog class="modal">` via `showModal()`). Put /
Delete carry the browser's current mount/path/target via `hx-include` so the
confirm modal prefills them; Move takes references (a separate connector), so
no path inputs. The literal `put` / `delete` / `move` (+ `…/confirm`)
segments register before any `{param}` route on the shared `/ui/vault`
router (first-match-wins); they are POST / distinct-literal routes, so they
cannot collide with T1's GET slug routes regardless, but the ordering
discipline is pinned.

### Tests

* `backend/tests/test_ui_vault_writes.py` — the confirm modals' safety
  banners + CSRF re-mint + value-free move form (no value/secret/data input);
  the `awaiting_approval` render (banner + `/ui/approvals` deep-link) end-to-
  end through the real policy gate for put + move; the CSRF gate (403 without
  the token, 200 with it); route ordering (`put/confirm` → confirm handler);
  the CAS rule (carried only when set, blank ≠ `cas=0`); the `secret.move`
  value-free contract (dispatches `secret-broker-1.x` with refs only, a
  smuggled `value` field dropped, render carries only status/value_fingerprint/
  length); RBAC (a plain operator runs all three writes, no `tenant_admin`
  403); the `VaultTenantScopeError` friendly-message render branch; inline
  400 form errors for malformed `data` / empty `versions` / missing
  `from`/`to`; and the session gate.

## Permission grants (`/ui/grants`)

`/ui/grants` is the unified grant inventory. An `operator` can inspect only
service-principal grants, matching that plane's operator-read REST authority.
A `tenant_admin` additionally sees agent grants and receives the issue and
revoke controls for both planes. The BFF repeats that tenant-admin check on
every write route; hiding the controls is only a usability affordance. Create,
renew and revoke also need a person (`_human_admin`): a session of an agent,
service or runner login gets 403 `human_principal_required`. Agent
grant rows keep the existing agent-principal name resolution. Service grants
have no service-principal registry, so their stored subject is shown directly;
concrete target UUIDs resolve through the tenant-scoped target resolver and
unresolved or selector scopes remain explicit. All writes are CSRF-gated and
call the existing grant services in-process, preserving their validation,
tenant isolation, and audit behavior. When the server refuses the "Issue
grant" form, it answers 422 and draws the form again with the typed values.
Each refused field shows its message next to the field. The schema names
`op_id` and `op_pattern` show at the form's `op` field. An error that belongs
to no single field (for example a target UUID together with a selector)
shows at the top of
the form. An error key with no place on the form also goes to the top, so a
refused form is never silent. The agent grant service puts the field name in
its message (for example a wrong target scope), so that message shows next to
its field, the same way as on the agent-grants page. The service table reads only
`service_principal_grant`; the delete grants of an older release stay in their own table
(`sandbox_delete_grant`), which no page reads. Principal, expiry, and service-revoked
history filters remain explicit; each table paginates independently so moving
through service history never changes the agent cursor. The agent section
opens the established human-only elevation modal, including its required
time-bounded expiry. Service principals have no registry or stored display
name, so their stored JWT subject intentionally remains the fail-open label.

## Blocked people (`/ui/blocked-people`)

`meho_backplane.ui.routes.principal_blocks` ships the console page of the
admin block list (`docs/codebase/principal-block.md`):

- `GET /ui/blocked-people` -- the blocks the admin may see, and the
  block form.
- `POST /ui/blocked-people` -- block a login (`sub`, `reason`). Done:
  303 back to the page. Refused: 422, the page again with the typed
  values and the message next to its field. The database answers the
  write with an error: the answer below for a list that cannot be read,
  and no block is written.
- `POST /ui/blocked-people/unblock` -- unblock a login (`sub`). Without
  `confirm=yes`: 200, the confirm page with the login, its blocks and
  the scope (all tenants for a platform admin). The confirm form carries
  the set of blocks the page showed (`shown`). With `confirm=yes`, MEHO
  removes only those blocks: 303 back to the page. When the blocks of the
  login changed in between (a block was added, removed or set again),
  MEHO removes nothing and answers 200 with the confirm page again, the
  new blocks and a note, so the admin confirms again. The audit row
  `principal.unblock` names only the removed blocks. The admin's own
  login: 403 `own_login`. The console never removes a block on the
  admin's own login. A platform admin removes a block on their own login
  with `meho principal unblock <sub> --reason <text>`, run in the tenant
  of that block, with a fresh sign-in. It removes only the block of that
  tenant. A block in every tenant stays until another platform admin
  removes it. A tenant admin cannot remove a block on their own login.
  Another tenant admin of that tenant removes a block of that tenant, and
  a platform admin removes every block of another login, on the Blocked
  people page or with `meho principal unblock`, whatever their role
  group in the current tenant is. Only a platform admin removes a block in
  every tenant.
  No block to remove: 404. The blocks cannot be read: the answer below.

A 403 can also come as plain text from the session check that runs
before the page (the admin's own login is blocked). The OpenAPI entry of
the unblock form names both formats. When the block list cannot be read,
a page that the browser opens shows the console's error page, with the
status 500, and any other request gets 503 JSON. No block is stored or
removed.

Every form is a plain `POST` form with the CSRF token and the page's
tenant (`meho_tenant`) in hidden fields, so it works without JavaScript.
A form from a page of another tenant answers 409.

The three routes need a person with `tenant_admin`
(`resolve_human_admin_or_403`, with the session of the session cookie
only). They call `list_blocked`,
`block_principal` and `unblock_principal`, the same functions as the REST
routes, so a tenant admin works in their own tenant, a platform admin in
every tenant, and nobody blocks their own login. The page adds no MCP tool.
