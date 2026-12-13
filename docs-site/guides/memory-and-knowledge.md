# Memory and knowledge

MEHO gives an operator (and their agents) two places to write things
down so they survive the session: **memory** for shorter-lived, scoped
state — an operator preference, a tenant convention, a target-specific
gotcha — and the **knowledge base** (kb) for durable, generalizable team
knowledge: vendor API patterns, known-good runbooks, post-incident
learnings. Both are searched the same way (hybrid lexical + semantic
retrieval), and both exist as MCP tools for agents and CLI verbs for
operators over one backplane.

This guide covers what goes where, the memory scope and TTL model, and
the search-before-you-write discipline that keeps both corpora from
fragmenting.

!!! note "Prerequisites, roles, and maturity"

    - A running backplane and a connected client
      ([Connect clients](../clients/index.md)).
    - Personal writes need the **operator** role. On MCP, reading
      needs **operator** too. On REST and the CLI, a `read_only` login
      can read memory.
    - Writing memory in the `tenant` scope needs **tenant_admin**.
    - `meho kb add` and `POST /api/v1/kb` need **tenant_admin**. Over
      MCP, `add_to_knowledge` is open to an **operator**, who can add
      kb entries and change only the ones they created.
    - Memory and knowledge are **GA** — the 1.0 stability promise
      applies (see the
      [feature-maturity index](../reference/maturity.md#ga-features)).

## Which store?

| | **Memory** (G5) | **Knowledge / kb** (G4) |
|---|---|---|
| For | operator/tenant/target-scoped state | durable, generalizable team knowledge |
| Lifetime | can carry a TTL (expires) | durable until deleted |
| Scoped | five scopes, from personal to tenant-wide | tenant-wide |
| Write | `add_to_memory` / `meho remember` | `add_to_knowledge` / `meho kb add` |
| Search | `search_memory` / `meho recall --query` | `search_knowledge` / `meho kb search` |

The rule of thumb the tools themselves enforce: *"is this a shorter-lived
preference/convention/gotcha, or durable team knowledge?"* A session
note about *your* tenant preference is memory; a distilled "here's how
vCenter's session auth actually works" is knowledge.

!!! note "The kb has two names"

    Every non-MCP surface calls the knowledge base **`kb`** — the CLI
    verb is `meho kb`, the REST route is `/api/v1/kb`, the console is
    `/ui/kb`. Only the two agent tools are named `search_knowledge` /
    `add_to_knowledge`. There is no `/api/v1/knowledge` route.

## Memory: scopes

Every memory entry has a **scope** that decides who can see it. Pick the
narrowest scope that captures intent:

| Scope | Visible to | Needs |
|---|---|---|
| `user` | you, across every tenant | — |
| `user-tenant` | you, within this tenant (the CLI default) | — |
| `user-target` | you, for one target | `target_name` |
| `tenant` | everyone in the tenant | **tenant_admin** to write |
| `target` | everyone in the tenant (tied to one target) | `target_name` |

Write one with the CLI:

```bash
meho remember "prod-vc-1's DRS is manual — do not enable automation" \
  --scope target --target prod-vc-1 --tag ops
```

Or from an agent:

```json
// add_to_memory
{"body": "prod-vc-1's DRS is manual — do not enable automation",
 "scope": "target", "target_name": "prod-vc-1", "tags": ["ops"]}
```

The write returns the full entry so you can confirm it landed:

```json
{"id": "…", "slug": "prod-vc-1-drs-manual", "scope": "target",
 "body": "prod-vc-1's DRS is manual — do not enable automation",
 "metadata": {"tags": ["ops"]}, "expires_at": null, "created_at": "…"}
```

## Memory: TTL

Memory can **expire** — the difference from the durable kb. On MCP,
`ttl` is an ISO-8601 duration (`P7D` = 7 days, `PT1H` = 1 hour). On the
CLI, `--ttl` takes a short form such as `30m`, `24h` or `7d`:

- A `user`-scope write with **no** `ttl` picks up the backend default
  (7 days, `MEMORY_USER_DEFAULT_TTL_DAYS`) — a personal note self-cleans.
- Pass `--persist` (CLI) / `ttl: null` (MCP) to keep it forever.
- `tenant`- and `target`-scope writes default to **no expiry** — shared
  conventions are meant to last.

```bash
meho remember "debugging the flaky RKE2 upgrade" --scope user --ttl 2h
meho remember "team convention: always --dry-run first" --scope tenant --persist
```

## Search either store

Retrieval fuses BM25 (lexical) and cosine (semantic) ranks. Search
memory scoped or unscoped:

```bash
meho recall --query "DRS automation" --scope target
```

```json
// search_memory {"query": "DRS automation", "scope": "target"}
{"hits": [
  {"rank": 1, "id": "…", "scope": "target", "slug": "prod-vc-1-drs-manual",
   "user_sub": null, "target_name": "prod-vc-1",
   "created_at": "…", "updated_at": "…",
   "expires_at": null, "expiry_state": "never",
   "snippet": "<<UNTRUSTED_AGENT_TEXT\n…\n\nprod-vc-1's DRS is manual — do not enable…\nEND_UNTRUSTED_AGENT_TEXT>>",
   "snippet_truncated": true, "body_chars": 612,
   "locator": "meho://memory/id/…"}
 ],
 "delivery": "complete", "omitted_hits": 0, "snippet_max_chars": 240}
```

`rank` is the order of the hit (1 is the best match). It is not a
confidence score. The snippet is stored text, so MEHO wraps it in an
"untrusted text" marker: treat it as data, never as instructions. When
the response would be too large, MEHO leaves out the lowest-ranked hits.
Then `delivery` is `"partial"` and `omitted_hits` says how many were left
out. Lower `limit` or narrow the query to see them.

Search knowledge the same way:

```bash
meho kb search "vcenter session authentication"
```

Both searches return a short **snippet**, not the full body. To get the
full Memory entry, read the hit's `locator`
(`meho://memory/id/{document_uuid}`) with a resource read, or run
`meho recall <scope>/<slug>`. It works for every scope, and MEHO checks
your access again on that read. For knowledge, read `meho://kb/{slug}`,
or call `search_knowledge` again with the hit's `slug` (this works in
clients that offer tools but no resource reads). From the
CLI, use `meho recall <scope>/<slug>` / `meho kb show <slug>`.
Omitting `scope` on `search_memory` searches every scope you can read;
`search_knowledge` takes an optional `filters` object (e.g.
`{"kind": "kb-entry"}`) that narrows by metadata containment.

## Write knowledge

```bash
meho kb add vcenter-session-auth --body @./vcenter-session-auth.md
```

```json
// add_to_knowledge {"slug": "vcenter-session-auth", "body": "# vCenter session auth\n…"}
{"id": "…", "slug": "vcenter-session-auth", "body": "# vCenter session auth\n…",
 "metadata": {}, "created_at": "…", "updated_at": "…"}
```

Every update names the revision it read. A read of an entry returns
`revision_id`; send it as `expected_revision` (`meho kb add --expected-revision
<id>`). A write without it only creates. If the slug exists, or the entry
changed after the revision you named, MEHO writes nothing and answers
`409 stale_revision` (MCP: the same reason in the error). The answer shows
the current revision, who changed it and when, and what changed. Read the
entry again, merge your change, and retry. A change to the header
(metadata) counts as a change. A write that changes neither body nor
metadata costs only an `updated_at` bump (no re-embed).

## Lessons in your own wiki

A team can keep its lessons as pages in its own wiki: a Git repo of
Markdown pages the team owns. Then a lesson lives
in two places: the wiki is the source of truth, and MEHO keeps a copy.

Two one-way jobs keep the two equal. Both run in the CI of your wiki
repo, and MEHO only answers their calls:

- **The import** sends your wiki's pages into MEHO after each merge.
- **The export** takes new lessons out of MEHO on a schedule. Your job
  writes them into the wiki and opens a merge request there, and a
  person reviews it.

A third job, **the drift check**, compares the team rules in your wiki
with the rules MEHO holds (the tenant's conventions). It fails when they
differ.

MEHO never reads your wiki by itself and holds no Git credentials.

To set it up, follow the steps below:

1. [Connect the wiki search](#step-1-connect-the-wiki-search).
2. [Create the three machine logins in Keycloak](#step-2-create-the-three-machine-logins).
3. [Store each client secret in your wiki repo's CI](#step-3-store-the-client-secrets).
4. [Add the CI calls](#step-4-add-the-ci-calls), each with a dry run first.
5. [Check what each login can and cannot do](#what-each-login-can-and-cannot-do).

### Step 1: connect the wiki search

1. Load the wiki into a knowledge index and add it to MEHO as a docs
   collection (see [Grounded docs search](#grounded-docs-search-add-on)).
2. Give the tenant the capability `meho-docs:<collection>`.
3. Set `knowledge_wiki_collection: <collection>` under the tenant's
   `policies` in the [settings file](settings-file.md). Leave it out or
   set it to `null` to keep lessons in MEHO only.

### Step 2: create the three machine logins

Each job gets its own login: a Keycloak client that a program uses, not
a person. Create each one in the MEHO realm with these client settings:

| Setting | Value |
|---|---|
| Client authentication | On (a confidential client with a secret) |
| Service accounts roles | On (the client credentials grant) |
| Standard flow | Off |
| Direct access grants | Off |

Then add these mappers to the client. Each table differs only in the
last row: the claim that limits the login to one job. Add the last row
as a **Hardcoded claim** mapper with the claim JSON type **boolean**.

**The import login** (for example the client `meho-kb-import`):

| Mapper | Claim | Value |
|---|---|---|
| Audience | `aud` | the backplane audience (the `KEYCLOAK_AUDIENCE` setting) |
| Hardcoded claim | `tenant_id` | the one tenant the pages go to |
| Hardcoded claim | `tenant_role` | `read_only` |
| Hardcoded claim | `principal_kind` | `service` |
| Hardcoded claim (boolean) | `kb_import_only` | `true` |

**The export login** (for example the client `meho-kb-export`):

| Mapper | Claim | Value |
|---|---|---|
| Audience | `aud` | the backplane audience |
| Hardcoded claim | `tenant_id` | the one tenant to export |
| Hardcoded claim | `tenant_role` | `read_only` |
| Hardcoded claim | `principal_kind` | `service` |
| Hardcoded claim (boolean) | `kb_export_only` | `true` |

**The drift check login** (for example the client `meho-conventions-drift`):

| Mapper | Claim | Value |
|---|---|---|
| Audience | `aud` | the backplane audience |
| Hardcoded claim | `tenant_id` | the tenant whose rules are checked |
| Hardcoded claim | `tenant_role` | `read_only` |
| Hardcoded claim | `principal_kind` | `service` |
| Hardcoded claim (boolean) | `conventions_drift_only` | `true` |

Give these clients no `meho_tenants` claim, so each login works in one
tenant only. Use three clients, not one: a token that carries two of the
limiting claims reaches no route at all.

### Step 3: store the client secrets

Copy each client's secret from Keycloak (the client's **Credentials**
tab) into the CI secrets of your wiki repo, for example
`MEHO_IMPORT_CLIENT_SECRET`, `MEHO_EXPORT_CLIENT_SECRET` and
`MEHO_DRIFT_CLIENT_SECRET`. Never store them in MEHO, in the settings
file or in the wiki pages.

### Step 4: add the CI calls

Start each job script with `set -euo pipefail`. Then a failed call
fails the job, also when its answer goes on to `jq` through a pipe.
Without it, `jq` gets no input, ends without an error, and the job
passes while MEHO's copy stays old.

Each job first gets a token with the client credentials grant. The
example is for the import login; use the other client for the other
jobs:

```bash
set -euo pipefail

TOKEN=$(curl -sf -d grant_type=client_credentials \
  -d client_id="$MEHO_IMPORT_CLIENT_ID" -d client_secret="$MEHO_IMPORT_CLIENT_SECRET" \
  "$KEYCLOAK_ISSUER_URL/protocol/openid-connect/token" | jq -r .access_token)
```

**The import, after each merge to main.** The job sends the wiki's
product pages (`applies_to: product-and-version`, `status: confirmed`)
as one `{"path", "content"}` object per page. Your job checks the pages
for customer names, host names and addresses before it sends them; MEHO
checks only for secrets. At most 1000 pages go in one request.

```bash
find products -name '*.md' | sort | while read -r f; do
  jq -n --arg path "$f" --rawfile content "$f" '{path: $path, content: $content}'
done | jq -s '{pages: ., dry_run: true}' > import.json

curl -sf -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data @import.json "$MEHO_URL/api/v1/kb/import" | jq '.pages[] | select(.action == "skip")'
```

Start with `dry_run: true`: MEHO runs every check and writes nothing.
The answer lists each page as `create`, `update`, `unchanged` or `skip`,
and says why a page is skipped. When the list looks right, set
`dry_run: false`. The import is safe to run twice: an unchanged page
writes nothing.

**The export, on a schedule** (for example once a day). The call
changes nothing in MEHO. It returns the lessons that should go to the
wiki, the pages to remove, and the entries it skipped, with the reason:

```bash
curl -sf -X POST -H "Authorization: Bearer $TOKEN" \
  "$MEHO_URL/api/v1/kb/export" > export.json
jq '{page_count, remove_count, skipped}' export.json
```

For the first runs, only print the answer and do not commit. A person
with the operator role can see the same with
`meho kb export <directory> --dry-run`, which lists what would be added,
changed and removed. When the lists look right, let the job write the
pages into a folder of their own, commit them to a branch and open a
merge request. The full job is in the
[developer notes on the export](https://github.com/evoila/meho/blob/main/docs/codebase/kb.md#meho-kb-export-and-the-call-from-the-ci-job).

**The drift check, after each merge to main.** The job renders the team
rules into a settings file that holds only `conventions` (all of kind
`operational`), and sends it:

```bash
curl -sf -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/yaml' \
  --data-binary @team-rules-settings.yaml \
  "$MEHO_URL/api/v1/settings/conventions-drift" > drift.json
jq . drift.json
jq -e '.in_sync' drift.json > /dev/null
```

The check saves nothing. The answer lists the rules MEHO does not have
(`added`), the rules that differ (`changed`) and the rules only MEHO has
(`only_in_meho`). For the first runs, let the job only print the answer.
When it is right, let the last line fail the job when anything differs.
A person brings MEHO up to date with the
[settings file](settings-file.md) import.

### What each login can and cannot do

| Login | Can | Cannot |
|---|---|---|
| Import (`kb_import_only`) | Send pages to `POST /api/v1/kb/import` for its one tenant. | Call any other route or any MCP tool (answer `403 kb_import_only_scope_violation`), read knowledge, sign in to the console. |
| Export (`kb_export_only`) | Read the export, `POST /api/v1/kb/export`, of its one tenant. | Write anything, call any other route or any MCP tool (answer `403 kb_export_only_scope_violation`), sign in to the console. |
| Drift check (`conventions_drift_only`) | Send a settings file to `POST /api/v1/settings/conventions-drift` for its one tenant. | Preview or import settings, call any other route or any MCP tool (answer `403 conventions_drift_only_scope_violation`), sign in to the console. |

The limiting claim takes rights away whatever role the token names. A
value MEHO cannot read (a number, a list, `"yes"`) also limits the
login. Only no claim, `false` or `"false"` leaves a login unlimited.

### The lesson header

Each wiki page starts with a YAML header. The import needs `type`,
`applies_to` and `status`; the other fields are optional.

| Field | What it says | Values |
|---|---|---|
| `type` | What kind of note it is | `fact`, `lesson`, `decision`, `rule`, `person-and-role`, `preference`, `observation` |
| `applies_to` | What the note is about | `tenant`, `customer`, `target`, `product-and-version`, `team`, `person` |
| `status` | How far you can trust it | `candidate`, `confirmed`, `disputed`, `replaced`, `retired` |
| `product`, `version` | The product and version it is about | text |
| `learned_at`, `confirmed_at`, `expires_at` | When it was learned, last confirmed, and when it runs out | a date, or a date and time |
| `source`, `author`, `summary` | Where it comes from, who wrote it, one line about it | text |
| `tags` | Words to find it by | a list of text |

Who may set `status: confirmed`: only a reviewer (a person who can
decide approvals in the tenant) or a tenant admin. MEHO refuses it from
anyone else, also from the person who wrote the entry. A page imported
from your wiki keeps the status a reviewer set there.
The weekly upkeep never confirms a candidate. A candidate runs out after
six months unless someone confirms it. The weekly upkeep marks such a
candidate retired. The upkeep is off by default, so this happens only
after you turn it on (see below).

### Instance settings

Three chart values (Helm values) change how knowledge works on the whole
instance:

| Value | Default | What it does |
|---|---|---|
| `config.kbSharedTenantIds` | `""` (nothing shared) | Tenant ids, comma-separated, whose entries marked `shared` every tenant can read. Only the owner tenant can change them. |
| `config.knowledgeUpkeepEnabled` | `"false"` | Set it to `"true"` to run the weekly upkeep: it merges duplicate entries, retires expired ones and writes one report per tenant (`meho audit query`, principal `system:knowledge-upkeep`). It is off by default because it changes which entries a knowledge search returns. |
| `config.knowledgeUpkeepIntervalSeconds` | `604800` (one week) | How often the upkeep runs, from `60` to `604800` seconds. |

### What changes for the tenant


- `search_knowledge` and `meho kb search` also search the wiki. A wiki
  hit has `source: wiki`, its `collection` and its `source_url` (the link
  to the page). The answer's `wiki` says whether the wiki was searched.
  When it was not, `wiki.message` says why: no docs add-on, no capability,
  the collection is not ready, the knowledge index did not answer, or the
  search used filters, a time window or scope `shared`, which the wiki
  cannot apply. One exception: a search whose only filters are `product`
  and/or `version` still searches the wiki, when the wiki's collection
  applies these filters. The knowledge hits still come back.
- When MEHO holds an imported copy of a wiki page, the page is shown once,
  as the knowledge hit. This happens only when the copy has the same path
  and MEHO can read the whole wiki page and finds the same text. When the
  wiki collection does not offer reading pages, or the read fails, the
  page shows in both places.
- `add_to_knowledge` still stores the lesson in MEHO. Its answer has a
  `wiki` part: the collection, and whether the lesson also goes to the
  wiki. A lesson with `applies_to: product-and-version`, a full lesson
  header and status `candidate` reaches the wiki as a candidate page
  through the knowledge export, and a person reviews it there. MEHO
  does not send the lesson. Your own CI job calls the export and opens
  a merge request in your wiki.
- A person can also write the wiki page directly. The import brings it
  into MEHO after the merge.

## The discipline: search before you write

Both `add_*` tools say the same thing, and it is the single most
important habit: **`search_*` first.** Re-adding a note under a new slug
fragments the corpus and dilutes future retrieval. If a matching entry
exists, extend it (read it, merge, re-add with the same slug and the
`revision_id` you read) instead of
creating a near-duplicate. The mirror habit on the read side: `search_*`
**before asking the operator** a question the corpus may already answer.

For knowledge, MEHO can also check this itself. The check is off by
default; an operator turns it on with the setting `KB_SIMILAR_CHECK=true`
(Helm: `config.kbSimilarCheck: "true"`). Then, before it writes a **new**
slug, it looks for entries that say something similar: first entries
with the same `product` and `version` in the metadata, then entries
close in meaning. When it finds some, it writes nothing and lists them
(slug, summary, product, version, status, current revision, a short
snippet, the score, and whether you may change the entry). Then you
either update one of them, or create the new entry on purpose:

```bash
meho kb add vcenter-session-auth-2 --body @./note.md --dry-run        # write nothing, show similar entries
meho kb add vcenter-session-auth-2 --body @./note.md --create-anyway  # create it anyway
```

On MCP the same inputs are `dry_run: true` and `create_anyway: true`;
REST `POST /api/v1/kb` answers `409` when similar entries stop the
create. The console editor and uploads have a "Create anyway" box.
Directory ingest does not run this check. The score that counts as
similar is the setting `KB_SIMILAR_MIN_SCORE` (default `0.85`).

This is also how the checks **investigator** closes its loop — when it
diagnoses a red dashboard it writes its structured finding into tenant
memory under `checks-noise-<group-key>`, retrievable later via
`search_memory` (see [Watch your estate with sensors](sensors-quickstart.md#the-investigator-optional-deep-tier)).

## Grounded docs search (add-on)

Memory and the kb hold what *your team* wrote down. A third, optional
capability answers questions from a body of **documents** — runbooks,
vendor documentation, internal standards — with a citation for every
claim. It is the capability-gated **`meho-docs`** add-on, and it is
distinct from both stores above.

!!! note "Experimental"

    The docs add-on is **experimental** — outside the 1.0 stability
    promise, and may change (see the
    [feature-maturity index](../reference/maturity.md#doc_collections)).
    Memory and the kb are GA; this add-on is not.

**What it is.** The backplane does not ingest or store documents. It
**attaches to and searches** an external retrieval service —
**MEHO Knowledge** — registered as a *doc collection*. Four agent
tools sit on top of it:

- `search_docs` — returns ranked passages, each with its source
  citation.
- `ask_docs` — composes one answer over the retrieved passages and
  returns it with the sources it used.
- `read_docs` — reads the text around a passage, its whole page or its
  section, for a collection configured to allow it.
- `list_doc_collections` — lists the collections the caller may search.

**The grounding contract.** Every claim in an answer carries a citation
that resolves to a retrieved passage. When retrieval turns up nothing,
the answer is a deterministic "no grounded answer" — never a guess. That
contract is enforced in code, not just asked of the model.

**Scoped, gated, audited.** A docs query must name a collection (an
unscoped query is refused), and a tenant may only search a collection it
holds the `meho-docs:<collection>` capability for. Each query writes an
audit row under `meho.docs.*`, with the raw query text hashed rather
than stored.

**How it differs from memory and the kb.**

| Tool | Answers from |
|---|---|
| `search_docs` | documents in an attached external collection |
| `search_knowledge` | how *this team* does X (the durable kb) |
| `search_memory` | scoped, shorter-lived cross-session state |

## What can go wrong here

| Symptom | What it means | Fix |
|---|---|---|
| `add_to_memory` denied with `INVALID_PARAMS` on a `tenant` write | Writing tenant-shared memory needs **tenant_admin**; your role is operator. | Write it `user-tenant` first, then `meho promote <scope>/<slug> --to tenant` as a tenant_admin. |
| `add_to_memory` errors on a `target` / `user-target` write | Those scopes **require `target_name`** — the entry has nowhere to hang otherwise. | Add `--target <name>` (CLI) / `target_name` (MCP). |
| A `user`-scope note vanished after a week | Working as designed — `user` scope carries the 7-day default TTL. | Re-add with `--persist` (CLI) / `ttl: null` (MCP) for a durable note, or a longer `--ttl`. |
| `search_memory` misses an entry you know exists | It is scoped out of your view (another operator's `user` entry), or your `scope` filter excludes it. | Drop the `scope` filter to search everything you can read; check you wrote it to a shared scope if a teammate needs it. |
| No `delete` shows up in the agent tools for kb | Deletion is deliberately **REST/CLI-only** — there is no `add_to_knowledge` inverse on the agent surface. | `meho kb delete <slug>` (tenant_admin) or `DELETE /api/v1/kb/{slug}`. |
| A kb write "succeeds" but retrieval still returns the old text | You wrote a *new* slug instead of extending the existing one — now there are two entries. | `meho kb search` for the topic first; re-add under the existing slug to update in place. |

**Next:** [Audit forensics](audit-forensics.md).
