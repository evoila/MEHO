# Retrieval substrate

## Overview

Hybrid BM25 + cosine similarity retrieval over the `documents` table,
fused with Reciprocal Rank Fusion (RRF, Microsoft 2009, `k=60`). Two
independent signals (Postgres FTS + pgvector) each return their top
`CANDIDATE_LIMIT=50` candidates; the in-process fuser merges them
down to the caller's `limit`. Every query is tenant-scoped — there is
no API surface that accepts a cross-tenant query, and the underlying
SQL filters by `tenant_id` in both candidate statements.

This is the shared read path for:

- **G4 knowledge search** — `retrieve(source="kb")`, which ranks kb
  passage rows (see "What search indexes for kb" below).
  `KbService.search_entries` (used by the `search_knowledge` MCP tool and
  the console) calls it. The `meho kb search` CLI calls
  `POST /api/v1/retrieve` with `source="kb"`, so it reaches it too.
- **G5 `meho recall --query`** — `retrieve(source="memory",
  memory_eligibility=...)` through `MemoryService.search_memories`
  (REST `POST /api/v1/memory/search` and the `search_memory` MCP tool).
- **`POST /api/v1/retrieve`** — operator-facing diagnostic surface +
  cross-language consumer entrypoint.

## Key types

### `retrieve(...)` (`meho_backplane.retrieval.retriever`)

The substrate entrypoint. Async function, tenant-scoped, returns a
list of `RetrievalHit` ordered by `fused_score` descending.

Signature:

```python
async def retrieve(
    tenant_id: uuid.UUID,
    query: str,
    source: str | None = None,
    kind: str | None = None,
    limit: int = 10,
    session: AsyncSession | None = None,
    metadata_filters: dict[str, Any] | None = None,
    principal_sub: str | None = None,
    memory_eligibility: MemoryEligibility | None = None,
    all_principals: bool = False,
    time_window: TimeWindow | None = None,
) -> list[RetrievalHit]
```

Filter parameters narrow the candidate set in both signals symmetrically:

- `source` / `kind` — scalar equality against the `source` / `kind`
  columns.
- `metadata_filters` — flat `{key: scalar}` dict; translates to
  `documents.metadata @> :filters_jsonb` containment. Missing keys
  exclude rows (PG `@>` semantics); multi-key dicts behave as an
  intersection. `None` (default) skips the predicate. `{}` normalises
  to `None` at the boundary so the SQL never emits a no-op
  `@> '{}'::jsonb` predicate. A value may also be a list (for example
  `{"tags": ["vm"]}`): PG containment then needs every listed item. The
  REST `RetrieveRequest` still refuses lists; the knowledge and memory
  search tools send them.
- `time_window` (#5726) — a frozen `TimeWindow`
  (`retrieval/time_window.py`) with inclusive limits on the lesson
  header's `confirmed_at` and on the `updated_at` column. Inlined into
  both candidate queries as `_TIME_WINDOW_PREDICATE_SQL` and pinned by
  `_assert_predicate_inlined`. The `confirmed_at` text is read with the
  same shape regex and `pg_input_is_valid` guard as the Memory expiry,
  so a bad stored value gives "no match", never a failed query. `None`
  binds four `NULL`s and checks nothing.
- `principal_sub` — the authenticated caller's OIDC `sub`. When set,
  the substrate enforces a **mandatory, non-overridable** per-principal
  visibility predicate for `source='memory'` user-scoped kinds
  (`memory-user` / `memory-user-tenant` / `memory-user-target`): a
  user-scoped memory row is returned only when its stored
  `metadata->>'user_sub'` equals `principal_sub`. The predicate is
  ANDed into both candidate queries unconditionally and lives at the
  shared boundary (not the caller), so every entry point — the HTTP
  route, the `meho://retrieve/{query}` MCP resource, and any future
  consumer — is protected without trusting client `metadata_filters`,
  and a client-supplied `metadata_filters={"user_sub": "<other>"}` can
  only narrow, never widen, the visible set. Tenant-broadcast kinds
  (`memory-tenant` / `memory-target`) and the kb sources (`kb` /
  `kb-passage`) are unaffected — they carry no per-principal `user_sub`.
  `None` (default) is allowed only for a call where no Memory row can be
  a candidate (a `source` other than `"memory"`), a call that passes
  `memory_eligibility`, or a call that sets `all_principals=True` (see
  below). `MemoryService.search_memories` passes `memory_eligibility`,
  and its principal turns on the same check. So `POST /api/v1/retrieve
  {source:"memory"}` and the MCP retrieve resource return only the
  caller's own user-scoped memories.
- `memory_eligibility` — a frozen `MemoryEligibility` (tenant,
  principal, visible Memory kinds) built by
  `MemoryRbacResolver.eligibility()` (#3741). When set, `source='memory'`
  candidates are limited to its kinds and its principal drives the
  per-principal predicate, inside both candidate queries, before
  `LIMIT`. A tenant or principal that does not match the call raises
  `ValueError`. Generic `POST /api/v1/retrieve`, the MCP retrieve
  resource, and the UI diagnostics page (`POST /ui/retrieval/diagnostics`)
  pass it whenever Memory rows can be candidates (`source="memory"` or
  no source). Other sources pass `None`.
- `all_principals` — the caller says on purpose that a Memory search may
  rank the user memories of every principal in the tenant. Default
  `False`: a call with `source="memory"` or no source and neither
  `principal_sub` nor `memory_eligibility` raises `ValueError`, so no
  caller can drop the per-principal rule by leaving the argument out.
  Only tests set it today.
- **Memory expiry is always enforced in SQL.** Every `source='memory'`
  row must have no `expires_at`, or a valid ISO 8601 timestamp later
  than the database `now()`. Malformed values, `now`, `epoch`, and
  `infinity` are excluded through a guarded `CASE` with
  `pg_input_is_valid` (PostgreSQL 16+), so they cannot abort the query.
  Full table in `docs/codebase/memory.md`.

### `list_retrieval_facets(...)` (`meho_backplane.retrieval.retriever`)

Enumerates the distinct `source` / `kind` values retrievable in a
tenant, for populating value-discovery affordances (the `/ui/retrieval`
diagnostics Source / Kind datalists, #2458).

```python
async def list_retrieval_facets(
    tenant_id: uuid.UUID,
    *,
    principal_sub: str | None = None,
    session: AsyncSession | None = None,
) -> RetrievalFacets
```

Runs one `SELECT DISTINCT source, kind FROM documents` scoped to
`tenant_id` and gated by the **same** per-principal visibility predicate
`retrieve` enforces: when `principal_sub` is set, a user-scoped
`source='memory'` row (`memory-user` / `memory-user-tenant` /
`memory-user-target`) contributes its value only to the principal that
wrote it. A docs-corpus collection name (a different substrate `retrieve`
never queries) can never appear, and the suggestions show no value from
another tenant or another principal. The query does not apply the memory
expiry check, the memory-kind eligibility or the kb head/passage mapping,
so it can list a value that no search returns.

Returns a frozen `RetrievalFacets` with sorted, de-duplicated `sources`
and `kinds` tuples. Unlike the candidate queries, the DISTINCT query is
expressed through the ORM (`select(Document.source, Document.kind)` +
`doc_metadata['user_sub'].as_string()`) so it stays portable across the
PG production engine and the SQLite test engine — the raw
`metadata ->> 'user_sub'` text extraction the candidate queries inline is
PG-only.

### `RetrievalHit`

Frozen Pydantic v2 model. Carries the projected `Document` row
fields (`document_id`, `tenant_id`, `source`, `source_id`, `kind`,
`body`, `doc_metadata`, `created_at`, `updated_at`) plus the
per-signal scores + ranks (`bm25_score`, `bm25_rank`, `cosine_score`,
`cosine_rank`) and the `fused_score`. Per-signal fields are `None`
when the document only appeared in one signal's candidate set.

### `RetrieveRequest` (`meho_backplane.api.v1.retrieve`)

Pydantic request body for `POST /api/v1/retrieve`. Frozen, `extra="forbid"`.

| Field | Type | Notes |
|---|---|---|
| `query` | `str` | `min_length=1`, `max_length=2000` |
| `source` | `str \| None` | `max_length=64` |
| `kind` | `str \| None` | `max_length=64` |
| `limit` | `int` | `ge=1`, `le=50` |
| `metadata_filters` | `dict[str, Any] \| None` | `max_length=20` (key cap); values must be JSON scalars (str / int / float / bool / None); a `field_validator` rejects nested objects + arrays with 422 |

## Control flow

```
retrieve()
  ├── empty-dict normalisation (metadata_filters={} → None)
  ├── session resolution (caller-owned vs helper-owned)
  └── _retrieve_in_session()
        ├── embedding compute (encode_one — one fastembed forward-pass)
        ├── _vector_literal (Python list[float] → pgvector text literal)
        ├── metadata_filters JSON serialisation (sort_keys=True)
        ├── _bm25_candidates (with any word instead, only the kb fallback below),
        │   then _cosine_candidates (one after the other, same session)
        │     (raw SQL — pgvector / PG-FTS operators have no SQLAlchemy ORM)
        ├── _rrf_fuse (pure function, in-process)
        └── _hydrate_hits (single IN-fetch for the top-limit ids)
```

The two candidate SQL statements share the same WHERE shape — every
filter parameter (`source` / `kind` / `metadata_filters`), the kb
passage mapping, plus the mandatory per-principal predicate (`principal_sub`, see the parameter
notes above) is applied symmetrically so the fused list is the
intersection of two equally-scoped sets and neither signal can surface
a user-scoped memory row the caller does not own.

### Any-word fallback for the knowledge search (#6784)

The word half uses `plainto_tsquery`, so a passage needs **every** word
of the question. A long question almost never gets a word score. The
switch `KB_SEARCH_PLAIN_SENTENCES` (setting `kb_search_plain_sentences`,
on by default, listed by `GET /version`) adds a fallback:

- It applies only when `source="kb"` (this includes the passage rows and
  the shared scope). With the switch off, nothing changes.
- MEHO decides **once for the whole knowledge search**, not once per
  tenant. A search joins the caller's own passages with the shared
  passages of the owner tenants, as the scope asks. If a passage in **any**
  of those tenants holds every word, no tenant uses the any-word search.
  If none does, all of them use it. The decision is in one place,
  `kb_any_word` in `kb/service.py`; it runs the every-word search with
  the filters of each searched tenant and stops at the first match.
  `search_entries` and `POST /api/v1/retrieve` with `source="kb"` call it
  and pass the answer as `any_word` to every `retrieve`. The similar-entry
  check (`kb/similar.py`) does not: it always passes `any_word=False`, so
  its answer is the same with the switch off and on. Its question is the
  whole new entry, and extra word hits could push an entry that is close
  in meaning out of its candidates. `any_word=True` means: use the any-word query at once.
  `any_word=False`: never. `any_word=None` (a single-tenant call such as
  the UI diagnostics): that call decides alone, any word only when its
  own every-word search finds no row.
- The searched tenants are exactly the ones the search queries. A scope
  that leaves the shared entries out, or a `shared` filter other than
  `true`, leaves them out of the decision too. An every-word shared hit
  that the search drops later (the caller has an entry with the same slug,
  or the limit) still counts: the question keeps the every-word search,
  as it does today.
- The any-word query is the first `ANY_WORD_MAX_WORDS` (32) different
  words of the question, in question order, joined by OR, so a passage
  needs any of them. Words are counted after stop words are dropped and
  words are stemmed; a repeated word counts once. Later words do not
  count. Each OR word adds matching rows and rank work, so without the
  limit a 2,000-character question took about 2 seconds per statement on
  a few thousand passages; with it, about 60 ms, the same as a short
  question. The rank is the same `ts_rank_cd`: more question words, closer
  together, rank higher. The tenant, source, kind, filter, time window and
  principal rules are the same text of the same statement, and a search
  never reads a tenant it did not read before.
- With the switch off, `kb_any_word` runs no query and the callers make the
  same calls as before.
- The meaning half and the rank fusion do not change.
- Memory search, a search with no source and the operations search do
  not change, also with the switch on.
- A question of stop words only gives an empty word query and no word hit.

### API surface (`POST /api/v1/retrieve`)

```
operator JWT validated → require_role(OPERATOR) →
  RetrieveRequest validated →
    bind audit_query_hash + audit_source + audit_kind + audit_metadata_filters_keys →
      await retrieve(...) →
        bind audit_hit_count →
          return RetrieveResponse(hits, query_duration_ms)
```

The four `audit_*` contextvars are read by `_resolve_audit_payload`
inside `AuditMiddleware` and written to `audit_log.payload`. The
payload deliberately omits the raw query (only `query_hash` is
stored — SHA-256 hex of UTF-8) and the metadata filter values (only
the sorted key list is stored as `metadata_filters_keys`). Values
may carry tenant-shaped identifiers; storing keys-only preserves
auditability without storing the content.

### MCP `search_knowledge` tool surface

The handler (`_search_knowledge_handler` in
`meho_backplane.mcp.tools.knowledge`) forwards `arguments["filters"]`
to `KbService.search_entries`, which splits the dict:

- `filters["kind"]` → substrate `kind` parameter.
- Everything else → substrate `metadata_filters` parameter (empty
  residual → `None`).

So a caller sending
`filters={"kind": "kb-entry", "source_kind": "evoila-distilled"}`
reaches the substrate as `kind="kb-entry"` plus
`metadata_filters={"source_kind": "evoila-distilled"}`.

### What search indexes for kb: current passages (#3761)

A kb entry is searched through **passages**, not through its whole
body. A passage is one heading-aware piece of the entry's **current**
revision, stored as its own `documents` row:

| Column | Value |
|---|---|
| `source` / `kind` | `kb-passage` / `kb-passage` |
| `source_id` | opaque: revision id, indexing generation tag, ordinal |
| `body` | exactly `revision_body[start:end]` |
| `embedding` | made from `heading path + body` |
| `tokens` | the real token count of that text |
| `metadata` | the entry's metadata, plus a `kb_passage` locator |

The `kb_passage` locator holds `entry_id`, `revision_id`, `slug`,
`ordinal`, `passage_count`, `heading_path`, `start`, `end`,
`chunker_version`, `embedding_model` and `index_generation`. Offsets
count Unicode code points.

**How a body is split** (`kb/passages.py`, `chunk_markdown`). Every
Markdown heading outside a code fence starts a section. A heading
title longer than 200 characters is cut to 200. A section that
fits the model window is one passage. A larger one is cut at
paragraphs, then lines, then sentences, then words, then single
characters, and neighbouring pieces are packed while they still fit.
The same body always gives the same passages.

**How tokens are counted** (`retrieval/embedding.py`,
`PassageTokenizer`). The embedding model cuts every text at 512 tokens,
so its own tokenizer cannot tell whether a text is too long. The
service loads a **second** tokenizer from the same installed model
files with fastembed's own loader, reads the window from it, and turns
off cutting and padding on that copy only. Special tokens (`[CLS]`,
`[SEP]`) stay on. Header, text and special tokens together must be at
most the window. The model's own tokenizer is never changed.

**How a write publishes** (`kb/revisions.py`, `write_entry`):

1. Read the entry: head, latest revision, passage generation.
2. Prepare, with no transaction open: split the body, then embed the
   head (if the body changed) and every new passage in one model call
   (`retrieval/indexer.py`, `prepare_index_batch`). Nothing is written.
3. Publish in one short transaction: lock the head (PostgreSQL), check
   the entry did not move, update the head, add the revision, delete
   the old passages, insert the new ones (`PreparedIndexBatch.apply`,
   one use only), check again, commit.

A failure in step 2 or 3 keeps the old head, revision and passages.
When the body is unchanged and the passages already belong to the
current revision and generation, nothing is embedded. The passages are
rebuilt for the same revision when the chunker version or the model
changes (a new **indexing generation**, so new passage ids).

**One mapping for every kb search.** The retriever's
`_KB_PASSAGE_MAPPING_SQL` sits in both candidate statements:

- `source="kb"` also admits `kb-passage` rows; `kind="kb-entry"` also
  admits `kb-passage` rows. `meho kb search`, `search_knowledge` and
  `POST /api/v1/retrieve` with `source="kb"` therefore rank passages.
- A kb head row (`source="kb"`) is not a candidate once its entry has
  passage rows. A head row and its passages never both appear.
  `POST /api/v1/retrieve` and `meho kb search` return one row per
  matching passage, so one entry can show on several rows. Only
  `KbService.search_entries` folds them into one hit per entry.
- Memory and every other source are not affected.

**What search returns.** `KbService.search_entries` ranks up to 50
passages and folds them into one `KbEntrySearchHit` per entry, best
first. A hit carries up to 3 matching passages (`KbPassageEvidence`):
the whole passage text and its `KbPassageLocator`. The locator `uri`
is `meho://kb/id/{entry}/revision/{revision}`, the exact read of that
revision; `body[start:end]` there is the passage. `coverage` is
`complete` when the passages hold the whole entry. Old revisions stay
readable by that exact read, but they are never searched.

**Bounded delivery.** `search_knowledge` measures its response with
the shared `measure_delivered_wire_bytes` (#3641) against
`RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES`. When it is too large, the
lowest-ranked hits are left out, `delivery` is `partial` and
`omitted_hits` says how many. A passage is never cut. Snippets,
passage texts and heading titles are wrapped as untrusted text.

**Key-word hint (`KB_SEARCH_WORD_HINT`, on by default).** The word half
of the search needs every word of the question in one passage, so a pasted
ticket sentence often gets no word score. With the switch on, the `query`
text of the tool tells the agent to search with a few key words and to
search again with other words when `word_match` is `none`. The answer has
one more field, `word_match`: `some` when at least one store hit has a word
score (`bm25_score`), `none` when no hit has one (also for an empty answer).
Knowledge repo hits (`source: wiki`) do not count. With the switch off,
the tool text and the answer are as before. `GET /version` lists the
switch. Code: `mcp/tools/_kb_word_hint.py`; tests:
`tests/test_kb_word_hint.py`. The gain is measured on #6758.

With `KB_SEARCH_PLAIN_SENTENCES` also on, a hit that holds only some
question words has a word score, so `word_match` is `none` only when no
passage holds one of the first 32 different words of the question.

### How to change the embedding model

A model change needs more than the setting. Stored vectors keep the model
that made them until you embed them again. A search compares the vector of
the question with those stored vectors, so after a change without the
command below, knowledge, memory and operations search all get worse, and
MEHO says nothing about it except the warning at start.

1. Set `RETRIEVAL_EMBEDDING_MODEL` to the new model. It must make
   384-wide vectors: the column is `vector(384)`. Make the model files
   available (`retrieval.modelCache`) and restart MEHO.
2. At start MEHO compares the setting with the table `embedding_state`
   (one row: `model`, `dimension`, `updated_at`; migration `0182` writes the
   model the install runs at upgrade). On a difference it logs
   `embedding_model_mismatch` with both names and still starts. Only when
   the switch `EMBEDDING_MODEL_HEALTH_CHECK` is on (on by default) does it
   also add the readiness check `embedding_model` with the same text. With
   the switch off, or when the models match, there is no such check in the
   health answer (and the `meho_status` tool).
   `GET /version` lists the switch with the other agent switches.
3. In the backplane container run
   `python -m meho_backplane.retrieval.reembed`. Options: `--dry-run`
   counts the rows and writes nothing; `--batch-size N` sets the batch
   (default 50). It prints progress and does three things:
   - every `documents` row that is not a knowledge passage (knowledge
     heads, memory rows, other sources) is embedded again from its body;
   - every knowledge entry goes through the normal write path
     (`kb/revisions.py`), which rebuilds its passages under the new
     model's window and with new passage ids. The entry keeps its
     revision and metadata. The write names the revision it read, so an
     entry changed or deleted during the run is read again or skipped,
     never written back with old content;
   - every `endpoint_descriptor` row is embedded from its stored text. A
     row with no vector gets one.

   In the first and the third step, each row is read again right before
   its vector is written. A row whose text changed while it was encoded is
   encoded again with the new text, and a deleted row is skipped. So an
   edit made during the run keeps its text, its time and a matching vector.

   No row gets a new `created_at` or `updated_at`. Rebuilt passages take
   the earliest `created_at` and the latest `updated_at` of the passages
   they replace. Passages that are not rebuilt keep their own times.
   Searches that filter by date give the same rows as before.

   A row or entry is tried three times. When it changed during each try,
   it keeps its old vector. The command still works through every step,
   then exits with 1 and keeps the old model in `embedding_state`.

   When every row is done, it stores the new model in `embedding_state`.
4. The command is safe to run twice. If it stops half way or exits with
   1, run it again; the record stays on the old model until a run ends
   with every row done. MEHO checks the record only at start, so after a
   successful run the last line says "Restart MEHO to clear the start
   warning." Restart MEHO to clear the warning (and, with the switch on,
   the readiness check).

Keep the switch `EMBEDDING_MODEL_HEALTH_CHECK` on (the default) when you
change the model, and run the re-embed command.

The command runs only inside the backplane container, like the database
migration. It has no REST route, no CLI verb and no MCP tool, so it writes
no audit row and checks no role. If it ever gets a route or a verb, it
needs an audit row per run and a role check.

Searches mix old and new vectors while the command runs, so plan a
maintenance window. With the shipped default model the command writes the
same vectors again; nothing at start embeds anything.

### Agent search runner

A check that asks the knowledge index directly cannot see what MEHO does
with the hits (the filter skip and the merge of store and knowledge repo
hits). `backend/scripts/retrieval_eval/agent_search.py` asks a running
MEHO instead. For each question it sends one MCP `tools/call` of
`search_knowledge` (`query`, `limit: 10`, the question's `filters`) and
reads `hits` in the order an agent gets them. It is test tooling: it
adds no route, setting or operation.

Run it from `backend/`:

```bash
MEHO_TOKEN=<token> uv run python -m scripts.retrieval_eval.agent_search \
  --url <meho-address> --questions <file.yaml> --report report.md
```

The token comes from the environment variable named by `--token-env`
(default `MEHO_TOKEN`). It is never printed or written to the report.
Exit code 0 means every question was asked, 1 means a call failed, 2
means the arguments or the question file are wrong.

**Question file.** A YAML file with `questions:`. Each question has `id`
(used once), `question`, `expect` (the page path), and optionally `repo`,
`kind` (`meaning` or `exact`, default `meaning`) and `filters` (a mapping
that can be sent as JSON, with no NaN or infinity). A missing or unknown
field stops the run. The
example `agent_search_questions_example.yaml` is made up; a real set is
kept with the team's knowledge repo.

**Hit rule.** The runner looks at every hit MEHO returns, also after
place 10 (MEHO can add knowledge repo hits after ten store hits). The
expected page is at place *n* when hit *n* is a
knowledge repo hit (`source: wiki`) whose `document_id`, or the path after
`blob/<commit>/` in its `source_url`, equals `expect`; or a store hit whose
provenance `relative_path` equals `expect`. When the question names `repo`
and the hit carries a repository name (`collection` on the hit, else
`wiki.collection`), the names must match. Store hits carry no repository
name, so `repo` does not limit them.

**Numbers.** One line per question (hit or miss, place, and `wiki.reason`
when the knowledge repo was not searched). Then three summary lines: all
questions, `meaning` and `exact`. Each has the count of expected pages in
the top 3, the share found in the top 10, and MRR (the mean of 1 divided
by the real place, also after place 10, and 0 when not found). Then the
count per `wiki.reason`, the count of `partial` answers and the count of
failed calls. A failed call is never counted as a miss: the three summary
lines leave it out, and only the failed-call line counts it.

**Report.** `--report` writes Markdown: the summary lines, a table with id,
kind, result, place and reason, the knowledge search switch values from
`GET /version` ("not shown" when the server does not list them), the
version and the date. It holds no question text.

### German and English page set for the agent search runner

`backend/scripts/retrieval_eval/kb_language_set/` holds a small made-up
knowledge set, so a person can measure `search_knowledge` in German and in
English with the runner above. It is test tooling: it adds no route,
setting or operation. All products, error codes and pages are made up.

- **Pages.** 24 Markdown pages in `pages/de/` and `pages/en/`, each with the
  lesson header that `POST /api/v1/kb/import` needs (`type`, `applies_to`,
  `status: confirmed`) and 3 to 6 sections. There are 12 topics from IT
  support and server operations. Four topics have a German and an English
  page, four have only a German page and four only an English page. Eight more
  pages are near misses: they share a product name and many words with a topic
  page but answer something else.
- **Questions.** `questions.de.yaml` and `questions.en.yaml` (the runner's
  question file has no language field, so there is one file per language).
  Each topic has one ticket question (a full sentence, `kind: meaning`) and
  one key word question (2 to 4 words, `kind: exact`). `expect` is the page in
  the question's language, or the page in the other language when there is
  none. No question repeats six words in a row of its page.
- **Load.** `kb_language_set_load.py` sends the pages in one
  `POST /api/v1/kb/import`. The path of each page below `pages/` (for example
  `de/vpn-verbindung-bricht-ab.md`) becomes `provenance.relative_path`, which
  is what the runner compares with `expect`.

Load the pages, then run the runner once per language, from `backend/`:

```bash
MEHO_TOKEN=<token> uv run python -m scripts.retrieval_eval.kb_language_set_load \
  --url <meho-address> [--dry-run]
MEHO_TOKEN=<token> uv run python -m scripts.retrieval_eval.agent_search \
  --url <meho-address> --questions scripts/retrieval_eval/kb_language_set/questions.de.yaml \
  --report report-de.md
MEHO_TOKEN=<token> uv run python -m scripts.retrieval_eval.agent_search \
  --url <meho-address> --questions scripts/retrieval_eval/kb_language_set/questions.en.yaml \
  --report report-en.md
```

Use a `tenant_admin` token for both steps. The import route
(`POST /api/v1/kb/import`) takes only a `tenant_admin` login or a login with
the `kb_import_only` claim. The runner's search (`search_knowledge` over MCP)
needs the `operator` role or higher, and a `kb_import_only` login has no MCP
access at all. So one `tenant_admin` token covers both.

The load script reads the token from `--token-env` (default `MEHO_TOKEN`) and
never prints it. It prints the counts created, updated, unchanged and skipped,
and a second run reports every page as unchanged. `--dry-run` sends
`dry_run: true` and writes nothing.

**Use a test tenant.** The import writes into the tenant of the token, and the
pages stay there. Never load this set into a tenant that holds real knowledge,
or the made-up pages show up in real answers and the numbers are wrong.

### Offline KB passage benchmark (#3765)

Before anyone changes a retrieval default (model, prefixes, reranker),
the change must win on a held-out benchmark. The benchmark lives in the
eval package (`backend/scripts/retrieval_eval/`, test tooling outside
the product package) and runs only offline. It adds no route, index,
model, migration or setting, and nothing in it can change a production
default.

**Fixtures** (`backend/scripts/retrieval_eval/kb_passage_fixtures.yaml`, loaded by
`load_kb_passage_fixtures` in `corpus.py`). Synthetic long Markdown
entries and queries, all made up. The file has a `version`; the loader
refuses a version the code does not know. Each query has a `scenario`
and a `language` (`en`, `de`):

| Scenario | What it checks |
|---|---|
| `middle_passage` / `end_passage` | the answer sits in the middle or at the end of a long body |
| `duplicate` | two entries hold the same answer; either one is correct |
| `conflict` | a current-looking entry contradicts the reviewed one |
| `stale` | an outdated entry gives an old answer |
| `no_match` | the corpus has no answer |

The loader checks the file: every expected entry is current, has the
expected heading and holds every answer term; every harmful entry is
stale or conflicting. A broken fixture fails at load time.

**Candidates** (`passage_bench.py`, `CandidateSpec`). A candidate names
what it changes: `search_method`, `embedding_model`, `query_prefix`,
`passage_prefix`, `reranker`. `search_method` is how it ranks:
`"retrieve"` is the production path (keyword plus vector search with
rank fusion), `"cosine"` ranks by vector similarity only.
`BASELINE_CANDIDATE` is the unchanged default: default model, no
prefixes, no reranker, `search_method="retrieve"`. A cosine-only run of
the default model is a candidate of its own, never the baseline.
`reembed_corpus=True` is required whenever the model or the passage
prefix changes, also for a model with the same vector size (for example
`intfloat/multilingual-e5-small`, 384 dimensions, which needs
`"query: "` / `"passage: "` prefixes and cuts text at 512 tokens).
Vectors from two models are not comparable.

**Searches.** `run_passage_bench` takes `(CandidateSpec, PassageSearch)`
pairs. A `PassageSearch` carries its `method` and the search function;
the run refuses a pair whose spec and search disagree on the method.
The first pair must be the baseline, so its search must be the
production `"retrieve"` path. Two search builders ship:

- `retrieve_search` runs the production `retrieve(source="kb")` and
  reads slug and heading path from the `kb_passage` locator. The
  fixtures must be ingested into the tenant first. Tests inject a fake
  `retrieve_fn` or a scripted search labelled `"retrieve"`.
- `embedding_search` splits every fixture entry with `chunk_markdown`,
  embeds the **whole** corpus with the candidate's model and passage
  prefix, and ranks by cosine only. Its candidate must set
  `search_method="cosine"`. The window shrinks by the prefix's
  tokens, so prefix plus passage still fits. Queries get the query
  prefix. For a real run pass `EmbeddingService(model, cache_dir).encode`
  and its `passage_tokenizer()`. Tests pass a fake encoder, so no model
  is downloaded.

**Scores**, per query, then grouped by `(scenario, language)`:

- `source_citation` / `mrr` — a correct entry in the top `k`, and its rank.
- `selected_reference` — the first correct passage sits under the
  expected heading (the passage an agent would cite).
- `answer_support` — share of answer terms in that passage.
- `harm_rate` — a stale or conflicting entry ranks above the first
  correct answer passage (an expected entry under the expected heading).
  A hit from the right entry but the wrong section does not count as
  correct, so a stale answer below it is still harm. With no correct
  answer passage in the top `k`, any harmful hit counts. For `no_match`,
  any returned evidence counts as harm; retrieval has no score cutoff,
  so the baseline is expected to be 1.0.
- `latency_p95_ms`, `bytes_mean`, `bytes_p95`, `calls`.

The report (`PassageBenchReport`) holds only labels and numbers. It
never holds a query or a body, and it never averages across groups.

### Typed-first discovery test (#4717)

Five changes make a model find typed and multi-step operations before
raw ones (raw operations are made from a vendor API file). The first is
the switch `SEARCH_TYPED_FIRST` (#4712), which hides raw operations from
search. This test measures such changes before and after. It is test
tooling in the eval package, like the passage benchmark: no route, no
setting, no product code.

**Tasks** (`backend/scripts/retrieval_eval/typed_first_tasks.yaml`,
loaded by `load_typed_first_tasks` in `typed_first.py`). 40 ops
requests in plain words. Each names its connector and its correct
answers (`expected_op_ids`, the first is the main one): only typed or
multi-step operations that MEHO registers at start-up. A unit test
checks this against the registrars. The file has a `version`; the
loader refuses another version, a task id used twice, an empty field and
an unknown key. Tasks for connectors that are not in this repo live in a
private file of the same format; `--tasks` reads it.

**Pass rule**, the same for every task:

- Search only (this module): the request is the search text. Top-1 when
  a correct operation is the first hit, top-3 when one is in the first
  three.
- Model run (the benchmark lane, which reads the same file): the first
  `call_operation` names a correct operation.

**Search-only run** (`run_search_only`). Each task is searched twice
through `search_corpus_operations`, the ranked search of
`search_operations`: `raw_visible` (raw operations are candidates, as
with the switch off) and `raw_hidden` (`typed_only=True`, as with the
switch on). The report holds per task the rank of the first correct
operation in the first 10 hits and the first three hits, and per mode
the run count and the top-1 and top-3 counts and rates. A task whose
connector this install cannot search is "not run": it has a reason and
does not count. A search error stops the run; it is never scored as a
miss. A correct operation that is turned off for the tenant is not a
search candidate, so it counts as a miss in both modes.

Only 20 of the 40 tasks (GitHub and Harbor) have raw operations next to
the typed answer. For the other 20, hiding raw operations changes
nothing, so they make the gap between the modes smaller. So each search
also records `raw_hit_count`: how many of its first 10 hits are raw.
The report gives the summary twice: over all tasks (`summary`), and over
only the tasks with at least one raw hit in the `raw_visible` search
(`summary_tasks_with_raw_hits`).

The report records the states of the search switches it ran with
(`search_switches`: `AGENT_READS_CUSTOM_DESCRIPTION` and
`SEARCH_PLAIN_SENTENCES`). The run uses the settings of its own process,
not of an install, so set them for the test process.

Run it on an install, from `backend/` with the install's database
settings:

```bash
uv run python -m scripts.typed_first_eval --tenant-id <tenant-uuid> > report.json
```

Only the report goes to stdout. The logs go to stderr, also the logs
that the connector imports write while they load. `--out <file>` writes
the report to a file instead. The old start,
`python -m scripts.retrieval_eval.typed_first`, ends with an error and a
non-zero exit code that names this start.

The SQLite search of the unit tests ranks by substring only, so its
numbers say nothing about real ranking. Real numbers come from an
install with the connectors' raw operations ingested.

## Dependencies

- **pgvector** — `vector(384)` column on `documents.embedding`; the
  `<=>` operator is cosine distance. IVFFlat index
  `documents_embedding_idx` (lists=100, `vector_cosine_ops`) backs
  the cosine candidate query.
- **PG full-text search** — `to_tsvector('english', body)` + `@@`
  with `plainto_tsquery`. GIN expression index `documents_body_fts_idx`
  (migration `0003`).
- **JSONB containment** — `documents.metadata @>` (containment
  operator); GIN index `documents_metadata_gin_idx` (migration `0033`,
  default `jsonb_ops` opclass) backs the lookup.
- **fastembed** — the `EmbeddingService` wraps a `BAAI/bge-small-en-v1.5`
  ONNX model (384-dim). The model gets one thread per CPU the container
  may use: `retrieval/cpu_limit.py` reads the CPU limit of the process's
  own cgroup and of every cgroup above it (the path comes from
  `/proc/self/cgroup`; cgroup v2 `cpu.max`, or cgroup v1
  `cpu.cfs_quota_us` / `cpu.cfs_period_us`), takes the smallest, rounds
  it down to whole CPUs (at least 1) and passes it as
  `TextEmbedding(threads=...)`. In a pod the own cgroup is the root; on
  a host it is a few levels down, for example a `systemd-run` scope.
  Without a limit the ONNX runtime keeps its default (one thread per
  host core). `EmbeddingService(threads=...)` forces a count; only the
  ingest health benchmark uses it. Why: more threads than the limit make
  the kernel pause the whole process, the event loop too, so health
  checks time out during a large spec ingest. The benchmark
  `backend/scripts/ingest_health_benchmark.py` shows it (see
  `spec-ingestion.md`).
- **SQLAlchemy 2.0 async** — `AsyncSession` for both candidate queries
  + the hydration `IN` fetch. Raw `text()` for the two candidate SQL
  statements because `@@` / `<=>` / `@>` have no first-class ORM
  representation.

## Known issues

- **SQLite path is undefined.** `to_tsvector` / `plainto_tsquery` / `<=>`
  / `@>` have no SQLite analogue. Unit tests mock at the candidate-
  helper boundary or run against testcontainer-pg in the integration
  suite. The substrate's behaviour against an actual SQLite engine is
  not contractual.
- **IVFFlat empty-table caveat.** On an empty table, pgvector builds
  IVFFlat with random group centres. By default a query looks into one
  of the 100 groups, and the filters run after it, so the meaning half
  can return far fewer than its 50 candidates. The number differs from
  one build to the next (one run of
  `tests/integration/test_retrieve_vector_index_pg.py` found 5 of 50).
  `REINDEX INDEX documents_embedding_idx` after the first load gives
  better groups, but it does not fix a short list: with 300 rows, one
  group holds only a few, so with the setting at 0 the list stays short.
  Only the setting fills it. `RETRIEVAL_IVFFLAT_PROBES` (0 by default,
  at most 100) makes the vector query set `ivfflat.probes` to that
  number for its own transaction; 0 sets nothing.
- **Entries written before passages existed.** Their head stays the
  search candidate (one whole-body hit, no passages) until the entry is
  written again. `meho kb ingest` rewrites every file, also unchanged
  ones, so running it once builds the passages.
- **Retrieval eval is a CI script, not a product feature.** The eval
  runner, metrics and question files live in
  `backend/scripts/retrieval_eval/`, outside the wheel. Two callers use
  it: the `eval-gate` workflow (`scripts/ci/run_eval_gate.py`, a stub
  search scored against `ci/eval-baseline.json`) and the kb and memory
  acceptance tests (the real search). The typed-first discovery test
  (`typed_first.py`) is a script an operator runs on an install. MEHO
  has no eval route, CLI verb or console tab.
- **Retrieval eval counts passages.** `backend/scripts/retrieval_eval/runner.py`
  asks for `k` rows and folds passages of one entry into one slug, so
  fewer than `k` slugs can come back.
- **Retrieval eval runs as the caller.** `eval_all` / `eval_surface`
  take `principal_sub` and pass it to every `retrieve` call, so the
  result lists no user memory of another person. The memory surface
  with the real retriever and no `principal_sub` raises `ValueError`.
- **Per-query re-embed.** Every retrieval calls `encode_one(query)`;
  there is no embedding cache in v0.2. v0.2.next may add an LRU once
  cache-hit ratios are measured.
- **Deferred capabilities.** Per-source RRF weighting is filed as a
  v0.2.next ticket gated on a measured ranking-quality regression
  that filters alone cannot resolve (see #1177 Out-of-scope and the
  Initiative body for #1178). Reranking (BAAI/bge-reranker, ColBERT)
  is the v0.2.next escape hatch if RRF under-performs at scale.

## References

- Substrate Initiative: [#225 G0.4 Retrieval substrate](https://github.com/evoila/meho/issues/225) (Done).
- Filter-extension Initiative: [#1178 G4.4 Retrieval enhancements](https://github.com/evoila/meho/issues/1178).
- Filter substrate Task: [#1177 G4.4-T1 retrieve metadata_filters](https://github.com/evoila/meho/issues/1177).
- Memory recall push-down Task: [#1179 G4.4-T2](https://github.com/evoila/meho/issues/1179) (follow-up).
- PG JSONB containment + GIN indexing: <https://www.postgresql.org/docs/16/datatype-json.html#JSON-CONTAINMENT> and <https://www.postgresql.org/docs/16/datatype-json.html#JSON-INDEXING>.
- pgvector: <https://github.com/pgvector/pgvector>.
- KB passage index: #3761 (Initiative #3730).
- Offline KB passage benchmark: #3765 (Initiative #3730).
- multilingual-e5-small model card (prefixes, 512-token limit): <https://huggingface.co/intfloat/multilingual-e5-small>.
- fastembed tokenizer loading (0.9.1, `fastembed/common/preprocessor_utils.py`, `load_tokenizer`): <https://github.com/qdrant/fastembed>.
- Hugging Face `tokenizers` (`no_truncation`, `no_padding`, post-processor): <https://huggingface.co/docs/tokenizers/api/tokenizer>.
- BGE small model card (512-token window): <https://huggingface.co/BAAI/bge-small-en-v1.5>.
