# Connector: github (gh-rest v3)

## Overview

The `gh-rest` connector is the hand-rolled `HttpConnector` subclass that
dispatches the github.com REST API surface under the registry triple
`(product="gh", version="3", impl_id="gh-rest")` (the registry's
`version` slot must be digit-prefixed for the dispatcher's connector-id
parser; GitHub's own "v3" label lives in docs and in
`FingerprintResult.version` — the upstream-facing string). G3.11-T1 (#1221)
ships the substrate only: the connector class, the GitHub-App credential
loader (JWT mint → installation-token exchange → 50-minute cache), the
PAT fallback path, the fingerprint, and the T11-compliant error
envelopes for the four documented failure modes. Catalog ingest of the
~700 ops in github.com's published OpenAPI spec lands in T3 (#1223); the
first L1 composite (`gh.composite.pr_status_summary`) lands in T4
(#1224); `requires_approval=true` annotations on the four
highest-blast-radius write ops land in T5 (#1225).

Source: `backend/src/meho_backplane/connectors/github/`.

### Layer-1 composites (T4 #1224)

The `composites/` subpackage hosts hand-coded L1 composites that wrap
multiple L2 sub-ops into one governed call. T4 ships the first one,
`gh.composite.pr_status_summary` (group `pulls`):

- **`composites/_register.py`** — `_COMPOSITES` tuple and the
  `register_github_composite_operations` async registrar. The tuple holds
  the rows of `pr_status_summary` and of the board, issue, repository and
  git composites. It also finds by itself the `COMPOSITES` rows of each
  module of the package (the two sub-issue rows in `_sub_issues.py`) and
  refuses an op id with two rows. The row type is in `_spec.py` (see the
  sections below).
- **`composites/_names.py`** — the one check for owner and repository
  names (`check_github_name`: letters, digits, `.`, `-` and `_`, not `.`
  or `..`). `_register.py` registers its params check
  (`owner_repo_params_problem`, or the row's own `params_check`) for
  every composite with an `owner` or `repo` parameter, so the dispatcher refuses a bad name as
  `invalid_params` before anything is sent. The handlers check the names
  again, and `pr_status_summary` and `repo_view` also carry the name
  `pattern` in their schemas. `test_connectors_github_composites_names.py`
  guards that every such composite has the check.
- **`composites/_read.py`** — module-level `async def` handlers. The
  handler `pr_status_summary_composite` declares a `connector` parameter
  and issues its three reads through the resolved `GitHubRestConnector`'s
  own session (`connector._get_json` against `connector.mount_op_path`)
  with no `endpoint_descriptor` lookup — the #2251 direct-session
  substrate (migrated at #2255). The PR read fires sequentially (drives
  the head SHA used in the next step), then the check-runs and reviews
  reads fire in parallel via `asyncio.gather`. Partial-failure tolerance
  is part of the contract — a failure on either secondary read surfaces
  as `null` for that field plus `checks_status="unknown"` /
  `review_status="unknown"`, never bailing mid-flight. The PR read itself
  is non-optional; its failure (an `httpx.HTTPStatusError`, or a
  `RuntimeError` on a malformed payload) propagates to the dispatcher's
  `connector_error` branch.
- **`composites/schemas.py`** — JSON-Schema 2020-12 parameter and
  response contracts. `additionalProperties=False` on params so operator
  typos surface as clear validation errors; response schemas describe
  the seven-key envelope and the two pre-computed status enums.
- **`composites/__init__.py`** — side-effect import that queues
  `register_github_composite_operations` onto the lifespan registrar
  list. The parent `github/__init__.py` imports this subpackage so the
  registrar lands during `_eager_import_connectors`.

**Fresh-deploy behaviour.** The handler reads through the connector
session and dispatches no ingested `endpoint_descriptor` rows, so the
composite works on a fresh deploy with **no gh catalog ingest**.
`_register.py` registers no `composite_backing` entry for the composite
and runs no gh-specific connector-load guard. The platform-wide
registration-time check catches a code-shipped op that dispatches an
ingested row by mistake.

Both summarisers — `_summarize_checks` and `_summarize_reviews` — are
intentionally conservative: an unexpected payload shape collapses to
`"unknown"` rather than guessing, and `_summarize_reviews` honours
GitHub's "latest review per reviewer" rule (a single
`CHANGES_REQUESTED` vetoes the PR; a `DISMISSED` entry pops the
reviewer's prior verdict).

The composite is registered with `safety_level="safe"` (the
register-time equivalent of the operator-visible "read" label per the
issue body) and `requires_approval=False`, overriding
`register_composite_operation`'s `dangerous` / `True` defaults.

**Live dispatch acceptance.** The live dispatch acceptance test at
`backend/tests/integration/test_github_composite_dispatch.py` needs no
catalog ingest and no populated `endpoint_descriptor` table: it
plugs an HTTPX-backed session stub into the handler's `connector`
parameter and hits the real GitHub REST API. It is gated on
`MEHO_GH_INGEST_LIVE=1` + `MEHO_GH_LIVE_PR=<owner/repo#number>` rather
than xfail-strict. (The separate T3 catalog-ingest parser dependency —
the G0.7 OpenAPI parser not inlining `#/components/responses/*` refs —
still applies to the ~700 ingested L2 ops, but is orthogonal to this
composite now that it reads through the session directly.)

### Board (Projects-v2) + sub-issue composites (#2081)

`#2081` adds four composites so an agent can file a **board-complete
ticket** through MEHO — create issue → add to a Projects-v2 board → set
its Status/Priority field → link a sub-issue — without dropping to the
`gh` CLI. All four use the same #2255 direct-session substrate (declare a
`connector` parameter, call the connector's own session, no
`endpoint_descriptor` lookup), so they work on a fresh deploy with zero
gh catalog ingest.

- **`composites/_graphql.py`** — shared GraphQL transport. GitHub's
  Projects-v2 surface is GraphQL-only, so the board composites POST
  documents to `/graphql` via `connector._post_json`. GitHub returns
  **HTTP 200 even on query errors** (a bad node id / missing scope comes
  back as `200` with a non-empty `errors` array), which
  `raise_for_status` cannot catch; `github_graphql()` inspects the parsed
  body, raises `GitHubGraphQlError` on `errors` (or missing `data`), and
  returns the unwrapped `data`. Every dynamic value rides the GraphQL
  `variables` map, never into the query text; only the `organization`/`user` root
  selector is composed from a closed literal map keyed off the validated
  `owner_type` enum.
- **`composites/_board.py`** — the three `board`-group composites:
  - `gh.composite.project_view` (read) — one GraphQL round-trip returns
    the board's node id, its fields (single-select fields carry their
    `options {id name}`), and its items. This is the ergonomic linchpin:
    it hands back the `project_id` / `field_id` / `option_id` node ids the
    two writes consume, so an agent never shells out to `gh project` to
    discover them. Each item row also carries a **`field_values`** map of
    the item's currently-set fields keyed by field name (e.g.
    `{"Status": "In Progress", "Priority": "high"}`) — the read half of the
    board that answers `/board-status`-shaped "what Status/Priority is #N?"
    questions without a `gh` GraphQL fallback (#2845). The query selects
    each item's `fieldValues` and `_parse_field_values` projects only the
    single-select (`ProjectV2ItemFieldSingleSelectValue.name`) and text
    (`ProjectV2ItemFieldTextValue.text`) value types, dropping the other
    union members (iteration / number / date / repository / labels / ...)
    the same defensive way `_parse_fields` skips unexpected shapes. The
    `fieldValues(first: 20)` bound is a deliberate per-item cap: on the
    live MEHO board the busiest items hold 9 field values and the smaller
    `first: 8` the Task originally sketched was measured to truncate the
    trailing `Track` single-select on every assigned item; per-item
    field-value pagination stays a separate follow-on.
  - `gh.composite.project_item_add` (write) — `addProjectV2ItemById`.
    It first reads the content node (`node(id:)`) and refuses content
    that is not an issue or pull request of the target's repository.
  - `gh.composite.project_item_set_field` (write) —
    `updateProjectV2ItemFieldValue` with a `singleSelectOptionId` value.
    It first reads the board item (`node(id:)`) and refuses an item that
    is not on the target's board, or whose content is not an issue or
    pull request of the target's repository (a draft issue has no
    repository, so it is refused).
- **`composites/_sub_issues.py`** — the two sub-issue writes of the
  `issues` group, both wrapping
  `POST /repos/{owner}/{repo}/issues/{issue_number}/sub_issues`
  (schemas and guidance in `composites/schemas_sub_issues.py`):
  - `gh.composite.sub_issue_add` only adds a link. It reads the child's
    parent first (`GET .../issues/{sub_issue_number}/parent`, a 404
    means none) and refuses a child that has a parent, with a text that
    names that parent and `gh.composite.sub_issue_move`. When that parent
    is the one the call names, the text says the child is already its
    sub-issue and names no other operation. Nothing is written then. Its schema lists no `replace_parent` field. A call that
    sends it, with any value, is refused by name as `invalid_params`
    before any call to GitHub, and the text names
    `gh.composite.sub_issue_move`.
    When another caller links the child between MEHO's read and its
    write, GitHub refuses the write (422). MEHO reads the parent again
    and gives the same refusal: the child got a parent in the meantime.
    Attributes: a change, no delete, can be undone.
  - `gh.composite.sub_issue_move` moves a child that has a parent under
    a new parent: it sends `replace_parent=true`. The old parent can be
    in another repository. MEHO links only inside the target's
    repository, so it cannot always link the child back. Attributes: a
    change, deletes the old link, cannot be undone. An agent grant or
    deny rule for `sub_issue_add` does not cover the move. The rule table gives
    `destructive`; it has no preview with a blast-radius statement yet, so
    it registers at `dangerous` with `requires_approval=True`
    (`operations/level_exceptions.py`). A call waits for approval.
  The caller names the parent (`issue_number`) and the child
  (`sub_issue_number`) by number. MEHO reads the child with
  `GET .../issues/{sub_issue_number}`, checks that the answer comes from
  the target's repository (a moved issue answers from its new one) and
  that it is not a pull request, and sends GitHub the child's database
  `id` from that read. GitHub has no call that finds an issue by its
  database id, so a database id alone could not be checked.
- **`composites/_scope.py`** — the guard of the six ticket writes; see
  "Why ticket writes need no approval" below.

**Governance posture.** Four are `safety_level="safe"` with
`requires_approval=False`. `project_view` is a read. The three writes
(`project_item_add`, `project_item_set_field`, `sub_issue_add`) are
ticket writes: they run at once for every caller, people and agents,
but only inside the target's own repository and board. The rules and the
reasons are in the next section, "Why ticket writes need no approval".
Each write is one mutation, so the dispatcher's `policy_gate` on the
composite governs the whole call; these composites do not call
`enforce_subop_policy` (that seam re-gates *additional* writes a
direct-session composite fans out to).

#### Why ticket writes need no approval

Decision record:
[`docs/decisions/2026-11-02-github-ticket-writes-are-safe.md`](../decisions/2026-11-02-github-ticket-writes-are-safe.md).

Five GitHub writes are `safe` with `requires_approval=False`:

| Write | Operation |
|---|---|
| File an issue | `gh.composite.issue_create` |
| Comment on an issue | `gh.composite.issue_comment` |
| Link a sub-issue | `gh.composite.sub_issue_add` |
| Add an item to a board | `gh.composite.project_item_add` |
| Set a board field | `gh.composite.project_item_set_field` |

The move of a sub-issue (`gh.composite.sub_issue_move`) keeps the two
guards below, but it is `dangerous` with `requires_approval=True`: it
removes a link that MEHO cannot always make again.

Why: since the approval rules of 2026-10-10, a call with a token runs only
`safe` operations at once; every `caution` or higher operation waits until
a person clicks approve in the web interface. A ticket write changes no
infrastructure. If it waited, every agent would stop at every comment.
Every other GitHub operation keeps its risk level, also the raw operations
generated from GitHub's API file.

Two guards make "safe" true:

1. **Only the target's repository and board** (`composites/_scope.py`).
   - The repository comes from the target's `host`
     (`api.github.com/repos/<owner>/<repo>` or `<owner>/<repo>`). A write
     whose `owner`/`repo` is another repository is refused. Names are
     compared without case, as GitHub does.
   - The board comes from the target's `extras.project_id`: the board's
     node id (`project_id` from `project_view`). A board write with another
     `project_id` is refused.
   - `project_item_add` adds only issues and pull requests of the target's
     repository. `project_item_set_field` changes only a board item that
     holds such an issue or pull request; it reads the item first. A
     draft issue has no repository, so its fields cannot be set this
     way. `sub_issue_add` and `sub_issue_move` link only issues of that
     repository.
   - A target with no repository cannot run the six writes. A target with
     no board cannot run the two board writes. The refusal says what to
     set on the target.
   - Each refusal is a `TicketWriteScopeError` (a `ValueError`) raised
     before any call to GitHub; the dispatcher answers `connector_error`
     and writes the audit row.
   - Agent grants and service read scopes still decide which caller may
     run which operation on which target.
2. **Never an infrastructure trigger.**
   - MEHO never reads a ticket's state, label or comment as an
     instruction, and a ticket write never starts a run, a check, an
     approval or an operation in MEHO.
   - `connectors/github/op_classes.py` declares five of them, and
     `composites/_sub_issues.py` the move, as `write` and
     marks them as safe writes (`declare_safe_writes` in
     `meho_backplane.op_classes`; no other connector's op is on that
     list). So "safe" does not mean "read" for
     them: a health check (Sensor) refuses them at create and the check
     runner never runs them (`checks/service.py`, `_safe_tier_floor` in
     `checks/runner.py`); a satellite runner never takes them on its read
     path (`classify_satellite_tier` in `runner/satellite_tier.py` puts
     them in the excluded tier). The audit row and the broadcast event
     still carry the class `write`.
   - The target repository must have no GitHub workflow, webhook or app
     that acts on issue, comment, sub-issue or board events. The probe
     checks the workflow files (see "Workflow check" below).

**Set up a target for ticket writes.**

- Set `host` to `api.github.com/repos/<owner>/<repo>`.
- For the board writes, set `extras.project_id` to the board's node id.
  Read it with `gh.composite.project_view`.
- Probe the target and read `ticket_write_warning` in its fingerprint.
- Check once in the repository settings that no webhook and no installed
  app acts on issue, comment, sub-issue or board events. The connector's
  rights cannot read all of them, so MEHO cannot check this for you.

**Workflow check.** The probe of a target that names one repository
(`workflow_check.py`) lists `.github/workflows/` and reads each `.yml` /
`.yaml` file (at most 100). It reports every workflow whose `on:` names
`issues`, `issue_comment`, `sub_issues`, `project`, `project_card`,
`project_column`, `projects_v2` or `projects_v2_item`. The fingerprint
`extras` carry:

- `workflow_check`: `ok`, `incomplete` (some files could not be read, or
  there are more than 100) or `unknown` (the folder could not be read);
- `ticket_event_workflows`: `[{path, events}]`, or `null` when unknown;
- `ticket_write_warning`: the text to show, or `null`;
- `workflow_check_error`: why the check is incomplete or unknown.

A missing folder (404) means no workflows. Any other failed read is
`unknown`, never "no workflows". Its `workflow_check_error` names only the
error class and HTTP status, never the error text.

The fingerprint refuses a target whose `host` names an `owner/repo` that is
not exactly two plain GitHub names (for example `acme/..`, or
`api.github.com/repos/acme/widgets/actions/secrets`): it answers
`reachable: false` with reason `other` and sends no request.

**End-to-end acceptance.**
`backend/tests/test_github_board_composite_flow.py` drives the full
create → add-to-board → set-Status → link-sub-issue sequence against one
shared connector-session stub (deterministic, runs in the default unit
lane), asserting the board node id threads from `project_view` into the
add + set-field mutations and that the sub-issue link sends the database
id MEHO read for the child's number. Per-handler unit tests live in
`test_connectors_github_composites_board.py` /
`test_connectors_github_composites_sub_issues.py`; registration/posture
assertions are in `test_connectors_github_composites_register.py`. The
ticket-write posture and guards are pinned in
`test_connectors_github_ticket_writes.py`; the health-check refusal in
`test_checks_safe_ticket_writes.py`; the satellite refusal in
`test_runner_satellite_tier.py`; the workflow check in
`test_connectors_github_workflow_check.py`.

### One repository (`gh.composite.repo_view`)

`gh.composite.repo_view` reads one repository with
`GET /repos/{owner}/{repo}` and returns a short summary, not the full
vendor answer: `name`, `full_name`, `owner`, `owner_type`, `visibility`,
`default_branch`, `archived`, `topics`, `open_issues_count`, `pushed_at`
and `permissions`. `permissions` maps GitHub's `pull` / `push` / `admin`
flags to `read` / `write` / `admin`, and is `null` when GitHub does not
report them. `open_issues_count` counts open issues and open pull
requests together, as GitHub does.

- Handler: `repo_view_composite` in `composites/_read.py`. Same
  direct-session substrate as the other reads (`connector._get_json`
  through `mount_op_path`, no `endpoint_descriptor` lookup). A non-2xx
  answer (404 for a repository the identity cannot see) propagates as an
  `httpx.HTTPStatusError`; a payload that is not a JSON object raises
  `RuntimeError`. Both reach the dispatcher's `connector_error` branch.
- Group: `repos`, with its own "when to use" text.
- Posture: `safety_level="safe"`, `requires_approval=False`. It runs at
  once.
- Contract: the registrar row carries `llm_instructions` (`when_to_call`,
  `output_shape`, `next_step`) and one example call with placeholder
  values, so the operation contract check passes with no gap.
- Tests: `test_connectors_github_composites_read.py` drives the handler
  with the saved answer in `tests/data/github_repo_view_response.json`;
  `test_connectors_github_composites_register.py` checks the posture and
  runs the contract rules against the registered row.

### Create a repository in an organisation (`gh.composite.repo_create`)

`gh.composite.repo_create` creates one repository in a GitHub
organisation with `POST /orgs/{org}/repos`. Parameters: `org`, `name`,
optional `description`, `visibility` (`private` when omitted; `public`
only when the caller asks for it by name) and `with_readme` (when true,
GitHub makes a first commit with an empty README, so the default branch
exists at once). The result is small: `status`, `name`, `full_name`,
`owner`, `url`, `visibility`, `default_branch` and a one-sentence
`guidance`.

- Safe to run twice: the handler reads `GET /repos/{org}/{name}` first.
  When the repository exists, it returns `status="unchanged"` with the
  existing repository's facts and writes nothing. Only a 404 on that
  read leads to the create call. Any other error on the read (403, for
  example) propagates, as does an error on the create call (403 when the
  identity may not create repositories there, 422 when GitHub rejects
  the name).
- Names in the request path: `org` and `name` become path parts of the
  two requests. The parameter schema allows letters, digits, `.`, `-`
  and `_` only, so the dispatcher refuses anything else as
  `invalid_params`. The handler checks both again before the first
  request, refuses `.` and `..` (they would point at another API path),
  and percent-encodes the values. `.github` is a valid name.
- Handler: `repo_create_composite` in `composites/_repos.py`. Same
  direct-session substrate as the other composites (`connector._get_json`
  / `connector._post_json` through `mount_op_path`, no
  `endpoint_descriptor` lookup).
- Group: `repos`, shared with `repo_view`.
- Posture: `safety_level="dangerous"`, `requires_approval=True`. Every
  call waits for approval, from a person or from an agent.
- Contract: the registrar row carries `llm_instructions` (`when_to_call`,
  `preconditions`, `output_shape`, `next_step`) and one example call
  (`example-org` / `example-repo`, values that pass the name rule), so
  the operation contract check passes with no gap.
- Tests: `test_connectors_github_composites_repos.py` drives the handler
  with the saved answer in `tests/data/github_repo_create_response.json`
  (and the saved `repo_view` answer for the existing-name path), checks
  the exact request paths, and proves that an unsafe `org` or `name`
  sends no request and fails the parameter schema;
  `test_connectors_github_composites_register.py` checks the posture and
  runs the contract rules against the registered row.

### Git composites: read a branch, read a file tree, commit files

Three hand-written operations in the `git` group replace the raw git calls
people chained by hand (most raw branch reads failed, because the raw call
needs the exact `heads/<branch>` form). All three live in
`composites/_git.py` and use the direct-session substrate, so they work on a
fresh deploy with no gh catalog ingest. Their contracts (parameter schemas,
response schemas, agent guidance and one example each) live in
`composites/schemas_git.py`.

| Operation | What it does | Vendor calls | Risk level |
|---|---|---|---|
| `gh.composite.git_ref_view` | The commit a branch or tag points to. Takes `owner`, `repo`, `name` and `kind` (`branch`, the default, or `tag`). MEHO builds the ref (`heads/<name>` or `tags/<name>`) itself. A missing branch or tag answers `found: false`, not an error. | `GET /repos/{owner}/{repo}/git/ref/{ref}` | `safe`, runs at once |
| `gh.composite.git_tree_view` | The files and folders of a tree: path, type, mode, SHA-1 and size. One level by default; every file with its full path when `recursive` is true. `tree` takes a branch name, a tag name, a commit SHA or a tree SHA. A long list comes back behind a result handle; the agent reads it with `result_query`. `truncated: true` means GitHub cut the list. An answer with no `tree` list or no true/false `truncated` raises. | `GET /repos/{owner}/{repo}/git/trees/{tree_sha}` (`recursive=1` when asked) | `safe`, runs at once |
| `gh.composite.branch_commit_files` | Write one or more text files to an existing branch as one new commit on top of `base_sha`. Takes `owner`, `repo`, `branch`, `base_sha` (the sha `git_ref_view` returned), `message` and `files` (`path` + full `content`). | `GET .../git/ref/heads/{branch}`, `GET /repos/{owner}/{repo}` (node id), `GET .../git/commits/{sha}`, `POST .../git/trees`, `POST .../git/commits`, then the GraphQL `updateRefs` mutation with `beforeOid: base_sha` and `force: false` | `dangerous`, `requires_approval: true`: every call waits for approval |

**How the write stays safe.**

- It builds on `base_sha`, the commit the caller read with `git_ref_view`
  and the approver saw. It never forces. It reads the branch and stops
  unless the branch is at `base_sha`; builds the tree and the commit on
  top of `base_sha`; then moves the branch with GitHub's `updateRefs`
  GraphQL mutation, passing `base_sha` as `beforeOid`. GitHub checks that
  the branch is still at `base_sha` in the same step that moves it, so a
  push or a reset that lands after MEHO's read (for example while the
  call waited for approval) is caught on the server, not by a second read
  that could already be stale. A reset to an older commit is caught too:
  a plain fast-forward check would let the new commit through and put the
  removed commits back. If GitHub rejects the update (stale `beforeOid`,
  or a branch rule), the call reads the branch once more to name where it
  is now and returns `status: precondition_failed` with the reason; the
  branch is not touched. A tree or commit object that was already created
  is unreachable and harmless.
- It checks the request before any call: `owner` and `repo` must be
  GitHub names (letters, digits, `.`, `-` and `_`; not `.` or `..`, so
  `.github` is fine), `branch` must be a safe git ref name (git's
  ref-name rules, no `..`), `base_sha` must be a 40-character SHA-1, and the files must be at
  most 100, 256 KiB per file, 1 MiB in total, UTF-8 text only, with no
  path that starts with `/` or has a `.` or `..` part, and no path twice.
  A bad request returns `status: invalid_request` and nothing is called.
- Every name that goes into a URL path (owner, repo, branch, tag, tree) is
  checked this way in all three operations and then percent-encoded,
  so a branch like `fix#1` reaches GitHub as `heads/fix%231` and a value
  can never point at another API path. The reads raise a `ValueError` on
  a bad name; the write returns `invalid_request`.
- The second read of the commit object (`GET .../git/commits/{sha}`) is
  needed to get the base tree SHA; the create-tree call takes a tree SHA,
  not a commit SHA.
- The approval preview (`composites/_git_preview.py`, registered with
  `register_preview_builder`) shows the repository, the branch, `base_sha`,
  the commit the branch points to right now (one live read), the message,
  and each file's path, size and SHA-256. When the branch is not at
  `base_sha`, the preview says so under `problems`. The preview does not
  show the file content. The approval row keeps the call's parameters,
  content included, only so the call can run after approval; no read view
  shows them. The handler and the preview share `check_commit_request`,
  so the approver reads exactly the list the commit writes and exactly
  the problems that would stop it.

**Result shape of the write.** `{status: committed|precondition_failed|
invalid_request, reason, branch, base_sha, tree_sha, commit_sha, html_url,
file_count, files: [{path, size, sha256}]}`. The scalars are listed under
`llm_instructions.result_scalars`, so they stay in the direct answer when
the file list goes behind a result handle.

**Tests.** `backend/tests/test_connectors_github_composites_git.py` drives
the handlers and the preview with saved responses (no live GitHub),
including the branch-not-at-base_sha, branch-moved, branch-reset-to-an-
older-commit, refused-update and unsafe-name cases.
`backend/tests/test_connectors_github_composites_git_register.py` checks the
risk level and approval flag of each operation, the `git` group, the
preview builder, and that each operation passes the operation contract
rules of `test_operation_contracts.py` with no gap.

### Issues: search, read, file and comment

Four hand-written operations in the `issues` group let an agent or an
add-on work with GitHub issues without the raw generated operations. The
handlers are in `composites/_issues.py`; the schemas and agent guidance are
in `composites/schemas_issues.py`. Like the other composites, they call
GitHub through the connector's own session (through `GitRepo` from
`_git.py`, which checks and percent-encodes the owner and repository), so
they work on a fresh install with no spec import.

| Operation | What it does | GitHub calls | Risk level |
|---|---|---|---|
| `gh.composite.issue_search` | Finds issues in one repository. | `GET /repos/{owner}/{repo}/issues` or `GET /search/issues` | `safe` |
| `gh.composite.issue_view` | One issue: title, text, state, labels, assignees, parent, direct sub-issues, number of comments, and on request the newest comments. | `GET .../issues/{n}`, `.../parent`, `.../sub_issues`, `.../comments` | `safe` |
| `gh.composite.issue_create` | Files one issue in the target's repository. Returns its `number` (for `sub_issue_add`), its `node_id` (for `project_item_add`) and its database `id`. | `POST /repos/{owner}/{repo}/issues` | `safe`, runs at once (ticket write) |
| `gh.composite.issue_comment` | Adds one comment to one issue in the target's repository. | `POST .../issues/{n}/comments` | `safe`, runs at once (ticket write) |

**The two search modes.** Every answer says which mode ran.

- `mode=exact` (the default) uses filters only: `state`, `labels` (all must
  match), `assignee`, `author`, and an optional exact `phrase`. Newest first.
  - Without a phrase, MEHO reads the plain issue list, 100 per page, to the
    end. There is no page cap, so the list is complete. `total_count` is
    null, because this list has no count.
  - With a phrase, MEHO uses GitHub's search with the phrase in double
    quotes, sorted by creation date, and reads up to 1,000 hits.
- `mode=ranked` sends free text (`query`) to GitHub's search and keeps
  GitHub's relevance order. It returns at most `limit` hits (default 30,
  at most 100). Each hit has `suggestion: true`.
- Every answer carries `mode`, `complete`, `total_count`, `count`, `reason`
  (why the list is not complete, or null) and `query` (the search text
  MEHO sent, or null for the plain list).
- `complete` is false when GitHub says the results are incomplete
  (`incomplete_results`), when there are more than 1,000 hits (GitHub's
  search limit), or when a ranked search returned only its limit.
- Pull requests are left out (`is:issue`, or dropped from the plain list)
  unless `include_pull_requests` is true.

**The search stays in the repository.** Every search query starts with
`repo:<owner>/<repo>`. Before any call, MEHO refuses:

- free text or a phrase that holds `repo:`, `org:`, `user:` or `owner:`;
- free text with `OR`, `AND`, `NOT` or brackets;
- a phrase with a double quote, and control characters;
- an assignee or author that is not a GitHub login, and a label with a
  double quote or a comma.

A refused value raises a `ValueError`; GitHub is not called.

**`issue_view` details.** A 404 from `/parent` means the issue has no
parent (`parent: null`). A 404 from `/sub_issues` on a pull request means
no sub-issues; on a plain issue it raises. MEHO reads at most 10 pages of 100
sub-issues; `sub_issues_complete` is false when the last page read was
full. An issue list, search, sub-issue or comment answer in the wrong
shape raises, never reads as "none", and a search answer with no usable
`total_count` or no true/false `incomplete_results` raises too. GitHub
lists comments oldest first, so MEHO reads the last page and, if needed, the page before it, and returns the
newest `comments_limit` comments (0 to 50), oldest of them first.

**The writes.** `issue_create` sends only the fields that were given.
GitHub drops labels and assignees without an error when the identity has
no push access; the answer shows the labels and assignees GitHub really
set. Both writes are ticket writes: `safe`, no approval, and only in the
repository the target names (see "Why ticket writes need no approval").

**Lists.** A long search answer goes behind a result handle. The scalars
(`mode`, `complete`, `total_count`, `count`, `reason`, `query`) are listed
under `llm_instructions.result_scalars`, so they stay in the direct answer.

**Tests.** `backend/tests/test_connectors_github_composites_issues.py`
drives the handlers with saved responses (no live GitHub): both search
modes, a list over several pages, the 1,000-hit limit, the `repo:` prefix
on every query, the refused inputs, the parent and comments of
`issue_view`, and `issue_create` feeding its number to
`sub_issue_add`. `backend/tests/test_connectors_github_composites_issues_register.py`
checks the risk levels, the `issues` group, the operation contract rules,
that each call through the dispatcher writes one audit row, and that a
write to another repository is refused with no call to GitHub.
`backend/tests/test_github_board_composite_flow.py` files its issues with
`issue_create`.

## Key types

- **`GitHubRestConnector`** (`connector.py`) — `HttpConnector` subclass
  with class attributes `product="gh"`, `version="3"`,
  `impl_id="gh-rest"`, `priority=1`. Owns the per-target
  installation-token cache, the per-target PAT cache (both keyed on
  `(tenant_id, id)` from `target_cache_key`), and the `asyncio.Lock` that
  serialises cold-cache mint calls.
- **`GitHubAppCredentials`** (`session.py`) — frozen dataclass of
  `(app_id, private_key_pem, installation_id)`. The Vault-stored
  material; never enters a log event or an `OperationResult`.
- **`GitHubPATCredentials`** (`session.py`) — frozen single-field
  dataclass holding the bearer PAT.
- **`InstallationToken`** (`session.py`) — frozen dataclass carrying the
  minted token plus the monotonic-clock expiry timestamp the cache uses
  for validity decisions.
- **`GitHubTargetLike`** (`session.py`) — runtime-checkable structural
  Protocol with `id`, `tenant_id`, `name`, `host`, `port`, `secret_ref`,
  `auth_model`. Any
  concrete `Target` model satisfying these attributes plugs in unchanged.
- **`GitHubCredentialError`** + four subclasses (`session.py`) — the T11
  envelopes. Each carries a stable `code` attribute
  (`github_app_not_installed`, `github_jwt_mint_failed`,
  `github_installation_token_mint_failed`, `github_rate_limited`).

## What a target needs

Extra setting: `project_id` (optional, the node id of the Projects board). Board writes need it; a target that works only on repositories leaves it empty. Two ways to log in: `app` (`app_id`, `private_key`, `installation_id`) and `token` (`token`, a fine-grained personal access token). MEHO picks the way by the fields in the secret. No test read is declared: every safe read of this connector needs an owner or a repo.
See [connector-target-form.md](connector-target-form.md).

## Control flow

### Registration (import time)

`connectors/github/__init__.py` runs at startup via
`_eager_import_connectors`. It runs these steps:

1. The import of `op_classes.py` declares five ticket writes as
   `write` and as safe writes; `composites/_sub_issues.py` declares the
   move the same way (see "Why ticket writes need no approval").
2. `register_connector("gh", GitHubRestConnector)` — v1 entry. Also
   writes the `("gh", "", "")` wildcard triple into the v2 table.
3. `register_connector_v2(product="gh", version="3",
   impl_id="gh-rest", cls=GitHubRestConnector)` — v2 versioned entry.
4. `register_typed_op_registrar(register_github_typed_operations)` —
   queues an async registrar. Its body is a no-op
   (`GitHubRestConnector.register_operations`); the ingested ops come from
   `meho connector ingest`.
5. The import of the `composites` subpackage queues
   `register_github_composite_operations` (the 14 composites) and
   registers the approval preview of `gh.composite.branch_commit_files`
   (`_git_preview.py`).

The dual registration matches the G0.15-T6 mandatory pattern (also used
by `kubernetes/__init__.py`) so an unfingerprinted `(product="gh",
version=None)` target resolves via the wildcard tie-break while a
fingerprinted target resolves via the versioned entry.

### Auth — boundary (target `auth_model`) and protocol routing

The target row carries `auth_model="shared_service_account"` (or
`None` for legacy rows). The connector boundary accepts that and
rejects every other identity model (`per_user`, `impersonation`)
with `NotImplementedError`. The **upstream credential protocol** — App-installation vs
PAT — is picked one layer down by inspecting the Vault payload's
field shape; G0.16-T2 (#1304) reconciled this with the connector
code after the v0.8.0 dogfood caught the original `auth_model`-
driven routing rejecting every legal target.

```
auth_headers(target, operator)
  └── reject empty operator.raw_jwt (defence in depth)
  └── reject auth_model ∉ {shared_service_account, None}
        → NotImplementedError naming target + bad value
  └── _auth_token(target, operator)
        └── lock
        └── cache hit (installation or PAT)
              → this caller's own Vault read once (SecretReaders)
              → return cached
        └── credentials_loader(target, operator)
              └── (default) load_github_credentials_from_vault
                    └── load_vault_secret_data (single KV-v2 read)
                    └── inspect fields:
                         {app_id, private_key, installation_id} present
                            → GitHubAppCredentials
                         {token} present (and no App fields)
                            → GitHubPATCredentials
                         neither
                            → GitHubAmbiguousVaultPayloadError
        └── isinstance(creds, GitHubAppCredentials):
              → _mint_and_cache_installation_token
                  → mint_github_app_jwt(app_id, private_key_pem)
                      → 540-second RS256 JWT (10-min cap minus skew)
                  → exchange_jwt_for_installation_token(jwt, install_id)
                      → POST /app/installations/{id}/access_tokens
                      → InstallationToken with monotonic expiry
                  → cache, return token
        └── isinstance(creds, GitHubPATCredentials):
              → cache, return token (no JWT, no mint, no exchange)
  └── return {"Authorization": "Bearer <token>", ...}
```

The App-path 50-minute cache window means a typical operator
session of ~50 dispatch calls pays the JWT/installation-token
round-trip exactly once per target. The PAT-path cache lives for
the connector instance lifetime — operator-managed expiry, no
MEHO-side refresh dance. Re-reads only on cold cache (restart /
`aclose`, the App-path window expiring, or `invalidate_credentials`).

`invalidate_credentials(target)` drops both kept tokens for one target.
Two callers use it: the dispatcher after a failed login, and the target
update route after a change to the target's connection fields (#3879).
So a new or narrower credential works on the next call, not after the
kept token expires.

### Fingerprint

`fingerprint(target)` synthesises a system operator (per
`synthesise_system_operator` — non-empty placeholder JWT so the cache
fast-path admits the probe, but the live Vault loader still fails
closed) and inspects `target.host`:

- `host="api.github.com"` (or any bare host without a `/`) →
  `GET /user/installations`. Returns total count + first installation's
  `installation_id`, `installation_account`, `app_slug`, `target_type`,
  `permissions`.
- `host="api.github.com/repos/<owner>/<repo>"` (or `api.github.com/<owner>/<repo>`)
  → `GET /repos/{owner}/{repo}`. Returns repo identity (`full_name`,
  `id`, `private`, `default_branch`) + owner identity (`login`, `type`),
  plus the workflow check of the ticket writes (`workflow_check`,
  `ticket_event_workflows`, `ticket_write_warning`; see "Workflow check").

Transport / credential failures surface as `reachable=False` with both
a `reason`, the exception's class name and the reason in `extras["error"]`
(never the error's text), and the structured T11
`extras["error_code"]` (when a `GitHubCredentialError` fired) so the
operator can branch programmatically.

### Execute

`execute()` is a stub in T1: every `op_id` returns the dispatcher's
canonical `unknown_op` envelope (via `result_unknown_op` in
`operations/_errors.py`). T3 ships the catalog rows + their dispatcher
wiring.

### Pagination hint for ingested issue lists (#3676)

`pagination_hints.py` holds `GH_ISSUE_LIST_PAGINATION_HINT`, a curated
`PaginationHint` for the ingested op `GET:/repos/{owner}/{repo}/issues`
(`GH_ISSUE_LIST_OP_ID`). GitHub returns one page per call (`per_page`
default 30, max 100; `page` default 1) and names the next page only in
the `Link` header. Ingested rows have no `llm_instructions`, so a
reduced issue list would otherwise tell the agent nothing about paging.

The hint is not applied automatically. An operator adds it to the
deployment's ingested row through the operator-review `edit_op` path, as
`llm_instructions["pagination_hint"]`. Result reduction then puts its
`params` (`per_page`, `page`, `state`, `since`) and `example_next_call`
into `fetch_more.native_pagination`. The hint only says how to ask for
the next page. The stored handle keeps `source_coverage=unknown` (see
[result-spill.md](result-spill.md)).

The `example_next_call` is a template, not a ready call. It names every
argument `call_operation` needs (`connector_id`, `op_id`, `params`) with
placeholders for `connector_id`, `owner` and `repo`. Its `assumes` text
says the example stands for a first call with `state=open` and
`per_page=100`. The agent must repeat its own first call unchanged and
add 1 to `page` only. Changing `per_page` or a filter between pages
skips or repeats rows.

## Dependencies

- **`HttpConnector`** (`connectors/adapters/http.py`) — pooled
  `httpx.AsyncClient` per target, retry policy for idempotent verbs,
  `_request_json` / `_get_json` / `_post_json` helpers.
- **`load_basic_credentials`** (`connectors/_shared/vault_creds.py`) —
  shared operator-context Vault KV-v2 read with the no-secret-in-logs
  discipline and the two-phase error contract. Used by the
  individual App / PAT loaders kept so tests can pass their own
  loader.
- **`load_vault_secret_data`** (`connectors/_shared/vault_creds.py`) —
  the same Vault read primitive, but returning the raw KV-v2 data
  dict without named-field extraction. Used by
  `load_github_credentials_from_vault` for the single-read +
  payload-shape inspection pattern G0.16-T2 (#1304) introduced.
- **`synthesise_system_operator`** (`connectors/_shared/system_operator.py`)
  — non-empty placeholder JWT for the fingerprint / probe paths that
  pre-date a real operator.
- **PyJWT 2.x with the `[crypto]` extra** (`pyproject.toml`) —
  `jwt.encode(payload, key, algorithm="RS256")`. RS256 signing requires
  the `cryptography` backend, which the extra pulls in (already a dev
  dep for the test fakes; the runtime extra makes the dependency
  explicit at install time).
- **Registry v1 + v2** (`connectors/registry.py`) — `register_connector`
  for the wildcard side, `register_connector_v2` for the versioned
  side. The G0.15-T6 mandatory pattern.

## Known issues

- **No GHES support** — github.com only for v0.x. A future GHES target
  would need a per-target `api_base_url` override (the `_BASE_URL` class
  attribute drives the httpx pool's base URL today); the connector's
  shape doesn't preclude it, but the work is deferred per the
  Initiative #1220 scope.
- **`/user/installations` lists from the App identity, not the
  operator's** — the v0.x design choice: the App is the audit-attributable
  identity (per G11.2-T6c's keycloak-CIMD onramp). An operator viewing
  installation metadata sees what the App can reach, not what their
  personal GitHub account can reach. Operators wanting personal-account
  visibility use `gh` CLI on their workstation.
- **Token caches are keyed per target row** — both caches use
  `(tenant_id, id)` from `target_cache_key`, so two tenants with a target
  of the same name never share a token. A cached token is handed to a
  caller only after that caller's own Vault read of the target's secret
  passed once in this process.
- **PAT cache does not respect upstream expiry** — MEHO re-reads a PAT
  from Vault only on a cold cache. After rotating a PAT, update the
  target's connection fields (the update route drops the kept token), or
  let the next failed login drop it, or restart. The G3.11 follow-up Tasks can introduce a
  Vault-stored expiry hint if operators report this as a friction
  point; not pre-built.

## References

- **Task:** [#1221](https://github.com/evoila/meho/issues/1221) (G3.11-T1)
- **Parent Initiative:** [#1220](https://github.com/evoila/meho/issues/1220)
  (G3.11 — gh-rest typed connector)
- **Parent Goal:** [#214](https://github.com/evoila/meho/issues/214)
  (Connector parity with ClaudeVCF wrapper set)
- **Error message convention:**
  [docs/codebase/error-message-shape.md](error-message-shape.md) (T11
  #1141)
- **G0.15-T6 wildcard registration pattern:**
  `connectors/kubernetes/__init__.py` (the mandatory dual-registration
  precedent).
- **GitHub Apps documentation:**
  https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app
- **PyJWT documentation:** https://pyjwt.readthedocs.io/ (RS256
  encoding with private-key signing).
- **GitHub rate-limit policy:**
  https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
- **Sibling Tasks (Initiative #1220):**
  - T2 [#1222](https://github.com/evoila/meho/issues/1222) — App
    credential operator runbook.
  - T3 [#1223](https://github.com/evoila/meho/issues/1223) — `gh/v3`
    catalog entry + Layer-2 ingest acceptance.
  - T4 [#1224](https://github.com/evoila/meho/issues/1224) — first L1
    composite `gh.composite.pr_status_summary`.
  - T5 [#1225](https://github.com/evoila/meho/issues/1225) —
    `requires_approval=true` on 4 write ops.
  - T6 [#1226](https://github.com/evoila/meho/issues/1226) — connector
    operator runbook
    ([`docs/cross-repo/github-connector.md`](../cross-repo/github-connector.md)).
