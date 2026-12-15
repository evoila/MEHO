# Contributing to MEHO

Thanks for your interest in contributing to MEHO. This project ships
in the open, runs against real infrastructure on every change, and
takes review seriously. The sections below describe the development
loop, the conventions every PR is held to, and how the two-repo
coordination model works.

## How we develop: the dogfood loop

`evoila/meho` (this repo — public, all code) is coupled to evoila's own
lab. The lab runs MEHO against real systems; its manifests and runbooks
live in a private repo. Every feature ships first to the lab; operator feedback
loops back into `evoila/meho` via PRs. The discipline is: features
merge against **real-target deploys**, not mocks.

When you propose a feature touching the deploy contract (image, chart,
or CLI), expect a coupled discussion thread on the lab side —
that's not a side conversation, it's how we measure done. The
[`deploy/values-examples/values-example-lab.yaml`](./deploy/values-examples/values-example-lab.yaml)
in this repo is the sanitized template; the actual live values file
lives on the consumer side and only flips green once both sides agree
the contract is right.

## Public from day 1, deliberately

This repo is OSS and public from the first commit. We never quarantine work
here under "private until ready" reasoning. Either it ships in public
from the start, or it stays in the maintainers' private planning repo
(planning issues and sensitive operator material only — **no code**).

If you're nervous about something being "not ready enough" for public —
file a **draft PR**. The review thread is the conversation, not a
release. The codebase walkthroughs at
[`docs/codebase/`](./docs/codebase/) are the closest thing we have to
"here's what shipped so far"; they're updated as part of the PR that
introduces the change, never after the fact.

## Coordination with the lab

For features that touch the deploy contract (image, chart, CLI),
expect this flow:

1. Issue filed on `evoila/meho`. Issues form a Goal → Initiative →
   Task hierarchy, marked with the `goal`, `initiative` and `task`
   labels; the Task is what a PR closes.
2. A lab-side issue captures the lab's prerequisites (kubeconfig,
   RBAC, ExternalSecret manifests, …).
3. PR opens against `evoila/meho` with `Closes #<task>` referencing
   the Task.
4. PR merges only when CI is green **and** the lab side has merged
   the manifests that the new chart version requires.

For features that are purely backplane-internal (audit format,
federation internals, observability wiring), no lab-side issue
is needed — but a heads-up to the lab operators is courteous.

## Development setup

The repo ships three independently buildable artefacts. Each has a
local-dev loop documented in its own README; this section is the
index.

| Artefact | Language | Local-dev README |
| --- | --- | --- |
| Backplane | Python 3.14 + FastAPI | [`backend/README.md`](./backend/README.md) — `uv sync`, pytest layout |
| Helm chart | YAML + Helm 3 | [`deploy/charts/meho/`](./deploy/charts/meho/) — `helm template`, `helm lint`; [`deploy/values-examples/README.md`](./deploy/values-examples/README.md) covers the install flow |
| Operator CLI | Go (version in `cli/go.mod`) | [`cli/README.md`](./cli/README.md) — `go build`, oapi-codegen wiring, `meho version` smoke |

To exercise the full deploy contract on your laptop, follow the
**Deploy → Local (kind, ~5 min)** section in [`README.md`](./README.md).
That path skips real Vault + Keycloak (operator identity is faked) but
runs the chart's install plumbing — pre-install migration Job, the
Deployment, the Valkey broadcast subchart — against a real Kubernetes
API.

For real federation work, use the existing-Kubernetes install in
[`README.md`](./README.md): there the chart brings its own Keycloak and
OpenBao.

To work on the web console under `/ui/`, follow
[Run the web console](./backend/README.md#run-the-web-console) in
`backend/README.md`, then read
[Working on the web console](#working-on-the-web-console) below.

## Working on the web console

The console is under `backend/src/meho_backplane/ui/`. Pages are built on
the server with Jinja templates, HTMX and Alpine, and styled with
Tailwind and DaisyUI. There is no single-page app here, and we are not
building one.

To open it on your own machine, see
[Run the web console](./backend/README.md#run-the-web-console). The full
list of rules, with the reasons for them, is in
[`docs/codebase/ui-conventions.md`](./docs/codebase/ui-conventions.md).

**Use the shared pieces, do not write new raw markup.** A button, a badge
or an alert should come from a shared template macro, not from classes
typed out by hand. The macros come from the `meho-ui` package:
`{% from "_components.html" import badge, button %}`.
`ui/templates/event_source/form.html` imports `button` on its first
line. Do not write new raw button, badge or dialog markup. If the macro
cannot do what a page needs, open an issue here that says what the page
needs, rather than writing the markup by hand.

**Some DaisyUI classes do nothing.** DaisyUI 5 removed `form-control`,
`label-text`, `label-text-alt`, `input-bordered`, `select-bordered` and
`textarea-bordered`. They produce no CSS at all, but many older templates
still have them, so copying a template copies them too. Do not use them
in new markup. What to write instead is in
[`ui-conventions.md`](./docs/codebase/ui-conventions.md#six-daisyui-classes-compile-to-nothing).

**Show a time as `YYYY-MM-DD HH:MM UTC`.** Pass a time from the database
through `as_utc` from `meho_backplane.db.timestamps` first: SQLite (dev
and tests) returns it without a time zone. Do not write another helper,
and do not import one from another page's module. Then print it in a
`<time>` element:

```jinja
<time datetime="{{ created_at.isoformat() }}">{{ created_at.strftime("%Y-%m-%d %H:%M UTC") }}</time>
```

**Restart the server after you switch branches**, if you run it without
`--reload`. Templates are read from disk on every page, but Python
modules load once at start, so an old process serves the new templates
with the old code. A 500 such as `'errors' is undefined` right after a
branch switch usually means an old process, not a bug on the branch.
`backend/dev/run.sh` uses `--reload`, which avoids most of this, but it
does not run the migrations again: restart `run.sh` after you pull.

**In a pull request:**

- Add before and after screenshots for any change you can see.
- A pull request that only moves code must not change how a page looks.
- A bug fix comes with a test that fails before the fix and passes after
  it.
- No JavaScript inside a template: no `onclick="..."`, no `<script>`
  block with logic in it. Put the code in a file under `static/src/app/`
  and load it.

## Pull request flow

1. **Branch from `main`.** Convention: `feat/<issue#>-<slug>`,
   `fix/<issue#>-<slug>`, `chore/<slug>`, etc. The `<issue#>` is the
   number of the Task on `evoila/meho`.
2. **Make your change.** Stay in scope — adjacent findings go into
   the PR description, not stealth commits. Do not edit
   `CHANGELOG.md`. The release pull request adds the line for your
   change (see
   [`docs/RELEASING.md`](./docs/RELEASING.md#2-roll-the-changelog--the-load-bearing-step),
   step 2).
3. **Sign every commit** with `git commit -s` (see
   [Developer Certificate of Origin](#developer-certificate-of-origin)).
4. **Conventional Commits** in the subject:
   `feat(connector): ...`, `fix(policy): ...`, `chore(ci): ...`,
   `docs(readme): ...`. The pre-commit `conventional-pre-commit`
   hook enforces this on `commit-msg`.
5. **Reference the Task** in the PR body with
   `Closes #<task-number>` (or `Refs #<n>` for partial work).
6. **Push, open a PR** targeting `main` on `evoila/meho`.
7. **CI must pass** — every required check is green; no overrides.
8. **Claude review** is the review of record on every PR — the
   in-house review pass (`/auto-review-pr` in auto-runs,
   `/review-pr-slim` interactively); address the findings or document
   why a finding is wrong inline. Reviewers (people, Claude, Codex) do
   not ask for CHANGELOG lines in a code pull request.
9. **Maintainer review** approves the human side. Reviews on
   `evoila/meho` are mandatory.
10. **Squash merge.** The PR title (which becomes the merge commit
    subject) is what shows up in `git log` on `main`.

### Who approves

Any maintainer with write access, or the MEHO review bot, may approve a
pull request. A pull request that changes a decision record, the
approval rules or a security default also needs the project owner's
approval. Authors cannot approve their own pull request: `main` needs
one approval from someone else, given after the last push.

### Pull requests from forks

A pull request from a fork gets less CI than one from a branch in this
repository. Our own runners must not run code from a fork, so the jobs
on them skip.

CI on a fork pull request starts only after a maintainer approves the
workflow run on the pull request page.

What runs on a fork pull request:

- Change detection, lint and type check (ruff + mypy), Go lint and
  tests, the CLI API snapshot check and the Helm checks. They run on
  GitHub-hosted runners. Lint and type check skip when the diff changes
  only docs or no backend code.
- The required check "Python (ruff + mypy + pytest)" runs too. Its job
  summary says that the unit tests did not run. It fails when lint
  fails, and when lint did not run for a diff with backend code.

What does not run:

- The unit test shards, the integration tests, the migration tests and
  the coverage jobs. They use our own runners and show as skipped. A
  skipped job counts as green, so **green here does not mean the tests
  passed**.

The merge queue runs the full matrix on the exact code that will land on
`main`. But a reviewer should see test results before that. What a
maintainer does before merge:

1. Look at the changed files first. The CI result of a fork pull
   request counts only when the pull request changes nothing under
   `.github/`, `scripts/ci/` and `backend/tests/_unit_*.py`. If it
   changes one of them, read that change first. Take the commands from
   this guide, not from the job summary.
2. Read the change, and note the full SHA of the commit you read. The
   next step pushes it to a branch in this repository. Then the
   workflow files of that commit run with this repository's settings
   and secrets, on our own runners. A push of a commit that changes a
   file under `.github/workflows/` needs a token with the `workflow`
   scope.
3. Push the exact commit you read, by its full SHA, to a branch in this
   repository, for example `ci/pr-<number>`. Do not push the branch of
   the fork: it may have a newer commit that you did not read. Then
   open a draft pull request from that branch to `main`. CI runs only
   on pull requests (and in the merge queue), so a pushed branch alone
   starts nothing. The draft pull request runs the full matrix:

   ```bash
   git fetch origin pull/<number>/head
   git push origin <full-sha>:refs/heads/ci/pr-<number>
   gh pr create --draft --base main --head ci/pr-<number> \
     --title "CI run for #<number>" --body "CI only. Do not merge."
   ```

4. Link that CI run in the review of the fork pull request.
5. If you cannot push the branch, run ruff, mypy and the tests of the
   changed code on your machine and write the result in the review.
6. When the review is done, close the draft pull request and delete
   the `ci/pr-<number>` branch.

## Code style

Each language has a fixed toolchain. CI runs the same tools — no
"works on my machine" surprises.

- **Python (backplane, tests):** `ruff check` + `ruff format` are the
  format-and-lint pair. `mypy` in strict mode checks the types. The
  versions live in [`backend/pyproject.toml`](./backend/pyproject.toml)
  under the `dev` group (and in `backend/uv.lock`). The pre-commit hook
  does not run ruff or mypy. Only CI runs them. Run them yourself in
  `backend/` before you push: `uv run ruff check src/ tests/`,
  `uv run ruff format --check src/ tests/` and `uv run mypy src/`.
- **Go (operator CLI):** `gofmt -s` + `golangci-lint run` from
  [`cli/.golangci.yml`](./cli/.golangci.yml). `go vet` is part of the
  same pipeline. Generated code (oapi-codegen output) is checked in
  and excluded from lint.
- **YAML, Markdown, JSON:** trailing-whitespace, end-of-file-fixer,
  and `check-yaml` / `check-json` from the pre-commit hooks repo
  catch the common formatting traps.
- **Secrets:** the pre-commit hook runs `gitleaks` on the lines a
  commit adds. CI also runs `gitleaks` on the whole tree for every
  pull request. A test needs a made-up secret? Put a
  `# gitleaks:allow` comment on the line of the value. Do not add
  lines to a `.gitleaksignore` file: those lines name a line number,
  so they break when the value moves.

The full pre-commit config lives at
[`.pre-commit-config.yaml`](./.pre-commit-config.yaml). Install hooks
locally with `pre-commit install --install-hooks` (and re-run them on
the whole tree with `pre-commit run --all-files` if you need to
verify a clean baseline).

## Where new code goes

Add a feature in new files. Do not add lines to a list that every feature
edits, such as one long list of operations, imports or test ids. Two pull
requests that add to the same list conflict. The rules and examples are on
[How code is organised so pull requests do not conflict](./docs/codebase/how-code-is-organised.md).

## Write in plain English

Many people who work on MEHO read English as a second language. Write so
that they understand you on the first read. This applies to issues, pull
requests, commit messages, code comments and docs.

- Use short sentences and common words.
- Say what happens, not only the internal name of a thing. If you use a
  technical term, explain it the first time.
- Put the most important point first: what changes, why, and what the
  reader must do.
- Describe the outcome: what will be true when the work is done.
- Use short lists instead of long paragraphs.
- Do not write how many operations exist, and do not list every operation
  name, in docs or code comments. Such text goes stale, and every new
  operation then edits the same line. Readers get the list from
  `list_operation_groups` and `search_operations`.

## Internal names in your change

A CI check, `Private name check`, fails a pull request when a line it adds
holds a word of a private list of internal names. The list is a secret and
is not in this repository. The log shows the file and the line number, but
never the word. Ask a maintainer which word it is, then write the line
again without it. A pull request from a fork is checked in the merge queue,
because a fork gets no secrets.

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by: Your Name <your@email>`
trailer. Use:

```bash
git commit -s -m "feat(scope): your message"
```

`git commit -s` adds the trailer automatically using your configured
`user.name` and `user.email` (set these once globally with
`git config --global user.name "..."` /
`git config --global user.email "..."`).

The [DCO bot](https://github.com/apps/dco) checks every PR on
`evoila/meho`. A missing `Signed-off-by:` on any commit fails the
`DCO` required check, which blocks merge under main branch protection.

Backfilling a missed sign-off does **not** require rewriting history:
[`.github/dco.yml`](./.github/dco.yml) enables the DCO app's
*individual remediation commits* (see
[`docs/decisions/automation-review-identity.md`](./docs/decisions/automation-review-identity.md)).
Push a follow-up commit — itself signed off — whose body contains one
line per unsigned commit, in exactly this form:

```bash
git commit -s --allow-empty \
  -m "DCO remediation" \
  -m "I, Your Name <your@email>, hereby add my Signed-off-by to this commit: <full-sha>"
```

The name/email must match the unsigned commit's author, and `<full-sha>`
is that commit's hash. The DCO check re-runs and turns green without a
force-push. Rewriting instead (`git commit --amend --signoff`, or
`git rebase --signoff <base>` for a range, then
`git push --force-with-lease`) still works but destroys review anchors
on an open PR; the easier discipline is to make `-s` the default.

There is no CLA. Apache 2.0 §5 ("inbound = outbound": contributions
flow in under the same Apache 2.0 terms the project ships under) plus
the DCO trailer is the full contributor agreement. The DCO trailer
asserts that you have the right to submit the contribution under the
project's license; the DCO bot enforces presence on every commit
landing on `main`.

## Code of conduct

See [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md).

## Opening an issue

On the website, every issue starts from a form. There is no blank issue.

- A bug or a feature request from the team names its parent Initiative.
- Not on the team? Use the form "Report a problem". It needs no parent.
- The team sorts each report into the plan within one working day.

Use the issue templates at
<https://github.com/evoila/meho/issues/new/choose>. For bugs that
relate to the deploy contract (chart misbehaviour, CLI flag
regression, image start-failure), attach: chart version, image tag,
`kubectl get pods -n meho`, and the relevant pod logs.

For broader proposals (new connector, new policy primitive, deploy
flow change), start with the form "Report a problem" or a thread in
[GitHub Discussions](https://github.com/evoila/meho/discussions).
Maintainers turn an accepted proposal into a Goal → Initiative → Task
hierarchy on `evoila/meho`, and a PR closes one of the Tasks.

## Security

Vulnerabilities: see [`SECURITY.md`](./SECURITY.md). Do not file
public issues for security problems — the file documents the
private reporting channel.
