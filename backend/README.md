# meho-backplane

The MEHO governance-layer backplane (Python / FastAPI). v0.1 ships a
minimum-viable chassis only — health, version, readiness, metrics, and
authn/authz federation are layered on by Tasks #19, #20 and the G2.2 /
G2.3 Initiatives.

Stack choices are locked in ADR
0004
(Python / FastAPI / Pydantic v2 / SQLAlchemy 2.x async / Alembic).

## Layout

```text
backend/
├── pyproject.toml              # uv-managed; locks deps + tool configs
├── Dockerfile                  # multi-stage uv build, non-root uid 1001
├── .dockerignore
├── src/
│   └── meho_backplane/
│       ├── __init__.py         # __version__ marker
│       └── main.py             # FastAPI `app`, root identity route
└── tests/
    └── cross/
        └── test_app_starts.py
```

The `src/`-layout convention prevents tests from accidentally
importing the in-tree source — they only resolve the installed
package.

## Run locally

Requires [uv](https://docs.astral.sh/uv/) and Python 3.14. The file
`.python-version` pins 3.14, so `uv sync` uses an installed 3.14 or
downloads one. CI uses the same Python and pins uv to a fixed version.

```bash
cd backend/
uv sync                                              # resolves deps from uv.lock
uv run ruff check src/ tests/                        # lint
uv run ruff format --check src/ tests/               # format check
uv run mypy src/                                     # type-check
uv run pytest -x                                     # unit tests

uv run uvicorn meho_backplane.main:app --port 8000   # boot the app
curl -s localhost:8000/ | jq .                       # → {"name":"meho-backplane","version":"0.1.0-dev"}
```

This app has no login, so the web console under `/ui/` does not open on
it. To work on the console, use the next section.

## Run the web console

`dev/run.sh` runs the console on your own machine with a dev login in
place of Keycloak. It migrates a local SQLite database, starts the
Tailwind watcher and starts the server on port 8800 with `--reload`.

Run every command in this section in the `backend/` folder. From the
repo root:

```bash
cd backend/
```

### What you need

- **uv**, as in [Run locally](#run-locally).
- **bash.** `run.sh` is a bash script. On Windows, use WSL and follow the
  Linux steps.
- **The standalone Tailwind binary**, version 4.3.0, the version the
  `Dockerfile` builds with. Download it once into `dev/bin/` (ignored by
  git). On a Mac with Apple silicon:

  ```bash
  curl -fsSL -o dev/bin/tailwindcss --create-dirs \
    https://github.com/tailwindlabs/tailwindcss/releases/download/v4.3.0/tailwindcss-macos-arm64 \
    && chmod +x dev/bin/tailwindcss
  ```

  On other machines, replace `tailwindcss-macos-arm64` with
  `tailwindcss-macos-x64`, `tailwindcss-linux-x64` or
  `tailwindcss-linux-arm64` (also for WSL).

  Do not use the Homebrew `tailwindcss`. It is the npm package and runs
  under Node, not the standalone binary, and it breaks on the DaisyUI
  plugin the console keeps in the repo (`@plugin "./vendor/daisyui.js"`
  in `static/src/styles.css`).
- **Redis, optional.** The console starts and its pages load without it;
  only the live event feed stays empty. For the feed, run Redis in Docker
  on port 6380:

  ```bash
  docker run -d --name meho-redis-dev -p 6380:6379 redis:7-alpine
  ```

  `run.sh` tries to start this container again on every run. It says
  nothing when that fails, for example when Docker is not running.
  `docker ps` shows whether the container is up.

### Steps

1. Install the dependencies. The first time, this downloads Python 3.14
   and every package, which can take a few minutes:

   ```bash
   uv sync
   ```

2. Copy the example environment file:

   ```bash
   cp dev/.env.dev.example dev/.env.dev
   ```

3. Make a key for the console session:

   ```bash
   uv run python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

   Paste it after `UI_SESSION_ENCRYPTION_KEY=` in `dev/.env.dev`. Without
   it the server starts, but the login fails. The file says what each of
   the other values is for; the defaults work.
4. Start the loop:

   ```bash
   bash dev/run.sh
   ```

   The script finds its own folder, so from the repo root
   `bash backend/dev/run.sh` works too. The first start creates
   `dev/meho-dev.db` and runs every migration, which takes about a
   minute before the server answers.

   Start-up logs some warnings that are expected in this dev setup, such
   as `embedding_preload_failed`, `params_hash_key_missing` and
   `approval_release_binding_off`. They do not stop the console from
   working.
5. Open <http://localhost:8800/ui/>. Use `localhost`, not `127.0.0.1`:
   the console refuses forms from an address other than `BACKPLANE_URL`.
   The page sends you through `/dev/login`, which makes a session for a
   dev operator and brings you back.

### The dev login

- `/dev/login` signs you in as "Dev Operator".
  `http://localhost:8800/dev/login?name=Ada%20Lovelace` picks another
  display name. `?name=` gives a session with no name, like a login token
  without a `name` claim; the top bar then shows "Account".
- The session cookie is called `__Host-meho_session`. The `__Host-`
  prefix needs a secure cookie, so use a browser that treats
  `http://localhost` as secure, such as Chrome or Firefox. If the browser
  drops the cookie, every page sends you back to the login and you get a
  "too many redirects" error.
- The dev login lives in `dev/devserver.py`, outside `src/`, so it is
  never part of the package or the image.

### After you pull or switch branches

- `--reload` restarts the server when Python files change, but it does
  not run `run.sh` again, so it does not migrate. After you pull new
  migrations, stop `run.sh` and start it again. If you start the server
  by hand instead of with `run.sh`, run `uv run alembic upgrade head`
  first.
- If you run the server without `--reload`, restart it after every branch
  switch. Templates are read from disk on every page, but Python modules
  load once at start, so an old process serves the new branch's templates
  with the old branch's code. A 500 such as `'errors' is undefined` right
  after a branch switch usually means an old process, not a bug on the
  branch.
- On a database that is ahead of the branch (after you switch to an
  older branch), the migration prints `migration_skipped` and the server
  starts anyway. If `run.sh` stops with `migration_failed`, your
  `dev/meho-dev.db` no longer matches the migrations. Move it aside and
  `run.sh` builds a new one.

How to write console pages is in
[CONTRIBUTING.md](../CONTRIBUTING.md#working-on-the-web-console).

## Browser tests of the console

`make e2e`, from the repository root. It walks the console the way a
person opens it for the first time: sign in, open every surface the side
menu offers, open the user menu, open a dialog, sign out.

```bash
make e2e
```

### What you need

- **Nothing set up by hand.** The tests make their own database in a
  temporary directory, migrate it, start the console on a free port and
  stop it afterwards. Your own `dev/meho-dev.db` is never opened, and no
  Keycloak, Redis or Docker has to be running.
- **A browser.** `make e2e` runs `playwright install chromium` first,
  which downloads it once into a per-user cache. On a bare Linux machine
  Chromium also needs system libraries it does not bring: if it refuses
  to start, `uv run playwright install --with-deps chromium` installs
  those too and needs root.
- **The first run takes a few minutes.** The console writes every
  connector's operations into the fresh database before it answers, and
  that is most of the wall-clock. The database is made once per run, not
  once per test.

### What they are, and are not

- They are a breadth test: they catch a page that fails to open, or that
  throws in the browser. What each page *says* is checked by the route
  tests in `tests/test_ui_*.py`, which are quicker and more exact.
- They do not run in the normal test sweep. The tests carry the `e2e`
  marker and the default options leave that marker out, so `uv run
  pytest` never tries to start a browser. `make e2e` is what runs them.
- The surfaces are read from the side menu as rendered, not from a list
  in the test, so a new surface is walked the day it appears.

## Build and run the container

```bash
cd backend/
docker build -t meho-backplane:dev .
docker run --rm -d -p 8000:8000 --name meho-backplane meho-backplane:dev
curl -s localhost:8000/ | jq .
docker exec meho-backplane id -u                     # → 1001
docker rm -f meho-backplane
```

The image runs as **uid 1001** in the root group (gid 0) so the
runtime filesystem can stay read-only when the orchestrator sets
`readOnlyRootFilesystem: true` (configured in the Helm chart in
G2.5). The base image is `python:3.12-slim` pinned by manifest-list
digest (see `Dockerfile` — `ARG PYTHON_BASE_DIGEST`); the runtime
stage contains only the locked virtualenv, no build tools.

## Multi-arch build (linux/amd64 + linux/arm64)

The image is published for both `linux/amd64` (Hetzner deploy target)
and `linux/arm64` (Apple Silicon developer machines). Building the
manifest list locally requires `docker buildx` with QEMU registered
for the non-native architecture.

```bash
cd backend/

# One-time: register QEMU for cross-arch emulation on an amd64 host
# (and create a dedicated builder so the default builder stays
# untouched).
docker run --privileged --rm tonistiigi/binfmt --install all
docker buildx create --use --name meho-builder

# Build both architectures into a manifest list. `--load` only works
# with a single platform — to inspect both archs locally, push to a
# local registry or omit `--load` and use `buildx imagetools` after
# pushing to a registry.
docker buildx build \
  --platform=linux/amd64,linux/arm64 \
  --build-arg GIT_SHA=$(git rev-parse HEAD) \
  --build-arg BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) \
  -t meho-backplane:multiarch-test \
  --output=type=image,push=false \
  .

# Inspect the manifest list (after pushing to a registry — buildx
# does not write multi-arch manifests to the local docker daemon).
docker buildx imagetools inspect meho-backplane:multiarch-test

# Per-arch single-platform builds (loadable into the local daemon):
docker buildx build --platform=linux/amd64 --load -t meho-backplane:amd64 .
docker buildx build --platform=linux/arm64 --load -t meho-backplane:arm64 .

# Smoke-test the resulting image — `platform.machine()` is the arch
# Python sees, which matches the build platform.
docker run --rm --platform=linux/amd64 meho-backplane:amd64 \
  python -c "import platform; print(platform.machine())"     # → x86_64
docker run --rm --platform=linux/arm64 meho-backplane:arm64 \
  python -c "import platform; print(platform.machine())"     # → aarch64
```

**Expect arm64 builds on an amd64 host to take 3–5× longer than the
native amd64 build** — QEMU user-mode emulation translates every
guest instruction, and `uv`'s wheel-install step is heavy on
compiled extensions (`asyncpg`, `cryptography`, `pydantic-core`).
The CI pipeline (G2.4-T2) runs both architectures in parallel jobs
so wall-clock time is bounded by the slower job, not the sum.
`docs/codebase/backend.md` records the cost detail and the refresh
policy for `PYTHON_BASE_DIGEST`.

## Verifying image signatures

Every image published to `ghcr.io/evoila/meho` from `.github/workflows/image.yml`
is signed with [cosign](https://github.com/sigstore/cosign) keyless OIDC. There
are **no private keys** to distribute — verification works against the public
Sigstore trust root (Fulcio CA + Rekor transparency log) plus the expected
**certificate identity** (which workflow file + ref produced the signature).

The signature is bound to the manifest-list digest, so the same signature
verifies every tag alias (`:sha-<long>`, `:main`, `:v<x.y.z>`) and every
per-architecture child manifest under that digest.

Verify the `:main` rolling tag:

```bash
cosign verify ghcr.io/evoila/meho:main \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/image\.yml@refs/heads/main$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  | jq .
```

Verify a `v*` release tag:

```bash
cosign verify ghcr.io/evoila/meho:v0.1.0 \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/image\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  | jq .
```

Verify by immutable digest (most defensible — content-addressed, never moves):

```bash
DIGEST=$(docker buildx imagetools inspect ghcr.io/evoila/meho:main \
  --format '{{json .Manifest}}' | jq -r '.digest')

cosign verify ghcr.io/evoila/meho@${DIGEST} \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/image\.yml@.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  | jq .
```

A successful verification prints a JSON array of signature payload objects;
exit status is `0`. Verification failure (wrong identity, unsigned image,
tampered registry) exits non-zero with a structured error.

These are the same identity-regex + issuer values
a downstream deployment's
`install.sh` uses as a **gating** check before pulling the image (per Goal #11
cross-repo coordination).

## Verifying the SBOM attestation

Every pushed image carries an [SPDX 2.x JSON](https://spdx.dev/specifications/)
Software Bill of Materials, generated by [syft](https://github.com/anchore/syft)
and attached as a [cosign attestation](https://docs.sigstore.dev/cosign/verifying/attestation/).
The attestation is signed under the **same keyless identity as the image
itself** (`image.yml@<ref>`), so SBOM provenance and image provenance verify
through a single chain.

Like the image signature, the attestation is bound to the manifest-list digest
— it covers every tag alias and every per-architecture child manifest without
separate invocations.

Verify the attestation and print the SBOM payload:

```bash
cosign verify-attestation \
  --type spdxjson \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/image\.yml@refs/heads/main$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  ghcr.io/evoila/meho:main \
  | jq -r '.payload' | base64 -d | jq '.predicate'
```

The `--certificate-identity-regexp` field accepts the same shapes used for
plain `cosign verify` above — swap `refs/heads/main` for `refs/tags/v.*` to
verify a release tag attestation, or use `@.*` to accept any ref.

Verification failure exits non-zero. On success, `jq '.predicate'` prints the
SPDX document; `jq '.predicate.packages | length'` returns the package count
(expect ~120 — Python interpreter + FastAPI + every locked dep in
`uv.lock`).

A downstream `install.sh`
can run this exact command to confirm the SBOM is intact and the bill of
materials matches the image being pulled.

## Verifying chart signatures

The Helm chart at [`deploy/charts/meho/`](../deploy/charts/meho/) is published
as a public OCI artefact at `oci://ghcr.io/evoila/meho-chart` and signed with
the same cosign keyless OIDC flow as the image, from
`.github/workflows/chart.yml`. The chart's GHCR package is intentionally a
separate package from the image package (`ghcr.io/evoila/meho`) so visibility,
retention, and signing identities can be managed independently.

Like the image signature, the chart signature is bound to the OCI manifest
digest, so the same signature verifies every tag alias of that digest.

Verify a calver release (main push):

```bash
cosign verify ghcr.io/evoila/meho-chart:0.1.20260510-abc1234 \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/chart\.yml@refs/heads/main$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  | jq .
```

Verify a `v*` release tag:

```bash
cosign verify ghcr.io/evoila/meho-chart:0.1.0 \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/chart\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  | jq .
```

Accept any ref (calver or tag) by widening the identity regex:

```bash
cosign verify ghcr.io/evoila/meho-chart:<version> \
  --certificate-identity-regexp '^https://github\.com/evoila/meho/\.github/workflows/chart\.yml@.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  | jq .
```

A successful verification prints a JSON array of signature payload objects;
exit status is `0`. Verification failure (wrong identity, unsigned chart,
tampered registry) exits non-zero with a structured error.

## Pulling the chart anonymously

The chart's GHCR package is **public** — no GitHub login is required to
pull it. The CI pipeline asserts this on every main / `v*` tag push by
running a dedicated `verify-anonymous-pull` job in a clean environment
that never calls `helm registry login` (Goal #11 DoD).

```bash
docker logout ghcr.io 2>/dev/null
helm registry logout ghcr.io 2>/dev/null
helm pull oci://ghcr.io/evoila/meho-chart --version <version>
ls meho-chart-*.tgz
```

This works from any network with outbound internet — no GitHub login
required. If the pull fails with `unauthorized` and you have not logged
in to GHCR, the chart package is private and a maintainer needs to flip
visibility to public (one-time, per package — same pattern as the image
package on its first push):

```bash
gh api --method PATCH /orgs/evoila/packages/container/meho-chart \
  -f visibility=public
```

After the chart is pulled, inspect it with `helm show chart`:

```bash
helm show chart oci://ghcr.io/evoila/meho-chart --version <version>
```

The published chart's `name` field is `meho-chart` (the OCI artefact
basename) while `app.kubernetes.io/name` labels on rendered resources
remain `meho` — the chart's `values.yaml` defaults `nameOverride: meho`
to preserve the label invariant. Operators selecting against the rendered
resources continue to use `app.kubernetes.io/name=meho`.

## Vulnerability scan

Every built image is scanned by [trivy](https://github.com/aquasecurity/trivy)
for known CVEs in OS packages and language dependencies **before it is
published as a release**. On a push event the build pushes the manifest list
to GHCR by digest only (a quarantine push with no tag); trivy scans that
digest; only a clean scan lets the promote step apply the release aliases
(`:sha-<sha>`, `:main`, `:v<x.y.z>`) and lets cosign sign + attest the digest.
Findings are surfaced two ways:

1. **GitHub Security tab.** The workflow uploads the SARIF report to repo →
   *Security* → *Code scanning alerts* (filter category `trivy-image-scan`).
   Severity counts (CRITICAL / HIGH only — LOW + MEDIUM are filtered out at
   scan time) appear inline on the alert list.
2. **Workflow artefact.** `trivy-results.sarif` attaches to each Actions run
   for **30 days**. Download via:

   ```bash
   gh run download <run-id> --repo evoila/meho --name trivy-results
   jq '.runs[0].results | length' trivy-results.sarif
   ```

**The scan gates promotion of main/tag builds.** `exit-code: '1'` fails the
run on any fixable CRITICAL/HIGH CVE (`ignore-unfixed: true` drops CVEs with
no upstream fix). Because the promote / sign / attest steps carry the implicit
`success()` guard, a failing scan skips all three: the scanned digest is never
tagged with a release alias, never signed, and never attested — a failed gate
cannot leave an artifact advertised as an approved release (#284 / F15b). The
image scan is skipped on `pull_request` (which never pushes an image), so it is
not a PR merge gate. Because the two SARIF uploads are guarded on the scan step's
outcome rather than the default `success()` gate, a failing scan still
publishes its findings to the Security tab and the 30-day artefact — so a red
run's CVE list is one click away. Treat a red run as "bump the base-image
digest and re-run"; the build ships nothing until the scan is clean.

**Pull requests get a scan of the Python packages.** The `python-deps` job in
`security-scan.yml` runs trivy on `backend/uv.lock` alone, with the same rules
as the image scan: the same action version, the same `.trivyignore`
exceptions, CRITICAL/HIGH only, only findings that have a fix, and it fails
on a finding. It runs on every pull request, in the merge queue and on every
push to main, with no path filter, on a GitHub-hosted runner, without waiting
for the image build. The findings are in the job log. It is not a required
check. So a dependency fix or a new exception is proven on its own pull
request, not by the next run on main. Run the same check locally with:

```bash
trivy fs --scanners vuln --severity CRITICAL,HIGH --ignore-unfixed \
  --ignorefile .trivyignore --exit-code 1 backend/uv.lock
```

What the Python package scan does not see: the Debian packages of the base image, and
anything else in the image that is not in the lock file. Only the image scan
on main and tags checks those. It does check the few Windows-only packages in
the lock file that the image never installs, so a finding in one of them
fails the pull-request job while main passes.

## What this skeleton intentionally omits

| Surface          | Lands in       |
| ---------------- | -------------- |
| `/healthz` / `/version` / `/ready` | Task #19   |
| Prometheus `/metrics`              | Task #20   |
| structlog JSON logs + middleware   | Task #20   |
| Keycloak JWT validation            | Initiative G2.2 |
| Vault OIDC, static-cred read       | Initiative G2.2 |
| SQLAlchemy + Alembic               | Initiative G2.3 |
| Multi-arch image, GHCR, cosign, SBOM, trivy | Initiative G2.4 |
| Helm chart deploying this image    | Initiative G2.5 |
| CI workflow exercising this tree   | Initiative G2.7 |

## References

- Goal #11 — Deployable v0.1
- Initiative #17 — G2.1 Backplane chassis
- Task #18 (this) — backplane Python source-tree bootstrap
- ADR 0003 — SPDX header convention (every authored Python file)
- [FastAPI tutorial](https://fastapi.tiangolo.com/tutorial/)
- [uv project guide](https://docs.astral.sh/uv/concepts/projects/)
- [uv Docker pattern](https://docs.astral.sh/uv/guides/integration/docker/)
- [Sigstore cosign keyless signing overview](https://docs.sigstore.dev/cosign/signing/overview/)
- [Sigstore CI quickstart (GitHub Actions OIDC)](https://docs.sigstore.dev/quickstart/quickstart-ci/)
- [`sigstore/cosign-installer`](https://github.com/sigstore/cosign-installer) action
- [syft (SBOM generator)](https://github.com/anchore/syft) and [`anchore/sbom-action`](https://github.com/anchore/sbom-action)
- [Sigstore cosign attestation verification](https://docs.sigstore.dev/cosign/verifying/attestation/)
- [SPDX 2.x specification](https://spdx.dev/specifications/)
- [trivy (vulnerability scanner)](https://github.com/aquasecurity/trivy) and [`aquasecurity/trivy-action`](https://github.com/aquasecurity/trivy-action)
