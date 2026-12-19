# Base image comparison: Debian slim and minimal images

This page compares the known security advisories (CVEs) of the base image
MEHO runs on today with minimal base images. The aim is fewer advisories
that come from operating system packages MEHO does not use.

## How it is measured

`.github/workflows/base-image-compare.yml` runs trivy on each image, from
its registry, for linux/amd64. It counts only operating system packages,
all severities, each advisory and package pair once.
`scripts/ci/base_image_compare.py` writes the table. Run the workflow by
hand (Actions, "base-image-compare", "Run workflow") for new numbers. A
pull request that changes the workflow or the script runs it too.

## Measured on 2026-12-18

trivy v0.70.0, vulnerability database of that day.

| Image | OS | OS packages | Critical | High | Medium | Low | Unknown | Total | With a fix |
|---|---|---|---|---|---|---|---|---|---|
| `python:3.14-slim@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b` (today) | debian 13.8 | 87 | 0 | 60 | 98 | 89 | 15 | 262 | 60 |
| `cgr.dev/chainguard/python:latest` | wolfi | 35 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| `gcr.io/distroless/python3-debian13:latest` | debian 13.8 | 38 | 0 | 39 | 157 | 57 | 8 | 261 | 0 |

"With a fix" means Debian or Wolfi has a fixed package. The image scan in
`image.yml` refuses a fixable Critical or High advisory, and
`backend/Dockerfile` upgrades a named list of Debian packages for that.
The advisories *without* a fix, about 200 on the Debian slim base today,
stay in every MEHO image. They are the daily churn in scan reports.

## What the numbers say

- **Chainguard Python (Wolfi)**: no known advisories, and less than half
  the packages. Wolfi rebuilds packages as soon as upstream fixes them, so
  advisories without a fix are rare.
- **Distroless Python on Debian 13**: fewer packages, but about the same
  number of advisories as Debian slim, none with a fix. Its packages come
  from Debian too, so it does not reduce the churn. It also ships
  Python 3.13; MEHO runs on Python 3.14.

## What a switch would take

A switch is not part of this change. It needs its own task:

- The runtime stage of `backend/Dockerfile` runs `apt-get`, `useradd` and
  shell `RUN` steps. The Chainguard runtime image has no shell and no
  package tool. Those steps move to a build stage on the
  `cgr.dev/chainguard/python:latest-dev` image, and the runtime stage only
  copies files.
- Wolfi uses the GNU C library, like Debian, so the Python wheels in
  `backend/uv.lock` keep working. Every package with compiled parts still
  needs a test in the new image.
- The free Chainguard images publish only the `latest` tag. MEHO pins the
  digest, as today. Dependabot's docker update moves the digest, and the
  Python minor version moves with `latest`. MEHO must follow new Python
  minor versions when Chainguard does.
- The Chainguard image runs as user 65532. MEHO's image runs as user 1001
  and group 0 (`USER 1001:0` in `backend/Dockerfile`), and the Helm chart
  sets fixed user ids. The new Dockerfile keeps `USER 1001:0`.
- Docker Hardened Images (`dhi.io/python`) are a second candidate. Pulling
  them needs a Docker Hub login, so this workflow does not scan them yet.

## Advisories in MEHO's own packages

The base image is only one part. For the Python packages in
`backend/uv.lock`:

- `.vex.json` lists advisories that do not affect MEHO, with the reason.
  `scripts/ci/vex_filter.py` drops a finding only for a `not_affected`
  statement with an OpenVEX reason (for example
  `vulnerable_code_not_in_execute_path`), an impact statement in words,
  and the exact package version. A new version brings the finding back.
- `scripts/ci/cve_patch_plan.py` prints the patch pull request for each
  kept finding: branch, title and the command that moves the package to
  its fixed version. It is a dry run; a person or an agent runs the
  commands and opens the pull request.

Both run in the "Python dependency scan" job of `security-scan.yml` on
every pull request, and the filter also runs in the weekly scan.
