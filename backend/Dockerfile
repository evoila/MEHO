# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

# syntax=docker/dockerfile:1.7

# ---------- Base image (digest-pinned, tag-qualified manifest list) ---------
# Pin the base image by its OCI manifest-list digest, not by the floating
# `:3.12-slim` tag alone. The manifest-list digest indirects into the
# per-arch image (amd64, arm64, …) automatically when buildx builds for
# multiple `--platform` targets — same line, correct arch, byte-identical
# input.
#
# The pin is written *inline on both FROM lines* as
# `python:3.12-slim@sha256:<digest>` (tag + digest) rather than via an
# `ARG`, because Dependabot's docker ecosystem only bumps literal,
# tag-qualified `FROM` references — it does not resolve an ARG-held
# digest (dependabot-core#2057 / #4597). With the literal form the
# docker block in `.github/dependabot.yml` opens an automatic
# `chore(deps)` PR whenever upstream rebuilds the tag, so the digest no
# longer silently ages. Both FROM lines carry the SAME digest and move
# together in that PR. The uv installer image pin below is refreshed via
# the separate dedicated-PR convention documented there.
#
# Pinned digest : sha256:c3d81d25b3154142b0b42eb1e61300024426268edeb5b5a26dd7ddf64d9daf28
# Recorded on   : 2026-07-15
# Source        : docker.io/library/python:3.12-slim (Debian trixie,
#                 Python 3.12.x, multi-arch manifest list)

# ---------- Wheel builder (arch-independent app wheel, no fresh resolve) ------
# The failing operation on a cold cache is uv's build-isolation *resolution*
# of the `hatchling` build backend: it issues a fresh PyPI index query plus a
# PEP 658 `.whl.metadata` fetch, and those connections fail with `client
# error (Connect) / operation timed out` from the CI runner cluster — on BOTH
# native amd64 and emulated arm64 (evoila/meho#3626). uv's LOCKED download of
# pinned wheels (direct file URLs from uv.lock) succeeds on the same host in
# the same run. Passing builds avoided the resolve only because a warm buildkit
# uv-cache mount served `hatchling` offline.
#
# So build the wheel without any fresh resolve: install `hatchling` from the
# lock (the `build` dependency group, via the reliable locked-download path),
# then run the wheel build with `--no-build-isolation` so uv reuses that
# installed backend instead of resolving it. `meho-backplane` is pure-Python
# (`py3-none-any`), so its wheel is arch-independent — building it once on the
# native `$BUILDPLATFORM` also skips the slow emulated wheel build, and keeps
# the build backend out of the runtime venv (this stage is discarded). hatch's
# `force-include` (alembic.ini + alembic/) and the `[project].readme` field are
# read at build time, so the full source, README and migration tree are staged.
#
# The same stage builds the wheel of the connector kit (`connector-kit/`, the
# module `meho_connector_kit` that connector packages import), so every image
# carries the kit next to MEHO. The builder stage installs every wheel in
# /wheels/. See docs/codebase/connector-packages.md, "The connector kit".
FROM --platform=$BUILDPLATFORM python:3.14-slim@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b AS wheelbuilder
COPY --from=ghcr.io/astral-sh/uv:0.11.12@sha256:3a59a3cdd5f7c217faa36e32dbc7fddbb0412889c2a0a5229f6d790e5a019dd7 /uv /uvx /bin/
ENV UV_PYTHON_DOWNLOADS=0 \
    UV_LINK_MODE=copy
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY connector-kit ./connector-kit
COPY src ./src
COPY alembic ./alembic
COPY alembic.ini ./
# Install ONLY the build backend from the lock (direct-URL download, no index
# resolve), into /app/.venv.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-build --no-install-project --only-group build
# Build the wheels reusing the installed backend — no fresh PyPI resolution.
RUN --mount=type=cache,target=/root/.cache/uv \
    VIRTUAL_ENV=/app/.venv uv build --wheel --no-build-isolation --out-dir /wheels \
 && VIRTUAL_ENV=/app/.venv uv build --wheel --no-build-isolation --out-dir /wheels connector-kit

# ---------- Builder ----------------------------------------------------------
# Resolves and installs locked dependencies into /app/.venv. The two-step
# `uv sync` (deps first, then project) keeps the dependency layer cacheable
# across source-only rebuilds — see
# https://docs.astral.sh/uv/guides/integration/docker/.
#
# Multi-arch invariant: buildx runs this whole Dockerfile once per target
# `--platform` (e.g. linux/amd64 and linux/arm64). The dependency install
# below is NOT cross-compiled — the backplane depends on compiled-wheel
# packages (`asyncpg`, `cryptography`, `pydantic-core`) that must be
# installed for the **target** arch, so `uv sync` runs under QEMU emulation
# for the non-native target (typically 3–5× slower than native for arm64 on
# amd64 hosts; documented in `docs/codebase/backend.md`). Only the
# pure-Python, arch-independent `meho-backplane` wheel is built on the native
# `$BUILDPLATFORM` (in the `wheelbuilder` stage above) and installed here —
# never rebuilt under emulation. `BUILDPLATFORM` and `TARGETPLATFORM` are
# auto-populated by BuildKit and surfaced in the build log so CI runs
# show which arch each layer compiled on.
FROM python:3.14-slim@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b AS builder

ARG TARGETPLATFORM
ARG BUILDPLATFORM
RUN echo "Builder running on BUILDPLATFORM=${BUILDPLATFORM} for TARGETPLATFORM=${TARGETPLATFORM}"

# uv installer image — pinned to a specific version AND manifest-list digest
# so the build is byte-identical across rebuilds and the supply-chain audit
# names the exact uv binary. Refresh in a dedicated PR when the surrounding
# toolchain moves (this pin is NOT tracked by the Dependabot docker block,
# which watches the `python:3.12-slim` base FROM lines).
#
# Pinned uv     : 0.11.12
# Manifest-list : sha256:3a59a3cdd5f7c217faa36e32dbc7fddbb0412889c2a0a5229f6d790e5a019dd7
# Verify        : crane digest ghcr.io/astral-sh/uv:0.11.12
COPY --from=ghcr.io/astral-sh/uv:0.11.12@sha256:3a59a3cdd5f7c217faa36e32dbc7fddbb0412889c2a0a5229f6d790e5a019dd7 /uv /uvx /bin/

ENV UV_PYTHON_DOWNLOADS=0 \
    UV_LINK_MODE=copy \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Step 1: install locked dependencies only (cacheable). README.md is
# co-copied so `uv sync` can read `[project].readme = "README.md"` from
# pyproject without error; it costs ~1 KB on a cache hit.
# The kit's pyproject.toml is co-copied too: uv.lock names the kit (a dev
# dependency, read from `connector-kit/`), and `--locked` reads its metadata
# even though `--no-dev` does not install it.
COPY pyproject.toml uv.lock README.md ./
COPY connector-kit/pyproject.toml ./connector-kit/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-build --no-dev --no-install-project

# Step 2: install the project from the wheel prebuilt in the `wheelbuilder`
# stage. Installing a built pure-Python wheel needs neither a build backend
# nor a network resolve, so — unlike the former `uv sync --no-editable`, whose
# build-isolation resolve of `hatchling` failed to connect from the CI cluster
# on a cold cache (evoila/meho#3626, reproduced on both amd64 and arm64) —
# this step never contacts PyPI. Dependencies are already in /app/.venv from
# Step 1; `--no-deps` scopes the install to the project distribution alone, and
# `--offline` fails loud rather than silently reaching for the network. The
# wheel carries the `ui/` static tree the Tailwind step below compiles
# against, exactly as the sync install did.
COPY --from=wheelbuilder /wheels /wheels
RUN --mount=type=cache,target=/root/.cache/uv \
    VIRTUAL_ENV=/app/.venv uv pip install --no-deps --offline /wheels/*.whl
# Every name of the connector kit must import in the image.
RUN /app/.venv/bin/python -c "import meho_connector_kit as kit; \
missing = [n for n in kit.__all__ if not hasattr(kit, n)]; \
assert not missing, missing; \
print(f'connector kit: {len(kit.__all__)} names import')"

# ---------- Operator-console CSS (Initiative #337, Task #863) ---------------
# Build the compiled Tailwind 4 + DaisyUI 5 bundle for the /ui surface using
# the **standalone Tailwind CLI binary** -- no `node_modules`, no `npm`, no
# parallel CI job (decision #10 in docs/decisions/locked-decisions.md).
#
# The CLI is pinned by version AND SHA256, mirroring the kubeconform install
# pattern in .github/workflows/ci.yml so the supply-chain audit trail records
# the exact byte sequence we trust to run. Refresh policy: bump in a
# dedicated PR titled "chore(ui): bump Tailwind CLI to <version>" that
# updates BOTH the version and the per-arch SHA256s here AND the version
# row in backend/src/meho_backplane/ui/static/src/vendor/VENDOR.md
# (DaisyUI / HTMX / Alpine / Cytoscape vendor manifest); the two move
# together because Tailwind 4 + DaisyUI 5 are co-versioned in our stack
# decision.
#
# Multi-arch: TARGETPLATFORM is set by buildx (e.g. linux/amd64,
# linux/arm64). We pick the matching glibc binary -- the python:3.12-slim
# base is Debian (glibc), not Alpine (musl), so the -musl variants are not
# used.
#
# The CLI compiles against the **installed wheel's** static/src tree -- the
# wheel install above puts templates/ + static/src/ under the venv's
# site-packages at meho_backplane/ui/. That directory is resolved at build
# time via `sysconfig.get_paths()["purelib"]` rather than spelled out as
# /app/.venv/lib/python3.X/site-packages: the interpreter minor version is
# in that path, so a hardcoded one silently breaks the build on every base
# image bump (it did exactly that on 3.12 -> 3.14). We write the minified
# output to .../static/dist/tailwind.css INSIDE the installed package tree
# so the runtime stage's `COPY --from=builder /app/.venv` picks up the
# artifact automatically (no extra COPY layer required).
#
# The class scan is driven by the explicit `@source` directives in
# styles.css (templates/ + static/src/app/), NOT Tailwind's automatic
# content detection: that detection is rooted at the CLI's cwd (this
# WORKDIR, /app) and skips dot-directories, so once this stage stopped
# copying `src/` to /app/src and the source moved into `/app/.venv/...`
# (the wheel-install refactor, #3627), automatic detection scanned
# nothing and shipped a utilities-less bundle -- a non-empty ~35 KB file
# of preflight + theme only, which passed `test -s` yet rendered the
# console as unstyled HTML. The content gate below fails the build loud
# if the scan ever again reaches no templates: `test -s` alone could not
# catch the ~35 KB preflight-only bundle, so the gate asserts BOTH a size
# floor (>= 60 KB; the empty bundle was 35 KB, a healthy one ~150 KB) AND
# the presence of several distinct utility/component selectors the console
# templates author (`.btn`, `.card`, `.drawer`, `bg-base`, `badge-error`).
# The empty bundle carried zero of these, so the class checks -- not the
# coarse size floor -- are the load-bearing guard.
#
# `static/dist/` is .gitignore'd; only built artifacts live there. Local dev
# runs the same CLI in --watch mode against the source tree (see
# docs/codebase/ui.md).
ARG TAILWIND_VER=v4.3.0
ARG TAILWIND_SHA_AMD64=73f0e5459054e5cfaa8ab6f3b940f3fbe0f13cc7fd83bc24e7c655033c203400
ARG TAILWIND_SHA_ARM64=8f48dcb72be3b351c10563c5329b4638ba8516820dc3b3a1609625a166e87cbd
# python:3.14-slim ships Python but NOT curl; rather than apt-get'ing curl just
# to download one file (and re-cleaning the apt lists afterwards), we use the
# stdlib `urllib.request` already on PATH. The `sha256sum -c -` integrity
# check below is the load-bearing trust gate -- the transport layer is HTTPS
# either way -- so dropping curl removes one moving part without weakening
# the supply-chain story. `sha256sum` ships in coreutils, which the slim
# image already includes.
#
# The download has two time limits and retries. A plain `urlretrieve` call
# has no time limit: when the connection stops sending data, it waits
# forever, and the image job only ends when GitHub cancels it at its
# 45-minute limit (#4167 -- nine runs in two days, each stalled on this one
# download while the other platform's copy finished in seconds). The
# `timeout=` below is a socket time limit: it fires on a slow connect and on
# a read that receives nothing for 30 seconds. It does not fire when the
# server keeps sending a few bytes every few seconds, so a second limit
# covers each whole try: an alarm signal (`signal.alarm`) stops the try
# after 120 seconds no matter what state it is in. A normal download takes
# 2 to 12 seconds. Eight tries with a growing pause (15 s, 30 s, 45 s, then
# 60 s) keep trying for at least 5 minutes of pauses, so a short GitHub
# outage on release downloads does not fail the build. A file with a wrong
# checksum counts as a failed try. After the last failed try the build
# stops with a clear error instead of hanging.
#
# The download is the last choice. CI puts the binary in
# `.tool-preseed/` of the build context first (runner cache, then
# download; see .github/actions/stage-tailwind). When that file is there
# and its checksum is right, the build uses it and makes no request. A
# wrong file is ignored with a message, and the build downloads. A build
# outside CI has only the `.gitkeep` file there and downloads as before.
#
COPY .tool-preseed/ /tmp/tool-preseed/

# This step is a Dockerfile heredoc (not a `\`-continued one-liner) only so
# the Python download script can be written as a plain multi-line script.
RUN <<'EOF'
set -eux
case "${TARGETPLATFORM:-linux/amd64}" in
  linux/amd64) TW_ARCH=linux-x64; TW_SHA="${TAILWIND_SHA_AMD64}" ;;
  linux/arm64) TW_ARCH=linux-arm64; TW_SHA="${TAILWIND_SHA_ARM64}" ;;
  *) echo "Unsupported TARGETPLATFORM=${TARGETPLATFORM}" >&2; exit 1 ;;
esac
if [ -f "/tmp/tool-preseed/tailwindcss-${TW_ARCH}" ] \
   && echo "${TW_SHA}  /tmp/tool-preseed/tailwindcss-${TW_ARCH}" | sha256sum -c -; then
  echo "tailwind: using the staged binary, no download"
  cp "/tmp/tool-preseed/tailwindcss-${TW_ARCH}" /tmp/tailwindcss
else
  echo "tailwind: no usable staged binary, downloading"
python - "https://github.com/tailwindlabs/tailwindcss/releases/download/${TAILWIND_VER}/tailwindcss-${TW_ARCH}" /tmp/tailwindcss "${TW_SHA}" <<'PY'
import hashlib
import shutil
import signal
import sys
import time
import urllib.request
from http.client import HTTPException

url, dest, want_sha = sys.argv[1], sys.argv[2], sys.argv[3]
attempts = 8
socket_timeout = 30  # seconds one connect or one read may wait for data
try_limit = 120  # seconds one whole try may take, from connect to last byte


def stop_try(signum, frame):
    raise TimeoutError(f"download did not finish within {try_limit}s")


signal.signal(signal.SIGALRM, stop_try)
for attempt in range(1, attempts + 1):
    signal.alarm(try_limit)
    try:
        with urllib.request.urlopen(url, timeout=socket_timeout) as resp, open(dest, "wb") as out:
            shutil.copyfileobj(resp, out)
        with open(dest, "rb") as got:
            if hashlib.sha256(got.read()).hexdigest() != want_sha:
                raise ValueError("checksum does not match")
    except (OSError, HTTPException, ValueError) as exc:
        signal.alarm(0)
        print(f"tailwind download try {attempt}/{attempts} failed: {exc!r}", file=sys.stderr)
        if attempt == attempts:
            sys.exit(1)
        time.sleep(min(15 * attempt, 60))
    else:
        signal.alarm(0)
        break
PY
fi
echo "${TW_SHA}  /tmp/tailwindcss" | sha256sum -c -
install -m 0755 /tmp/tailwindcss /usr/local/bin/tailwindcss
rm /tmp/tailwindcss
UI_SP="$(/app/.venv/bin/python -c 'import os, sysconfig; print(os.path.join(sysconfig.get_paths()["purelib"], "meho_backplane", "ui"))')"
test -f "${UI_SP}/static/src/styles.css"
mkdir -p "${UI_SP}/static/dist"
tailwindcss \
  -i "${UI_SP}/static/src/styles.css" \
  -o "${UI_SP}/static/dist/tailwind.css" \
  --minify
CSS="${UI_SP}/static/dist/tailwind.css"
test -s "${CSS}"
CSS_BYTES="$(wc -c < "${CSS}")"
if [ "${CSS_BYTES}" -lt 61440 ]; then
  echo "ERROR: compiled tailwind bundle is only ${CSS_BYTES} B (< 60 KB floor) -- the @source content scan reached (near) no templates and shipped a preflight-only bundle. See evoila/meho#3647." >&2
  exit 1
fi
for cls in '\.btn' '\.card' '\.drawer' 'bg-base' 'badge-error'; do
  grep -q "${cls}" "${CSS}" \
    || { echo "ERROR: compiled tailwind bundle is missing selector '${cls}' -- the @source content scan reached no templates. See evoila/meho#3647." >&2; exit 1; }
done
EOF

# ---------- Runtime ----------------------------------------------------------
FROM python:3.14-slim@sha256:22eafb370920ad8b429e0aec3fff433e0669968519f5d60469d83729c138b28b AS runtime

# ---------- Base-OS security patch: base packages Trivy flags fixable --------
# The pinned base can carry a Debian trixie package that Trivy flags as
# fixable CRITICAL/HIGH, with the fix already served by the trixie security
# apt repo but NOT yet in a rebuilt upstream python:3.14-slim manifest. Then
# a base-digest bump alone cannot clear it. (At this layer's last touch, on
# 2026-12-05, the pinned base, built 2026-11-24, is the newest
# python:3.14-slim; its libzstd1 and OpenSSL packages are below the floors
# listed below.)
# Rather than publish a release image with a known fixable CRITICAL/HIGH, we
# upgrade just those already-present binaries to the trixie security version in
# one apt layer (indexes dropped in the same RUN, so no apt metadata persists
# in the image). This is a targeted --only-upgrade of packages already present
# — no new package enters the image — the sibling in intent of the pip
# uninstall below: keep the Trivy scan (and the image workflow's promotion
# gate) clean.
#
# The security floors live INSIDE the RUN, not only in this comment. CI builds
# with the GitHub Actions layer cache (image.yml `cache-from: type=gha`), which
# serves this layer for as long as the RUN text is unchanged: apt is not
# re-run, so a fix trixie publishes later never reaches the image on its own,
# and a comment-only edit changes nothing. Raising a floor in the `case`
# below (or adding a package and its floor) is therefore the edit that both
# invalidates the cached layer and fails the build when apt did not deliver at
# least that version, and a cached layer always satisfies the floors written
# in its own RUN text. A floor is per Debian SOURCE package, checked against
# `${source:Version}`: Debian's advisories (and Trivy's matching) are per
# source package, and one floor covers a family.
#
# Source package (binaries in `pkgs`) and floor:
#   glibc (libc6, libc-bin)   >= 2.41-12+deb13u6
#   libzstd (libzstd1)        >= 1.5.7+dfsg-1+deb13u1
#   openssl (libssl3t64, openssl, openssl-provider-legacy)
#                             >= 3.5.10-1~deb13u1
#   shadow (login.defs, passwd)
#                             >= 1:4.17.5-0+deb13u1
# Drop a package from `pkgs` once a base-digest bump lands a rebuilt base
# already carrying it at (or above) its floor, and drop a floor once no
# package of its source is left. When `pkgs` is empty, drop this layer.
RUN set -eu; \
    pkgs='libc6 libc-bin libzstd1 libssl3t64 openssl openssl-provider-legacy login.defs passwd'; \
    apt-get update; \
    apt-get install -y --no-install-recommends --only-upgrade $pkgs; \
    rm -rf /var/lib/apt/lists/*; \
    rows="$(dpkg-query -W -f='${Package}|${source:Package}|${source:Version}\n' $pkgs)"; \
    for row in $rows; do \
      pkg="${row%%|*}"; rest="${row#*|}"; src="${rest%%|*}"; have="${rest#*|}"; \
      case "${src}" in \
        glibc)      floor='2.41-12+deb13u6' ;; \
        libzstd)    floor='1.5.7+dfsg-1+deb13u1' ;; \
        openssl)    floor='3.5.10-1~deb13u1' ;; \
        shadow)     floor='1:4.17.5-0+deb13u1' ;; \
        *) echo "ERROR: ${pkg} (source ${src}) has no security floor in this layer -- add one to the case list" >&2; exit 1 ;; \
      esac; \
      if ! dpkg --compare-versions "${have}" ge "${floor}"; then \
        echo "ERROR: ${pkg} is at ${src} ${have}, below its security floor ${floor} -- apt did not serve the fix this layer exists for" >&2; \
        exit 1; \
      fi; \
      echo "security floor ok: ${pkg} (${src} ${have} >= ${floor})"; \
    done

# Non-root user (uid 1001 — fixed for k8s SecurityContext alignment).
RUN useradd --system --uid 1001 --gid 0 --no-create-home --shell /usr/sbin/nologin meho

# Remove the base image's own pip (from site-packages) while still
# root. Nothing in this stage runs pip — dependencies are installed into
# /app/.venv by the builder via uv, and the runtime is a uvicorn CMD — so
# the base pip is dead weight whose CVEs (e.g. CVE-2026-8643) accrue on
# every Trivy scan with no code path to reach. Uninstalling is strictly
# better than upgrading: it needs no recurring re-bump.
RUN python -m pip uninstall -y pip

# Build-identity stamps surfaced via GET /version. CI passes these via
# `docker build --build-arg GIT_SHA=$(git rev-parse HEAD) \
#                --build-arg BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)`
# (G2.4-T2 wires the exact invocation). When unset, /version falls back
# to "unknown" so locally-built images don't crash on startup.
# MEHO_VERSION is the release this image was built for (`v0.52.0`); CI
# passes it only on a v* tag build. The UI version badge shows it, so the
# badge is right also when the chart comes from a git checkout (#8359).
ARG GIT_SHA=unknown
ARG BUILD_DATE=unknown
ARG MEHO_VERSION=unknown

# OCI image annotations — the published image is self-describing and the
# registry can link back to the source repo, license, and revision without
# a separate metadata store. Spec:
# https://github.com/opencontainers/image-spec/blob/main/annotations.md
LABEL org.opencontainers.image.source="https://github.com/evoila/meho" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="meho-backplane" \
      org.opencontainers.image.description="MEHO governance-layer backplane (HTTP server, observability, audit, federation)." \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.vendor="evoila"

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GIT_SHA=${GIT_SHA} \
    BUILD_DATE=${BUILD_DATE} \
    MEHO_VERSION=${MEHO_VERSION}

WORKDIR /app

# Copy only the prepared venv from the builder; source ships inside the wheel
# installed in /app/.venv.
COPY --from=builder --chown=meho:0 /app/.venv /app/.venv

# ---------- Bake the default embedding model into the image (#574) ----------
# Pre-download the shipped default fastembed model into an IMAGE LAYER at
# /opt/meho/model-cache (== Settings.retrieval_model_cache_dir default ==
# embedding.BAKED_MODEL_CACHE_DIR). Rationale:
#
#   * Out-of-the-box startup (evoila/meho#574). The chart previously relied
#     on a runtime HuggingFace download into a *persistent RWO PVC*.
#     fastembed treats an existing snapshot dir as "model present" and never
#     re-fetches, so one interrupted/partial first download — or a CSI
#     volume that doesn't preserve the HF cache's
#     `snapshots/<sha>/*.onnx -> ../../blobs/<hash>` symlinks — poisons that
#     PVC permanently and EVERY fresh pod CrashLoops identically with
#     `onnxruntime ... NO_SUCHFILE ... model_optimized.onnx`. An image layer
#     preserves symlinks, is read-only, and removes the PVC from the
#     correctness path for the shipped default.
#   * Air-gap (the egress half of evoila/meho#572): first boot needs no
#     HuggingFace egress.
#   * Regression guard (reporter ask #1): `meho_backplane.retrieval.warm`
#     instantiates TextEmbedding(default) AND runs one real embed, so a
#     fastembed<->model-repo drift fails THIS BUILD (non-zero RUN) instead
#     of CrashLooping in production — the exact failure green ci.yml on a
#     runtime-fetched model cannot catch.
#
# Pre-seed the fastembed snapshot from the build context BEFORE the warm RUN
# (#1623). `.model-preseed/` is tracked as an empty dir (only a `.gitkeep`
# sentinel) and is populated by the chart.yml ``helm-test`` lane, which
# restores it from the unit lane's actions/cache entry (same cache key) and
# stages the `models--qdrant--bge-small-en-v1.5-onnx-q` HF snapshot into it.
# fastembed's bake (`download_model`) probes the cache_dir local-first
# (`snapshot_download(..., local_files_only=True)`); a present snapshot is a
# hit, so the warm RUN below performs ZERO HuggingFace requests on a warm
# helm-test build — killing the per-IP 429 flake on GitHub-hosted runners even
# when the BuildKit layer cache misses (per-build BUILD_DATE/GIT_SHA args +
# per-commit venv content invalidate it). Cold/local `docker build backend/`
# with no pre-seed: the dir holds only `.gitkeep`, the local probe misses, and
# the warm RUN downloads exactly once as before. The COPY is a no-op layer in
# the cold path (sentinel only), so the published image is unchanged. The warm
# RUN still instantiates the model + runs one real embed (the #574 drift guard)
# in BOTH paths — pre-seeding never short-circuits that assertion.
COPY .model-preseed/ /opt/meho/model-cache/

# No uv build-cache mount here: the download must land in the image layer,
# not in a discarded BuildKit cache. Runs while still root so it can create
# /opt/meho; chowned to the runtime uid (1001, gid 0) afterwards so the
# non-root USER below can read it (including any pre-seeded snapshot files and
# the `.gitkeep` sentinel COPYed above). `chmod -R g=u` keeps it group-readable
# for the arbitrary-uid / restricted-PSA case (gid is always 0).
RUN python -m meho_backplane.retrieval.warm \
 && chown -R 1001:0 /opt/meho \
 && chmod -R g=u /opt/meho

USER 1001:0

EXPOSE 8000

# Three execution modes share this image:
#
# 1. **Serve** (default) — uvicorn runs the FastAPI app on :8000. This
#    is what the Deployment rolls; the CMD below is the unmodified
#    invocation.
#
# 2. **Migrate** — the Helm pre-install / pre-upgrade Job (G2.5-T3)
#    overrides the container command to run
#    ``python -m meho_backplane.db.migrate`` before the Deployment
#    rolls forward, so the schema is at ``alembic upgrade head`` by
#    the time pods come up. No additional Dockerfile entrypoint is
#    needed: ``/app/.venv/bin`` is on PATH (set above), the
#    ``meho_backplane`` package is installed into the venv via the
#    builder stage, and ``alembic.ini`` + the ``alembic/`` tree ship
#    as wheel package data (force-included by ``pyproject.toml``) so
#    ``meho_backplane.db.migrate`` resolves the config via
#    ``importlib.resources`` without needing the source tree on disk.
#
#    The Helm Job spec passes:
#        command: ["python"]
#        args: ["-m", "meho_backplane.db.migrate"]
#    plus ``env: [{name: DATABASE_URL, valueFrom: ...}]``. The runner
#    exits 0 on success, 1 on failure; ``backoffLimit`` on the Job
#    handles retries.
#
# 3. **Runner** — the push-only satellite runner (Initiative #2415)
#    overrides the container command to run
#    ``python -m meho_backplane.runner``. It is headless: no FastAPI
#    app, no uvicorn, no inbound listener, and no local Postgres /
#    Valkey. It dials the central instance outbound, executes
#    centrally-authorized read-only operations locally against the same
#    connector surface, and reports results back — with an on-disk retry
#    spool covering uplink outages. Like Migrate, it runs from this same
#    image via command override; no extra Dockerfile stage is needed.
#
#    The runner Deployment spec passes:
#        command: ["python"]
#        args: ["-m", "meho_backplane.runner"]
#    plus ``env: [{name: MEHO_RUNNER_CENTRAL_URL, ...}, ...]`` (the
#    ``MEHO_RUNNER_*`` namespace; no chassis env). It exits 0 on
#    SIGTERM (clean tick-loop unwind) and 1 on a configuration error
#    naming the missing/invalid variable.
#
# Exec form forwards SIGTERM cleanly to uvicorn (k8s pod-shutdown contract).
#
# ``--proxy-headers`` tells uvicorn to honour ``X-Forwarded-Proto`` and
# ``X-Forwarded-For`` from upstream proxies when populating the ASGI
# scope. Without it, FastAPI's ``redirect_slashes`` 307 reflects the
# on-the-wire scheme (``http://`` once TLS terminates at the cluster
# Ingress) into the ``Location`` header, downgrading the client's
# second hop and creating a MITM window.
#
# ``--proxy-headers`` alone trusts *any* connecting peer's
# ``X-Forwarded-*`` headers, which is unsafe in a cluster where pods
# can reach each other directly. uvicorn's
# :class:`ProxyHeadersMiddleware` restricts trust to the IPs / CIDRs
# listed in ``--forwarded-allow-ips`` (equivalently the
# ``FORWARDED_ALLOW_IPS`` env var); when unset, the default is the
# loopback-only ``127.0.0.1``, which fails-closed in-cluster (the
# Ingress controller's pod IP is never the loopback). The Helm chart
# wires this knob via ``config.forwardedAllowIps`` →
# ``FORWARDED_ALLOW_IPS`` env var (see
# ``deploy/charts/meho/values.yaml`` and the operator-side contract
# at ``docs/cross-repo/reverse-proxy-contract.md``); operators pin
# the value to their Ingress controller's own address for production
# deploys.
#
# ``--timeout-keep-alive 75`` keeps an idle kept-open connection for 75
# seconds. uvicorn's default is 5 seconds, which is the same as the idle
# limit of common HTTP clients (httpx drops a connection after 5 seconds
# idle). When the server closes a connection at the moment a client sends
# a new call on it, the client sees "Connection closed" with no answer.
# A longer time than the client and proxy limits (for example a 60 second
# proxy idle limit) means the client closes first. The test
# ``tests/test_mcp_parallel_first_calls.py`` reads this value.
CMD ["uvicorn", "meho_backplane.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--timeout-keep-alive", "75"]
