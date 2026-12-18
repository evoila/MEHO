#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# Build the "MEHO for Claude Desktop" .mcpb bundle.
#
# Usage: build.sh <version> [output-dir]
#
#   version     Semver stamped into the bundled manifest and the file
#               name (the release pipeline passes the git tag without
#               its leading `v`; a local build can pass any semver).
#   output-dir  Where the .mcpb lands (default: ./dist next to this
#               script). Created if absent.
#
# The pinned `@anthropic-ai/mcpb` CLI validates the manifest against the
# MANIFEST 0.3 schema before zipping, so a malformed manifest fails the
# build (and, in CI, the PR / release job) rather than shipping.

set -euo pipefail

VERSION="${1:-}"
if [[ -z "${VERSION}" ]]; then
  echo "usage: build.sh <version> [output-dir]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${2:-${SCRIPT_DIR}/dist}"
mkdir -p "${OUT_DIR}"

# Stage only the runtime files (manifest + server/ + the pinned
# dependency manifests) so build.sh, the README, the test suite, and the
# .gitignore never end up inside the shipped bundle. The manifest is
# committed with a placeholder version (0.0.0); the real version is
# injected into the staged copy so the source tree stays clean.
STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

jq --arg v "${VERSION}" '.version = $v' "${SCRIPT_DIR}/manifest.json" \
  > "${STAGE}/manifest.json"
cp -R "${SCRIPT_DIR}/server" "${STAGE}/server"

# The login guard is shared with the Claude Code plugin (#4003): one source,
# copied into the bundle's server/ folder, where index.mjs loads it. The
# guard's helper files (the sign-in lock and the renewal rules) sit next to
# it in lib/, so copy every module there.
cp "${SCRIPT_DIR}/../claude-code-plugin/lib/"*.mjs "${STAGE}/server/"

# Vendor mcp-remote into the bundle. MCPB Node servers must ship their
# dependencies in node_modules (MANIFEST spec) — there is no `npx` fetch
# at runtime. `npm ci` installs the exact, integrity-checked tree pinned
# in package-lock.json; `--omit=dev` prunes it to the production deps the
# launcher actually runs. The launcher resolves the entry from this
# node_modules at run time and imports it in-process (no spawn).
cp "${SCRIPT_DIR}/package.json" "${SCRIPT_DIR}/package-lock.json" "${STAGE}/"
# `--ignore-scripts`: no package in the tree needs an install script, and
# this runs on our own CI runners.
( cd "${STAGE}" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund )

# Install the @anthropic-ai/mcpb CLI from tools/package-lock.json: the
# exact version and every dependency, each checked against its integrity
# hash, with no install scripts. `npx --yes <pkg>@<version>` pinned only
# the top package; its dependencies came fresh from the registry on every
# build. To bump mcpb, change tools/package.json and run
# `npm install --package-lock-only` in tools/. It sits in its own folder,
# outside the staged files, so it never ships in the bundle.
TOOLS="$(mktemp -d)"
trap 'rm -rf "${STAGE}" "${TOOLS}"' EXIT
cp "${SCRIPT_DIR}/tools/package.json" "${SCRIPT_DIR}/tools/package-lock.json" "${TOOLS}/"
( cd "${TOOLS}" && npm ci --ignore-scripts --no-audit --no-fund )

OUT_FILE="${OUT_DIR}/meho-claude-desktop-${VERSION}.mcpb"
"${TOOLS}/node_modules/.bin/mcpb" pack "${STAGE}" "${OUT_FILE}"

echo "Built ${OUT_FILE}"
