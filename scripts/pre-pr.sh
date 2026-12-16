#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# Single local pre-PR gate for evoila/meho.
# Runs deterministic checks (base sync, CHANGELOG guard, DCO sign-off,
# private-name scan, shellcheck, and backend ruff/mypy/migrations/snapshots)
# before opening or updating a pull request.
#
# Usage:
#   ./scripts/pre-pr.sh [--base <rev>] [--allow-changelog] [--skip-backend] [--strict-base]

set -euo pipefail

BASE_REF="origin/main"
ALLOW_CHANGELOG=0
SKIP_BACKEND=0
STRICT_BASE=0

usage() {
  cat <<'EOF'
Usage: ./scripts/pre-pr.sh [options]

Options:
  --base <rev>        Base git revision to compare against (default: origin/main)
  --allow-changelog   Allow edits to CHANGELOG.md (for release PRs only)
  --skip-backend      Skip Python backend checks (ruff, mypy, migrations, snapshots)
  --strict-base       Fail if HEAD does not include the tip of --base
  -h, --help          Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --base)
      if [ "$#" -lt 2 ]; then
        echo "pre-pr: --base requires an argument" >&2
        exit 2
      fi
      BASE_REF="$2"
      shift 2
      ;;
    --allow-changelog)
      ALLOW_CHANGELOG=1
      shift
      ;;
    --skip-backend)
      SKIP_BACKEND=1
      shift
      ;;
    --strict-base)
      STRICT_BASE=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "pre-pr: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

if ! git rev-parse --verify "${BASE_REF}^{commit}" >/dev/null 2>&1; then
  echo "pre-pr: base revision not found: ${BASE_REF}" >&2
  exit 2
fi

BASE_SHA="$(git rev-parse --short "${BASE_REF}^{commit}")"
HEAD_SHA="$(git rev-parse --short HEAD)"
MERGE_BASE="$(git merge-base "$BASE_REF" HEAD)"
PASSED_STEPS=()
CLEANUP_DIRS=()

cleanup() {
  local d
  for d in "${CLEANUP_DIRS[@]:-}"; do
    if [ -n "$d" ] && [ -d "$d" ]; then
      rm -rf -- "$d"
    fi
  done
}
trap cleanup EXIT

step() {
  echo "==> $1"
}

pass() {
  PASSED_STEPS+=("$1")
}

# 1. Base sync check
step "Checking sync with ${BASE_REF} (${BASE_SHA})"
if ! git merge-base --is-ancestor "$BASE_REF" HEAD; then
  if [ "$STRICT_BASE" -eq 1 ]; then
    echo "pre-pr: FAIL — HEAD (${HEAD_SHA}) is behind ${BASE_REF} (${BASE_SHA}). Merge ${BASE_REF} first." >&2
    exit 1
  fi
  echo "pre-pr: WARN — HEAD (${HEAD_SHA}) is behind ${BASE_REF} (${BASE_SHA}); merge ${BASE_REF} before pushing." >&2
fi
pass "base-sync"

# Collect changed files (committed + staged + unstaged + untracked) relative to merge-base
CHANGED_FILES="$(
  {
    git -c core.quotePath=false diff --name-only "${MERGE_BASE}..HEAD"
    git -c core.quotePath=false diff --name-only --cached
    git -c core.quotePath=false diff --name-only
    git -c core.quotePath=false ls-files --others --exclude-standard
  } | sort -u
)"

# 2. CHANGELOG guard
step "Checking CHANGELOG.md is untouched"
if [ "$ALLOW_CHANGELOG" -eq 0 ]; then
  if printf '%s\n' "$CHANGED_FILES" | grep -iqE '(^|/)changelog\.md$'; then
    echo "pre-pr: FAIL — CHANGELOG.md must not be edited in code PRs (pass --allow-changelog for release PRs)." >&2
    exit 1
  fi
fi
pass "changelog"

# 3. DCO sign-off on all non-merge commits in base..HEAD
step "Checking DCO sign-off in ${BASE_REF}..HEAD"
COMMIT_LIST="$(git rev-list --no-merges "${BASE_REF}..HEAD")"
dco_fail=0
dco_count=0
while IFS= read -r sha; do
  [ -z "$sha" ] && continue
  dco_count=$((dco_count + 1))
  email="$(git log -1 --format='%ae' "$sha")"
  body="$(git log -1 --format='%B' "$sha")"
  signoffs="$(printf '%s\n' "$body" | grep -iE '^Signed-off-by: .+ <.+>[[:space:]]*$' || true)"
  if ! printf '%s\n' "$signoffs" | grep -qiF -- "<${email}>"; then
    echo "pre-pr: FAIL — commit ${sha} is missing DCO sign-off for <${email}>. Use: git commit -s" >&2
    dco_fail=1
  fi
done <<< "$COMMIT_LIST"
if [ "$dco_fail" -ne 0 ]; then
  exit 1
fi
echo "    checked ${dco_count} commit(s)"
pass "dco(${dco_count})"

# 4. Private-name check (uses scripts/ci/check_private_names.py when available)
if [ -f "scripts/ci/check_private_names.py" ]; then
  step "Running private-name check against ${MERGE_BASE}"
  if [ -n "${PRIVATE_NAME_LIST+x}" ]; then
    python3 scripts/ci/check_private_names.py --base "$MERGE_BASE" --require-list
    pass "private-names"
  else
    python3 scripts/ci/check_private_names.py --base "$MERGE_BASE"
    pass "private-names(no-list)"
  fi
fi

# 5. ShellCheck on changed shell scripts
CHANGED_SH="$(printf '%s\n' "$CHANGED_FILES" | grep -E '\.sh$' || true)"
if [ -n "$CHANGED_SH" ]; then
  if command -v shellcheck >/dev/null 2>&1; then
    step "Running shellcheck on changed shell scripts"
    while IFS= read -r shfile; do
      [ -f "$shfile" ] || continue
      shellcheck -- "$shfile"
    done < <(printf '%s\n' "$CHANGED_SH")
    pass "shellcheck"
  else
    echo "pre-pr: WARN — shellcheck not installed; skipping shell script lint." >&2
  fi
fi

# 6. Backend gates (ruff, mypy, Alembic heads & compat, contract snapshots)
if [ "$SKIP_BACKEND" -eq 0 ] && [ -d "backend" ]; then
  BACKEND_CHANGED="$(printf '%s\n' "$CHANGED_FILES" | grep -E '^backend/' || true)"
  if [ -n "$BACKEND_CHANGED" ]; then
    BACKEND_PY=()
    BACKEND_RUFF=()
    BACKEND_MYPY=()
    BACKEND_PYTEST=()

    if [ -x "backend/.venv/bin/python" ] \
      && [ -x "backend/.venv/bin/ruff" ] \
      && [ -x "backend/.venv/bin/mypy" ] \
      && [ -x "backend/.venv/bin/pytest" ]; then
      BACKEND_PY=("${REPO_ROOT}/backend/.venv/bin/python")
      BACKEND_RUFF=("${REPO_ROOT}/backend/.venv/bin/ruff")
      BACKEND_MYPY=("${REPO_ROOT}/backend/.venv/bin/mypy")
      BACKEND_PYTEST=("${REPO_ROOT}/backend/.venv/bin/pytest")
    elif command -v uv >/dev/null 2>&1; then
      BACKEND_PY=(uv run --locked --project "${REPO_ROOT}/backend" python)
      BACKEND_RUFF=(uv run --locked --project "${REPO_ROOT}/backend" ruff)
      BACKEND_MYPY=(uv run --locked --project "${REPO_ROOT}/backend" mypy)
      BACKEND_PYTEST=(uv run --locked --project "${REPO_ROOT}/backend" pytest)
    else
      echo "pre-pr: FAIL — neither backend/.venv nor uv is available. Run with --skip-backend or set up backend/.venv." >&2
      exit 1
    fi

    step "Running backend ruff format, ruff check, and mypy"
    (
      cd "${REPO_ROOT}/backend"
      "${BACKEND_RUFF[@]}" format --check src/ tests/
      "${BACKEND_RUFF[@]}" check src/ tests/
      "${BACKEND_MYPY[@]}" src/
    )
    pass "ruff+mypy"

    if [ -f "scripts/ci/check_migration_heads.py" ]; then
      step "Checking Alembic single migration head"
      HEADS_ARGS=(backend/alembic/versions)
      if git cat-file -e "${BASE_REF}:backend/alembic/versions" 2>/dev/null; then
        BASE_MIG_DIR="$(mktemp -d)"
        CLEANUP_DIRS+=("$BASE_MIG_DIR")
        git archive "$BASE_REF" backend/alembic/versions | tar -x -C "$BASE_MIG_DIR"
        HEADS_ARGS+=(--main "${BASE_MIG_DIR}/backend/alembic/versions")
      fi
      "${BACKEND_PY[@]}" scripts/ci/check_migration_heads.py "${HEADS_ARGS[@]}"
      pass "migration-heads"
    fi

    if [ -f "scripts/ci/check_migration_compat.py" ]; then
      step "Checking Alembic migration backward compatibility"
      "${BACKEND_PY[@]}" scripts/ci/check_migration_compat.py
      pass "migration-compat"
    fi

    # Contract & MCP snapshot tests when backend source or contracts change
    if printf '%s\n' "$BACKEND_CHANGED" | grep -qE '^backend/(src/|contracts/)'; then
      SNAP_TESTS=()
      for t in \
        "tests/test_mcp_tools_snapshot_drift.py" \
        "tests/test_mcp_surface_filter.py" \
        "tests/cross/test_mcp_surface_conformance.py"; do
        if [ -f "backend/${t}" ]; then
          SNAP_TESTS+=("$t")
        fi
      done
      if [ "${#SNAP_TESTS[@]}" -gt 0 ]; then
        step "Running MCP & contract snapshot tests"
        (
          cd "${REPO_ROOT}/backend"
          "${BACKEND_PYTEST[@]}" "${SNAP_TESTS[@]}" -q
        )
        pass "snapshots"
      fi
    fi
  else
    echo "==> No backend/ files changed; skipping backend lint/type/migration checks."
    pass "backend(unchanged)"
  fi
fi

SUMMARY=""
for s in "${PASSED_STEPS[@]}"; do
  if [ -z "$SUMMARY" ]; then
    SUMMARY="$s"
  else
    SUMMARY="${SUMMARY}, ${s}"
  fi
done
echo "PRE-PR PASS (${SUMMARY}; base=${BASE_SHA}, head=${HEAD_SHA})"
