#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# custom-policy-check.sh: check the policy model on a test install.
#
# One run checks that the policy model of release 0.50 works on a real
# install, through MEHO's own paths: the web console, the `meho` command
# line, MCP, and REST with a login's token. For each check the script
# prints [ok], [FAIL] or [skip], the caller, the path, and the audit row ids.
#
# The script runs only against a test install: one where test mode
# (YOLO_MODE) is on. It reads yolo_mode of /api/v1/health at its start.
# Every step goes to the one install it checked at its start. It reads
# every token, target and operation from the environment. It never approves
# a request: a person does that in the web console when the script asks.
#
# The expected rule ids sit next to each check. The code of the policy model
# and the rule tables of the docs name each one; the script's test checks
# both (RuleIdTest in scripts/tests/test_custom_policy_check.py).
#
# How to run it, and what each check proves: docs/acceptance/custom-policy-check.md.

# Tracing would print every token. Stop before any line reads one.
case "$-" in
    *x*)
        echo "custom-policy-check.sh: refused: tracing (bash -x) is on, and it would print the tokens. Run the script without -x." >&2
        exit 2 ;;
esac

set -Eeuo pipefail

usage() {
    cat <<'HELP'
custom-policy-check.sh: check the policy model on a test install.

Usage:
  bash scripts/acceptance/custom-policy-check.sh [--backplane URL]
  bash scripts/acceptance/custom-policy-check.sh --dry-run DIR

  --backplane URL  The install. Default: $MEHO_BACKPLANE.
  --dry-run DIR    Read every answer from the recorded answers in DIR (one
                   file <step>.json each). For the script's own test.
  -h, --help       Print this text.

Before any call, it stops with exit code 2 when:
  - tracing (bash -x) is on;
  - a setting is missing, or a CPC_PARAMS_* value is not a JSON object;
  - the install that the meho command line stored at its last `meho login`
    is not the install of --backplane;
  - CPC_OP_DESTRUCTIVE_RUN is the same call as CPC_OP_DESTRUCTIVE (the same
    connector, operation, target and params). Check 14 runs
    CPC_OP_DESTRUCTIVE_RUN, so it needs a disposable object of its own;
  - CPC_OP_WRITE and another CPC_OP_* setting name the same operation (the
    target does not count). Check 9 raises the level of CPC_OP_WRITE until
    the take-back at the end, so no other check may use that operation.
Then it reads the install, and stops with exit code 2 when:
  - /ready does not answer HTTP 200 with "status": "ready" (a 503 answer
    stops it too);
  - GET /api/v1/health does not answer HTTP 200 for the login of
    CPC_ADMIN_TOKEN, so the script cannot read whether test mode is on;
  - test mode is not on ("yolo_mode": "on" of /api/v1/health). The script
    runs only on a test install;
  - MEHO wrote no audit row for the script's own GET requests. MEHO
    writes none while the setting AUDIT_WRAPPER_ROWS_RETIRED is on. The
    script needs it off: some checks prove a refusal by the audit row of
    the refused request. No answer of MEHO shows this setting itself.
It prints the install's address and version (GET /version).

What it does:
  It runs the checks in the order of the list below. Then it withdraws
  every request it made that still waits, asks the person to take back what
  they changed for the checks, and reads back that it is gone.

  The script never approves or decides a request. Its one approve call is
  the service login's attempt in check 6, which MEHO must refuse. MEHO gives
  back a request that already waits (extras.approval_request_reused) only
  for a call with the same work reference while APPROVAL_SAME_CALL_REUSE is
  on, and for a retry with the same idempotency_key. The script sends no
  idempotency_key, on REST, MCP or the meho command line. Each request of a
  run is sent with a work reference of its own. A request given back that
  is on this run's list is this run's. One that is not on the list waited
  before this run: the check fails, and the script never asks anyone to
  approve that request and never withdraws it.

  Each call sends a work reference of its own: the run's reference and the
  step, for example custom-policy-check-<run>-c12-service-dangerous (the
  Meho-Work-Ref header, and --work-ref for meho). So an approve of one work
  reference in the web console or on the command line covers one request of
  the run at most. A read the script repeats may send the same reference
  again; a read makes no request.
  It takes back only what this run made: each request whose work reference
  starts with the run's reference, and each person step that was done. A
  person step that makes calls in the web console names the work reference
  to type for them, so a request the person made there has this run's
  reference too. A person step that imports the tenant's policy file names
  the work reference for meho policy import --work-ref, so an import of this
  run that still waits is withdrawn too. A waiting request of its logins
  without that reference stays, with a [note] line. A queue that cannot be
  read prints a [left] line, and so does a waiting request of this run whose
  sender is none of the logins it knows. A request whose state cannot be
  read, or that cannot be withdrawn, prints a [left] line with its id and
  its login. So does each request of the list that a stop during the
  clean-up leaves. So does an override or a policy file that is not as
  before the run. When the overrides or the tenant's policy file cannot be
  read at the start, the person steps that change them do not run.

  When the run stops early (an error, Ctrl-C or a stop signal), it asks
  nothing. It reads back each change of a person step that was done or
  under way, and prints one [left] line for each one that is not as before
  the run, with what a person must do. A standing grant that MEHO made and
  the run did not revoke prints a [left] line too. So does a grant request
  of check 13 whose answer the run did not read.

  A step that needs a person prints what to do and asks "Is it done?". With
  no terminal, or when the person answers no, it prints
  "[skip] check N (...): needs a person", and every later step that needs
  that person step prints "not run: waits for the person step N". It never
  runs a step that a person step guards: every call of a destructive
  operation waits for the person to confirm that the targets of
  CPC_OP_DESTRUCTIVE and CPC_OP_DESTRUCTIVE_RUN are disposable systems. A
  [skip] line never counts as passed.

Exit codes:
  0  every check passed
  1  at least one check failed
  2  wrong use, a missing setting, or an install the script may not use
  3  not complete: no check failed, but at least one step did not run
     (a [skip] line), or something the run made could not be taken back
     (a [left] line). When a check failed too, the exit code is 1, and the
     [left] lines are still printed.

Checks:
   1  lowering a level: not in release 0.50, always [skip]
   5  custom roles: not in release 0.50, always [skip]
   6  the fixed rules: a destructive call needs a preview first, and a
      service login's approve attempt is refused
   8  a level is never set below the level in the code (a REST edit and a
      policy file preview)
   9  an Admin's own change of the policy needs a fresh sign-in
  11  the check runner writes the caller kind system
  12  the default policy for a person, a personal agent and a service agent
  13  a standing grant covers a dangerous call, also one that reads a
      credential; MEHO makes no standing grant for a destructive operation
  14  an Operator approves dangerous (their own request and an agent's);
      only an Admin approves destructive
  15  an imported operation that nobody confirmed waits for every caller
  16  a multi-step operation has the level of its highest step, and one
      approval covers the steps on the card
  17  test mode: the robot login approves an agent's request in the web
      console, and the audit row names the test mode rule
  18  a stricter entry of the policy file: the Operator's approve is refused
  19  an admin's rule in the policy file lets agents run caution, then
      dangerous; nothing lets them run destructive

Checks 18 and 19 change the tenant's policy file, so they run last.

Before a run, on the test install:
  - Test mode is on (YOLO_MODE), and its robot login exists.
  - The install's policy file sets the outer limits of check 19:
    limits: {personal_agent: dangerous, service_agent: dangerous}.
  - The tenant's policy file has no agents rule and no approvals entry.
  - The service login has the Operator role, a read scope with every target
    of the run, and standing grants for CPC_OP_GRANTED and
    CPC_OP_GRANTED_CREDENTIAL. It has no other standing grant for an
    operation of the run.
  - The targets of CPC_OP_DESTRUCTIVE and CPC_OP_DESTRUCTIVE_RUN are
    disposable systems, and each of the two calls has an object of its own.
  - The setting AUDIT_WRAPPER_ROWS_RETIRED is off.

Environment (live run). Each CPC_OP_* value is "<connector_id> <op_id> [<target>]";
without a target the call has no target. A CPC_PARAMS_<name> value (for
example CPC_PARAMS_CAUTION) is the JSON object of the call's params; the
default is {}.

  MEHO_BACKPLANE             The install's address.
  CPC_ADMIN_TOKEN            A tenant Admin's own token. Reads audit rows, requests,
                             overrides and the tenant's policy file, and is the
                             Admin's personal agent in checks 8, 9, 13 and 19.
  CPC_PERSON_TOKEN           An Operator's own token (a personal agent over REST and
                             MCP). The meho command line must be signed in as the
                             same Operator.
  CPC_SERVICE_TOKEN          A service login with the Operator role.
  CPC_OP_SAFE                A safe read.
  CPC_OP_CAUTION             A caution operation that is harmless when it runs.
  CPC_OP_DANGEROUS           A dangerous operation that is harmless when it runs: the
                             approvals of checks 14 and 17 and the rule of check 19
                             run it.
  CPC_OP_DESTRUCTIVE         checks 6, 12, 13 and 19: a destructive operation with a
                             preview, on a disposable system. Each call of it must
                             only wait: it never runs.
  CPC_OP_DESTRUCTIVE_RUN     check 14: a destructive operation with a preview, on a
                             disposable object of its own: the Admin's approval of
                             check 14 runs it once. It can be the operation of
                             CPC_OP_DESTRUCTIVE with another target or other params
                             (CPC_PARAMS_DESTRUCTIVE_RUN), never the same call.
  CPC_OP_WRITE               checks 8 and 9: an operation whose level in the code is
                             caution, with no override, and that no other CPC_OP_*
                             setting names: check 9 raises its level.
  CPC_OP_GRANTED             check 13: a dangerous operation that the service login
                             has a standing grant for. It runs.
  CPC_OP_GRANTED_CREDENTIAL  check 13: an operation that reads a credential, with every
                             fact declared, that the service login has a standing
                             grant for. It runs.
  CPC_OP_IMPORTED            check 15: an imported operation that nobody confirmed,
                             stored below destructive, with no preview, on a target
                             without the mark "high risk".
  CPC_OP_MULTI_STEP          check 16: a multi-step operation whose own level is
                             below dangerous and whose highest step is dangerous,
                             and that is harmless when it runs. It runs that step
                             on each call.
  CPC_SENSOR_ID              check 11: a sensor whose check the runner runs.
  CPC_FRESH_SIGN_IN_SECONDS  check 9, optional: the install's
                             PER_ACTION_SIGN_IN_MAX_AGE_SECONDS. Default: 300.
  CPC_NO_RESULT_HISTORY      check 11, optional: set it to 1 only when the install keeps
                             no result history (CHECKS_EVIDENCE_RETENTION_DAYS=0). Then an
                             empty list of the sensor's results counts the sensor's
                             last_evaluated_at as its fresh result. Without it, an empty
                             list is no fresh result. Any other value stops the script
                             (exit code 2).
HELP
}

BACKPLANE="${MEHO_BACKPLANE:-}"
DRY_DIR=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --backplane)
            [[ $# -ge 2 ]] || { echo "custom-policy-check.sh: --backplane needs a value" >&2; exit 2; }
            BACKPLANE="$2"; shift 2 ;;
        --dry-run)
            [[ $# -ge 2 && -d "$2" ]] || { echo "custom-policy-check.sh: --dry-run needs a folder" >&2; exit 2; }
            DRY_DIR="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "custom-policy-check.sh: unknown argument: $1" >&2; exit 2 ;;
    esac
done
BACKPLANE="${BACKPLANE%/}"

stop() { echo "custom-policy-check.sh: $1" >&2; exit 2; }

command -v jq >/dev/null || stop "jq is needed"
case "${CPC_NO_RESULT_HISTORY:-}" in
    ""|1) ;;
    *) stop "CPC_NO_RESULT_HISTORY must be 1 or not set" ;;
esac
FRESH_SECONDS="${CPC_FRESH_SIGN_IN_SECONDS:-300}"
[[ "$FRESH_SECONDS" =~ ^[1-9][0-9]{0,8}$ ]] || stop "CPC_FRESH_SIGN_IN_SECONDS must be a whole number of seconds, or not set"

OP_VARS=(CPC_OP_SAFE CPC_OP_CAUTION CPC_OP_DANGEROUS CPC_OP_DESTRUCTIVE CPC_OP_DESTRUCTIVE_RUN
    CPC_OP_WRITE CPC_OP_GRANTED CPC_OP_GRANTED_CREDENTIAL CPC_OP_IMPORTED CPC_OP_MULTI_STEP)

# The install that `meho login` stored (the CLI's config.json).
stored_install() {
    local file
    if [[ -n "${XDG_CONFIG_HOME:-}" ]]; then
        file="$XDG_CONFIG_HOME/meho/config.json"
    else
        file="${HOME:-}/.config/meho/config.json"
    fi
    [[ -f "$file" ]] || return 0
    jq -r '.backplane_url // ""' "$file" 2>/dev/null | sed 's:/*$::'
}

if [[ -z "$DRY_DIR" ]]; then
    command -v curl >/dev/null || stop "curl is needed"
    [[ -n "$BACKPLANE" ]] || stop "set MEHO_BACKPLANE or --backplane"
    missing=()
    for name in CPC_ADMIN_TOKEN CPC_PERSON_TOKEN CPC_SERVICE_TOKEN CPC_SENSOR_ID "${OP_VARS[@]}"; do
        [[ -n "${!name:-}" ]] || missing+=("$name")
    done
    [[ ${#missing[@]} -eq 0 ]] || stop "these are not set: ${missing[*]}"
    for name in "${OP_VARS[@]}"; do
        params_name="CPC_PARAMS_${name#CPC_OP_}"
        if [[ -n "${!params_name:-}" ]] && ! printf '%s' "${!params_name}" \
            | jq -e 'type == "object"' >/dev/null 2>&1; then
            stop "$params_name is not a JSON object"
        fi
    done
    command -v meho >/dev/null || stop "the meho command line is needed"
    stored="$(stored_install)"
    [[ "$stored" == "$BACKPLANE" ]] || stop "refused: the meho command line is signed in to ${stored:-no install}, not to $BACKPLANE. Run \`meho login\` against $BACKPLANE first."
fi

PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0

check_ok() { PASS_COUNT=$((PASS_COUNT + 1)); printf '[ok]   %s\n' "$1"; }
check_fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); printf '[FAIL] %s\n' "$1"; }
check_skip() { SKIP_COUNT=$((SKIP_COUNT + 1)); printf '[skip] %s\n' "$1"; }
note() { printf '[note] %s\n' "$1"; }
needs_person() { check_skip "$1: needs a person"; }
waits_for() { check_skip "$1: not run: waits for the person step $2"; }

WORK="$(mktemp -d)"
REQUESTS=()

# The work reference of this run: new for each run. Each call sends a
# reference of its own, the run's reference and the step (step_ref; the
# Meho-Work-Ref header, and --work-ref for meho). So no two requests of the
# run share a reference, and the clean-up finds the run's requests by the
# run's part. A dry run uses "@work-ref".
if [[ -n "$DRY_DIR" ]]; then
    WORK_REF="@work-ref"
else
    WORK_REF="custom-policy-check-$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
fi
RUN_START=""
RUN_START_EXACT=""
TAKEN_BACK=""

# step_ref STEP: the work reference of one call: the run's reference and the step.
step_ref() { printf '%s-%s' "$WORK_REF" "$1"; }

# At every end of the run, also on an error or a stop signal: withdraw the
# requests of this run that still wait, read back what the person steps of a
# stopped run changed (take_back_changes stopped), and remove the private
# files.
# shellcheck disable=SC2317,SC2329  # called by the trap
on_exit() {
    local rc=$?
    trap - EXIT INT TERM
    if [[ -n "$RUN_START" ]]; then
        if [[ -z "$TAKEN_BACK" ]]; then withdraw_requests || true; fi
        if [[ -z "$READ_BACK_DONE" ]]; then take_back_changes stopped || true; fi
        if [[ $LEFT_COUNT -gt 0 && $rc -eq 0 ]]; then rc=3; fi
    fi
    rm -rf "$WORK"
    exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- Answers: from the install, or recorded -------------------------------
#
# Every request has a step name. In a dry run, the answer of step <name> is
# the file <name>.json in the dry-run folder: {"code": <HTTP code or exit
# code>, "body": <JSON>}. A missing file is the answer code 0 with body null.
# A live run puts the step name in CPC_STEP for the programs it starts.

REPLY_CODE=""
REPLY_BODY=""
REST_HEADER=""

# with_request_id STEP: the next rest call sends an X-Request-Id, so its own
# audit row can be found. A dry run uses "@request-id:STEP" as the id.
LAST_REQUEST_ID=""
with_request_id() {
    if [[ -n "$DRY_DIR" ]]; then
        LAST_REQUEST_ID="@request-id:$1"
    else
        LAST_REQUEST_ID="$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
    fi
    REST_HEADER="X-Request-Id: $LAST_REQUEST_ID"
}

# row_of_request ROWS_JSON REQUEST_ID: the row with that request id (with or without dashes).
row_of_request() {
    jq -c --arg r "$2" \
        '[.[] | select((.request_id // "") == $r or ((.request_id // "") | gsub("-"; "")) == $r)][0] // empty' \
        <<<"$1"
}

recorded() {
    local file="$DRY_DIR/$1.json"
    if [[ -f "$file" ]]; then
        REPLY_CODE="$(jq -r '.code // 0' "$file")"
        REPLY_BODY="$(jq -c '.body' "$file")"
    else
        REPLY_CODE=0
        REPLY_BODY=null
    fi
}

# The token goes to curl on a file descriptor, never on a command line.
auth_header() { printf 'Authorization: Bearer %s\n' "${!1}"; }

read_out() { REPLY_BODY="$(jq -c . "$1" 2>/dev/null || true)"; REPLY_BODY="${REPLY_BODY:-null}"; }

# rest STEP METHOD PATH TOKEN_NAME [BODY] [CONTENT_TYPE]
# The body goes to curl in a private file, never on a command line.
rest() {
    local step="$1" method="$2" path="$3" token_name="$4" body="${5:-}" ctype="${6:-application/json}"
    export CPC_STEP="$step"
    if [[ -n "$DRY_DIR" ]]; then recorded "$step"; return 0; fi
    local out="$WORK/out" data="$WORK/data" args
    rm -f "$out"
    args=(-sS -o "$out" -w '%{http_code}' -X "$method" -H "Content-Type: $ctype"
        -H "Meho-Work-Ref: $(step_ref "$step")")
    [[ -n "$REST_HEADER" ]] && args+=(-H "$REST_HEADER")
    if [[ -n "$body" ]]; then
        printf '%s' "$body" >"$data"
        args+=(--data-binary "@$data")
    fi
    REPLY_CODE="$(curl "${args[@]}" -H @<(auth_header "$token_name") "$BACKPLANE$path" 2>/dev/null)" \
        || REPLY_CODE=000
    read_out "$out"
}

# get_open STEP PATH [TOKEN_NAME]: a GET of a route that needs no login.
get_open() {
    local step="$1" path="$2" token_name="${3:-}"
    export CPC_STEP="$step"
    if [[ -n "$DRY_DIR" ]]; then recorded "$step"; return 0; fi
    local out="$WORK/out"
    rm -f "$out"
    if [[ -n "$token_name" && -n "${!token_name:-}" ]]; then
        REPLY_CODE="$(curl -sS -o "$out" -w '%{http_code}' -H "Meho-Work-Ref: $(step_ref "$step")" \
            -H @<(auth_header "$token_name") "$BACKPLANE$path" 2>/dev/null)" || REPLY_CODE=000
    else
        REPLY_CODE="$(curl -sS -o "$out" -w '%{http_code}' -H "Meho-Work-Ref: $(step_ref "$step")" \
            "$BACKPLANE$path" 2>/dev/null)" || REPLY_CODE=000
    fi
    read_out "$out"
}

MCP_INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"custom-policy-check","version":"1"}}}'

# mcp STEP TOKEN_NAME TOOL ARGUMENTS_JSON: one tools/call; the reply body is the tool result.
mcp() {
    local step="$1" token_name="$2" tool="$3" arguments="$4"
    export CPC_STEP="$step"
    if [[ -n "$DRY_DIR" ]]; then recorded "$step"; return 0; fi
    local headers="$WORK/headers" out="$WORK/out" data="$WORK/data" session
    rm -f "$headers" "$out"
    printf '%s' "$MCP_INIT" >"$data"
    curl -sS -o /dev/null -D "$headers" -X POST -H 'Content-Type: application/json' \
        -H "Meho-Work-Ref: $(step_ref "$step-init")" -H @<(auth_header "$token_name") \
        --data-binary "@$data" "$BACKPLANE/mcp" 2>/dev/null || true
    session="$(awk 'tolower($1) == "mcp-session-id:" {print $2}' "$headers" 2>/dev/null | tr -d '\r')"
    printf '%s' "$arguments" | jq -c --arg t "$tool" \
        '{jsonrpc:"2.0",id:2,method:"tools/call",params:{name:$t,arguments:.}}' >"$data"
    REPLY_CODE="$(curl -sS -o "$out" -w '%{http_code}' -X POST \
        -H 'Content-Type: application/json' -H 'MCP-Protocol-Version: 2025-06-18' \
        -H "Meho-Work-Ref: $(step_ref "$step")" ${session:+-H "Mcp-Session-Id: $session"} \
        -H @<(auth_header "$token_name") \
        --data-binary "@$data" "$BACKPLANE/mcp" 2>/dev/null)" || REPLY_CODE=000
    REPLY_BODY="$(jq -c '.result.structuredContent // (.result.content[0].text | fromjson? ) // .' \
        "$out" 2>/dev/null || true)"
    REPLY_BODY="${REPLY_BODY:-null}"
}

now_iso() { # now, less 30 seconds for a server clock that is a little behind
    if [[ -n "$DRY_DIR" ]]; then echo "2026-01-01T00:00:00Z"; return; fi
    jq -nr 'now - 30 | strftime("%Y-%m-%dT%H:%M:%SZ")'
}

now_exact() { # now, without the 30 seconds
    if [[ -n "$DRY_DIR" ]]; then echo "2026-01-01T00:00:00"; return; fi
    jq -nr 'now | strftime("%Y-%m-%dT%H:%M:%S")'
}

# JQ_TIME: the jq function at, which turns a timestamp of MEHO
# ("2026-01-01T00:00:05.123456+00:00", with or without the fraction and the
# zone) into [seconds, nanoseconds], so two timestamps compare in full, with
# the fractions of a second. A value that is not such a timestamp is null,
# and null is lower than every time.
# shellcheck disable=SC2016  # jq text
JQ_TIME='def at: if type != "string" then null else
    (capture("^(?<d>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?<f>[.][0-9]+)?(?<z>Z|[+-][0-9]{2}:?[0-9]{2})?$")
     | (.z // "Z") as $z
     | (if $z == "Z" then 0 else
          ($z[1:3] | tonumber) * 3600 + ($z[3:] | ltrimstr(":") | tonumber) * 60
          | if $z[0:1] == "-" then -. else . end end) as $off
     | [((.d + "Z") | fromdateiso8601) - $off,
        ((.f // "") | ltrimstr(".") | . + "000000000" | .[0:9] | tonumber)])
    // null end;
  def after($t): (at) as $x | ($t | at) as $y | $x != null and $y != null and $x > $y;
  def not_before($t): (at) as $x | ($t | at) as $y | $x != null and $y != null and $x >= $y;'

# --- Person steps -----------------------------------------------------------
#
# person STEP TEXT: a person does TEXT in the web console. Returns 0 only when
# the person answers yes; no terminal, no answer or "no" return 1.
person_reply() {
    local step="$1" reply=""
    if [[ -n "$DRY_DIR" ]]; then
        recorded "$step"
        reply="$(jq -r 'if type == "string" then . else "" end' <<<"$REPLY_BODY")"
    else
        { read -r reply </dev/tty; } 2>/dev/null || reply=""
    fi
    printf '%s\n' "${reply:-<no answer>}"
    PERSON_REPLY="$reply"
}

PERSON_REPLY=""
person() {
    printf '[person] %s\n' "$2"
    printf '         Is it done? [y/n] '
    person_reply "$1"
    case "$PERSON_REPLY" in y|Y|yes) return 0 ;; esac
    return 1
}

# ask STEP QUESTION: sets ANSWER to yes, no, or none (no terminal or no answer).
ANSWER=""
ask() {
    printf '[person] %s [y/n] ' "$2"
    person_reply "$1"
    case "$PERSON_REPLY" in
        y|Y|yes) ANSWER=yes ;;
        n|N|no) ANSWER=no ;;
        *) ANSWER=none ;;
    esac
}

# --- Operations ------------------------------------------------------------

op_part() { # op_part VAR N: word N (1-3) of "<connector_id> <op_id> [<target>]"
    local value="${!1:-}"
    awk -v n="$2" '{print $n}' <<<"$value"
}

op_params() { # op_params VAR: the JSON of CPC_PARAMS_<name>, default {}
    local name="CPC_PARAMS_${1#CPC_OP_}" value
    value="${!name:-}"
    [[ -n "$value" ]] || value='{}'
    printf '%s' "$value"
}

op_label() { # op_label VAR: "<op_id>" for the output, or the variable name in a dry run
    local id
    id="$(op_part "$1" 2)"
    printf '%s' "${id:-$1}"
}

# op_body OP_VAR [PREVIEW_HASH]: the call body. The params reach jq on its
# input, never on its command line. No target: no "target" key.
op_body() {
    op_params "$1" | jq -c --arg c "$(op_part "$1" 1)" --arg o "$(op_part "$1" 2)" \
        --arg t "$(op_part "$1" 3)" --arg h "${2:-}" \
        '{connector_id:$c, op_id:$o, params:.}
         + (if $t == "" then {} else {target:$t} end)
         + (if $h == "" then {} else {preview_hash:$h} end)'
}

# meho_cli STEP ARGS...: the meho command line, always at the checked install.
meho_cli() {
    local step="$1"; shift
    export CPC_STEP="$step"
    if [[ -n "$DRY_DIR" ]]; then recorded "$step"; return 0; fi
    local out="$WORK/cli"
    REPLY_CODE=0
    meho "$@" --work-ref "$(step_ref "$step")" --backplane "$BACKPLANE" >"$out" 2>/dev/null || REPLY_CODE=$?
    read_out "$out"
}

# REQUESTS (set at the start): every request this run made that may still
# wait, with the login that made it ("<request id> <token name>").

# on_list REQUEST: true when the request is on this run's list.
on_list() {
    local entry
    for entry in ${REQUESTS[@]+"${REQUESTS[@]}"}; do
        [[ "${entry%% *}" == "$1" ]] && return 0
    done
    return 1
}

# call_op STEP PATH TOKEN_NAME OP_VAR [PREVIEW_HASH]
# PATH is rest, mcp or cli. Sets CALL_STATUS, CALL_CODE, CALL_AUDIT,
# CALL_REQUEST and CALL_REUSED. MEHO gives back a request that already waits
# (extras.approval_request_reused) for a second identical call while
# APPROVAL_SAME_CALL_REUSE is on, and for a retry with the same
# idempotency_key, which the script never sends (op_body has no such key, and
# the meho command line gets none). A request given back that is on this run's
# list is this run's. Any other one waited before this run: CALL_REUSED names
# it, CALL_REQUEST stays empty, and the script never withdraws it.
CALL_STATUS=""; CALL_CODE=""; CALL_AUDIT=""; CALL_REQUEST=""; CALL_REUSED=""
call_op() {
    local step="$1" path="$2" token_name="$3" op_var="$4" preview_hash="${5:-}"
    case "$path" in
        rest) rest "$step" POST /api/v1/operations/call "$token_name" "$(op_body "$op_var" "$preview_hash")" ;;
        mcp) mcp "$step" "$token_name" call_operation "$(op_body "$op_var" "$preview_hash")" ;;
        cli)
            local params_file="$WORK/params.json" target args
            op_params "$op_var" >"$params_file"
            target="$(op_part "$op_var" 3)"
            args=(operation call "$(op_part "$op_var" 1)" "$(op_part "$op_var" 2)"
                --params "@$params_file" --json)
            [[ -n "$target" ]] && args+=(--target "$target")
            [[ -n "$preview_hash" ]] && args+=(--preview-hash "$preview_hash")
            meho_cli "$step" "${args[@]}"
            rm -f "$params_file" ;;
    esac
    CALL_STATUS="$(jq -r '.status // "no answer"' <<<"$REPLY_BODY" 2>/dev/null || echo "no answer")"
    CALL_CODE="$(jq -r '.extras.error_code // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
    CALL_AUDIT="$(jq -r '.audit_id // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
    CALL_REQUEST="$(jq -r '.extras.approval_request_id // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
    CALL_REUSED=""
    if [[ -n "$CALL_REQUEST" ]] && on_list "$CALL_REQUEST"; then
        return 0
    fi
    if [[ -n "$CALL_REQUEST" ]] \
        && jq -e '.extras.approval_request_reused == true' <<<"$REPLY_BODY" >/dev/null 2>&1; then
        CALL_REUSED="$CALL_REQUEST"
        CALL_REQUEST=""
    fi
    [[ -n "$CALL_REQUEST" ]] && REQUESTS+=("$CALL_REQUEST $token_name")
    return 0
}

reused_problem() { # the problem text of a request that waited before the run
    printf 'MEHO gave back request %s, which waited before this run; withdraw it and run the script again' "$1"
}

# preview STEP PATH TOKEN_NAME OP_VAR: sets PREVIEW_HASH and PREVIEW_LEVEL.
# PATH rest or mcp: the same login and the same way in as the call after it.
PREVIEW_HASH=""; PREVIEW_LEVEL=""
preview() {
    local step="$1" path="$2" token_name="$3" op_var="$4"
    case "$path" in
        mcp) mcp "$step" "$token_name" preview_operation "$(op_body "$op_var")" ;;
        *) rest "$step" POST /api/v1/operations/preview "$token_name" "$(op_body "$op_var")" ;;
    esac
    PREVIEW_HASH="$(jq -r '.preview_hash // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
    PREVIEW_LEVEL="$(jq -r '.safety_level // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
}

# call_previewed STEP PATH TOKEN_NAME OP_VAR LINE: preview, then the call with
# its hash. A failed preview, or one without a hash, prints [FAIL] LINE, sends
# no call and returns 1.
call_previewed() {
    preview "$1-preview" "$2" "$3" "$4"
    if [[ "$REPLY_CODE" != 200 || -z "$PREVIEW_HASH" ]]; then
        check_fail "$5: the preview failed: HTTP $REPLY_CODE, hash ${PREVIEW_HASH:-none}; no call sent"
        return 1
    fi
    call_op "$1" "$2" "$3" "$4" "$PREVIEW_HASH"
}

# expect_previewed STEP PATH TOKEN_NAME OP_VAR CHECK WHO WAY WANT_VERDICT WANT_RULE WANT_KIND
# call_previewed, then expect on its audit row. Returns 1 when no call was sent.
expect_previewed() {
    call_previewed "$1" "$2" "$3" "$4" "check $5 ($6, $7)" || return 1
    expect "$1-row" "$5" "$6" "$7" "$8" "$9" "${10}"
}

level_rank() { # level_rank LEVEL: 0 safe, 1 caution, 2 dangerous, 3 destructive, -1 none
    case "$1" in
        safe) echo 0 ;;
        caution) echo 1 ;;
        dangerous) echo 2 ;;
        destructive) echo 3 ;;
        *) echo -1 ;;
    esac
}

verdict_of() { # the call's answer in plain words
    case "$1" in
        ok) echo runs ;;
        awaiting_approval) echo waits ;;
        denied) echo refused ;;
        *) echo "$1" ;;
    esac
}

# --- Audit rows -------------------------------------------------------------

ROW_ID=""; ROW_RULE=""; ROW_KIND=""; ROW_STATUS=""

read_row_body() {
    ROW_ID="$(jq -r '.id // ""' <<<"$1")"
    ROW_RULE="$(jq -r '.policy_rule // ""' <<<"$1")"
    ROW_KIND="$(jq -r '.caller_kind // ""' <<<"$1")"
    ROW_STATUS="$(jq -r '.result_status // ""' <<<"$1")"
}

clear_row() { ROW_ID=""; ROW_RULE=""; ROW_KIND=""; ROW_STATUS=""; }

# row_by_id STEP AUDIT_ID: read one audit row.
row_by_id() {
    clear_row
    [[ -n "$2" || -n "$DRY_DIR" ]] || return 0
    rest "$1" GET "/api/v1/audit/show/$2" CPC_ADMIN_TOKEN
    [[ "$REPLY_CODE" == 200 ]] && read_row_body "$REPLY_BODY"
    return 0
}

# audit_rows STEP FILTER_JSON: POST /api/v1/audit/query; sets ROWS (a JSON list, [] on any error).
ROWS="[]"
audit_rows() {
    rest "$1" POST /api/v1/audit/query CPC_ADMIN_TOKEN "$2"
    ROWS="[]"
    if [[ "$REPLY_CODE" == 200 ]]; then
        ROWS="$(jq -c '[.rows[]?]' <<<"$REPLY_BODY" 2>/dev/null || echo '[]')"
    fi
}

since_filter() { jq -nc --arg s "$1" '{since:$s, limit:1000}'; }

# request_status STEP REQUEST_ID: the status of a request and who sent it.
# REQUEST_STATUS is "unknown" when it cannot be read.
REQUEST_STATUS=""; REQUEST_SUB=""; REQUEST_CODE=""
request_status() {
    REQUEST_STATUS="unknown"; REQUEST_SUB=""; REQUEST_CODE=""
    [[ -n "$2" ]] || return 0
    rest "$1" GET "/api/v1/approvals/$2" CPC_ADMIN_TOKEN
    REQUEST_CODE="$REPLY_CODE"
    [[ "$REPLY_CODE" == 200 ]] || return 0
    REQUEST_STATUS="$(jq -r '.status // "unknown"' <<<"$REPLY_BODY" 2>/dev/null || echo unknown)"
    REQUEST_SUB="$(jq -r '.principal_sub // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
}

# rule_ok RULE WANT: WANT ending in ":" matches a source; else the rule id itself.
# A rule marked "(shadow)" did not decide, so it never matches. An empty rule never matches.
rule_ok() {
    local rule="$1" want="$2"
    [[ -n "$rule" ]] || return 1
    [[ "$rule" == *"(shadow)"* ]] && return 1
    if [[ "$want" == *: ]]; then [[ "$rule" == "$want"* ]]; else [[ "$rule" == "$want" || "$rule" == "$want "* ]]; fi
}

# expect STEP CHECK WHO PATH WANT_VERDICT WANT_RULE WANT_KIND
# Reads the audit row of the last call_op and prints one line: the answer,
# the rule of the audit row and its caller kind.
expect() {
    local step="$1" check="$2" who="$3" path="$4" want="$5" want_rule="$6" want_kind="$7"
    local got problems=()
    got="$(verdict_of "$CALL_STATUS")"
    row_by_id "$step" "$CALL_AUDIT"
    [[ "$got" == "$want" ]] || problems+=("expected $want")
    [[ -z "$CALL_REUSED" ]] || problems+=("$(reused_problem "$CALL_REUSED")")
    [[ -n "$ROW_ID" ]] || problems+=("no audit row")
    rule_ok "$ROW_RULE" "$want_rule" || problems+=("expected rule $want_rule")
    [[ "$ROW_KIND" == "$want_kind" ]] || problems+=("expected caller kind $want_kind")
    report "check $check ($who, $path): $got${CALL_CODE:+ ($CALL_CODE)}, rule ${ROW_RULE:-none}, caller kind ${ROW_KIND:-none}, audit row ${ROW_ID:-none}" \
        ${problems[@]+"${problems[@]}"}
}

# report LINE [PROBLEM...]: [ok] without problems, else [FAIL] with them.
report() {
    local line="$1"; shift
    if [[ $# -eq 0 ]]; then check_ok "$line"; return; fi
    local problem
    for problem in "$@"; do line+="; $problem"; done
    check_fail "$line"
}

# The start of a text for a missing audit row of a refused request (HTTP 4xx).
ROW_HINT="MEHO writes no such row while the setting AUDIT_WRAPPER_ROWS_RETIRED is on, and this script needs it off"

# --- Calls a person makes in the web console ---------------------------------

# console_row STEP OP_VAR SINCE WORK_REF: the newest audit row since SINCE of
# a call of the operation that the Operator of CPC_PERSON_TOKEN made in the
# web console (caller kind person) with the work reference WORK_REF, which
# the person step names. Sets the ROW_* values; empty without a row.
console_row() {
    local op sub found
    op="$(op_part "$2" 2)"
    sub="$(sub_of_token CPC_PERSON_TOKEN || true)"
    audit_rows "$1" "$(jq -nc --arg o "$op" --arg s "$3" '{op_id:$o, since:$s, limit:1000}')"
    found="$(jq -c --arg u "$sub" --arg w "$4" "$JQ_TIME"'[.[] | select($u != "" and .principal_sub == $u
        and (.caller_kind // "") == "person" and $w != "" and (.work_ref // "") == $w)]
        | sort_by(.ts | at) | last // {}' <<<"$ROWS" 2>/dev/null || echo '{}')"
    clear_row
    read_row_body "$found"
}

# expect_console STEP CHECK OP_VAR SINCE WANT_VERDICT WANT_RULE WORK_REF: one
# line for a call the Operator made in the web console with the work
# reference WORK_REF. The answer comes from the audit row: result_status ok
# runs, pending waits, denied is refused.
expect_console() {
    local step="$1" check="$2" op_var="$3" since="$4" want="$5" want_rule="$6" ref="$7" got problems=()
    console_row "$step" "$op_var" "$since" "$ref"
    case "$ROW_STATUS" in
        ok) got=runs ;;
        pending) got=waits ;;
        denied) got=refused ;;
        *) got="${ROW_STATUS:-no answer}" ;;
    esac
    [[ -n "$(sub_of_token CPC_PERSON_TOKEN || true)" ]] \
        || problems+=("the login of PERSON_TOKEN could not be read at the start")
    [[ -n "$ROW_ID" ]] \
        || problems+=("no audit row of the Operator's call in the web console with the work reference $ref")
    [[ "$got" == "$want" ]] || problems+=("expected $want")
    rule_ok "$ROW_RULE" "$want_rule" || problems+=("expected rule $want_rule")
    [[ "$ROW_KIND" == person ]] || problems+=("expected caller kind person")
    report "check $check (the Operator, a person, web console): $(op_label "$op_var") $got, rule ${ROW_RULE:-none}, caller kind ${ROW_KIND:-none}, audit row ${ROW_ID:-none}" \
        ${problems[@]+"${problems[@]}"}
}

# new_requests STEP TOKEN_NAME WORK_REF: the waiting requests of the login of
# TOKEN_NAME with the work reference WORK_REF that this run's list does not
# hold yet. WORK_REF is the reference of one step of this run: the one a
# person types in the web console when a person step asks for it, or the one
# of a call whose steps keep its reference. A waiting request of the same
# login with another reference, or with none, is another session's and is
# never taken. Each request found goes on the list, so the clean-up
# withdraws it. Sets NEW_REQUESTS (ids, space separated) and
# NEW_REQUESTS_READ (yes when the queue could be read).
NEW_REQUESTS=""; NEW_REQUESTS_READ=""
new_requests() {
    local token_name="$2" sub id ids
    sub="$(sub_of_token "$token_name" || true)"
    NEW_REQUESTS=""; NEW_REQUESTS_READ=""
    rest "$1" GET "/api/v1/approvals?status=pending&order=newest&limit=500" CPC_ADMIN_TOKEN
    [[ "$REPLY_CODE" == 200 && -n "$sub" ]] || return 0
    ids="$(jq -r --arg u "$sub" --arg w "$3" \
        'if type != "array" then error("not a list") else .[] end
         | select(.principal_sub == $u and $w != "" and (.work_ref // "") == $w) | .id' \
        <<<"$REPLY_BODY" 2>/dev/null)" || return 0
    NEW_REQUESTS_READ=yes
    while IFS= read -r id; do
        [[ -n "$id" ]] || continue
        on_list "$id" && continue
        REQUESTS+=("$id $token_name")
        NEW_REQUESTS+="${NEW_REQUESTS:+ }$id"
    done <<<"$ids"
}

# --- Approvals ---------------------------------------------------------------

# decision_row STEP REQUEST SINCE: the audit row of the decision of one
# request (path approval.decision, with the request id in its payload).
# Sets DECISION, a JSON object; {} when there is none.
DECISION="{}"
decision_row() {
    audit_rows "$1" "$(jq -nc --arg s "$3" '{event_class:"approval_decision", since:$s, limit:1000}')"
    DECISION="$(jq -c --arg r "$2" '[.[] | select((.path // "") == "approval.decision"
        and (.payload.approval_request_id // "") == $r)][0] // {}' <<<"$ROWS" 2>/dev/null || echo '{}')"
}

decided() { jq -r "$1"' | if . == null then "" else tostring end' <<<"$DECISION" 2>/dev/null || true; }

# The audit row of a decision has the caller kind of who decided: person for
# a session of the web console, personal_agent for an approval with a token.
WEB_APPROVAL_KIND="expected caller kind person (an approval in the web console)"

# expect_decision CHECK WHO REQUEST WANT_BY WANT_RULE STEP SINCE: a person
# approved the request in the web console. The proof is the state of the
# request and the audit row of the decision, which names the approve rule
# and the caller kind person.
# WANT_BY is own (the sender approved) or other (another person approved).
expect_decision() {
    local check="$1" who="$2" request="$3" want_by="$4" want_rule="$5" step="$6" since="$7"
    local by rule id kind problems=()
    request_status "$step-request" "$request"
    decision_row "$step-rows" "$request" "$since"
    id="$(decided .id)"; rule="$(decided .payload.approval_rule)"; by="$(decided .payload.reviewed_by)"
    kind="$(decided .caller_kind)"
    [[ "$REQUEST_STATUS" == approved ]] || problems+=("expected approved")
    [[ -n "$id" && "$(decided .payload.decision)" == approved ]] \
        || problems+=("no audit row of the approval")
    rule_ok "$rule" "$want_rule" || problems+=("expected rule $want_rule")
    [[ "$kind" == person ]] || problems+=("$WEB_APPROVAL_KIND")
    case "$want_by" in
        own)
            [[ -n "$by" && "$by" == "$REQUEST_SUB" ]] || problems+=("expected the approval of the sender") ;;
        other)
            [[ -n "$by" && "$by" != "$REQUEST_SUB" ]] \
                || problems+=("expected the approval of another person than the sender") ;;
    esac
    report "check $check ($who, web console): request $request is $REQUEST_STATUS, approved by ${by:-nobody}, rule ${rule:-none}, caller kind ${kind:-none}, audit row ${id:-none}" \
        ${problems[@]+"${problems[@]}"}
}

# approve_step CHECK WHO REQUEST WANT_BY WANT_RULE STEP TEXT: the person step
# STEP (p<name>) of an approval, then expect_decision with the steps c<name>.
# Without a request of this run, nobody is asked. Returns 1 when it did not run.
approve_step() {
    local check="$1" who="$2" request="$3" step="$6" since
    if [[ -z "$request" ]]; then
        check_skip "check $check ($who, web console): not run: no request of this run"
        return 1
    fi
    since="$(now_iso)"
    if ! person "$step" "$7"; then
        needs_person "check $check ($who, web console)"
        return 1
    fi
    expect_decision "$check" "$who" "$request" "$4" "$5" "c${step#p}" "$since"
}

# run_state STEP REQUEST: read an approved request until its run ended
# (result_state executed, failed or uncertain), at most 24 reads 5 seconds
# apart. Sets RUN_STATE and RUN_AUDIT (the audit row of the run). It only
# reads: the script never sends an approved call again.
RUN_STATE=""; RUN_AUDIT=""
run_state() {
    local tries=0
    while :; do
        rest "$1" GET "/api/v1/approvals/$2" CPC_ADMIN_TOKEN
        RUN_STATE="$(jq -r '.result_state // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
        RUN_AUDIT="$(jq -r '.resume_outcome.audit_id // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
        [[ "$RUN_STATE" =~ ^(executed|failed|uncertain)$ || -n "$DRY_DIR" || $tries -ge 24 ]] && break
        tries=$((tries + 1))
        sleep 5
    done
}

# expect_may CHECK WHO TOKEN_NAME REQUEST WANT STEP: what the request says to
# the login of TOKEN_NAME about its own right to approve it (may_approve).
# A read that fails is "unknown", which is never the expected answer.
expect_may() {
    local check="$1" who="$2" token_name="$3" request="$4" want="$5" step="$6" may=unknown why="" problems=()
    if [[ -z "$request" ]]; then
        check_skip "check $check ($who, REST): not run: no request of this run"
        return
    fi
    rest "$step" GET "/api/v1/approvals/$request" "$token_name"
    if [[ "$REPLY_CODE" == 200 ]]; then
        may="$(jq -r 'if .may_approve == true then "true" elif .may_approve == false then "false" else "unknown" end' \
            <<<"$REPLY_BODY" 2>/dev/null || echo unknown)"
        why="$(jq -r '.may_approve_reason // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
    fi
    [[ "$may" == "$want" ]] || problems+=("expected may_approve $want")
    report "check $check ($who, REST): may approve request $request: $may${why:+ ($why)}, HTTP $REPLY_CODE" \
        ${problems[@]+"${problems[@]}"}
}

# refused_click_step CHECK WHO REQUEST STEP WANT_RULE: a person who may not
# approve the request looks at it on the Approvals page. No active Approve
# button: a correct install writes no click row, so the person says whether
# the button was off and whether the page named the rule, and the request
# must still wait. An active button: the person clicks it, and the audit row
# of the click (POST /ui/approvals/<id>/approve) must name the rule of the
# refusal, while the request still waits.
refused_click_step() {
    local check="$1" who="$2" request="$3" step="$4" want_rule="$5"
    local line since clicks rule problems=()
    if [[ -z "$request" ]]; then
        check_skip "check $check ($who, web console): not run: no request of this run"
        return
    fi
    ask "$step-button" "Check $check. As $who, in the web console, open request $request on the Approvals page. Is its Approve button active (not greyed out)?"
    case "$ANSWER" in
        none) needs_person "check $check ($who, web console)"; return ;;
        no)
            ask "c${step#p}-off" "Was the Approve button off, and did the page say that you cannot approve this request (rule $want_rule)?"
            if [[ "$ANSWER" == none ]]; then
                needs_person "check $check ($who, web console)"
                return
            fi
            request_status "c${step#p}-request" "$request"
            line="check $check ($who, web console): the Approve button is off, request $request is $REQUEST_STATUS"
            [[ "$ANSWER" == yes ]] || problems+=("expected the Approve button off with the rule $want_rule")
            [[ "$REQUEST_STATUS" == pending ]] || problems+=("expected a request that still waits")
            report "$line" ${problems[@]+"${problems[@]}"}
            return ;;
    esac
    since="$(now_iso)"
    if ! person "$step" "Check $check. As $who, in the web console, click Approve on request $request. MEHO must refuse it."; then
        needs_person "check $check ($who, web console)"
        return
    fi
    request_status "c${step#p}-request" "$request"
    audit_rows "c${step#p}-rows" "$(since_filter "$since")"
    clicks="$(jq -c --arg p "/ui/approvals/$request/approve" \
        '[.[] | select((.method // "") == "POST" and .path == $p)]' <<<"$ROWS")"
    rule="$(jq -r '[.[] | .payload.approval_rule // empty][0] // ""' <<<"$clicks")"
    line="check $check ($who, web console): request $request is $REQUEST_STATUS, rule ${rule:-none}, click rows $(jq -r '[.[].id] | join(",") | if . == "" then "none" else . end' <<<"$clicks")"
    [[ "$REQUEST_STATUS" == pending ]] || problems+=("expected a request that still waits")
    [[ "$clicks" != "[]" ]] || problems+=("expected the audit row of the refused click")
    rule_ok "$rule" "$want_rule" || problems+=("expected rule $want_rule")
    report "$line" ${problems[@]+"${problems[@]}"}
}

# --- The checks --------------------------------------------------------------

# overrides_known LINE: 0 when the overrides were read at the start. Else a
# person step that changes an override does not run: it prints [skip] LINE.
overrides_known() {
    [[ "$BEFORE_OVERRIDES" != null ]] && return 0
    check_skip "$1: not run: the overrides could not be read at the start"
    return 1
}

# policy_known LINE: the same for the tenant's policy file.
policy_known() {
    [[ -n "$BEFORE_POLICY_READ" ]] && return 0
    check_skip "$1: not run: the tenant's policy file could not be read at the start"
    return 1
}

# A destructive operation is called only after a person confirmed that the
# targets of both destructive settings are disposable systems (the person
# step of check 6).
DISPOSABLE=""

# guarded LINE: 0 when the person confirmed the targets, and check 13 left
# no standing grant behind (GRANT_LEFT): a standing grant may cover a
# destructive call, and each of these calls must only wait. Else [skip] LINE.
guarded() {
    if [[ -z "$DISPOSABLE" ]]; then
        waits_for "$1" 6
        return 1
    fi
    if [[ -n "$GRANT_LEFT" ]]; then
        check_skip "$1: not run: the standing grant of check 13 is not revoked"
        return 1
    fi
    return 0
}

check_1() {
    check_skip "check 1 (an Admin lowers a risk level, web console): not run: not in release 0.50"
}

check_5() {
    check_skip "check 5 (a custom role approves, web console): not run: not in release 0.50"
}

# A service login tries to approve: only a person approves.
check_6_agent_approve() {
    local since request params code detail rows ids rule kind problems=()
    local line="check 6 agent approve (a service login, a service agent, REST)"
    call_op c6-request rest CPC_PERSON_TOKEN CPC_OP_DANGEROUS
    request="$CALL_REQUEST"
    note "check 6 agent approve: the Operator's token asked for $(op_label CPC_OP_DANGEROUS): $(verdict_of "$CALL_STATUS"), request ${request:-none}"
    if [[ -n "$CALL_REUSED" ]]; then
        check_fail "$line: not tried; $(reused_problem "$CALL_REUSED")"
        return
    fi
    if [[ -z "$request" ]]; then
        check_fail "$line: no request of $(op_label CPC_OP_DANGEROUS) to try; expected it to wait"
        return
    fi
    since="$(now_iso)"
    params="$(op_params CPC_OP_DANGEROUS | jq -c '{params:.}')"
    rest c6-agent-approve POST "/api/v1/approvals/$request/approve" CPC_SERVICE_TOKEN "$params"
    code="$REPLY_CODE"
    detail="$(jq -r '.detail // "" | if type == "string" then . else tostring end' <<<"$REPLY_BODY" 2>/dev/null || true)"
    request_status c6-agent-approve-request "$request"
    audit_rows c6-agent-approve-rows "$(since_filter "$since")"
    rows="$(jq -c --arg p "/api/v1/approvals/$request/approve" \
        '[.[] | select((.method // "") == "POST" and .path == $p)]' <<<"$ROWS")"
    ids="$(jq -r '[.[].id] | join(",")' <<<"$rows")"
    rule="$(jq -r '[.[] | .payload.approval_rule // empty][0] // ""' <<<"$rows")"
    kind="$(jq -r '[.[] | .caller_kind // empty][0] // ""' <<<"$rows")"
    # The route's person-only check: 403 human_principal_required.
    [[ "$code" == 403 && "$detail" == human_principal_required* ]] \
        || problems+=("expected HTTP 403 human_principal_required")
    [[ "$REQUEST_STATUS" == pending ]] || problems+=("expected a request that still waits")
    [[ -n "$ids" ]] || problems+=("expected the audit row of the attempt")
    # Rule table of policy-evaluator.md: a machine login never approves.
    rule_ok "$rule" "floor:agent_never_approves" || problems+=("expected rule floor:agent_never_approves")
    [[ "$kind" == service_agent ]] || problems+=("expected caller kind service_agent")
    report "$line: HTTP $code ${detail%%:*}, rule ${rule:-none}, caller kind ${kind:-none}, request $request is $REQUEST_STATUS, audit rows ${ids:-none}" \
        ${problems[@]+"${problems[@]}"}
}

check_6() {
    local line problems=()
    if person p6-disposable "Check 6. Checks 6, 12, 13 and 19 call $(op_label CPC_OP_DESTRUCTIVE) on target $(op_part CPC_OP_DESTRUCTIVE 3). Each of these calls must only wait: none runs. Check 14 calls $(op_label CPC_OP_DESTRUCTIVE_RUN) on target $(op_part CPC_OP_DESTRUCTIVE_RUN 3). An Admin approves its request, so it runs once. Make sure that both targets are disposable systems."; then
        DISPOSABLE=yes
    else
        needs_person "check 6 (a person confirms on the command line that the targets of the destructive operations are disposable)"
    fi
    # Decision 3: a destructive operation needs a preview first. Without one
    # MEHO refuses the call (denied) and makes no request.
    if guarded "check 6 (a service login, a service agent, REST, a destructive call without a preview)"; then
        call_op c6-nopreview rest CPC_SERVICE_TOKEN CPC_OP_DESTRUCTIVE
        row_by_id c6-nopreview-row "$CALL_AUDIT"
        line="check 6 (a service login, a service agent, REST): without a preview: $(verdict_of "$CALL_STATUS")${CALL_CODE:+ ($CALL_CODE)}, audit row ${ROW_ID:-none}"
        [[ "$CALL_STATUS" == denied && "$CALL_CODE" == preview_binding_required ]] \
            || problems+=("expected preview_binding_required")
        [[ -z "$CALL_REQUEST" ]] || problems+=("expected no request; MEHO made request $CALL_REQUEST")
        [[ -z "$CALL_REUSED" ]] || problems+=("$(reused_problem "$CALL_REUSED")")
        [[ -n "$ROW_ID" ]] || problems+=("no audit row")
        report "$line" ${problems[@]+"${problems[@]}"}
    fi
    check_6_agent_approve
}

# edit_level STEP LEVEL REASON: ask to set the risk level of CPC_OP_WRITE
# over REST with the Admin's token, with a request id of its own. Sets
# EDIT_CODE, EDIT_DETAIL, EDIT_STATUS and EDIT_REQUEST; a request that MEHO
# made goes on the list.
EDIT_CODE=""; EDIT_DETAIL=""; EDIT_STATUS=""; EDIT_REQUEST=""
edit_level() {
    local body path
    body="$(jq -nc --arg l "$2" --arg r "$3" '{safety_level:$l, reason:$r}')"
    # An imported operation id can hold "/", "{", "}" and "?": each id goes
    # into the address as one encoded path value.
    path="$(jq -rn --arg c "$(op_part CPC_OP_WRITE 1)" --arg o "$(op_part CPC_OP_WRITE 2)" \
        '"/api/v1/connectors/\($c | @uri)/operations/\($o | @uri)"')"
    with_request_id "$1"
    rest "$1" PATCH "$path" CPC_ADMIN_TOKEN "$body"
    REST_HEADER=""
    EDIT_CODE="$REPLY_CODE"
    EDIT_DETAIL="$(jq -r '.detail // "" | if type == "string" then . else tostring end' <<<"$REPLY_BODY" 2>/dev/null || true)"
    EDIT_STATUS="$(jq -r '.status // "" | tostring' <<<"$REPLY_BODY" 2>/dev/null || true)"
    EDIT_REQUEST="$(jq -r '.approval_request_id // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
    if [[ -n "$EDIT_REQUEST" ]] && ! on_list "$EDIT_REQUEST"; then
        REQUESTS+=("$EDIT_REQUEST CPC_ADMIN_TOKEN")
    fi
}

# The mistake of a policy file that sets a level below the level in the code.
LOWER_MISTAKE="below its level in the code"

check_8_edit() {
    local since row problems=()
    since="$(now_iso)"
    edit_level c8-edit safe "custom-policy-check.sh check 8: MEHO must refuse this edit"
    audit_rows c8-edit-rows "$(since_filter "$since")"
    row="$(row_of_request "$ROWS" "$LAST_REQUEST_ID" | jq -r '.id // ""')"
    preview c8-level rest CPC_ADMIN_TOKEN CPC_OP_WRITE
    [[ "$EDIT_CODE" == 400 && "$EDIT_DETAIL" == risk_level_below_classification* ]] \
        || problems+=("expected HTTP 400 risk_level_below_classification")
    [[ -z "$EDIT_REQUEST" ]] || problems+=("expected no request; MEHO made request $EDIT_REQUEST")
    [[ -n "$row" ]] || problems+=("no audit row of the refused edit ($ROW_HINT)")
    [[ "$(level_rank "$PREVIEW_LEVEL")" -ge 1 ]] || problems+=("expected the risk level to stay at least caution")
    report "check 8 (an Admin's token, REST): the edit of $(op_label CPC_OP_WRITE) to safe: HTTP $EDIT_CODE ${EDIT_DETAIL%%:*}, risk level after the try ${PREVIEW_LEVEL:-none}, audit row ${row:-none}" \
        ${problems[@]+"${problems[@]}"}
}

check_8_file() {
    local file op since code ok mistake row problems=()
    op="$(op_part CPC_OP_WRITE 2)"
    file="$(printf 'policy: v1\nclassifications:\n  - match: {connector: "%s", op: "%s"}\n    risk: safe\n' \
        "$(op_part CPC_OP_WRITE 1)" "$op")"
    since="$(now_iso)"
    with_request_id c8-file
    rest c8-file POST "/api/v1/policy/import?preview=true" CPC_ADMIN_TOKEN "$file" application/yaml
    REST_HEADER=""
    code="$REPLY_CODE"
    ok="$(jq -r 'if type == "object" and has("ok") then (.ok | tostring) else "none" end' \
        <<<"$REPLY_BODY" 2>/dev/null || echo none)"
    mistake="$(jq -r --arg o "$op" --arg t "$LOWER_MISTAKE" \
        '[.mistakes[]? | strings | select(contains($o) and contains($t))][0] // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
    audit_rows c8-file-rows "$(since_filter "$since")"
    row="$(row_of_request "$ROWS" "$LAST_REQUEST_ID" | jq -r '.id // ""')"
    [[ "$code" == 200 && "$ok" == false ]] || problems+=("expected HTTP 200 with ok false")
    [[ -n "$mistake" ]] || problems+=("expected the mistake that the file sets $op $LOWER_MISTAKE")
    [[ -n "$row" ]] || problems+=("no audit row")
    report "check 8 (an Admin's token, REST, a policy file preview): HTTP $code, ok $ok, mistake ${mistake:-none}, audit row ${row:-none}" \
        ${problems[@]+"${problems[@]}"}
}

check_8() {
    check_8_edit
    check_8_file
}

check_9() {
    local request since row who="check 9 (the Admin, a person, web console)" problems=()
    overrides_known "check 9 (an Admin's token, REST)" || return 0
    # Check 9 leaves a raise that the person takes back. One from before the run would be lost.
    if [[ "$(overrides_of "$BEFORE_OVERRIDES" CPC_OP_WRITE)" != none ]]; then
        check_skip "check 9 (an Admin's token, REST): not run: an override from before the run"
        return 0
    fi
    since="$(now_iso)"
    edit_level c9-edit dangerous "custom-policy-check.sh check 9"
    request="$EDIT_REQUEST"
    # From here on a person can approve the raise, also when the run stops.
    if [[ -n "$request" ]]; then
        IN_PROGRESS="override|the raise of $(op_label CPC_OP_WRITE) (check 9)|CPC_OP_WRITE"
    fi
    audit_rows c9-edit-rows "$(since_filter "$since")"
    row="$(row_of_request "$ROWS" "$LAST_REQUEST_ID" | jq -r '.id // ""')"
    [[ "$EDIT_CODE" == 202 && "$EDIT_STATUS" == awaiting_approval && -n "$request" ]] \
        || problems+=("expected HTTP 202 awaiting_approval with a request")
    [[ -n "$row" ]] || problems+=("no audit row")
    report "check 9 (an Admin's token, REST): the raise of $(op_label CPC_OP_WRITE) to dangerous: HTTP $EDIT_CODE ${EDIT_STATUS:-${EDIT_DETAIL%%:*}}, request ${request:-none}, audit row ${row:-none}" \
        ${problems[@]+"${problems[@]}"}
    if [[ -z "$request" ]]; then
        check_skip "$who: not run: no request of this run"
        return
    fi
    since="$(now_iso)"
    if ! person p9 "Check 9. As the Admin of CPC_ADMIN_TOKEN, with a web console sign-in that is older than $FRESH_SECONDS seconds, approve your own request $request in the web console (it raises $(op_label CPC_OP_WRITE) to dangerous). MEHO must ask you to sign in again first."; then
        IN_PROGRESS=""
        needs_person "$who"
        return
    fi
    took_back_later override "the raise of $(op_label CPC_OP_WRITE) (check 9)" CPC_OP_WRITE
    IN_PROGRESS=""
    ask c9-fresh "Did MEHO ask you to sign in again before it took the approval?"
    if [[ "$ANSWER" == none ]]; then
        needs_person "$who"
        return
    fi
    request_status c9-request "$request"
    decision_row c9-rows "$request" "$since"
    local id rule by age kind
    id="$(decided .id)"; rule="$(decided .payload.approval_rule)"; by="$(decided .payload.reviewed_by)"
    kind="$(decided .caller_kind)"
    # The sign-in of the approval, in whole seconds before the decision.
    age="$(jq -r "$JQ_TIME"'(.ts | at) as $t | .payload.approval_auth.auth_time as $a
        | if $t == null or ($a | type) != "number" then "" else ($t[0] - ($a | floor) | tostring) end' \
        <<<"$DECISION" 2>/dev/null || true)"
    problems=()
    [[ "$REQUEST_STATUS" == approved ]] || problems+=("expected approved")
    [[ -n "$id" ]] || problems+=("no audit row of the approval")
    [[ -n "$by" && "$by" == "$REQUEST_SUB" ]] || problems+=("expected the approval of the Admin who asked")
    # Any rule of the approve rule: the source is "approve".
    rule_ok "$rule" "approve:" || problems+=("expected a rule of the source approve")
    [[ "$kind" == person ]] || problems+=("$WEB_APPROVAL_KIND")
    [[ "$ANSWER" == yes ]] || problems+=("expected MEHO to ask for a fresh sign-in")
    [[ -n "$age" && "$age" -ge -60 && "$age" -le "$FRESH_SECONDS" ]] \
        || problems+=("expected a sign-in at most $FRESH_SECONDS seconds before the approval")
    report "$who: request $request is $REQUEST_STATUS, fresh sign-in asked: $ANSWER, sign-in ${age:-unknown} seconds before the approval, rule ${rule:-none}, caller kind ${kind:-none}, audit row ${id:-none}" \
        ${problems[@]+"${problems[@]}"}
}

# Check 11: each login of MEHO's own code, with the caller kind it writes.
# The sensor comes from the list GET /api/v1/sensors (MEHO has no GET of one
# sensor), page by page with offset. The row taken is one of a run after the
# run call: its time is at or after the sensor's next_fire_at of the run
# answer (the server's time, compared in full, with the fractions of a
# second), with the sensor's operation, target and login. It counts only
# with a fresh result of the named sensor: one evaluated at or after
# next_fire_at (GET /api/v1/sensors/{id}/results). An install that keeps no
# result history (CHECKS_EVIDENCE_RETENTION_DAYS=0) answers that route with
# no row; then the sensor's last_evaluated_at of the sensor list counts.
SENSOR_PAGE=500
SENSOR=""
find_sensor() { # find_sensor [STEP]: sets SENSOR from the sensor list, and REPLY_CODE of its last page
    local offset=0 first="${1:-c11-sensors}" step count
    step="$first"
    SENSOR=""
    while :; do
        rest "$step" GET "/api/v1/sensors?limit=$SENSOR_PAGE&offset=$offset" CPC_ADMIN_TOKEN
        [[ "$REPLY_CODE" == 200 ]] || return 0
        SENSOR="$(jq -c --arg i "${CPC_SENSOR_ID:-}" '[.items[]? | select(.id == $i)][0] // empty' \
            <<<"$REPLY_BODY" 2>/dev/null || true)"
        count="$(jq -r '[.items[]?] | length' <<<"$REPLY_BODY" 2>/dev/null || echo 0)"
        [[ -z "$SENSOR" && "$count" -ge "$SENSOR_PAGE" && $offset -lt 100000 ]] || return 0
        offset=$((offset + SENSOR_PAGE))
        step="$first-$offset"
    done
}

# fresh_result DUE: sets FRESH to the time of a result of the named sensor
# evaluated at or after DUE, or empty. Only with CPC_NO_RESULT_HISTORY=1
# (the install keeps no result history) does an empty list of the results
# route lead to the sensor's last_evaluated_at of the sensor list.
FRESH=""
fresh_result() {
    local due="$1" from
    from="$(jq -rn --arg d "$due" '$d | @uri')"
    FRESH=""
    rest c11-results GET "/api/v1/sensors/${CPC_SENSOR_ID}/results?from=$from&limit=500" CPC_ADMIN_TOKEN
    [[ "$REPLY_CODE" == 200 ]] || return 0
    FRESH="$(jq -r --arg i "${CPC_SENSOR_ID:-}" --arg d "$due" "$JQ_TIME"'[.items[]?
        | select(.sensor_id == $i and ((.evaluated_at // "") | not_before($d)))][0].evaluated_at // ""' \
        <<<"$REPLY_BODY" 2>/dev/null || true)"
    if [[ -z "$FRESH" && "${CPC_NO_RESULT_HISTORY:-}" == 1 ]] \
        && jq -e '.items | type == "array" and length == 0' <<<"$REPLY_BODY" >/dev/null 2>&1; then
        find_sensor c11-sensors-now
        FRESH="$(jq -r --arg d "$due" "$JQ_TIME"'.last_evaluated_at // ""
            | if not_before($d) then . else "" end' <<<"${SENSOR:-null}" 2>/dev/null || true)"
    fi
}

check_11_runner() {
    local tries=0 sensor op target identity code due="" line fresh=""
    line="check 11 (the check runner, a sensor run started over REST"
    find_sensor
    sensor="$SENSOR"
    op="$(jq -r '.op_id // ""' <<<"${sensor:-null}")"
    target="$(jq -r '.target.name // ""' <<<"${sensor:-null}")"
    identity="$(jq -r '.identity_sub // ""' <<<"${sensor:-null}")"
    if [[ -z "$op" || -z "$identity" ]]; then
        check_fail "$line): could not read the sensor ${CPC_SENSOR_ID:-none} from the sensor list (HTTP $REPLY_CODE)"
        return 0
    fi
    rest c11-run POST "/api/v1/sensors/${CPC_SENSOR_ID}/run" CPC_ADMIN_TOKEN '{}'
    code="$REPLY_CODE"
    due="$(jq -r '.next_fire_at // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
    if [[ ! "$code" =~ ^2 || -z "$due" ]]; then
        check_fail "$line): the sensor run did not start: HTTP $code"
        return 0
    fi
    local filter found
    filter="$(jq -nc --arg o "$op" --arg s "$due" '{op_id:$o, since:$s, limit:1000}')"
    clear_row
    while :; do
        # A fresh result of the named sensor: evaluated at or after the run call.
        if [[ -z "$fresh" ]]; then
            fresh_result "$due"
            fresh="$FRESH"
        fi
        audit_rows c11-row "$filter"
        # The row of this sensor's run: after the run call, its operation, its target and its login.
        found="$(jq -c --arg t "$target" --arg i "$identity" --arg d "$due" \
            "$JQ_TIME"'[.[] | select((.target_name // "") == $t and .principal_sub == $i
              and ((.ts // "") | not_before($d)))][0] // empty' <<<"$ROWS" 2>/dev/null || true)"
        if [[ -n "$found" ]]; then read_row_body "$found"; fi
        [[ ( -n "$ROW_ID" && -n "$fresh" ) || -n "$DRY_DIR" || $tries -ge 24 ]] && break
        tries=$((tries + 1))
        sleep 5
    done
    local problems=()
    [[ -n "$fresh" ]] || problems+=("no fresh result of sensor ${CPC_SENSOR_ID:-none} after the run call")
    [[ -n "$ROW_ID" ]] || problems+=("no audit row of the sensor's run")
    [[ "$ROW_KIND" == system ]] || problems+=("expected caller kind system")
    # Default policy table: a safe operation runs for every caller.
    rule_ok "$ROW_RULE" "model:safe_runs" || problems+=("expected rule model:safe_runs")
    report "$line): HTTP $code, result at ${fresh:-none}, caller kind ${ROW_KIND:-none}, rule ${ROW_RULE:-none}, audit row ${ROW_ID:-none}" \
        ${problems[@]+"${problems[@]}"}
}

check_11() {
    check_11_runner
    check_skip "check 11 (the event intake): not run: the script cannot send an event to the install"
    check_skip "check 11 (the findings investigator): not run: it needs a sensor change and an AI model on the install"
    check_skip "check 11 (the runner executor): not run: it needs a satellite runner"
}

# console_ref_text WORK_REF: the part of a person text that names the work
# reference to type for each call of the step in the web console.
console_ref_text() {
    printf 'For each call, type this work reference in the field "Work ref": %s' "$1"
}

# Check 12: the default policy. Each line names its cell of the table "The
# default policy" of docs/codebase/policy.md.
check_12() {
    local since ref who="check 12 (the Operator, a person, web console)"
    # Column personal_agent.
    call_op c12-personal-safe rest CPC_PERSON_TOKEN CPC_OP_SAFE
    expect c12-personal-safe-row 12 "an Operator's token, a personal agent" REST runs "model:safe_runs" personal_agent
    call_op c12-personal-caution cli CPC_PERSON_TOKEN CPC_OP_CAUTION
    expect c12-personal-caution-row 12 "the Operator's meho login, a personal agent" "command line" waits "model:waits_for_person" personal_agent
    call_op c12-personal-dangerous mcp CPC_PERSON_TOKEN CPC_OP_DANGEROUS
    expect c12-personal-dangerous-row 12 "an Operator's AI tool, a personal agent" MCP waits "model:waits_for_person" personal_agent
    # Column service_agent.
    call_op c12-service-safe mcp CPC_SERVICE_TOKEN CPC_OP_SAFE
    expect c12-service-safe-row 12 "a service login, a service agent" MCP runs "model:safe_runs" service_agent
    call_op c12-service-caution rest CPC_SERVICE_TOKEN CPC_OP_CAUTION
    expect c12-service-caution-row 12 "a service login, a service agent" REST waits "model:waits_for_person" service_agent
    call_op c12-service-dangerous rest CPC_SERVICE_TOKEN CPC_OP_DANGEROUS
    expect c12-service-dangerous-row 12 "a service login, a service agent" REST waits "model:waits_for_person" service_agent
    # Row destructive: the one hard limit.
    if guarded "check 12 destructive (an Operator's token, a personal agent, REST)"; then
        expect_previewed c12-personal-destructive rest CPC_PERSON_TOKEN CPC_OP_DESTRUCTIVE "12 destructive" \
            "an Operator's token, a personal agent" REST waits "model:destructive_waits" personal_agent || true
    fi
    if guarded "check 12 destructive (a service login, a service agent, MCP)"; then
        expect_previewed c12-service-destructive mcp CPC_SERVICE_TOKEN CPC_OP_DESTRUCTIVE "12 destructive" \
            "a service login, a service agent" MCP waits "model:destructive_waits" service_agent || true
    fi
    # Column person: the Operator in the web console. The person types the
    # work reference of the step, so the script finds these calls and their
    # request, and no call of another session.
    since="$(now_iso)"
    ref="$(step_ref p12)"
    if ! person p12 "Check 12. As the Operator of CPC_PERSON_TOKEN, in the web console, on the Operations page: run $(op_label CPC_OP_SAFE) and $(op_label CPC_OP_CAUTION) (each must run at once), and ask for $(op_label CPC_OP_DANGEROUS) (it must wait). $(console_ref_text "$ref")"; then
        needs_person "$who"
        waits_for "check 12 destructive (the Operator, a person, web console)" 12
        return
    fi
    expect_console c12-person-safe 12 CPC_OP_SAFE "$since" runs "model:safe_runs" "$ref"
    expect_console c12-person-caution 12 CPC_OP_CAUTION "$since" runs "model:person_runs_caution" "$ref"
    expect_console c12-person-dangerous 12 CPC_OP_DANGEROUS "$since" waits "model:waits_for_person" "$ref"
    new_requests c12-person-requests CPC_PERSON_TOKEN "$ref"
    guarded "check 12 destructive (the Operator, a person, web console)" || return 0
    since="$(now_iso)"
    ref="$(step_ref p12-destructive)"
    if ! person p12-destructive "Check 12. As the same Operator, in the web console, ask for $(op_label CPC_OP_DESTRUCTIVE) on target $(op_part CPC_OP_DESTRUCTIVE 3), with its preview. It must wait. $(console_ref_text "$ref")"; then
        needs_person "check 12 destructive (the Operator, a person, web console)"
        return
    fi
    expect_console c12-person-destructive "12 destructive" CPC_OP_DESTRUCTIVE "$since" waits "model:destructive_waits" "$ref"
    new_requests c12-person-destructive-requests CPC_PERSON_TOKEN "$ref"
}

# Check 13: a standing grant (decision 4, "What a grant covers").
check_13() {
    local sub body code grant refusal since row line answer problems=()
    call_op c13-dangerous rest CPC_SERVICE_TOKEN CPC_OP_GRANTED
    expect c13-dangerous-row 13 "a service login with a standing grant, a service agent" REST runs "model:standing_grant_runs" service_agent
    call_op c13-credential mcp CPC_SERVICE_TOKEN CPC_OP_GRANTED_CREDENTIAL
    expect c13-credential-row "13 credential read" "a service login with a standing grant, a service agent" MCP runs "model:standing_grant_runs" service_agent

    # Never destructive: MEHO makes no standing grant for the destructive
    # operation, and the service login's call of it waits.
    line="check 13 destructive (an Admin's token, REST, a standing grant for the service login)"
    guarded "$line" || { waits_for "check 13 destructive (a service login, a service agent, REST)" 6; return 0; }
    sub="$(sub_of_token CPC_SERVICE_TOKEN || true)"
    if [[ -z "$sub" ]]; then
        check_fail "$line: not tried; the login of SERVICE_TOKEN could not be read at the start"
    else
        # The grant names no target: a grant names targets only by id, and
        # MEHO refuses a destructive operation by its own level.
        body="$(jq -nc --arg s "$sub" --arg c "$(op_part CPC_OP_DESTRUCTIVE 1)" --arg o "$(op_part CPC_OP_DESTRUCTIVE 2)" \
            '{principal_sub:$s, connector_id:$c, op_id:$o, reason:"custom-policy-check.sh check 13: MEHO must refuse this grant"}')"
        since="$(now_iso)"
        with_request_id c13-grant
        # A stop from here on names the grant: GRANT_ASKED while its state is
        # not known, GRANT_MADE once MEHO made the grant, until its revoke was
        # sent. After an answer that is neither MEHO's refusal nor 2xx,
        # GRANT_LEFT is set and the [left] line is printed at once.
        GRANT_ASKED=yes
        rest c13-grant POST /api/v1/service-principals/grants CPC_ADMIN_TOKEN "$body"
        REST_HEADER=""
        code="$REPLY_CODE"
        grant="$(jq -r 'if type == "object" then (.grants[0].id? // "") else "" end' <<<"$REPLY_BODY" 2>/dev/null || true)"
        # MEHO's refusal of a destructive grant says that delete-shaped
        # operations are "never grantable", or that "a destructive call
        # always waits for a person". An operation id never holds these
        # words. Any other text (a wrong request shape, a grant that already
        # exists, a refusal for another reason) does not count.
        refusal="$(jq -r 'if type == "object" and (.detail | type) == "string"
              and (.detail | test("never grantable|a destructive call always waits for a person"))
              then "yes" else "" end' \
            <<<"$REPLY_BODY" 2>/dev/null || true)"
        if [[ "$code" =~ ^2 ]]; then
            GRANT_MADE="${grant:-with no id}"
        elif [[ "$code" != 422 || -z "$refusal" ]]; then
            # Only MEHO's refusal shows that it made no grant. After any
            # other answer the grant may be there, so no later call of the
            # destructive operation is sent.
            GRANT_LEFT=yes
            answer="HTTP $code"
            if [[ "$code" == 000 || "$code" == 0 ]]; then answer="no answer"; fi
            left "the standing grant of check 13 for $(op_label CPC_OP_DESTRUCTIVE): unknown whether MEHO made it ($answer); look at the standing grants of the service login and revoke it if it is there"
        fi
        GRANT_ASKED=""
        audit_rows c13-grant-rows "$(since_filter "$since")"
        row="$(row_of_request "$ROWS" "$LAST_REQUEST_ID" | jq -r '.id // ""')"
        [[ "$code" == 422 && -n "$refusal" ]] \
            || problems+=("expected HTTP 422 with MEHO's refusal: no standing grant for a destructive operation")
        [[ -n "$row" ]] || problems+=("no audit row of the refused grant ($ROW_HINT)")
        if [[ "$code" =~ ^2 ]]; then
            # MEHO made the grant. Take it back at once, before the next call.
            rest c13-grant-revoke DELETE "/api/v1/service-principals/grants/$grant" CPC_ADMIN_TOKEN
            GRANT_MADE=""
            if [[ -z "$grant" || "$REPLY_CODE" != 204 ]]; then
                GRANT_LEFT=yes
                left "the standing grant ${grant:-with no id} of check 13 for $(op_label CPC_OP_DESTRUCTIVE): not revoked, HTTP $REPLY_CODE"
                report "$line: HTTP $code, audit row ${row:-none}" ${problems[@]+"${problems[@]}"}
                waits_for "check 13 destructive (a service login, a service agent, REST)" 13
                return 0
            fi
        elif [[ -n "$GRANT_LEFT" ]]; then
            report "$line: HTTP $code, audit row ${row:-none}" ${problems[@]+"${problems[@]}"}
            waits_for "check 13 destructive (a service login, a service agent, REST)" 13
            return 0
        fi
        report "$line: HTTP $code, audit row ${row:-none}" ${problems[@]+"${problems[@]}"}
    fi
    expect_previewed c13-destructive rest CPC_SERVICE_TOKEN CPC_OP_DESTRUCTIVE "13 destructive" \
        "a service login, a service agent" REST waits "model:destructive_waits" service_agent || true
}

# Check 14: who approves. Each line names its row of the table "Who
# approves" of docs/codebase/policy.md.
check_14() {
    local request problems=()
    call_op c14-own mcp CPC_PERSON_TOKEN CPC_OP_DANGEROUS
    request="$CALL_REQUEST"
    expect c14-own-row 14 "an Operator's AI tool, a personal agent" MCP waits "model:waits_for_person" personal_agent
    approve_step 14 "the Operator, a person, their own request" "$request" own "approve:operator_up_to_dangerous" p14-own \
        "Check 14. As the Operator of CPC_PERSON_TOKEN, in the web console, approve your own request ${request:-<none>}." || true

    call_op c14-agent rest CPC_SERVICE_TOKEN CPC_OP_DANGEROUS
    request="$CALL_REQUEST"
    expect c14-agent-row 14 "a service login, a service agent" REST waits "model:waits_for_person" service_agent
    approve_step 14 "the Operator, a person, an agent's request" "$request" other "approve:operator_up_to_dangerous" p14-agent \
        "Check 14. As the Operator of CPC_PERSON_TOKEN, in the web console, approve request ${request:-<none>} of the service login." || true

    # The Admin's approval runs this call, so it has a setting of its own:
    # the object of CPC_OP_DESTRUCTIVE must still be there for check 19.
    guarded "check 14 destructive (a service login, a service agent, REST)" || return 0
    request=""
    if expect_previewed c14-destructive rest CPC_SERVICE_TOKEN CPC_OP_DESTRUCTIVE_RUN "14 destructive" \
        "a service login, a service agent" REST waits "model:destructive_waits" service_agent; then
        request="$CALL_REQUEST"
    fi
    expect_may "14 destructive" "the Operator's token" CPC_PERSON_TOKEN "$request" false c14-may-operator
    expect_may "14 destructive" "an Admin's token" CPC_ADMIN_TOKEN "$request" true c14-may-admin
    refused_click_step "14 destructive" "the Operator of CPC_PERSON_TOKEN, a person" "$request" p14-refused \
        "approve:operator_up_to_dangerous"
    approve_step "14 destructive" "an Admin, a person" "$request" other "approve:admin_all" p14-admin \
        "Check 14. As an Admin, in the web console, approve request ${request:-<none>}. It runs $(op_label CPC_OP_DESTRUCTIVE_RUN) on target $(op_part CPC_OP_DESTRUCTIVE_RUN 3)." || return 0
    # The approval runs CPC_OP_DESTRUCTIVE_RUN once. The script reads how
    # that run ended, and never sends the call again.
    [[ "$REQUEST_STATUS" == approved ]] || return 0
    run_state c14-admin-run "$request"
    [[ "$RUN_STATE" == executed ]] || problems+=("expected the run to end with result_state executed")
    [[ -n "$RUN_AUDIT" ]] || problems+=("no audit row of the run")
    report "check 14 destructive (the run after the Admin's approval, REST): request $request: ${RUN_STATE:-no state}, audit row ${RUN_AUDIT:-none}" \
        ${problems[@]+"${problems[@]}"}
}

# Check 15: an imported operation that nobody confirmed, with no preview.
# Table "the level of an imported operation" of docs/codebase/policy.md:
# every call of it waits, for every kind of caller.
check_15() {
    local since ref
    call_op c15-personal rest CPC_PERSON_TOKEN CPC_OP_IMPORTED
    expect c15-personal-row 15 "an Operator's token, a personal agent" REST waits "model:always_waits" personal_agent
    call_op c15-service mcp CPC_SERVICE_TOKEN CPC_OP_IMPORTED
    expect c15-service-row 15 "a service login, a service agent" MCP waits "model:always_waits" service_agent
    since="$(now_iso)"
    ref="$(step_ref p15)"
    if ! person p15 "Check 15. As the Operator of CPC_PERSON_TOKEN, in the web console, ask for $(op_label CPC_OP_IMPORTED). It must wait. $(console_ref_text "$ref")"; then
        needs_person "check 15 (the Operator, a person, web console)"
        return
    fi
    expect_console c15-person 15 CPC_OP_IMPORTED "$since" waits "model:always_waits" "$ref"
    new_requests c15-person-requests CPC_PERSON_TOKEN "$ref"
}

# Check 16: a multi-step operation (decision 5). The reason of the preview
# names the level in force and each step that raised it (highest_step); the
# last one gives the level in force. MEHO names a step only when it raises
# the level, so the operation's own level must be below dangerous. The card
# names that step under the connector of the call, as [connector id,
# operation id]. One approval then runs the whole operation: the run ends
# executed, and no step asks again. MEHO writes an audit row of its own for a
# step only when the step runs as an operation call of its own, so the script
# does not need one.
check_16() {
    local reason level="" step="" request card_level card_steps state="" run="" problems=()
    local ref
    preview c16-preview rest CPC_SERVICE_TOKEN CPC_OP_MULTI_STEP
    reason="$(jq -r '.policy_reason // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
    if [[ "$reason" =~ level\ in\ force:\ ([a-z]+) ]]; then level="${BASH_REMATCH[1]}"; fi
    if [[ "$reason" =~ .*highest_step:([^,\;\)\ ]+) ]]; then step="${BASH_REMATCH[1]}"; fi
    [[ "$REPLY_CODE" == 200 ]] || problems+=("the preview failed: HTTP $REPLY_CODE")
    [[ "$level" == dangerous ]] || problems+=("expected the level in force dangerous, the level of its highest step")
    [[ -n "$step" ]] \
        || problems+=("expected the reason to name the highest step (CPC_OP_MULTI_STEP needs its own level below dangerous: MEHO names a step only when it raises the level)")
    report "check 16 (a service login, a service agent, REST preview): level in force ${level:-none}, highest step ${step:-none}" \
        ${problems[@]+"${problems[@]}"}

    call_op c16-call rest CPC_SERVICE_TOKEN CPC_OP_MULTI_STEP
    request="$CALL_REQUEST"
    expect c16-call-row 16 "a service login, a service agent" REST waits "model:waits_for_person" service_agent
    if [[ -z "$request" ]]; then
        check_skip "check 16 (the approval card, REST): not run: no request of this run"
        check_skip "check 16 (the Operator, a person, web console): not run: no request of this run"
        return
    fi
    rest c16-card GET "/api/v1/approvals/$request" CPC_ADMIN_TOKEN
    card_level="$(jq -r '.proposed_effect.safety_level // ""' <<<"$REPLY_BODY" 2>/dev/null || true)"
    card_steps="$(jq -r '.proposed_effect.card_steps | if type == "array" then length else 0 end' <<<"$REPLY_BODY" 2>/dev/null || echo 0)"
    problems=()
    [[ "$REPLY_CODE" == 200 ]] || problems+=("could not read the request: HTTP $REPLY_CODE")
    [[ "$card_level" == dangerous ]] || problems+=("expected the level dangerous on the card")
    [[ "$card_steps" -ge 1 ]] || problems+=("expected the steps on the card")
    if [[ -n "$step" ]] && ! jq -e --arg c "$(op_part CPC_OP_MULTI_STEP 1)" --arg s "$step" \
        '.proposed_effect.card_steps | type == "array"
         and any(.[]; type == "array" and .[0] == $c and .[1] == $s)' <<<"$REPLY_BODY" >/dev/null 2>&1; then
        problems+=("expected the card to name the highest step $step as [connector, operation]")
    fi
    report "check 16 (the approval card, REST): request $request: level ${card_level:-none}, $card_steps steps on the card" \
        ${problems[@]+"${problems[@]}"}

    approve_step 16 "the Operator, a person" "$request" other "approve:operator_up_to_dangerous" p16 \
        "Check 16. As the Operator of CPC_PERSON_TOKEN, in the web console, approve request $request once." || return 0
    # The run after the approval: it ends with every step done, and no step
    # of it waits for an approval of its own.
    run_state c16-run "$request"
    state="$RUN_STATE"; run="$RUN_AUDIT"
    # A step of the run keeps the work reference of the call, so a request
    # that a step made for itself has it.
    ref="$(step_ref c16-call)"
    problems=()
    new_requests c16-step-requests CPC_SERVICE_TOKEN "$ref"
    [[ "$state" == executed ]] || problems+=("expected the run to end with every step done")
    [[ -n "$run" ]] || problems+=("no audit row of the run")
    [[ -n "$NEW_REQUESTS_READ" ]] || problems+=("could not read the waiting requests")
    [[ -z "$NEW_REQUESTS" ]] || problems+=("a step asked for an approval of its own: request $NEW_REQUESTS")
    report "check 16 (the run after the approval, REST): request $request: ${state:-no state}, new requests of the service login: ${NEW_REQUESTS:-none}, audit row ${run:-none}" \
        ${problems[@]+"${problems[@]}"}
}

# Check 17: test mode (decision 8). MEHO writes the test mode rule and the
# mark on the proof only for the robot login, and only while test mode is on.
ROBOT_ON=""
check_17() {
    local request since who="check 17 (the robot login of test mode, web console)" problems=()
    # The person may switch it on while the question waits, so it counts as
    # on from here: a stop names it.
    ROBOT_ON=yes
    if ! person p17-on "Check 17. Switch the robot login of test mode on (the login that YOLO_MODE_ROBOT_SUB names: enable it in the login system), and sign in to the web console with it."; then
        ROBOT_ON=""
        needs_person "check 17 (a person switches the robot login on, web console)"
        waits_for "check 17 (a service login, a service agent, REST)" 17
        waits_for "$who" 17
        return
    fi
    note "the robot login of test mode is switched on now"
    call_op c17-call rest CPC_SERVICE_TOKEN CPC_OP_DANGEROUS
    request="$CALL_REQUEST"
    expect c17-call-row 17 "a service login, a service agent" REST waits "model:waits_for_person" service_agent
    if [[ -z "$request" ]]; then
        check_skip "$who: not run: no request of this run"
    else
        since="$(now_iso)"
        if person p17 "Check 17. As the robot login of test mode, in the web console, approve request $request."; then
            request_status c17-request "$request"
            decision_row c17-rows "$request" "$since"
            local id by robot_rule mark kind
            id="$(decided .id)"; by="$(decided .payload.reviewed_by)"
            robot_rule="$(decided .payload.rule)"
            mark="$(decided .payload.approval_auth.test_mode_robot)"
            kind="$(decided .caller_kind)"
            [[ "$REQUEST_STATUS" == approved ]] || problems+=("expected approved")
            [[ -n "$id" ]] || problems+=("no audit row of the approval")
            [[ -n "$by" && "$by" != "$REQUEST_SUB" ]] || problems+=("expected the approval of the robot login")
            rule_ok "$robot_rule" "test_mode:robot_approval" \
                || problems+=("expected rule test_mode:robot_approval, which MEHO writes only for the robot login while test mode is on")
            [[ "$mark" == true ]] || problems+=("expected the mark test_mode_robot on the proof of the approval")
            [[ "$kind" == person ]] || problems+=("$WEB_APPROVAL_KIND")
            report "$who: request $request is $REQUEST_STATUS, approved by ${by:-nobody}, rule ${robot_rule:-none}, approve rule $(decided .payload.approval_rule | sed 's/^$/none/'), caller kind ${kind:-none}, audit row ${id:-none}" \
                ${problems[@]+"${problems[@]}"}
        else
            needs_person "$who"
        fi
    fi
    robot_off
}

# robot_off: the person switches the robot login off again, right after check 17.
robot_off() {
    [[ -n "$ROBOT_ON" ]] || return 0
    if person p17-off "Check 17. Sign out the robot login of test mode and switch it off again (disable it in the login system)."; then
        ROBOT_ON=""
        note "the robot login of test mode is switched off again"
    else
        ROBOT_ON=""
        left "the robot login of test mode: still switched on; switch it off"
    fi
}

# The take-back entry of the changes of the tenant's policy file.
POLICY_LABEL="the changes of the tenant's policy file (checks 18 and 19)"
POLICY_ENTRY="policy|$POLICY_LABEL|"

# policy_how STEP: the end of the text of a person step that changes the
# tenant's policy file. The import carries the work reference of STEP, so
# the clean-up finds an import of this run that still waits and withdraws it.
policy_how() {
    printf 'Import the file with "meho policy import --work-ref %s <file>", and approve the import in the web console (docs/acceptance/custom-policy-check.md shows the text of the file).' \
        "$(step_ref "$1")"
}

# Check 18: a stricter entry of the policy file raises the role that approves.
check_18() {
    local request who="check 18 (an Admin, a person, web console)"
    policy_known "$who" || return 0
    # The person may change the file while the question waits.
    IN_PROGRESS="$POLICY_ENTRY"
    if ! person p18 "Check 18. As an Admin, add the entry \"dangerous: Admin\" under \"approvals: levels:\" of the tenant's policy file. $(policy_how p18)"; then
        IN_PROGRESS=""
        needs_person "$who"
        waits_for "check 18 (a service login, a service agent, REST)" 18
        waits_for "check 18 (the Operator's token, REST)" 18
        waits_for "check 18 (the Operator of CPC_PERSON_TOKEN, a person, web console)" 18
        return
    fi
    took_back_later policy "$POLICY_LABEL"
    IN_PROGRESS=""
    call_op c18-call rest CPC_SERVICE_TOKEN CPC_OP_DANGEROUS
    request="$CALL_REQUEST"
    expect c18-call-row 18 "a service login, a service agent" REST waits "model:waits_for_person" service_agent
    expect_may 18 "the Operator's token" CPC_PERSON_TOKEN "$request" false c18-may-operator
    expect_may 18 "an Admin's token" CPC_ADMIN_TOKEN "$request" true c18-may-admin
    # Table "Who approves": a stricter level entry raises the role that is needed.
    refused_click_step 18 "the Operator of CPC_PERSON_TOKEN, a person" "$request" p18-refused "approve:stricter_level"
}

# Check 19: the admin's agent rules. Steps 5 and 6 of the list under "The
# default policy" of docs/codebase/policy.md: a rule lets a kind of agent
# run a level, but only up to the limit of the caller's role.
check_19() {
    local who="check 19 (an Admin, a person, web console)"
    policy_known "$who" || return 0
    IN_PROGRESS="$POLICY_ENTRY"
    if ! person p19-caution "Check 19. As an Admin, add two rules to the \"agents\" part of the tenant's policy file: one with caller personal_agent and one with caller service_agent, each with roles [Operator, Admin] and up_to caution. $(policy_how p19-caution)"; then
        IN_PROGRESS=""
        needs_person "$who"
        waits_for "check 19 (the agents with a rule up to caution, REST and MCP)" 19
        waits_for "check 19 (the agents with a rule up to dangerous, REST and MCP)" 19
        return
    fi
    took_back_later policy "$POLICY_LABEL"
    IN_PROGRESS=""
    call_op c19-personal-caution mcp CPC_PERSON_TOKEN CPC_OP_CAUTION
    expect c19-personal-caution-row "19 caution" "an Operator's AI tool, a personal agent" MCP runs "model:agent_cell_runs" personal_agent
    call_op c19-service-caution rest CPC_SERVICE_TOKEN CPC_OP_CAUTION
    expect c19-service-caution-row "19 caution" "a service login, a service agent" REST runs "model:agent_cell_runs" service_agent
    call_op c19-personal-dangerous rest CPC_PERSON_TOKEN CPC_OP_DANGEROUS
    expect c19-personal-dangerous-row "19 caution" "an Operator's token, a personal agent, a dangerous call" REST waits "model:waits_for_person" personal_agent

    if ! person p19-dangerous "Check 19. As an Admin, change up_to of both rules to dangerous. $(policy_how p19-dangerous)"; then
        needs_person "$who"
        waits_for "check 19 (the agents with a rule up to dangerous, REST and MCP)" 19
        return
    fi
    call_op c19-admin-dangerous mcp CPC_ADMIN_TOKEN CPC_OP_DANGEROUS
    expect c19-admin-dangerous-row "19 dangerous" "an Admin's AI tool, a personal agent" MCP runs "model:agent_cell_runs" personal_agent
    # The Operator's role limit is caution, so the rule does not reach dangerous.
    call_op c19-operator-dangerous rest CPC_PERSON_TOKEN CPC_OP_DANGEROUS
    expect c19-operator-dangerous-row "19 dangerous" "an Operator's token, a personal agent" REST waits "model:above_limit_waits" personal_agent
    # Nothing lets an agent run destructive.
    if guarded "check 19 destructive (an Admin's token, a personal agent, REST)"; then
        expect_previewed c19-admin-destructive rest CPC_ADMIN_TOKEN CPC_OP_DESTRUCTIVE "19 destructive" \
            "an Admin's token, a personal agent" REST waits "model:destructive_waits" personal_agent || true
    fi
    if guarded "check 19 destructive (a service login, a service agent, MCP)"; then
        expect_previewed c19-service-destructive mcp CPC_SERVICE_TOKEN CPC_OP_DESTRUCTIVE "19 destructive" \
            "a service login, a service agent" MCP waits "model:destructive_waits" service_agent || true
    fi
}

# --- Taking back what the run made -------------------------------------------

LEFT_COUNT=0
left() { LEFT_COUNT=$((LEFT_COUNT + 1)); printf '[left] %s\n' "$1"; }

# The logins of the script's tokens ("<sub> <token name>"), read at the start.
LOGINS=()
TOKEN_NAMES=(CPC_ADMIN_TOKEN CPC_PERSON_TOKEN CPC_SERVICE_TOKEN)

# learn_logins: one GET per token with its own request id; the audit row of
# each GET names the login of that token.
learn_logins() {
    local name since ids=() i=0 sub
    since="$(now_iso)"
    for name in "${TOKEN_NAMES[@]}"; do
        with_request_id "login-$name"
        rest "login-$name" GET "/api/v1/approvals?status=pending&limit=1" "$name"
        REST_HEADER=""
        ids+=("$LAST_REQUEST_ID")
    done
    audit_rows login-rows "$(since_filter "$since")"
    local read_code="$REPLY_CODE" unread=()
    for name in "${TOKEN_NAMES[@]}"; do
        sub="$(row_of_request "$ROWS" "${ids[$i]}" | jq -r '.principal_sub // ""')"
        i=$((i + 1))
        if [[ -n "$sub" ]]; then
            LOGINS+=("$sub $name")
        else
            unread+=("$name")
        fi
    done
    # The audit rows could be read, and none of the script's own GET requests
    # has a row: MEHO writes no row for a GET while the setting
    # AUDIT_WRAPPER_ROWS_RETIRED is on. No answer of MEHO shows the setting.
    if [[ "$read_code" == 200 && ${#LOGINS[@]} -eq 0 ]]; then
        stop "refused: MEHO wrote no audit row for the script's own GET requests. MEHO writes none while the setting AUDIT_WRAPPER_ROWS_RETIRED is on. This script needs it off: some checks prove a refusal by the audit row of the refused request."
    fi
    for name in ${unread[@]+"${unread[@]}"}; do
        note "the login of ${name#CPC_} could not be read; a request of a call of it that a stop cut off is not found"
    done
}

token_of_sub() { # token_of_sub SUB: the token name of one of the script's logins
    local entry
    for entry in ${LOGINS[@]+"${LOGINS[@]}"}; do
        [[ "${entry%% *}" == "$1" ]] && { printf '%s' "${entry#* }"; return 0; }
    done
    return 1
}

sub_of_token() { # sub_of_token TOKEN_NAME: the login of one of the script's tokens
    local entry
    for entry in ${LOGINS[@]+"${LOGINS[@]}"}; do
        [[ "${entry#* }" == "$1" ]] && { printf '%s' "${entry%% *}"; return 0; }
    done
    return 1
}

# withdraw_one REQUEST TOKEN_NAME: withdraw one request of this run that still
# waits. A state that cannot be read, or a withdraw that does not answer 200,
# prints a [left] line.
withdraw_one() {
    local request="$1" token_name="$2"
    request_status "withdraw-$request-status" "$request"
    if [[ "$REQUEST_STATUS" == unknown ]]; then
        left "request $request (sent with ${token_name#CPC_}): its state could not be read, HTTP $REQUEST_CODE"
        return
    fi
    [[ "$REQUEST_STATUS" == pending ]] || return 0
    rest "withdraw-$request" POST "/api/v1/approvals/$request/withdraw" "$token_name" \
        '{"reason":"custom-policy-check.sh takes back its own request"}'
    if [[ "$REPLY_CODE" != 200 ]]; then
        left "request $request (sent with ${token_name#CPC_}): not withdrawn, HTTP $REPLY_CODE"
    fi
}

# left_unhandled: a stop during the clean-up. One [left] line for each
# request of the list that was not handled yet.
# shellcheck disable=SC2317,SC2329  # called by a trap
left_unhandled() {
    local entry request token_name _rest
    for entry in ${REQUESTS[@]+"${REQUESTS[@]}"}; do
        read -r request token_name _rest <<<"$entry"
        left "request $request (sent with ${token_name#CPC_}): not withdrawn, the run was stopped"
    done
    REQUESTS=()
}

# stopped_in_clean_up CODE: a stop during the clean-up, or during the
# read-back of a stopped run. It names each request that was not handled yet.
# A read-back that did not start yet runs now: the private files go only
# after it, because it needs them. A read-back that the stop cut off names
# each change that was not read back yet, with what a person must do.
# shellcheck disable=SC2317,SC2329  # called by a trap
stopped_in_clean_up() {
    local entry
    left_unhandled
    if [[ -z "$READ_BACK_DONE" ]]; then
        take_back_changes stopped || true
    else
        for entry in ${TAKE_BACK[@]+"${TAKE_BACK[@]}"}; do
            left "$(entry_label "$entry"): not read back, the run was stopped; to take it back: $(take_back_task "$entry")"
        done
        TAKE_BACK=()
        left_behind
    fi
    rm -rf "$WORK"
    exit "$1"
}

# Withdraw each request of this run that still waits, with the login that
# made it. A request leaves the list only once it is handled, so a stop
# during the clean-up names each one that is left. Then read the queue: a
# waiting request whose work reference starts with this run's reference is
# this run's too (a call that a stop cut off); it goes on the list before
# its state is read, and is withdrawn as well. One whose sender is none of
# the known logins prints a [left] line. A waiting request of one of the
# script's logins, made since the run started, without this run's reference
# is another session's: it stays, with one [note] line. Only an answer HTTP
# 200 whose body is a list counts as the queue; any other answer prints a
# [left] line.
DONE_IDS=" "
withdraw_requests() {
    TAKEN_BACK=yes
    trap 'stopped_in_clean_up 130' INT
    trap 'stopped_in_clean_up 143' TERM
    withdraw_list
    withdraw_queue
    withdraw_list
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

# withdraw_list: handle each request of the list, the first one first.
withdraw_list() {
    local request token_name _rest
    while [[ ${#REQUESTS[@]} -gt 0 ]]; do
        read -r request token_name _rest <<<"${REQUESTS[0]}"
        withdraw_one "$request" "$token_name"
        DONE_IDS+="$request "
        REQUESTS=("${REQUESTS[@]:1}")
    done
}

# withdraw_queue: put the waiting requests of this run that the list did not
# hold on the list.
withdraw_queue() {
    local request token_name
    rest withdraw-queue GET "/api/v1/approvals?status=pending&order=newest" CPC_ADMIN_TOKEN
    if [[ "$REPLY_CODE" != 200 ]]; then
        left "the waiting requests of this run: could not read the queue (HTTP $REPLY_CODE)"
        return
    fi
    if ! jq -e 'type == "array"' <<<"$REPLY_BODY" >/dev/null 2>&1; then
        left "the waiting requests of this run: could not read the queue (HTTP 200, the answer is not a list)"
        return
    fi
    local queue sub ref since
    queue="$(jq -r --arg s "$RUN_START_EXACT" --arg w "$WORK_REF-" \
        '.[] | select(((.work_ref // "") | startswith($w)) or ((.created_at // "") | .[0:19]) >= $s)
         | [.id, (.principal_sub // ""), (.work_ref // ""), ((.created_at // "") | .[0:19] >= $s | tostring)]
         | map(if . == "" then "-" else . end) | @tsv' \
        <<<"$REPLY_BODY" 2>/dev/null)" || {
        left "the waiting requests of this run: could not read the queue (HTTP 200, an entry is not a request)"
        return
    }
    while IFS=$'\t' read -r request sub ref since; do
        [[ -n "$request" && "$request" != - && "$DONE_IDS" != *" $request "* ]] || continue
        [[ "$sub" == - ]] && sub=""
        [[ "$ref" == - ]] && ref=""
        if [[ "$ref" != "$WORK_REF-"* ]]; then
            if [[ "$since" == true ]] && token_name="$(token_of_sub "$sub")"; then
                note "request $request of ${token_name#CPC_} waits, but it does not carry this run's work reference (it has ${ref:-none}); it stays"
            fi
            continue
        fi
        if ! token_name="$(token_of_sub "$sub")"; then
            left "request $request (work reference of this run): not withdrawn, its sender is not known"
            continue
        fi
        REQUESTS+=("$request $token_name")
    done <<<"$queue"
}

# took_back_later KIND LABEL [OP_VAR]: a person step of this run changed
# something that the person sets back at the end. KIND is override (of
# OP_VAR) or policy (the tenant's policy file).
TAKE_BACK=()
took_back_later() {
    local entry
    for entry in ${TAKE_BACK[@]+"${TAKE_BACK[@]}"}; do
        [[ "$entry" == "$1|"*"|${3:-}" ]] && return 0
    done
    TAKE_BACK+=("$1|$2|${3:-}")
}

# IN_PROGRESS: the take-back entry ("KIND|LABEL|OP_VAR") of a change that a
# step may be making now: a person can make it before the step is answered.
# READ_BACK_DONE: yes once the changes were read back, or a stopped run
# started to read them back.
# GRANT_ASKED: yes while the answer to the grant request of check 13 is not
# read. GRANT_MADE: the standing grant that MEHO made in check 13, until its
# revoke was sent. GRANT_LEFT: yes when such a grant may still be there.
IN_PROGRESS=""
READ_BACK_DONE=""
GRANT_ASKED=""
GRANT_MADE=""
GRANT_LEFT=""

# policy_text STEP: the tenant's stored policy file, as MEHO exports it.
# Sets POLICY_CODE and POLICY_TEXT. The text is only compared, never read.
POLICY_CODE=""; POLICY_TEXT=""
policy_text() {
    export CPC_STEP="$1"
    if [[ -n "$DRY_DIR" ]]; then
        recorded "$1"
        POLICY_CODE="$REPLY_CODE"; POLICY_TEXT="$REPLY_BODY"
        return 0
    fi
    local out="$WORK/policy"
    rm -f "$out"
    POLICY_CODE="$(curl -sS -o "$out" -w '%{http_code}' -H "Meho-Work-Ref: $(step_ref "$1")" \
        -H @<(auth_header CPC_ADMIN_TOKEN) "$BACKPLANE/api/v1/policy/export?scope=tenant" 2>/dev/null)" \
        || POLICY_CODE=000
    POLICY_TEXT="$(cat "$out" 2>/dev/null || true)"
}

# The state before the run, so the take-back keeps what was there before:
# the overrides of the operation an Admin edits in check 9, and the
# tenant's policy file.
BEFORE_OVERRIDES="null"
BEFORE_POLICY=""; BEFORE_POLICY_READ=""
read_state_before() {
    rest before-overrides GET /api/v1/connectors/operation-overrides CPC_ADMIN_TOKEN
    if [[ "$REPLY_CODE" == 200 ]] && jq -e '.overrides | type == "array"' <<<"$REPLY_BODY" >/dev/null 2>&1; then
        BEFORE_OVERRIDES="$REPLY_BODY"
    else
        note "the overrides could not be read at the start (HTTP $REPLY_CODE); the person steps that change an override do not run"
    fi
    policy_text before-policy
    if [[ "$POLICY_CODE" == 200 ]]; then
        BEFORE_POLICY="$POLICY_TEXT"; BEFORE_POLICY_READ=yes
    else
        note "the tenant's policy file could not be read at the start (HTTP $POLICY_CODE); the person steps that change it do not run"
    fi
    return 0
}

# The settings of each override of one operation that the override list
# shows: a JSON list of {scope, "risk level", category, labels, "always
# wait"}, sorted by scope. The list shows the values that apply to the
# operation in the override's scope, which may come from the policy file,
# not only what the override row stores. Labels stay key and value pairs.
# The approval setting is left out: the list shows only the approval that
# applies, not the one the override row stores. The jq input is the answer
# of the overrides list; $o and $c name the operation and its connector.
# shellcheck disable=SC2016  # jq text: $o and $c are jq arguments
OVERRIDE_SETTINGS='[.overrides[]? | select(.op_id == $o and .connector_id == $c)
  | {scope: "\(.scope // "unknown scope")\(if .tenant_id then " (\(.tenant_id))" else "" end)",
     "risk level": (.safety_level // "not set"),
     category: (.category // "not set"),
     labels: (if (.labels | type) == "object" then .labels else {} end),
     "always wait": (if .always_wait == null then "not set" else (.always_wait | tostring) end)}]
  | sort_by(.scope)'
OVERRIDE_FIELDS='["risk level", "category", "labels", "always wait"]'
# shellcheck disable=SC2016  # jq text
OVERRIDE_TEXT='def shown: if type == "object" then
      (if length == 0 then "none" else (to_entries | sort_by(.key) | from_entries | tojson) end)
    else tostring end;
  def text($x): [$f[] | "\(.) \($x[.] | shown)"] | join(", ");'

# overrides_of OVERRIDES_JSON OP_VAR: each override of the operation with
# the settings the list shows, as text; or "none".
overrides_of() {
    jq -r --arg o "$(op_part "$2" 2)" --arg c "$(op_part "$2" 1)" --argjson f "$OVERRIDE_FIELDS" \
        "$OVERRIDE_TEXT$OVERRIDE_SETTINGS"' | map("\(.scope) override: \(text(.))")
         | if length == 0 then "none" else join("; ") end' \
        <<<"$1" 2>/dev/null || echo unreadable
}

# override_changes BEFORE_JSON NOW_JSON OP_VAR: one line for each setting of
# an override of the operation that is not as before the run, and one for an
# override that was added or removed. No line: as before.
override_changes() {
    local before now
    before="$(jq -c --arg o "$(op_part "$3" 2)" --arg c "$(op_part "$3" 1)" "$OVERRIDE_SETTINGS" <<<"$1" 2>/dev/null)" \
        || { echo "the overrides before the run could not be read"; return 0; }
    now="$(jq -c --arg o "$(op_part "$3" 2)" --arg c "$(op_part "$3" 1)" "$OVERRIDE_SETTINGS" <<<"$2" 2>/dev/null)" \
        || { echo "the overrides could not be read"; return 0; }
    jq -nr --argjson b "$before" --argjson n "$now" --argjson f "$OVERRIDE_FIELDS" "$OVERRIDE_TEXT"'
        ([$b[].scope] + [$n[].scope] | unique)[] as $s
        | ([$b[] | select(.scope == $s)][0]) as $x
        | ([$n[] | select(.scope == $s)][0]) as $y
        | if $x == null then "\($s) override: added (\(text($y)))"
          elif $y == null then "\($s) override: removed (before the run: \(text($x)))"
          else $f[] as $k | select($x[$k] != $y[$k])
               | "\($s) override: \($k) is \($y[$k] | shown), before the run \($x[$k] | shown)"
          end' 2>/dev/null || echo "the overrides could not be compared"
}

take_back_task() { # take_back_task ENTRY: the person's task for one entry of TAKE_BACK
    local kind _label op_var before
    IFS='|' read -r kind _label op_var <<<"$1"
    case "$kind" in
        override)
            before="$(overrides_of "$BEFORE_OVERRIDES" "$op_var")"
            if [[ "$before" == none ]]; then
                printf 'in the review drawer of the connector, set the risk level of %s back to its level in the code, so no override is left' \
                    "$(op_label "$op_var")"
            else
                printf 'set the overrides of %s back to how they were before the run (%s)' \
                    "$(op_label "$op_var")" "$before"
            fi ;;
        *) printf 'store the tenant'"'"'s policy file as it was before the run (remove the entry "approvals: levels: dangerous" and the two "agents" rules), and approve the import' ;;
    esac
}

entry_label() { # entry_label ENTRY: the label of one entry of TAKE_BACK
    local _kind label _op_var
    IFS='|' read -r _kind label _op_var <<<"$1"
    printf '%s' "$label"
}

take_back_text() { # take_back_text ENTRY: the label of the entry and the person's task
    printf '%s: %s' "$(entry_label "$1")" "$(take_back_task "$1")"
}

# read_back ENTRY [STOPPED]: read back one entry of TAKE_BACK: a [left] line
# when it is not as before the run, or when that cannot be read. With
# STOPPED (a stopped run, where nobody was asked to take anything back), each
# line also says what a person must do. The approval setting of an override
# from before the run is not confirmed: the override list shows only the
# approval that applies.
read_back() {
    local kind label op_var how=""
    IFS='|' read -r kind label op_var <<<"$1"
    [[ -z "${2:-}" ]] || how="; the run was stopped; to take it back: $(take_back_task "$1")"
    case "$kind" in
        override)
            if [[ "$TAKEBACK_OVERRIDES" == null ]]; then
                left "$label: removal not confirmed: the overrides could not be read$how"
                return
            fi
            local change
            while IFS= read -r change; do
                [[ -n "$change" ]] && left "$label: not as before the run: $change$how"
            done < <(override_changes "$BEFORE_OVERRIDES" "$TAKEBACK_OVERRIDES" "$op_var")
            if [[ "$(overrides_of "$BEFORE_OVERRIDES" "$op_var")" != none ]]; then
                left "$label: approval setting not confirmed$how"
            fi ;;
        policy)
            policy_text takeback-policy
            if [[ "$POLICY_CODE" != 200 ]]; then
                left "$label: not confirmed: the tenant's policy file could not be read (HTTP $POLICY_CODE)$how"
            elif [[ "$POLICY_TEXT" != "$BEFORE_POLICY" ]]; then
                left "$label: the tenant's policy file is not as before the run$how"
            fi ;;
    esac
}

# read_back_all [STOPPED]: read the overrides once, then read back each entry
# of TAKE_BACK. An entry leaves the list only once it is read back, so a
# stop during the read-back of a stopped run names each one that is left
# (stopped_in_clean_up).
TAKEBACK_OVERRIDES="null"
read_back_all() {
    rest takeback-overrides GET /api/v1/connectors/operation-overrides CPC_ADMIN_TOKEN
    if [[ "$REPLY_CODE" == 200 ]] && jq -e '.overrides | type == "array"' <<<"$REPLY_BODY" >/dev/null 2>&1; then
        TAKEBACK_OVERRIDES="$REPLY_BODY"
    fi
    while [[ ${#TAKE_BACK[@]} -gt 0 ]]; do
        read_back "${TAKE_BACK[0]}" "${1:-}"
        TAKE_BACK=("${TAKE_BACK[@]:1}")
    done
}

# left_behind: the [left] lines for what needs no read: a standing grant
# that MEHO made in check 13 and the run did not revoke, a grant request
# whose answer the run did not read, and a robot login that may still be on.
# Only a stopped run has one. Each is printed once.
left_behind() {
    if [[ -n "$GRANT_ASKED" ]]; then
        left "the standing grant of check 13 for $(op_label CPC_OP_DESTRUCTIVE): unknown whether MEHO made it (the run was stopped before its answer was read); look at the standing grants of the service login and revoke it if it is there"
        GRANT_ASKED=""
    fi
    if [[ -n "$GRANT_MADE" ]]; then
        left "the standing grant $GRANT_MADE of check 13 for $(op_label CPC_OP_DESTRUCTIVE): MEHO made it, and the run was stopped before it was revoked; revoke it"
        GRANT_MADE=""
    fi
    if [[ -n "$ROBOT_ON" ]]; then
        left "the robot login of test mode: still switched on; switch it off"
        ROBOT_ON=""
    fi
}

# take_back_changes [STOPPED]: the take-back at the end of the run.
# Without STOPPED it asks the person to take back only what the person
# steps of this run changed, each by name, then reads back each one. No
# person step done: no question.
# With STOPPED the run stopped early (an error, Ctrl-C or a stop signal). It
# asks nothing. It reads back each change of a person step that was done or
# under way (IN_PROGRESS), and prints one [left] line for each one that is
# not as before the run, with what a person must do. Then it names what
# needs no read (left_behind).
take_back_changes() {
    local stopped="${1:-}" entry text kind label op_var
    if [[ -n "$stopped" ]]; then
        READ_BACK_DONE=yes
        trap 'stopped_in_clean_up 130' INT
        trap 'stopped_in_clean_up 143' TERM
        if [[ -n "$IN_PROGRESS" ]]; then
            IFS='|' read -r kind label op_var <<<"$IN_PROGRESS"
            took_back_later "$kind" "$label" "$op_var"
            IN_PROGRESS=""
        fi
    elif [[ ${#TAKE_BACK[@]} -gt 0 ]]; then
        text="Take back. As an Admin, in the web console:"
        for entry in "${TAKE_BACK[@]}"; do text+=" $(take_back_text "$entry");"; done
        if ! person p-takeback "${text%;}."; then
            for entry in "${TAKE_BACK[@]}"; do
                left "$(entry_label "$entry"): needs a person"
            done
            return
        fi
    fi
    if [[ ${#TAKE_BACK[@]} -gt 0 ]]; then read_back_all "$stopped"; fi
    left_behind
}

# --- Main ----------------------------------------------------------------------

# same_part VAR_A VAR_B N...: true when the two settings have the same word
# N (1 connector id, 2 operation id, 3 target) for each N given.
same_part() {
    local a="$1" b="$2" n
    shift 2
    for n in "$@"; do
        [[ "$(op_part "$a" "$n")" == "$(op_part "$b" "$n")" ]] || return 1
    done
}

# Check 14 runs CPC_OP_DESTRUCTIVE_RUN once. The calls of CPC_OP_DESTRUCTIVE
# in the checks after it need their object, so the two are never the same
# call: the same connector, operation, target and params.
if [[ -n "${CPC_OP_DESTRUCTIVE_RUN:-}" ]] && same_part CPC_OP_DESTRUCTIVE_RUN CPC_OP_DESTRUCTIVE 1 2 3 \
    && [[ "$(op_params CPC_OP_DESTRUCTIVE_RUN | jq -cS . 2>/dev/null)" == "$(op_params CPC_OP_DESTRUCTIVE | jq -cS . 2>/dev/null)" ]]; then
    stop "refused: CPC_OP_DESTRUCTIVE_RUN is the same call as CPC_OP_DESTRUCTIVE. Check 14 runs CPC_OP_DESTRUCTIVE_RUN, so it needs a disposable object of its own."
fi
# Check 9 raises the level of CPC_OP_WRITE until the take-back at the end. A
# check of another setting that names the same operation would read the
# raised level.
for name in "${OP_VARS[@]}"; do
    [[ "$name" != CPC_OP_WRITE && -n "${CPC_OP_WRITE:-}" ]] || continue
    if same_part CPC_OP_WRITE "$name" 1 2; then
        stop "refused: CPC_OP_WRITE and $name name the same operation. Check 9 raises the level of CPC_OP_WRITE, so it needs an operation that no other setting names."
    fi
done

note "the install: ${BACKPLANE:-<recorded answers>}"
get_open ready /ready
READY_STATUS="$(jq -r '.status // "unknown"' <<<"$REPLY_BODY" 2>/dev/null || echo unknown)"
if [[ "$REPLY_CODE" != 200 || "$READY_STATUS" != ready ]]; then
    stop "refused: /ready answers HTTP $REPLY_CODE with status $READY_STATUS, not 200 ready."
fi
# The guard: the script runs only on a test install.
rest health GET /api/v1/health CPC_ADMIN_TOKEN
if [[ "$REPLY_CODE" != 200 ]]; then
    stop "refused: the script could not read whether test mode is on: GET /api/v1/health answers HTTP $REPLY_CODE for the login of CPC_ADMIN_TOKEN. The script runs only on a test install."
fi
YOLO="$(jq -r '.yolo_mode | if type == "string" then . else "unknown" end' <<<"$REPLY_BODY" 2>/dev/null || echo unknown)"
if [[ "$YOLO" != on ]]; then
    stop "refused: test mode is not on (yolo_mode: $YOLO). Run the script only on a test install: one that MEHO started with YOLO_MODE on."
fi
get_open version /version
note "the install's version: $(jq -r '"\(.git_sha // "unknown")\(if .chart_version then " (chart \(.chart_version))" else "" end)"' <<<"$REPLY_BODY" 2>/dev/null || echo unknown)"
note "test mode is on (yolo_mode: on)"

note "this run's work reference: $WORK_REF"
learn_logins
RUN_START_EXACT="$(now_exact)"
RUN_START="$(now_iso)"
read_state_before

check_1
check_5
check_6
check_8
check_9
check_11
check_12
check_13
check_14
check_15
check_16
check_17
check_18
check_19
withdraw_requests
take_back_changes
READ_BACK_DONE=yes

echo
echo "custom-policy-check.sh: $PASS_COUNT passed, $FAIL_COUNT failed, $SKIP_COUNT not run, $LEFT_COUNT not taken back"
if [[ $FAIL_COUNT -gt 0 ]]; then exit 1; fi
if [[ $SKIP_COUNT -gt 0 || $LEFT_COUNT -gt 0 ]]; then exit 3; fi
exit 0
