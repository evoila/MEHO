#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# PreToolUse reflex hook for the plugin's `call_operation` tool. The first
# time a session calls `call_operation`, it emits a one-time, advisory
# reminder: read the broadcast feed with `meho_broadcast_recent` before
# changing a target. People read the feed; only agents post. The plugin
# logs in as a person, and MEHO refuses an announcement from a person's
# login, so the reminder says to skip `meho_broadcast_announce`. It never
# denies or blocks the call.
#
# Matcher note (hooks.json): a tool from a plugin-bundled MCP server is
# scoped as `mcp__plugin_<plugin>_<server>__<tool>`. Both the plugin and
# the MCP server here are named `meho`, so the tool is
# `mcp__plugin_meho_meho__call_operation`. A bare `mcp__meho__...`
# matcher never fires for a plugin-bundled server.
#
# Reminder channel: PreToolUse plain stdout goes to the debug log, so the
# nudge is returned as `hookSpecificOutput.additionalContext` in a JSON
# object on stdout. `permissionDecision` is deliberately omitted so the
# normal permission flow proceeds (no allow/deny side effect).
#
# Session state lives in a marker keyed by session_id under a private
# per-user dir, so the reminder fires at most once per session.

# Files and dirs this hook makes are readable by this user only. No
# globbing: `ls` output is split into fields below and must not expand.
umask 077
set -f

# Private per-user marker dir. tmp may be shared with other users, so the
# dir carries the user id, is made with mode 0700, and is used only when:
# - its parent is owned by this user or has the sticky bit (so no one else
#   can rename or swap the dir), and
# - one `ls -nd` read (one lstat, no gap between checks) shows a real dir
#   (not a link) owned by this user with mode exactly 0700 and no ACL.
# Anything else (another user made it first, a link, wider rights, no user
# id) means no marker is written: the reminder then shows on every call.
base_dir="${TMPDIR:-${XDG_RUNTIME_DIR:-/tmp}}"
uid="$(id -u 2>/dev/null || true)"
state_dir=""
parent_ok=""
state_ok=""
case "$uid" in
  '' | *[!0-9]*) ;;
  *)
    state_dir="${base_dir}/meho-plugin-hooks-${uid}"
    mkdir -m 700 -- "$state_dir" 2>/dev/null || true
    # shellcheck disable=SC2046 # split `ls -nd` output into fields on purpose
    set -- $(ls -nd -- "${base_dir}/." 2>/dev/null)
    case "${1:-}" in
      d????????[tT]*) parent_ok=1 ;;
      d*) [ "${3:-}" = "$uid" ] && parent_ok=1 ;;
    esac
    if [ -n "$parent_ok" ]; then
      # shellcheck disable=SC2046
      set -- $(ls -nd -- "$state_dir" 2>/dev/null)
      case "${1:-}" in
        drwx------ | drwx------. | drwx------@)
          [ "${3:-}" = "$uid" ] && state_ok=1 ;;
      esac
    fi
    ;;
esac

# Pull session_id out of the hook's JSON stdin without a jq dependency.
# An unparseable payload falls back to a fixed bucket so dedupe still
# holds within this process's view.
payload="$(cat 2>/dev/null || true)"
sid="$(printf '%s' "$payload" | sed -n 's/.*"session_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
sid="$(printf '%s' "$sid" | tr -cd 'A-Za-z0-9._-' | cut -c 1-128)"
[ -n "$sid" ] || sid="nosession"

# One nudge per session. `mkdir` makes the marker and checks that it was
# not there in one atomic step, so two calls at the same time cannot both
# print. A dir that cannot be trusted skips the marker. The session id is
# cut to 128 characters so the name never hits the file-name length limit;
# if `mkdir` still fails and no marker is there, the reminder shows.
first_call=1
if [ -n "$state_ok" ]; then
  if ! mkdir -- "${state_dir}/${sid}.reminded" 2>/dev/null; then
    [ -d "${state_dir}/${sid}.reminded" ] && first_call=""
  fi
fi

if [ -n "$first_call" ]; then
  msg="MEHO reflex: before you change a target, check meho_broadcast_recent (with filter.target) for agents already working on it. People read the feed; only agents post. Your login is a person's login, so skip meho_broadcast_announce: MEHO refuses it, and your operations are already recorded in the audit log. Advisory only: this appears once per session and does not block the call."
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"%s"}}\n' "$msg"
fi

exit 0
