// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group
//
// Behavioral suite for bin/pre-call-operation.sh — the PreToolUse reminder
// hook. It keeps a once-per-session marker under TMPDIR. These tests pin
// that the marker dir is private to the user (mode 0700, user id in the
// name) and that the hook writes nothing into a dir it cannot trust (wide
// rights, a link, a dir owned by someone else, or a parent dir others can
// swap it in). Each test gets its own TMPDIR.

import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import assert from "node:assert/strict";

const HERE = dirname(fileURLToPath(import.meta.url));
const HOOK = join(HERE, "..", "bin", "pre-call-operation.sh");
const UID = process.getuid();

function freshTmp(t) {
  const dir = mkdtempSync(join(tmpdir(), "meho-pre-call-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runHook(tmp, input, env = { TMPDIR: tmp }) {
  const res = spawnSync("sh", [HOOK], {
    input,
    encoding: "utf8",
    env: { PATH: "/usr/bin:/bin", ...env },
  });
  assert.equal(res.status, 0, res.stderr);
  return res.stdout;
}

function reminded(stdout) {
  if (stdout === "") return false;
  const out = JSON.parse(stdout);
  assert.match(out.hookSpecificOutput.additionalContext, /meho_broadcast_recent/);
  return true;
}

test("the first call reminds, the second call in the same session does not", (t) => {
  const tmp = freshTmp(t);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}')), true);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}')), false);
});

test("the marker dir carries the user id and only this user can open it", (t) => {
  const tmp = freshTmp(t);
  runHook(tmp, '{"session_id":"s-1"}');
  const stateDir = join(tmp, `meho-plugin-hooks-${UID}`);
  assert.equal(statSync(stateDir).mode & 0o777, 0o700);
  assert.deepEqual(readdirSync(stateDir), ["s-1.reminded"]);
  assert.equal(statSync(join(stateDir, "s-1.reminded")).mode & 0o077, 0);
  // The old shared name is not used any more.
  assert.equal(existsSync(join(tmp, "meho-plugin-hooks")), false);
});

test("two sessions each get their own reminder", (t) => {
  const tmp = freshTmp(t);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-a"}')), true);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-b"}')), true);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-a"}')), false);
});

test("an empty or broken payload reminds once in a shared bucket", (t) => {
  const tmp = freshTmp(t);
  assert.equal(reminded(runHook(tmp, "")), true);
  assert.equal(reminded(runHook(tmp, "not json")), false);
  assert.equal(reminded(runHook(tmp, '{"session_id":42}')), false);
});

test("a session id with slashes cannot write outside the marker dir", (t) => {
  const tmp = freshTmp(t);
  assert.equal(reminded(runHook(tmp, '{"session_id":"../../escape"}')), true);
  const stateDir = join(tmp, `meho-plugin-hooks-${UID}`);
  assert.deepEqual(readdirSync(stateDir), ["....escape.reminded"]);
  assert.deepEqual(readdirSync(tmp), [`meho-plugin-hooks-${UID}`]);
});

test("a dir that others can open is not trusted: no marker, reminder every call", (t) => {
  const tmp = freshTmp(t);
  const stateDir = join(tmp, `meho-plugin-hooks-${UID}`);
  mkdirSync(stateDir);
  chmodSync(stateDir, 0o777);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}')), true);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}')), true);
  assert.deepEqual(readdirSync(stateDir), []);
  // The hook does not quietly change the rights of a dir it did not make.
  assert.equal(statSync(stateDir).mode & 0o777, 0o777);
});

test("a link planted at the dir name is not followed", (t) => {
  const tmp = freshTmp(t);
  const elsewhere = join(tmp, "elsewhere");
  mkdirSync(elsewhere, { mode: 0o700 });
  symlinkSync(elsewhere, join(tmp, `meho-plugin-hooks-${UID}`));
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}')), true);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}')), true);
  assert.deepEqual(readdirSync(elsewhere), []);
});

test("a file planted at the dir name does not break the hook", (t) => {
  const tmp = freshTmp(t);
  const stateDir = join(tmp, `meho-plugin-hooks-${UID}`);
  rmSync(stateDir, { force: true });
  spawnSync("sh", ["-c", `: > "${stateDir}"`]);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}')), true);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}')), true);
});

// A stand-in `id` on PATH lets a test act as another user without root.
function fakeId(t, script) {
  const bin = freshTmp(t);
  writeFileSync(join(bin, "id"), `#!/bin/sh\n${script}\n`, { mode: 0o755 });
  return `${bin}:/usr/bin:/bin`;
}

test("a dir with group rights (0750) is not trusted", (t) => {
  const tmp = freshTmp(t);
  const stateDir = join(tmp, `meho-plugin-hooks-${UID}`);
  mkdirSync(stateDir);
  chmodSync(stateDir, 0o750);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}')), true);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}')), true);
  assert.deepEqual(readdirSync(stateDir), []);
});

test("a dir owned by another user is not trusted, even under a sticky parent", (t) => {
  const tmp = freshTmp(t);
  chmodSync(tmp, 0o1777);
  const other = UID + 1;
  const stateDir = join(tmp, `meho-plugin-hooks-${other}`);
  mkdirSync(stateDir, { mode: 0o700 });
  const env = { TMPDIR: tmp, PATH: fakeId(t, `echo ${other}`) };
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}', env)), true);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}', env)), true);
  assert.deepEqual(readdirSync(stateDir), []);
});

test("a parent dir owned by another user without the sticky bit is not trusted", (t) => {
  const tmp = freshTmp(t);
  chmodSync(tmp, 0o777);
  const other = UID + 1;
  const env = { TMPDIR: tmp, PATH: fakeId(t, `echo ${other}`) };
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}', env)), true);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}', env)), true);
  assert.deepEqual(readdirSync(join(tmp, `meho-plugin-hooks-${other}`)), []);
});

test("no user id: no dir is made and the reminder shows on every call", (t) => {
  const tmp = freshTmp(t);
  const env = { TMPDIR: tmp, PATH: fakeId(t, "exit 1") };
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}', env)), true);
  assert.equal(reminded(runHook(tmp, '{"session_id":"s-1"}', env)), true);
  assert.deepEqual(readdirSync(tmp), []);
});

test("without TMPDIR the marker dir goes under XDG_RUNTIME_DIR", (t) => {
  const runtime = freshTmp(t);
  const env = { XDG_RUNTIME_DIR: runtime };
  assert.equal(reminded(runHook(runtime, '{"session_id":"s-1"}', env)), true);
  assert.equal(reminded(runHook(runtime, '{"session_id":"s-1"}', env)), false);
  const stateDir = join(runtime, `meho-plugin-hooks-${UID}`);
  assert.equal(statSync(stateDir).mode & 0o777, 0o700);
  assert.deepEqual(readdirSync(stateDir), ["s-1.reminded"]);
});

test("a very long session id is cut so the marker can still be made", (t) => {
  const tmp = freshTmp(t);
  const sid = "a".repeat(300);
  const input = `{"session_id":"${sid}"}`;
  assert.equal(reminded(runHook(tmp, input)), true);
  assert.equal(reminded(runHook(tmp, input)), false);
  const stateDir = join(tmp, `meho-plugin-hooks-${UID}`);
  assert.deepEqual(readdirSync(stateDir), [`${"a".repeat(128)}.reminded`]);
});
