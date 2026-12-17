// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group
//
// In-process checks of lib/signin-lock.mjs: how a copy takes over a stale
// lock and how it releases its own lock. The checks with real launchers are
// in clients/claude-desktop-mcpb/test/index.test.mjs.

import { spawnSync } from "node:child_process";
import { existsSync, linkSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { after, beforeEach, test } from "node:test";
import assert from "node:assert/strict";

import { acquireSignInLock, signInLockPath } from "../lib/signin-lock.mjs";

const dir = mkdtempSync(join(tmpdir(), "meho-lock-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const env = { MCP_REMOTE_CONFIG_DIR: dir };
const SERVER = "http://meho.test/mcp";
const OTHER_SERVER = "http://other-meho.test/mcp";
const LOCK = signInLockPath(SERVER, env);
const OTHER_LOCK = signInLockPath(OTHER_SERVER, env);
const fast = { env, say: () => {}, waitLimitMs: 300, pollMs: 10, graceMs: 50 };

// The process id of a process that has stopped.
const STOPPED_PID = spawnSync(process.execPath, ["-e", ""]).pid;
// A process that runs while the tests run and is not this process.
const RUNNING_PID = process.ppid;

const lockText = (pid) => JSON.stringify({ pid, startedAt: "2026-01-01T00:00:00.000Z" });
const pidIn = (path) => JSON.parse(readFileSync(path, "utf8")).pid;
const takeoverNames = () => readdirSync(dir).filter((f) => f.includes(".takeover."));

beforeEach(() => {
  for (const name of readdirSync(dir)) rmSync(join(dir, name));
});

test("a lock left by a stopped copy is taken over in place, and released", async () => {
  writeFileSync(LOCK, lockText(STOPPED_PID));
  const said = [];
  const release = await acquireSignInLock(SERVER, { ...fast, say: (t) => said.push(t) });
  assert.match(said.join("\n"), /found an old sign-in lock: its instance \(pid \d+\) stopped/);
  assert.equal(pidIn(LOCK), process.pid, "the lock must now hold this process id");
  assert.deepEqual(takeoverNames(), [], "no second name may be left behind");
  release();
  assert.equal(existsSync(LOCK), false);
});

test("a lock file with no readable process id is taken over after the grace time", async () => {
  writeFileSync(LOCK, "not json");
  const release = await acquireSignInLock(SERVER, { ...fast, graceMs: 0 });
  assert.equal(pidIn(LOCK), process.pid);
  release();
  assert.equal(existsSync(LOCK), false);
});

test("an empty lock file is taken over after the grace time", async () => {
  writeFileSync(LOCK, "");
  const release = await acquireSignInLock(SERVER, { ...fast, graceMs: 0 });
  assert.equal(pidIn(LOCK), process.pid);
  release();
});

test("a stale lock that changed before the takeover is left alone", async () => {
  writeFileSync(LOCK, lockText(STOPPED_PID));
  const winner = lockText(RUNNING_PID);
  const release = await acquireSignInLock(SERVER, {
    ...fast,
    // At the moment this copy has read the stale lock, another copy wins
    // the race and writes its own live lock into the same file.
    say: (t) => {
      if (/found an old/.test(t)) writeFileSync(LOCK, winner);
    },
  });
  assert.equal(readFileSync(LOCK, "utf8"), winner, "the winner's lock must stay as it is");
  assert.deepEqual(takeoverNames(), []);
  release(); // the wait limit ran out: nothing of this copy to release
  assert.equal(readFileSync(LOCK, "utf8"), winner);
});

test("a stale lock is not taken over while a running copy holds a second name", async () => {
  writeFileSync(LOCK, lockText(STOPPED_PID));
  const theirs = `${LOCK}.takeover.${RUNNING_PID}.0badf00d`;
  linkSync(LOCK, theirs);
  const said = [];
  const release = await acquireSignInLock(SERVER, { ...fast, say: (t) => said.push(t) });
  assert.match(said.join("\n"), /taking over the old sign-in lock; waiting for it to finish/);
  assert.match(said.join("\n"), /starting anyway/);
  assert.equal(pidIn(LOCK), STOPPED_PID, "the lock must not be written while another copy takes it over");
  assert.deepEqual(takeoverNames(), [basename(theirs)], "the running copy's name must stay");
  release();
  assert.equal(pidIn(LOCK), STOPPED_PID);
});

test("a second name left by a stopped copy is removed and the takeover goes on", async () => {
  writeFileSync(LOCK, lockText(STOPPED_PID));
  linkSync(LOCK, `${LOCK}.takeover.${STOPPED_PID}.0badf00d`);
  const release = await acquireSignInLock(SERVER, fast);
  assert.equal(pidIn(LOCK), process.pid);
  assert.deepEqual(takeoverNames(), []);
  release();
});

test("release leaves a lock that another copy took over", async () => {
  const release = await acquireSignInLock(SERVER, fast);
  writeFileSync(LOCK, lockText(RUNNING_PID)); // another copy took it over
  release();
  assert.equal(pidIn(LOCK), RUNNING_PID, "release must not delete another copy's lock");
  assert.deepEqual(takeoverNames(), []);
});

test("release waits while another copy is in the middle of a takeover", async () => {
  const release = await acquireSignInLock(SERVER, fast);
  const theirs = `${LOCK}.takeover.${RUNNING_PID}.0badf00d`;
  linkSync(LOCK, theirs);
  release();
  assert.equal(existsSync(LOCK), true, "the lock must stay during another copy's takeover");
  rmSync(theirs);
  release(); // tried again later, as the exit listener does
  assert.equal(existsSync(LOCK), false);
});

test("a stale lock of another MEHO server is never touched", async () => {
  assert.notEqual(LOCK, OTHER_LOCK, "each server must have its own lock file");
  const theirs = lockText(STOPPED_PID);
  writeFileSync(OTHER_LOCK, theirs);
  const release = await acquireSignInLock(SERVER, fast);
  assert.equal(pidIn(LOCK), process.pid);
  assert.equal(readFileSync(OTHER_LOCK, "utf8"), theirs, "the other server's lock must stay");
  release();
  assert.equal(readFileSync(OTHER_LOCK, "utf8"), theirs);
});
