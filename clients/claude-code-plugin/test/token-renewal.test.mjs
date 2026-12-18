// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group
//
// In-process checks of lib/token-renewal.mjs (#5514). installRenewal()
// changes the global fetch and fs.promises for the whole process, so this
// file holds only tests that need that, and node --test runs it in its own
// process. The end-to-end cases with the real mcp-remote are in
// login-guard.test.mjs.

import fsPromises from "node:fs/promises";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import assert from "node:assert/strict";

import { installRenewal, MAX_ANSWER_BYTES } from "../lib/token-renewal.mjs";

const configDir = mkdtempSync(join(tmpdir(), "meho-renewal-"));
after(() => rmSync(configDir, { recursive: true, force: true }));
process.env.MCP_REMOTE_CONFIG_DIR = configDir;
const dir = join(configDir, "mcp-remote-test");
mkdirSync(dir);
const file = join(dir, "abc_tokens.json");
const read = () => JSON.parse(readFileSync(file, "utf8"));
const save = (login) => writeFileSync(file, JSON.stringify({ token_type: "Bearer", expires_in: 300, ...login }));

// A fake login server: a live refresh token gets the next login.
// A test can set `answer` to make the server send that answer instead.
let issued = 0;
const live = new Set(["refresh-old"]);
let answer = null;
globalThis.fetch = async (_url, init) => {
  if (answer) return answer();
  const token = init.body.get("refresh_token");
  if (!live.has(token)) {
    return Response.json({ error: "invalid_grant", error_description: "Token is not active" }, { status: 400 });
  }
  live.delete(token);
  issued += 1;
  live.add(`refresh-${issued}`);
  return Response.json({
    access_token: `access-${issued}`,
    token_type: "Bearer",
    expires_in: 300,
    refresh_token: `refresh-${issued}`,
  });
};
const said = [];
installRenewal({
  serverUrl: "http://meho.test/mcp",
  isConnected: () => true,
  say: (text) => said.push(text),
  retryBaseMs: 1,
});

// What mcp-remote does: a refresh request through the global fetch, then
// its own save of the result through fs.promises.writeFile.
function renewLike(token) {
  return fetch("http://login.test/token", {
    method: "POST",
    body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: token }),
  });
}
function saveLike(login) {
  return fsPromises.writeFile(file, JSON.stringify(login, null, 2), { encoding: "utf-8", mode: 0o600 });
}

test("a late save by mcp-remote never writes over a newer login another session saved", async () => {
  save({ access_token: "access-old", refresh_token: "refresh-old" });
  await fsPromises.readFile(file, "utf8");

  // Session A renews. The guard saves the result under the lock at once.
  const renewed = await (await renewLike("refresh-old")).json();
  assert.equal(renewed.refresh_token, "refresh-1");
  assert.equal(read().refresh_token, "refresh-1");

  // Session B renews with that login before session A's mcp-remote saves.
  save({ access_token: "access-other", refresh_token: "refresh-other" });

  // Session A's late save must leave session B's login alone.
  await saveLike(renewed);
  assert.equal(read().refresh_token, "refresh-other", "the newer login must stay");
  assert.equal(read().access_token, "access-other");

  // A login the guard did not hand out (a browser login) is still saved,
  // all at once.
  await saveLike({ access_token: "access-browser", token_type: "Bearer", expires_in: 300, refresh_token: "refresh-browser" });
  assert.equal(read().refresh_token, "refresh-browser");
  assert.deepEqual(readdirSync(dir), ["abc_tokens.json"], "no temp file is left behind");
});

// A made-up secret: it must never reach the saved login or the messages.
const SECRET = "made-up-secret-7f3a91";

test("only the OAuth token fields of a renewed login are saved and handed on", async () => {
  save({ access_token: "access-a", refresh_token: "refresh-a" });
  await fsPromises.readFile(file, "utf8");
  answer = () =>
    Response.json({
      access_token: "access-new",
      token_type: "Bearer",
      expires_in: 300,
      scope: "openid offline_access",
      id_token: "id-new",
      refresh_token: "refresh-new",
      session_secret: SECRET,
      debug: { note: SECRET },
    });
  said.length = 0;
  try {
    const handed = await (await renewLike("refresh-a")).json();
    const fields = ["access_token", "expires_in", "id_token", "refresh_token", "scope", "token_type"];
    assert.deepEqual(Object.keys(read()).sort(), fields);
    assert.deepEqual(Object.keys(handed).sort(), fields);
    assert.equal(read().access_token, "access-new");
    assert.ok(!readFileSync(file, "utf8").includes(SECRET), "an unknown field must not be saved");
    assert.ok(!said.join("\n").includes(SECRET));
  } finally {
    answer = null;
  }
});

test("a renewed login with a wrong field type is not saved", async () => {
  for (const bad of [
    { access_token: "access-bad", expires_in: "300", refresh_token: "refresh-bad" },
    { access_token: 42, refresh_token: "refresh-bad" },
    { access_token: "access-bad", refresh_token: null },
    { refresh_token: "refresh-bad" },
    { access_token: "", refresh_token: "refresh-bad" },
    [{ access_token: "access-bad" }],
    null,
  ]) {
    save({ access_token: "access-b", refresh_token: "refresh-b" });
    await fsPromises.readFile(file, "utf8");
    answer = () => Response.json(bad);
    try {
      const res = await renewLike("refresh-b");
      assert.deepEqual(await res.json(), bad, "the answer goes on to mcp-remote unchanged");
      assert.equal(read().access_token, "access-b", `${JSON.stringify(bad)} must not be saved`);
    } finally {
      answer = null;
    }
  }
});

test("an empty answer is not saved", async () => {
  save({ access_token: "access-e", refresh_token: "refresh-e" });
  await fsPromises.readFile(file, "utf8");
  answer = () => new Response(null, { status: 200 });
  try {
    const res = await renewLike("refresh-e");
    assert.equal(res.status, 200);
    assert.equal(await res.text(), "");
    assert.equal(read().access_token, "access-e");
  } finally {
    answer = null;
  }
});

test("an answer larger than the limit is refused, and the login is kept", async () => {
  const huge = JSON.stringify({
    access_token: "access-huge",
    refresh_token: "refresh-huge",
    padding: SECRET.repeat(MAX_ANSWER_BYTES / SECRET.length + 1),
  });
  // The size given up front, and an answer streamed without a size.
  const answers = [
    () => new Response(huge, { status: 200, headers: { "content-length": String(huge.length) } }),
    () =>
      new Response(
        new ReadableStream({
          pull(controller) {
            controller.enqueue(new TextEncoder().encode(huge));
            controller.close();
          },
        }),
        { status: 200 },
      ),
  ];
  for (const make of answers) {
    save({ access_token: "access-c", refresh_token: "refresh-c" });
    await fsPromises.readFile(file, "utf8");
    let posts = 0;
    answer = () => {
      posts += 1;
      return make();
    };
    said.length = 0;
    try {
      const res = await renewLike("refresh-c");
      const body = await res.json();
      assert.equal(res.status, 400);
      assert.equal(body.error, "temporarily_unavailable");
      assert.match(body.error_description, /larger than a login can be/);
      assert.equal(posts, 1, "a too-large answer is not asked for again");
      assert.equal(read().access_token, "access-c", "the saved login must stay");
      assert.match(said.join("\n"), /sent more than 64 KB; keeping the login/);
      assert.ok(!said.join("\n").includes(SECRET));
    } finally {
      answer = null;
    }
  }
});

test("an answer just at the limit is still read", async () => {
  save({ access_token: "access-d", refresh_token: "refresh-d" });
  await fsPromises.readFile(file, "utf8");
  const login = { access_token: "access-edge", token_type: "Bearer", refresh_token: "refresh-edge", pad: "" };
  login.pad = "x".repeat(MAX_ANSWER_BYTES - JSON.stringify(login).length);
  const text = JSON.stringify(login);
  assert.equal(Buffer.byteLength(text), MAX_ANSWER_BYTES);
  answer = () => new Response(text, { status: 200, headers: { "content-type": "application/json" } });
  try {
    const res = await renewLike("refresh-d");
    assert.equal(res.status, 200);
    assert.equal(read().access_token, "access-edge");
    assert.equal(read().pad, undefined);
  } finally {
    answer = null;
  }
});
