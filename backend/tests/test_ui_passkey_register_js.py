# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The account page's "Add passkey" script, run in ``node`` against fake browser objects.

* Success: asks MEHO for options, turns the byte fields into buffers for
  ``navigator.credentials.create()``, posts the answer (byte fields as
  base64url) and the label with the CSRF token and the page tenant, and
  reloads the list.
* The person closes the browser dialog: nothing is posted, a plain note.
* MEHO refuses the answer: MEHO's sentence is shown, the list does not
  reload.

Skipped where ``node`` is missing; CI runners have it.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from meho_backplane.ui.paths import static_root_dir

_SCRIPT = static_root_dir() / "src" / "app" / "passkey-register.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None and os.environ.get("MEHO_REQUIRE_NODE") != "1",
    reason="node not on PATH (set MEHO_REQUIRE_NODE=1 to force)",
)

_DRIVER = r"""
"use strict";
const fs = require("fs");
const vm = require("vm");
const scenario = process.argv[3];
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");

const out = { posts: [], events: [], created: null };
let clickHandler = null;
const button = {
  disabled: true,
  addEventListener: (name, fn) => { if (name === "click") clickHandler = fn; },
};
const label = { value: "Work laptop" };
const status = { textContent: "" };
const document = {
  readyState: "complete",
  querySelector: (sel) =>
    ({ "[data-passkey-add]": button, "[data-passkey-label]": label,
       "[data-passkey-status]": status })[sel] || null,
  body: { dispatchEvent: (e) => { out.events.push(e.type); } },
};
const options = {
  challenge: b64([1, 2, 3]),
  rp: { id: "meho.test", name: "MEHO" },
  user: { id: b64([9, 9]), name: "x", displayName: "x" },
  pubKeyCredParams: [{ type: "public-key", alg: -7 }],
  excludeCredentials: [{ type: "public-key", id: b64([7, 7, 7]) }],
};
const credential = {
  id: b64([5, 5]),
  rawId: new Uint8Array([5, 5]).buffer,
  type: "public-key",
  authenticatorAttachment: "platform",
  response: {
    clientDataJSON: new Uint8Array([123, 125]).buffer,
    attestationObject: new Uint8Array([160]).buffer,
    getTransports: () => ["internal"],
  },
  getClientExtensionResults: () => ({}),
};
const window = {
  atob: (s) => Buffer.from(s, "base64").toString("binary"),
  btoa: (s) => Buffer.from(s, "binary").toString("base64"),
  PublicKeyCredential: function () {},
  mehoCsrfToken: {
    readCookie: () => "tok123", CSRF_COOKIE_NAME: "meho_csrf", CSRF_HEADER_NAME: "X-CSRF-Token",
  },
  mehoPageTenant: { pageTenant: () => "tenant-1", TENANT_HEADER: "Meho-Tenant" },
  fetch: async (path, init) => {
    out.posts.push({ path, headers: init.headers, body: JSON.parse(init.body) });
    if (path.endsWith("/options")) {
      return { ok: true, status: 200, json: async () => options };
    }
    if (scenario === "refused") {
      return { ok: false, status: 422, text: async () => "MEHO has this passkey already." };
    }
    return { ok: true, status: 201, json: async () => ({ id: "row-1", label: "Work laptop" }) };
  },
};
const navigator = {
  credentials: {
    create: async (opts) => {
      const pk = opts.publicKey;
      out.created = {
        challenge: Array.from(new Uint8Array(pk.challenge)),
        userId: Array.from(new Uint8Array(pk.user.id)),
        exclude: Array.from(new Uint8Array(pk.excludeCredentials[0].id)),
      };
      if (scenario === "closed") {
        const error = new Error("closed");
        error.name = "NotAllowedError";
        throw error;
      }
      return credential;
    },
  },
};
class CustomEvent { constructor(type) { this.type = type; } }
const context = {
  window, document, navigator, Uint8Array, CustomEvent, Promise, Object, JSON, String,
};
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), context);

const settle = () => new Promise((r) => setTimeout(r, 20));
(async () => {
  out.enabled = !button.disabled;
  clickHandler();
  await settle();
  out.status = status.textContent;
  out.label = label.value;
  out.disabledAfter = button.disabled;
  process.stdout.write(JSON.stringify(out));
})();
"""


def _run(tmp_path: Path, scenario: str) -> dict[str, Any]:
    driver = tmp_path / "driver.js"
    driver.write_text(_DRIVER, encoding="utf-8")
    proc = subprocess.run(
        ["node", str(driver), str(_SCRIPT), scenario],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    result: dict[str, Any] = json.loads(proc.stdout)
    return result


def test_add_passkey_posts_the_answer_with_csrf_and_tenant(tmp_path: Path) -> None:
    out = _run(tmp_path, "ok")
    assert out["enabled"] is True
    assert out["created"] == {"challenge": [1, 2, 3], "userId": [9, 9], "exclude": [7, 7, 7]}
    assert [p["path"] for p in out["posts"]] == [
        "/ui/account/passkeys/register/options",
        "/ui/account/passkeys/register",
    ]
    for post in out["posts"]:
        assert post["headers"]["X-CSRF-Token"] == "tok123"
        assert post["headers"]["Meho-Tenant"] == "tenant-1"
        assert post["headers"]["Content-Type"] == "application/json"
    sent = out["posts"][1]["body"]
    assert sent["label"] == "Work laptop"
    assert sent["credential"]["rawId"] == "BQU"
    assert sent["credential"]["response"] == {
        "clientDataJSON": "e30",
        "attestationObject": "oA",
        "transports": ["internal"],
    }
    assert out["events"] == ["meho-passkeys-changed"]
    assert out["status"] == "Passkey Work laptop added."
    assert out["label"] == ""
    assert out["disabledAfter"] is False


def test_closed_browser_dialog_posts_nothing(tmp_path: Path) -> None:
    out = _run(tmp_path, "closed")
    assert [p["path"] for p in out["posts"]] == ["/ui/account/passkeys/register/options"]
    assert out["status"] == "No passkey was added."
    assert out["events"] == []
    assert out["disabledAfter"] is False


def test_refused_answer_shows_meho_sentence(tmp_path: Path) -> None:
    out = _run(tmp_path, "refused")
    assert out["status"] == "MEHO has this passkey already."
    assert out["events"] == []
    assert out["label"] == "Work laptop"
