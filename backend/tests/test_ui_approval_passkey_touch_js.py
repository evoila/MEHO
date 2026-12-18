# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The "Touch to approve" script of the touch card, run in ``node`` against fake browser objects.

* Success: asks MEHO for the options with the challenge id, the CSRF token
  and the page tenant, turns the byte fields into buffers for
  ``navigator.credentials.get()``, and posts the answer (byte fields as
  base64url), the challenge id and the reason with htmx into the approval
  window.
* The person closes the browser dialog: nothing is posted, a plain note.
* MEHO refuses to start: MEHO's sentence is shown.
* A browser without passkeys: the way through the sign-in page shows when
  the script loads, and nothing is asked.
* The button works again after every try, also when htmx swaps nothing.
* A refused touch (the header) is swapped in; any other error answer is not.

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

_SCRIPT = static_root_dir() / "src" / "app" / "approval-passkey-touch.js"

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

const out = { posts: [], ajax: [], asked: null, prevented: false };
const listeners = {};
const status = { textContent: "" };
const fallback = { hidden: true };
const button = { disabled: false };
const form = {
  fields: { challenge_id: "chal-1", reason: "window agreed" },
  matches: (sel) => sel === "[data-passkey-touch]",
  closest: () => card,
  querySelector: () => button,
  getAttribute: (name) => ({
    "data-begin-url": "/ui/approvals/req-1/passkey/begin",
    action: "/ui/approvals/req-1/passkey/finish",
  })[name],
};
form.elements = { challenge_id: { value: "chal-1" } };
const card = { querySelector: (sel) => (sel === "[data-passkey-touch-status]" ? status : null) };
const document = {
  addEventListener: (name, fn) => { listeners["doc:" + name] = fn; },
  body: { addEventListener: (name, fn) => { listeners["body:" + name] = fn; } },
  querySelectorAll: (sel) => (sel === "[data-passkey-fallback]" ? [fallback] : []),
};
class FormData {
  constructor(f) { this.f = f; }
  forEach(fn) { Object.entries(this.f.fields).forEach(([k, v]) => fn(v, k)); }
}
const options = {
  challenge: b64([1, 2, 3]),
  rpId: "meho.test",
  userVerification: "required",
  allowCredentials: [{ type: "public-key", id: b64([7, 7]) }],
};
const credential = {
  id: b64([5, 5]),
  rawId: new Uint8Array([5, 5]).buffer,
  type: "public-key",
  authenticatorAttachment: "platform",
  response: {
    clientDataJSON: new Uint8Array([123, 125]).buffer,
    authenticatorData: new Uint8Array([1]).buffer,
    signature: new Uint8Array([2]).buffer,
    userHandle: null,
  },
  getClientExtensionResults: () => ({}),
};
const window = {
  atob: (s) => Buffer.from(s, "base64").toString("binary"),
  btoa: (s) => Buffer.from(s, "binary").toString("base64"),
  PublicKeyCredential: scenario === "unsupported" ? undefined : function () {},
  mehoCsrfToken: {
    readCookie: () => "tok123", CSRF_COOKIE_NAME: "meho_csrf", CSRF_HEADER_NAME: "X-CSRF-Token",
  },
  mehoPageTenant: { pageTenant: () => "tenant-1", TENANT_HEADER: "Meho-Tenant" },
  fetch: async (path, init) => {
    out.posts.push({ path, headers: init.headers, body: init.body.toString() });
    if (scenario === "refused") {
      return {
        ok: false, status: 409,
        headers: { get: () => "text/plain; charset=utf-8" },
        text: async () => "This passkey step is not valid any more.",
      };
    }
    return { ok: true, status: 200, json: async () => options };
  },
  htmx: {
    ajax: async (verb, path, ctx) => { out.ajax.push({ verb, path, ctx }); },
  },
};
const navigator = {
  credentials: {
    get: async (opts) => {
      const pk = opts.publicKey;
      out.asked = {
        challenge: Array.from(new Uint8Array(pk.challenge)),
        allow: Array.from(new Uint8Array(pk.allowCredentials[0].id)),
        userVerification: pk.userVerification,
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
const context = {
  window, document, navigator, Uint8Array, Promise, Object, JSON, String, Boolean,
  URLSearchParams, FormData,
};
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), context);
out.fallbackHiddenAtLoad = fallback.hidden;

const settle = () => new Promise((r) => setTimeout(r, 20));
const swapEvent = (header) => ({
  detail: {
    shouldSwap: false,
    isError: true,
    xhr: { getResponseHeader: (n) => (n === header ? "1" : null) },
  },
});
const touchJs = () => window.mehoApprovalPasskeyTouch;
(async () => {
  if (scenario === "swap") {
    out.swapRefused = touchJs().onBeforeSwap(swapEvent("Meho-Passkey-Touch-Refused"));
    out.swapOther = touchJs().onBeforeSwap(swapEvent("Something-Else"));
    process.stdout.write(JSON.stringify(out));
    return;
  }
  listeners["doc:submit"]({ target: form, preventDefault: () => { out.prevented = true; } });
  await settle();
  out.status = status.textContent;
  out.fallbackHidden = fallback.hidden;
  out.disabledAfter = button.disabled;
  out.ajax = out.ajax.map((a) => ({
    verb: a.verb, path: a.path, target: a.ctx.target, swap: a.ctx.swap,
    values: Object.assign({}, a.ctx.values, { credential: JSON.parse(a.ctx.values.credential) }),
  }));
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


def test_touch_posts_the_answer_into_the_approval_window(tmp_path: Path) -> None:
    out = _run(tmp_path, "ok")
    assert out["prevented"] is True
    (begin,) = out["posts"]
    assert begin["path"] == "/ui/approvals/req-1/passkey/begin"
    assert begin["body"] == "challenge_id=chal-1"
    assert begin["headers"] == {"X-CSRF-Token": "tok123", "Meho-Tenant": "tenant-1"}
    assert out["asked"] == {"challenge": [1, 2, 3], "allow": [7, 7], "userVerification": "required"}
    (finish,) = out["ajax"]
    assert finish["verb"] == "POST"
    assert finish["path"] == "/ui/approvals/req-1/passkey/finish"
    assert finish["target"] == "#meho-approvals-modal-container"
    assert finish["swap"] == "innerHTML"
    assert finish["values"]["challenge_id"] == "chal-1"
    assert finish["values"]["reason"] == "window agreed"
    assert finish["values"]["credential"]["rawId"] == "BQU"
    assert finish["values"]["credential"]["response"] == {
        "clientDataJSON": "e30",
        "authenticatorData": "AQ",
        "signature": "Ag",
        "userHandle": None,
    }
    assert out["fallbackHidden"] is True
    assert out["fallbackHiddenAtLoad"] is True
    # htmx answered and swapped nothing (an error answer): the button works again.
    assert out["disabledAfter"] is False


def test_a_closed_browser_dialog_posts_nothing(tmp_path: Path) -> None:
    out = _run(tmp_path, "closed")
    assert out["ajax"] == []
    assert out["status"] == "No passkey was used. MEHO did not approve."
    assert out["disabledAfter"] is False


def test_a_refused_start_shows_meho_sentence(tmp_path: Path) -> None:
    out = _run(tmp_path, "refused")
    assert out["asked"] is None
    assert out["ajax"] == []
    assert out["status"] == "This passkey step is not valid any more."
    assert out["disabledAfter"] is False


def test_a_browser_without_passkeys_shows_the_sign_in_page_way(tmp_path: Path) -> None:
    out = _run(tmp_path, "unsupported")
    assert out["posts"] == []
    assert out["ajax"] == []
    assert out["fallbackHidden"] is False
    # Shown when the script loads too: the card of a command-line link is
    # on the page with no swap.
    assert out["fallbackHiddenAtLoad"] is False
    assert out["status"] == "This browser cannot ask for a passkey here."


def test_only_a_refused_touch_is_swapped_in(tmp_path: Path) -> None:
    out = _run(tmp_path, "swap")
    assert out["swapRefused"] is True
    assert out["swapOther"] is False
