// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group
//
// "Touch to approve" right on the approvals page (approvals/_touch.html).
//
// For a person with a MEHO passkey the touch card has a form with
// ``data-passkey-touch``. On submit:
//
// 1. Ask MEHO for the passkey challenge of this card (the form's
//    ``data-begin-url``, field ``challenge_id``).
// 2. Ask the browser for the passkey: navigator.credentials.get(). The
//    person unlocks it (Touch ID, Face ID, Windows Hello, a security key).
// 3. Post the browser's answer (field ``credential``), the challenge id and
//    the reason to the form's ``action`` with htmx, so the outcome card
//    (or the touch card again, with the reason MEHO refused) swaps into
//    the approval window. The person stays on the page.
//
// A refused touch answers 400, 409 or 503 with the header
// ``Meho-Passkey-Touch-Refused``. htmx 2.0.9 does not swap an error answer,
// so this module turns the swap on for such an answer.
//
// In a browser that cannot ask for a passkey, the card shows the way
// through the sign-in page (``data-passkey-fallback``) instead.
//
// The fetch carries the CSRF token and the page tenant, the same as htmx
// requests (csrf-token.js, page-tenant.js). Loaded with ``defer`` on every
// console page, since the approval window opens on every page. Plain
// first-party JS, no inline script.
(function () {
  "use strict";

  var REFUSED_HEADER = "Meho-Passkey-Touch-Refused";
  var TARGET = "#meho-approvals-modal-container";

  function fromB64url(text) {
    var base64 = (text + "===".slice((text.length + 3) % 4))
      .replace(/-/g, "+")
      .replace(/_/g, "/");
    var raw = window.atob(base64);
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) {
      out[i] = raw.charCodeAt(i);
    }
    return out.buffer;
  }

  function toB64url(buffer) {
    var bytes = new Uint8Array(buffer);
    var raw = "";
    for (var i = 0; i < bytes.length; i++) {
      raw += String.fromCharCode(bytes[i]);
    }
    return window.btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function supported() {
    return Boolean(window.PublicKeyCredential && navigator.credentials);
  }

  // The options as the browser wants them (byte fields as buffers).
  function requestOptions(json) {
    var pkc = window.PublicKeyCredential;
    if (pkc && typeof pkc.parseRequestOptionsFromJSON === "function") {
      return pkc.parseRequestOptionsFromJSON(json);
    }
    var options = Object.assign({}, json);
    options.challenge = fromB64url(json.challenge);
    options.allowCredentials = (json.allowCredentials || []).map(function (c) {
      return Object.assign({}, c, { id: fromB64url(c.id) });
    });
    return options;
  }

  // The browser's answer as JSON (byte fields as base64url).
  function credentialJson(credential) {
    if (typeof credential.toJSON === "function") {
      return credential.toJSON();
    }
    var response = credential.response;
    return {
      id: credential.id,
      rawId: toB64url(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: toB64url(response.clientDataJSON),
        authenticatorData: toB64url(response.authenticatorData),
        signature: toB64url(response.signature),
        userHandle: response.userHandle ? toB64url(response.userHandle) : null,
      },
      clientExtensionResults: credential.getClientExtensionResults(),
      authenticatorAttachment: credential.authenticatorAttachment || null,
    };
  }

  function headers() {
    var out = {};
    var csrf = window.mehoCsrfToken;
    var token = csrf && csrf.readCookie(csrf.CSRF_COOKIE_NAME);
    if (token) {
      out[csrf.CSRF_HEADER_NAME] = token;
    }
    var tenant = window.mehoPageTenant;
    var pageTenant = tenant && tenant.pageTenant();
    if (pageTenant) {
      out[tenant.TENANT_HEADER] = pageTenant;
    }
    return out;
  }

  function begin(url, challengeId) {
    var body = new URLSearchParams();
    body.set("challenge_id", challengeId);
    return window
      .fetch(url, { method: "POST", credentials: "same-origin", headers: headers(), body: body })
      .then(function (response) {
        if (!response.ok) {
          return response.text().then(function (text) {
            var plain = response.headers.get("content-type") || "";
            var sentence = plain.indexOf("text/plain") === 0 && text;
            throw new Error(sentence || "MEHO did not start the passkey touch. Try again.");
          });
        }
        return response.json();
      });
  }

  function finish(form, credential) {
    var values = {};
    new FormData(form).forEach(function (value, name) {
      values[name] = value;
    });
    values.credential = JSON.stringify(credentialJson(credential));
    return window.htmx.ajax("POST", form.getAttribute("action"), {
      target: TARGET,
      swap: "innerHTML",
      values: values,
    });
  }

  // Show the way through the sign-in page where the browser cannot ask
  // for a passkey. Returns how many it showed, so a test can check.
  function revealFallback() {
    if (supported()) {
      return 0;
    }
    var shown = 0;
    document.querySelectorAll("[data-passkey-fallback]").forEach(function (box) {
      box.hidden = false;
      shown += 1;
    });
    return shown;
  }

  function onSubmit(event) {
    var form = event.target;
    if (!form || typeof form.matches !== "function" || !form.matches("[data-passkey-touch]")) {
      return;
    }
    event.preventDefault();
    var card = form.closest("[data-testid='approval-touch-card']") || document;
    var status = card.querySelector("[data-passkey-touch-status]");
    var button = form.querySelector("button[type='submit']");
    function say(text) {
      if (status) {
        status.textContent = text;
      }
    }
    if (!supported()) {
      revealFallback();
      say("This browser cannot ask for a passkey here.");
      return;
    }
    if (button) {
      button.disabled = true;
    }
    say("Follow the steps of your browser.");
    return begin(form.getAttribute("data-begin-url"), form.elements.challenge_id.value)
      .then(function (json) {
        return navigator.credentials.get({ publicKey: requestOptions(json) });
      })
      .then(function (credential) {
        if (!credential) {
          throw new Error("The browser gave no passkey answer.");
        }
        say("MEHO checks the passkey.");
        return finish(form, credential);
      })
      .catch(function (error) {
        // The person closed the browser dialog, or the device said no.
        if (error && error.name === "NotAllowedError") {
          say("No passkey was used. MEHO did not approve.");
        } else {
          say(error && error.message ? error.message : "That did not work. Try again.");
        }
      })
      .finally(function () {
        // An answer htmx did not swap leaves the button on the page.
        if (button) {
          button.disabled = false;
        }
      });
  }

  // Turn the swap on for a refused touch. Returns true when it did.
  function onBeforeSwap(event) {
    var detail = event && event.detail;
    var xhr = detail && detail.xhr;
    if (!detail || detail.shouldSwap || !xhr || typeof xhr.getResponseHeader !== "function") {
      return false;
    }
    if (xhr.getResponseHeader(REFUSED_HEADER) !== "1") {
      return false;
    }
    detail.shouldSwap = true;
    detail.isError = false;
    return true;
  }

  document.addEventListener("submit", onSubmit);
  document.body.addEventListener("htmx:beforeSwap", onBeforeSwap);
  document.body.addEventListener("htmx:afterSwap", revealFallback);
  // The card can be on the page from the start (the page of a link from
  // the command line), with no swap.
  revealFallback();

  // Exposed so a test can drive the handlers with made-up events.
  window.mehoApprovalPasskeyTouch = {
    onSubmit: onSubmit,
    onBeforeSwap: onBeforeSwap,
    revealFallback: revealFallback,
  };
})();
