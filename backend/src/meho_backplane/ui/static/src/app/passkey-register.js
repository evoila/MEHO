// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group
//
// The "Add passkey" button on the account page (account/_passkeys.html).
//
// 1. Ask MEHO for a challenge (/ui/account/passkeys/register/options).
// 2. Ask the browser to make a passkey: navigator.credentials.create().
//    The person unlocks the device (touch, face or PIN).
// 3. Send the browser's answer and the device name to
//    /ui/account/passkeys/register. MEHO checks it and stores only the
//    public part.
// After a change the list reloads (event "meho-passkeys-changed").
//
// The requests carry the CSRF token and the page tenant, the same as htmx
// requests (csrf-token.js, page-tenant.js). Plain first-party JS, no inline
// script.
(function () {
  "use strict";

  var OPTIONS_PATH = "/ui/account/passkeys/register/options";
  var REGISTER_PATH = "/ui/account/passkeys/register";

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

  // The options as the browser wants them (byte fields as buffers).
  function creationOptions(json) {
    var pkc = window.PublicKeyCredential;
    if (pkc && typeof pkc.parseCreationOptionsFromJSON === "function") {
      return pkc.parseCreationOptionsFromJSON(json);
    }
    var options = Object.assign({}, json);
    options.challenge = fromB64url(json.challenge);
    options.user = Object.assign({}, json.user, { id: fromB64url(json.user.id) });
    options.excludeCredentials = (json.excludeCredentials || []).map(function (c) {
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
        attestationObject: toB64url(response.attestationObject),
        transports: typeof response.getTransports === "function" ? response.getTransports() : [],
      },
      clientExtensionResults: credential.getClientExtensionResults(),
      authenticatorAttachment: credential.authenticatorAttachment || null,
    };
  }

  function headers() {
    var out = { "Content-Type": "application/json" };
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

  function post(path, body) {
    return window
      .fetch(path, {
        method: "POST",
        credentials: "same-origin",
        headers: headers(),
        body: JSON.stringify(body),
      })
      .then(function (response) {
        if (!response.ok) {
          return response.text().then(function (text) {
            var plain = (response.status === 422 || response.status === 503) && text;
            throw new Error(plain ? text : "MEHO did not accept it. Try again.");
          });
        }
        return response.json();
      });
  }

  function addPasskey(label) {
    return post(OPTIONS_PATH, {})
      .then(function (json) {
        return navigator.credentials.create({ publicKey: creationOptions(json) });
      })
      .then(function (credential) {
        if (!credential) {
          throw new Error("The browser made no passkey.");
        }
        return post(REGISTER_PATH, { credential: credentialJson(credential), label: label });
      });
  }

  function start() {
    var button = document.querySelector("[data-passkey-add]");
    if (!button) {
      return;
    }
    var labelInput = document.querySelector("[data-passkey-label]");
    var status = document.querySelector("[data-passkey-status]");
    function say(text) {
      if (status) {
        status.textContent = text;
      }
    }
    if (!window.PublicKeyCredential || !navigator.credentials) {
      say("This browser cannot make passkeys.");
      return;
    }
    button.disabled = false;
    button.addEventListener("click", function () {
      button.disabled = true;
      say("Follow the steps of your browser.");
      addPasskey(labelInput ? labelInput.value : "")
        .then(function (added) {
          say("Passkey " + added.label + " added.");
          if (labelInput) {
            labelInput.value = "";
          }
          document.body.dispatchEvent(new CustomEvent("meho-passkeys-changed"));
        })
        .catch(function (error) {
          // The person closed the browser dialog, or the device said no.
          if (error && error.name === "NotAllowedError") {
            say("No passkey was added.");
          } else if (error && error.name === "InvalidStateError") {
            say("This device has a passkey for you already.");
          } else {
            say(error && error.message ? error.message : "That did not work. Try again.");
          }
        })
        .finally(function () {
          button.disabled = false;
        });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
