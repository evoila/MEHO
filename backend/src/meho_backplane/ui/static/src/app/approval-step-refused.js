// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group
//
// Shows why an approval step was refused.
//
// A click on Approve or Deny, a start of "Approve group in order" and a
// start of the passkey touch are counted for each person. A step over its
// limit answers with the usual HTML (the approval window with one plain
// sentence), status 429 and a ``Retry-After`` header. A passkey touch that
// could not be counted answers the same way with status 503. Both answers
// carry the header ``Meho-Approval-Step-Refused``. htmx 2.0.9 does not swap
// an error answer (``responseHandling`` classifies ``[45]..`` as
// ``{swap: false, error: true}``), so without this module the click would
// show no change at all.
//
// This module listens for ``htmx:beforeSwap`` on <body> and turns the swap
// on for a 429 or 503 HTML answer with that header. Every other answer is
// left as it is.
//
// Loaded with ``defer`` from ``_head_assets.html`` on every console page.
// Plain first-party JS, no inline script, so the console's CSP posture holds.

(function () {
  "use strict";

  var HEADER = "Meho-Approval-Step-Refused";

  // True when the answer is a refused approval step.
  function isRefusal(xhr) {
    if (!xhr || typeof xhr.getResponseHeader !== "function") {
      return false;
    }
    if (xhr.status !== 429 && xhr.status !== 503) {
      return false;
    }
    var contentType = xhr.getResponseHeader("content-type") || "";
    return (
      xhr.getResponseHeader(HEADER) === "1" &&
      contentType.toLowerCase().indexOf("text/html") === 0
    );
  }

  // Turn the swap on for a refusal. Returns true when it did, so a test can
  // check the decision.
  function onBeforeSwap(event) {
    var detail = event && event.detail;
    if (!detail || detail.shouldSwap || !isRefusal(detail.xhr)) {
      return false;
    }
    detail.shouldSwap = true;
    detail.isError = false;
    return true;
  }

  document.body.addEventListener("htmx:beforeSwap", onBeforeSwap);

  // Exposed so a test can drive the handler with a synthetic event.
  window.mehoApprovalStepRefused = { onBeforeSwap: onBeforeSwap };
})();
