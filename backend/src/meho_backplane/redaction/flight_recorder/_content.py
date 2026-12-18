# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Defense-in-depth credential-shape scrub for flight-recorder traces.

Task #3213 (F2). The header allowlist (``headers``) and the per-connector
body-path config (``bodies``) are the *structural* controls; this module
is the shared **shape** net that runs underneath both, reusing the
Tier-1 redaction engine already shipped by Initiative #805
(:func:`meho_backplane.redaction.engine.redact`).

Why a second net beneath the structural controls? The F5 agent-access
override rests on "no secrets in there". The allowlist keeps unknown
headers out and the body-path config scrubs declared paths, but a
credential can still be *shaped* like one the moment a value survives:
a ``Bearer …`` string pasted into a benign ``user-agent`` header, or a
JWT nested at a path the connector author forgot to declare. Running the
credential-shape patterns over every surviving string leaf closes that
gap for every *known* secret shape without widening the structural
surface.

This is exactly the redaction precedent the preview path already relies
on (``operations/_request_preview.py`` runs the connector-boundary
engine over the would-be body); the flight recorder pins a tight,
credential-only policy rather than resolving a tenant policy, because
its job is "no secret shapes", not the broader infra-leak masking the
connector-boundary policy also does.

The policy is a module constant built at import (no I/O -- the engine
and patterns are pure), so the scrub costs one frozen policy for the
process lifetime.
"""

from __future__ import annotations

from typing import Any, Final

from meho_backplane.redaction.engine import redact
from meho_backplane.redaction.policy import RedactionPolicy
from meho_backplane.redaction.secret_assignments import hide_secret_assignment_leaves
from meho_backplane.redaction.secret_fields import scrub_secret_fields
from meho_backplane.redaction.secret_text import hide_secret_text_leaves

__all__ = ["CONTENT_POLICY_ID", "scrub_content"]

#: The flight-recorder credential-shape policy id -- surfaced on the
#: manifest and stable so a reader can attribute a firing to this net.
CONTENT_POLICY_ID: Final[str] = "flight-recorder-credential-shapes"

#: Tight, credential-only Tier-1 policy. Only the *secret*-shaped named
#: patterns are pinned (the same ones as the default policy); the infrastructure
#: shapes (``uuid`` / ``ipv4`` / ``ipv6`` / ``fqdn``) are deliberately
#: excluded -- a hostname or UUID
#: in a trace is not a secret and over-redacting them would gut the
#: trace's debugging value. ``action='redact'`` replaces the whole match
#: with a fixed marker: partial reveal of a credential is itself a leak.
_CONTENT_POLICY: Final[RedactionPolicy] = RedactionPolicy.model_validate(
    {
        "id": CONTENT_POLICY_ID,
        "version": 1,
        "description": (
            "Flight-recorder defense-in-depth: redact credential-shaped "
            "strings in any surviving header value or body leaf (#3213)."
        ),
        "rules": [
            # The same patterns, in the same order, as the default policy of
            # the normal answer (``redaction/policies/default.yaml``), so a
            # trace hides at least what the answer hides. The order matters
            # there for the same reasons; a test keeps the two lists equal.
            {
                "name": "fr-bind-key-secret",
                "pattern": "bind_key_secret",
                "action": "redact",
                "reason": "TSIG / rndc key secret in a BIND config file",
            },
            {
                "name": "fr-pem-private-key-tail",
                "pattern": "pem_private_key_tail",
                "action": "redact",
                "reason": "end of a PEM private key whose BEGIN line is before the text",
            },
            {
                "name": "fr-pem-private-key",
                "pattern": "pem_private_key",
                "action": "redact",
                "reason": "PEM private key block",
            },
            {
                "name": "fr-authorization-header",
                "pattern": "authorization_header",
                "action": "redact",
                "reason": "authorization header value (RFC 7235 secret)",
            },
            {
                "name": "fr-bearer-token",
                "pattern": "bearer_token",
                "action": "redact",
                "reason": "bearer token",
            },
            {
                "name": "fr-jwt",
                "pattern": "jwt",
                "action": "redact",
                "reason": "JSON Web Token",
            },
            # Before api_key: this rule reads a query value to its end, also
            # past an apostrophe. The api_key rule would stop there and take
            # the parameter name, so the tail could not be found afterwards.
            {
                "name": "fr-url-secret",
                "pattern": "url_secret",
                "action": "redact",
                "reason": "user part and signature / credential / token query values of a URL",
            },
            {
                "name": "fr-api-key",
                "pattern": "api_key",
                "action": "redact",
                "reason": "API key / access / refresh / session token / secret id",
            },
            {
                "name": "fr-vendor-token",
                "pattern": "vendor_token",
                "action": "redact",
                "reason": "vendor access token with a clear prefix",
            },
            {
                "name": "fr-command-line-secret",
                "pattern": "command_line_secret",
                "action": "redact",
                "reason": "password as one plain word on a command line",
            },
            {
                "name": "fr-kubeconfig",
                "pattern": "kubeconfig",
                "action": "redact",
                "reason": "embedded kubeconfig credential",
            },
            {
                "name": "fr-password-hash",
                "pattern": "password_hash",
                "action": "redact",
                "reason": "crypt(3) password hash, as in /etc/shadow",
            },
            {
                "name": "fr-ceph-key",
                "pattern": "ceph_key",
                "action": "redact",
                "reason": "Ceph key, as in a keyring file or ceph auth output",
            },
        ],
    },
)


def scrub_content(payload: Any, *, op: str | None = None) -> tuple[Any, bool]:
    """Redact credential-shaped strings anywhere in *payload*.

    Returns ``(redacted, fired)`` where *fired* is ``True`` when at
    least one credential shape matched. The engine walks nested
    dict / list / str structures and rewrites only string leaves, so a
    caller can hand it a bare string (a header value), a parsed JSON
    object, or a list and get the same-shaped result back.

    Before the shape patterns run, the value of each secret-named field is
    replaced (:func:`~meho_backplane.redaction.secret_fields.scrub_secret_fields`,
    #5031): a ``{"password": "..."}`` entry, or the same pair as JSON text in
    a string, has no label the patterns could find. A number under a secret
    name is replaced too, as in the normal answer. Then each string is read
    as a YAML or XML text
    (:func:`~meho_backplane.redaction.secret_text.hide_secret_text_leaves`),
    as the normal answer does: a ``password: ...`` line in a config file sent
    as one string has no JSON quotes the step before could find. Then each
    string is read for ``key = value`` lines
    (:func:`~meho_backplane.redaction.secret_assignments.hide_secret_assignments`):
    a ``password = ...`` line of an INI file is none of those forms.
    *fired* is ``True`` for these steps too.

    *op* is the op id of the call, when known: an operation that says
    where the time of its log entries is
    (:mod:`meho_backplane.redaction.entry_time`) has its entries read
    oldest first by the private key rules, as in the normal answer.

    Never raises for input shape: non-str / non-container leaves pass
    through untouched (the engine's documented contract).
    """
    fields_scrubbed = hide_secret_assignment_leaves(
        hide_secret_text_leaves(scrub_secret_fields(payload, hide_numbers=True))
    )
    result = redact(fields_scrubbed, _CONTENT_POLICY, op=op)
    return result.redacted, bool(result.manifest) or fields_scrubbed != payload
