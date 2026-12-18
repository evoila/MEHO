# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Results for a failed connector sign-in, with how to store the
credential again.

Part of :mod:`meho_backplane.operations._errors`.
"""

from __future__ import annotations

import re
import shlex
from typing import Any, Final, Literal

import httpx

from meho_backplane.connectors import OperationResult
from meho_backplane.connectors._shared.credential_backend import (
    DEFAULT_CREDENTIAL_BACKEND,
    parse_credential_scheme,
    split_credential_ref,
)
from meho_backplane.connectors._shared.vault_creds import (
    DEFAULT_KV_MOUNT,
)
from meho_backplane.connectors._shared.vcf_auth import (
    AUTH_REASON_MISSING_RIGHT,
    ConnectorAuthError,
)
from meho_backplane.operations._errors.common import UPSTREAM_SAID, _sanitize_free_text
from meho_backplane.operations._errors.upstream_http import (
    _add_attached_upstream_fault,
    _add_upstream_fault,
    _http_upstream_message,
)
from meho_backplane.operations.uncertain_outcome import (
    LOGIN_ENDED_ADVICE,
    UNCERTAIN_OUTCOME,
)
from meho_backplane.settings import get_settings

#: The non-2xx statuses the dispatcher classifies as an auth/session
#: failure rather than the generic ``connector_error`` **for a typed
#: (hand-coded) connector**. ``401`` is the load-bearing, connector-
#: agnostic case. G0.29-T2 (#2067) wires invalidate-and-retry-once on an
#: auth-class status into the generic-ingested dispatch path itself
#: (:func:`~meho_backplane.operations.dispatcher._handle_http_status_error`):
#: a session-stateful connector advertising ``invalidate_session(target)``
#: has its cached token evicted and the op re-dispatched once, so an expired
#: vCenter (401) / vRLI (440) session re-logs-in there. Only when that
#: dispatch-path re-login *also* fails does an auth-class status reach
#: :func:`result_connector_auth_failed` -- meaning the credential is missing
#: / invalid / expired in Vault, or the target's ``auth_model`` is wrong.
#: (Earlier comments here claimed the connectors retried internally on a 401
#: via ``_get_json_with_session_retry``; that helper had no caller on the
#: ingested dispatch path, which is the gap #2067 closes.) ``440`` is
#: vRLI's own session-expiry status (the literal code the operator saw
#: flattened to ``connector_error (440)`` on the #1798 dispatch); the team
#: opted to recognise it here so the appliance status that surfaced the gap
#: maps to the same actionable class. Every other non-2xx (404, 5xx, 429,
#: ...) is deliberately excluded and falls through to ``connector_error``
#: unchanged -- 429 (rate-limit) is a separate deliberate follow-up, not an
#: auth failure.
#:
#: This global is the fallback used for typed connectors, which carry no
#: :class:`~meho_backplane.connectors.profile.ExecutionProfile`. A
#: *profiled* connector instead declares its expiry-status set once on its
#: profile (``ExecutionProfile.expiry_statuses``, default ``{401}``; vRLI
#: ``{401, 440}``) -- the single source #1973 unifies across the session
#: harness and this arm -- and the dispatcher threads that set into
#: :func:`is_auth_failed_status` via ``expiry_statuses``. Typed-connector
#: classification is therefore unchanged.
_AUTH_FAILED_STATUSES: frozenset[int] = frozenset({401, 440})


def is_auth_failed_status(
    status_code: int,
    expiry_statuses: frozenset[int] | None = None,
) -> bool:
    """Whether *status_code* is one the dispatcher treats as an auth failure.

    The single source of truth for the recognised set so the dispatcher's
    narrowing arm and this module agree on which statuses siphon into
    :func:`result_connector_auth_failed`.

    *expiry_statuses* is the profile-declared set for a profiled connector
    (``ExecutionProfile.expiry_statuses``); when supplied it is the
    authoritative set for that dispatch, so the profile's declaration feeds
    this classification arm and the session-retry harness from one source
    (#1973). When ``None`` -- every typed (hand-coded) connector, which has
    no profile -- the module global :data:`_AUTH_FAILED_STATUSES` is used,
    leaving typed-connector classification unchanged.
    """
    recognised = _AUTH_FAILED_STATUSES if expiry_statuses is None else expiry_statuses
    return status_code in recognised


#: The ``--data`` argument the restage hint names for ``meho vault kv put``.
#: It is a file, so the credential never stands on the command line. The CLI
#: reads it in ``loadJSONFlag`` (``cli/internal/cmd/vault/vault.go``); a Go
#: test there reads this constant from this file and checks that the CLI
#: accepts it. Keep the assignment on one line.
RESTAGE_KV_PUT_DATA_ARG: Final = "@<file>"


#: The JSON example of the restage hint: an empty value for each field, which
#: the reader fills in. MEHO's hide step replaces any other value of a field
#: named like ``password`` in the text a reader gets; an empty value stays.
_RESTAGE_JSON_EXAMPLE: Final = '{"username": "", "password": ""}'


#: The characters a stored value may hold to stand in a ready-to-paste
#: command of a hint: letters, digits, ``-``, ``_``, ``.`` and ``/``.
_SHELL_SAFE_RE: Final = re.compile(r"[A-Za-z0-9_./-]+")


def _shell_arg(value: str) -> str | None:
    """Return *value* quoted as one shell argument, or ``None``.

    The one helper for a stored value (a path, a mount, a target name) that
    a hint puts into a command line. ``None`` means the value holds a
    character outside the safe set, or starts with ``-``: the hint then shows
    the value on its own line and gives no ready-to-paste command. Quotes
    alone keep a POSIX shell line safe, but not every shell, and a line break
    inside quotes still splits the line.
    """
    if value.startswith("-") or _SHELL_SAFE_RE.fullmatch(value) is None:
        return None
    return shlex.quote(value)


def _restage_store(secret_ref: str) -> tuple[str, str]:
    """Split *secret_ref* into ``(store kind, store ref)`` as the credential read does.

    An explicit ``<kind>:`` prefix names the store; a ref without one belongs
    to the install's default store (``credential_backend``).
    """
    scheme = parse_credential_scheme(secret_ref)
    default_backend = scheme if scheme is not None else _restage_default_store()
    return split_credential_ref(secret_ref, default_backend=default_backend)


def _own_line(what: str, value: str) -> str:
    """Show a stored *value* that is not safe in a command on its own line."""
    return (
        f" The {what} holds characters a shell reads in its own way, so no "
        f"ready-to-paste command is shown. The {what} is on the next line:\n{value}\n"
    )


def _restage_target_word(target_name: str | None) -> str:
    """The target name as a command word, or the ``<target>`` placeholder."""
    quoted = _shell_arg(target_name) if target_name else None
    return quoted if quoted is not None else "<target>"


def _restage_target_own_line(target_name: str | None) -> tuple[str, str]:
    """``(own line, command word)`` for the target name in a hint command.

    A name outside the safe set is shown on its own line, and the command
    shows the ``<target>`` placeholder in its place.
    """
    word = _restage_target_word(target_name)
    if target_name and word == "<target>":
        return _own_line("target name", target_name), word
    return "", word


def _restage_find_ref(target_name: str | None) -> str:
    """The step that names how to read an unknown ``secret_ref``, and how to set one."""
    own_line, word = _restage_target_own_line(target_name)
    if own_line:
        lookup = "`meho targets describe <target>` with that name shows its secret_ref."
    else:
        lookup = f" `meho targets describe {word}` shows its secret_ref."
    return (
        f"{own_line}{lookup} When it shows none, set one with "
        f"`meho targets update {word} --secret-ref <ref>`."
    )


def _restage_vault_put(path: str | None) -> tuple[str, str]:
    """``(own line, command)`` of the ``meho vault kv put`` step for a Vault *path*.

    *path* ``None`` means the ref is not known: the command shows the
    ``<path>`` placeholder. A path outside the safe set is shown on its own
    line, and the command shows the ``<path>`` placeholder too.
    """
    mount = _shell_arg(DEFAULT_KV_MOUNT) or DEFAULT_KV_MOUNT
    quoted = _shell_arg(path) if path is not None else None
    own_line = _own_line("path", path) if path is not None and quoted is None else ""
    shown = quoted if quoted is not None else "<path>"
    return own_line, f"`meho vault kv put {mount} {shown} --data {RESTAGE_KV_PUT_DATA_ARG}`"


def _restage_vault_steps(put: str, *, path_note: str = "") -> str:
    """The file steps of a Vault restage, around the ``kv put`` command *put*."""
    return (
        f"write the corrected credential as a JSON object (for example "
        f"{_RESTAGE_JSON_EXAMPLE}, with each value filled in) into a file that "
        f"only you can read, store it with {put}{path_note} (the write waits for "
        f"a person's approval), delete the file, then retry."
    )


_RESTAGE_NEVER_ON_LINE: Final = "Never put the password on the command line."


_RESTAGE_GUIDE: Final = (
    "The steps are in docs-site/guides/targets-and-secrets.md (Store the credential through MEHO)."
)


#: A GSM version number. Any other version segment (``latest``, or an alias
#: such as ``stable``) follows the secret, so a new version needs no ref change.
_GSM_VERSION_NUMBER_RE: Final = re.compile(r"[0-9]+")


def _gsm_ref_pins_a_version(store_ref: str) -> bool:
    """Whether a GSM *store_ref* (``<project>/<secret>/versions/<n>``) pins a numbered version.

    Parsed as the GSM credential read does: the ``#<field>`` part is cut at
    the last ``#``, and the path is trimmed.
    """
    body, sep, _field = store_ref.rpartition("#")
    parts = (body if sep else store_ref).strip().split("/")
    return (
        len(parts) == 4
        and parts[2] == "versions"
        and _GSM_VERSION_NUMBER_RE.fullmatch(parts[3]) is not None
    )


def _restage_other_store(kind: str, store_ref: str, target_name: str | None) -> str:
    """The restage step for a ref of a store other than Vault."""
    if kind == "gsm" and _gsm_ref_pins_a_version(store_ref):
        own_line, word = _restage_target_own_line(target_name)
        with_name = " with that name" if own_line else ""
        space = "" if own_line else " "
        return (
            f"{own_line}{space}The secret_ref pins one version of the secret, so MEHO "
            f"reads only that version. Add the corrected credential as a new version "
            f"of that secret, set the target's secret_ref to the new version with "
            f"`meho targets update {word} --secret-ref <ref>`{with_name}, then retry."
        )
    return f" Store the corrected credential in the {kind!r} store at that ref, then retry."


def _restage_unknown_store(target_name: str | None, default_kind: str) -> str:
    """The restage steps when the target's ``secret_ref`` is not known."""
    _, put = _restage_vault_put(None)
    if default_kind == "vault":
        vault_ref = "a `vault:` ref, or a ref with no `<kind>:` prefix on this install"
    else:
        vault_ref = (
            f"a `vault:` ref; on this install a ref with no `<kind>:` prefix "
            f"is in the {default_kind!r} store"
        )
    return (
        f"{_restage_find_ref(target_name)} For a Vault ref ({vault_ref}), restage "
        f"it through MEHO: "
        + _restage_vault_steps(
            put, path_note=", where <path> is the ref without its `vault:` prefix"
        )
        + " For a ref of another store, store the corrected credential in that "
        "store at that ref, then retry."
    )


def _restage_default_store() -> str:
    """The install's default credential store; the settings default when they cannot load."""
    try:
        return get_settings().credential_backend
    except Exception:  # the error path never raises
        return DEFAULT_CREDENTIAL_BACKEND


def _auth_restage_remediation(target_name: str | None, secret_ref: str | None) -> str:
    """The restage-the-stale-credential remediation clause (#2329).

    Names the target and its ``secret_ref`` when known, mirroring the #2091
    ``connector_vault_forbidden`` remediation shape (state the likely cause,
    name the exact thing to fix, give the command). The credential is most
    likely stale because the target's service-account password was rotated
    upstream while the backplane-side copy lagged -- the routine event
    the filing (#2329) documents -- so the fix is to restage the credential,
    not to widen a policy.

    The ref is read as the credential read reads it: trimmed, then split by
    :func:`_restage_store`. A Vault ref gives
    ``meho vault kv put secret <path> --data @<file>``, with the path without
    its ``vault:`` prefix: the JSON object comes from a file that only the
    reader can read, so no credential value stands on the command line. A
    ref of another store gives no Vault command: the hint says to store the
    credential in that store at that ref, or, for a GSM ref that pins one
    version, to add a new version and point the ref at it. Without a ref the
    hint names how to read and set one, and the steps for each store. A
    stored value goes into a command only through :func:`_shell_arg`.
    """
    ref = (secret_ref or "").strip()
    who = f"target {target_name!r}" if target_name else "this target"
    ref_clause = f" (secret_ref {ref!r})" if ref else ""
    lead = (
        f"the credential for {who}{ref_clause} appears stale or wrong -- most "
        f"likely the upstream service-account password was rotated while the"
    )
    tail = f" {_RESTAGE_NEVER_ON_LINE} {_RESTAGE_GUIDE}"
    if not ref:
        steps = _restage_unknown_store(target_name, _restage_default_store())
        return f"{lead} stored copy lagged.{steps}{tail}"
    kind, path = _restage_store(ref)
    if kind != "vault":
        steps = _restage_other_store(kind, path, target_name)
        return (
            f"{lead} copy in the {kind!r} credential store lagged.{steps} {_RESTAGE_NEVER_ON_LINE}"
        )
    own_line, put = _restage_vault_put(path)
    space = "" if own_line else " "
    return (
        f"{lead} backplane-side Vault copy lagged.{own_line}{space}Restage it "
        f"through MEHO: {_restage_vault_steps(put)}{tail}"
    )


def _auth_scheme_remediation(target_name: str | None) -> str:
    """The check-the-auth-scheme remediation clause (#2400).

    Emitted only on the ``after_relogin`` stage: a forced re-login SUCCEEDED
    yet the fresh session was still rejected, so the credential logs in fine
    and restaging it is the wrong fix. The actionable cause is a mismatched
    auth scheme / ``auth_model`` between the connector and the appliance (the
    #2395 vROps class, where stateless Basic was presented to an appliance
    that only accepts an acquired-token session). Names no CLI command --
    the fix is a connector/target-config correction, not a Vault write.
    """
    who = f"target {target_name!r}" if target_name else "this target"
    return (
        f"the credential for {who} logs in fine (the forced re-login "
        f"succeeded) but the fresh session was still rejected, so this is not a "
        f"stale credential -- do NOT restage. Verify the target's auth_model / "
        f"authorization scheme against what the connector and the appliance "
        f"expect."
    )


def _auth_missing_right_remediation(target_name: str | None) -> str:
    """The give-the-account-the-right remediation clause.

    For a sign-in that the system answered with "the account lacks a right":
    the credential works, so restaging it is the wrong fix. Names no command:
    the right is given in the product's own user and role settings.
    """
    who = f"target {target_name!r}" if target_name else "this target"
    return (
        f"In the product's own user and role settings, give the account of "
        f"{who} the right this operation needs. The credential works, so do not "
        f"change the stored credential."
    )


#: A clause that tells the reader to try the call again ("..., then retry.").
_RETRY_CLAUSE_RE: Final = re.compile(
    r",?\s+(?:and\s+)?then\s+(?:retry|try again|call again)\b[^.]*", re.IGNORECASE
)


#: A sentence that tells the reader to try the call again ("Try again.").
_RETRY_SENTENCE_RE: Final = re.compile(
    r"(?<!not )\b(?:retry|try again|call again)\b", re.IGNORECASE
)


_SENTENCE_SPLIT_RE: Final = re.compile(r"(?<=[.!?])\s+")


def _without_retry_advice(text: str) -> str:
    """Return *text* without any advice to send the call again.

    Used for a change whose outcome is unknown: the change may already be
    made, so the only advice is to check the target and make a new request.
    A "then retry" clause is cut, and a sentence that still asks for a
    retry is left out.
    """
    text = _RETRY_CLAUSE_RE.sub("", text)
    sentences = _SENTENCE_SPLIT_RE.split(text)
    return " ".join(s for s in sentences if not _RETRY_SENTENCE_RE.search(s))


#: Shared doc-reference tail every ``connector_auth_failed`` summary ends with.
_AUTH_FAILED_DOC_TAIL = (
    "See docs/architecture/connector-auth.md for the connector auth contract "
    "and docs/codebase/error-message-shape.md for the dispatch error convention."
)


def _auth_failed_summary(
    *,
    stage: Literal["establish", "dispatch", "after_relogin", "call"],
    status_label: str,
    host: str,
    remediation: str,
    relogin: Literal["not_available", "attempted_failed", "reestablished"],
    over_http: bool,
    session_ended: bool = False,
    missing_right: bool = False,
) -> str:
    """Compose the stage-aware operator-facing ``connector_auth_failed`` summary (#2400).

    The text describes what the dispatcher **actually did**, not a
    one-size-fits-all story. Three stages:

    * ``establish`` -- the login POST itself was rejected (a
      :class:`ConnectorAuthError`). ``relogin == "attempted_failed"`` narrows
      it to a re-login POST rejected after a mid-session expiry.
    * ``dispatch`` -- an auth-class status from a connector with **no**
      ``invalidate_session`` hook: no session stage happened, so no re-login
      was attempted. The old "already re-logged-in and retried once" claim
      was false here and is dropped.
    * ``after_relogin`` -- the **only** stage that re-logged in: the forced
      re-establish SUCCEEDED and the fresh session was still rejected, so the
      "already re-logged-in and retried once" sentence lives here alone.
    * ``call`` -- a connector rejected a normal call on a live session with
      an auth/permission fault that a fresh login cannot fix (#3566), so no
      re-login was tried. With *session_ended* (the cause
      ``session_ended_<status>_not_resent``) the summary says first that the
      login session ended and that MEHO did not send the operation again.

    *status_label* is ``HTTP <status>`` when the connector got a real HTTP
    status, else ``cause <cause>``. With ``over_http=False`` (a database
    login, for example) the establish text says that the system refused
    the login, not that an HTTP login was rejected (#6154). With
    *missing_right* the establish text says that the system accepted the
    credential but the account lacks a right, not that it refused the
    credential.
    """
    if stage == "call" and session_ended:
        return (
            f"connector_auth_failed: the login session ended ({status_label}) "
            f"for {host}, and MEHO did not send the operation again. "
            f"{remediation} {_AUTH_FAILED_DOC_TAIL}"
        )
    if stage == "call":
        return (
            f"connector_auth_failed: the upstream rejected this call with an "
            f"auth/permission fault ({status_label}) for {host}. "
            f"{remediation} {_AUTH_FAILED_DOC_TAIL}"
        )
    if stage == "establish":
        if missing_right:
            lead = (
                f"connector_auth_failed: the account lacks a right it needs "
                f"({status_label}) -- the system at {host} accepted the "
                f"credential, but the account may not do this. Give the account "
                f"the missing right."
            )
        elif over_http:
            lead = (
                f"connector_auth_failed: the login itself was rejected "
                f"({status_label}) for {host} -- the credential was refused at "
                f"session establish."
            )
        else:
            lead = (
                f"connector_auth_failed: the system at {host} refused the login "
                f"({status_label}) -- the credential was refused at session "
                f"establish."
            )
        if relogin == "attempted_failed":
            lead = (
                f"{lead} This followed a forced re-login after a mid-session "
                f"auth-class status; the re-login POST was itself rejected."
            )
        return f"{lead} {remediation} {_AUTH_FAILED_DOC_TAIL}"
    if stage == "after_relogin":
        return (
            f"connector_auth_failed: the upstream returned an auth/session "
            f"failure ({status_label}) for {host}. The session was already "
            f"re-logged-in and retried once on a session-expiry status, and the "
            f"fresh session was still rejected. {remediation} "
            f"{_AUTH_FAILED_DOC_TAIL}"
        )
    return (
        f"connector_auth_failed: the upstream returned an auth/session failure "
        f"({status_label}) for {host}. The connector reached the host but "
        f"its per-request credential was rejected; this connector holds no "
        f"re-loginable session (no invalidate_session hook), so no re-login was "
        f"attempted. {remediation} If this persists after restaging, verify the "
        f"target's auth scheme / auth_model against what the appliance expects. "
        f"{_AUTH_FAILED_DOC_TAIL}"
    )


def result_connector_auth_failed(
    op_id: str,
    exc: httpx.HTTPStatusError | ConnectorAuthError,
    target: Any,
    duration_ms: float,
    *,
    relogin: Literal["not_available", "attempted_failed", "reestablished"] = "not_available",
    changes_target: bool = False,
) -> OperationResult:
    """Connector raised an upstream **auth/session failure** on dispatch.

    *changes_target* is ``True`` for an operation that may change the target.
    When the refusal came after the change was sent (any stage but
    ``establish``), the result carries ``execution_outcome: uncertain`` and
    ``retry: False`` with the advice that a person checks the target first.
    A refused login (stage ``establish``) stays a plain failure.

    T5 (#1804) of the G0.26 v0.16.0 dogfood-hardening Initiative (#1800),
    the auth-class sibling of :func:`result_connector_http_403` (#1649)
    and :func:`result_connector_tls_verify_failed` (#1782). A dispatch
    whose backing credential is missing / invalid / expired -- or whose
    target ``auth_model`` is wrong -- surfaces as an
    :exc:`httpx.HTTPStatusError` with an auth-class status
    (:data:`_AUTH_FAILED_STATUSES`: ``401``, plus vRLI's ``440``).

    ``401`` is the load-bearing case and is connector-agnostic. Routing
    it through :func:`result_connector_error` flattened that into an
    opaque ``connector_error: HTTPStatusError`` with the cause buried in
    ``extras["exception_message"]``, which is exactly the diagnosability
    gap that made the #1798 vRLI dispatch (seen as ``connector_error
    (440)``) look like a stub-auth problem.

    #2400 makes the ``cause`` and the summary **stage-aware** so the text
    describes what the dispatcher actually did, keyed on the ``relogin``
    discriminator the dispatcher threads in:

    * ``session_establish_<status>`` (``ConnectorAuthError``) -- the login
      POST itself was rejected; restaging the credential is the right fix.
    * ``dispatch_<status>`` (``relogin="not_available"``) -- an auth-class
      status on a connector with **no** ``invalidate_session`` hook. No
      session stage happened, so no re-login was attempted; the earlier
      blanket "the session was already re-logged-in and retried once" claim
      was false here (the #2067 retry is gated on the hook) and is dropped.
    * ``session_dispatch_<status>_after_relogin``
      (``relogin="reestablished"``) -- the dispatcher forced a re-login that
      SUCCEEDED and the fresh session was still rejected. The credential logs
      in fine, so this is a scheme / ``auth_model`` problem, NOT a stale
      credential -- the remediation says do NOT restage. This is the only
      stage that carries the "already re-logged-in and retried once" sentence.

    The old ambiguous ``session_dispatch_<status>`` (no qualifier) is no
    longer emitted on any path; consumers that matched on ``session_dispatch_``
    now match only the genuinely-had-a-session ``_after_relogin`` case.

    This builder names the **host** (read from ``target.host`` -- the
    operator's own configured value, so not an info-leak per
    ``docs/codebase/error-message-shape.md``, the same reasoning as the
    TLS builder and the ``/ui/auth/login`` 503 naming the operator's env
    vars), the **status**, the likely **cause** (session/credential
    expiry or a misconfigured ``auth_model``), and the **remediation**
    (verify the target's Vault credential and its ``auth_model``). The
    upstream body message (when present) tails the operator-facing
    string. ``target`` is typed :class:`typing.Any` because the
    dispatcher threads the live ORM/duck-typed target through; only
    ``.host`` is read, with a ``getattr`` guard so a target shape without
    it degrades to a bare host label rather than raising inside the
    never-raises error path.

    #2329 makes this builder serve **both** the mid-session recovery path
    (an :exc:`httpx.HTTPStatusError` reaching the dispatcher's
    ``except httpx.HTTPStatusError`` arm after the #2067 re-login retry
    exhausts) **and** the *session-establish* path (a
    :class:`~meho_backplane.connectors._shared.vcf_auth.ConnectorAuthError`
    raised family-wide when a login POST returns 401/403). Both surface the
    same ``connector_auth_failed`` code, so a consumer switches on it
    regardless of *when* auth died -- the convergence the filing asked for.
    The ``extras.cause`` sub-code distinguishes the stages (#2400):
    ``session_establish_<status>`` vs ``dispatch_<status>`` vs
    ``session_dispatch_<status>_after_relogin``.

    ``extras`` carries the machine-usable fields an agent can branch on
    without re-parsing the transport error: ``error_code``, ``cause`` (the
    stage-and-status sub-code), ``http_status`` (the actual auth-class
    status), ``target`` (the target name), ``host``, ``secret_ref`` (the
    Vault ref to restage, when known), ``remediation`` (the restage hint),
    ``raw_message`` (the connector's original establish message, preserved
    for debugging per #2329), and ``upstream_message`` (the upstream body's
    ``message`` when JSON, else capped raw text, ``None`` when empty --
    shared with the 403/422 builders via :func:`_http_upstream_message`).
    Like the other upstream-HTTP builders, it also adds ``upstream_fault``
    (``{type, faultstring}``) when the body is a vim fault, or when the
    exception carries a parsed SOAP fault from the ESXi path (#3567).
    """
    stage: Literal["establish", "dispatch", "after_relogin", "call"]
    if isinstance(exc, ConnectorAuthError):
        # Usually a login POST was rejected -- the establish stage, whichever
        # call site raised it (first establish, or a forced re-login whose
        # POST was itself rejected -- ``relogin == "attempted_failed"``). The
        # ``session_establish_<status>`` cause is unchanged (#2400). A
        # connector that classifies an auth fault on a normal call says so
        # with ``exc.stage`` (``call`` / ``after_relogin``, #3566).
        stage = exc.stage
        status_code = exc.status_code
        cause = exc.cause
        raw_message: str | None = _sanitize_free_text(str(exc))
        target_name = exc.target_name or getattr(target, "name", None)
        host = exc.host or getattr(target, "host", None) or "the target host"
        secret_ref = (
            exc.secret_ref if exc.secret_ref is not None else getattr(target, "secret_ref", None)
        )
        # The underlying transport error (chained via ``raise ... from``)
        # may carry a useful upstream body message; read it opportunistically.
        underlying = exc.__cause__
        upstream_response: httpx.Response | None = (
            underlying.response if isinstance(underlying, httpx.HTTPStatusError) else None
        )
    else:
        upstream_response = exc.response
        status_code = upstream_response.status_code
        raw_message = None
        target_name = getattr(target, "name", None)
        host = getattr(target, "host", None) or "the target host"
        secret_ref = getattr(target, "secret_ref", None)
        # #2400: the HTTPStatusError branch is stage-aware on ``relogin``.
        # ``reestablished`` -- the dispatcher forced a re-login that SUCCEEDED
        # and the fresh session was still rejected (keep the ``session_``
        # prefix + the ``_after_relogin`` qualifier). Anything else means no
        # session stage happened (no ``invalidate_session`` hook), so the
        # cause drops the misleading ``session_`` prefix entirely.
        if relogin == "reestablished":
            stage = "after_relogin"
            cause = f"session_dispatch_{status_code}_after_relogin"
        else:
            stage = "dispatch"
            cause = f"dispatch_{status_code}"
    upstream_message = (
        _http_upstream_message(upstream_response) if upstream_response is not None else None
    )
    missing_right = (
        stage == "establish"
        and isinstance(exc, ConnectorAuthError)
        and exc.reason == AUTH_REASON_MISSING_RIGHT
    )
    if isinstance(exc, ConnectorAuthError) and exc.remediation:
        # The connector named a more specific fix than the stage default
        # (#3865, #3566).
        remediation = exc.remediation
    elif stage == "after_relogin":
        remediation = _auth_scheme_remediation(target_name)
    elif missing_right:
        remediation = _auth_missing_right_remediation(target_name)
    else:
        remediation = _auth_restage_remediation(target_name, secret_ref)
    uncertain = changes_target and stage != "establish"
    if uncertain:
        remediation = _without_retry_advice(remediation)
    # #6154: a connector that does not use HTTP (a database login, for
    # example) still passes a status code; the text then names its own
    # cause instead of an HTTP status it never got.
    over_http = exc.over_http if isinstance(exc, ConnectorAuthError) else True
    summary = _auth_failed_summary(
        stage=stage,
        status_label=f"HTTP {status_code}" if over_http else f"cause {cause}",
        host=host,
        remediation=remediation,
        relogin=relogin,
        over_http=over_http,
        session_ended=cause.startswith("session_ended_"),
        missing_right=missing_right,
    )
    if uncertain:
        summary = _without_retry_advice(summary)
    if upstream_message is not None:
        summary = f"{summary}{UPSTREAM_SAID}{upstream_message}"
    extras: dict[str, Any] = {
        "error_code": "connector_auth_failed",
        "cause": cause,
        "http_status": status_code,
        "target": target_name,
        "host": host,
        "secret_ref": secret_ref,
        "remediation": remediation,
        "raw_message": raw_message,
        "upstream_message": upstream_message,
    }
    if upstream_response is not None:
        _add_upstream_fault(extras, upstream_response)
    _add_attached_upstream_fault(extras, exc)
    if uncertain:
        extras["execution_outcome"] = UNCERTAIN_OUTCOME
        extras["retry"] = False
        if LOGIN_ENDED_ADVICE not in remediation:
            remediation = f"{remediation} {LOGIN_ENDED_ADVICE}"
            extras["remediation"] = remediation
        if LOGIN_ENDED_ADVICE not in summary:
            summary = f"{summary} {LOGIN_ENDED_ADVICE}"
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras=extras,
    )
