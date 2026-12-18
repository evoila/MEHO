# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The fix-it text of a ``connector_auth_failed`` answer.

Pure text helpers for :func:`meho_backplane.operations._errors.result_connector_auth_failed`:

- the restage hint for a stale or wrong credential, per credential store
  (a ``meho vault kv put`` command for a Vault ref, the steps for another
  store, or how to find and set the ref when it is not known);
- the hint for a sign-in that works but whose session is still refused
  (check the auth scheme);
- the hint for an account that lacks a right;
- :func:`_without_retry_advice`, which cuts "then retry" advice for a change
  whose outcome is unknown.

A stored value goes into a command only through :func:`_shell_arg`.
:mod:`meho_backplane.operations._errors` imports every name back, so its
callers do not change.
"""

from __future__ import annotations

import re
import shlex
from typing import Final

from meho_backplane.connectors._shared.credential_backend import (
    DEFAULT_CREDENTIAL_BACKEND,
    parse_credential_scheme,
    split_credential_ref,
)
from meho_backplane.connectors._shared.vault_creds import DEFAULT_KV_MOUNT
from meho_backplane.settings import get_settings

__all__ = [
    "RESTAGE_KV_PUT_DATA_ARG",
    "_auth_missing_right_remediation",
    "_auth_restage_remediation",
    "_auth_scheme_remediation",
    "_shell_arg",
    "_without_retry_advice",
]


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
