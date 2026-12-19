# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Governed write verbs for :class:`LinuxSshConnector` (T2 write surface).

The day-2 configuration and remediation tier for the generic ``linux-ssh``
connector (Initiative branch (b) of the guest-ops fork). Five state-changing
verbs turn the remediation moves an operator performs today over unaudited
bare SSH -- writing a missing config file, controlling a dead service,
re-running an aborted first-boot script, correcting a kernel parameter,
reloading the firewall -- into governed, previewable, audited operations.

Tier table:

* ``linux.file.write`` -- ``dangerous`` + approval (group ``file``). Atomic
  backup (or a kept copy of the old file for the time of the check) -> write
  (``umask 077`` temp + rename, keeping an existing file's mode and owner)
  -> optional
  ``validate_command`` -> rollback-on-fail of a path-confined, allow-listed
  config file. Its ``content`` may carry secrets, so it is pinned
  ``credential_write`` in the broadcast clamp and previews only at park time
  via its bespoke builder (never the content).
* ``linux.service.control`` -- ``dangerous``, approval (group ``service``).
  One op with an ``action`` enum for a named unit. It declares
  ``cannot_be_undone``: stopping the SSH service cuts MEHO's own way into the
  host.
* ``linux.script.run`` -- ``dangerous`` + approval (group ``exec``). The
  intentional arbitrary-code surface: upload an operator-declared script to a
  ``umask 077`` temp path and execute it (optionally under sudo), capturing
  stdout / stderr / exit. Its ``arguments`` / ``env`` may carry secrets, so it
  is pinned ``credential_write`` and previews only at park time via its
  bespoke builder: the approver reads the script body and its SHA-256
  (:mod:`~meho_backplane.connectors.linux.script_preview`) and each ``env``
  name with its value, never the argument values. A credential
  the script needs is instead passed by reference via ``secret_env``
  (``ENV_NAME -> "<vault-path>#<field>"``), resolved from Vault server-side at
  execution time (the same ``_resolve_secret`` seam the sudo password uses) and
  injected as an env var -- only the mapping, never the value, is persisted on
  the approval row / audit params.
* ``linux.sysctl.write`` -- ``dangerous`` + approval (group ``system``). Set a
  kernel parameter (runtime ``sysctl -w`` + a persistent drop-in). Non-secret,
  so it previews via ``preview_operation`` on the generic params-echo default.
* ``linux.firewall.load`` -- ``dangerous`` + approval (group ``firewall``).
  Apply / replace an ``nft`` (or iptables) ruleset, validated
  (``nft -c -f``) before it is applied. Non-secret, so it previews via
  ``preview_operation`` on the generic params-echo default -- the reviewer
  sees the ruleset, which is the point.

**No op is registered ``destructive``**, so the destructive-tier blast-radius
builder gate does not apply here.

**No approval logic lives in any handler.** The dispatcher parks a
``dangerous`` + ``requires_approval`` op and the handler body runs only on the
``_approved=True`` resume path (the estate write mold). Approval is a
human-only decision; there is no MCP decision path.

**Root elevation** copies the proven byte-identical sudo primitive
(:mod:`meho_backplane.connectors.linux._sudo`): the sudo password is streamed
on stdin, never in the remote ``argv`` / history / a log event. Every
operator-supplied value is ``shlex.quote``-wrapped or base64-carried into a
fixed command shape, and every operator-named path is confined under the
write-root allow-list *before* any SSH command is constructed.
"""

from __future__ import annotations

import asyncio
import base64
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

from meho_backplane.auth.vault import VaultClientError
from meho_backplane.connectors._shared.vault_creds import (
    CredentialsReadError,
    TargetSecretForbiddenError,
    TargetSecretNotFoundError,
    check_param_secret_ref,
    strip_credential_value,
)
from meho_backplane.connectors.base import ConnectorOwnMessage
from meho_backplane.connectors.linux._sudo import run_remote_bash_with_sudo
from meho_backplane.connectors.linux.ops import (
    SSH_TRANSPORT_NOTE,
    LinuxOp,
    ensure_path_under_root,
)
from meho_backplane.connectors.linux.ops_host import (
    SYSCTL_KEY_PATTERN,
    UNIT_NAME_PATTERN,
    validate_sysctl_key,
    validate_unit_name,
)
from meho_backplane.connectors.linux.script_preview import (
    ARGUMENTS_MAX_BYTES,
    SCRIPT_MAX_BYTES,
    argument_preview_fields,
    arguments_have_secret_shape,
    content_preview_fields,
    has_secret_shape,
    script_matches_expected,
    script_preview_fields,
    script_too_large_message,
)
from meho_backplane.operations.effect_sentence import register_effect_sentence
from meho_backplane.redaction.command_line import is_secret_shaped_name

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.linux.connector import LinuxSshConnector, Target
    from meho_backplane.operations._preview import PreviewContext

__all__ = [
    "ENV_NOTE",
    "FIREWALL_BACKENDS",
    "LINUX_WRITE_ROOTS",
    "SERVICE_ACTIONS",
    "WRITE_OPS",
    "LinuxWriteError",
    "LinuxWriteSafetyError",
    "build_file_write_script",
    "build_firewall_load_script",
    "build_script_run_wrapper",
    "build_service_control_script",
    "build_sysctl_write_script",
    "confine_write_path",
    "linux_file_write",
    "linux_firewall_load",
    "linux_script_run",
    "linux_service_control",
    "linux_sysctl_write",
    "register_linux_write_previews",
]


# ===========================================================================
# Errors + shared machinery
# ===========================================================================


class LinuxWriteError(ValueError):
    """A write op could not resolve a precondition (e.g. no sudo credential).

    A :class:`ValueError` subclass so the dispatcher's handler-exception catch
    maps it to a ``connector_error`` result rather than an unhandled crash.
    """


class LinuxWriteOwnMessageError(ConnectorOwnMessage, LinuxWriteError):
    """A :class:`LinuxWriteError` whose message is a fixed sentence of MEHO.

    The message holds no host output and no secret, so an operation that sends
    a secret still shows it (:class:`ConnectorOwnMessage`). ``remediation`` is
    the next step for the caller, also a fixed sentence of MEHO: the answer
    carries it as the ``remediation`` of the error.
    """

    def __init__(self, message: str, *, remediation: str | None = None) -> None:
        super().__init__(message)
        self.remediation = remediation


class LinuxWriteSafetyError(ValueError):
    """An operator-supplied write value failed a fail-closed safety re-check.

    Raised *before* any SSH command is constructed, so a rejected value never
    reaches the host. A :class:`ValueError` subclass (same dispatcher mapping
    as :class:`LinuxWriteError`).
    """


#: The narrow allow-list of absolute POSIX roots ``linux.file.write`` confines
#: its target path under -- the config / runtime-state trees a day-2
#: remediation writes. Separate from the *read* roots
#: (:data:`~meho_backplane.connectors.linux.ops.LINUX_READ_ROOTS`): the read
#: floor reads ``/var/log`` and a few named ``/proc`` / ``/sys`` files, but
#: writing there is a footgun (``/proc`` / ``/sys`` are the sysctl op's job;
#: ``/var/log`` is not a config surface), so those are excluded here. Confinement is lexical (the
#: bind9 mold): a resolved path must descend one of these roots. The script of
#: ``linux.file.write`` also checks the real folder of the file on the host
#: against these roots (:func:`_file_write_real_folder_lines`).
LINUX_WRITE_ROOTS: tuple[str, ...] = (
    "/etc",
    "/var/lib",
    "/run",
    "/opt",
    "/srv",
    "/usr/local",
)

#: The systemd actions ``linux.service.control`` accepts. No ``mask`` and no
#: ``kill``. A stop of the SSH service cannot be undone by MEHO (see the op's
#: attributes).
SERVICE_ACTIONS: tuple[str, ...] = (
    "start",
    "stop",
    "restart",
    "reload",
    "enable",
    "disable",
)

#: The firewall backends ``linux.firewall.load`` can drive.
FIREWALL_BACKENDS: tuple[str, ...] = ("nft", "iptables")

#: The default interpreter for ``linux.script.run`` when none is declared.
_DEFAULT_INTERPRETER: str = "/bin/bash"

#: The remote command of ``linux.script.run`` without sudo. The command MEHO
#: sends over SSH is this fixed text and holds no value. The wrapper goes on
#: stdin: it holds the script, every ``env`` and ``secret_env`` value, and
#: the ``arguments``, which the interpreter gets as its own arguments.
_SCRIPT_RUN_REMOTE_CMD: str = "bash -s"

#: Start of the name under which ``linux.file.write`` keeps the old file while
#: ``validate_command`` runs. ``mktemp`` adds a random end, so each write has a
#: name of its own in the folder of the file.
_KEEP_PREFIX: str = ".meho-keep."

#: The lock file of ``linux.file.write`` on the target host: one lock per
#: host. The write script runs as root and opens this file for writing, with
#: mode 0600. It is outside every write root (:data:`LINUX_WRITE_ROOTS`), so
#: no ``linux.file.write`` can name it.
_FILE_WRITE_LOCK_FILE: str = "/root/.meho-file-write.lock"

#: Seconds ``linux.file.write`` waits for the lock of the host before it
#: refuses the write.
_FILE_WRITE_LOCK_WAIT_S: int = 5

#: Suffix of the sibling backup ``linux.file.write`` writes before replacing an
#: existing file, so the park-time preview can echo a deterministic path and
#: the rollback-on-validate-failure restores from a known location.
_BACKUP_SUFFIX: str = ".meho.bak"

#: Persistent-drop-in directory + filename prefix for ``linux.sysctl.write``.
_SYSCTL_DROPIN_DIR: str = "/etc/sysctl.d"
_SYSCTL_DROPIN_PREFIX: str = "60-meho-"

#: sysctl value charset: digits / letters / dot / dash / slash / comma / colon
#: / space (space-separated scalar lists like ``4096 87380 6291456`` are
#: legitimate kernel values). Admits no shell metacharacter; the value is
#: ``shlex.quote``d regardless.
_SYSCTL_VALUE_CHARSET: frozenset[str] = frozenset(
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ._-/:, "
)

#: env-var NAME charset for ``linux.script.run`` (POSIX name rules). Values are
#: unconstrained (base64-carried); only the names are validated.
_ENV_NAME_CHARSET: frozenset[str] = frozenset(
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_"
)

#: The same POSIX name rule as a JSON Schema ``pattern``: the charset above, not
#: starting with a digit. ``linux.script.run``'s ``secret_env`` schema uses it in
#: ``propertyNames``, so the dispatcher refuses a bad name before the call waits
#: for approval. :func:`_validate_secret_env` still checks every name at run time.
#: It ends with ``(?![\s\S])``, not ``$``: Python's ``$`` also matches before a
#: final newline, so ``"NAME\n"`` would pass. The lookahead works in Python and
#: in ECMA-262 regex.
_ENV_NAME_PATTERN: str = r"^[A-Za-z_][A-Za-z0-9_]*(?![\s\S])"

#: Upper bound on the number of ``secret_env`` entries one ``script.run`` may
#: declare -- a bounded fan-out of per-call Vault reads, not an open-ended loop.
_MAX_SECRET_ENV: int = 32

#: The line the ``linux.script.run`` approval card shows next to the ``env``
#: values.
ENV_NOTE: Final[str] = "The approver sees every env value. Put secrets in secret_env, not in env."

#: env-var names that ``env`` and ``secret_env`` must NOT bind. The approver
#: never sees a ``secret_env`` value (it is read from Vault only at run time),
#: so such a value must not change which code runs. ``env`` values are on the
#: approval card, and ``env`` keeps the same list as a second guard. Three
#: groups:
#:
#: * the ``script.run`` wrapper's own shell variables
#:   (:func:`build_script_run_wrapper` sets ``tmp`` and, when arguments are
#:   present, ``args``; the sudo primitive uses ``f``);
#: * names that control how a shell or an interpreter starts, how the wrapper
#:   splits words, where commands are found, or which libraries are loaded;
#: * bash variables whose assigned value bash evaluates as arithmetic. An
#:   arithmetic value can run a command substitution, so the wrapper's own
#:   ``export`` line would run it.
#:
#: Names that start with one of :data:`_RESERVED_ENV_PREFIXES` are refused too.
#: A script that needs one of these can set it in its own body, where the
#: approver reads it.
_RESERVED_ENV_NAMES: frozenset[str] = frozenset(
    {
        # The wrapper's own variables.
        "tmp",
        "args",
        "f",
        # Shell start and word splitting.
        "ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "IFS",
        "GLOBIGNORE",
        "CDPATH",
        "PROMPT_COMMAND",
        "ZDOTDIR",
        "HOME",
        # Bash evaluates a value assigned to these as arithmetic.
        "HISTCMD",
        "OPTIND",
        "RANDOM",
        "SRANDOM",
        # Where commands and libraries are found.
        "PATH",
        "GCONV_PATH",
        # Interpreter start options.
        "JAVA_TOOL_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "_JAVA_OPTIONS",
    }
)

#: Name prefixes that ``env`` and ``secret_env`` must NOT bind: bash
#: (``BASH_ENV``, ``BASH_XTRACEFD``, ...), the dynamic loader (``LD_PRELOAD``,
#: ``LD_LIBRARY_PATH``, ...) and the start options of common interpreters
#: (``PYTHONPATH``, ``PYTHONSTARTUP``, ``PERL5OPT``, ``RUBYOPT``,
#: ``NODE_OPTIONS``, ...).
_RESERVED_ENV_PREFIXES: tuple[str, ...] = ("BASH_", "LD_", "NODE_", "PERL", "PYTHON", "RUBY")

#: The reserved names and prefixes as one JSON Schema. The ``env`` and
#: ``secret_env`` schemas put it under ``propertyNames`` -> ``not``, so the
#: dispatcher refuses a reserved name before the call waits for approval.
_RESERVED_ENV_NAME_SCHEMA: dict[str, Any] = {
    "anyOf": [
        {"enum": sorted(_RESERVED_ENV_NAMES)},
        {"pattern": "^(?:" + "|".join(_RESERVED_ENV_PREFIXES) + ")"},
    ]
}

#: The ``propertyNames`` schema of ``env`` and ``secret_env``: a POSIX name
#: that is not reserved.
_ENV_PROPERTY_NAMES_SCHEMA: dict[str, Any] = {
    "pattern": _ENV_NAME_PATTERN,
    "not": _RESERVED_ENV_NAME_SCHEMA,
    "description": (
        "ENV_NAME: letters, digits and '_'; must not start with a digit. "
        "Refused names: " + ", ".join(sorted(_RESERVED_ENV_NAMES)) + ", and every "
        "name that starts with " + ", ".join(_RESERVED_ENV_PREFIXES) + "."
    ),
}

#: Hard cap + default for ``linux.script.run``'s wall-clock timeout.
_DEFAULT_TIMEOUT_S: int = 120
_MAX_TIMEOUT_S: int = 3600

#: Truncation bound for a captured stderr string returned inline.
_STDERR_CAP: int = 4096

# Output markers each fixed command prints so the handler can attribute the
# result honestly (present / absent / rolled-back) without parsing free text.
_FILE_WRITE_OK = "===MEHO_WRITE_OK==="
_FILE_WRITE_VALIDATE_FAILED = "===MEHO_WRITE_VALIDATE_FAILED==="
_FILE_WRITE_BACKUP_MADE = "===MEHO_WRITE_BACKUP_MADE==="
_FILE_WRITE_BACKUP_FAILED = "===MEHO_WRITE_BACKUP_FAILED==="
_FILE_WRITE_BACKUP_IS_FOLDER = "===MEHO_WRITE_BACKUP_IS_FOLDER==="
_FILE_WRITE_RESTORE_FAILED = "===MEHO_WRITE_RESTORE_FAILED==="
_FILE_WRITE_RESTORE_FAILED_FOLDER = "===MEHO_WRITE_RESTORE_FAILED_FOLDER==="
_FILE_WRITE_RESTORE_FAILED_NOTHING = "===MEHO_WRITE_RESTORE_FAILED_NOTHING==="
_FILE_WRITE_NOT_A_REGULAR_FILE = "===MEHO_WRITE_NOT_A_REGULAR_FILE==="
_FILE_WRITE_KEEP_FAILED = "===MEHO_WRITE_KEEP_FAILED==="
_FILE_WRITE_REMOVE_FAILED = "===MEHO_WRITE_REMOVE_FAILED==="
_FILE_WRITE_REMOVE_FAILED_FOLDER = "===MEHO_WRITE_REMOVE_FAILED_FOLDER==="
_FILE_WRITE_BACKUP_NOT_PLACED = "===MEHO_WRITE_BACKUP_NOT_PLACED==="
_FILE_WRITE_NO_LOCK_TOOL = "===MEHO_WRITE_NO_LOCK_TOOL==="
_FILE_WRITE_NO_LOCK_FILE = "===MEHO_WRITE_NO_LOCK_FILE==="
_FILE_WRITE_BUSY = "===MEHO_WRITE_BUSY==="
_FILE_WRITE_KEEP_NOT_REMOVED = "===MEHO_WRITE_KEEP_NOT_REMOVED==="
_FILE_WRITE_OUTSIDE_ROOTS = "===MEHO_WRITE_OUTSIDE_ROOTS==="
_FILE_WRITE_IS_LOCK_FILE = "===MEHO_WRITE_IS_LOCK_FILE==="
_FILE_WRITE_KEPT_GONE = "===MEHO_WRITE_KEPT_GONE==="
_FILE_WRITE_CONTROL_SIGN = "===MEHO_WRITE_CONTROL_SIGN==="
_SYSCTL_OK = "===MEHO_SYSCTL_OK==="
_FW_OK = "===MEHO_FW_OK==="
_FW_VALIDATE_FAILED = "===MEHO_FW_VALIDATE_FAILED==="


def _target_label(target: Any) -> str:
    """Human-facing target label for a result / preview -- name, else host."""
    name = getattr(target, "name", None)
    if isinstance(name, str) and name.strip():
        return name
    host = getattr(target, "host", None)
    return host if isinstance(host, str) and host.strip() else "unknown"


def confine_write_path(requested: str, roots: tuple[str, ...] = LINUX_WRITE_ROOTS) -> str:
    """Return *requested* confined under the first matching write root, or raise.

    The write-side analogue of
    :func:`~meho_backplane.connectors.linux.ops.confine_read_path`: an
    operator-named path must be absolute and land inside one of
    :data:`LINUX_WRITE_ROOTS`; ``..`` traversal is collapsed and rejected if it
    escapes, control bytes are refused, and a trailing-slash sentinel stops a
    sibling-prefix match. Raises
    :class:`~meho_backplane.connectors.linux.ops.PathConfinementError` before
    any SSH command is constructed.
    """
    from meho_backplane.connectors.linux.ops import PathConfinementError

    if not isinstance(requested, str) or not requested.startswith("/"):
        raise PathConfinementError(
            f"write path {requested!r} must be an absolute POSIX path (starting with '/')"
        )
    for root in roots:
        try:
            return ensure_path_under_root(requested, root)
        except PathConfinementError:
            continue
    raise PathConfinementError(
        f"path {requested!r} is outside every allowed write root {list(roots)!r}"
    )


async def _resolve_sudo_password(
    connector: LinuxSshConnector, target: Any, operator: Operator | None
) -> str:
    """Resolve the sudo password from the target's Vault secret.

    Keys on a dedicated ``sudo_password`` field first, falling back to the SSH
    ``password`` (the estate convention). Raises :class:`LinuxWriteError` when
    neither is set -- a root write cannot legitimately proceed without a sudo
    credential. The value is whitespace-stripped (a trailing-newline artifact
    is the common storage case); the copied sudo primitive additionally rejects
    an *internal* control character before opening the connection.
    """
    secret = await connector._resolve_secret(target, operator)
    password = secret.get("sudo_password") or secret.get("password")
    if not password:
        raise LinuxWriteOwnMessageError(
            "the target's Vault secret carries no sudo_password / password; a "
            "governed root write needs a sudo credential"
        )
    return strip_credential_value(password)


def _stdout(proc: Any) -> str:
    raw = (proc.stdout or "") if hasattr(proc, "stdout") else ""
    return raw if isinstance(raw, str) else ""


def _stderr(proc: Any) -> str:
    raw = (proc.stderr or "") if hasattr(proc, "stderr") else ""
    text = raw if isinstance(raw, str) else ""
    return text[:_STDERR_CAP]


def _b64(text: str) -> str:
    """Return the base64 of *text* (safe to splice into a shell command line)."""
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


# ===========================================================================
# linux.file.write
# ===========================================================================


def _file_write_lock_lines() -> list[str]:
    """Script lines that take the lock, so one write per host runs at a time.

    The lock is a ``flock`` on :data:`_FILE_WRITE_LOCK_FILE`, opened for
    writing on file descriptor 9 of the script's shell. The shell holds it
    until the script ends, also when the caller of the script is gone.
    ``flock -n`` in a loop is used for the wait, because the ``flock`` of
    busybox has no ``-w``. The three refusals come before any change to the
    path of the write.
    """
    return [
        "if ! command -v flock >/dev/null 2>&1; then",
        f'  echo "{_FILE_WRITE_NO_LOCK_TOOL}"; exit 4',
        "fi",
        f"lock={shlex.quote(_FILE_WRITE_LOCK_FILE)}",
        # umask 077 gives a new lock file mode 0600. chmod sets it on one that is there.
        'if ! exec 9>>"$lock" || ! chmod 0600 "$lock"; then',
        f'  echo "{_FILE_WRITE_NO_LOCK_FILE}"; exit 4',
        "fi",
        "waited=0",
        "until flock -n 9; do",
        # Exit 1 means another process holds the lock. Any other exit is a broken lock call.
        '  if [ "$?" != 1 ]; then echo "===MEHO_WRITE_ERR:lock===" >&2; exit 4; fi',
        f'  if [ "$waited" -ge {_FILE_WRITE_LOCK_WAIT_S} ]; then',
        f'    echo "{_FILE_WRITE_BUSY}"; exit 4',
        "  fi",
        "  sleep 1",
        "  waited=$((waited + 1))",
        "done",
    ]


def _file_write_real_folder_lines(write_roots: tuple[str, ...]) -> list[str]:
    """Script lines that find the real folder of the file, one time.

    They run right after the lock is taken. ``cd -P`` enters the folder of the
    path with every link resolved. From then on the script stays in that
    folder and names the file as ``./<name>``, so a link in the path that
    points somewhere else later changes nothing. ``unset path`` makes sure of
    it: with ``set -u``, a later step that reads the path text stops the
    script. The name of a real folder comes from the system (``env pwd -P``),
    not from what the shell remembers. ``real_of`` keeps every byte of that
    name: a ``x`` after the output stops the shell from cutting line ends,
    and only the one line end that ``pwd`` adds is taken off.

    Before anything is changed, the real folder and the real path of each of
    *write_roots* must hold no control sign (a line break, for example). The
    real folder must be inside one of the roots (each root resolved the same
    way, compared with the folder boundary). It must not be the folder of the
    lock file, and the file must not be the lock file.
    """
    q_roots = " ".join(shlex.quote(root) for root in write_roots)
    control = f'case "$got" in *[[:cntrl:]]*) echo "{_FILE_WRITE_CONTROL_SIGN}"; exit 4 ;; esac'
    return [
        'start="$PWD"',
        'name="$(basename -- "$path")"',
        # Sets got to the real path of folder $1, with every byte of it.
        (
            'real_of() { got="$(cd -P -- "$1" 2>/dev/null && env pwd -P 2>/dev/null && echo x)" '
            '|| return 1; got="${got%x}"; got="${got%$\'\\n\'}"; }'
        ),
        'if ! cd -P -- "$(dirname -- "$path")" 2>/dev/null || ! real_of .; then',
        '  echo "===MEHO_WRITE_ERR:folder===" >&2; exit 4',
        "fi",
        control,
        'real="$got"',
        "unset path",
        'file="./$name"',
        f'backup="$file{_BACKUP_SUFFIX}"',
        "inside=0",
        "is_root=0",
        f"for root in {q_roots}; do",
        '  real_of "$root" || continue',
        f"  {control}",
        '  case "$real/" in "$got"/*) inside=1 ;; esac',
        # The path is a write root itself (for example /etc): a folder, not a regular file.
        '  if [ "$file" -ef "$got" ]; then is_root=1; fi',
        "done",
        f'if [ "$is_root" = 1 ]; then echo "{_FILE_WRITE_NOT_A_REGULAR_FILE}"; exit 4; fi',
        f'if [ "$inside" != 1 ]; then echo "{_FILE_WRITE_OUTSIDE_ROOTS}"; exit 4; fi',
        'lock_real=""',
        'if real_of "$(dirname -- "$lock")"; then lock_real="$got"; fi',
        'if [ "$real" = "$lock_real" ] || [ "$file" -ef "$lock" ]; then',
        f'  echo "{_FILE_WRITE_IS_LOCK_FILE}"; exit 4',
        "fi",
    ]


def _file_write_keep_lines(*, with_check: bool) -> list[str]:
    """Script lines that save the old file before the new content is written.

    Without a check: the requested backup, copied to a new name of its own and
    then renamed to the backup name. The rename replaces what has the backup
    name, a link too, so the copy never writes through a link. With a check: a
    copy under a name of its own, which the check lines put back, move to the
    backup name, or remove.
    """
    if not with_check:
        return [
            'if [ "$exists" = 1 ] && [ "$do_backup" = 1 ]; then',
            f'  keep="$(mktemp "./{_KEEP_PREFIX}XXXXXX")" || stop "{_FILE_WRITE_BACKUP_FAILED}" 1',
            '  if ! cp -a -- "$file" "$keep" || ! mv -fT "$keep" "$backup"; then',
            f'    stop "{_FILE_WRITE_BACKUP_FAILED}" 1',
            "  fi",
            '  keep=""',
            f'  echo "{_FILE_WRITE_BACKUP_MADE}"',
            "fi",
        ]
    return [
        'if [ "$exists" = 1 ]; then',
        f'  if [ "$do_backup" = 1 ]; then keep_failed="{_FILE_WRITE_BACKUP_FAILED}"; else keep_failed="{_FILE_WRITE_KEEP_FAILED}"; fi',  # noqa: E501
        f'  keep="$(mktemp "./{_KEEP_PREFIX}XXXXXX")" || stop "$keep_failed" 1',
        '  if ! cp -a -- "$file" "$keep"; then stop "$keep_failed" 1; fi',
        "fi",
    ]


def _file_write_check_lines(validate_command: str) -> list[str]:
    """Script lines that run the check and act on its result.

    The check runs in the folder where the script started, with the real path
    of the file as ``MEHO_FILE``. The rollback and the last step work in the
    real folder. When one of them fails, ``say_kept`` says when the saved copy
    is not there.
    """
    q_vb64 = shlex.quote(_b64(validate_command))
    return [
        'export MEHO_FILE="$real/$name"',
        f'vcmd="$(printf %s {q_vb64} | base64 -d)"',
        f'say_kept() {{ [ -e "$keep" ] || [ -L "$keep" ] || echo "{_FILE_WRITE_KEPT_GONE}"; }}',
        # The validator writes to stderr, so its output never looks like a status line.
        # It does not get the lock (9<&-): a process it leaves running never holds it.
        'if ! (cd -- "$start" 2>/dev/null || cd /; exec bash -c "$vcmd") >&2 9<&-; then',
        '  if [ -n "$keep" ]; then',
        # -T: the old file goes back to its exact name, never into a folder with that name.
        '    if ! mv -fT "$keep" "$file"; then',
        "      say_kept",
        # The status line says what has the name of the file now, as far as these tests tell.
        f'      if [ -d "$file" ]; then echo "{_FILE_WRITE_RESTORE_FAILED_FOLDER}"',
        f'      elif [ -e "$file" ] || [ -L "$file" ]; then echo "{_FILE_WRITE_RESTORE_FAILED}"',
        f'      else echo "{_FILE_WRITE_RESTORE_FAILED_NOTHING}"; fi',
        "      exit 5",
        "    fi",
        '  elif ! rm -f "$file" || [ -e "$file" ] || [ -L "$file" ]; then',
        f'    if [ -d "$file" ]; then echo "{_FILE_WRITE_REMOVE_FAILED_FOLDER}"',
        f'    else echo "{_FILE_WRITE_REMOVE_FAILED}"; fi',
        "    exit 5",
        "  fi",
        f'  echo "{_FILE_WRITE_VALIDATE_FAILED}"',
        "  exit 3",
        "fi",
        'if [ -n "$keep" ]; then',
        '  if [ "$do_backup" = 1 ]; then',
        '    if [ -d "$backup" ] || ! mv -fT "$keep" "$backup"; then',
        f'      say_kept; echo "{_FILE_WRITE_BACKUP_NOT_PLACED}"; exit 6',
        "    fi",
        f'    echo "{_FILE_WRITE_BACKUP_MADE}"',
        '  elif ! rm -f "$keep" || [ -e "$keep" ] || [ -L "$keep" ]; then',
        f'    say_kept; echo "{_FILE_WRITE_KEEP_NOT_REMOVED}"; exit 6',
        "  fi",
        "fi",
    ]


def build_file_write_script(
    confined_path: str,
    content: str,
    *,
    backup: bool,
    validate_command: str | None,
    write_roots: tuple[str, ...] | None = None,
) -> str:
    """Render the root-owned atomic file-write bash script.

    The script first takes the lock of the host (``flock`` on
    :data:`_FILE_WRITE_LOCK_FILE`) and holds it until it ends, so two writes
    to one host never run at the same time. A second write waits for
    :data:`_FILE_WRITE_LOCK_WAIT_S` seconds and is then refused. A host
    without ``flock``, and a lock file that cannot be opened for writing, are
    refused too.

    With the lock, the script finds the real folder of the file one time
    (:func:`_file_write_real_folder_lines`) and stays in it. Every later step
    works on that folder and the file name in it: the new file, the saved
    copy, the rename, the rollback and a removal. A real folder outside
    *write_roots* (default :data:`LINUX_WRITE_ROOTS`) is refused, also when a
    link inside a write root points there. The folder of the lock file and
    the lock file itself are refused too. A refused write changes nothing.
    Only a regular file is written: when the name of the file in the real
    folder is a link of any kind, a folder, a device or a socket, the write
    is refused before any step, so a backup is always a copy of a regular
    file. A file that is not there is written as a new file. Then:
    keep or back up the old file -> atomic write (``umask 077``, base64 ->
    same-dir temp -> rename) -> optional ``validate_command`` ->
    rollback-on-fail. Every move names the exact file (``mv -T``), so a file
    is never moved into a folder that is at its destination.

    Without a ``validate_command``, a requested backup is copied to a new name
    in the real folder and renamed to the backup name before the write, so a
    link at the backup name is replaced, never followed. With one, the old
    file is first copied to a name of its own (``mktemp``,
    :data:`_KEEP_PREFIX`), also when no backup was asked, so two writes to one
    file never share it. After a failed validation that
    copy is moved back over the file. After a passed validation it is moved to
    the backup name, or removed when no backup was asked. A new file is removed
    after a failed validation. The script prints a status line only after the
    step it names has worked: when the old file cannot be kept or backed up it
    stops before the new content is written, when the old content cannot
    be put back it says so, says what has the name of the file now and says
    if the kept copy is still there, and when the kept
    copy cannot be removed it says that the copy stays.

    When the file already exists, the temp file takes its mode and owner before
    the rename, so the write does not change who can read the file. If they
    cannot be copied, the script stops before the rename and the original file
    stays as it was. A new file is created ``0600`` and owned by root. The
    content and the validate command are base64-carried (never spliced raw);
    every path is ``shlex.quote``d. ``set -e`` is deliberately *not* used so a
    non-zero validate exit routes to the rollback branch rather than aborting
    the script before the original is restored. The validate command runs with
    the real path of the written file exported as ``MEHO_FILE`` so a validator
    can reference it.
    The validator's output goes to stderr: the status lines on stdout come only
    from the script itself.
    """
    roots = LINUX_WRITE_ROOTS if write_roots is None else write_roots
    q_b64 = shlex.quote(_b64(content))
    lines = [
        "set -u",
        "umask 077",
        f"path={shlex.quote(confined_path)}",
        f"do_backup={'1' if backup else '0'}",
        'keep=""',
        'tmp=""',
        *_file_write_lock_lines(),
        *_file_write_real_folder_lines(roots),
        # Only a regular file is written: a link of any kind, a folder, a device or a socket
        # at the name is refused before any copy, backup or rename.
        'if [ -L "$file" ] || { [ -e "$file" ] && [ ! -f "$file" ]; }; then',
        f'  echo "{_FILE_WRITE_NOT_A_REGULAR_FILE}"; exit 4',
        "fi",
        "exists=0",
        'if [ -e "$file" ] || [ -L "$file" ]; then exists=1; fi',
        # Stop before the new content is in place: remove what the script made.
        'stop() { [ -z "$tmp" ] || rm -f "$tmp"; [ -z "$keep" ] || rm -f "$keep"; echo "$1" >&"$2"; exit 4; }',  # noqa: E501
        'if [ "$exists" = 1 ] && [ "$do_backup" = 1 ]; then',
        f'  if [ -d "$backup" ]; then stop "{_FILE_WRITE_BACKUP_IS_FOLDER}" 1; fi',
        "fi",
    ]
    lines += _file_write_keep_lines(with_check=validate_command is not None)
    lines += [
        'tmp="$(mktemp "./.meho-write.XXXXXX")" || stop "===MEHO_WRITE_ERR:mktemp===" 2',
        f'if ! printf %s {q_b64} | base64 -d > "$tmp"; then stop "===MEHO_WRITE_ERR:decode===" 2; fi',  # noqa: E501
        'chmod 0600 "$tmp"',
        # Keep the mode and owner of a file that is already there: the rename
        # would otherwise leave it 0600 root:root and lock out a non-root daemon.
        'if [ -f "$file" ]; then',
        (
            '  owner="$(stat -L -c %u:%g "$file")" && mode="$(stat -L -c %a "$file")" && '
            'chown "$owner" "$tmp" && chmod "$mode" "$tmp" || stop "===MEHO_WRITE_ERR:mode===" 2'
        ),
        "fi",
        'if ! mv -fT "$tmp" "$file"; then stop "===MEHO_WRITE_ERR:mv===" 2; fi',
    ]
    if validate_command is not None:
        lines += _file_write_check_lines(validate_command)
    lines.append(f'echo "{_FILE_WRITE_OK}"')
    return "\n".join(lines) + "\n"


#: Fixed sentences of ``linux.file.write``, by the status line the script
#: prints. Each one holds no path of the call and no text from the host.
#: ``{kept}`` says if the saved copy of the old content is still in the
#: folder where the write started (:func:`_file_write_sentence`).
_FILE_WRITE_OWN_MESSAGES: tuple[tuple[str, str], ...] = (
    (
        _FILE_WRITE_OUTSIDE_ROOTS,
        "a link in the path leads to a folder outside the write roots, so nothing was changed",
    ),
    (
        _FILE_WRITE_IS_LOCK_FILE,
        "the path leads to the lock file of linux.file.write or to its folder, so "
        "nothing was changed",
    ),
    (
        _FILE_WRITE_CONTROL_SIGN,
        "the real path of the folder of the file, or of a write root, holds a line break "
        "or another control sign, so nothing was changed",
    ),
    (
        _FILE_WRITE_NOT_A_REGULAR_FILE,
        "the path is a link, a folder or another thing that is not a regular file, so "
        "nothing was changed",
    ),
    (
        _FILE_WRITE_BACKUP_IS_FOLDER,
        "backup failed: the backup place of this file is a folder, so the file was not changed",
    ),
    (
        _FILE_WRITE_BACKUP_FAILED,
        "backup failed: the copy of the file could not be made, so the file was not changed",
    ),
    (
        _FILE_WRITE_KEEP_FAILED,
        "the old content could not be kept for the time of the check, so the file was not changed",
    ),
    (
        _FILE_WRITE_RESTORE_FAILED,
        "validate failed and the old content could not be put back: MEHO has not checked "
        "what the file holds now, and {kept}",
    ),
    (
        _FILE_WRITE_RESTORE_FAILED_FOLDER,
        "validate failed and the old content could not be put back: a folder has the name "
        "of the file now, and {kept}",
    ),
    (
        _FILE_WRITE_RESTORE_FAILED_NOTHING,
        "validate failed and the old content could not be put back: nothing has the name "
        "of the file now, and {kept}",
    ),
    (
        _FILE_WRITE_REMOVE_FAILED,
        "validate failed and the new file could not be removed: MEHO has not checked what "
        "the file holds now",
    ),
    (
        _FILE_WRITE_REMOVE_FAILED_FOLDER,
        "validate failed and the new file could not be removed: a folder has the name of "
        "the file now",
    ),
    (
        _FILE_WRITE_BACKUP_NOT_PLACED,
        "the new content is written and the check passed, but the backup could not be put "
        "in its place: {kept}",
    ),
    (
        _FILE_WRITE_NO_LOCK_TOOL,
        "the host has no flock tool, and a write needs it to keep two writes to one host "
        "apart, so nothing was changed",
    ),
    (
        _FILE_WRITE_NO_LOCK_FILE,
        f"the lock file of linux.file.write on the host ({_FILE_WRITE_LOCK_FILE}) could "
        "not be opened for writing, so nothing was changed",
    ),
    (
        _FILE_WRITE_BUSY,
        "another linux.file.write to this host is running, so nothing was changed",
    ),
    (
        _FILE_WRITE_KEEP_NOT_REMOVED,
        "the new content is in place and the check passed, but a copy of the old content "
        "could not be removed: {kept}",
    ),
)


def _file_write_sentence(template: str, lines: list[str]) -> str:
    """Fill the state of the saved copy into *template*.

    The words are fixed. They name the folder only as the folder where the
    write started (the real folder that the script found at its start), and
    the saved copy only by the start of the name that MEHO gives it, so no
    name read from the host is in the sentence.
    """
    if _FILE_WRITE_KEPT_GONE in lines:
        kept = (
            "the copy of the old content that MEHO saved in the folder where the write "
            "started is gone"
        )
    else:
        kept = (
            f"in the folder where the write started, a file whose name starts with "
            f"{_KEEP_PREFIX} holds the old content"
        )
    return template.format(kept=kept)


#: The next step for the caller, by status line. Each one is a fixed sentence
#: of MEHO, like the messages above.
_FILE_WRITE_REMEDIATIONS: dict[str, str] = {
    _FILE_WRITE_BUSY: "Send the same call again.",
}


def parse_file_write_output(
    confined_path: str,
    stdout: str,
    exit_status: int | None,
    *,
    backup: bool,
    validated: bool,
) -> dict[str, Any]:
    """Parse the ``file.write`` command output into the response dict.

    Returns ``{written, path, backup_path, validated, rolled_back}``. The
    ``===MEHO_WRITE_VALIDATE_FAILED===`` marker (exit 3) means the write was
    rolled back: the old content is back in place, or the new file is removed;
    ``===MEHO_WRITE_OK===`` means the write landed (and validated, when a
    validate command was supplied).
    Each status is a whole stdout line. ``backup_path`` names the backup only
    when the script made one and it is still on the host. A rolled-back write
    made no backup, so it names none. A path that is not a regular file, an old
    file that could not be kept or backed up, old content that could not be put back, a
    new file that could not be removed, a backup that could not be put in its
    place, a kept copy that could not be removed, a host without ``flock``, a
    lock file that could not be opened, a write that found another write
    running, a real folder outside the write roots, a real path with a control
    sign and a path that leads to the lock file raise
    :class:`LinuxWriteOwnMessageError` with a fixed sentence
    (:data:`_FILE_WRITE_OWN_MESSAGES`). It holds no path of the call and no
    name read from the host (:func:`_file_write_sentence`). The error of a write that found another
    write running also says the next step (:data:`_FILE_WRITE_REMEDIATIONS`).
    """
    lines = stdout.splitlines()
    status = set(lines)
    for marker, template in _FILE_WRITE_OWN_MESSAGES:
        if marker in status:
            raise LinuxWriteOwnMessageError(
                _file_write_sentence(template, lines),
                remediation=_FILE_WRITE_REMEDIATIONS.get(marker),
            )
    made_backup = backup and _FILE_WRITE_BACKUP_MADE in status
    backup_path = confined_path + _BACKUP_SUFFIX if made_backup else None
    if _FILE_WRITE_VALIDATE_FAILED in status:
        return {
            "written": False,
            "path": confined_path,
            "backup_path": None,
            "validated": False,
            "rolled_back": True,
        }
    if _FILE_WRITE_OK in status and exit_status in (0, None):
        return {
            "written": True,
            "path": confined_path,
            "backup_path": backup_path,
            "validated": validated,
            "rolled_back": False,
        }
    return {
        "written": False,
        "path": confined_path,
        "backup_path": backup_path,
        "validated": False,
        "rolled_back": False,
        "error": "atomic file write did not complete",
    }


async def linux_file_write(
    connector: LinuxSshConnector,
    target: Target,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``linux.file.write`` (approved-resume path only).

    Confines the operator-named ``path`` under the write-root allow-list
    (traversal rejected before any SSH), then runs one sudo bash script that
    backs up the existing file (unless ``backup=false``), writes the new content
    atomically, optionally runs ``validate_command``, and puts the old content
    back if validation fails. Never echoes the content in the result.
    """
    confined = confine_write_path(params["path"])
    content = params["content"]
    if not isinstance(content, str):
        raise LinuxWriteSafetyError("content must be a string")
    backup = bool(params.get("backup", True))
    validate_command = params.get("validate_command")
    if validate_command is not None and (
        not isinstance(validate_command, str) or not validate_command.strip()
    ):
        raise LinuxWriteSafetyError("validate_command, when set, must be a non-empty string")

    sudo_password = await _resolve_sudo_password(connector, target, operator)
    script = build_file_write_script(
        confined,
        content,
        backup=backup,
        validate_command=validate_command,
        write_roots=LINUX_WRITE_ROOTS,
    )
    proc = await run_remote_bash_with_sudo(
        connector, target, script, operator=operator, sudo_password=sudo_password
    )
    return parse_file_write_output(
        confined,
        _stdout(proc),
        getattr(proc, "exit_status", None),
        backup=backup,
        validated=validate_command is not None,
    )


# ===========================================================================
# linux.service.control
# ===========================================================================


def bound_service_action(raw: Any) -> str:
    """Return the validated service action, or raise :class:`LinuxWriteSafetyError`."""
    if not isinstance(raw, str) or raw not in SERVICE_ACTIONS:
        raise LinuxWriteSafetyError(f"action must be one of {list(SERVICE_ACTIONS)}")
    return raw


def build_service_control_script(action: str, unit: str, *, daemon_reload: bool) -> str:
    """Render the ``systemctl <action> <unit>`` command (optional daemon-reload).

    *action* is a member of :data:`SERVICE_ACTIONS` (validated by the caller);
    *unit* is charset-validated and ``shlex.quote``d.
    """
    q_unit = shlex.quote(unit)
    prefix = "systemctl daemon-reload; " if daemon_reload else ""
    return f"set -e; {prefix}systemctl {action} {q_unit}\n"


async def linux_service_control(
    connector: LinuxSshConnector,
    target: Target,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``linux.service.control`` -- start/stop/restart/... a unit.

    ``dangerous`` tier, with ``requires_approval``.
    Re-validates the action + unit name before any SSH, runs the
    ``systemctl`` verb under sudo, and reports the exit status.
    """
    action = bound_service_action(params["action"])
    unit = validate_unit_name(params["unit"])
    daemon_reload = bool(params.get("daemon_reload", False))

    sudo_password = await _resolve_sudo_password(connector, target, operator)
    script = build_service_control_script(action, unit, daemon_reload=daemon_reload)
    proc = await run_remote_bash_with_sudo(
        connector, target, script, operator=operator, sudo_password=sudo_password
    )
    ok = getattr(proc, "exit_status", None) == 0
    result: dict[str, Any] = {
        "unit": unit,
        "action": action,
        "daemon_reload": daemon_reload,
        "ok": ok,
    }
    if not ok:
        result["error"] = _stderr(proc) or "systemctl returned a non-zero status"
    return result


# ===========================================================================
# linux.script.run
# ===========================================================================


def _validate_abspath(raw: Any, field: str) -> str:
    """Return an absolute, control-char-free path, or raise."""
    if not isinstance(raw, str) or not raw.startswith("/"):
        raise LinuxWriteSafetyError(f"{field} must be an absolute POSIX path")
    if any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise LinuxWriteSafetyError(f"{field} contains a control character")
    return raw


def _is_reserved_env_name(name: str) -> bool:
    """Return whether *name* is a reserved env-var name (exact or by prefix)."""
    return name in _RESERVED_ENV_NAMES or name.startswith(_RESERVED_ENV_PREFIXES)


def _check_env_name(name: Any, field: str) -> str:
    """Return *name* when it is a valid, non-reserved env-var name.

    Raises :class:`LinuxWriteSafetyError` naming *field* (``env`` or
    ``secret_env``) otherwise.
    """
    if not isinstance(name, str) or not name or not set(name) <= _ENV_NAME_CHARSET:
        raise LinuxWriteSafetyError(f"{field} var name {name!r} is not a valid POSIX name")
    if name[0].isdigit():
        raise LinuxWriteSafetyError(f"{field} var name {name!r} must not start with a digit")
    if _is_reserved_env_name(name):
        raise LinuxWriteSafetyError(
            f"{field} var name {name!r} is reserved: it is a wrapper variable or it "
            "controls how the interpreter starts"
        )
    return name


def _validate_env(raw: Any) -> dict[str, str]:
    """Return a validated ``{name: value}`` env map.

    Each name must be a POSIX name and must not be reserved
    (:data:`_RESERVED_ENV_NAMES`, :data:`_RESERVED_ENV_PREFIXES`).
    """
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise LinuxWriteSafetyError("env must be an object of name -> value")
    env: dict[str, str] = {}
    for name, value in raw.items():
        env[_check_env_name(name, "env")] = str(value)
        if "\x00" in env[name]:
            raise LinuxWriteSafetyError(_nul_byte_message(f"env var {name!r}"))
    return env


def _nul_byte_message(what: str) -> str:
    """The refusal for a value with a NUL byte; *what* names the value, never shows it."""
    return f"The value of {what} holds a NUL byte. A value passed to a script cannot hold one."


def _bounded_timeout(raw: Any) -> int:
    """Return the validated wall-clock timeout (default + hard cap)."""
    if raw is None:
        return _DEFAULT_TIMEOUT_S
    value = int(raw)
    if value < 1:
        raise LinuxWriteSafetyError("timeout_seconds must be >= 1")
    return min(value, _MAX_TIMEOUT_S)


@dataclass(frozen=True)
class _VaultRefTarget:
    """Minimal target shape for a one-off ``secret_env`` Vault read.

    :meth:`SshConnector._resolve_secret` reads ``secret_ref`` under the
    operator's identity via ``load_vault_secret_data``; that read needs only
    ``name`` / ``host`` (non-secret log attribution) and ``secret_ref`` (the
    logical KV-v2 path). This stub carries the operator-supplied vault path as
    ``secret_ref`` while borrowing the real target's ``name`` / ``host`` for
    attribution, so a ``secret_env`` read is scoped, logged, and fail-closed
    exactly like the sudo-password read -- one Vault client path, not a fork.
    """

    name: str
    host: str
    secret_ref: str


def _validate_secret_env(raw: Any, *, env_names: set[str]) -> dict[str, tuple[str, str]]:
    """Validate the ``secret_env`` mapping into ``{ENV_NAME: (vault_path, field)}``.

    Each key is a POSIX env-var name (the ``env`` charset, not starting with a
    digit) that must not be reserved (:data:`_RESERVED_ENV_NAMES`,
    :data:`_RESERVED_ENV_PREFIXES`) or a name already declared in ``env`` --
    a name resolved from Vault and a name set literally must be unambiguous.
    Each value is a ``"<vault-path>#<field>"`` reference: exactly one ``#``, a
    non-empty logical KV-v2 path (same convention ``load_vault_secret_data``
    accepts -- relative to the ``secret`` mount, never an API-path-shaped
    ``secret/data/...``), a non-empty field, and no control characters. The
    *reference* is validated here (fail-closed, before any SSH / Vault I/O);
    the *value* is resolved later, at execution time, and never stored. Raises
    :class:`LinuxWriteSafetyError` on any malformed entry, naming the ENV / the
    reference -- never a resolved value (none exists yet).
    """
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise LinuxWriteSafetyError(
            "secret_env must be an object of ENV_NAME -> '<vault-path>#<field>'"
        )
    if len(raw) > _MAX_SECRET_ENV:
        raise LinuxWriteSafetyError(
            f"secret_env declares {len(raw)} entries; the maximum is {_MAX_SECRET_ENV}"
        )
    refs: dict[str, tuple[str, str]] = {}
    for name, ref in raw.items():
        _check_env_name(name, "secret_env")
        if name in env_names:
            raise LinuxWriteSafetyError(
                f"secret_env var name {name!r} is also declared in env; a name must not "
                "appear in both"
            )
        if not isinstance(ref, str) or ref.count("#") != 1:
            raise LinuxWriteSafetyError(
                f"secret_env[{name!r}] must be a single '<vault-path>#<field>' reference"
            )
        if any(ch in ref for ch in ("\x00", "\n", "\r")):
            raise LinuxWriteSafetyError(f"secret_env[{name!r}] contains a control character")
        path, _, field = ref.partition("#")
        path, field = path.strip(), field.strip()
        if not path or not field:
            raise LinuxWriteSafetyError(
                f"secret_env[{name!r}] must give a non-empty vault path and field "
                "('<vault-path>#<field>')"
            )
        refs[name] = (path, field)
    return refs


async def _resolve_secret_env(
    connector: LinuxSshConnector,
    target: Any,
    operator: Operator | None,
    refs: dict[str, tuple[str, str]],
) -> dict[str, str]:
    """Resolve every validated ``secret_env`` reference to its value at run time.

    For each ``ENV_NAME -> (vault_path, field)`` this reads the KV-v2 secret at
    ``vault_path`` through the connector's single Vault seam
    (:meth:`SshConnector._resolve_secret`, the same one the sudo password uses)
    under the dispatching operator's identity, and pulls ``field`` out. Reads
    are de-duplicated per path so several fields of one secret cost a single
    Vault round-trip. A missing field, an unresolvable / forbidden path, or any
    Vault error raises :class:`LinuxWriteError` naming the ENV and the reference
    -- never a value -- so the caller fails closed *before* any remote
    execution. The returned ``{name: value}`` dict is ephemeral: it is merged
    into the wrapper env and never enters ``params`` / audit / the result / a
    log line.
    """
    if not refs:
        return {}
    label = _target_label(target)
    host_raw = getattr(target, "host", None)
    host = host_raw if isinstance(host_raw, str) and host_raw else "unknown"
    resolved: dict[str, str] = {}
    cache: dict[str, dict[str, Any]] = {}
    for name, (path, field) in refs.items():
        secret_data = cache.get(path)
        if secret_data is None:
            stub = _VaultRefTarget(name=label, host=host, secret_ref=path)
            # The path comes from the params: check it before the read. A
            # refused path raises SecretRefScopeError unchanged, so the
            # dispatcher answers vault_credentials_read_error with only the
            # path's first segment.
            check_param_secret_ref(operator, path, param="secret_env")
            try:
                secret_data = await connector._resolve_secret(stub, operator)
            except TargetSecretNotFoundError as exc:
                raise LinuxWriteError(
                    f"secret_env[{name!r}] could not resolve vault reference {path}#{field}: "
                    "Vault has no secret at that path"
                ) from exc
            except TargetSecretForbiddenError as exc:
                raise LinuxWriteError(
                    f"secret_env[{name!r}] could not resolve vault reference {path}#{field}: "
                    "Vault refused to read that path"
                ) from exc
            except (VaultClientError, CredentialsReadError) as exc:
                # The underlying errors name the target / field / secret_ref
                # path, never a credential value; add the ENV for the operator.
                raise LinuxWriteError(
                    f"secret_env[{name!r}] could not resolve vault reference {path}#{field}: {exc}"
                ) from exc
            cache[path] = secret_data
        if not isinstance(secret_data, dict) or field not in secret_data:
            raise LinuxWriteError(
                f"secret_env[{name!r}] vault path {path!r} has no field {field!r}"
            )
        value = strip_credential_value(secret_data[field])
        if "\x00" in value:
            raise LinuxWriteSafetyError(_nul_byte_message(f"secret_env[{name!r}] in Vault"))
        resolved[name] = value
    return resolved


def build_script_run_wrapper(
    interpreter: str,
    script: str,
    *,
    arguments: str | None,
    working_directory: str | None,
    env: dict[str, str],
) -> str:
    """Render the bash wrapper that runs an operator script under an interpreter.

    The operator's script body, its argument string, and every env value are
    base64-carried (never spliced raw); the interpreter and working directory
    are ``shlex.quote``d. The wrapper writes the body to a ``umask 077`` temp
    file, exports the env, changes to the working directory, and executes
    ``<interpreter> <tmp> <arguments>`` as its final command so the interpreter's
    stdout / stderr / exit status become the wrapper's. The temp file is removed
    on exit. Setup faults print a marker to *stderr* (never stdout) and exit 4,
    so a caller can tell a setup failure from a script exit.
    """
    q_interp = shlex.quote(interpreter)
    q_b64 = shlex.quote(_b64(script))
    lines = [
        "set -u",
        "umask 077",
        'tmp="$(mktemp)" || { echo "===MEHO_RUN_ERR:mktemp===" >&2; exit 4; }',
        "trap 'rm -f \"$tmp\"' EXIT",
        f'if ! printf %s {q_b64} | base64 -d > "$tmp"; then echo "===MEHO_RUN_ERR:decode===" >&2; exit 4; fi',  # noqa: E501
        'chmod 0700 "$tmp"',
    ]
    for name, value in env.items():
        # Command substitution drops the line breaks at the end of the value.
        # ``$'\n'`` adds the same number back. No pattern is matched, so the
        # host's locale cannot change the bytes: the script gets the value
        # byte for byte as the approval card shows it.
        q_val = shlex.quote(_b64(value))
        breaks = "\\n" * (len(value) - len(value.rstrip("\n")))
        tail = f"$'{breaks}'" if breaks else ""
        lines.append(f'export {name}="$(printf %s {q_val} | base64 -d)"{tail}')
    if working_directory is not None:
        q_wd = shlex.quote(working_directory)
        lines.append(f'cd {q_wd} || {{ echo "===MEHO_RUN_ERR:chdir===" >&2; exit 4; }}')
    if arguments:
        q_args = shlex.quote(_b64(arguments))
        lines.append(f'args="$(printf %s {q_args} | base64 -d)"')
        # Unquoted expansion is intentional: the operator declares a command
        # line and expects word-splitting. This is the sanctioned
        # arbitrary-code surface, governed by approval.
        lines.append(f'{q_interp} "$tmp" $args')
    else:
        lines.append(f'{q_interp} "$tmp"')
    return "\n".join(lines) + "\n"


async def linux_script_run(
    connector: LinuxSshConnector,
    target: Target,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``linux.script.run`` (approved-resume path only).

    Uploads the operator-declared ``script`` to a ``umask 077`` temp file and
    runs it under ``interpreter`` (default ``/bin/bash``), optionally under
    sudo, with the declared ``arguments`` / ``working_directory`` / ``env`` /
    ``timeout_seconds``. Returns ``{stdout, stderr, exit_code, ...}`` where
    ``stdout`` is a list of lines that spills to a ``result_query`` handle when
    large. The intentional arbitrary-code surface -- a typed verb governed by
    approval, not an interactive shell.

    ``secret_env`` (optional) maps ``ENV_NAME -> "<vault-path>#<field>"``; each
    reference is resolved server-side from Vault at this point -- execution time
    -- under the dispatching operator, and injected as an env var alongside
    ``env``. Only the mapping (never a resolved value) is persisted on the
    approval row / audit params, so a script can receive a credential without a
    bare secret ever landing on the durable park.
    """
    script = params["script"]
    if not isinstance(script, str):
        raise LinuxWriteSafetyError("script must be a string")
    if script_matches_expected(script, params.get("expected_sha256")) is False:
        raise LinuxWriteSafetyError("the script does not match expected_sha256")
    interpreter = _validate_abspath(
        params.get("interpreter") or _DEFAULT_INTERPRETER, "interpreter"
    )
    arguments = params.get("arguments")
    if arguments is not None and not isinstance(arguments, str):
        raise LinuxWriteSafetyError("arguments, when set, must be a string")
    if arguments is not None and "\x00" in arguments:
        raise LinuxWriteSafetyError(_nul_byte_message("arguments"))
    working_directory = params.get("working_directory")
    if working_directory is not None:
        working_directory = _validate_abspath(working_directory, "working_directory")
    env = _validate_env(params.get("env"))
    secret_env_refs = _validate_secret_env(params.get("secret_env"), env_names=set(env))
    timeout = _bounded_timeout(params.get("timeout_seconds"))
    use_sudo = bool(params.get("use_sudo", False))

    # Resolve secret_env at EXECUTION time only. This handler runs on the
    # ``_approved=True`` resume path (or a non-parking dispatch), never at park
    # time, so a resolved value never lands on ``ApprovalRequest.params`` -- the
    # row keeps only the ENV -> path#field mapping. Resolution happens *before*
    # any remote command is built or run, so a bad reference fails closed with
    # no partial execution. The resolved values are merged into the wrapper env
    # exactly like the literal ``env`` (base64-carried, umask-077 temp) and are
    # never persisted. A collision between ``env`` and ``secret_env`` names was
    # already refused in validation, so this merge overwrites nothing.
    resolved_secret_env = await _resolve_secret_env(connector, target, operator, secret_env_refs)
    combined_env = {**env, **resolved_secret_env}

    wrapper = build_script_run_wrapper(
        interpreter,
        script,
        arguments=arguments,
        working_directory=working_directory,
        env=combined_env,
    )

    if use_sudo:
        sudo_password = await _resolve_sudo_password(connector, target, operator)
        proc = await run_remote_bash_with_sudo(
            connector,
            target,
            wrapper,
            operator=operator,
            sudo_password=sudo_password,
            timeout=float(timeout),
        )
    else:
        # The command sent over SSH is fixed and holds no value. The wrapper
        # goes on stdin, the same as the sudo path: the script, the ``env``
        # and ``secret_env`` values, and the ``arguments``, which the
        # interpreter gets as its own arguments.
        proc = await connector._run_command(
            target,
            _SCRIPT_RUN_REMOTE_CMD,
            operator=operator,
            timeout=float(timeout),
            stdin=wrapper,
        )

    stdout_lines = _stdout(proc).splitlines()
    return {
        "stdout": stdout_lines,
        "total": len(stdout_lines),
        "stderr": _stderr(proc),
        "exit_code": getattr(proc, "exit_status", None),
        "interpreter": interpreter,
        "used_sudo": use_sudo,
    }


# ===========================================================================
# linux.sysctl.write
# ===========================================================================


def _validate_sysctl_value(raw: Any) -> str:
    """Return a charset-validated sysctl value, or raise."""
    if not isinstance(raw, str) or not raw:
        raise LinuxWriteSafetyError("value must be a non-empty string")
    if not set(raw) <= _SYSCTL_VALUE_CHARSET:
        raise LinuxWriteSafetyError("value contains a disallowed character")
    return raw


def _sysctl_dropin_path(key: str) -> str:
    """Return the persistent drop-in path for *key* (a deterministic slug)."""
    slug = "".join(ch if (ch.isalnum() or ch in "._-") else "-" for ch in key).strip("-")
    return f"{_SYSCTL_DROPIN_DIR}/{_SYSCTL_DROPIN_PREFIX}{slug or 'param'}.conf"


def build_sysctl_write_script(key: str, value: str, dropin_path: str) -> str:
    """Render the ``sysctl -w`` + persistent-drop-in bash script.

    Applies the parameter at runtime and writes a drop-in so it survives a
    reboot. The ``key=value`` pair is ``shlex.quote``d as one word (both are
    charset-validated by the caller, so quoting is defence in depth); the drop-in
    ``key`` / ``value`` and *dropin_path* are ``shlex.quote``d individually.
    """
    q_pair = shlex.quote(f"{key}={value}")
    q_key = shlex.quote(key)
    q_val = shlex.quote(value)
    q_dropin = shlex.quote(dropin_path)
    return (
        "set -u\n"
        f"if ! sysctl -w {q_pair} >/dev/null; then "
        'echo "===MEHO_SYSCTL_ERR:runtime===" >&2; exit 4; fi\n'
        "umask 022\n"
        f"if ! printf '%s = %s\\n' {q_key} {q_val} > {q_dropin}; then "
        'echo "===MEHO_SYSCTL_ERR:persist===" >&2; exit 4; fi\n'
        f'echo "{_SYSCTL_OK}"\n'
    )


async def linux_sysctl_write(
    connector: LinuxSshConnector,
    target: Target,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``linux.sysctl.write`` (approved-resume path only).

    Sets a kernel parameter at runtime (``sysctl -w``) and writes a persistent
    drop-in under ``/etc/sysctl.d`` so the change survives a reboot. The key and
    value are charset-validated before any SSH.
    """
    key = validate_sysctl_key(params["key"])
    value = _validate_sysctl_value(params["value"])
    dropin = _sysctl_dropin_path(key)

    sudo_password = await _resolve_sudo_password(connector, target, operator)
    script = build_sysctl_write_script(key, value, dropin)
    proc = await run_remote_bash_with_sudo(
        connector, target, script, operator=operator, sudo_password=sudo_password
    )
    applied = _SYSCTL_OK in _stdout(proc) and getattr(proc, "exit_status", None) in (0, None)
    result: dict[str, Any] = {
        "key": key,
        "value": value,
        "applied": applied,
        "dropin_path": dropin,
    }
    if not applied:
        result["error"] = _stderr(proc) or "sysctl write did not complete"
    return result


# ===========================================================================
# linux.firewall.load
# ===========================================================================


def bound_firewall_backend(raw: Any) -> str:
    """Return the validated firewall backend (default ``nft``)."""
    if raw is None:
        return "nft"
    if raw not in FIREWALL_BACKENDS:
        raise LinuxWriteSafetyError(f"backend must be one of {list(FIREWALL_BACKENDS)}")
    return str(raw)


def build_firewall_load_script(ruleset: str, backend: str) -> str:
    """Render the validate-before-apply firewall-load bash script.

    Writes the ruleset to a temp file (base64-carried, never spliced raw),
    **validates it before applying** (``nft -c -f`` / ``iptables-restore
    --test``), and applies it only if validation passes. A validation failure
    prints ``===MEHO_FW_VALIDATE_FAILED===`` and exits 3 without touching the
    live ruleset.
    """
    q_b64 = shlex.quote(_b64(ruleset))
    if backend == "iptables":
        check_cmd = 'iptables-restore --test < "$tmp"'
        apply_cmd = 'iptables-restore < "$tmp"'
    else:
        check_cmd = 'nft -c -f "$tmp"'
        apply_cmd = 'nft -f "$tmp"'
    return (
        "set -u\n"
        'tmp="$(mktemp)" || { echo "===MEHO_FW_ERR:mktemp===" >&2; exit 4; }\n'
        "trap 'rm -f \"$tmp\"' EXIT\n"
        f'if ! printf %s {q_b64} | base64 -d > "$tmp"; then '
        'echo "===MEHO_FW_ERR:decode===" >&2; exit 4; fi\n'
        f'if ! {check_cmd}; then echo "{_FW_VALIDATE_FAILED}" >&2; exit 3; fi\n'
        f'if ! {apply_cmd}; then echo "===MEHO_FW_ERR:apply===" >&2; exit 4; fi\n'
        f'echo "{_FW_OK}"\n'
    )


async def linux_firewall_load(
    connector: LinuxSshConnector,
    target: Target,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``linux.firewall.load`` (approved-resume path only).

    Applies / replaces the host firewall ruleset atomically, **validating it
    before applying** (``nft -c -f`` / ``iptables-restore --test``): a ruleset
    that fails validation never touches the live firewall. Returns
    ``{applied, backend, validated, rolled_back?}``. With
    ``rollback_after_seconds`` it first starts a timer that puts the old rules
    back (:mod:`~meho_backplane.connectors.linux.ops_firewall_rollback`) and
    also returns ``rollback_id`` and ``rollback_due_at``.
    """
    ruleset = params["ruleset"]
    if not isinstance(ruleset, str) or not ruleset.strip():
        raise LinuxWriteSafetyError("ruleset must be a non-empty string")
    backend = bound_firewall_backend(params.get("backend"))
    if params.get("rollback_after_seconds") is not None:
        from meho_backplane.connectors.linux.ops_firewall_rollback import (
            bound_rollback_seconds,
            load_firewall_with_rollback,
        )

        seconds = bound_rollback_seconds(params["rollback_after_seconds"])
        return await load_firewall_with_rollback(
            connector, target, ruleset, backend, seconds, operator
        )

    sudo_password = await _resolve_sudo_password(connector, target, operator)
    script = build_firewall_load_script(ruleset, backend)
    proc = await run_remote_bash_with_sudo(
        connector, target, script, operator=operator, sudo_password=sudo_password
    )
    stdout = _stdout(proc)
    stderr = _stderr(proc)
    if _FW_VALIDATE_FAILED in stderr or _FW_VALIDATE_FAILED in stdout:
        return {
            "applied": False,
            "backend": backend,
            "validated": False,
            "error": "ruleset failed validation; the live firewall was not changed",
        }
    applied = _FW_OK in stdout and getattr(proc, "exit_status", None) in (0, None)
    result: dict[str, Any] = {"applied": applied, "backend": backend, "validated": applied}
    if not applied:
        result["error"] = stderr or "firewall load did not complete"
    return result


# ===========================================================================
# Approval-park preview builders (bespoke; credential-class; never values)
# ===========================================================================


async def _linux_file_write_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Preview builder for ``linux.file.write`` -- the path and the new file body.

    ``linux.file.write`` classifies ``credential_write`` (its ``content`` may
    carry secrets). ``preview_operation`` returns ``preview_unavailable`` for
    it, unless the ``PREVIEW_TYPED_WRITES`` switch is on: then its preview
    shows only this builder's plan and never copies the params. The builder
    also runs *at park time* (a bespoke builder owns its own field
    discipline). The file body is the change the approver decides on, so the
    card shows it with values that look like secrets hidden
    (:func:`~meho_backplane.connectors.linux.script_preview.content_preview_fields`).
    Next to it: the target, the path, the deterministic backup path, and the
    validate command (not a secret). The ``content`` text is for a person
    only: the agent's own preview and every read of the stored request by an
    agent or a token keep its size, page count and hash. Declines (``None``)
    on malformed params.
    """
    path = ctx.params.get("path")
    content = ctx.params.get("content")
    if not isinstance(path, str) or not isinstance(content, str):
        return None
    backup = bool(ctx.params.get("backup", True))
    preview: dict[str, Any] = {
        "target": _target_label(ctx.target),
        "path": path,
        **await asyncio.to_thread(content_preview_fields, content),
        "backup_path": (path + _BACKUP_SUFFIX) if backup else None,
        "validate_command": ctx.params.get("validate_command"),
    }
    if ctx.agent_preview:
        preview.pop("content", None)
    return preview


async def _linux_script_run_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Preview builder for ``linux.script.run`` -- the script and the ``env`` values.

    ``linux.script.run`` classifies ``credential_write`` (its ``arguments`` /
    ``env`` may carry secrets). ``preview_operation`` returns
    ``preview_unavailable`` for it, unless the ``PREVIEW_TYPED_WRITES``
    switch is on: then its preview shows only this builder's plan and never
    copies the params. The builder also runs *at park time*.
    The script body is the change the approver decides on, so the preview
    shows it with its SHA-256 and the optional check against a reviewed copy
    (:func:`~meho_backplane.connectors.linux.script_preview.script_preview_fields`).
    Next to it: the target, the interpreter, the arguments as the words the
    interpreter gets, each quoted for the shell
    (:func:`~meho_backplane.connectors.linux.script_preview.argument_preview_fields`),
    the env-var names, each ``env`` name with its value (``env``, sorted by name,
    each value as the handler exports it) and the line :data:`ENV_NOTE`, the
    ``secret_env`` reference mapping (non-secret ``ENV -> path#field`` Vault
    pointers), the working directory, the sudo intent, and the timeout. An
    ``env`` value can change which code the script runs (``TAR_OPTIONS``,
    ``GIT_SSH_COMMAND``), so the approver reads every one; the params hash
    binds them to the approved run.
    Declines (``None``) on malformed params.
    """
    script = ctx.params.get("script")
    if not isinstance(script, str):
        return None
    interpreter = ctx.params.get("interpreter") or _DEFAULT_INTERPRETER
    preview: dict[str, Any] = {
        "target": _target_label(ctx.target),
        "interpreter": interpreter,
        **await asyncio.to_thread(script_preview_fields, ctx.params),
        "use_sudo": bool(ctx.params.get("use_sudo", False)),
    }
    arguments = ctx.params.get("arguments")
    if isinstance(arguments, str) and arguments:
        preview.update(await asyncio.to_thread(argument_preview_fields, arguments))
    env = ctx.params.get("env")
    if isinstance(env, dict) and env:
        preview["env_var_names"] = sorted(str(name) for name in env)
    if isinstance(env, dict) and env and not ctx.agent_preview:
        # The values are for the person only: the agent's own
        # preview_operation answer keeps the names, as before.
        preview["env"] = {
            str(name): str(value) for name, value in sorted(env.items(), key=lambda kv: str(kv[0]))
        }
        preview["env_note"] = ENV_NOTE
    secret_env = ctx.params.get("secret_env")
    if isinstance(secret_env, dict) and secret_env:
        # The references are non-secret Vault pointers (``path#field``) -- the
        # only thing ``secret_env`` ever persists -- so echoing the full
        # mapping shows the reviewer WHICH credential each env var will receive
        # at run time. No value exists at park time, so nothing here can leak
        # one (the values are resolved only when the approved call executes).
        preview["secret_env"] = {str(name): str(ref) for name, ref in secret_env.items()}
    working_directory = ctx.params.get("working_directory")
    if isinstance(working_directory, str) and working_directory:
        preview["working_directory"] = working_directory
    timeout = ctx.params.get("timeout_seconds")
    if isinstance(timeout, int) and not isinstance(timeout, bool):
        preview["timeout_seconds"] = timeout
    return preview


#: The ``linux.script.run`` card keys only a person reads. Every read of a
#: stored request by an agent or a token gets the ``env`` names only.
_PERSON_ONLY_SCRIPT_RUN_KEYS: Final[frozenset[str]] = frozenset({"env", "env_note"})

#: The ``linux.file.write`` card key only a person reads: the file body.
_PERSON_ONLY_FILE_WRITE_KEYS: Final[frozenset[str]] = frozenset({"content"})

_SEND_IN_SECRET_ENV: Final[str] = (
    "Send it in secret_env, as a Vault path and field, not in env: "
    "the approver sees every env value."
)


def _refuse_nul_byte(params: dict[str, Any]) -> str | None:
    """Refuse ``arguments``, an ``env`` value or a ``secret_env`` reference with a NUL byte.

    A value passed to a script cannot hold a NUL byte: bash would drop it,
    so the script would get other words than the approver read
    (``--pass\\x00word`` runs as ``--password``). A ``secret_env`` value is
    read from Vault only when the approved run starts, so
    :func:`_resolve_secret_env` checks it then.
    """
    arguments = params.get("arguments")
    if isinstance(arguments, str) and "\x00" in arguments:
        return _nul_byte_message("arguments")
    for key in ("env", "secret_env"):
        mapping = params.get(key)
        if not isinstance(mapping, dict):
            continue
        for name, value in mapping.items():
            if isinstance(value, str) and "\x00" in value:
                return _nul_byte_message(f"{key} var {str(name)!r}")
    return None


async def _refuse_before_wait(ctx: PreviewContext) -> str | None:
    """The check of ``linux.script.run`` before the call waits for approval."""
    return (
        _refuse_nul_byte(ctx.params)
        or await _refuse_secret_in_env(ctx)
        or await _refuse_secret_in_arguments(ctx)
    )


async def _refuse_secret_in_arguments(ctx: PreviewContext) -> str | None:
    """Refuse a ``linux.script.run`` call with a secret in ``arguments``, before it waits.

    The approval card shows every argument word, so a secret must not be
    there. The rules are the ones of the script text (a secret flag value,
    a password in a URL, a token with a known shape). The answer never
    repeats the value.
    """
    arguments = ctx.params.get("arguments")
    if isinstance(arguments, str) and await asyncio.to_thread(
        arguments_have_secret_shape, arguments
    ):
        return (
            "The arguments hold a value that looks like a secret. Send it in "
            "secret_env, as a Vault path and field, and read it in the script: "
            "the approver sees every argument."
        )
    return None


async def _refuse_secret_in_env(ctx: PreviewContext) -> str | None:
    """Refuse a ``linux.script.run`` call with a secret in ``env``, before it waits.

    The approval card shows every ``env`` value, so a secret must not be
    there. Refused are a name with a secret word (the command-line rule:
    ``PASSWORD``, ``TOKEN``, ``SECRET``, ``KEY``, ...) and a value with a
    secret shape (the rules of the script text: a password in a URL, a
    JWT, a bearer token, a private key block, a token with a known vendor
    prefix). The answer names the env name, never the value.
    """
    env = ctx.params.get("env")
    if not isinstance(env, dict):
        return None
    for name, value in env.items():
        if is_secret_shaped_name(str(name)):
            return f"env var {str(name)!r} has a secret word in its name. {_SEND_IN_SECRET_ENV}"
        if await asyncio.to_thread(has_secret_shape, str(value)):
            return f"The value of env var {str(name)!r} looks like a secret. {_SEND_IN_SECRET_ENV}"
    return None


def _person_only_keys_shown_to_agents() -> bool:
    return False


def _check_script_size(params: dict[str, Any]) -> dict[str, Any] | None:
    """Params check of ``linux.script.run``: refuse a script or arguments over the size limit.

    A script that is not valid UTF-8 (it holds a lone surrogate) is refused
    too, with a plain sentence, since it has no size in bytes and cannot run.

    Runs before the call can wait for approval. The schema ``maxLength``
    counts characters; this counts UTF-8 bytes, which is what the limit means.
    When ``maxLength`` fails too, this plain sentence replaces its error
    (``params_errors``).
    """
    from meho_backplane.operations._validate import params_problem

    arguments_problem = _check_arguments_size(params.get("arguments"))
    if arguments_problem is not None:
        return arguments_problem
    script = params.get("script")
    if not isinstance(script, str):
        return None
    try:
        size = len(script.encode("utf-8"))
    except UnicodeEncodeError:
        # A lone surrogate (JSON ``"\ud800"``) has no UTF-8 form.
        return params_problem(
            "script",
            "a script that is valid UTF-8 text",
            "The script is not valid UTF-8 text. Send the script as UTF-8 text.",
        )
    if size <= SCRIPT_MAX_BYTES:
        return None
    return params_problem(
        "script",
        f"a script of at most {SCRIPT_MAX_BYTES:,} bytes",
        script_too_large_message(size),
    )


def _check_arguments_size(arguments: Any) -> dict[str, Any] | None:
    """Refuse ``arguments`` that are not valid UTF-8 or over :data:`ARGUMENTS_MAX_BYTES`.

    The approval card shows every argument word, so the arguments must fit
    on one page and have a UTF-8 form.
    """
    if not isinstance(arguments, str):
        return None
    from meho_backplane.operations._validate import params_problem

    try:
        size = len(arguments.encode("utf-8"))
    except UnicodeEncodeError:
        return params_problem(
            "arguments",
            "arguments that are valid UTF-8 text",
            "The arguments are not valid UTF-8 text. Send them as UTF-8 text.",
        )
    if size <= ARGUMENTS_MAX_BYTES:
        return None
    return params_problem(
        "arguments",
        f"arguments of at most {ARGUMENTS_MAX_BYTES:,} bytes",
        f"The arguments are {size:,} bytes. MEHO accepts at most "
        f"{ARGUMENTS_MAX_BYTES:,} bytes, so the approver can read every word. "
        "Put long input in the script or in a file on the host.",
    )


def register_linux_write_previews() -> None:
    """Register the two credential-class bespoke preview builders (import-time).

    ``linux.file.write`` and ``linux.script.run`` are pinned ``credential_write``
    in the broadcast clamp, so the generic params-echo default is suppressed for
    them; these bespoke builders are the sanctioned exception that give the
    approver a redaction-safe park-time preview. Idempotent (registration is an
    import side-effect; a re-import overwrites with the same builder). The two
    non-secret dangerous ops (``sysctl.write`` / ``firewall.load``) register no
    bespoke builder -- they preview via the generic params-echo default.
    """
    from meho_backplane.operations._park_check import register_park_check
    from meho_backplane.operations._preview import (
        register_person_only_preview_keys,
        register_preview_builder,
    )
    from meho_backplane.operations._validate import register_params_check

    register_preview_builder("linux.file.write", _linux_file_write_preview)
    register_preview_builder("linux.script.run", _linux_script_run_preview)
    register_params_check("linux.script.run", _check_script_size)
    register_park_check("linux.script.run", _refuse_before_wait)
    register_person_only_preview_keys(
        "linux.script.run", _person_only_keys_shown_to_agents, _PERSON_ONLY_SCRIPT_RUN_KEYS
    )
    register_person_only_preview_keys(
        "linux.file.write", _person_only_keys_shown_to_agents, _PERSON_ONLY_FILE_WRITE_KEYS
    )


# ===========================================================================
# Op definitions
# ===========================================================================


_FILE_WRITE_OP = LinuxOp(
    op_id="linux.file.write",
    handler_attr="file_write",
    summary="Atomically write an allow-listed config file with backup + optional validate.",
    description=(
        "Writes CONTENT to a single file whose path is confined under the "
        "write-root allow-list (/etc, /var/lib, /run, /opt, /srv, /usr/local); "
        "a path outside every root, or one using traversal, is rejected before "
        "any SSH command runs. A path that is a link, a folder or another thing "
        "that is not a regular file is refused, and nothing changes. One "
        "linux.file.write runs per host at a time: a second one is refused while "
        "one runs, and nothing changes. Flow: back up the existing file (unless "
        "backup=false), write the new content atomically (umask 077, temp + "
        "rename) as root, then -- if validate_command is set -- run it and put "
        "the old content back when it fails, also with backup=false, so a bad "
        "config never stays live. "
        "An existing file keeps its mode and owner (for example 0644 root:root "
        "stays 0644 root:root); a new file is created 0600, owned by root. "
        "Root runs need sudo_password (or password) in the target's Vault secret. "
        "safety_level=dangerous, requires_approval=true: a dispatch parks for a "
        "human before anything changes. Returns {written, path, backup_path, "
        "validated, rolled_back}; backup_path names the backup only when one "
        "was made and is still there, so it is null for a new file and after a "
        "rollback. A backup that cannot be made before the write is an error "
        "and the file is not changed. When the saved copy cannot be put in its "
        "place after a passed check, the new content stays and the call is an "
        "error that says where the old content is. "
        "When validate fails and the old content cannot be put back, the call "
        "is an error that says where the old content is. The content is never "
        "echoed."
    ),
    parameter_schema={
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "minLength": 1,
                "description": (
                    "Absolute path to write, confined under the write-root "
                    "allow-list. Traversal outside a root is rejected."
                ),
            },
            "content": {
                "type": "string",
                "description": "The file body to write. Do NOT embed bare secrets.",
            },
            "validate_command": {
                "type": "string",
                "minLength": 1,
                "description": (
                    "Optional shell command run after the write (with the "
                    "written path exported as $MEHO_FILE); a non-zero exit rolls "
                    "the write back."
                ),
            },
            "backup": {
                "type": "boolean",
                "description": "Back up the existing file before writing (default true).",
            },
        },
        "required": ["path", "content"],
        "additionalProperties": False,
    },
    response_schema={
        "type": "object",
        "properties": {
            "written": {"type": "boolean"},
            "path": {"type": "string"},
            "backup_path": {"type": ["string", "null"]},
            "validated": {"type": ["boolean", "null"]},
            "rolled_back": {"type": "boolean"},
        },
        "required": ["written", "path"],
        "additionalProperties": True,
    },
    group_key="file",
    tags=("write", "config", "linux"),
    safety_level="dangerous",
    requires_approval=True,
    hard_to_undo="overwrites",
    changes_rights=True,
    llm_instructions={
        "when_to_use": (
            "Call to write or repair a config file on a Linux host -- the "
            "missing config the first-boot run never wrote, a corrected "
            "directive -- with a backup and an optional validate/rollback gate. "
            "Approval-gated: it parks for a human. Do NOT put bare secrets in "
            "content (it is stored verbatim for the approval re-dispatch). "
            "An existing file keeps its mode and owner. A new file is created "
            "0600 and owned by root; if a non-root service must read it, "
            "change the mode afterwards. The target's Vault secret needs a "
            "sudo_password (or password) field: a key-only target fails after "
            "approval with 'carries no sudo_password / password'. " + SSH_TRANSPORT_NOTE
        ),
        "parameter_hints": {
            "path": "Absolute path under an allowed write root.",
            "content": "The file body; no bare secrets.",
            "validate_command": "Optional post-write check; failure rolls back.",
            "backup": "Optional; defaults to true.",
        },
        "output_shape": (
            "{written, path, backup_path, validated, rolled_back}. rolled_back "
            "is true when validate failed and the old content is back (a new "
            "file is removed). "
            "backup_path is null when no backup is on the host after the call."
        ),
    },
    effect="change",
    deletes=True,
    cannot_be_undone=True,
    runs_caller_code=True,
    turns_off_safeguard=True,
    interrupts_service=True,
    credential="write",
    caller_address=False,
)


_SERVICE_CONTROL_OP = LinuxOp(
    op_id="linux.service.control",
    handler_attr="service_control",
    summary="Start/stop/restart/reload/enable/disable a systemd unit.",
    description=(
        "Runs one systemd action (start / stop / restart / reload / "
        "enable / disable) for a named unit, optionally preceded by a "
        "daemon-reload. The action is enum-validated and the unit name is "
        "charset-validated + quoted before any SSH. MEHO cannot always undo this change. Returns "
        "{unit, action, daemon_reload, ok}."
    ),
    parameter_schema={
        "type": "object",
        "properties": {
            "action": {
                "type": "string",
                "enum": list(SERVICE_ACTIONS),
                "description": "The systemd action to perform.",
            },
            "unit": {
                "type": "string",
                "minLength": 1,
                "pattern": UNIT_NAME_PATTERN,
                "description": "systemd unit name, e.g. nginx or sshd.service.",
            },
            "daemon_reload": {
                "type": "boolean",
                "description": "Run systemctl daemon-reload first (default false).",
            },
        },
        "required": ["action", "unit"],
        "additionalProperties": False,
    },
    response_schema={
        "type": "object",
        "properties": {
            "unit": {"type": "string"},
            "action": {"type": "string"},
            "daemon_reload": {"type": "boolean"},
            "ok": {"type": "boolean"},
        },
        "required": ["unit", "action", "ok"],
        "additionalProperties": True,
    },
    group_key="service",
    tags=("write", "service", "linux"),
    safety_level="dangerous",
    requires_approval=True,
    llm_instructions={
        "when_to_use": (
            "Call to control a systemd unit -- restart a dead service, enable a "
            "unit the first-boot run left disabled. MEHO cannot always undo this change. "
            + SSH_TRANSPORT_NOTE
        ),
        "parameter_hints": {
            "action": "One of start/stop/restart/reload/enable/disable.",
            "unit": "A single systemd unit name.",
            "daemon_reload": "Optional; run daemon-reload first.",
        },
        "output_shape": "{unit, action, daemon_reload, ok}; ok is the systemctl exit verdict.",
    },
    effect="change",
    deletes=True,
    cannot_be_undone=True,
    runs_caller_code=False,
    turns_off_safeguard=True,
    interrupts_service=True,
    credential="none",
    changes_rights=False,
    caller_address=False,
)


_SCRIPT_RUN_OP = LinuxOp(
    op_id="linux.script.run",
    handler_attr="script_run",
    summary="Upload and run an operator-declared script under an interpreter (optionally sudo).",
    description=(
        "Uploads an operator-declared script to a umask 077 temp path and runs "
        "it under interpreter (default /bin/bash), optionally under sudo, with "
        "an argument string, working directory, env map, and a wall-clock "
        "timeout; the temp file is removed afterwards. A credential the script "
        "needs is passed by reference via secret_env (ENV_NAME -> "
        "'<vault-path>#<field>'), resolved server-side from Vault at run time "
        "and injected as an env var -- the resolved value is never stored on the "
        "approval row, in audit params, or the result. This is the intentional "
        "arbitrary-code surface -- a typed verb governed by approval, NOT an "
        "interactive shell. safety_level=dangerous, requires_approval=true: it "
        "parks for a human. Returns {stdout, stderr, exit_code, ...}; stdout is "
        "a line list that spills to a result handle when large."
    ),
    parameter_schema={
        "type": "object",
        "properties": {
            "interpreter": {
                "type": "string",
                "minLength": 1,
                "description": "Absolute interpreter path (default /bin/bash).",
            },
            "script": {
                "type": "string",
                "maxLength": SCRIPT_MAX_BYTES,
                "description": (
                    "The script body to run, at most 1,048,576 bytes. The "
                    "approver reads it page by page, and its SHA-256. Do NOT "
                    "embed bare secrets."
                ),
            },
            "script_ref": {
                "type": "string",
                "maxLength": 512,
                "description": (
                    "Optional. Where the reviewed copy of the script lives (a "
                    "commit, a pull request, a file path). Shown to the approver."
                ),
            },
            "expected_sha256": {
                "type": "string",
                "pattern": "^[0-9a-fA-F]{64}$",
                "description": (
                    "Optional SHA-256 (hex) of the reviewed script. The approver "
                    "sees whether the script matches it; a script that does not "
                    "match is refused when it would run."
                ),
            },
            "arguments": {
                "type": "string",
                "description": "Optional command-line argument string (word-split).",
            },
            "working_directory": {
                "type": "string",
                "description": "Optional absolute working directory.",
            },
            "env": {
                "type": "object",
                # Checked by the dispatcher before the call waits for approval,
                # so a name that changes how the script starts is refused at once.
                "propertyNames": _ENV_PROPERTY_NAMES_SCHEMA,
                "additionalProperties": {"type": "string"},
                "description": (
                    "Optional env map. Do NOT put bare secrets in values -- use "
                    "secret_env for credentials. Names that the wrapper uses or "
                    "that control how the interpreter starts (for example PATH, "
                    "BASH_ENV, LD_PRELOAD, PYTHONPATH) are refused; set them in "
                    "the script instead."
                ),
            },
            "secret_env": {
                # The caller names the secret MEHO reads, so a call that sets
                # it waits for a person (meho_backplane.operations.secret_ref).
                "x-meho-secret-ref": True,
                "type": "object",
                # Checked by the dispatcher before the call waits for approval,
                # so a bad name or too many entries fail at once (#3554).
                "propertyNames": _ENV_PROPERTY_NAMES_SCHEMA,
                "maxProperties": _MAX_SECRET_ENV,
                "additionalProperties": {"type": "string"},
                "description": (
                    "Optional map of ENV_NAME -> '<vault-path>#<field>'. Each "
                    "value is resolved server-side at execution time from the "
                    "Vault KV-v2 secret at <vault-path> (a logical path under the "
                    "'secret' mount -- same convention as a target's secret_ref, "
                    "NOT an API-path-shaped 'secret/data/...') and injected as the "
                    "environment variable ENV_NAME for the script. The resolved "
                    "secret value is NEVER stored on the approval row, in audit "
                    "params, the result, or a log -- only this ENV_NAME -> "
                    "reference mapping is persisted. Use this instead of putting a "
                    "bare secret in arguments/env. A name must not repeat an env "
                    "name or be a reserved name (the same list as env). "
                    "ENV_NAME uses letters, "
                    "digits and '_' and does not start with a digit; at most 32 "
                    "entries."
                ),
            },
            "timeout_seconds": {
                "type": "integer",
                "minimum": 1,
                "maximum": _MAX_TIMEOUT_S,
                "description": "Wall-clock timeout (default 120).",
            },
            "use_sudo": {
                "type": "boolean",
                "description": "Run the script as root via sudo (default false).",
            },
        },
        "required": ["script"],
        "additionalProperties": False,
    },
    response_schema={
        "type": "object",
        "properties": {
            "stdout": {"type": "array", "items": {"type": "string"}},
            "total": {"type": "integer"},
            "stderr": {"type": "string"},
            "exit_code": {"type": ["integer", "null"]},
            "interpreter": {"type": "string"},
            "used_sudo": {"type": "boolean"},
        },
        "required": ["stdout", "exit_code"],
        "additionalProperties": True,
    },
    group_key="exec",
    tags=("write", "exec", "linux"),
    safety_level="dangerous",
    requires_approval=True,
    hard_to_undo="deletes",
    changes_rights=True,
    llm_instructions={
        "when_to_use": (
            "Call to run an operator-declared remediation script on a Linux host "
            "-- re-run the aborted first-boot script, apply a multi-step fix. "
            "Approval-gated arbitrary code: it parks for a human. NEVER put bare "
            "secrets in arguments/env -- they are stored verbatim for the approval "
            "re-dispatch. When the script needs a credential, pass it via "
            "secret_env (ENV_NAME -> '<vault-path>#<field>'): it is resolved from "
            "Vault server-side at run time and never persisted. " + SSH_TRANSPORT_NOTE
        ),
        "parameter_hints": {
            "script": "The script body; no bare secrets. The approver reads it.",
            "script_ref": "Optional; where the reviewed copy is (commit, PR, path).",
            "expected_sha256": "Optional; SHA-256 hex of the reviewed script.",
            "interpreter": "Absolute path; defaults to /bin/bash.",
            "arguments": "Optional command line; word-split.",
            "env": (
                "Optional; no bare secrets in values. PATH, BASH_*, LD_*, "
                "PYTHON* and similar start-up names are refused."
            ),
            "secret_env": (
                "Optional; ENV_NAME -> '<vault-path>#<field>' resolved from Vault "
                "at run time (never persisted). Use for credentials."
            ),
            "use_sudo": "Optional; run as root.",
        },
        "output_shape": (
            "{stdout, total, stderr, exit_code, interpreter, used_sudo}. stdout "
            "is a line list; large output spills to a result_query handle."
        ),
        # This op is credential-class (its params can carry secrets), so the
        # reducer does not keep scalar siblings by default. exit_code is the
        # success signal and stderr is capped at _STDERR_CAP, so keep them
        # inline when stdout spills (#3549).
        "result_scalars": {"keys": ["exit_code", "stderr", "interpreter", "used_sudo"]},
    },
    effect="change",
    deletes=True,
    cannot_be_undone=True,
    runs_caller_code=True,
    turns_off_safeguard=True,
    interrupts_service=True,
    credential="write",
    caller_address=False,
)


_SYSCTL_WRITE_OP = LinuxOp(
    op_id="linux.sysctl.write",
    handler_attr="sysctl_write",
    summary="Set a kernel parameter at runtime and persist it as a drop-in.",
    description=(
        "Sets a single kernel parameter at runtime (sysctl -w) and writes a "
        "persistent drop-in under /etc/sysctl.d so it survives a reboot. The key "
        "and value are charset-validated + quoted before any SSH. "
        "safety_level=dangerous, requires_approval=true: it parks for a human. "
        "Non-secret, so a human can preview it via preview_operation before "
        "approving. Returns {key, value, applied, dropin_path}."
    ),
    parameter_schema={
        "type": "object",
        "properties": {
            "key": {
                "type": "string",
                "minLength": 1,
                "pattern": SYSCTL_KEY_PATTERN,
                "description": "Kernel parameter, e.g. net.ipv4.ip_forward.",
            },
            "value": {
                "type": "string",
                "minLength": 1,
                "description": "The value to set, e.g. 1.",
            },
        },
        "required": ["key", "value"],
        "additionalProperties": False,
    },
    response_schema={
        "type": "object",
        "properties": {
            "key": {"type": "string"},
            "value": {"type": "string"},
            "applied": {"type": "boolean"},
            "dropin_path": {"type": "string"},
        },
        "required": ["key", "value", "applied"],
        "additionalProperties": True,
    },
    group_key="system",
    tags=("write", "sysctl", "linux"),
    safety_level="dangerous",
    requires_approval=True,
    changes_rights=True,
    llm_instructions={
        "when_to_use": (
            "Call to correct a kernel parameter the first-boot config should "
            "have set -- enable net.ipv4.ip_forward on a router VM, raise a "
            "buffer limit -- both at runtime and persistently. Approval-gated: "
            "it parks for a human. " + SSH_TRANSPORT_NOTE
        ),
        "parameter_hints": {
            "key": "A single sysctl key, dotted or slashed.",
            "value": "The scalar value to set.",
        },
        "output_shape": (
            "{key, value, applied, dropin_path}; dropin_path is the persistent "
            "/etc/sysctl.d file written."
        ),
    },
    effect="change",
    deletes=True,
    cannot_be_undone=True,
    runs_caller_code=True,
    turns_off_safeguard=True,
    interrupts_service=True,
    credential="none",
    caller_address=False,
)


_FIREWALL_LOAD_OP = LinuxOp(
    op_id="linux.firewall.load",
    handler_attr="firewall_load",
    summary="Validate then apply/replace an nft (or iptables) firewall ruleset.",
    description=(
        "Applies / replaces the host firewall ruleset: the ruleset is written to "
        "a temp file and VALIDATED before it is applied (nft -c -f, or "
        "iptables-restore --test), so a ruleset that fails validation never "
        "touches the live firewall. safety_level=dangerous, "
        "requires_approval=true: it parks for a human. Non-secret, so a human "
        "previews the ruleset via preview_operation before approving. Returns "
        "{applied, backend, validated}; with rollback_after_seconds also "
        "{rollback_id, rollback_due_at}."
    ),
    parameter_schema={
        "type": "object",
        "properties": {
            "ruleset": {
                "type": "string",
                "minLength": 1,
                "description": "The full ruleset text to load (nft or iptables-save format).",
            },
            "backend": {
                "type": "string",
                "enum": list(FIREWALL_BACKENDS),
                "description": "Firewall backend (default nft).",
            },
            "rollback_after_seconds": {
                "type": "integer",
                "minimum": 60,
                "maximum": 1800,
                "description": (
                    "Start a timer on the host first. When it ends without "
                    "linux.firewall.confirm, the host loads the old rules again. "
                    "Needs systemd."
                ),
            },
        },
        "required": ["ruleset"],
        "additionalProperties": False,
    },
    response_schema={
        "type": "object",
        "properties": {
            "applied": {"type": "boolean"},
            "backend": {"type": "string"},
            "validated": {"type": "boolean"},
            "rollback_id": {"type": "string"},
            "rollback_due_at": {"type": "string", "format": "date-time"},
        },
        "required": ["applied", "backend", "validated"],
        "additionalProperties": True,
    },
    group_key="firewall",
    tags=("write", "firewall", "linux"),
    safety_level="dangerous",
    requires_approval=True,
    hard_to_undo="overwrites",
    changes_rights=True,
    llm_instructions={
        "when_to_use": (
            "Call to load the default-deny firewall ruleset the first-boot "
            "script was meant to apply, or to replace a broken one -- validated "
            "before it goes live. Approval-gated: it parks for a human, who sees "
            "the full ruleset in the preview. For every change of a remote "
            "host's rules, set rollback_after_seconds: a rule with good syntax "
            "can still cut the SSH path, and the timer then puts the old rules "
            "back. Run your checks over new connections, then call "
            "linux.firewall.confirm before the timer ends. " + SSH_TRANSPORT_NOTE
        ),
        "parameter_hints": {
            "ruleset": "The full ruleset text.",
            "backend": "Optional; nft (default) or iptables.",
            "rollback_after_seconds": (
                "60 to 1800. Leave time for your checks and for a person to approve "
                "linux.firewall.confirm. Only one timed change per host can wait for "
                "its confirm at a time; a second load is refused until then."
            ),
        },
        "output_shape": (
            "{applied, backend, validated}; validated=false with the live "
            "firewall unchanged when the ruleset failed the pre-apply check. "
            "With the timer also rollback_id and rollback_due_at (UTC)."
        ),
    },
    effect="change",
    deletes=True,
    cannot_be_undone=True,
    runs_caller_code=True,
    turns_off_safeguard=True,
    interrupts_service=False,
    credential="none",
    caller_address=False,
)


#: The governed write ops. Composed onto ``LINUX_OPS`` after the read tier in
#: :func:`meho_backplane.connectors.linux.ops._linux_ops`.
WRITE_OPS: tuple[LinuxOp, ...] = (
    _FILE_WRITE_OP,
    _SERVICE_CONTROL_OP,
    _SCRIPT_RUN_OP,
    _SYSCTL_WRITE_OP,
    _FIREWALL_LOAD_OP,
)


register_linux_write_previews()


def _service_control_sentence(params: Mapping[str, Any]) -> str:
    first = "systemctl daemon-reload, then " if params.get("daemon_reload") is True else ""
    unit = shlex.quote(str(params.get("unit")))
    return (
        "MEHO checks the action and the unit name. When a check fails, MEHO refuses the "
        f"call and sends nothing. Otherwise it runs {first}systemctl {params.get('action')} "
        f"{unit} on the host, over SSH with sudo. MEHO cannot undo this change."
    )


register_effect_sentence(
    "linux.service.control",
    _service_control_sentence,
    defaults=lambda _params: {"daemon_reload": False},
)
