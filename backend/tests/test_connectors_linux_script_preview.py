# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The approver of ``linux.script.run`` reads the script.

* The preview carries the script text, its size and its SHA-256.
* Values that look like secrets are hidden in the text, also the shell
  shapes (``PGPASSWORD=...``, ``sshpass -p ...``, ``curl -u user:...``,
  ``mysql -p...``), also when the value is on the next line after a
  ``\\`` line continuation; then the preview says so and leaves out the SHA-256.
  ``-p`` hides its value for ``sshpass``, ``mysql*``, ``mariadb*``,
  ``mongo*`` and a ``login`` command (``docker login``). Common short
  flags (``mkdir -p``, ``cp -p``, ``ssh -p 22``, ``docker run -p``) stay
  as they are.
* A long script is cut and marked; the SHA-256 is of the full script.
* The optional ``script_ref`` and ``expected_sha256`` give "matches" or
  "does not match"; the handler refuses a script that does not match.
* The argument words and each env value are in the preview.
* A failed redaction pass shows no text and no hash.
* The parked approval row carries the script in its preview.
* The argument words are shown as bash splits them, each one quoted so the
  shell reads it back the same and a control character shows as an escape.
  A secret in the arguments is hidden in the preview and refused before the
  call waits.
* The ``linux.file.write`` card shows the file body, with the values of
  secret-named config lines hidden, for a person only; an agent or a reader
  in another tenant never gets it.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time
import types
import uuid
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest

import meho_backplane.connectors.linux  # noqa: F401 -- import for registry side-effects
from meho_backplane.connectors.linux.ops_write import (
    LinuxWriteSafetyError,
    _check_script_size,
    _linux_file_write_preview,
    _linux_script_run_preview,
    _refuse_before_wait,
    linux_script_run,
)
from meho_backplane.connectors.linux.script_preview import (
    ARGUMENTS_GLOB_NOTE,
    ARGUMENTS_MAX_BYTES,
    SCRIPT_CHECK_MATCHES,
    SCRIPT_CHECK_MISMATCH,
    SCRIPT_SHOWN_MAX_BYTES,
    _hide_config_values,
    argument_preview_fields,
    argument_words,
    content_preview_fields,
    quote_word,
    script_matches_expected,
    script_preview_fields,
)
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from tests._time_limits import wallclock_limit
from tests.test_connectors_linux_write import (
    _ARG_CANARY,
    _CONNECTOR_ID,
    _CONTENT_CANARY,
    _ENV_VALUE_CANARY,
    _OPERATOR,
    _TARGET,
    _TARGET_NAME,
    _connector_with_secret,
    _proc,
    _required_settings_env,  # noqa: F401 -- autouse fixture
    linux_write_registered,  # noqa: F401 -- fixture
)

_SCRIPT = "#!/bin/bash\nset -eu\nuname -a\ndf -h /\n"
# Made-up value, shaped so the default redaction policy hides it.
_FAKE_VALUE = "made-up-value-not-real-4471"
_USER = "admin"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _ctx(params: dict[str, Any]) -> Any:
    return types.SimpleNamespace(
        params=params, target=types.SimpleNamespace(name="linux-1"), agent_preview=False
    )


@pytest.mark.asyncio
async def test_preview_shows_script_size_and_sha256() -> None:
    preview = await _linux_script_run_preview(_ctx({"script": _SCRIPT}))
    assert preview is not None
    assert preview["script"] == _SCRIPT
    assert preview["script_bytes"] == len(_SCRIPT.encode("utf-8"))
    assert preview["script_sha256"] == _sha(_SCRIPT)
    for key in ("script_values_hidden", "script_truncated", "script_ref", "script_check"):
        assert key not in preview


@pytest.mark.asyncio
async def test_preview_shows_env_values_and_argument_words() -> None:
    preview = await _linux_script_run_preview(
        _ctx({"script": _SCRIPT, "arguments": _ARG_CANARY, "env": {"APP_MODE": _ENV_VALUE_CANARY}})
    )
    assert preview is not None
    assert preview["script"] == _SCRIPT
    assert preview["env_var_names"] == ["APP_MODE"]
    assert preview["env"] == {"APP_MODE": _ENV_VALUE_CANARY}
    assert preview["arguments"] == _ARG_CANARY


@pytest.mark.parametrize(
    "line",
    [
        f"export DB_PASSWORD={_FAKE_VALUE}",
        f'echo \'{{"password": "{_FAKE_VALUE}"}}\'',
        f"curl https://svc:{_FAKE_VALUE}@example.invalid/x",
        f'curl -H "Authorization: Bearer {_FAKE_VALUE}" https://example.invalid/',
    ],
)
def test_values_that_look_like_secrets_are_hidden_and_no_hash_is_shown(line: str) -> None:
    script = f"#!/bin/bash\n{line}\nuname -a\n"
    fields = script_preview_fields({"script": script})
    assert _FAKE_VALUE not in repr(fields)
    assert fields["script_values_hidden"] is True
    assert "script_sha256" not in fields
    # The rest of the script stays readable.
    assert "uname -a" in fields["script"]
    assert fields["script_bytes"] == len(script.encode("utf-8"))


@pytest.mark.parametrize(
    "line",
    [
        # A secret word inside a longer NAME=value.
        f"export PGPASSWORD={_FAKE_VALUE}",
        f"export AWS_SECRET_ACCESS_KEY={_FAKE_VALUE}",
        f"PGPASSWORD={_FAKE_VALUE}; psql -h db -c 'select 1'",
        # The value after a secret flag.
        f"mytool --password {_FAKE_VALUE} run",
        f"sshpass -p {_FAKE_VALUE} ssh deploy@host uptime",
        f"sshpass -p{_FAKE_VALUE} ssh deploy@host uptime",
        # The password in user:password after -u.
        f"curl -u admin:{_FAKE_VALUE} https://example.invalid/api",  # gitleaks:allow
        # The password glued to -p of mysql and mysqldump.
        f"mysql -u app -p{_FAKE_VALUE} -e 'select 1'",
        f"mysql -u app -p'{_FAKE_VALUE} two' appdb",
        f"/usr/bin/mysqldump \\\n  -p{_FAKE_VALUE} appdb > dump.sql",
        # The password after -p of mongo tools and of a login command.
        f"mongo -u admin -p {_FAKE_VALUE} appdb",
        f"mongosh -u admin -p {_FAKE_VALUE}",
        f"mongodump -u admin -p{_FAKE_VALUE} --out /tmp/dump",
        f"docker login -u bot -p {_FAKE_VALUE} registry.example.invalid",
        f"podman login -u bot -p {_FAKE_VALUE} registry.example.invalid",
        f"helm registry login registry.example.invalid -u bot -p {_FAKE_VALUE}",
        # The password glued to -u.
        f"curl -u{_USER}:{_FAKE_VALUE} https://example.invalid/api",
        # The value on the next line, after a line continuation.
        f"curl -u \\\n  {_USER}:{_FAKE_VALUE} https://example.invalid/api",
        f"curl -u\\\n  {_USER}:{_FAKE_VALUE} https://example.invalid/api",
        f"mytool --password \\\n  {_FAKE_VALUE} run",
        f"sshpass -p \\\n  {_FAKE_VALUE} ssh deploy@host uptime",
        f"mysql -u app \\\n  -p \\\n  {_FAKE_VALUE} appdb",
    ],
)
def test_shell_command_secrets_are_hidden_and_no_hash_is_shown(line: str) -> None:
    script = f"#!/bin/bash\n{line}\nuname -a\n"
    fields = script_preview_fields({"script": script})
    assert _FAKE_VALUE not in repr(fields)
    assert fields["script_values_hidden"] is True
    assert "script_sha256" not in fields
    assert "uname -a" in fields["script"]


def test_common_short_flags_keep_the_script_as_it_is() -> None:
    script = (
        "#!/bin/bash\n"
        "mkdir -p /tmp/work\n"
        "cp -p a.conf /tmp/work/\n"
        "ssh -p 22 deploy@host uptime\n"
        "docker run -d -p 8080:80 nginx\n"
        "curl -u admin https://example.invalid/api\n"
        "find /tmp/work -print\n"
        'for f in /tmp/work/*; do\n  echo "$f"\ndone\n'
        "mysql -u app -p\n"
        "mkdir -p /tmp/other\n"
        "mkdir -p \\\n  /tmp/next\n"
    )
    fields = script_preview_fields({"script": script})
    assert fields["script"] == script
    assert "script_values_hidden" not in fields
    assert fields["script_sha256"] == _sha(script)


def test_a_hidden_value_does_not_hide_the_hash_check() -> None:
    script = f"export DB_PASSWORD={_FAKE_VALUE}\n"
    fields = script_preview_fields({"script": script, "expected_sha256": _sha(script)})
    assert fields["script_check"] == SCRIPT_CHECK_MATCHES
    assert _sha(script) not in repr(fields)


def test_a_long_script_is_cut_and_marked() -> None:
    script = "echo é\n" * (SCRIPT_SHOWN_MAX_BYTES // 4)
    fields = script_preview_fields({"script": script})
    assert fields["script_truncated"] is True
    assert len(fields["script"].encode("utf-8")) <= SCRIPT_SHOWN_MAX_BYTES
    assert script.startswith(fields["script"])
    # The hash and the size are of the full script, not of the shown text.
    assert fields["script_sha256"] == _sha(script)
    assert fields["script_bytes"] == len(script.encode("utf-8"))


def test_a_script_of_exactly_the_limit_is_not_cut() -> None:
    script = "a" * SCRIPT_SHOWN_MAX_BYTES
    fields = script_preview_fields({"script": script})
    assert fields["script"] == script
    assert "script_truncated" not in fields


def test_an_empty_script_is_shown_as_empty() -> None:
    fields = script_preview_fields({"script": ""})
    assert fields["script"] == ""
    assert fields["script_bytes"] == 0
    assert fields["script_sha256"] == _sha("")


@pytest.mark.parametrize(
    ("expected", "check"),
    [
        (_sha(_SCRIPT), SCRIPT_CHECK_MATCHES),
        (_sha(_SCRIPT).upper(), SCRIPT_CHECK_MATCHES),
        ("0" * 64, SCRIPT_CHECK_MISMATCH),
        (12345, SCRIPT_CHECK_MISMATCH),
    ],
)
def test_expected_sha256_gives_matches_or_does_not_match(expected: Any, check: str) -> None:
    fields = script_preview_fields(
        {"script": _SCRIPT, "script_ref": "app-repo@abc123:check.sh", "expected_sha256": expected}
    )
    assert fields["script_ref"] == "app-repo@abc123:check.sh"
    assert fields["script_check"] == check


def test_no_expected_sha256_gives_no_check() -> None:
    assert script_matches_expected(_SCRIPT, None) is None
    fields = script_preview_fields({"script": _SCRIPT, "script_ref": ""})
    assert "script_check" not in fields
    assert "script_ref" not in fields


def test_a_failed_redaction_pass_shows_no_text_and_no_hash() -> None:
    with patch(
        "meho_backplane.connectors.linux.script_preview.redact",
        side_effect=RuntimeError("boom"),
    ):
        fields = script_preview_fields({"script": _SCRIPT, "expected_sha256": "0" * 64})
    assert "script" not in fields
    assert "script_sha256" not in fields
    assert fields["script_unavailable"]
    assert fields["script_check"] == SCRIPT_CHECK_MISMATCH


@pytest.mark.asyncio
async def test_handler_refuses_a_script_that_does_not_match_expected_sha256() -> None:
    connector = _connector_with_secret()
    sudo = AsyncMock(return_value=_proc(stdout="ok\n"))
    with (
        patch("meho_backplane.connectors.linux.ops_write.run_remote_bash_with_sudo", sudo),
        pytest.raises(LinuxWriteSafetyError, match="expected_sha256"),
    ):
        await linux_script_run(
            connector, _TARGET, {"script": _SCRIPT, "use_sudo": True, "expected_sha256": "0" * 64}
        )
    sudo.assert_not_awaited()


@pytest.mark.asyncio
async def test_handler_runs_a_script_that_matches_expected_sha256() -> None:
    connector = _connector_with_secret()
    sudo = AsyncMock(return_value=_proc(stdout="ok\n"))
    with patch("meho_backplane.connectors.linux.ops_write.run_remote_bash_with_sudo", sudo):
        result = await linux_script_run(
            connector,
            _TARGET,
            {"script": _SCRIPT, "use_sudo": True, "expected_sha256": _sha(_SCRIPT)},
        )
    assert result["exit_code"] == 0
    sudo.assert_awaited_once()


@pytest.mark.asyncio
async def test_parked_row_preview_carries_the_script(
    linux_write_registered: None,  # noqa: F811 -- fixture
) -> None:
    from sqlalchemy import select

    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import ApprovalRequest
    from meho_backplane.operations import dispatch
    from meho_backplane.targets.resolver import resolve_target

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, _OPERATOR.tenant_id, _TARGET_NAME)
    result = await dispatch(
        operator=_OPERATOR,
        connector_id=_CONNECTOR_ID,
        op_id="linux.script.run",
        target=target,
        params={
            "script": _SCRIPT,
            "env": {"APP_MODE": _ENV_VALUE_CANARY},
            "script_ref": "app-repo@abc123:check.sh",
            "expected_sha256": _sha(_SCRIPT),
        },
        _approved=False,
    )
    dumped = result.model_dump(mode="json")
    assert dumped["status"] == "awaiting_approval", dumped
    request_id = dumped["extras"]["approval_request_id"]
    async with sessionmaker() as session:
        row = (
            await session.execute(
                select(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(request_id))
            )
        ).scalar_one()
    assert row.params is None
    assert row.proposed_effect is not None
    preview = row.proposed_effect["preview"]
    assert preview["script"] == _SCRIPT
    assert preview["script_sha256"] == _sha(_SCRIPT)
    assert preview["script_ref"] == "app-repo@abc123:check.sh"
    assert preview["script_check"] == SCRIPT_CHECK_MATCHES
    assert preview["env"] == {"APP_MODE": _ENV_VALUE_CANARY}


# ---------------------------------------------------------------------------
# linux.script.run: the argument words
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "arguments,words",
    [
        ("--mode fast", ["--mode", "fast"]),
        ("  a\tb\n\nc  ", ["a", "b", "c"]),
        ("   ", []),
        ("", []),
        # Quotes are plain text to the unquoted ``$args`` expansion.
        ("'a b'", ["'a", "b'"]),
    ],
)
def test_argument_words_split_like_bash(arguments: str, words: list[str]) -> None:
    assert argument_words(arguments) == words


@pytest.mark.parametrize(
    "word,quoted",
    [
        ("--mode", "--mode"),
        ("$(id)", "'$(id)'"),
        ("a;b", "'a;b'"),
        ("it's", "'it'\"'\"'s'"),
        ("\x1b[31mred", "$'\\x1b[31mred'"),
        ("ok\rFAKE", "$'ok\\x0dFAKE'"),
        ("a\u202eb", "$'a\\u202eb'"),
        ("a\xa0b", "$'a\\u00a0b'"),
        ("a\x85b", "$'a\\u0085b'"),
        ("back\\slash\x07", "$'back\\\\slash\\x07'"),
        ("q'\x00", "$'q\\'\\x00'"),
    ],
)
def test_quote_word_shows_every_character(word: str, quoted: str) -> None:
    assert quote_word(word) == quoted


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize(
    "word",
    [
        "--mode",
        "$(id)",
        "it's",
        "\x1b[31mred",
        "ok\rFAKE",
        "a\u202eb",
        "back\\slash\x07",
        "a\xa0b",
        "a\x85b",
    ],
)
def test_bash_reads_the_quoted_word_back_as_the_same_word(word: str) -> None:
    out = subprocess.run(
        ["bash", "-c", f"printf %s {quote_word(word)}"],
        capture_output=True,
        check=True,
        # bash writes a ``\u`` escape in the locale's encoding.
        env={"LC_ALL": "C.UTF-8", "PATH": os.environ.get("PATH", "")},
    ).stdout
    assert out == word.encode("utf-8")


def test_argument_fields_show_each_word_quoted() -> None:
    fields = argument_preview_fields("--name $(reboot) \x1b[2J *.log")
    assert fields == {
        "argument_bytes": len(b"--name $(reboot) \x1b[2J *.log"),
        "argument_count": 4,
        "arguments": "--name '$(reboot)' $'\\x1b[2J' '*.log'",
        "arguments_note": ARGUMENTS_GLOB_NOTE,
    }


def test_a_secret_in_the_arguments_is_hidden_in_the_preview() -> None:
    fields = argument_preview_fields(f"--user {_USER} --password {_FAKE_VALUE}")
    assert fields["arguments_values_hidden"] is True
    assert fields["argument_count"] == 4
    assert _FAKE_VALUE not in repr(fields)
    assert "--password" in fields["arguments"]


@pytest.mark.parametrize("arguments", [f"--password\n{_FAKE_VALUE}", f"--password ;{_FAKE_VALUE}"])
def test_a_secret_after_a_line_break_or_an_operator_is_hidden_in_the_preview(
    arguments: str,
) -> None:
    fields = argument_preview_fields(arguments)
    assert fields["arguments_values_hidden"] is True
    assert fields["argument_count"] == 2
    assert fields["arguments"] == "--password '***REDACTED***'"
    assert _FAKE_VALUE not in repr(fields)


@pytest.mark.parametrize("arguments", ["--mode fast", "a;b 'c' \"d\" x&&y", "--flag\n--other"])
def test_plain_argument_words_are_shown_as_they_are(arguments: str) -> None:
    fields = argument_preview_fields(arguments)
    assert "arguments_values_hidden" not in fields
    assert fields["arguments"] == " ".join(quote_word(word) for word in argument_words(arguments))


def test_a_failed_redaction_pass_shows_no_argument_words() -> None:
    with patch(
        "meho_backplane.connectors.linux.script_preview.redact",
        side_effect=RuntimeError("boom"),
    ):
        fields = argument_preview_fields(f"--password {_FAKE_VALUE}")
    assert "arguments" not in fields
    assert fields["arguments_unavailable"]
    assert _FAKE_VALUE not in repr(fields)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "arguments",
    [
        f"--password {_FAKE_VALUE}",
        f"https://{_USER}:{_FAKE_VALUE}@example.invalid/x",
        # bash splits the arguments at a line break or a tab too, so the
        # value is still the word after the flag.
        f"--password\n{_FAKE_VALUE}",
        f"--password\t\n {_FAKE_VALUE}",
        # The words reach the script as they are: ``;``, ``|`` and ``&&`` are
        # plain text, not a new command.
        f"--password ;{_FAKE_VALUE}",
        f"--password |{_FAKE_VALUE}",
        f"--mode fast && --password {_FAKE_VALUE}",
    ],
    ids=["flag", "url", "line-break", "tab-and-line-break", "semicolon", "pipe", "and-and"],
)
async def test_a_secret_in_the_arguments_is_refused_before_the_call_waits(arguments: str) -> None:
    refused = await _refuse_before_wait(_ctx({"script": _SCRIPT, "arguments": arguments}))
    assert refused is not None
    assert "secret_env" in refused
    assert _FAKE_VALUE not in refused


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "arguments", [f"--pass\x00word {_FAKE_VALUE}", "\x00", f"--mode fast\x00{_FAKE_VALUE}"]
)
async def test_a_nul_byte_in_the_arguments_is_refused_before_the_call_waits(
    arguments: str,
) -> None:
    # bash drops a NUL byte, so ``--pass\x00word`` would run as ``--password``
    # after it passed the secret check.
    refused = await _refuse_before_wait(_ctx({"script": _SCRIPT, "arguments": arguments}))
    assert refused is not None
    assert "NUL byte" in refused
    assert _FAKE_VALUE not in refused


@pytest.mark.asyncio
async def test_handler_refuses_a_nul_byte_in_the_arguments() -> None:
    connector = _connector_with_secret()
    sudo = AsyncMock(return_value=_proc(stdout="ok\n"))
    with (
        patch("meho_backplane.connectors.linux.ops_write.run_remote_bash_with_sudo", sudo),
        pytest.raises(LinuxWriteSafetyError, match="NUL byte") as refused,
    ):
        await linux_script_run(
            connector,
            _TARGET,
            {"script": _SCRIPT, "use_sudo": True, "arguments": f"--pass\x00word {_FAKE_VALUE}"},
        )
    assert _FAKE_VALUE not in str(refused.value)
    sudo.assert_not_awaited()


def test_arguments_up_to_the_limit_pass_the_params_check() -> None:
    arguments = "a " * (ARGUMENTS_MAX_BYTES // 2)
    assert _check_script_size({"script": _SCRIPT, "arguments": arguments}) is None
    fields = argument_preview_fields(arguments)
    assert fields["argument_count"] == ARGUMENTS_MAX_BYTES // 2


@pytest.mark.parametrize(
    "arguments,expected",
    [
        ("a" * (ARGUMENTS_MAX_BYTES + 1), "at most"),
        ("\u00e9" * (ARGUMENTS_MAX_BYTES // 2 + 1), "at most"),
        (f"--mode \ud800 {_FAKE_VALUE}", "UTF-8"),
    ],
    ids=["one-byte-over", "two-byte-chars-over", "lone-surrogate"],
)
def test_too_long_or_not_utf8_arguments_are_refused_by_the_params_check(
    arguments: str, expected: str
) -> None:
    problem = _check_script_size({"script": _SCRIPT, "arguments": arguments})
    assert problem is not None
    assert problem["path"] == "arguments"
    assert expected in problem["remediation"]
    assert _FAKE_VALUE not in repr(problem)


@pytest.mark.parametrize("arguments", [None, 5, ""])
def test_the_params_check_ignores_absent_or_wrong_type_arguments(arguments: Any) -> None:
    assert _check_script_size({"script": _SCRIPT, "arguments": arguments}) is None


def test_arguments_that_are_not_utf8_show_no_words() -> None:
    fields = argument_preview_fields(f"--mode \ud800 {_FAKE_VALUE}")
    assert "arguments" not in fields
    assert fields["arguments_unavailable"]
    assert _FAKE_VALUE not in repr(fields)


@pytest.mark.asyncio
@pytest.mark.parametrize("arguments", [None, "", "--mode fast", 5])
async def test_plain_arguments_are_not_refused(arguments: Any) -> None:
    assert await _refuse_before_wait(_ctx({"script": _SCRIPT, "arguments": arguments})) is None


# ---------------------------------------------------------------------------
# linux.file.write: the file body
# ---------------------------------------------------------------------------


_CONFIG = (
    "# app config\n"
    f'  "db_password" = "{_FAKE_VALUE}"\n'
    "port: 5432\n"
    f"password: {_FAKE_VALUE}\n"
    f"requirepass {_FAKE_VALUE}\n"
    f"export API_TOKEN={_FAKE_VALUE}\n"
    "listen 0.0.0.0:80;\n"
)


def test_content_shows_the_file_body_with_secret_config_values_hidden() -> None:
    fields = content_preview_fields(_CONFIG)
    assert _FAKE_VALUE not in repr(fields)
    assert fields["content_values_hidden"] is True
    assert "content_sha256" not in fields
    assert fields["content_bytes"] == len(_CONFIG.encode("utf-8"))
    shown = fields["content"]
    for kept in (
        "# app config\n",
        "port: 5432\n",
        "requirepass ***REDACTED***\n",
        '"db_password" = ***REDACTED***\n',
        "listen 0.0.0.0:80;",
    ):
        assert kept in shown


@pytest.mark.parametrize(
    "line",
    [
        f"password x{' ' * (1 << 20)}y\n",
        f"password{' ' * (1 << 20)}\n",
        f"password{' ' * (1 << 20)}=x\n",
        "a" * (1 << 20) + " b\n",
    ],
    ids=["spaces-in-value", "spaces-then-end", "spaces-before-equals", "long-name"],
)
def test_a_long_config_line_is_checked_within_the_time_bound(line: str) -> None:
    # Times the config-line pass alone; the shared shell pass has its own
    # time tests in test_redaction_command_line.py.
    started = time.perf_counter()
    shown = _hide_config_values(line)
    assert time.perf_counter() - started < wallclock_limit(1.0)
    assert shown.startswith("password ***REDACTED***") == line.startswith("password x")


@pytest.mark.parametrize(
    "line",
    [
        f"requirepass {_FAKE_VALUE} # REDACTED\n",
        f"password: {_FAKE_VALUE} ***REDACTED***\n",
        f"  - db_password: {_FAKE_VALUE}\n",
        f"- export API_TOKEN={_FAKE_VALUE}\n",
    ],
    ids=["marker-in-comment", "marker-after-value", "yaml-list-item", "yaml-list-export"],
)
def test_a_secret_config_value_is_hidden_whatever_else_the_line_holds(line: str) -> None:
    fields = content_preview_fields(f"port: 5432\n{line}")
    assert _FAKE_VALUE not in repr(fields)
    assert fields["content_values_hidden"] is True
    assert "content_sha256" not in fields


@pytest.mark.parametrize(
    "body",
    [
        f"password: |\n  {_FAKE_VALUE}\n  second line\nport: 5432\n",
        f"password: >-\n\n  {_FAKE_VALUE}\nport: 5432\n",
        f"password:\n  {_FAKE_VALUE}\nport: 5432\n",
        f"- db_password: |\n    {_FAKE_VALUE}\n- port: 5432\n",
        f'password: "first\n{_FAKE_VALUE}"\nport: 5432\n',
        f'password: "a\\"\n{_FAKE_VALUE}"\nport: 5432\n',
        f"password: 'it''s\n{_FAKE_VALUE}'\nport: 5432\n",
        f'password: "never closed\n{_FAKE_VALUE}\n',
        f"password = first\\\n{_FAKE_VALUE}\nport = 5432\n",
    ],
    ids=[
        "yaml-block",
        "yaml-folded-with-blank-line",
        "yaml-value-on-next-line",
        "yaml-list-item-block",
        "double-quoted",
        "double-quoted-escaped-quote",
        "single-quoted-doubled-quote",
        "quote-never-closed",
        "backslash-continuation",
    ],
)
def test_a_secret_config_value_over_more_lines_is_hidden_whole(body: str) -> None:
    fields = content_preview_fields(body)
    assert _FAKE_VALUE not in repr(fields)
    assert fields["content_values_hidden"] is True
    assert "content_sha256" not in fields
    assert ("port" in fields["content"]) is ("port" in body)


def test_lines_after_a_multi_line_secret_value_are_kept() -> None:
    body = f"server:\n  password: |\n    {_FAKE_VALUE}\n\n  port: 5432\nlisten 80\n"
    shown = "server:\n  password: ***REDACTED***\n\n  port: 5432\nlisten 80\n"
    assert _hide_config_values(body) == shown


def test_a_secret_key_with_no_value_and_no_block_is_kept() -> None:
    body = "password:\nport: 5432\n"
    assert _hide_config_values(body) == body


def test_many_config_lines_are_checked_within_the_time_bound() -> None:
    # Each line after a multi-line value is read once, not once per value line.
    body = "password: |\n" + "  x\n" * (1 << 15) + "port: 1\n" * (1 << 14)
    started = time.perf_counter()
    shown = _hide_config_values(body)
    assert time.perf_counter() - started < wallclock_limit(1.0)
    assert shown.startswith("password: ***REDACTED***\nport: 1\n")


def test_a_config_line_that_holds_only_the_marker_is_kept() -> None:
    body = "requirepass ***REDACTED***\n"
    assert _hide_config_values(body) == body


def test_content_that_is_not_utf8_shows_no_text_and_no_hash() -> None:
    fields = content_preview_fields(f"password: {_FAKE_VALUE}\n\ud800\n")
    assert "content" not in fields
    assert "content_sha256" not in fields
    assert fields["content_unavailable"]
    assert _FAKE_VALUE not in repr(fields)


def test_content_without_secrets_is_shown_as_it_is_with_its_hash() -> None:
    body = "port: 5432\nlisten 0.0.0.0:80;\n"
    assert content_preview_fields(body) == {
        "content": body,
        "content_bytes": len(body),
        "content_pages": 1,
        "content_sha256": _sha(body),
    }


def test_empty_content_is_shown_as_empty() -> None:
    assert content_preview_fields("") == {
        "content": "",
        "content_bytes": 0,
        "content_pages": 1,
        "content_sha256": _sha(""),
    }


def test_long_content_is_cut_and_marked() -> None:
    body = "x" * (SCRIPT_SHOWN_MAX_BYTES + 1)
    fields = content_preview_fields(body)
    assert fields["content"] == "x" * SCRIPT_SHOWN_MAX_BYTES
    assert fields["content_pages"] == 2
    assert fields["content_truncated"] is True
    assert fields["content_sha256"] == _sha(body)


def test_a_failed_redaction_pass_shows_no_content_and_no_hash() -> None:
    with patch(
        "meho_backplane.connectors.linux.script_preview.redact",
        side_effect=RuntimeError("boom"),
    ):
        fields = content_preview_fields(_CONTENT_CANARY)
    assert "content" not in fields
    assert "content_sha256" not in fields
    assert "content" in fields["content_unavailable"]
    assert _CONTENT_CANARY not in repr(fields)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "params",
    [{"path": "/etc/a.conf"}, {"path": None, "content": "x"}, {"path": "/etc/a", "content": 5}],
)
async def test_file_write_preview_declines_bad_params(params: dict[str, Any]) -> None:
    assert await _linux_file_write_preview(_ctx(params)) is None


@pytest.mark.asyncio
async def test_parked_file_write_shows_the_body_to_a_person_only(
    linux_write_registered: None,  # noqa: F811 -- fixture
) -> None:
    from sqlalchemy import select

    from meho_backplane.auth.operator import Operator, TenantRole
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import ApprovalRequest
    from meho_backplane.mcp.tools.approvals import _get_handler
    from meho_backplane.operations import dispatch
    from meho_backplane.operations._preview import proposed_effect_for_agent
    from meho_backplane.targets.resolver import resolve_target

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, _OPERATOR.tenant_id, _TARGET_NAME)
    result = await dispatch(
        operator=_OPERATOR,
        connector_id=_CONNECTOR_ID,
        op_id="linux.file.write",
        target=target,
        params={"path": "/etc/app/conf.yaml", "content": _CONTENT_CANARY},
        _approved=False,
    )
    dumped = result.model_dump(mode="json")
    assert dumped["status"] == "awaiting_approval", dumped
    request_id = dumped["extras"]["approval_request_id"]
    async with sessionmaker() as session:
        row = (
            await session.execute(
                select(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(request_id))
            )
        ).scalar_one()
    assert row.params is None
    preview = row.proposed_effect["preview"]
    assert preview["content"] == _CONTENT_CANARY
    assert preview["content_sha256"] == _sha(_CONTENT_CANARY)

    shown = proposed_effect_for_agent(
        "linux.file.write",
        row.proposed_effect,
        params=None,
        connector_id="linux-ssh",
        tenant=None,
    )
    assert shown is not None
    assert "content" not in shown["preview"]
    assert shown["preview"]["content_sha256"] == _sha(_CONTENT_CANARY)

    # A reader in a second tenant gets nothing of the request.
    other = Operator(
        sub="linux-file-write-other-tenant",
        name=None,
        email=None,
        raw_jwt="<linux-file-write-other-tenant-raw-jwt>",
        tenant_id=uuid.UUID("00000000-0000-0000-0000-000000009089"),
        tenant_role=TenantRole.TENANT_ADMIN,
    )
    try:
        got: Any = await _get_handler(other, {"approval_request_id": request_id})
    except Exception as exc:
        got = exc
    assert _CONTENT_CANARY not in repr(got)
    assert "conf.yaml" not in repr(got)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind,sees_body",
    [("agent", False), ("service", False), ("runner", False), ("user", True)],
)
async def test_rest_approval_read_gives_the_file_body_to_a_person_only(
    linux_write_registered: None,  # noqa: F811 -- fixture
    kind: str,
    sees_body: bool,
) -> None:
    from meho_backplane.auth.operator import PrincipalKind
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.operations import dispatch
    from meho_backplane.targets.resolver import resolve_target
    from tests.test_connectors_linux_script_card_env import _rest_reader, _rest_reads

    async with get_sessionmaker()() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, _OPERATOR.tenant_id, _TARGET_NAME)
    result = await dispatch(
        operator=_OPERATOR,
        connector_id=_CONNECTOR_ID,
        op_id="linux.file.write",
        target=target,
        params={"path": "/etc/app/conf.yaml", "content": _CONTENT_CANARY},
        _approved=False,
    )
    dumped = result.model_dump(mode="json")
    assert dumped["status"] == "awaiting_approval", dumped
    request_id = uuid.UUID(dumped["extras"]["approval_request_id"])
    for effect in await _rest_reads(_rest_reader(PrincipalKind(kind)), request_id):
        preview = effect["preview"]
        assert preview["content_sha256"] == _sha(_CONTENT_CANARY)
        assert (_CONTENT_CANARY in repr(effect)) is sees_body
