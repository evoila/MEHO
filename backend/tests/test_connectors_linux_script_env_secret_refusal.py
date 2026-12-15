# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``linux.script.run`` refuses a secret in ``env`` before the call waits.

The approval card shows every ``env`` value, so a secret belongs in
``secret_env``. A call whose ``env`` name holds a secret word, or whose
``env`` value has a secret shape, is refused, and no approval request is
stored. A plain value still waits for approval. An ``env`` value or a
``secret_env`` reference with a NUL byte gets the bad-input answer of every
call (``invalid_params``) before the call waits, and no approval request is
stored. The operation's own check still refuses such a value, and a
``secret_env`` value from Vault with a NUL byte is refused before the
script runs.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import func, select

from meho_backplane.connectors.linux import LinuxSshConnector
from meho_backplane.connectors.linux.ops_write import (
    LinuxWriteSafetyError,
    _refuse_nul_byte,
    linux_script_run,
)
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.targets.caller_view import WHOLE_TENANT, bound_target_view
from tests.test_connectors_linux_write import (
    _CONNECTOR_ID,
    _OPERATOR,
    _SECRET_ENV_FIELD,
    _SECRET_ENV_REF,
    _TARGET,
    _TARGET_NAME,
    _required_settings_env,  # noqa: F401 -- autouse fixture
    linux_write_registered,  # noqa: F401 -- fixture
)

_SCRIPT = "#!/bin/bash\nset -eu\ntar -cf /tmp/out.tar /etc/app\n"

# Made-up values, built in parts so a secret scanner does not read them as real.
_JWT = "eyJ" + "h" * 30 + "." + "p" * 30 + "." + "s" * 30
_PEM_BODY = "madeupkeybody" * 4
_URL_PASSWORD = "made" + "up-pw"
_URL_WITH_PASSWORD = "https://deploy:" + _URL_PASSWORD + "@" + "repo.example.com/app.git"
_PEM = "-----BEGIN " + "PRIVATE KEY-----\n" + _PEM_BODY + "\n-----END " + "PRIVATE KEY-----"


async def _call(env: dict[str, str], **extra: Any) -> dict[str, Any]:
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.targets.resolver import resolve_target

    async with get_sessionmaker()() as session:
        with bound_target_view(WHOLE_TENANT):
            target = await resolve_target(session, _OPERATOR.tenant_id, _TARGET_NAME)
    result = await dispatch(
        operator=_OPERATOR,
        connector_id=_CONNECTOR_ID,
        op_id="linux.script.run",
        target=target,
        params={"script": _SCRIPT, "env": env, **extra},
        _approved=False,
    )
    return result.model_dump(mode="json")


async def _stored_requests() -> int:
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.db.models import ApprovalRequest

    async with get_sessionmaker()() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(ApprovalRequest)
            .where(ApprovalRequest.op_id == "linux.script.run")
        )
    return int(count or 0)


async def _assert_refused(
    env: dict[str, str], *, name: str, secret: str | None, expect: str = "secret_env", **extra: Any
) -> None:
    before = await _stored_requests()
    dumped = await _call(env, **extra)
    assert dumped["status"] == "denied", dumped
    assert dumped["extras"]["error_code"] == "refused_before_approval"
    reason = dumped["extras"]["reason"]
    assert name in reason
    assert expect in reason
    if secret is not None:
        assert secret not in repr(dumped)
    assert await _stored_requests() == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name",
    [
        "DB_PASSWORD",
        "MYSQL_PASSWD",
        "GITHUB_TOKEN",
        "APP_SECRET",
        "API_KEY",
        "CLOUD_CREDENTIAL",
        "PROXY_AUTH",
    ],
)
async def test_env_name_with_a_secret_word_is_refused(
    linux_write_registered: None,  # noqa: F811 -- fixture
    name: str,
) -> None:
    await _assert_refused({name: "plain-value"}, name=name, secret=None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("value", "secret"),
    [
        (_URL_WITH_PASSWORD, _URL_PASSWORD),
        (_JWT, _JWT),
        ("Bearer abcdefghijklmnop0123", "abcdefghijklmnop0123"),
        (_PEM, _PEM_BODY),
        ("ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2", "ghp_A1b2C3d4E5f6G7h8I9j0K1l2"),
    ],
    ids=["url-password", "jwt", "bearer", "private-key", "vendor-token"],
)
async def test_env_value_with_a_secret_shape_is_refused(
    linux_write_registered: None,  # noqa: F811 -- fixture
    value: str,
    secret: str,
) -> None:
    await _assert_refused({"APP_SOURCE": value}, name="APP_SOURCE", secret=secret)


@pytest.mark.asyncio
async def test_plain_env_value_still_waits_for_approval(
    linux_write_registered: None,  # noqa: F811 -- fixture
) -> None:
    before = await _stored_requests()
    dumped = await _call({"TAR_OPTIONS": "x"})
    assert dumped["status"] == "awaiting_approval", dumped
    assert await _stored_requests() == before + 1


_NUL_MESSAGE = "holds a NUL byte. A value passed to a script cannot hold one."


_NUL_VALUES = ["a\x00b", "\x00", "ends with NUL\x00"]


async def _assert_bad_input(env: dict[str, str], *, path: str, **extra: Any) -> None:
    """The call gets ``invalid_params`` for *path*, and no approval request is stored."""
    before = await _stored_requests()
    dumped = await _call(env, **extra)
    assert dumped["status"] == "error", dumped
    assert dumped["extras"]["error_code"] == "invalid_params"
    entries = dumped["extras"]["validation_errors"]
    assert [(entry["path"], entry["validator"]) for entry in entries] == [(path, "nul_character")]
    assert await _stored_requests() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("value", _NUL_VALUES)
async def test_env_value_with_a_nul_byte_gets_the_bad_input_answer_before_the_wait(
    linux_write_registered: None,  # noqa: F811 -- fixture
    value: str,
) -> None:
    await _assert_bad_input({"APP_SOURCE": value}, path="$.env.APP_SOURCE")


@pytest.mark.asyncio
async def test_secret_env_reference_with_a_nul_byte_gets_the_bad_input_answer_before_the_wait(
    linux_write_registered: None,  # noqa: F811 -- fixture
) -> None:
    await _assert_bad_input(
        {},
        path="$.secret_env.APP_DB_CRED",
        secret_env={"APP_DB_CRED": "kv/app/db#pass\x00word"},
    )


@pytest.mark.parametrize("value", _NUL_VALUES)
@pytest.mark.parametrize("key", ["env", "secret_env"])
def test_the_operations_own_check_still_refuses_a_nul_byte(key: str, value: str) -> None:
    reason = _refuse_nul_byte({"script": _SCRIPT, key: {"APP_SOURCE": value}})

    assert reason is not None
    assert "APP_SOURCE" in reason
    assert _NUL_MESSAGE in reason


def test_the_operations_own_check_passes_a_value_without_a_nul_byte() -> None:
    assert _refuse_nul_byte({"script": _SCRIPT, "env": {"APP_SOURCE": "line\n\ttab"}}) is None


@pytest.mark.asyncio
async def test_secret_env_value_from_vault_with_a_nul_byte_is_refused_before_the_run() -> None:
    connector = LinuxSshConnector()
    connector._resolve_secret = AsyncMock(  # type: ignore[method-assign]
        return_value={_SECRET_ENV_FIELD: "made\x00up"}
    )
    run_command = AsyncMock()
    connector._run_command = run_command  # type: ignore[method-assign]
    with pytest.raises(LinuxWriteSafetyError, match="NUL byte") as caught:
        await linux_script_run(
            connector,
            _TARGET,
            {"script": "echo hi", "secret_env": {"APP_DB_CRED": _SECRET_ENV_REF}},
        )
    assert "APP_DB_CRED" in str(caught.value)
    assert "made" not in str(caught.value)
    run_command.assert_not_awaited()


@pytest.mark.asyncio
async def test_env_value_with_a_nul_byte_is_refused_at_run_time_too() -> None:
    connector = LinuxSshConnector()
    run_command = AsyncMock()
    connector._run_command = run_command  # type: ignore[method-assign]
    with pytest.raises(LinuxWriteSafetyError, match="NUL byte"):
        await linux_script_run(
            connector, _TARGET, {"script": "echo hi", "env": {"APP_SOURCE": "a\x00b"}}
        )
    run_command.assert_not_awaited()
