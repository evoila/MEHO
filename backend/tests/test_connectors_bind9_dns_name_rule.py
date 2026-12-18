# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A BIND9 DNS name that goes on a ``dig`` command line must be a plain name.

The calls go through the real dispatcher with a connector whose SSH
transport only records the commands. A name that starts with ``-`` or
``@``, or that holds a character outside letters, digits, ``-``, ``_``,
``.`` and ``*``, is refused with ``invalid_params``: no command is sent
and no approval request is stored. Plain names still run the ``dig``
command, and the name always sits right after ``-q``, so ``dig`` reads
it as the name also when it is a class or type word such as ``IN``.
"""

from __future__ import annotations

import shlex
import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import jsonschema
import pytest
from sqlalchemy import func, select

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.bind9 import Bind9Connector
from meho_backplane.connectors.bind9._dns_name import ensure_dns_name
from meho_backplane.connectors.bind9.ops_config import (
    BIND9_CONFIG_APPLY_VIEWS_PARAMETER_SCHEMA,
    bind9_config_apply_views,
)
from meho_backplane.connectors.bind9.ops_record import (
    BIND9_RECORD_ADD_PARAMETER_SCHEMA,
    BIND9_RECORD_DELETE_PARAMETER_SCHEMA,
    BIND9_RECORD_GET_PARAMETER_SCHEMA,
    BIND9_RECORD_REMOVE_PARAMETER_SCHEMA,
    _dig_add_verify,
    _dig_remove_verify,
    _dig_value_absent_verify,
    bind9_record_add,
    bind9_record_delete,
    bind9_record_get,
    bind9_record_remove,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations import reset_dispatcher_caches
from meho_backplane.operations import typed_register as tr_module
from meho_backplane.operations._handler_resolve import _CONNECTOR_INSTANCE_CACHE
from meho_backplane.operations.dispatcher import dispatch
from meho_backplane.settings import get_settings

_CONNECTOR_ID = "bind9-ssh-9.x"
_TENANT_ID = UUID("00000000-0000-0000-0000-000000000953")

#: Every value the handler check refuses. The schema check must refuse
#: each of them too. The last two are normal DNS forms the rule refuses: a
#: reverse name with a "/" and an IDN in Unicode form (use ``xn--``).
_REFUSED_NAMES = [
    "@ns1.example.test",
    "-x",
    "www example.test",
    "www.example.test;x",
    "",
    "www.example.test\n",
    "0/26.2.0.192.in-addr.arpa",
    "b\u00fccher.test",
]

#: Plain names that run ``dig``, also one-label names that are class or type words.
_PLAIN_NAMES = ["www.example.test", "www.example.test.", "*.example.test", "IN", "CH", "A"]

#: Each schema property that holds a DNS name.
_NAME_PROPERTIES = [
    BIND9_RECORD_GET_PARAMETER_SCHEMA["properties"]["fqdn"],
    BIND9_RECORD_ADD_PARAMETER_SCHEMA["properties"]["fqdn"],
    BIND9_RECORD_REMOVE_PARAMETER_SCHEMA["properties"]["fqdn"],
    BIND9_RECORD_DELETE_PARAMETER_SCHEMA["properties"]["fqdn"],
    BIND9_CONFIG_APPLY_VIEWS_PARAMETER_SCHEMA["properties"]["verify_fqdn"],
]


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_caches() -> Iterator[None]:
    reset_dispatcher_caches()
    yield
    reset_dispatcher_caches()


def _proc(stdout: str = "", exit_status: int = 0) -> Any:
    p = MagicMock()
    p.stdout = stdout
    p.stderr = ""
    p.exit_status = exit_status
    return p


class _RecordingBind9Connector(Bind9Connector):
    """A Bind9Connector whose SSH transport records every command and sends none."""

    def __init__(self) -> None:
        super().__init__()
        self.commands: list[str] = []

    async def _run_command(
        self, target: Any, cmd: str, *, operator: Operator | None = None, timeout: float = 30.0
    ) -> Any:
        self.commands.append(cmd)
        return _proc(
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
            "www.example.test.\t300\tIN\tA\t192.0.2.10\n"
        )

    async def _remote_bash_with_sudo(self, *args: Any, **kwargs: Any) -> Any:
        self.commands.append("sudo-bash")
        return _proc("")


class _FakeFingerprint:
    version = "9.x"


class _FakeBind9Target:
    """Duck-typed target for a direct ``dispatch(...)`` call."""

    def __init__(self) -> None:
        self.product = "bind9"
        self.fingerprint = _FakeFingerprint()
        self.preferred_impl_id: str | None = "bind9-ssh"
        self.id: UUID = uuid.uuid4()
        self.tenant_id: UUID = _TENANT_ID
        self.name = "test-bind9"
        self.host = "ns1.example.test"
        self.port = 22
        self.auth_model = "shared_service_account"
        self.secret_ref = "meho/testing/bind9/test-bind9"


def _operator() -> Operator:
    return Operator(
        sub="op-bind9-name",
        name="bind9 name rule",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        principal_kind=PrincipalKind.USER,
    )


async def _bootstrap() -> _RecordingBind9Connector:
    with patch.object(tr_module, "encode_endpoint_text", AsyncMock(return_value=[0.1] * 384)):
        await Bind9Connector.register_operations()
    recorder = _RecordingBind9Connector()
    _CONNECTOR_INSTANCE_CACHE[Bind9Connector] = recorder  # type: ignore[assignment]
    return recorder


async def _approval_count() -> int:
    async with get_sessionmaker()() as s:
        return int(
            (await s.execute(select(func.count()).select_from(ApprovalRequest))).scalar_one()
        )


@pytest.mark.parametrize("fqdn", _REFUSED_NAMES)
async def test_record_get_refuses_a_name_dig_reads_as_a_flag(fqdn: str) -> None:
    recorder = await _bootstrap()
    result = await dispatch(
        operator=_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="bind9.record.get",
        target=_FakeBind9Target(),
        params={"fqdn": fqdn},
    )
    assert result.status == "error", result
    assert result.extras["error_code"] == "invalid_params"
    assert recorder.commands == []


@pytest.mark.parametrize("fqdn", _PLAIN_NAMES)
async def test_record_get_runs_dig_for_a_plain_name(fqdn: str) -> None:
    recorder = await _bootstrap()
    result = await dispatch(
        operator=_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="bind9.record.get",
        target=_FakeBind9Target(),
        params={"fqdn": fqdn},
    )
    assert result.status == "ok", result
    assert recorder.commands[-1] == (
        f"dig @localhost -q {shlex.quote(fqdn)} A +noall +answer +comments"
    )


@pytest.mark.parametrize("fqdn", _REFUSED_NAMES)
async def test_apply_views_refuses_such_a_verify_fqdn_and_stores_no_approval(fqdn: str) -> None:
    recorder = await _bootstrap()
    before = await _approval_count()
    result = await dispatch(
        operator=_operator(),
        connector_id=_CONNECTOR_ID,
        op_id="bind9.config.apply_views",
        target=_FakeBind9Target(),
        params={"files": {"named.conf.local": "// x\n"}, "verify_fqdn": fqdn},
    )
    assert result.status == "error", result
    assert result.extras["error_code"] == "invalid_params"
    assert recorder.commands == []
    assert await _approval_count() == before


@pytest.mark.parametrize(
    "schema",
    [
        BIND9_RECORD_GET_PARAMETER_SCHEMA,
        BIND9_RECORD_ADD_PARAMETER_SCHEMA,
        BIND9_RECORD_REMOVE_PARAMETER_SCHEMA,
        BIND9_RECORD_DELETE_PARAMETER_SCHEMA,
    ],
)
def test_every_record_op_uses_the_one_name_rule(schema: dict[str, Any]) -> None:
    assert (
        schema["properties"]["fqdn"]["pattern"]
        == BIND9_RECORD_GET_PARAMETER_SCHEMA["properties"]["fqdn"]["pattern"]
    )


@pytest.mark.parametrize("value", _REFUSED_NAMES)
def test_the_rule_refuses_the_name(value: str) -> None:
    with pytest.raises(ValueError, match="must be a DNS name"):
        ensure_dns_name(value, field="fqdn")


@pytest.mark.parametrize("value", [*_PLAIN_NAMES, "_dmarc.example.test", "xn--bcher-kva.test"])
def test_the_rule_keeps_the_name(value: str) -> None:
    assert ensure_dns_name(value, field="fqdn") == value


@pytest.mark.parametrize("fqdn", ["@ns1.example.test", "-x", "www.example.test\n"])
async def test_record_get_handler_refuses_before_building_a_command(fqdn: str) -> None:
    connector = _RecordingBind9Connector()
    with pytest.raises(ValueError, match="must be a DNS name"):
        await bind9_record_get(connector, None, {"fqdn": fqdn})
    assert connector.commands == []


async def test_apply_views_handler_refuses_before_any_command() -> None:
    connector = _RecordingBind9Connector()
    fingerprint = AsyncMock()
    with (
        patch.object(connector, "fingerprint", fingerprint),
        pytest.raises(ValueError, match="must be a DNS name"),
    ):
        await bind9_config_apply_views(
            connector, None, {"files": {"a.conf": "x\n"}, "verify_fqdn": "-x"}
        )
    assert connector.commands == []
    assert fingerprint.await_count == 0


@pytest.mark.parametrize("prop", _NAME_PROPERTIES)
@pytest.mark.parametrize(
    "value", [*_REFUSED_NAMES, *_PLAIN_NAMES, "_dmarc.example.test", "xn--bcher-kva.test"]
)
def test_the_schema_accepts_exactly_what_the_handler_accepts(
    prop: dict[str, Any], value: str
) -> None:
    validator = jsonschema.Draft202012Validator(prop)
    try:
        ensure_dns_name(value, field="fqdn")
    except ValueError:
        handler_ok = False
    else:
        handler_ok = True
    assert validator.is_valid(value) is handler_ok


_RECORD_WRITES = [
    (bind9_record_add, {"ip": "192.0.2.10"}),
    (bind9_record_remove, {}),
    (bind9_record_delete, {"type": "A", "rdata": "192.0.2.10"}),
]


@pytest.mark.parametrize(("handler", "extra"), _RECORD_WRITES)
@pytest.mark.parametrize("fqdn", ["-x", "www.example.test\n"])
async def test_record_write_handlers_refuse_before_any_command(
    handler: Any, extra: dict[str, Any], fqdn: str
) -> None:
    connector = _RecordingBind9Connector()
    resolve_secret = AsyncMock(return_value={"sudo_password": "pw"})
    with (
        patch.object(connector, "_resolve_secret", resolve_secret),
        pytest.raises(ValueError, match="must be a DNS name"),
    ):
        await handler(connector, None, {"fqdn": fqdn, **extra})
    assert connector.commands == []
    assert resolve_secret.await_count == 0


@pytest.mark.parametrize(
    "check",
    [
        _dig_add_verify("IN", "192.0.2.10", "A"),
        _dig_remove_verify("IN"),
        _dig_value_absent_verify("IN", "A", "192.0.2.10"),
    ],
)
def test_record_write_checks_put_the_name_after_q(check: str) -> None:
    assert "dig @localhost -q IN " in check
    assert "dig @localhost IN " not in check


@pytest.mark.parametrize("source", [None, "192.0.2.53"])
async def test_apply_views_check_puts_the_name_after_q(source: str | None) -> None:
    connector = _RecordingBind9Connector()
    atomic = AsyncMock(return_value=MagicMock(state_before="", state_after=""))
    fingerprint = AsyncMock(return_value=MagicMock(extras={}))
    params: dict[str, Any] = {"files": {"named.conf.local": "// x\n"}, "verify_fqdn": "IN"}
    if source is not None:
        params["verify_source"] = source
    with (
        patch.object(connector, "fingerprint", fingerprint),
        patch.object(connector, "_resolve_secret", AsyncMock(return_value={"password": "pw"})),
        patch.object(
            connector,
            "_run_command",
            AsyncMock(return_value=_proc("/etc/bind\n/etc/bind/named.conf.local\n")),
        ),
        patch("meho_backplane.connectors.bind9.ops_config.atomic_apply", atomic),
    ):
        await bind9_config_apply_views(connector, None, params)
    verify = atomic.await_args.kwargs["verify_command"]
    assert " -q IN +short" in verify
