# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""An operation that sends a secret still shows the text MEHO wrote itself.

The dispatcher hides every vendor text of such an operation. A sentence that
MEHO or a connector wrote itself holds no vendor text, so an error type that
has the ``ConnectorOwnMessage`` mark keeps its ``exception_message``. A
plain error type and every vendor field stay hidden as before.
"""

from __future__ import annotations

import ast
import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import httpx
import meho_connector_kit as kit
import pytest
from sqlalchemy import select

import meho_backplane
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors.base import Connector, ConnectorOwnMessage
from meho_backplane.connectors.linux import LINUX_OPS, LinuxSshConnector
from meho_backplane.connectors.linux.ops_write import (
    LinuxWriteError,
    LinuxWriteOwnMessageError,
    _resolve_sudo_password,
    linux_file_write,
)
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.rke2 import ops_snapshot as rke2_snapshot
from meho_backplane.connectors.rke2 import ops_write as rke2_write
from meho_backplane.connectors.rke2.ops import RKE2_OPS
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.operations import dispatch, register_typed_operation, reset_dispatcher_caches
from meho_backplane.operations._errors import MESSAGE_SOURCE_KEY, result_connector_error
from meho_backplane.operations._vendor_text import (
    VENDOR_TEXT_WITHHELD,
    sends_secret,
    withhold_vendor_text,
)
from meho_backplane.settings import get_settings

_SECRET_TAGS = ["license", "license-key"]
_OP = "vmware.license.list"
_OWN_TEXT = "the MEHO account may not read licences; check its rights on the target"
# Made up, and not secret-shaped, so only the rule under test can keep it out.
_VENDOR_TEXT = "the value quokka-" + "7781-zebra-pass is not valid"


class _OwnMessageError(ConnectorOwnMessage, RuntimeError):
    pass


def test_own_message_of_a_secret_op_is_shown() -> None:
    built = result_connector_error(_OP, _OwnMessageError(_OWN_TEXT), 1.0)

    out = withhold_vendor_text(built, op_id=_OP, tags=_SECRET_TAGS)

    assert out.extras["exception_message"] == _OWN_TEXT
    assert out.extras["exception_class"] == "_OwnMessageError"
    assert VENDOR_TEXT_WITHHELD not in out.model_dump_json()


def test_kit_mark_keeps_own_message_and_hides_vendor_fields() -> None:
    class _PackageError(kit.ConnectorOwnMessage, RuntimeError):
        pass

    first = result_connector_error(_OP, _PackageError(_OWN_TEXT), 1.0)
    built = first.model_copy(update={"extras": {**first.extras, "upstream_message": _VENDOR_TEXT}})

    out = withhold_vendor_text(built, op_id=_OP, tags=_SECRET_TAGS)

    assert kit.ConnectorOwnMessage is ConnectorOwnMessage
    assert out.extras["exception_message"] == _OWN_TEXT
    assert out.extras["upstream_message"] == VENDOR_TEXT_WITHHELD
    assert "quokka" not in out.model_dump_json()


def test_vendor_message_of_a_secret_op_stays_hidden() -> None:
    built = result_connector_error(_OP, RuntimeError(_VENDOR_TEXT), 1.0)
    assert "quokka" in built.model_dump_json()  # control: the builder copies it

    out = withhold_vendor_text(built, op_id=_OP, tags=_SECRET_TAGS)

    assert out.extras["exception_message"] == VENDOR_TEXT_WITHHELD
    assert "quokka" not in out.model_dump_json()


def test_vendor_fields_stay_hidden_next_to_an_own_message() -> None:
    first = result_connector_error(_OP, _OwnMessageError(_OWN_TEXT), 1.0)
    built = first.model_copy(update={"extras": {**first.extras, "upstream_message": _VENDOR_TEXT}})

    out = withhold_vendor_text(built, op_id=_OP, tags=_SECRET_TAGS)

    assert out.extras["exception_message"] == _OWN_TEXT
    assert out.extras["upstream_message"] == VENDOR_TEXT_WITHHELD


def test_own_message_of_a_plain_op_is_unchanged() -> None:
    built = result_connector_error("op", _OwnMessageError(_OWN_TEXT), 1.0)
    assert withhold_vendor_text(built, op_id="op", tags=["accounts"]) is built


@pytest.mark.asyncio
async def test_linux_sudo_refusal_shows_meho_reason_on_a_secret_op() -> None:
    class _Connector:
        async def _resolve_secret(self, target: object, operator: object) -> dict[str, str]:
            return {"private_key": "x"}  # no sudo_password and no password

    with pytest.raises(LinuxWriteOwnMessageError) as raised:
        await _resolve_sudo_password(_Connector(), object(), None)  # type: ignore[arg-type]

    built = result_connector_error("linux.script.run", raised.value, 1.0)
    out = withhold_vendor_text(built, op_id="linux.script.run", tags=None)

    assert out.extras["exception_class"] == "LinuxWriteOwnMessageError"
    assert "sudo_password" in out.extras["exception_message"]
    assert VENDOR_TEXT_WITHHELD not in out.model_dump_json()


def test_other_linux_write_errors_stay_hidden() -> None:
    built = result_connector_error("linux.script.run", LinuxWriteError(_VENDOR_TEXT), 1.0)
    out = withhold_vendor_text(built, op_id="linux.script.run", tags=None)
    assert out.extras["exception_message"] == VENDOR_TEXT_WITHHELD


class _NoSudoSecretConnector:
    async def _resolve_secret(self, target: object, operator: object) -> dict[str, str]:
        return {"private_key": "x"}  # no sudo_password and no password


@pytest.mark.asyncio
async def test_rke2_write_sudo_refusal_shows_meho_reason_on_a_secret_op() -> None:
    with pytest.raises(rke2_write.Rke2WriteOwnMessageError) as raised:
        await rke2_write._resolve_sudo_password(_NoSudoSecretConnector(), object(), None)  # type: ignore[arg-type]

    built = result_connector_error("rke2.token.rotate", raised.value, 1.0)
    out = withhold_vendor_text(built, op_id="rke2.token.rotate", tags=_SECRET_TAGS)

    assert out.extras["exception_class"] == "Rke2WriteOwnMessageError"
    assert "sudo_password" in out.extras["exception_message"]
    assert VENDOR_TEXT_WITHHELD not in out.model_dump_json()


def test_rke2_snapshot_sudo_refusal_shows_meho_reason_on_a_secret_op() -> None:
    error = rke2_snapshot.Rke2SnapshotNoSudoError("this operation needs root; no sudo credential")
    built = result_connector_error("rke2.etcd-snapshot.save", error, 1.0)

    out = withhold_vendor_text(built, op_id="rke2.etcd-snapshot.save", tags=_SECRET_TAGS)

    assert out.extras["exception_message"] == str(error)
    assert issubclass(
        rke2_snapshot.Rke2SnapshotNoSudoError, rke2_snapshot.Rke2SnapshotPreconditionError
    )


def test_rke2_snapshot_ops_do_not_send_a_secret() -> None:
    snapshot_ops = [op for op in RKE2_OPS if op.op_id.startswith("rke2.etcd-snapshot.")]

    assert snapshot_ops
    assert not any(sends_secret(op.op_id, list(op.tags)) for op in snapshot_ops)


def test_other_rke2_write_errors_stay_hidden() -> None:
    for error in (
        rke2_write.Rke2WriteError(_VENDOR_TEXT),
        rke2_write.Rke2WriteSafetyError(_VENDOR_TEXT),
        rke2_snapshot.Rke2SnapshotPreconditionError(_VENDOR_TEXT),
        rke2_snapshot.Rke2SnapshotError(_VENDOR_TEXT),
    ):
        built = result_connector_error("rke2.token.rotate", error, 1.0)
        out = withhold_vendor_text(built, op_id="rke2.token.rotate", tags=_SECRET_TAGS)
        assert out.extras["exception_message"] == VENDOR_TEXT_WITHHELD


def test_a_secret_shaped_value_in_an_own_message_is_still_cleaned() -> None:
    secret = "hunter2-" + "quokka-pass"
    built = result_connector_error(_OP, _OwnMessageError(f"login failed: password={secret}"), 1.0)

    out = withhold_vendor_text(built, op_id=_OP, tags=_SECRET_TAGS)

    assert out.extras["exception_message"].startswith("login failed: ")
    assert secret not in out.model_dump_json()


class _MarkedHttpError(ConnectorOwnMessage, httpx.HTTPStatusError):
    pass


def test_a_marked_http_error_stays_hidden() -> None:
    request = httpx.Request("POST", "https://appliance.example.test/api/licences")
    response = httpx.Response(500, text=_VENDOR_TEXT, request=request)
    built = result_connector_error(
        _OP, _MarkedHttpError(_VENDOR_TEXT, request=request, response=response), 1.0
    )
    assert MESSAGE_SOURCE_KEY not in built.extras

    out = withhold_vendor_text(built, op_id=_OP, tags=_SECRET_TAGS)

    assert out.extras["exception_message"] == VENDOR_TEXT_WITHHELD
    assert "quokka" not in out.model_dump_json()


# ---------------------------------------------------------------------------
# Every error type in the core that carries the mark
# ---------------------------------------------------------------------------

#: Each error type in ``meho_backplane`` whose message is shown on an operation
#: that sends a secret. A new one fails the test below until it is added here,
#: so each new one is seen in review.
_MARKED_TYPES = {
    "LinuxWriteOwnMessageError",
    # secret.move: a fixed sentence about a deleted sink version.
    "SecretMergeDeletedVersionError",
    # secret.move: target name, op id and MEHO's policy reason; no vendor text.
    "VaultTargetRefusedError",
    # secret.move: target names and ids, the approved one and the one found now.
    "VaultTargetChangedError",
    # secret.move: the target name as typed; no vendor text.
    "VaultTargetNotFoundError",
    # secret.move: Linux target name, id, host and port, the approved and the found ones.
    "LinuxTargetChangedError",
    # secret.move: Keycloak target name, id and host, the approved and the found ones.
    "KeycloakTargetChangedError",
    # secret.move: a fixed sentence with the field name at most; no Vault text.
    "SecretSinkChangedError",
    # secret.move: fixed sentences about a refused merge write; no Vault text.
    "SecretMergeChangedError",
    "SecretMergeRefusedError",
    "Rke2SnapshotNoSudoError",
    "Rke2WriteOwnMessageError",
    # profiled login: a fixed sentence with the HTTP status only; no address.
    "SessionLoginRedirectError",
    # Keycloak: a fixed sentence about a refused read of the managed realm (HTTP 403).
    "ManagedRealmReadRefusedError",
    # vault.auth.userpass.write: the login name and the KV place; no value, no Vault text.
    "PasswordStoredNotSetError",
    # bind9.record.add: fixed sentences about a refused zone edit; no zone data, no value.
    "ZoneEditRefusedError",
    # Vault: a fixed sentence about a redirect it did not follow; no address.
    "VaultRedirectError",
    # wsfc.witness.set: a fixed sentence with a reason code; no cluster text.
    "WitnessChangeRefusedError",
    # Loki / Tempo / Proxmox: a fixed sentence about an answer in the wrong shape.
    "LokiAnswerError",
    "TempoAnswerError",
    "ProxmoxAnswerError",
    # Harbor lists: a fixed sentence with the page limit at most; no vendor text.
    "HarborListError",
    # Harbor / Kubernetes: a fixed sentence about a '.' or '..' path value; no value.
    "HarborPathValueError",
    "KubernetesPathValueError",
}


def _base_names(node: ast.ClassDef) -> set[str]:
    names = set()
    for base in node.bases:
        if isinstance(base, ast.Name):
            names.add(base.id)
        elif isinstance(base, ast.Attribute):
            names.add(base.attr)
    return names


def test_every_marked_error_type_in_the_core_is_listed() -> None:
    classes: list[tuple[str, set[str]]] = []
    for path in Path(meho_backplane.__file__).parent.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        classes += [(n.name, _base_names(n)) for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]
    marked = {"ConnectorOwnMessage"}
    while True:
        more = {name for name, bases in classes if bases & marked} - marked
        if not more:
            break
        marked |= more

    assert marked - {"ConnectorOwnMessage"} == _MARKED_TYPES


# ---------------------------------------------------------------------------
# Through the dispatcher: the answer and the audit row
# ---------------------------------------------------------------------------

_TENANT = UUID("00000000-0000-0000-0000-00000000a6b1")
_DISPATCH_OP = "demo.licence.assign"
_DISPATCH_TAGS = ["license", "license-key"]


@pytest.fixture
def _dispatch_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    reset_dispatcher_caches()
    clear_registry()
    yield
    reset_dispatcher_caches()
    clear_registry()
    get_settings.cache_clear()


class _DemoConnector(Connector):
    product = "demo"
    version = "1.x"
    impl_id = "demo"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> Any:  # type: ignore[override]
        raise NotImplementedError


class _Fingerprint:
    version = None


class _Target:
    def __init__(self) -> None:
        self.product = "demo"
        self.fingerprint = _Fingerprint()
        self.preferred_impl_id: str | None = None
        self.id = uuid.uuid4()
        self.tenant_id = _TENANT
        self.name = "demo-target"
        self.host = "demo.example.test"
        self.port = 443
        self.auth_model = "shared_service_account"


async def _raising_handler(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    raise _OwnMessageError(_OWN_TEXT)


async def _returning_handler(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return OperationResult(
        status="error",
        op_id=_DISPATCH_OP,
        error="connector_error: RuntimeError",
        duration_ms=0.0,
        extras={
            "error_code": "connector_error",
            "exception_message": _VENDOR_TEXT,
            MESSAGE_SOURCE_KEY: "meho",
        },
    )


async def _dispatch(
    handler: Any, op_id: str = _DISPATCH_OP, tags: list[str] = _DISPATCH_TAGS
) -> tuple[Any, dict[str, Any]]:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    register_connector_v2(product="demo", version="", impl_id="", cls=_DemoConnector)
    await register_typed_operation(
        product="demo",
        version="1.x",
        impl_id="demo",
        op_id=op_id,
        handler=handler,
        summary="Demo op that sends a licence key.",
        description="Demo op for the own-message rule.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=embedding,
        safety_level="safe",
        tags=tags,
    )
    operator = Operator(
        sub="op-own-message",
        name="Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    # A credential operation waits for a person: this is the run after the
    # approval (the approval-queue resume sets ``_approved``).
    result = await dispatch(
        operator=operator,
        connector_id="demo-1.x",
        op_id=op_id,
        target=_Target(),
        params={},
        _approved=True,
    )
    async with get_sessionmaker()() as session:
        rows = (
            (await session.execute(select(AuditLog).where(AuditLog.path == op_id))).scalars().all()
        )
    assert len(rows) == 1
    return result, rows[0].payload


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
async def test_dispatch_shows_a_raised_own_message_in_the_answer_and_the_audit_row() -> None:
    result, payload = await _dispatch(_raising_handler)

    assert result.status == "error"
    assert result.extras["exception_message"] == _OWN_TEXT
    assert payload["error"]["exception_message"] == _OWN_TEXT
    assert result.extras[MESSAGE_SOURCE_KEY] == "meho"


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
async def test_dispatch_hides_vendor_text_of_a_returned_result_that_claims_the_mark() -> None:
    result, payload = await _dispatch(_returning_handler)

    assert result.status == "error"
    assert result.extras["exception_message"] == VENDOR_TEXT_WITHHELD
    assert payload["error"]["exception_message"] == VENDOR_TEXT_WITHHELD
    assert MESSAGE_SOURCE_KEY not in result.extras
    assert "quokka" not in result.model_dump_json()
    assert "quokka" not in str(payload)


_REFUSED_URL = "https://appliance.example.test/api/licences/quokka-path"


async def _raising_marked_403(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    """A marked HTTP 403 whose own text holds the URL and the vendor's words."""
    request = httpx.Request("POST", _REFUSED_URL)
    response = httpx.Response(403, json={"message": _VENDOR_TEXT}, request=request)
    raise _MarkedHttpError(f"{_REFUSED_URL}: {_VENDOR_TEXT}", request=request, response=response)


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
async def test_dispatch_never_shows_the_own_text_of_a_marked_403() -> None:
    """Only a fixed sentence of the error class goes into the 403 ``error``."""
    result, payload = await _dispatch(_raising_marked_403)

    assert result.status == "error"
    assert result.extras["error_code"] == "connector_http_403"
    assert (result.error or "").startswith("connector_http_403: the upstream returned HTTP 403")
    assert "quokka" not in result.model_dump_json()
    assert "quokka" not in str(payload)


_CLASS_SENTENCE = "the MEHO account may not list accounts on this target; check its rights"


class _MarkedHttpErrorWithClassSentence(ConnectorOwnMessage, httpx.HTTPStatusError):
    OWN_TEXT = _CLASS_SENTENCE


# Made up at run time. No word here is caught by another hide rule, so only
# the 403 rule under test can keep these values out of the answer.
_TAIL = uuid.uuid4().hex[:8]
_PATH_WORD = f"wombat-{_TAIL}"
_QUERY_VALUE = f"kiwi-{_TAIL}"
_MADE_UP_VENDOR_WORDS = f"the platypus-{_TAIL} refused the walrus"
_URL_WITH_QUERY = f"https://appliance.example.test/api/{_PATH_WORD}?filter={_QUERY_VALUE}"


async def _raising_marked_403_with_class_sentence(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    """A marked HTTP 403 whose class names a sentence; its own text holds the URL."""
    request = httpx.Request("GET", _URL_WITH_QUERY)
    response = httpx.Response(403, request=request)
    raise _MarkedHttpErrorWithClassSentence(
        f"{_URL_WITH_QUERY}: {_MADE_UP_VENDOR_WORDS}", request=request, response=response
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
async def test_dispatch_of_a_marked_403_uses_the_class_sentence_not_the_error_text() -> None:
    """The 403 ``error`` gives the sentence the error class names, never the error's own text."""
    result, payload = await _dispatch(
        _raising_marked_403_with_class_sentence, op_id="demo.account.list", tags=["accounts"]
    )

    assert result.status == "error"
    assert result.extras["error_code"] == "connector_http_403"
    assert result.error == f"connector_http_403: {_CLASS_SENTENCE}"
    answer = result.model_dump_json()
    audit_row = json.dumps(payload)
    for made_up in (_URL_WITH_QUERY, _PATH_WORD, _QUERY_VALUE, _MADE_UP_VENDOR_WORDS):
        assert made_up not in answer
        assert made_up not in audit_row


_RKE2_ROTATE = next(op for op in RKE2_OPS if op.op_id == "rke2.token.rotate")


async def _rke2_rotate_without_sudo(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return await rke2_write.rke2_token_rotate(_NoSudoSecretConnector(), target, params, operator)  # type: ignore[arg-type]


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
async def test_dispatch_of_rke2_token_rotate_without_sudo_is_an_error_with_its_reason() -> None:
    tags = list(_RKE2_ROTATE.tags)
    assert sends_secret(_RKE2_ROTATE.op_id, tags)

    result, payload = await _dispatch(
        _rke2_rotate_without_sudo, op_id=_RKE2_ROTATE.op_id, tags=tags
    )

    assert result.status == "error"
    assert result.extras["exception_class"] == "Rke2WriteOwnMessageError"
    assert "no sudo_password / password" in result.extras["exception_message"]
    assert payload["error"]["exception_message"] == result.extras["exception_message"]
    assert VENDOR_TEXT_WITHHELD not in result.model_dump_json()


_FILE_WRITE = next(op for op in LINUX_OPS if op.op_id == "linux.file.write")


_SAMPLE_WRITE_PATH = "/etc/app/sample-payroll-export.conf"
_SAMPLE_FILE_NAME = "sample-payroll-export"


async def _file_write_with_host_output(
    operator: Operator, target: Any, stdout: str, exit_status: int
) -> Any:
    connector = LinuxSshConnector()
    proc = MagicMock(stdout=stdout, stderr="", exit_status=exit_status)
    secret = {"username": "root", "sudo_password": "not-a-real-sudo-pass"}
    with (
        patch.object(connector, "_resolve_secret", AsyncMock(return_value=secret)),
        patch(
            "meho_backplane.connectors.linux.ops_write.run_remote_bash_with_sudo",
            AsyncMock(return_value=proc),
        ),
    ):
        return await linux_file_write(
            connector,
            target,
            {"path": _SAMPLE_WRITE_PATH, "content": "x", "validate_command": "false"},
            operator,
        )


async def _file_write_backup_copy_failed(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_BACKUP_FAILED===\n", 4
    )


async def _file_write_backup_place_is_a_folder(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_BACKUP_IS_FOLDER===\n", 4
    )


async def _file_write_restore_failed(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_RESTORE_FAILED===\n", 5
    )


async def _file_write_restore_failed_folder(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_RESTORE_FAILED_FOLDER===\n", 5
    )


async def _file_write_restore_failed_nothing(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_RESTORE_FAILED_NOTHING===\n", 5
    )


async def _file_write_path_not_a_regular_file(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_NOT_A_REGULAR_FILE===\n", 4
    )


async def _file_write_keep_failed(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return await _file_write_with_host_output(operator, target, "===MEHO_WRITE_KEEP_FAILED===\n", 4)


async def _file_write_remove_failed(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_REMOVE_FAILED===\n", 5
    )


async def _file_write_remove_failed_folder(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_REMOVE_FAILED_FOLDER===\n", 5
    )


async def _file_write_backup_not_placed(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_BACKUP_NOT_PLACED===\n", 6
    )


async def _file_write_no_lock_tool(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_NO_LOCK_TOOL===\n", 4
    )


async def _file_write_no_lock_file(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_NO_LOCK_FILE===\n", 4
    )


async def _file_write_busy(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return await _file_write_with_host_output(operator, target, "===MEHO_WRITE_BUSY===\n", 4)


async def _file_write_keep_not_removed(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_KEEP_NOT_REMOVED===\n", 6
    )


async def _file_write_outside_roots(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_OUTSIDE_ROOTS===\n", 4
    )


async def _file_write_is_lock_file(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_IS_LOCK_FILE===\n", 4
    )


#: A folder name in the output of the host, next to the status line.
_HOST_FOLDER_NAME = "/srv/app/release-a"

_KEPT_IN_FOLDER = (
    "in the folder where the write started, a file whose name starts with .meho-keep. "
    "holds the old content"
)


async def _file_write_restore_failed_with_a_folder_name_from_the_host(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    stdout = f"{_HOST_FOLDER_NAME}\n===MEHO_WRITE_RESTORE_FAILED_FOLDER===\n"
    return await _file_write_with_host_output(operator, target, stdout, 5)


async def _file_write_restore_failed_copy_gone(
    operator: Operator, target: Any, params: dict[str, Any]
) -> Any:
    stdout = "===MEHO_WRITE_KEPT_GONE===\n===MEHO_WRITE_RESTORE_FAILED_NOTHING===\n"
    return await _file_write_with_host_output(operator, target, stdout, 5)


async def _file_write_control_sign(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    return await _file_write_with_host_output(
        operator, target, "===MEHO_WRITE_CONTROL_SIGN===\n", 4
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
@pytest.mark.parametrize(
    ("handler", "sentence"),
    [
        (
            _file_write_backup_copy_failed,
            "backup failed: the copy of the file could not be made, so the file was not changed",
        ),
        (
            _file_write_backup_place_is_a_folder,
            "backup failed: the backup place of this file is a folder, so the file was not changed",
        ),
        (
            _file_write_restore_failed,
            "validate failed and the old content could not be put back: MEHO has not checked "
            "what the file holds now, and " + _KEPT_IN_FOLDER,
        ),
        (
            _file_write_restore_failed_folder,
            "validate failed and the old content could not be put back: a folder has the "
            "name of the file now, and " + _KEPT_IN_FOLDER,
        ),
        (
            _file_write_restore_failed_nothing,
            "validate failed and the old content could not be put back: nothing has the "
            "name of the file now, and " + _KEPT_IN_FOLDER,
        ),
        (
            _file_write_path_not_a_regular_file,
            "the path is a link, a folder or another thing that is not a regular file, so "
            "nothing was changed",
        ),
        (
            _file_write_keep_failed,
            "the old content could not be kept for the time of the check, so the file was "
            "not changed",
        ),
        (
            _file_write_remove_failed,
            "validate failed and the new file could not be removed: MEHO has not checked "
            "what the file holds now",
        ),
        (
            _file_write_remove_failed_folder,
            "validate failed and the new file could not be removed: a folder has the name "
            "of the file now",
        ),
        (
            _file_write_backup_not_placed,
            "the new content is written and the check passed, but the backup could not be "
            "put in its place: " + _KEPT_IN_FOLDER,
        ),
        (
            _file_write_no_lock_tool,
            "the host has no flock tool, and a write needs it to keep two writes to one host "
            "apart, so nothing was changed",
        ),
        (
            _file_write_no_lock_file,
            "the lock file of linux.file.write on the host (/root/.meho-file-write.lock) "
            "could not be opened for writing, so nothing was changed",
        ),
        (
            _file_write_busy,
            "another linux.file.write to this host is running, so nothing was changed",
        ),
        (
            _file_write_keep_not_removed,
            "the new content is in place and the check passed, but a copy of the old content "
            "could not be removed: " + _KEPT_IN_FOLDER,
        ),
        (
            _file_write_outside_roots,
            "a link in the path leads to a folder outside the write roots, so nothing was changed",
        ),
        (
            _file_write_is_lock_file,
            "the path leads to the lock file of linux.file.write or to its folder, so nothing "
            "was changed",
        ),
        (
            _file_write_restore_failed_with_a_folder_name_from_the_host,
            "validate failed and the old content could not be put back: a folder has the "
            "name of the file now, and " + _KEPT_IN_FOLDER,
        ),
        (
            _file_write_restore_failed_copy_gone,
            "validate failed and the old content could not be put back: nothing has the "
            "name of the file now, and the copy of the old content that MEHO saved in the "
            "folder where the write started is gone",
        ),
        (
            _file_write_control_sign,
            "the real path of the folder of the file, or of a write root, holds a line "
            "break or another control sign, so nothing was changed",
        ),
    ],
    ids=[
        "backup-copy-failed",
        "backup-place-is-a-folder",
        "restore-failed",
        "restore-failed-folder",
        "restore-failed-nothing",
        "path-not-a-regular-file",
        "keep-failed",
        "remove-failed",
        "remove-failed-folder",
        "backup-not-placed",
        "no-lock-tool",
        "no-lock-file",
        "busy",
        "keep-not-removed",
        "outside-roots",
        "is-lock-file",
        "restore-failed-folder-name-from-the-host",
        "restore-failed-copy-gone",
        "control-sign",
    ],
)
async def test_dispatch_of_file_write_errors_shows_the_fixed_sentence_and_no_path(
    handler: Any, sentence: str
) -> None:
    tags = list(_FILE_WRITE.tags)
    assert sends_secret(_FILE_WRITE.op_id, tags)

    result, payload = await _dispatch(handler, op_id=_FILE_WRITE.op_id, tags=tags)

    assert result.status == "error"
    assert result.extras["exception_class"] == "LinuxWriteOwnMessageError"
    assert result.extras["exception_message"] == sentence
    assert payload["error"]["exception_message"] == result.extras["exception_message"]
    assert VENDOR_TEXT_WITHHELD not in result.model_dump_json()
    assert _SAMPLE_FILE_NAME not in (result.error or "")
    assert _SAMPLE_FILE_NAME not in json.dumps(result.extras)
    assert _SAMPLE_FILE_NAME not in json.dumps(payload["error"])
    assert _HOST_FOLDER_NAME not in result.model_dump_json()
    assert _HOST_FOLDER_NAME not in json.dumps(payload)


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
async def test_dispatch_of_a_file_write_that_found_another_write_says_the_next_step() -> None:
    tags = list(_FILE_WRITE.tags)

    result, _payload = await _dispatch(_file_write_busy, op_id=_FILE_WRITE.op_id, tags=tags)

    assert result.status == "error"
    assert result.extras["exception_message"] == (
        "another linux.file.write to this host is running, so nothing was changed"
    )
    assert result.extras["remediation"] == "Send the same call again."
    assert result.extras[MESSAGE_SOURCE_KEY] == "meho"
