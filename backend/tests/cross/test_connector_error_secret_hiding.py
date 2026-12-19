# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Built-in connectors keep a made-up secret out of every error answer.

Two checks:

* **Code scan.** Every module of the built-in connectors is read. The text
  of an error a connector builds must not read the raw body of an answer
  (``.text``, ``.content``, ``.json()``, ``.read()``), directly or through a
  local name. The vendor's text may travel only in ``upstream_message=``:
  the dispatcher cleans that field before it reaches an answer or an
  audit row.
* **Dispatch.** A connector raises the error of each failure path (HTTP
  401, 403, 422, 500, a broken body, an SSH command, an SQL driver, the
  Kubernetes API) with a made-up secret in the shape a vendor really sends
  it. The answer, the audit row and the log lines must not hold the secret.

A negative test turns the hiding off and shows that the check then fails.
"""

from __future__ import annotations

import ast
import importlib
import json
import pkgutil
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import respx
import structlog
from kubernetes_asyncio.client.exceptions import ApiException
from sqlalchemy import select

import meho_backplane.connectors as connectors_package
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.connectors.base import Connector, ConnectorUpstreamError
from meho_backplane.connectors.github.session import (
    GitHubInstallationTokenMintError,
    exchange_jwt_for_installation_token,
)
from meho_backplane.connectors.hetzner_robot import HetznerRobotConnector
from meho_backplane.connectors.registry import clear_registry, register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog
from meho_backplane.operations import (
    _errors,
    dispatch,
    dispatcher,
    register_typed_operation,
    reset_dispatcher_caches,
)
from meho_backplane.settings import get_settings

_ROOT = Path(connectors_package.__file__).parent

# --- code scan -----------------------------------------------------------------

#: Attributes and methods that read the raw body of an answer.
_BODY_ATTRS = frozenset({"text", "content"})
_BODY_METHODS = frozenset({"json", "read", "aread"})
#: Calls whose answer is only the shape of a value, never its text.
_SHAPE_CALLS = frozenset({"type", "len", "isinstance", "bool"})
#: A module without one of these texts reads no body; the scan skips it.
_BODY_MARKS = (".text", ".content", ".json(", ".read(", ".aread(", "response_text(")
#: The one keyword that may carry the vendor's text: the dispatcher cleans it.
_CLEANED_KEYWORD = "upstream_message"


def _body_reads(node: ast.AST, tainted: set[str]) -> list[str]:
    """The body reads in *node*: direct ones and local names that hold one."""
    found: list[str] = []
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.Call):
            func = current.func
            if isinstance(func, ast.Name) and func.id in _SHAPE_CALLS:
                continue
            if isinstance(func, ast.Attribute) and func.attr == "keys":
                continue
            if isinstance(func, ast.Attribute) and func.attr in _BODY_METHODS:
                found.append(ast.unparse(current))
            if isinstance(func, ast.Name) and func.id == "response_text":
                found.append(ast.unparse(current))
        if isinstance(current, ast.Attribute) and current.attr in _BODY_ATTRS:
            found.append(ast.unparse(current))
        if isinstance(current, ast.Name) and current.id in tainted:
            found.append(current.id)
        stack.extend(ast.iter_child_nodes(current))
    return found


def _tainted_names(function: ast.AST) -> set[str]:
    """Local names in *function* that get a value read from an answer's body."""
    tainted: set[str] = set()
    while True:
        before = len(tainted)
        for node in ast.walk(function):
            if not isinstance(node, ast.Assign | ast.AnnAssign) or node.value is None:
                continue
            if not _body_reads(node.value, tainted):
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                tainted.update(n.id for n in ast.walk(target) if isinstance(n, ast.Name))
        if len(tainted) == before:
            return tainted


def _callee(call: ast.Call) -> str:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    return func.attr if isinstance(func, ast.Attribute) else ""


def body_reads_in_errors(source: str) -> list[str]:
    """Each error built in *source* whose text reads an answer's raw body.

    An error is a call of a name that ends in ``Error`` or ``Exception``.
    The ``upstream_message=`` keyword is left out: the dispatcher cleans it.
    """
    findings: list[str] = []
    if not any(mark in source for mark in _BODY_MARKS):
        return findings
    for function in ast.walk(ast.parse(source)):
        if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        errors = [
            node
            for node in ast.walk(function)
            if isinstance(node, ast.Call) and _callee(node).endswith(("Error", "Exception"))
        ]
        if not errors:
            continue
        tainted = _tainted_names(function)
        for node in errors:
            parts = [*node.args, *(k.value for k in node.keywords if k.arg != _CLEANED_KEYWORD)]
            reads = sorted({r for part in parts for r in _body_reads(part, tainted)})
            if reads:
                findings.append(f"line {node.lineno}: {_callee(node)} reads {', '.join(reads)}")
    return findings


def test_no_built_in_connector_puts_a_raw_body_into_an_error() -> None:
    modules = sorted(_ROOT.rglob("*.py"))
    assert len(modules) > 100, "the scan found too few connector modules"
    findings = [
        f"{path.relative_to(_ROOT)} {finding}"
        for path in modules
        for finding in body_reads_in_errors(path.read_text(encoding="utf-8"))
    ]
    assert not findings, (
        "These errors put the raw body of an answer into their text. A body can "
        "hold a secret. Say the status and the size, read one named field such "
        "as the vendor's message, or pass the body as upstream_message=:\n" + "\n".join(findings)
    )


_LEAKING_SOURCES = {
    "direct": """
def get(resp):
    raise RuntimeError(f"bad answer: {resp.text[:200]}")
""",
    "through a local name": """
async def get(resp):
    excerpt = resp.text.strip()
    raise ValueError(f"bad answer: {excerpt!r}")
""",
    "built and returned": """
def build(resp):
    payload = resp.json()
    return VendorError("refused", detail=str(payload))
""",
    "content bytes": """
def get(resp):
    raise RuntimeError(resp.content.decode())
""",
}


@pytest.mark.parametrize("source", _LEAKING_SOURCES.values(), ids=_LEAKING_SOURCES.keys())
def test_scan_finds_a_raw_body_leak(source: str) -> None:
    """Negative test: the scan fails on each way a raw body can reach an error."""
    assert body_reads_in_errors(source)


_CLEAN_SOURCES = {
    "cleaned keyword": """
def build(exc):
    return VendorError("refused", upstream_message=exc.response.text or None)
""",
    "shape only": """
def get(resp, path):
    payload = resp.json()
    raise ValueError(f"expected a list from {path}, got {type(payload).__name__}")
""",
    "size only": """
def get(resp, path):
    raise RuntimeError(f"Non-JSON response from {path}: {len(resp.content)} bytes")
""",
    "no error": """
def ready(resp):
    return resp.status_code == 200 and "ready" in resp.text
""",
    "empty module": "",
}


@pytest.mark.parametrize("source", _CLEAN_SOURCES.values(), ids=_CLEAN_SOURCES.keys())
def test_scan_passes_clean_error_texts(source: str) -> None:
    assert body_reads_in_errors(source) == []


# --- dispatch ------------------------------------------------------------------

_TENANT_A = uuid.UUID("00000000-0000-0000-0000-0000000a7232")
_TENANT_B = uuid.UUID("00000000-0000-0000-0000-0000000b7232")
_OP = "demo.item.update"
_SECRET_OP = "demo.licence.assign"
_SECRET_TAGS = ["license", "license-key"]
_URL = "https://appliance.example.test/api/items/7"


def _made_up_secret() -> str:
    """A new made-up secret for each test, so no test can pass on another's value."""
    return f"madeup{uuid.uuid4().hex[:12]}"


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
    def __init__(self, tenant_id: uuid.UUID) -> None:
        self.product = "demo"
        self.fingerprint = _Fingerprint()
        self.preferred_impl_id: str | None = None
        self.id = uuid.uuid4()
        self.tenant_id = tenant_id
        self.name = "demo-target"
        self.host = "appliance.example.test"
        self.port = 443
        self.auth_model = "shared_service_account"


#: The error the next dispatch raises. Typed handlers must be module-level.
_STAGED: list[BaseException] = []


async def _raise_staged(operator: Operator, target: Any, params: dict[str, Any]) -> Any:
    raise _STAGED[0]


async def _dispatch(
    exc: BaseException,
    *,
    op_id: str = _OP,
    tags: list[str] | None = None,
    tenant_id: uuid.UUID = _TENANT_A,
) -> tuple[Any, AuditLog, list[dict[str, Any]]]:
    """Dispatch *op_id* once to raise *exc*; return the answer, its audit row and the log lines."""
    _STAGED[:] = [exc]
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    clear_registry()
    register_connector_v2(product="demo", version="", impl_id="", cls=_DemoConnector)
    await register_typed_operation(
        product="demo",
        version="1.x",
        impl_id="demo",
        op_id=op_id,
        handler=_raise_staged,
        summary="Demo op for the error secret check.",
        description="Demo op for the error secret check.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        embedding_service=embedding,
        safety_level="safe",
        tags=tags or ["items"],
    )
    operator = Operator(
        sub=f"op-{tenant_id.hex[-6:]}",
        name="Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
    )
    with structlog.testing.capture_logs() as logs:
        result = await dispatch(
            operator=operator,
            connector_id="demo-1.x",
            op_id=op_id,
            target=_Target(tenant_id),
            params={},
            _approved=True,
        )
    async with get_sessionmaker()() as session:
        rows = (
            (
                await session.execute(
                    select(AuditLog).where(AuditLog.path == op_id, AuditLog.tenant_id == tenant_id)
                )
            )
            .scalars()
            .all()
        )
    assert len(rows) == 1
    return result, rows[0], logs


def assert_hidden(secret: str, result: Any, row: AuditLog, logs: list[dict[str, Any]]) -> None:
    """The made-up *secret* is in no answer field, audit row field or log line."""
    assert result.status == "error"
    assert result.extras.get("error_code"), "an error answer keeps its error_code"
    assert secret not in result.model_dump_json(), "the answer holds the secret"
    assert secret not in json.dumps(row.payload, default=str), "the audit row holds the secret"
    assert secret not in json.dumps(logs, default=str), "a log line holds the secret"


def _http_error(status: int, secret: str, **body: Any) -> httpx.HTTPStatusError:
    request = httpx.Request("PUT", _URL)
    response = httpx.Response(status, request=request, **body)
    return httpx.HTTPStatusError(f"HTTP {status} from {_URL}", request=request, response=response)


def _kubernetes_error(status_body: dict[str, Any]) -> ApiException:
    exc = ApiException(status=403, reason="Forbidden")
    exc.body = json.dumps(status_body)
    return exc


# Each case: the error a built-in connector raises, with the secret where a
# real vendor, SSH command or SQL driver puts it.
_CASES: dict[str, Callable[[str], BaseException]] = {
    "http 401 refused login": lambda s: _http_error(
        401, s, json={"error": "invalid_grant", "client_secret": s}
    ),
    "http 403 message names the token": lambda s: _http_error(
        403, s, json={"message": f"token={s} lacks the scope items:write"}
    ),
    "http 403 password field": lambda s: _http_error(
        403, s, json={"message": "denied", "password": s}
    ),
    "http 422 password field in errors": lambda s: _http_error(
        422,
        s,
        json={"message": "Validation Failed", "errors": [{"field": "x", "password": s}]},
    ),
    "http 500 json secret field": lambda s: _http_error(
        500, s, json={"error": "internal", "api_key": s}
    ),
    "http 500 header echo in text": lambda s: _http_error(
        500, s, text=f"proxy error; request had Authorization: Bearer {s}"
    ),
    "http 502 html page": lambda s: _http_error(
        502, s, text=f"<html><body>bad gateway password={s}</body></html>"
    ),
    "http 500 malformed json": lambda s: _http_error(
        500, s, text='{"message": "half", "token": "' + s
    ),
    "upstream error of a non-httpx client": lambda s: ConnectorUpstreamError(
        "the server refused the call",
        http_status=400,
        upstream_message=json.dumps({"detail": "bad", "secret": s}),
    ),
    "ssh command stderr": lambda s: RuntimeError(
        f"command exited 2: stderr: mysqldump --user=svc --password={s} failed"
    ),
    "sql driver connection string": lambda s: RuntimeError(
        "could not connect to postgresql://svc:" + s + "@db.example.test:5432/app"
    ),
    "http 422 validation error repeats the input": lambda s: _http_error(
        422,
        s,
        json={"detail": [{"loc": ["body", "password"], "msg": "too short", "input": s}]},
    ),
    "kubernetes api status": lambda s: _kubernetes_error(
        {"kind": "Status", "message": f"admission webhook denied: password={s}"}
    ),
}


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
@pytest.mark.parametrize("build", _CASES.values(), ids=_CASES.keys())
async def test_error_answer_and_audit_row_hide_the_secret(
    build: Callable[[str], BaseException],
) -> None:
    secret = _made_up_secret()
    result, row, logs = await _dispatch(build(secret))
    assert_hidden(secret, result, row, logs)


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
@pytest.mark.parametrize("status", [403, 500])
async def test_op_that_sends_a_secret_hides_a_bare_echo(status: int) -> None:
    """A vendor text that repeats the sent secret has no secret shape; it is withheld."""
    secret = _made_up_secret()
    exc = _http_error(status, secret, json={"message": f"the key {secret} is not valid"})
    result, row, logs = await _dispatch(exc, op_id=_SECRET_OP, tags=_SECRET_TAGS)
    assert_hidden(secret, result, row, logs)


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
async def test_second_tenant_gets_its_own_row_and_neither_secret() -> None:
    secret_a, secret_b = _made_up_secret(), _made_up_secret()
    case = _CASES["http 500 json secret field"]
    result_a, row_a, logs_a = await _dispatch(case(secret_a), tenant_id=_TENANT_A)
    result_b, row_b, logs_b = await _dispatch(case(secret_b), tenant_id=_TENANT_B)
    assert row_a.tenant_id == _TENANT_A
    assert row_b.tenant_id == _TENANT_B
    for secret in (secret_a, secret_b):
        assert_hidden(secret, result_a, row_a, logs_a)
        assert_hidden(secret, result_b, row_b, logs_b)


@pytest.mark.asyncio
@pytest.mark.usefixtures("_dispatch_env")
async def test_check_fails_when_the_hiding_is_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """Negative test: with the cleaning turned off, the raw body leaks and the check fails."""
    monkeypatch.setattr(dispatcher, "redact_error_result", lambda result: result)
    # The builders live in submodules of operations/_errors/ and each one
    # imports the cleaner by name, so turn it off in every one of them.
    for info in pkgutil.iter_modules(_errors.__path__):
        module = importlib.import_module(f"{_errors.__name__}.{info.name}")
        if hasattr(module, "_sanitize_free_text"):
            monkeypatch.setattr(module, "_sanitize_free_text", lambda text, cap=256: text)
    secret = _made_up_secret()
    result, row, logs = await _dispatch(_CASES["http 500 json secret field"](secret))
    with pytest.raises(AssertionError, match="holds the secret"):
        assert_hidden(secret, result, row, logs)


# --- broken bodies in the built-in connectors ---------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST"])
async def test_hetzner_robot_broken_body_is_left_out(method: str) -> None:
    secret = _made_up_secret()
    connector = HetznerRobotConnector(credentials_loader=_robot_credentials)
    target = _RobotTarget()
    broken = '{"rescue": {"password": "' + secret
    try:
        async with respx.mock(base_url="https://robot.example.test") as mock:
            mock.route(method=method, path="/boot/1/rescue").respond(200, text=broken)
            with pytest.raises(RuntimeError) as raised:
                if method == "GET":
                    await connector._get_robot_json(target, "/boot/1/rescue")
                else:
                    await connector._post_form(target, "/boot/1/rescue", {"os": "linux"})
    finally:
        await connector.aclose()
    text = str(raised.value)
    assert secret not in text
    assert "Non-JSON response from /boot/1/rescue: HTTP 200" in text
    assert f"{len(broken)} bytes" in text


class _RobotTarget:
    name = "robot-a"
    host = "robot.example.test"
    port = 443
    secret_ref = "hetzner/robot-a"
    auth_model = "shared_service_account"
    id = uuid.UUID(int=7232)
    tenant_id = _TENANT_A


async def _robot_credentials(target: Any, operator: Any) -> dict[str, str]:
    return {"username": "webservice-user", "password": "stub-pass"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "body", "kept"),
    [
        (200, "token-cut", None),
        (500, "<html>proxy page {secret}</html>", None),
        (401, "", "A JSON web token could not be decoded"),
        (403, "", None),
    ],
    ids=["2xx broken body", "5xx html page", "4xx github message", "4xx empty body"],
)
async def test_github_token_mint_error_leaves_the_body_out(
    status: int, body: str, kept: str | None
) -> None:
    secret = _made_up_secret()
    if body == "token-cut":
        content = '{"token": "ghs_' + secret
    elif body:
        content = body.format(secret=secret)
    elif kept:
        content = json.dumps({"message": kept, "token": secret})
    else:
        content = ""

    def _answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, text=content)

    async with httpx.AsyncClient(
        base_url="https://api.github.example.test", transport=httpx.MockTransport(_answer)
    ) as client:
        with pytest.raises(GitHubInstallationTokenMintError) as raised:
            await exchange_jwt_for_installation_token(
                jwt_token="<test-jwt>",
                installation_id="42",
                api_base_url="https://api.github.example.test",
                http_client=client,
            )
    text = str(raised.value)
    assert secret not in text
    assert raised.value.status_code == status
    if kept:
        assert kept in text
