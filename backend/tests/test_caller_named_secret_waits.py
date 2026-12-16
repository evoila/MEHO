# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A call that names its own secret in Vault waits for a person.

An input marked ``x-meho-secret-ref: true`` names a Vault secret that MEHO
reads for the call (:mod:`meho_backplane.operations.secret_ref`). A call
that sets it waits for a person on every call: no standing grant, no agent
rule and no run approval covers it, and a sensor never runs it. The
approval card runs no preview, check or warning of the connector, so MEHO
reads the secret only in the call a person approved. A call that leaves the
input out keeps the rules of the operation.

``k8s.secret.compare_to_ref`` carries the mark on its ``ref`` input, so every
call of it waits. So do the other built-in inputs that name a Vault secret
(:data:`_BUILT_IN_MARKS`). Each call also reads the mark from the schema of
the looked-up operation, so a row read from the database waits without its
registration.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from meho_backplane import op_classes
from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.checks import runner as sensor_runner
from meho_backplane.checks.service import SensorRequiresNoPersonError, _require_read
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict, TenantPolicy
from meho_backplane.gateway.assignment_service import runner_op_refusal
from meho_backplane.op_classes import (
    call_always_waits,
    has_param_rule,
    sets_one_of,
    sets_secret_ref,
    waits_when_set,
)
from meho_backplane.operations import _preview
from meho_backplane.operations._audit import work_ref_var
from meho_backplane.operations._lookup import lookup_descriptor
from meho_backplane.operations._preview import (
    PreviewContext,
    build_card_warnings,
    build_permission_preflight,
    build_proposed_effect,
)
from meho_backplane.operations._validate import policy_gate
from meho_backplane.operations.call_level import call_level
from meho_backplane.operations.op_class_of import descriptor_op_class
from meho_backplane.operations.secret_ref import (
    SECRET_REF_MARKER,
    call_sets_secret_ref,
    secret_ref_inputs,
)
from meho_backplane.operations.service_grants import never_covered_reason
from meho_backplane.operations.typed_register import _check_registration
from meho_backplane.operations.wait_when_set import raise_descriptor_for_params
from meho_backplane.policy.document import document_of, parse_policy_file
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests.test_credential_calls_always_wait import (
    _AGENT,
    _SERVICE,
    _TENANT,
    _agent,
    _name_in_every_grant,
    _register_all,
    _service,
)

_RUN = "run-credential-calls"
_COMPARE = "k8s.secret.compare_to_ref"
_GUEST_READ = "example.guest.file.read"
_OTHER_TENANT = uuid.uuid4()

# A made-up secret, built from parts so no scanner reads it as a real one.
_SECRET = "made-up" + "-guest-password-31"

_GUEST_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "vm": {"type": "string"},
        "path": {"type": "string"},
        "guest_credentials_ref": {"type": "string", SECRET_REF_MARKER: True},
    },
    "required": ["vm", "path"],
}


@pytest.fixture(autouse=True)
def _settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def guest_read(monkeypatch: pytest.MonkeyPatch) -> str:
    """A made-up guest read whose ``guest_credentials_ref`` input carries the mark."""
    monkeypatch.setattr(op_classes, "_SECRET_REF_PARAMS", dict(op_classes._SECRET_REF_PARAMS))
    monkeypatch.setattr(op_classes, "_WAIT_WHEN_SET", dict(op_classes._WAIT_WHEN_SET))
    _check_registration(
        _GUEST_READ, parameter_schema=_GUEST_SCHEMA, safety_level="safe", requires_approval=False
    )
    return _GUEST_READ


def _person(tenant_id: uuid.UUID = _TENANT, *, web: bool = False) -> Operator:
    return Operator(
        sub="op:caller",
        name="Caller",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=tenant_id,
        tenant_role=TenantRole.OPERATOR,
        principal_kind=PrincipalKind.USER,
        web_session=web,
    )


# ---------------------------------------------------------------------------
# The mark in the schema
# ---------------------------------------------------------------------------


def test_a_marked_input_is_found_on_the_input_or_inside_it() -> None:
    nested = {
        "type": "object",
        "properties": {
            "site": {"type": "string"},
            "account": {
                "type": "object",
                "properties": {"path": {"type": "string", SECRET_REF_MARKER: True}},
            },
            "login": {"anyOf": [{"type": "null"}, {"type": "string", SECRET_REF_MARKER: True}]},
        },
    }
    assert secret_ref_inputs("x.op", _GUEST_SCHEMA) == {"guest_credentials_ref"}
    assert secret_ref_inputs("x.op", nested) == {"account", "login"}


@pytest.mark.parametrize(
    "schema",
    [
        {},
        None,
        "not a schema",
        {"type": "object", "properties": {"ref": {"type": "string"}}},
        {"type": "object", "properties": {"ref": {"type": "string", SECRET_REF_MARKER: False}}},
    ],
    ids=["empty", "none", "text", "no-mark", "mark-false"],
)
def test_a_schema_with_no_true_mark_has_no_marked_input(schema: Any) -> None:
    assert secret_ref_inputs("x.op", schema) == frozenset()


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "object", SECRET_REF_MARKER: True, "properties": {"a": {"type": "string"}}},
        {
            "type": "object",
            "properties": {"a": {"type": "string"}},
            "oneOf": [{"properties": {"b": {SECRET_REF_MARKER: True}}}],
        },
        [{SECRET_REF_MARKER: True}],
    ],
    ids=["on-the-schema", "in-a-oneof", "a-list"],
)
def test_a_mark_outside_a_top_level_input_stops_the_registration(schema: Any) -> None:
    with pytest.raises(ValueError, match=SECRET_REF_MARKER):
        _check_registration(
            "x.bad", parameter_schema=schema, safety_level="safe", requires_approval=False
        )


@pytest.mark.parametrize("mark", ["true", 1, None, {}], ids=["text", "number", "null", "map"])
@pytest.mark.parametrize("where", ["on-the-input", "below-a-true-mark", "on-the-schema"])
def test_a_mark_that_is_not_a_bool_stops_the_registration(mark: Any, where: str) -> None:
    schemas = {
        "on-the-input": {"type": "object", "properties": {"ref": {SECRET_REF_MARKER: mark}}},
        "below-a-true-mark": {
            "type": "object",
            "properties": {
                "ref": {SECRET_REF_MARKER: True, "properties": {"key": {SECRET_REF_MARKER: mark}}}
            },
        },
        "on-the-schema": {"type": "object", SECRET_REF_MARKER: mark, "properties": {}},
    }
    with pytest.raises(ValueError, match="must be true or false"):
        secret_ref_inputs("x.op", schemas[where])
    with pytest.raises(ValueError, match="must be true or false"):
        _check_registration(
            "x.bad", parameter_schema=schemas[where], safety_level="safe", requires_approval=False
        )


# ---------------------------------------------------------------------------
# Which calls wait
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    ["vault/guests/vm-a", {"path": "guests/vm-a", "key": "password"}, ["guests/vm-a"], 0, ""],
    ids=["text", "map", "list", "wrong-type-number", "empty-text"],
)
def test_a_call_that_sets_the_input_waits(guest_read: str, value: Any) -> None:
    params = {"vm": "vm-a", "path": "/etc/hosts", "guest_credentials_ref": value}
    assert sets_secret_ref(guest_read, params) is True
    assert waits_when_set(guest_read, params) is True
    # A sensor runs with no person, so it never runs such a call.
    assert call_always_waits(guest_read, params) is True
    assert has_param_rule(guest_read) is True


@pytest.mark.parametrize(
    "params",
    [
        {"vm": "vm-a", "path": "/etc/hosts"},
        {"vm": "vm-a", "path": "/etc/hosts", "guest_credentials_ref": None},
        {"vm": "vm-a", "path": "/etc/hosts", "guest_credentials_ref": {}},
        {"vm": "vm-a", "path": "/etc/hosts", "guest_credentials_ref": []},
        {},
    ],
    ids=["left-out", "null", "empty-map", "empty-list", "no-params"],
)
def test_a_call_that_leaves_the_input_out_keeps_its_rules(
    guest_read: str, params: dict[str, Any]
) -> None:
    assert sets_secret_ref(guest_read, params) is False
    assert call_always_waits(guest_read, params) is False


@pytest.mark.parametrize("params", [None, "guest_credentials_ref", ["guest_credentials_ref"], 7])
def test_params_that_are_not_a_map_set_no_input(guest_read: str, params: Any) -> None:
    assert sets_one_of(params, ["guest_credentials_ref"]) is False
    assert sets_secret_ref(guest_read, params) is False
    assert waits_when_set(guest_read, params) is False


def test_the_mark_of_one_operation_does_not_count_for_another(guest_read: str) -> None:
    params = {"guest_credentials_ref": "vault/guests/vm-a"}
    assert sets_secret_ref("example.guest.file.list", params) is False
    assert call_always_waits("example.guest.file.list", params) is False


def test_the_call_gets_the_always_wait_mark_that_no_grant_clears(guest_read: str) -> None:
    descriptor = EndpointDescriptor(
        product="example",
        version="1.0",
        impl_id="example-typed",
        op_id=guest_read,
        source_kind="typed",
        safety_level="safe",
        requires_approval=False,
        parameter_schema=_GUEST_SCHEMA,
        tenant_id=None,
    )
    raise_descriptor_for_params(descriptor, {"vm": "vm-a", "path": "/etc/hosts"})
    assert not descriptor.requires_approval
    assert not descriptor.policy_always_wait

    raise_descriptor_for_params(
        descriptor, {"vm": "vm-a", "path": "/etc/hosts", "guest_credentials_ref": "guests/vm-a"}
    )
    assert descriptor.requires_approval is True
    assert descriptor.policy_always_wait is True
    covered = never_covered_reason(descriptor)
    assert covered is not None
    assert covered[0] == "always_wait"


def test_compare_to_ref_marks_its_ref_input() -> None:
    from meho_backplane.connectors.kubernetes.ops_secret_compare import SECRET_COMPARE_OPS

    (op,) = (op for op in SECRET_COMPARE_OPS if op.op_id == _COMPARE)
    assert secret_ref_inputs(_COMPARE, op.parameter_schema) == {"ref"}


# ---------------------------------------------------------------------------
# k8s.secret.compare_to_ref waits for every caller
# ---------------------------------------------------------------------------

_COMPARE_PARAMS: dict[str, Any] = {
    "namespace": "keycloak",
    "name": "keycloak-admin",
    "key": "admin-password",
    "ref": {"path": "keycloak/admin", "key": "password"},
}


async def _verdict(
    operator: Operator, row: EndpointDescriptor, params: dict[str, Any]
) -> tuple[PermissionVerdict, str]:
    descriptor = await lookup_descriptor(
        tenant_id=operator.tenant_id,
        product=row.product,
        version=row.version,
        impl_id=row.impl_id,
        op_id=row.op_id,
    )
    assert descriptor is not None, row.op_id
    raise_descriptor_for_params(descriptor, params)
    if operator.principal_kind is PrincipalKind.AGENT:
        await give_read_everything(operator.tenant_id, operator.sub)
    token = work_ref_var.set(_RUN)
    try:
        verdict, reason = await policy_gate(
            operator=operator,
            descriptor=descriptor,
            target=None,
            connector_id=connector_id_of(descriptor),
            params=params,
            decide_only=True,
        )
    finally:
        work_ref_var.reset(token)
    return verdict, reason or ""


def _compare_row(rows: list[EndpointDescriptor]) -> EndpointDescriptor:
    return next(row for row in rows if row.op_id == _COMPARE)


_LOGINS = [_person(), _person(web=True), _agent(), _service()]


@pytest.mark.asyncio
async def test_compare_to_ref_waits_for_every_login_with_and_without_a_grant() -> None:
    row = _compare_row(await _register_all())
    for operator in _LOGINS:
        verdict, reason = await _verdict(operator, row, _COMPARE_PARAMS)
        assert verdict is PermissionVerdict.NEEDS_APPROVAL, (operator.principal_kind, reason)
    # A standing grant, an agent rule and a run approval that name the op.
    await _name_in_every_grant([row])
    for operator in _LOGINS:
        verdict, reason = await _verdict(operator, row, _COMPARE_PARAMS)
        assert verdict is PermissionVerdict.NEEDS_APPROVAL, (operator.principal_kind, reason)
        assert "auto-granted" not in reason, reason
        assert "by run approval" not in reason, reason


@pytest.mark.asyncio
async def test_the_grants_of_one_tenant_do_not_let_a_second_tenant_run_it() -> None:
    row = _compare_row(await _register_all())
    await _name_in_every_grant([row])
    for operator in (_person(_OTHER_TENANT), _person(_OTHER_TENANT, web=True)):
        verdict, reason = await _verdict(operator, row, _COMPARE_PARAMS)
        assert verdict is PermissionVerdict.NEEDS_APPROVAL, reason


# ---------------------------------------------------------------------------
# The approval card reads nothing
# ---------------------------------------------------------------------------


class _Reads:
    """Card hooks that would read the named secret, and count their runs."""

    def __init__(self) -> None:
        self.runs: list[str] = []

    async def preview(self, ctx: PreviewContext) -> dict[str, Any]:
        self.runs.append("preview")
        return {"guest_login": _SECRET}

    async def preflight(self, ctx: PreviewContext) -> dict[str, Any]:
        self.runs.append("preflight")
        return {"login_works": True, "password": _SECRET}

    async def warnings(self, ctx: PreviewContext) -> list[str]:
        self.runs.append("warnings")
        return [f"login {_SECRET}"]


@pytest.fixture
def reads(monkeypatch: pytest.MonkeyPatch, guest_read: str) -> _Reads:
    hooks = _Reads()
    monkeypatch.setitem(_preview._PREVIEW_BUILDERS, guest_read, hooks.preview)
    monkeypatch.setitem(_preview._PERMISSION_PREFLIGHTS, guest_read, hooks.preflight)
    monkeypatch.setitem(_preview._CARD_WARNINGS, guest_read, hooks.warnings)
    return hooks


def _ctx(op_id: str, params: dict[str, Any], *, agent: bool = False) -> PreviewContext:
    return PreviewContext(
        descriptor=SimpleNamespace(op_id=op_id, op_class=None),  # type: ignore[arg-type]
        connector_instance=None,
        operator=_person(),
        target=SimpleNamespace(id=uuid.uuid4(), name="vcenter-a"),
        params=params,
        connector_id="example-1.0",
        agent_preview=agent,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("agent", [False, True], ids=["approval-card", "agent-preview"])
async def test_the_card_of_a_call_that_names_its_secret_runs_no_hook(
    reads: _Reads, guest_read: str, agent: bool
) -> None:
    params = {"vm": "vm-a", "path": "/etc/hosts", "guest_credentials_ref": "guests/vm-a"}
    ctx = _ctx(guest_read, params, agent=agent)
    effect = await build_proposed_effect(ctx)
    preflight = await build_permission_preflight(ctx)
    warnings = await build_card_warnings(ctx)

    assert reads.runs == []
    assert preflight is None
    assert warnings == []
    assert effect is not None
    assert "preview" not in effect
    # The card still shows which secret the call names, never a value.
    assert effect["params_echo"]["guest_credentials_ref"] == "guests/vm-a"
    assert _SECRET not in json.dumps(effect)


@pytest.mark.asyncio
async def test_the_card_of_a_call_without_the_input_keeps_its_hooks(
    reads: _Reads, guest_read: str
) -> None:
    ctx = _ctx(guest_read, {"vm": "vm-a", "path": "/etc/hosts"})
    effect = await build_proposed_effect(ctx)
    await build_permission_preflight(ctx)
    await build_card_warnings(ctx)

    assert reads.runs == ["preview", "preflight", "warnings"]
    assert effect is not None
    assert "preview" in effect


# ---------------------------------------------------------------------------
# The built-in inputs that name a Vault secret
# ---------------------------------------------------------------------------

_BUILT_IN_MARKS: dict[str, frozenset[str]] = {
    _COMPARE: frozenset({"ref"}),
    "vault.kv.compare": frozenset({"paths"}),
    "k8s.secret.create": frozenset({"string_data_secret_ref", "data_secret_ref"}),
    "k8s.secret.update": frozenset({"string_data_secret_ref", "data_secret_ref"}),
    "keycloak.user.check_login": frozenset({"password_secret_ref"}),
    "keycloak.user.create": frozenset({"password_secret_ref"}),
    "keycloak.user.reset_password": frozenset({"password_secret_ref"}),
    "keycloak.realm.update": frozenset({"smtp_password_secret_ref"}),
    "vault.auth.userpass.write": frozenset({"password_secret_ref"}),
    "linux.script.run": frozenset({"secret_env"}),
    "msad.user.set-password": frozenset({"password_ref"}),
}


@pytest.mark.asyncio
async def test_every_built_in_input_that_names_a_vault_secret_carries_the_mark() -> None:
    rows = await _register_all()
    marked = {
        row.op_id: secret_ref_inputs(row.op_id, row.parameter_schema)
        for row in rows
        if secret_ref_inputs(row.op_id, row.parameter_schema)
    }
    assert marked == _BUILT_IN_MARKS
    for op_id, names in _BUILT_IN_MARKS.items():
        assert sets_secret_ref(op_id, dict.fromkeys(names, "apps/db#password")) is True, op_id
        assert sets_secret_ref(op_id, {}) is False, op_id


# ---------------------------------------------------------------------------
# A row read without its registration
# ---------------------------------------------------------------------------


@pytest.fixture
def not_registered(monkeypatch: pytest.MonkeyPatch) -> None:
    """MEHO runs no registration: the process knows no marked input."""
    monkeypatch.setattr(op_classes, "_SECRET_REF_PARAMS", {})
    monkeypatch.setattr(op_classes, "_WAIT_WHEN_SET", {})


def _guest_row(schema: Any) -> EndpointDescriptor:
    return EndpointDescriptor(
        product="example",
        version="1.0",
        impl_id="example-typed",
        op_id=_GUEST_READ,
        source_kind="typed",
        safety_level="safe",
        requires_approval=False,
        parameter_schema=schema,
        tenant_id=None,
    )


_SETS_REF: dict[str, Any] = {"vm": "vm-a", "path": "/etc/hosts", "guest_credentials_ref": "a/b"}
_NO_REF: dict[str, Any] = {"vm": "vm-a", "path": "/etc/hosts"}


@pytest.mark.usefixtures("not_registered")
def test_a_row_read_without_its_registration_still_waits() -> None:
    row = _guest_row(_GUEST_SCHEMA)
    assert sets_secret_ref(_GUEST_READ, _SETS_REF) is False
    assert call_sets_secret_ref(row, _SETS_REF) is True
    assert call_sets_secret_ref(row, _NO_REF) is False

    raise_descriptor_for_params(row, _NO_REF)
    assert not row.policy_always_wait
    raise_descriptor_for_params(row, _SETS_REF)
    assert row.requires_approval is True
    assert row.policy_always_wait is True


@pytest.mark.asyncio
@pytest.mark.usefixtures("not_registered")
async def test_the_level_of_a_row_read_without_its_registration_says_it_waits() -> None:
    answer = await call_level(_TENANT, _guest_row(_GUEST_SCHEMA), None, dict(_SETS_REF))
    assert "wait_when_set" in answer.reasons
    plain = await call_level(_TENANT, _guest_row(_GUEST_SCHEMA), None, dict(_NO_REF))
    assert "wait_when_set" not in plain.reasons


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "object", "properties": {"ref": {SECRET_REF_MARKER: "true"}}},
        {"type": "object", SECRET_REF_MARKER: True, "properties": {"ref": {}}},
        {"type": "object", "properties": {"ref": {}}, "bad": {1, 2}},
    ],
    ids=["mark-not-a-bool", "mark-outside-an-input", "schema-not-json"],
)
@pytest.mark.usefixtures("not_registered")
def test_a_row_with_a_broken_mark_waits_on_every_call(schema: dict[str, Any]) -> None:
    row = _guest_row(schema)
    assert call_sets_secret_ref(row, {}) is True
    raise_descriptor_for_params(row, {})
    assert row.policy_always_wait is True


@pytest.mark.usefixtures("not_registered")
def test_a_sensor_of_a_call_that_names_its_secret_is_refused() -> None:
    row = _guest_row(_GUEST_SCHEMA)
    payload = SimpleNamespace(connector_id="example-1.0", op_id=_GUEST_READ, params=_SETS_REF)
    with pytest.raises(SensorRequiresNoPersonError):
        _require_read(payload, row)  # type: ignore[arg-type]
    payload.params = _NO_REF
    _require_read(payload, row)  # type: ignore[arg-type]


@pytest.mark.asyncio
@pytest.mark.usefixtures("not_registered")
async def test_a_sensor_tick_of_a_call_that_names_its_secret_runs_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _lookup(**_kwargs: Any) -> EndpointDescriptor:
        return _guest_row(_GUEST_SCHEMA)

    monkeypatch.setattr(sensor_runner, "lookup_descriptor", _lookup)
    tick = SimpleNamespace(
        connector_id="example-1.0", op_id=_GUEST_READ, params=_SETS_REF, tenant_id=_TENANT
    )
    outcome = await sensor_runner._safe_tier_floor(tick)  # type: ignore[arg-type]
    assert outcome is not None
    assert "op_waits_for_person" in json.dumps(outcome, default=str)
    tick.params = _NO_REF
    assert await sensor_runner._safe_tier_floor(tick) is None  # type: ignore[arg-type]


_BROKEN_MARKS = [
    {"type": "object", "properties": {"ref": {SECRET_REF_MARKER: "true"}}},
    {"type": "object", SECRET_REF_MARKER: True, "properties": {"ref": {}}},
]


@pytest.mark.asyncio
@pytest.mark.parametrize("params", [{}, None], ids=["empty-params", "no-params"])
@pytest.mark.parametrize("schema", _BROKEN_MARKS, ids=["mark-not-a-bool", "mark-outside-an-input"])
@pytest.mark.usefixtures("not_registered")
async def test_the_level_of_a_row_with_a_broken_mark_waits_also_with_no_params(
    schema: dict[str, Any], params: dict[str, Any] | None
) -> None:
    answer = await call_level(_TENANT, _guest_row(schema), None, params)
    assert answer.always_waits is True
    assert "wait_when_set" in answer.reasons


@pytest.mark.asyncio
@pytest.mark.usefixtures("not_registered")
async def test_the_level_of_a_good_mark_with_no_params_does_not_wait() -> None:
    answer = await call_level(_TENANT, _guest_row(_GUEST_SCHEMA), None, {})
    assert "wait_when_set" not in answer.reasons


def _runner_row(schema: Any) -> EndpointDescriptor:
    row = _guest_row(schema)
    row.handler_ref = "example.handlers:guest_file_read"
    return row


@pytest.mark.usefixtures("not_registered")
def test_a_runner_does_not_run_a_call_that_names_its_secret() -> None:
    row = _runner_row(_GUEST_SCHEMA)
    assert runner_op_refusal(row, _GUEST_READ, dict(_SETS_REF)) == "op_waits_for_person"
    assert runner_op_refusal(row, _GUEST_READ, dict(_NO_REF)) is None


@pytest.mark.parametrize("schema", _BROKEN_MARKS, ids=["mark-not-a-bool", "mark-outside-an-input"])
@pytest.mark.usefixtures("not_registered")
def test_a_runner_does_not_run_a_row_with_a_broken_mark(schema: dict[str, Any]) -> None:
    row = _runner_row(schema)
    assert runner_op_refusal(row, _GUEST_READ, {}) == "op_waits_for_person"


# ---------------------------------------------------------------------------
# Agent rules and a second tenant
# ---------------------------------------------------------------------------


def _policy_doc(text: str) -> dict[str, Any]:
    parsed = parse_policy_file(text.encode())
    assert parsed.model is not None, parsed.mistakes
    return document_of(parsed.model)


@pytest.mark.asyncio
async def test_an_agent_rule_up_to_dangerous_does_not_run_it() -> None:
    row = _compare_row(await _register_all())
    async with get_sessionmaker()() as session, session.begin():
        session.add(
            TenantPolicy(
                tenant_id=None,
                document=_policy_doc(
                    "policy: v1\nlimits: {personal_agent: dangerous, service_agent: dangerous}\n"
                ),
                set_by_sub="admin",
            )
        )
        session.add(
            TenantPolicy(
                tenant_id=_TENANT,
                document=_policy_doc(
                    "policy: v1\nagents:\n"
                    "  - {name: tools, caller: personal_agent, roles: [Admin, Operator],"
                    " up_to: dangerous}\n"
                    "  - {name: bots, caller: service_agent, roles: [Admin, Operator],"
                    " up_to: dangerous}\n"
                ),
                set_by_sub="admin",
            )
        )
    for operator in (_agent(), _service()):
        verdict, reason = await _verdict(operator, row, _COMPARE_PARAMS)
        assert verdict is PermissionVerdict.NEEDS_APPROVAL, (operator.principal_kind, reason)


def _other_tenant_machines() -> list[Operator]:
    return [
        Operator(
            sub=str(uuid.uuid5(uuid.NAMESPACE_URL, _AGENT)),
            raw_jwt="<test-raw-jwt>",
            tenant_id=_OTHER_TENANT,
            tenant_role=TenantRole.OPERATOR,
            principal_kind=PrincipalKind.AGENT,
            client_id=_AGENT,
        ),
        Operator(
            sub=_SERVICE,
            raw_jwt="<test-raw-jwt>",
            tenant_id=_OTHER_TENANT,
            tenant_role=TenantRole.OPERATOR,
            principal_kind=PrincipalKind.SERVICE,
        ),
    ]


@pytest.mark.asyncio
async def test_the_grants_of_one_tenant_do_not_let_an_agent_of_a_second_tenant_run_it() -> None:
    row = _compare_row(await _register_all())
    await _name_in_every_grant([row])
    for operator in _other_tenant_machines():
        verdict, reason = await _verdict(operator, row, _COMPARE_PARAMS)
        assert verdict is PermissionVerdict.NEEDS_APPROVAL, (operator.principal_kind, reason)
        assert "auto-granted" not in reason, reason


# ---------------------------------------------------------------------------
# The card of a credential read that names its secret
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("agent", [False, True], ids=["approval-card", "agent-preview"])
async def test_the_card_of_compare_to_ref_names_the_vault_copy_and_reads_nothing(
    monkeypatch: pytest.MonkeyPatch, agent: bool
) -> None:
    row = _compare_row(await _register_all())
    assert descriptor_op_class(row) == "credential_read"
    hooks = _Reads()
    monkeypatch.setitem(_preview._PREVIEW_BUILDERS, _COMPARE, hooks.preview)
    monkeypatch.setitem(_preview._PERMISSION_PREFLIGHTS, _COMPARE, hooks.preflight)
    monkeypatch.setitem(_preview._CARD_WARNINGS, _COMPARE, hooks.warnings)
    # An inline value in another param, and a leaf of the ref that is not text.
    params = {
        **_COMPARE_PARAMS,
        "value": _SECRET,
        "ref": {"mount": "kv", "path": "keycloak/admin", "key": "password", "pin": 3},
    }
    ctx = PreviewContext(
        descriptor=row,
        connector_instance=None,
        operator=_person(),
        target=SimpleNamespace(id=uuid.uuid4(), name="k8s-a"),
        params=params,
        connector_id=connector_id_of(row),
        agent_preview=agent,
    )
    effect = await build_proposed_effect(ctx)
    assert await build_permission_preflight(ctx) is None
    assert await build_card_warnings(ctx) == []

    assert hooks.runs == []
    assert effect == {
        "op_class": "credential_read",
        "params_echo": {
            "ref": {"mount": "kv", "path": "keycloak/admin", "key": "password", "pin": None}
        },
    }
    assert _SECRET not in json.dumps(effect)


# ---------------------------------------------------------------------------
# A connector whose card hooks read no named secret keeps them
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hooks_declared_read_free_still_run_and_the_call_still_waits(
    monkeypatch: pytest.MonkeyPatch, reads: _Reads, guest_read: str
) -> None:
    monkeypatch.setattr(op_classes, "_CARD_READS_NO_SECRET_REF", {guest_read})
    params = {"vm": "vm-a", "path": "/etc/hosts", "guest_credentials_ref": "guests/vm-a"}
    ctx = _ctx(guest_read, params)
    effect = await build_proposed_effect(ctx)
    await build_permission_preflight(ctx)
    await build_card_warnings(ctx)

    assert reads.runs == ["preview", "preflight", "warnings"]
    assert effect is not None and "preview" in effect
    assert call_always_waits(guest_read, params) is True


def test_only_writes_keep_their_card_hooks_and_no_compare_read_does() -> None:
    declared = {op_id for op_id in _BUILT_IN_MARKS if op_classes.card_reads_no_secret_ref(op_id)}
    assert declared == set(_BUILT_IN_MARKS) - {_COMPARE, "vault.kv.compare"}


# ---------------------------------------------------------------------------
# The card shows the marked part only, with tokens hidden
# ---------------------------------------------------------------------------

_NESTED_OP = "example.account.compare"
_NESTED_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "account": {
            "type": "object",
            "properties": {
                "ref": {"type": "object", SECRET_REF_MARKER: True},
                "password": {"type": "string"},
            },
        },
        "copies": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "ref": {"type": "string", SECRET_REF_MARKER: True},
                    "note": {"type": "string"},
                },
            },
        },
        "label": {"type": "string"},
    },
}


def _card_ctx(descriptor: Any, params: dict[str, Any]) -> PreviewContext:
    return PreviewContext(
        descriptor=descriptor,
        connector_instance=None,
        operator=_person(),
        target=SimpleNamespace(id=uuid.uuid4(), name="example-a"),
        params=params,
        connector_id="example-1.0",
        agent_preview=False,
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("not_registered")
async def test_the_card_leaves_out_a_field_next_to_a_nested_reference() -> None:
    row = SimpleNamespace(
        op_id=_NESTED_OP, op_class="credential_read", parameter_schema=_NESTED_SCHEMA
    )
    assert descriptor_op_class(row) == "credential_read"  # type: ignore[arg-type]
    params = {
        "account": {"ref": {"mount": "kv", "path": "app/db"}, "password": _SECRET, "x": _SECRET},
        "copies": [{"ref": "kv/app/copy", "note": _SECRET}, "not-a-map"],
        "label": _SECRET,
    }
    effect = await build_proposed_effect(_card_ctx(row, params))
    assert effect == {
        "op_class": "credential_read",
        "params_echo": {
            "account": {"ref": {"mount": "kv", "path": "app/db"}},
            "copies": [{"ref": "kv/app/copy"}, None],
        },
    }
    assert _SECRET not in json.dumps(effect)


@pytest.mark.asyncio
@pytest.mark.usefixtures("not_registered")
async def test_the_card_hides_a_token_typed_into_a_reference() -> None:
    # Made-up tokens, built at run time so no scanner reads them as real.
    github_token = "ghp_" + "Zx9" * 12
    jwt = ".".join(["eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJtYWRlLXVwIn0", "c2lnbmF0dXJlLW1hZGUtdXA"])
    row = SimpleNamespace(
        op_id=_NESTED_OP, op_class="credential_read", parameter_schema=_NESTED_SCHEMA
    )
    params = {
        "account": {"ref": {"mount": "kv", "path": github_token, "key": f"Bearer {jwt}"}},
        "copies": [{"ref": jwt}],
    }
    effect = await build_proposed_effect(_card_ctx(row, params))
    assert effect is not None
    text = json.dumps(effect)
    assert github_token not in text
    assert jwt not in text
    assert effect["params_echo"]["account"]["ref"]["mount"] == "kv"
