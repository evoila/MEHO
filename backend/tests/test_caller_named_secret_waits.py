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
call of it waits.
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
from meho_backplane.db.models import EndpointDescriptor, PermissionVerdict
from meho_backplane.op_classes import (
    call_always_waits,
    has_param_rule,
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
from meho_backplane.operations.secret_ref import SECRET_REF_MARKER, secret_ref_inputs
from meho_backplane.operations.service_grants import never_covered_reason
from meho_backplane.operations.typed_register import _check_registration
from meho_backplane.operations.wait_when_set import raise_descriptor_for_params
from meho_backplane.policy.store import connector_id_of
from meho_backplane.settings import get_settings
from tests._agent_grants import give_read_everything
from tests.test_credential_calls_always_wait import (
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
        {"type": "object", "properties": {"ref": {"type": "string", SECRET_REF_MARKER: "true"}}},
    ],
    ids=["empty", "none", "text", "no-mark", "mark-false", "mark-text"],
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
_LOGIN_IDS = ["person-token", "person-web-console", "agent", "service"]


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
