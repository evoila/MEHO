# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Registry sweep: a credential read or write that waits is never covered by accident.

The sweep runs every typed-op registrar and takes each built-in operation of
the class ``credential_read`` or ``credential_write`` whose call waits for a
person (its approval flag or a risk level above ``safe``, after the floors
of :func:`~meho_backplane.operations.op_policy.policy_in_force`). A read that
returns no secret value runs at once and is not in the sweep.

For each such operation it checks two things:

* **No cover.** The check that standing grant create and run approval create
  use (:func:`~meho_backplane.operations.service_grants.cover_refusal_by_level`,
  and :func:`~meho_backplane.operations.service_grants.never_covered_reason`
  for an operation that leaves out a fact) refuses every cover, so a person
  approves each call. Since release 0.50 a grant may cover a fully declared
  credential call up to ``dangerous``. The operations that use this today are
  listed in :data:`_COVERED_BY_LEVEL`, each with its reason. A new credential
  operation that a grant could cover fails here until its connector marks it
  with ``declare_per_call_approval`` or someone lists it with a reason.
* **A preview.** It has a registered preview builder, so the approver sees
  which secret, user or file the call touches. A credential operation gets no
  generic echo of its params, so without a builder the card names only the
  operation and the target.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import delete, select

from meho_backplane import op_classes
from meho_backplane.broadcast.events import resolve_op_class
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationPolicyOverride
from meho_backplane.operations._preview import _PREVIEW_BUILDERS
from meho_backplane.operations.attribute_rules import leaves_out_a_fact
from meho_backplane.operations.op_policy import policy_in_force
from meho_backplane.operations.service_grants import (
    cover_refusal_by_level,
    never_covered_reason,
)
from meho_backplane.operations.typed_register import (
    register_typed_operation,
    run_typed_op_registrars,
)
from meho_backplane.settings import get_settings

#: The tenant the sweep asks for. It has no override of its own.
_TENANT = uuid.UUID("00000000-0000-0000-0000-000000000231")
#: A second tenant, for the test that one tenant's setting does not change the answer.
_OTHER_TENANT = uuid.UUID("00000000-0000-0000-0000-000000000232")

_CREDENTIAL_CLASSES = frozenset({"credential_read", "credential_write"})

#: Credential operations that a standing grant or a run approval may cover
#: today, each with its reason. They declare all nine facts and are
#: ``dangerous``, so the policy model of release 0.50 lets a cover run them
#: (``docs/codebase/policy.md``). Remove an entry when its connector marks the
#: operation with ``declare_per_call_approval``.
_COVERED_BY_LEVEL: Mapping[str, str] = {
    "vault.kv.read": "a read of one secret; the values show only in the web console",
    "pfsense.config.show": "the release 0.50.1 note keeps standing grants of service logins",
    "pfsense.config.history": "the release 0.50.1 note keeps standing grants of service logins",
    "rke2.node.config.get": "the release 0.50.1 note keeps standing grants of service logins",
    "k8s.secret.create": "makes a new Secret; it overwrites nothing",
    "keycloak.user.check_login": "checks a password and changes no login",
}

#: Credential operations that wait with no preview, each with its reason. Empty.
_NO_PREVIEW: frozenset[str] = frozenset()

#: Operations the sweep must see, so a broken seed cannot make it pass with an
#: empty list: reads and writes, refused and covered.
_KNOWN: frozenset[str] = frozenset(
    {
        "vault.kv.read",
        "vault.kv.put",
        "k8s.secret.read_to_ref",
        "keycloak.user.reset_password",
        "pfsense.config.show",
    }
)

#: The made-up connector of the tests that build a breaking operation.
_FAKE = {"product": "guardbox", "version": "1.x", "impl_id": "guardbox"}

#: The two made-up operations: a credential write and a credential read.
_FAKE_KINDS = (
    {"op_id": "guardbox.secret.set", "op_class": "credential_write", "effect": "change"},
    {"op_id": "guardbox.secret.get", "op_class": "credential_read", "effect": "read"},
)


@dataclass(frozen=True)
class _CredentialOp:
    op_id: str
    #: Why no cover can cover a call, or ``None`` when a cover can.
    refusal: str | None
    has_preview: bool


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin the env vars :class:`Settings` needs (the registrars read it)."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _embedding() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


def _waits(row: EndpointDescriptor) -> bool:
    policy = policy_in_force(row, [])
    return bool(policy.requires_approval) or policy.safety_level != "safe"


async def _cover_refusal(row: EndpointDescriptor, tenant_id: uuid.UUID) -> str | None:
    """The answer of grant create and run approval create for *row*, with no target."""
    if leaves_out_a_fact(row):
        found = never_covered_reason(row)
        return None if found is None else found[1]
    return await cover_refusal_by_level(tenant_id, row.op_id, row, None)


async def _credential_ops(
    tenant_id: uuid.UUID, *, impl_id: str | None = None
) -> list[_CredentialOp]:
    """Every stored credential read or write that waits, with its cover answer."""
    query = select(EndpointDescriptor).where(EndpointDescriptor.tenant_id.is_(None))
    if impl_id is not None:
        query = query.where(EndpointDescriptor.impl_id == impl_id)
    async with get_sessionmaker()() as session:
        rows = (await session.scalars(query)).all()
        session.expunge_all()
    found = []
    for row in rows:
        if resolve_op_class(row.op_id, row.op_class) not in _CREDENTIAL_CLASSES:
            continue
        if not _waits(row):
            continue
        refusal = await _cover_refusal(row, tenant_id)
        found.append(_CredentialOp(row.op_id, refusal, row.op_id in _PREVIEW_BUILDERS))
    return sorted(found, key=lambda op: op.op_id)


def _coverable_gaps(ops: Iterable[_CredentialOp], allowed: Mapping[str, str]) -> list[str]:
    """The operations a cover can cover and that are not listed with a reason."""
    return sorted(op.op_id for op in ops if op.refusal is None and op.op_id not in allowed)


def _preview_gaps(ops: Iterable[_CredentialOp], exemptions: frozenset[str]) -> list[str]:
    """The operations with no preview builder and no exemption."""
    return sorted(op.op_id for op in ops if not op.has_preview and op.op_id not in exemptions)


@pytest.fixture
async def built_in_ops() -> list[_CredentialOp]:
    await run_typed_op_registrars(embedding_service=_embedding())
    return await _credential_ops(_TENANT)


@pytest.mark.asyncio
async def test_every_waiting_credential_op_is_refused_a_cover_or_listed(
    built_in_ops: list[_CredentialOp],
) -> None:
    seen = {op.op_id for op in built_in_ops}
    assert seen >= _KNOWN, f"the sweep did not see {sorted(_KNOWN - seen)}"

    gaps = _coverable_gaps(built_in_ops, _COVERED_BY_LEVEL)
    assert not gaps, (
        "a standing grant or a run approval can cover these credential operations, "
        f"so a call can run with no person approving it: {gaps}. Mark each with "
        "declare_per_call_approval in its connector, or list it in _COVERED_BY_LEVEL "
        "with the reason."
    )


@pytest.mark.asyncio
async def test_each_listed_op_is_still_there_and_still_coverable(
    built_in_ops: list[_CredentialOp],
) -> None:
    """A stale entry would let a later op of the same name slip through: remove it."""
    by_id = {op.op_id: op for op in built_in_ops}
    missing = sorted(set(_COVERED_BY_LEVEL) - set(by_id))
    assert not missing, f"listed but not a waiting credential operation: {missing}"
    refused = sorted(op_id for op_id in _COVERED_BY_LEVEL if by_id[op_id].refusal is not None)
    assert not refused, f"listed but every cover is refused now; remove them: {refused}"


@pytest.mark.asyncio
async def test_every_waiting_credential_op_has_a_preview(
    built_in_ops: list[_CredentialOp],
) -> None:
    gaps = _preview_gaps(built_in_ops, _NO_PREVIEW)
    assert not gaps, (
        "these credential operations wait with no preview, so the approver sees no "
        f"secret, user or file name: {gaps}. Register a preview builder (for example "
        "register_effect_sentence) that names what the call touches and never a value."
    )


@pytest.mark.asyncio
async def test_each_preview_exemption_is_still_there_and_still_has_no_preview(
    built_in_ops: list[_CredentialOp],
) -> None:
    """A stale exemption would let a later op of the same name wait with no preview."""
    by_id = {op.op_id: op for op in built_in_ops}
    missing = sorted(_NO_PREVIEW - set(by_id))
    assert not missing, f"exempt but not a waiting credential operation: {missing}"
    previewed = sorted(op_id for op_id in _NO_PREVIEW if by_id[op_id].has_preview)
    assert not previewed, f"exempt but a preview is registered now; remove them: {previewed}"


# ---------------------------------------------------------------------------
# A made-up operation that breaks both rules
# ---------------------------------------------------------------------------


async def _fake_handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    del target, params
    return {}


@pytest.fixture(params=_FAKE_KINDS, ids=lambda kind: kind["op_class"])
async def fake_credential_op(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[str]:
    """A ``dangerous`` credential op with all nine facts, no per-call mark and no preview."""
    kind = request.param
    op_id = kind["op_id"]
    monkeypatch.setitem(op_classes._DECLARED, op_id, kind["op_class"])
    await register_typed_operation(
        **_FAKE,
        op_id=op_id,
        handler=_fake_handler,
        summary="Use a secret on a box.",
        description="Reads or sets one secret on a made-up product.",
        parameter_schema={"type": "object"},
        when_to_use=None,
        safety_level="dangerous",
        requires_approval=True,
        embedding_service=_embedding(),
        effect=kind["effect"],
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="write" if kind["effect"] == "change" else "read",
        changes_rights=False,
        caller_address=False,
    )
    yield op_id
    async with get_sessionmaker()() as session:
        await session.execute(delete(EndpointDescriptor).where(EndpointDescriptor.op_id == op_id))
        await session.execute(
            delete(OperationPolicyOverride).where(OperationPolicyOverride.op_id == op_id)
        )
        await session.commit()


@pytest.mark.asyncio
async def test_a_coverable_credential_op_is_flagged(fake_credential_op: str) -> None:
    ops = await _credential_ops(_TENANT, impl_id=_FAKE["impl_id"])
    assert [op.op_id for op in ops] == [fake_credential_op]
    assert _coverable_gaps(ops, _COVERED_BY_LEVEL) == [fake_credential_op]
    assert _preview_gaps(ops, _NO_PREVIEW) == [fake_credential_op]


@pytest.mark.asyncio
async def test_the_per_call_mark_and_a_preview_clear_the_flags(
    fake_credential_op: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(op_classes, "_PER_CALL_APPROVAL", {fake_credential_op})
    monkeypatch.setitem(_PREVIEW_BUILDERS, fake_credential_op, AsyncMock(return_value={}))
    ops = await _credential_ops(_TENANT, impl_id=_FAKE["impl_id"])
    assert ops[0].refusal is not None
    assert "a person approves each call" in ops[0].refusal
    assert _coverable_gaps(ops, _COVERED_BY_LEVEL) == []
    assert _preview_gaps(ops, _NO_PREVIEW) == []


@pytest.mark.asyncio
async def test_a_listed_reason_or_an_exemption_clears_the_flag(fake_credential_op: str) -> None:
    ops = await _credential_ops(_TENANT, impl_id=_FAKE["impl_id"])
    assert _coverable_gaps(ops, {fake_credential_op: "a reason"}) == []
    assert _preview_gaps(ops, frozenset({fake_credential_op})) == []


@pytest.mark.asyncio
async def test_one_tenants_raise_does_not_hide_the_gap_of_another(
    fake_credential_op: str,
) -> None:
    """A tenant that raised the operation to ``destructive`` is refused; the other is not."""
    async with get_sessionmaker()() as session:
        session.add(
            OperationPolicyOverride(
                tenant_id=_OTHER_TENANT,
                **_FAKE,
                op_id=fake_credential_op,
                safety_level="destructive",
                set_by_sub="admin-b",
            )
        )
        await session.commit()

    other = await _credential_ops(_OTHER_TENANT, impl_id=_FAKE["impl_id"])
    assert other[0].refusal is not None
    assert "destructive" in other[0].refusal
    assert _coverable_gaps(other, _COVERED_BY_LEVEL) == []

    own = await _credential_ops(_TENANT, impl_id=_FAKE["impl_id"])
    assert _coverable_gaps(own, _COVERED_BY_LEVEL) == [fake_credential_op]


def test_an_op_that_runs_at_once_is_not_in_the_sweep() -> None:
    """A credential read that returns no secret value is ``safe`` with no approval."""
    row = EndpointDescriptor(
        op_id="vault.kv.list", safety_level="safe", requires_approval=False, parameter_schema={}
    )
    assert not _waits(row)


def test_an_empty_refusal_text_still_counts_as_refused() -> None:
    """The refusal of a credential capable mark can be ``""``: still no cover."""
    ops = [_CredentialOp("guardbox.box.run", "", has_preview=True)]
    assert _coverable_gaps(ops, {}) == []


def test_an_empty_sweep_has_no_gap() -> None:
    assert _coverable_gaps([], {}) == []
    assert _preview_gaps([], frozenset()) == []
