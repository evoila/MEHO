# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Registration compares an operation's level with the rule table.

* A built-in operation that breaks a check is left out, and the log names it.
  One that keeps the check registers.
* A connector package operation keeps the level and the approval mark it
  declares. A missing fact, or a level below the table with all nine facts
  declared, gives one warning that names it. A level above the table stays,
  with a warning.
* A built-in operation above the table is left out when it gives no
  ``level_reason``. A package operation above the table needs none.
* ``level_reason`` is one line of text.

No test changes ``is_built_in``. A plain test registers made-up handlers of
the test code, which MEHO counts as code outside it. A test of a built-in
operation (the fixture ``built_in``) registers two real handlers of the core.
A test of a connector package (the fixture ``package_owned``) registers the
same two, with their connector folder recorded as installed by a package.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import capture_logs

from meho_backplane import connector_packages
from meho_backplane.connector_packages import record_installed_connector_packages
from meho_backplane.connectors.inventory.ops import inventory_export
from meho_backplane.connectors.inventory.source_hosts import linux_migration_inventory
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.operations import _left_out, level_exceptions, level_fit
from meho_backplane.operations.typed_register import (
    derive_handler_ref,
    register_composite_operation,
    register_typed_operation,
)
from meho_backplane.settings import get_settings
from tests.fixtures.composites.handlers import composite_dispatch_child_handler

_PRODUCT, _VERSION, _IMPL = "level-demo", "1.x", "level-demo"
_OP = "level-demo.widget.work"
#: The exception key of the fake operation: its connector id and its op id.
_KEY = (f"{_IMPL}-{_VERSION}", _OP)

_READ: dict[str, Any] = {
    "effect": "read",
    "credential": "none",
    "changes_rights": False,
    "caller_address": False,
    "deletes": False,
    "cannot_be_undone": False,
    "runs_caller_code": False,
    "turns_off_safeguard": False,
    "interrupts_service": False,
}
_CHANGE: dict[str, Any] = {**_READ, "effect": "change"}


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setattr(_left_out, "_LEFT_OUT", frozenset())
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    async with get_sessionmaker()() as s:
        yield s


async def widget_handler(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"ok": True}


#: The handlers ``_register`` uses. These two are made up and live in test
#: code, so MEHO counts them as code outside it.
_HANDLERS: dict[str, Any] = {
    "typed": widget_handler,
    "multi-step": composite_dispatch_child_handler,
}
#: Two real handlers of the core. Both are in the connector folder ``inventory``.
_CORE_HANDLERS: dict[str, Any] = {
    "typed": inventory_export,
    "multi-step": linux_migration_inventory,
}
_CORE_FOLDER = "inventory"
_PACKAGE = "example-connectors"


@pytest.fixture
def built_in(monkeypatch: pytest.MonkeyPatch) -> None:
    """``_register`` uses the real handlers of the core, so MEHO sees a built-in operation."""
    for kind, handler in _CORE_HANDLERS.items():
        monkeypatch.setitem(_HANDLERS, kind, handler)


@pytest.fixture
def package_owned(built_in: None) -> Iterator[None]:
    """The same handlers, with their folder recorded as installed by a connector package."""
    before = dict(connector_packages._installed_folders)
    record_installed_connector_packages({**before, _CORE_FOLDER: _PACKAGE})
    yield
    record_installed_connector_packages(before)


async def _register(
    session: AsyncSession, kind: str = "typed", **fields: Any
) -> EndpointDescriptor | None:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    common: dict[str, Any] = {
        "product": _PRODUCT,
        "version": _VERSION,
        "impl_id": _IMPL,
        "op_id": _OP,
        "summary": "Work on a widget.",
        "description": "Works on one widget of a made-up product.",
        "parameter_schema": {"type": "object", "properties": {}},
        "when_to_use": None,
        "session": session,
        "embedding_service": embedding,
        **fields,
    }
    if kind == "typed":
        await register_typed_operation(handler=_HANDLERS[kind], **common)
    else:
        await register_composite_operation(handler=_HANDLERS[kind], **common)
    await session.commit()
    session.expire_all()
    return (
        await session.execute(
            select(EndpointDescriptor).where(
                EndpointDescriptor.product == common["product"],
                EndpointDescriptor.version == common["version"],
                EndpointDescriptor.op_id == _OP,
            )
        )
    ).scalar_one_or_none()


def _events(logs: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    return [entry for entry in logs if entry.get("event") == name]


_CAUTION = {"safety_level": "caution", "requires_approval": True}

#: (name, fields that break the check, fields that keep it, words of the reason)
_CHECKS = [
    (
        "missing fact",
        {**_CAUTION, **{k: v for k, v in _CHANGE.items() if k != "interrupts_service"}},
        {**_CAUTION, **_CHANGE},
        "leaves out interrupts_service",
    ),
    (
        "read says yes",
        {**_CAUTION, **_READ, "interrupts_service": True},
        {"safety_level": "safe", "requires_approval": False, **_READ},
        "says yes to interrupts_service",
    ),
    (
        "level below the table",
        {"safety_level": "caution", "requires_approval": True, **_CHANGE, "deletes": True},
        {"safety_level": "dangerous", "requires_approval": True, **_CHANGE, "deletes": True},
        "below the level of the rule table: 'dangerous' (rule deletes)",
    ),
]


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
@pytest.mark.parametrize(
    ("name", "breaks", "keeps", "reason"), _CHECKS, ids=[c[0] for c in _CHECKS]
)
async def test_a_built_in_operation_that_breaks_a_check_is_left_out_and_named(
    session: AsyncSession, name: str, breaks: dict[str, Any], keeps: dict[str, Any], reason: str
) -> None:
    with capture_logs() as logs:
        assert await _register(session, **breaks) is None
    left_out = _events(logs, "operation_left_out")
    assert len(left_out) == 1
    assert left_out[0]["op_id"] == _OP
    assert reason in left_out[0]["reason"]

    row = await _register(session, **keeps)
    assert row is not None
    assert row.safety_level == keeps["safety_level"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
async def test_a_built_in_hard_to_undo_mark_that_does_not_fit_the_facts_is_not_checked(
    session: AsyncSession,
) -> None:
    """The check of the ``hard_to_undo`` mark against the facts is not part of this check."""
    with capture_logs() as logs:
        row = await _register(session, **_CAUTION, **_CHANGE, hard_to_undo="overwrites")
    assert row is not None
    assert (row.safety_level, row.hard_to_undo) == ("caution", "overwrites")
    assert not _events(logs, "operation_left_out")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("level", "approval", "facts"),
    [
        ("safe", False, {k: v for k, v in _READ.items() if k != "interrupts_service"}),
        ("caution", True, {k: v for k, v in _CHANGE.items() if k != "interrupts_service"}),
    ],
    ids=["read", "write-with-mark"],
)
async def test_a_package_operation_with_a_missing_fact_keeps_its_level_and_mark(
    session: AsyncSession, level: str, approval: bool, facts: dict[str, Any]
) -> None:
    with capture_logs() as logs:
        row = await _register(session, safety_level=level, requires_approval=approval, **facts)
    assert row is not None
    assert (row.safety_level, row.requires_approval) == (level, approval)
    warning = _events(logs, "operation_facts_warning")
    assert [(w["op_id"], w["reason"]) for w in warning] == [(_OP, "leaves out interrupts_service")]
    assert not _events(logs, "operation_left_out")


@pytest.mark.asyncio
async def test_a_package_operation_that_leaves_out_every_fact_gets_one_warning_with_all_nine(
    session: AsyncSession,
) -> None:
    with capture_logs() as logs:
        row = await _register(session, safety_level="safe", requires_approval=False)
    assert row is not None
    assert (row.safety_level, row.requires_approval) == ("safe", False)
    warning = _events(logs, "operation_facts_warning")
    assert len(warning) == 1
    assert warning[0]["reason"] == (
        "leaves out effect, credential, changes_rights, caller_address, deletes, "
        "cannot_be_undone, runs_caller_code, turns_off_safeguard, interrupts_service"
    )


_OLDER_FACTS = ["credential", "changes_rights", "caller_address"]


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
@pytest.mark.parametrize("kind", ["typed", "multi-step"])
@pytest.mark.parametrize("fact", _OLDER_FACTS)
async def test_a_built_in_operation_that_leaves_out_an_older_fact_is_left_out_and_named(
    session: AsyncSession, fact: str, kind: str
) -> None:
    facts = {k: v for k, v in _CHANGE.items() if k != fact}
    with capture_logs() as logs:
        assert await _register(session, kind, **_CAUTION, **facts) is None
    left_out = _events(logs, "operation_left_out")
    assert [e["op_id"] for e in left_out] == [_OP]
    reason = left_out[0]["reason"]
    assert f"a built-in operation declares all nine facts; it leaves out {fact};" in reason
    assert f"(rule {fact}_not_declared)" in reason


@pytest.mark.asyncio
async def test_a_built_in_spec_list_names_each_op_with_a_missing_fact_and_registers_the_next(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession
) -> None:
    """A spec without ``credential``, then one without ``changes_rights``, then a full one."""
    from meho_backplane.connectors.vault import ops_identity_token
    from meho_backplane.connectors.vault.ops_identity import IDENTITY_OP_SPECS

    by_id = {spec["op_id"]: spec for spec in IDENTITY_OP_SPECS}
    no_credential = {
        k: v for k, v in by_id["vault.identity.entity.read"].items() if k != "credential"
    }
    no_rights = {
        k: v for k, v in by_id["vault.identity.group.read"].items() if k != "changes_rights"
    }
    full = by_id["vault.identity.entity.write"]
    monkeypatch.setattr(ops_identity_token, "IDENTITY_OP_SPECS", (no_credential, no_rights, full))
    for name in (
        "IDENTITY_OIDC_OP_SPECS",
        "TOKEN_OP_SPECS",
        "TOKEN_ROLE_OP_SPECS",
        "TOKEN_STORE_OP_SPECS",
    ):
        monkeypatch.setattr(ops_identity_token, name, ())
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384

    with capture_logs() as logs:
        await ops_identity_token.register_vault_identity_token_operations(
            embedding_service=embedding
        )

    left_out = {e["op_id"]: e["reason"] for e in _events(logs, "operation_left_out")}
    assert set(left_out) == {"vault.identity.entity.read", "vault.identity.group.read"}
    assert "it leaves out credential;" in left_out["vault.identity.entity.read"]
    assert "it leaves out changes_rights;" in left_out["vault.identity.group.read"]
    stored = (
        await session.execute(
            select(EndpointDescriptor.op_id).where(
                EndpointDescriptor.op_id.in_(
                    [spec["op_id"] for spec in (no_credential, no_rights, full)]
                )
            )
        )
    ).scalars()
    assert set(stored) == {"vault.identity.entity.write"}


@pytest.mark.asyncio
@pytest.mark.parametrize("fact", _OLDER_FACTS)
async def test_a_built_in_builder_passes_a_left_out_fact_on_and_registers_the_next(
    monkeypatch: pytest.MonkeyPatch, session: AsyncSession, fact: str
) -> None:
    """The Azure Migrate write builder without one fact, then a full operation."""
    from meho_backplane.connectors.azure import migrate_write_ops, typed_ops

    facts = {k: v for k, v in _CHANGE.items() if k not in ("effect", fact)}
    facts["deletes"] = True
    facts["cannot_be_undone"] = True
    left_out = migrate_write_ops._write(
        "azure.migrate.import.start",
        "migrate_import_start",
        "Import a CSV file of servers.",
        "Imports a CSV file of servers into an Azure Migrate project.",
        migrate_write_ops.IMPORT_START_PARAMS,
        migrate_write_ops.IMPORT_START_RESPONSE,
        migrate_write_ops._IMPORT_GUIDANCE,
        effect="change",
        safety_level="dangerous",
        **facts,
    )
    assert getattr(left_out, fact) is None
    full = next(op for op in migrate_write_ops.WRITE_OPS if op.op_id == "azure.migrate.job.list")
    monkeypatch.setattr(typed_ops, "AZURE_TYPED_OPS", (left_out, full))
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384

    with capture_logs() as logs:
        await typed_ops.register_azure_typed_operations(embedding_service=embedding)

    reasons = {e["op_id"]: e["reason"] for e in _events(logs, "operation_left_out")}
    assert set(reasons) == {"azure.migrate.import.start"}
    assert f"it leaves out {fact}" in reasons["azure.migrate.import.start"]
    stored = (
        await session.execute(
            select(EndpointDescriptor.op_id).where(
                EndpointDescriptor.op_id.in_([left_out.op_id, full.op_id])
            )
        )
    ).scalars()
    assert set(stored) == {"azure.migrate.job.list"}


@pytest.mark.asyncio
@pytest.mark.parametrize("fact", _OLDER_FACTS)
async def test_a_package_operation_that_leaves_out_an_older_fact_keeps_its_level_and_mark(
    session: AsyncSession, fact: str
) -> None:
    """The level and the approval mark stay as declared; one warning names the fact."""
    facts = {k: v for k, v in _READ.items() if k != fact}
    with capture_logs() as logs:
        row = await _register(session, safety_level="safe", requires_approval=False, **facts)
    assert row is not None
    assert (row.safety_level, row.requires_approval) == ("safe", False)
    assert getattr(row, fact) is None
    warning = _events(logs, "operation_facts_warning")
    assert [(w["op_id"], w["reason"]) for w in warning] == [(_OP, f"leaves out {fact}")]
    assert not _events(logs, "operation_left_out")


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
async def test_a_built_in_credential_read_below_dangerous_is_left_out(
    session: AsyncSession,
) -> None:
    """The declared kind decides; the op id is in no list of credential operations."""
    secret_read = {**_READ, "credential": "read"}
    with capture_logs() as logs:
        assert await _register(session, safety_level="safe", **secret_read) is None
    assert "'dangerous' (rule credential)" in _events(logs, "operation_left_out")[0]["reason"]
    row = await _register(session, safety_level="dangerous", **secret_read)
    assert row is not None
    assert (row.safety_level, row.credential) == ("dangerous", "read")


_ADDRESS_SCHEMA = {
    "type": "object",
    "properties": {"url": {"type": "string", "x-meho-caller-address": True}},
}


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
@pytest.mark.parametrize(
    ("schema", "declared", "words"),
    [
        (_ADDRESS_SCHEMA, False, "caller_address=False does not match the parameter schema"),
        (
            {"type": "object", "properties": {}},
            True,
            "caller_address=True does not match the parameter schema",
        ),
    ],
    ids=["mark-but-no", "yes-but-no-mark"],
)
async def test_a_built_in_caller_address_must_match_the_address_mark(
    session: AsyncSession, schema: dict[str, Any], declared: bool, words: str
) -> None:
    facts = {**_CHANGE, "caller_address": declared}
    with capture_logs() as logs:
        row = await _register(
            session,
            safety_level="dangerous",
            requires_approval=True,
            parameter_schema=schema,
            **facts,
        )
    assert row is None
    assert words in _events(logs, "operation_left_out")[0]["reason"]
    row = await _register(
        session,
        safety_level="dangerous",
        requires_approval=True,
        parameter_schema=_ADDRESS_SCHEMA,
        **{**facts, "caller_address": True},
    )
    assert row is not None
    assert row.caller_address is True


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [("credential", "secret"), ("caller_address", "yes")])
async def test_an_unknown_older_fact_value_raises(
    session: AsyncSession, bad: tuple[str, object]
) -> None:
    with pytest.raises(ValueError, match=bad[0]):
        await _register(session, safety_level="caution", **{**_CHANGE, bad[0]: bad[1]})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("level", "approval", "facts", "table"),
    [
        ("safe", False, _CHANGE, ("caution", "change")),
        (
            "caution",
            True,
            {**_CHANGE, "deletes": True, "cannot_be_undone": True},
            ("destructive", "cannot_be_undone"),
        ),
    ],
    ids=["change-at-safe", "delete-at-caution"],
)
async def test_a_package_operation_below_the_table_keeps_its_level_with_a_warning(
    session: AsyncSession,
    level: str,
    approval: bool,
    facts: dict[str, Any],
    table: tuple[str, str],
) -> None:
    with capture_logs() as logs:
        row = await _register(session, safety_level=level, requires_approval=approval, **facts)
    assert row is not None
    assert (row.safety_level, row.requires_approval) == (level, approval)
    warning = _events(logs, "operation_facts_warning")
    assert [(w["reason"], w["table_level"], w["rule"]) for w in warning] == [
        (f"level {level!r} is below the table", *table)
    ]


@pytest.mark.asyncio
async def test_a_package_operation_at_the_table_gets_no_warning(session: AsyncSession) -> None:
    with capture_logs() as logs:
        row = await _register(session, safety_level="caution", requires_approval=True, **_CHANGE)
    assert row is not None
    assert not _events(logs, "operation_facts_warning")
    assert not _events(logs, "operation_level_above_table")


@pytest.mark.asyncio
async def test_a_level_above_the_table_stays_with_a_warning_that_carries_the_reason(
    session: AsyncSession,
) -> None:
    with capture_logs() as logs:
        row = await _register(
            session,
            safety_level="dangerous",
            requires_approval=True,
            level_reason="The vendor sends no undo for this call.",
            **_CHANGE,
        )
    assert row is not None
    assert row.safety_level == "dangerous"
    above = _events(logs, "operation_level_above_table")
    assert len(above) == 1
    assert above[0]["table_level"] == "caution"
    assert above[0]["level_reason"] == "The vendor sends no undo for this call."
    assert not _events(logs, "operation_facts_warning")


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
@pytest.mark.parametrize("kind", ["typed", "multi-step"])
async def test_a_built_in_operation_above_the_table_needs_a_level_reason(
    session: AsyncSession, kind: str
) -> None:
    above = {"safety_level": "dangerous", "requires_approval": True, **_CHANGE}
    with capture_logs() as logs:
        assert await _register(session, kind, **above) is None
    left_out = _events(logs, "operation_left_out")
    assert [line["op_id"] for line in left_out] == [_OP]
    assert "is above the level of the rule table: 'caution' (rule change)" in left_out[0]["reason"]
    assert "level_reason" in left_out[0]["reason"]

    with capture_logs() as logs:
        row = await _register(session, kind, level_reason="A made-up reason.", **above)
    assert not _events(logs, "operation_left_out")
    assert row is not None
    assert (row.safety_level, row.requires_approval) == ("dangerous", True)
    assert (row.handler_ref, row.owner_package) == (
        derive_handler_ref(_CORE_HANDLERS[kind]),
        None,
    )
    assert [w["level_reason"] for w in _events(logs, "operation_level_above_table")] == [
        "A made-up reason."
    ]


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
async def test_a_built_in_operation_at_the_table_needs_no_level_reason(
    session: AsyncSession,
) -> None:
    with capture_logs() as logs:
        row = await _register(session, safety_level="caution", requires_approval=True, **_CHANGE)
    assert not _events(logs, "operation_left_out")
    assert row is not None
    assert row.safety_level == "caution"


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
async def test_a_pin_above_the_table_does_not_stand_in_for_the_level_reason(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(level_fit, "AS_ON_MAIN", {_KEY: ("dangerous", True)})
    above = {"safety_level": "dangerous", "requires_approval": True, **_CHANGE}
    with capture_logs() as logs:
        assert await _register(session, **above) is None
    assert "above the level of the rule table" in _events(logs, "operation_left_out")[0]["reason"]
    row = await _register(session, level_reason="A made-up reason.", **above)
    assert row is not None
    assert (row.safety_level, row.requires_approval) == ("dangerous", True)


def test_built_in_means_a_core_handler_in_no_package_folder(
    request: pytest.FixtureRequest,
) -> None:
    core = [derive_handler_ref(handler) for handler in _CORE_HANDLERS.values()]
    outside = [derive_handler_ref(handler) for handler in _HANDLERS.values()]
    assert [level_fit.is_built_in(ref) for ref in core] == [True, True]
    assert [level_fit.is_built_in(ref) for ref in outside] == [False, False]
    request.getfixturevalue("package_owned")
    assert [level_fit.is_built_in(ref) for ref in core] == [False, False]


async def _registers_above_the_table_without_a_reason(
    session: AsyncSession, kind: str
) -> EndpointDescriptor:
    with capture_logs() as logs:
        row = await _register(
            session, kind, safety_level="dangerous", requires_approval=True, **_CHANGE
        )
    assert not _events(logs, "operation_left_out")
    assert row is not None
    assert (row.safety_level, row.requires_approval) == ("dangerous", True)
    above = _events(logs, "operation_level_above_table")
    assert [(w["op_id"], w["table_level"], w["level_reason"]) for w in above] == [
        (_OP, "caution", None)
    ]
    return row


@pytest.mark.asyncio
@pytest.mark.usefixtures("package_owned")
@pytest.mark.parametrize("kind", ["typed", "multi-step"])
async def test_a_package_operation_above_the_table_registers_without_a_level_reason(
    session: AsyncSession, kind: str
) -> None:
    """The handler is in the core's connector folders, and a package owns its folder."""
    row = await _registers_above_the_table_without_a_reason(session, kind)
    assert row.owner_package == _PACKAGE
    assert row.handler_ref == derive_handler_ref(_CORE_HANDLERS[kind])


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["typed", "multi-step"])
async def test_an_operation_outside_the_core_above_the_table_registers_without_a_level_reason(
    session: AsyncSession, kind: str
) -> None:
    row = await _registers_above_the_table_without_a_reason(session, kind)
    assert row.owner_package is None


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["", "  ", "two\nlines"])
async def test_a_level_reason_must_be_one_line_of_text(session: AsyncSession, bad: str) -> None:
    with pytest.raises(ValueError, match="level_reason"):
        await _register(
            session, safety_level="dangerous", requires_approval=True, level_reason=bad, **_CHANGE
        )


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
async def test_a_listed_built_in_operation_may_wait_at_dangerous_but_no_lower(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(level_fit, "NO_BLAST_RADIUS_PREVIEW_YET", frozenset({_KEY}))
    undone = {**_CHANGE, "cannot_be_undone": True}
    with capture_logs() as logs:
        assert (
            await _register(session, safety_level="caution", requires_approval=True, **undone)
            is None
        )
        assert (
            await _register(session, safety_level="dangerous", requires_approval=False, **undone)
            is None
        )
    assert len(_events(logs, "operation_left_out")) == 2
    row = await _register(session, safety_level="dangerous", requires_approval=True, **undone)
    assert row is not None
    assert row.safety_level == "dangerous"


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
async def test_a_pinned_built_in_operation_registers_only_at_its_pinned_level_and_mark(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    pinned = {_KEY: ("caution", False)}
    monkeypatch.setattr(level_exceptions, "AS_ON_MAIN", pinned)
    monkeypatch.setattr(level_fit, "AS_ON_MAIN", pinned)
    deletes = {**_CHANGE, "deletes": True}
    with capture_logs() as logs:
        for level, approval in (("caution", True), ("safe", False)):
            assert (
                await _register(session, safety_level=level, requires_approval=approval, **deletes)
                is None
            )
    assert len(_events(logs, "operation_left_out")) == 2
    row = await _register(session, safety_level="caution", requires_approval=False, **deletes)
    assert row is not None
    assert (row.safety_level, row.requires_approval) == ("caution", False)


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
async def test_an_exception_holds_for_its_own_connector_version_only(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second version that registers the same op id is checked like a new operation."""
    monkeypatch.setattr(level_fit, "AS_ON_MAIN", {_KEY: ("safe", False)})
    monkeypatch.setattr(level_fit, "NO_BLAST_RADIUS_PREVIEW_YET", frozenset({_KEY}))
    undone = {**_CHANGE, "deletes": True, "cannot_be_undone": True}
    with capture_logs() as logs:
        for level, approval in (("safe", False), ("dangerous", True)):
            assert (
                await _register(
                    session,
                    version="2.x",
                    safety_level=level,
                    requires_approval=approval,
                    **undone,
                )
                is None
            )
    left_out = _events(logs, "operation_left_out")
    assert len(left_out) == 2
    assert all("(rule cannot_be_undone)" in entry["reason"] for entry in left_out)
    row = await _register(session, safety_level="safe", requires_approval=False, **undone)
    assert row is not None
    assert (row.version, row.safety_level, row.requires_approval) == (_VERSION, "safe", False)


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
async def test_an_exact_pin_wins_over_the_no_preview_list(
    session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On both lists, the operation registers only at its pin, not at ``dangerous``."""
    monkeypatch.setattr(level_fit, "AS_ON_MAIN", {_KEY: ("caution", True)})
    monkeypatch.setattr(level_fit, "NO_BLAST_RADIUS_PREVIEW_YET", frozenset({_KEY}))
    undone = {**_CHANGE, "deletes": True, "cannot_be_undone": True}
    with capture_logs() as logs:
        assert (
            await _register(session, safety_level="dangerous", requires_approval=True, **undone)
            is None
        )
    assert len(_events(logs, "operation_left_out")) == 1
    row = await _register(session, safety_level="caution", requires_approval=True, **undone)
    assert row is not None
    assert (row.safety_level, row.requires_approval) == ("caution", True)


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
@pytest.mark.parametrize(
    ("pin", "facts", "declared"),
    [
        (("caution", True), _CHANGE, ("dangerous", True)),
        (("caution", True), _CHANGE, ("dangerous", False)),
        (("caution", True), _CHANGE, ("caution", False)),
        (
            ("safe", False),
            {**_CHANGE, "deletes": True, "cannot_be_undone": True},
            ("destructive", True),
        ),
    ],
    ids=["above-the-table", "above-other-mark", "at-the-table-other-mark", "review-case"],
)
async def test_a_pinned_operation_is_left_out_at_any_other_level_or_mark(
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    pin: tuple[str, bool],
    facts: dict[str, Any],
    declared: tuple[str, bool],
) -> None:
    """The pin wins at every level: below, at or above the table."""
    monkeypatch.setattr(level_fit, "AS_ON_MAIN", {_KEY: pin})
    with capture_logs() as logs:
        row = await _register(
            session, safety_level=declared[0], requires_approval=declared[1], **facts
        )
    assert row is None
    left_out = _events(logs, "operation_left_out")
    assert len(left_out) == 1
    assert "is not its pin" in left_out[0]["reason"]
    row = await _register(session, safety_level=pin[0], requires_approval=pin[1], **facts)
    assert row is not None
    assert (row.safety_level, row.requires_approval) == pin


@pytest.mark.asyncio
@pytest.mark.usefixtures("built_in")
async def test_a_built_in_operation_off_the_list_below_destructive_is_left_out(
    session: AsyncSession,
) -> None:
    undone = {**_CHANGE, "cannot_be_undone": True}
    with capture_logs() as logs:
        assert (
            await _register(session, safety_level="dangerous", requires_approval=True, **undone)
            is None
        )
    assert "(rule cannot_be_undone)" in _events(logs, "operation_left_out")[0]["reason"]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["typed", "multi-step"])
async def test_the_mark_checks_read_the_level_a_package_operation_declares(
    session: AsyncSession, kind: str
) -> None:
    """A package operation with no facts keeps its level, and no mark check leaves it out."""
    with capture_logs() as logs:
        row = await _register(
            session, kind, safety_level="caution", requires_approval=True, hard_to_undo="stops"
        )
    assert not _events(logs, "operation_left_out")
    assert row is not None
    assert (row.safety_level, row.requires_approval) == ("caution", True)
    assert [w["op_id"] for w in _events(logs, "operation_facts_warning")] == [_OP]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["typed", "multi-step"])
async def test_a_package_delete_without_an_undo_answer_is_left_out(
    session: AsyncSession, kind: str
) -> None:
    """A delete with no ``cannot_be_undone`` answer is left out, as for a built-in one."""
    fields = {k: v for k, v in _CHANGE.items() if k != "cannot_be_undone"}
    with capture_logs() as logs:
        row = await _register(
            session,
            kind,
            safety_level="caution",
            requires_approval=True,
            **{**fields, "deletes": True},
        )
    assert row is None
    left_out = _events(logs, "operation_left_out")
    assert [(e["op_id"], e["reason"]) for e in left_out] == [
        (_OP, "a delete must answer cannot_be_undone with True or False")
    ]
