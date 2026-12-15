# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The texts of an operation make no promise that its declared facts do not allow.

An agent and an approver read the summary, the description, the guidance
and the parameter texts of an operation, and the "when to use" text of its
group (what ``list_operation_groups`` returns). This test registers every
built-in typed operation, as MEHO does at start-up, and reads all these
texts. So no connector can be left out.

It checks four kinds of promise, each against declared facts only:

* "runs at once" (and the same promise in other words): only an operation
  with level ``safe``, no ``requires_approval`` and no secret runs at once
  for an agent or a token call. ``requires_approval=false`` alone does not
  mean that.
* "can be undone" (and the same promise in other words): only when the
  operation does not declare ``cannot_be_undone``.
* "never deletes" (and the same promise in other words): only when the
  operation does not declare ``deletes``.
* a level, in a fixed form only: ``safety_level=<level>``, or an operation
  name in double backticks with ``(``<level>`` right after it.

A sentence that names other operations is checked against those
operations too. A group text holds for every operation of its group,
unless the sentence names the operations it is about.

Tags are not read: a search answer does not show them.

The released texts of ``winsrv.service.start``, ``winsrv.service.restart``
and ``msad.group.add-member`` are true for their facts, so a test keeps
them as they are.

The test also fails when one of the operations in :data:`MUST_BE_READ`
was not read: its own texts, or the text of its group.
"""

from __future__ import annotations

import re
import uuid
from collections.abc import Iterator
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from meho_backplane.connectors.msad.ops import SSH_TRANSPORT_NOTE as MSAD_TRANSPORT_NOTE
from meho_backplane.connectors.msad.ops_groups import GROUP_OPS
from meho_backplane.connectors.winsrv.ops import SSH_TRANSPORT_NOTE as WINSRV_TRANSPORT_NOTE
from meho_backplane.connectors.winsrv.ops_services import SERVICE_OPS
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.operations.service_grants import descriptor_credential_waits
from meho_backplane.operations.typed_register import (
    clear_typed_op_snapshot,
    run_typed_op_registrars,
)
from meho_backplane.settings import get_settings

# All patterns and allowed vendor facts are here, in one place. The patterns
# match phrases, not single words, so "safe to run twice" or "not destructive"
# give no hit. A text promises nothing that MEHO cannot do. A true sentence
# about the vendor may stay when it names the vendor as the way to undo.

#: A promise that a call runs without waiting for a person. "It does not run
#: immediately" is no promise.
RUNS_AT_ONCE = re.compile(
    r"(?<!\bnot )(?<!\bnever )(?<!n't )"
    r"\b(?:runs? at once|runs? immediately|executes? immediately"
    r"|(?:does not|doesn't|never) (?:wait|park)s?\b|no[- ]approval(?! is requested)"
    r"|without (?:an? )?(?:approval|parking))",
    re.IGNORECASE,
)

#: A promise that a change can be undone. "Reversing either" is a hit as a
#: whole phrase. "Reversing" alone is not, because "MEHO has no way of
#: reversing this change" is a true warning. "Reverse" is not, because "a
#: reverse lookup zone" promises nothing.
CAN_BE_UNDONE = re.compile(
    r"(?<!\bnot )(?<!\bnon-)\b(?:can be undone|reversible|recoverable|can be restored"
    r"|(?:turns?|turn) it on again|reversing either|re-enable to restore)\b",
    re.IGNORECASE,
)

#: A promise that a call removes no data: "never deletes" with no object, or
#: with a general one ("one", "a field", "anything", "data"). "Never deletes
#: more than one" or "does not remove the NS record" limit the promise, so
#: they are no hit. "Only adds or overwrites" is a hit only with no object or
#: with "a field", "fields" or "data": "only adds or overwrites top-level
#: fields" is true for an operation that can still delete a nested field.
NEVER_DELETES = re.compile(
    r"\b(?:(?:never|does not|doesn't) (?:deletes?|removes?)"
    r"(?: (?:one|a field|any field|anything|data))?(?=$|[.,;:)])"
    r"|only adds or overwrites(?: (?:a field|fields|data))?(?=$|[.,;:)]| and))",
    re.IGNORECASE,
)

#: A level in the fixed form ``safety_level=<level>``.
LEVEL_FIELD = re.compile(r"safety_level\s*=\s*['\"]?(safe|caution|dangerous|destructive)\b")

#: A level right after an operation name: ``op.id`` (``level``.
LEVEL_NEXT_TO_NAME = re.compile(
    r"``(?P<op>[a-z0-9_]+(?:\.[a-z0-9_-]+)+)``\s*\(``(?P<level>safe|caution|dangerous|destructive)``"
)

#: True vendor facts that name the vendor as the way to undo. Each is cut out
#: of a text before the patterns run.
ALLOWED_VENDOR_FACTS: tuple[str, ...] = (
    # Vault keeps a soft-deleted version; Vault's own undelete brings it back.
    "Soft-delete is reversible via Vault's undelete path",
)

#: The operations whose texts were wrong before. The test fails when one of
#: them is not read, so a registration that leaves one out does not pass.
MUST_BE_READ: frozenset[str] = frozenset(
    {
        "linux.service.control",
        "msad.computer.unjoin",
        "msad.group.remove-member",
        "msad.user.disable",
        "mssql.backup.database",
        "pfsense.route.static.add",
        "pfsense.user.disable",
        "topology.annotate",
        "topology.bulk_import",
        "topology.create_node",
        "topology.delete_node",
        "topology.unannotate",
        "vault.kv.patch",
        "winsrv.feature.remove",
        "winsrv.service.stop",
    }
)

_SENTENCE_END = re.compile(r"(?<=[.!?;])\s+")


def _strings(value: object) -> Iterator[str]:
    """Every string inside a JSON value: the guidance and the parameter texts."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _sentences(text: str) -> list[str]:
    for fact in ALLOWED_VENDOR_FACTS:
        text = text.replace(fact, " ")
    return [part for part in _SENTENCE_END.split(text) if part.strip()]


def runs_at_once(row: EndpointDescriptor) -> bool:
    """The only case in which a call by an agent or with a token runs at once."""
    return (
        row.safety_level == "safe"
        and not row.requires_approval
        and not descriptor_credential_waits(row)
    )


def promise_problems(sentence: str, ops: list[EndpointDescriptor]) -> list[str]:
    """What *sentence* promises that one of *ops* does not allow."""
    problems = []
    if hit := RUNS_AT_ONCE.search(sentence):
        problems += [f"{hit[0]!r} but {op.op_id} waits" for op in ops if not runs_at_once(op)]
    if hit := CAN_BE_UNDONE.search(sentence):
        problems += [
            f"{hit[0]!r} but {op.op_id} declares cannot_be_undone"
            for op in ops
            if op.cannot_be_undone
        ]
    if hit := NEVER_DELETES.search(sentence):
        problems += [f"{hit[0]!r} but {op.op_id} declares deletes" for op in ops if op.deletes]
    for level in LEVEL_FIELD.findall(sentence):
        problems += [
            f"safety_level={level} but {op.op_id} is {op.safety_level}"
            for op in ops
            if op.safety_level != level
        ]
    return problems


@pytest.fixture
def _built_in_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The settings the registrars read, with every built-in operation registered."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    # The suite keeps the rows of its first registration, which may have run
    # with other settings. Run a fresh one, and drop its rows after.
    clear_typed_op_snapshot()
    yield
    clear_typed_op_snapshot()
    get_settings.cache_clear()


async def _registered() -> tuple[list[EndpointDescriptor], list[OperationGroup]]:
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await run_typed_op_registrars(embedding_service=embedding)
    async with get_sessionmaker()() as session:
        ops = (await session.execute(select(EndpointDescriptor))).scalars().all()
        groups = (await session.execute(select(OperationGroup))).scalars().all()
        session.expunge_all()
    return (
        [op for op in ops if op.tenant_id is None],
        [group for group in groups if group.tenant_id is None],
    )


_OP_NAME = re.compile(r"[a-z0-9_]+(?:\.[a-z0-9_-]+)+")


def _named(sentence: str, by_id: dict[str, EndpointDescriptor], own: str) -> list[str]:
    """The other registered operations that *sentence* names."""
    names = {name.rstrip("-") for name in _OP_NAME.findall(sentence)}
    return sorted(name for name in names if name in by_id and name != own)


def _texts(
    ops: list[EndpointDescriptor], groups: list[OperationGroup]
) -> Iterator[tuple[str, str, list[EndpointDescriptor], bool]]:
    """Every text the check reads: where, the text, its operations, group text or not."""
    for op in ops:
        texts = [op.summary or "", op.description or ""]
        texts += _strings(op.llm_instructions or {})
        texts += _strings(op.parameter_schema or {})
        for text in texts:
            yield op.op_id, text, [op], False
    for group in groups:
        members = [op for op in ops if op.group_id == group.id]
        yield f"group {group.impl_id} {group.group_key}", group.when_to_use, members, True


def not_read(ops: list[EndpointDescriptor], groups: list[OperationGroup]) -> list[str]:
    """The operations of :data:`MUST_BE_READ` with no own text or no group text read."""
    own: set[str] = set()
    in_group: set[str] = set()
    for _where, text, about, group in _texts(ops, groups):
        if text.strip():
            (in_group if group else own).update(op.op_id for op in about)
    return sorted(MUST_BE_READ - (own & in_group))


def text_problems(
    ops: list[EndpointDescriptor], groups: list[OperationGroup]
) -> dict[str, list[str]]:
    """Every promise in a registered text that the declared facts do not allow."""
    by_id = {op.op_id: op for op in ops}
    found: dict[str, list[str]] = {}

    def check(where: str, text: str, own: list[EndpointDescriptor], *, group: bool) -> None:
        """Check *text*. An operation's own text holds for itself and each op it names.

        A group text holds for every op of the group, or only for the ops a
        sentence names.
        """
        own_id = "" if group else own[0].op_id
        problems = []
        for match in LEVEL_NEXT_TO_NAME.finditer(text):
            named = by_id.get(match["op"])
            if named is not None and named.safety_level != match["level"]:
                problems.append(f"{match['op']} ({match['level']}) but it is {named.safety_level}")
        for sentence in _sentences(text):
            names = [by_id[op_id] for op_id in _named(sentence, by_id, own_id)]
            about = (names or own) if group else own + names
            problems += promise_problems(sentence, about)
        if problems:
            found.setdefault(where, []).extend(problems)

    for where, text, about, group in _texts(ops, groups):
        check(where, text, about, group=group)
    return found


def test_the_patterns_match_phrases_not_words() -> None:
    for text in ("It runs at once.", "No approval is needed.", "It does not park."):
        assert RUNS_AT_ONCE.search(text), text
    for text in (
        "Safe to run twice.",
        "a route works at once",
        "no approval is requested",
        "It does not run immediately.",
        "The write does not execute immediately.",
    ):
        assert not RUNS_AT_ONCE.search(text), text
    for text in (
        "This op never deletes one.",
        "vault.kv.patch never deletes a field",
        "It only adds or overwrites fields.",
        "It only adds or overwrites a field.",
    ):
        assert NEVER_DELETES.search(text), text
    for text in (
        "It never deletes more than one record.",
        "MEHO does not delete SOA records.",
        "It only adds or overwrites top-level fields.",
    ):
        assert not NEVER_DELETES.search(text), text
    for text in (
        "Recoverable.",
        "It can be undone.",
        "enable turns it on again",
        "adding a route, or reversing either for a teardown",
        "the object is retained (re-enable to restore trust)",
    ):
        assert CAN_BE_UNDONE.search(text), text
    for text in (
        "It cannot be undone.",
        "irreversible",
        "unrecoverable",
        "not reversible",
        "a reverse lookup zone",
        "MEHO has no way of reversing this change.",
    ):
        assert not CAN_BE_UNDONE.search(text), text
    assert LEVEL_FIELD.findall("not destructive; safety_level=caution") == ["caution"]
    vendor = "Soft-delete is reversible via Vault's undelete path; the data is retained."
    assert not any(CAN_BE_UNDONE.search(part) for part in _sentences(vendor))
    assert any(CAN_BE_UNDONE.search(part) for part in _sentences("Soft-delete is reversible."))


def test_named_operations_and_group_texts_are_checked_with_the_right_facts() -> None:
    group_id = uuid.uuid4()
    undo = EndpointDescriptor(
        op_id="x.item.add", safety_level="caution", cannot_be_undone=False, group_id=group_id
    )
    gone = EndpointDescriptor(
        op_id="x.item.remove", safety_level="dangerous", cannot_be_undone=True, group_id=group_id
    )
    undo.llm_instructions = {"when_to_use": "For a recoverable change use x.item.remove."}
    group = OperationGroup(id=group_id, impl_id="x", group_key="items")
    group.when_to_use = (
        "``x.item.add`` (``caution``) is recoverable. ``x.item.remove`` (``caution``)."
    )
    found = text_problems([undo, gone], [group])
    assert found == {
        "x.item.add": ["'recoverable' but x.item.remove declares cannot_be_undone"],
        "group x items": ["x.item.remove (caution) but it is dangerous"],
    }
    group.when_to_use = "Both ops are recoverable."
    assert text_problems([gone], [group]) == {
        "group x items": ["'recoverable' but x.item.remove declares cannot_be_undone"]
    }
    gone.deletes = True
    gone.description = "It never deletes a field."
    group.when_to_use = "``x.item.remove`` never deletes a field."
    assert text_problems([gone], [group]) == {
        "x.item.remove": ["'never deletes a field' but x.item.remove declares deletes"],
        "group x items": ["'never deletes a field' but x.item.remove declares deletes"],
    }
    gone.description = (
        "It only adds or overwrites top-level fields. A nested object is replaced as a whole."
    )
    group.when_to_use = "Both ops can change data."
    assert text_problems([gone], [group]) == {}
    gone.description = "It only adds or overwrites a field."
    assert text_problems([gone], [group]) == {
        "x.item.remove": ["'only adds or overwrites a field' but x.item.remove declares deletes"]
    }


def test_an_operation_that_is_not_read_is_named() -> None:
    def rows(leave_out: str = "") -> tuple[list[EndpointDescriptor], list[OperationGroup]]:
        group = OperationGroup(id=uuid.uuid4(), impl_id="x", group_key="all")
        group.when_to_use = "Use for every operation."
        ops = [
            EndpointDescriptor(op_id=op_id, summary="It does one thing.", group_id=group.id)
            for op_id in sorted(MUST_BE_READ)
            if op_id != leave_out
        ]
        return ops, [group]

    assert not_read(*rows()) == []
    assert not_read(*rows(leave_out="vault.kv.patch")) == ["vault.kv.patch"]
    ops, groups = rows()
    assert not_read(ops, []) == sorted(MUST_BE_READ)
    next(op for op in ops if op.op_id == "winsrv.service.stop").summary = " "
    assert not_read(ops, groups) == ["winsrv.service.stop"]


def test_start_keeps_its_released_texts() -> None:
    """The v0.49.0 description and guidance: it can be undone, and it is ``caution``."""
    (op,) = [op for op in SERVICE_OPS if op.op_id == "winsrv.service.start"]
    assert op.cannot_be_undone is False
    assert op.safety_level == "caution"
    assert op.description == (
        "Runs ``Start-Service -Name <name>`` on the Windows Server host under "
        "``$ErrorActionPreference = 'Stop'`` and reads back the resulting "
        "service status. safety_level=caution (a recoverable service-state "
        "change; the production-path gate is policy territory keyed on this "
        "value)."
    )
    assert op.llm_instructions["when_to_use"] == (
        "Start a named Windows service (e.g. restart "
        "``MSSQLSERVER`` after a config change). Recoverable; "
        "safety_level=caution. " + WINSRV_TRANSPORT_NOTE
    )


def test_restart_keeps_its_released_texts_with_the_new_level() -> None:
    """The v0.49.0 texts of ``restart``; only the word of its level changes."""
    (op,) = [op for op in SERVICE_OPS if op.op_id == "winsrv.service.restart"]
    assert op.cannot_be_undone is False
    assert op.safety_level == "dangerous"
    assert op.description == (
        "Runs ``Restart-Service -Name <name>`` on the Windows Server host under "
        "``$ErrorActionPreference = 'Stop'`` and reads back the resulting "
        "service status. safety_level=dangerous (a recoverable service-state "
        "change; the production-path gate is policy territory keyed on this "
        "value)."
    )
    assert op.llm_instructions["when_to_use"] == (
        "Restart a named Windows service (e.g. restart "
        "``MSSQLSERVER`` after a config change). Recoverable; "
        "safety_level=dangerous. " + WINSRV_TRANSPORT_NOTE
    )


def test_add_member_keeps_its_released_texts_without_the_old_level() -> None:
    """The v0.49.0 texts: the inverse op restores the membership; the old level is out."""
    (op,) = [op for op in GROUP_OPS if op.op_id == "msad.group.add-member"]
    assert op.cannot_be_undone is False
    assert op.safety_level == "dangerous"
    assert op.description == (
        "Runs ``Add-ADGroupMember -Identity <group> -Members @(...) -Confirm:$false`` "
        "on the domain controller. Recoverable (the inverse op restores the "
        "prior membership). requires_approval=True: a person must approve "
        "each call first, also in the web interface."
    )
    assert op.llm_instructions["when_to_use"] == (
        "Add member of an AD group (e.g. "
        "grant a service account into a role group). Recoverable. " + MSAD_TRANSPORT_NOTE
    )


@pytest.mark.asyncio
@pytest.mark.usefixtures("_built_in_settings")
async def test_operation_and_group_texts_promise_only_what_the_facts_allow() -> None:
    ops, groups = await _registered()
    assert ops, "no operation was registered"
    assert groups, "no operation group was registered"
    missing = not_read(ops, groups)
    assert not missing, f"the texts of these operations were not read: {missing}"
    found = text_problems(ops, groups)
    assert not found, (
        "a text promises what the declared facts do not allow; take the "
        "promise out, or put the declared level in: "
        + "\n".join(f"{where}: {problems}" for where, problems in sorted(found.items()))
    )
