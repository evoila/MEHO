# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""CI check for the contracts of every hand-written operation.

An AI picks an operation from its summary, description, group text and
safety level, and fills in the parameters from the field descriptions. This
test checks every hand-written (typed and multi-step) operation that MEHO
registers at start-up, of every connector, against fifteen rules:

1. ``summary`` -- a one-line summary (at most 120 characters) and a short
   description (at most 300 characters).
2. ``field_descriptions`` -- every parameter field, top level and nested,
   has a description.
3. ``response_schema`` -- the response schema names its fields
   (``properties``, or ``items`` with ``properties``).
4. ``llm_instructions`` -- ``when_to_call``, ``output_shape`` and
   ``next_step``; a change (not ``safe``) also has ``preconditions``.
5. ``examples`` -- at least one entry under ``examples`` in the parameter
   schema, and each one validates against the schema. A placeholder value
   such as ``<vm-id>`` marks a value the caller must look up, so it is not
   held to the field's type, pattern or enum (only here; a real call with a
   placeholder is still refused).
6. ``no_ticket_numbers`` -- no ticket number (``#1234``) in the summary,
   description or guidance.
7. ``requires_approval`` -- every operation that is not ``safe`` has
   ``requires_approval: true``.
8. ``group`` -- the operation's group exists and has a text.
9. ``preview_builder`` -- every ``destructive`` operation has a preview
   builder (``register_preview_builder``).
10. ``write_name`` -- a ``safe`` operation is no write. It passes only when
    its row has the effect ``read`` and its id has no write word
    (``create``, ``delete``, ``set``, ``start``, ...; the list is
    ``WRITE_WORDS`` in ``tests/_write_words.py``). The real reads whose
    id holds such a word are in :data:`READS_WITH_A_WRITE_WORD`, each with
    a reason. The rule has no exception for a write: it reads the row and
    nothing else, so a ``safe`` row with another effect always fails.
11. ``example_placeholders`` -- no example value looks real: no IP address
    outside the documentation ranges, no host name with a real top-level
    domain, no vendor-shaped id such as ``vm-42``, and no UUID other than the
    all-zero one. A placeholder such as ``<vm-id>`` always passes. The value
    checks are in :mod:`tests._operation_contract_placeholders`.
12. ``named_operations_exist`` -- every operation id that ``llm_instructions``
    names in backticks is registered. A backticked word counts as an
    operation id when it has the shape of one (``k8s.pod.list``), whatever
    its first part, so a wrong first part (``kubernetes.node.list``) is
    caught. File names, field paths and API groups that only look like an
    operation id are in :data:`NOT_OPERATION_IDS`, each with a reason.
13. ``caller_address`` -- a parameter field that looks like an address
    (its name is ``url``, ``host``, ``fqdn``, ``server``, ``remote``, ``peer``,
    ``endpoint``, ``resolver``, ends in ``_address``, ... or its ``format`` is
    ``uri``, ``hostname``, ``ipv4``, ``ipv6``, ...) carries ``x-meho-caller-address: true``, so
    MEHO runs the operation at ``caution`` or higher with approval. A field
    that only looks like an address (MEHO and the target never connect to
    it, or MEHO connects only on the target's own host) is in
    :data:`tests._operation_contract_addresses.NOT_CALLER_ADDRESSES` with
    its reason. The field checks are in :mod:`tests._operation_contract_addresses`.
14. ``stored_secret_address`` -- an operation that takes a reference to a
    stored secret (``secret_ref``, ``password_ref``, ...) and an address the
    caller gives runs at ``caution`` or higher and waits for approval,
    because MEHO reads the secret and the call sends it to that address.
15. ``limit_maximum`` -- a whole-number field that sets how many rows come
    back (``limit``, ``max``, ``max_results``, ``page_size``, ``per_page``,
    ``top``, at any depth) has a ``maximum``, so a call cannot ask a system
    for an unbounded answer.

Today's gaps live in ``tests/data/operation_contract_gaps.yaml``. The test
fails on a gap that is not in that list (a new gap) and on a listed gap that
is gone (remove the entry). So the list only shrinks. The list never holds
a ``stored_secret_address`` entry, and never a ``caller_address`` entry for
an operation that takes a stored secret and an address the caller gives:
the test refuses both.

The check reads what MEHO registers at start-up. It calls no vendor system.
A new connector is covered as soon as its registrar runs; nothing needs to
be added here. The checker's own tests, with fake operations, are in
``test_operation_contract_rules.py``.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final
from unittest.mock import AsyncMock

import pytest
import yaml
from jsonschema import Draft202012Validator
from sqlalchemy import select

from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor, OperationGroup
from meho_backplane.operations._param_errors import describe_violation
from meho_backplane.operations._preview import _PREVIEW_BUILDERS
from meho_backplane.operations.op_policy import SAFETY_RANK
from meho_backplane.operations.typed_register import run_typed_op_registrars
from meho_backplane.settings import get_settings
from tests._operation_contract_addresses import (
    NOT_CALLER_ADDRESSES,
    address_fields,
    caller_address_fields,
    stored_secret_fields,
    unmarked_address_fields,
)
from tests._operation_contract_placeholders import PLACEHOLDER, example_value_problems
from tests._write_words import write_word_in_op_id

GAPS_FILE: Final[Path] = Path(__file__).parents[1] / "data" / "operation_contract_gaps.yaml"

RULES: Final[tuple[str, ...]] = (
    "summary",
    "field_descriptions",
    "response_schema",
    "llm_instructions",
    "examples",
    "no_ticket_numbers",
    "requires_approval",
    "group",
    "preview_builder",
    "write_name",
    "example_placeholders",
    "named_operations_exist",
    "caller_address",
    "stored_secret_address",
    "limit_maximum",
)

#: Real reads whose id holds a write word, with the reason. The live test
#: fails when an entry names an operation that no longer exists or is no
#: longer ``safe``, so this list stays tidy.
READS_WITH_A_WRITE_WORD: Final[Mapping[str, str]] = {
    "mssql.ha.sync-health": "reads the health of the availability-group sync",
    "winsrv.system.pending-reboot": "reads whether a reboot is pending; reboots nothing",
}

#: Words in backticks that have the shape of an operation id but are none.
#: The live test fails when an entry becomes a registered operation id, and
#: when no guidance names it any more, so the list only holds what is needed.
NOT_OPERATION_IDS: Final[Mapping[str, str]] = {
    "apiregistration.k8s.io": "a Kubernetes API group",
    "config.xml": "the file name of the pfSense configuration",
    "config.yaml": "the file name of the RKE2 configuration",
    "config.yaml.d": "the folder name of the RKE2 configuration snippets",
    "existing.descr": "a field in the answer of the pfSense static route write",
    "extras.named_conf_path": "a field of the bind9 target extras",
    "graph_node.name": "a field of a topology graph node",
    "metallb.io": "the API group of the MetalLB Kubernetes add-on",
    "named.conf": "the file name of the bind9 main configuration",
    "named.conf.local": "the file name of the bind9 zone list",
    "named.conf.options": "the file name of the bind9 options",
    "net.ipv4.ip_forward": "a Linux kernel setting (sysctl)",
    "rke2.yaml": "the file name of the RKE2 kubeconfig",
    "rndc.key": "the file name of the bind9 control key",
    "token.redacted": "a field in the answer of the RKE2 posture read",
}

_SAFE_ROW_HINT: Final[str] = (
    "a 'safe' operation passes only when its row has the effect 'read' and its id has no write word"
)

SUMMARY_MAX: Final[int] = 120
DESCRIPTION_MAX: Final[int] = 300
GUIDANCE_KEYS: Final[tuple[str, ...]] = ("when_to_call", "output_shape", "next_step")
CHANGE_GUIDANCE_KEY: Final[str] = "preconditions"

#: Three or more digits, so "the #1 sign" is not read as a ticket number.
_TICKET_NUMBER: Final[re.Pattern[str]] = re.compile(r"(?<![\w&])#\d{3,}\b")
_NESTED_SCHEMA_KEYS: Final[tuple[str, ...]] = ("items", "additionalProperties")
_SCHEMA_LIST_KEYS: Final[tuple[str, ...]] = ("anyOf", "oneOf", "allOf", "prefixItems")
_SCHEMA_MAP_KEYS: Final[tuple[str, ...]] = ("$defs", "definitions")


@dataclass(frozen=True)
class OperationContract:
    """What one registered operation tells the AI. Built from the database row."""

    connector: str
    op_id: str
    summary: str | None = None
    description: str | None = None
    parameter_schema: Mapping[str, Any] = field(default_factory=dict)
    response_schema: Mapping[str, Any] | None = None
    llm_instructions: Mapping[str, Any] | None = None
    safety_level: str = "safe"
    requires_approval: bool = False
    group_text: str | None = None
    has_preview_builder: bool = False
    effect: str | None = "read"


# ---------------------------------------------------------------------------
# The fifteen rules. Each returns a list of problems; an empty list means pass.
# ---------------------------------------------------------------------------


def _has_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def check_summary(op: OperationContract) -> list[str]:
    problems: list[str] = []
    summary = op.summary or ""
    description = op.description or ""
    if not summary.strip():
        problems.append("summary is empty")
    if "\n" in summary.strip():
        problems.append("summary is more than one line")
    if len(summary) > SUMMARY_MAX:
        problems.append(f"summary has {len(summary)} characters (at most {SUMMARY_MAX})")
    if not description.strip():
        problems.append("description is empty")
    if len(description) > DESCRIPTION_MAX:
        problems.append(
            f"description has {len(description)} characters (at most {DESCRIPTION_MAX}; "
            "put longer guidance in llm_instructions)"
        )
    return problems


def _fields_without_description(schema: object, path: str) -> list[str]:
    """Return the dotted path of every named field with no description."""
    if not isinstance(schema, Mapping):
        return []
    missing: list[str] = []
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        for name, sub in properties.items():
            field_path = f"{path}.{name}" if path else str(name)
            if not (isinstance(sub, Mapping) and _has_text(sub.get("description"))):
                missing.append(field_path)
            missing.extend(_fields_without_description(sub, field_path))
    for key in _NESTED_SCHEMA_KEYS:
        missing.extend(_fields_without_description(schema.get(key), f"{path}[]" if path else path))
    for key in _SCHEMA_LIST_KEYS:
        for sub in schema.get(key) or ():
            missing.extend(_fields_without_description(sub, path))
    for key in _SCHEMA_MAP_KEYS:
        defs = schema.get(key)
        if isinstance(defs, Mapping):
            for name, sub in defs.items():
                missing.extend(_fields_without_description(sub, f"{key}/{name}"))
    return missing


def check_field_descriptions(op: OperationContract) -> list[str]:
    return [
        f"parameter field {path!r} has no description"
        for path in _fields_without_description(op.parameter_schema, "")
    ]


def _names_fields(schema: object) -> bool:
    return isinstance(schema, Mapping) and bool(schema.get("properties"))


def check_response_schema(op: OperationContract) -> list[str]:
    schema = op.response_schema
    if _names_fields(schema):
        return []
    if isinstance(schema, Mapping) and _names_fields(schema.get("items")):
        return []
    return ["response schema names no field (needs properties, or items with properties)"]


def _has_guidance(value: object) -> bool:
    if isinstance(value, list | Mapping):
        return bool(value)
    return _has_text(value)


def check_llm_instructions(op: OperationContract) -> list[str]:
    guidance = op.llm_instructions
    if not isinstance(guidance, Mapping):
        return ["llm_instructions is missing"]
    required = list(GUIDANCE_KEYS)
    if op.safety_level != "safe":
        required.append(CHANGE_GUIDANCE_KEY)
    return [
        f"llm_instructions has no {key!r}"
        for key in required
        if not _has_guidance(guidance.get(key))
    ]


def example_problems(parameter_schema: Mapping[str, Any], example: Mapping[str, Any]) -> list[str]:
    """What is wrong with *example* under *parameter_schema*: ``[]`` when nothing.

    An example shows the shape of a call, with placeholders such as
    ``<vm-id>`` where the caller must look a value up (never a value that
    looks real, so a model does not copy it). A placeholder fails the
    field's own type, pattern, enum or range, so a violation whose value is
    a placeholder is left out here. Only here: the runtime check
    (``validate_params``) is unchanged and refuses a placeholder.
    """
    validator = Draft202012Validator(dict(parameter_schema))
    problems = []
    for err in validator.iter_errors(dict(example)):
        if isinstance(err.instance, str) and PLACEHOLDER.match(err.instance):
            continue
        described = describe_violation(err)
        problems.append(f"{described['path']} expects {described['expected']}")
    return problems


def check_examples(op: OperationContract) -> list[str]:
    examples = op.parameter_schema.get("examples")
    if not isinstance(examples, list) or not examples:
        return ["parameter schema has no entry under 'examples'"]
    problems: list[str] = []
    for index, example in enumerate(examples):
        if not isinstance(example, Mapping):
            problems.append(f"example {index} is not an object")
            continue
        problems.extend(
            f"example {index} does not validate: {problem}"
            for problem in example_problems(op.parameter_schema, example)
        )
    return problems


def _texts(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _texts(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _texts(item)


def check_no_ticket_numbers(op: OperationContract) -> list[str]:
    found: set[str] = set()
    for text in _texts([op.summary, op.description, op.llm_instructions]):
        found.update(_TICKET_NUMBER.findall(text))
    return [f"text names ticket {number}" for number in sorted(found)]


def check_requires_approval(op: OperationContract) -> list[str]:
    if op.safety_level != "safe" and not op.requires_approval:
        return [f"a {op.safety_level!r} operation must have requires_approval: true"]
    return []


def check_group(op: OperationContract) -> list[str]:
    if op.group_text is None:
        return ["operation has no group"]
    if not _has_text(op.group_text):
        return ["operation group has no text"]
    return []


def check_preview_builder(op: OperationContract) -> list[str]:
    if op.safety_level == "destructive" and not op.has_preview_builder:
        return ["destructive operation has no preview builder, so it can never wait for approval"]
    return []


def check_write_name(op: OperationContract) -> list[str]:
    if op.safety_level != "safe":
        return []
    problems: list[str] = []
    word = None if op.op_id in READS_WITH_A_WRITE_WORD else write_word_in_op_id(op.op_id)
    if word is not None:
        problems.append(
            f"the id says it writes ({word!r}) but the operation is 'safe'; make it a change, "
            f"or add a real read to READS_WITH_A_WRITE_WORD with a reason; {_SAFE_ROW_HINT}"
        )
    if op.effect != "read":
        problems.append(
            f"the row has the effect {op.effect!r}, not 'read', but the operation is 'safe'; "
            f"make it a change; {_SAFE_ROW_HINT}"
        )
    return problems


def check_example_placeholders(op: OperationContract) -> list[str]:
    examples = op.parameter_schema.get("examples")
    if not isinstance(examples, list):
        return []
    return [
        f"example {index}: {problem}"
        for index, example in enumerate(examples)
        if isinstance(example, Mapping)
        for problem in example_value_problems(example)
    ]


_BACKTICKED: Final = re.compile(r"`([^`\s]+)`")
_OPERATION_ID_SHAPE: Final = re.compile(r"^[a-z][a-z0-9_-]*(?:\.[a-z0-9_-]+)+$")


def named_operation_ids(op: OperationContract) -> set[str]:
    """The backticked words in the guidance of *op* that have the shape of an operation id."""
    return {
        word
        for text in _texts(op.llm_instructions)
        for word in _BACKTICKED.findall(text)
        if _OPERATION_ID_SHAPE.match(word)
    }


def check_named_operations_exist(op: OperationContract, registered: Collection[str]) -> list[str]:
    """The backticked operation ids in the guidance that are not in *registered*."""
    known = {*registered, op.op_id, *NOT_OPERATION_IDS}
    return [
        f"guidance names {word!r}, which is no registered operation"
        for word in sorted(named_operation_ids(op) - known)
    ]


def check_caller_address(op: OperationContract) -> list[str]:
    return [
        f"parameter field {path!r} looks like an address but has no "
        "'x-meho-caller-address: true'; mark it, or add a field that is not "
        "a caller address to NOT_CALLER_ADDRESSES with a reason"
        for path in unmarked_address_fields(op.op_id, op.parameter_schema)
    ]


def sends_stored_secret_to_caller_address(op: OperationContract) -> bool:
    """Whether *op* takes a stored secret reference and an address the caller gives."""
    return bool(stored_secret_fields(op.parameter_schema)) and bool(
        caller_address_fields(op.op_id, op.parameter_schema)
    )


def check_stored_secret_address(op: OperationContract) -> list[str]:
    if not sends_stored_secret_to_caller_address(op):
        return []
    if SAFETY_RANK.get(op.safety_level, 0) >= SAFETY_RANK["caution"] and op.requires_approval:
        return []
    secrets = ", ".join(repr(path) for path in stored_secret_fields(op.parameter_schema))
    addresses = ", ".join(
        repr(path) for path in caller_address_fields(op.op_id, op.parameter_schema)
    )
    return [
        f"takes a stored secret ({secrets}) and an address the caller gives ({addresses}); "
        "it must be 'caution' or higher with requires_approval: true"
    ]


#: Field names that set how many rows an answer holds.
ROW_COUNT_FIELDS: Final[frozenset[str]] = frozenset(
    {"limit", "max", "max_results", "page_size", "per_page", "top"}
)


def _is_unbounded_integer(schema: object) -> bool:
    """Whether *schema* allows a whole number and sets no upper bound."""
    if not isinstance(schema, Mapping):
        return False
    types = schema.get("type")
    allows_integer = "integer" in types if isinstance(types, list) else types == "integer"
    return allows_integer and "maximum" not in schema and "exclusiveMaximum" not in schema


def _row_count_fields_without_maximum(schema: object, path: str) -> Iterator[str]:
    """The path of every whole-number row-count field with no ``maximum``, at any depth."""
    if not isinstance(schema, Mapping):
        return
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        for name, sub in properties.items():
            field_path = f"{path}.{name}" if path else str(name)
            if name in ROW_COUNT_FIELDS and _is_unbounded_integer(sub):
                yield field_path
            yield from _row_count_fields_without_maximum(sub, field_path)
    for key in _NESTED_SCHEMA_KEYS:
        yield from _row_count_fields_without_maximum(schema.get(key), f"{path}[]" if path else path)
    for key in _SCHEMA_LIST_KEYS:
        for sub in schema.get(key) or ():
            yield from _row_count_fields_without_maximum(sub, path)
    for key in _SCHEMA_MAP_KEYS:
        defs = schema.get(key)
        if isinstance(defs, Mapping):
            for name, sub in defs.items():
                yield from _row_count_fields_without_maximum(sub, f"{key}/{name}")


def check_limit_maximum(op: OperationContract) -> list[str]:
    return [
        f"parameter field {path!r} sets how many rows come back but has no 'maximum'"
        for path in _row_count_fields_without_maximum(op.parameter_schema, "")
    ]


CHECKS: Final[Mapping[str, Any]] = {
    "summary": check_summary,
    "field_descriptions": check_field_descriptions,
    "response_schema": check_response_schema,
    "llm_instructions": check_llm_instructions,
    "examples": check_examples,
    "no_ticket_numbers": check_no_ticket_numbers,
    "requires_approval": check_requires_approval,
    "group": check_group,
    "preview_builder": check_preview_builder,
    "write_name": check_write_name,
    "example_placeholders": check_example_placeholders,
    "caller_address": check_caller_address,
    "stored_secret_address": check_stored_secret_address,
    "limit_maximum": check_limit_maximum,
}


def check_operation(
    op: OperationContract, registered: Collection[str] | None = None
) -> dict[str, list[str]]:
    """Return the problems of *op*, by rule. A rule with no problem is left out.

    *registered* holds the ids of every registered operation. Rule 12 needs
    them, so it runs only when they are given (the live check and
    :func:`find_problems` give them).
    """
    result: dict[str, list[str]] = {}
    for rule in RULES:
        if rule == "named_operations_exist":
            problems = [] if registered is None else check_named_operations_exist(op, registered)
        else:
            problems = CHECKS[rule](op)
        if problems:
            result[rule] = problems
    return result


# ---------------------------------------------------------------------------
# Gap list
# ---------------------------------------------------------------------------

Gap = tuple[str, str, str]


def load_gaps(path: Path = GAPS_FILE) -> set[Gap]:
    """Read the gap list: ``{connector: {op_id: [rule, ...]}}``."""
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    gaps: set[Gap] = set()
    for connector, ops in data.items():
        for op_id, rules in (ops or {}).items():
            for rule in rules or ():
                gaps.add((connector, op_id, rule))
    return gaps


def compare_with_gaps(
    problems: Mapping[Gap, list[str]],
    known: set[Gap],
) -> list[str]:
    """Return one message per new gap and per listed gap that is gone."""
    messages: list[str] = []
    for gap in sorted(set(problems) - known):
        connector, op_id, rule = gap
        detail = "; ".join(problems[gap])
        messages.append(f"NEW GAP {connector} {op_id} rule {rule!r}: {detail}")
    for connector, op_id, rule in sorted(known - set(problems)):
        messages.append(
            f"GONE {connector} {op_id} rule {rule!r}: the gap is fixed or the operation "
            f"no longer exists; remove this entry from {GAPS_FILE.name}"
        )
    return messages


def refused_gaps(ops: list[OperationContract], known: set[Gap]) -> list[str]:
    """Return one message per gap entry the list may never hold.

    The list never holds a ``stored_secret_address`` gap, and never a
    ``caller_address`` gap of an operation that takes a stored secret and an
    address the caller gives.
    """
    secret_ops = {
        (op.connector, op.op_id) for op in ops if sends_stored_secret_to_caller_address(op)
    }
    return [
        f"REFUSED {connector} {op_id} rule {rule!r}: the operation takes a stored secret "
        "and an address the caller gives; fix the operation, the gap list may not hold it"
        for connector, op_id, rule in sorted(known)
        if rule == "stored_secret_address"
        or (rule == "caller_address" and (connector, op_id) in secret_ops)
    ]


def find_problems(ops: list[OperationContract]) -> dict[Gap, list[str]]:
    registered = {op.op_id for op in ops}
    found: dict[Gap, list[str]] = {}
    for op in ops:
        for rule, problems in check_operation(op, registered).items():
            found[(op.connector, op.op_id, rule)] = problems
    return found


# ---------------------------------------------------------------------------
# Live check against what MEHO registers at start-up
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Set the env vars :class:`Settings` needs (the registrars read it)."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _stub_embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


def contract_of(row: EndpointDescriptor, group: OperationGroup | None) -> OperationContract:
    """What the stored *row* tells the AI."""
    return OperationContract(
        connector=row.impl_id,
        op_id=row.op_id,
        summary=row.summary,
        description=row.description,
        parameter_schema=row.parameter_schema or {},
        response_schema=row.response_schema,
        llm_instructions=row.llm_instructions,
        safety_level=row.safety_level,
        requires_approval=row.requires_approval,
        group_text=group.when_to_use if group is not None else None,
        has_preview_builder=row.op_id in _PREVIEW_BUILDERS,
        effect=row.effect,
    )


async def _registered_operations() -> list[OperationContract]:
    await run_typed_op_registrars(embedding_service=_stub_embedding_service())
    async with get_sessionmaker()() as session:
        rows = (
            (
                await session.execute(
                    select(EndpointDescriptor).where(
                        EndpointDescriptor.tenant_id.is_(None),
                        EndpointDescriptor.source_kind.in_(("typed", "composite")),
                    )
                )
            )
            .scalars()
            .all()
        )
        groups = {g.id: g for g in (await session.execute(select(OperationGroup))).scalars()}
    return [contract_of(row, groups.get(row.group_id) if row.group_id else None) for row in rows]


@pytest.mark.asyncio
async def test_operation_contracts_match_the_gap_list() -> None:
    """Every hand-written operation meets the fifteen rules, or its gap is in the list."""
    ops = await _registered_operations()
    assert ops, "no typed or multi-step operation was registered"

    gaps = load_gaps()
    seen_connectors = {op.connector for op in ops}
    unknown = {connector for connector, _, _ in gaps} - seen_connectors
    assert not unknown, f"the gap list names connectors that registered nothing: {sorted(unknown)}"

    messages = refused_gaps(ops, gaps) + compare_with_gaps(find_problems(ops), gaps)
    assert not messages, (
        "operation contracts do not match "
        f"tests/data/{GAPS_FILE.name}. Fix a new gap in the operation; "
        "never add it to the list. Remove an entry once its gap is fixed.\n" + "\n".join(messages)
    )


@pytest.mark.asyncio
async def test_reads_with_a_write_word_are_registered_and_safe() -> None:
    """The allow list names only real, 'safe' operations, so a stale entry is caught."""
    safe_ops = {op.op_id for op in await _registered_operations() if op.safety_level == "safe"}
    stale = sorted(set(READS_WITH_A_WRITE_WORD) - safe_ops)
    assert not stale, f"not registered as a 'safe' operation; remove from the allow list: {stale}"


@pytest.mark.asyncio
async def test_not_operation_ids_are_named_and_not_registered() -> None:
    """Each entry is still named by some guidance and is no operation id, so the list stays short.

    An entry that became a real operation id must leave the list, so that
    rule 12 checks it. An entry that no guidance names any more is dead.
    """
    ops = await _registered_operations()
    registered = {op.op_id for op in ops}
    stale = sorted(set(NOT_OPERATION_IDS) & registered)
    assert not stale, f"now a registered operation; remove from NOT_OPERATION_IDS: {stale}"
    named = set().union(*(named_operation_ids(op) for op in ops))
    unused = sorted(set(NOT_OPERATION_IDS) - named)
    assert not unused, f"no guidance names these any more; remove from NOT_OPERATION_IDS: {unused}"


@pytest.mark.asyncio
async def test_not_caller_addresses_name_registered_address_fields() -> None:
    """Each entry names a registered field that looks like an address, so the list stays short."""
    fields = {
        (op.op_id, path)
        for op in await _registered_operations()
        for path in address_fields(op.parameter_schema)
    }
    stale = sorted(set(NOT_CALLER_ADDRESSES) - fields)
    assert not stale, f"no registered address field; remove from NOT_CALLER_ADDRESSES: {stale}"


def test_gap_list_names_only_known_rules() -> None:
    """A typo in a rule name must not hide a gap."""
    assert {rule for _, _, rule in load_gaps()} <= set(RULES)
