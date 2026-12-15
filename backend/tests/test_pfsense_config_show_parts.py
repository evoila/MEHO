# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``pfsense.config.show`` returns the whole configuration, or one part of it.

MEHO keeps no result handle for this answer, so it must fit one answer (the
delivery limit of one call); an approved request keeps its answer. These
tests run the approved call (``call_operation_with_approval``), with the
real reducer and the real delivery limit:

* a configuration over the limit, asked with no ``section``, comes back as
  the list of its top-level elements, with no XML;
* with ``section`` the answer holds that element only, and a secret field
  inside it is hidden;
* a configuration that fits the limit comes back whole.

The made-up texts below are built from parts at run time.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any
from unittest.mock import AsyncMock

import pytest
from jsonschema import Draft202012Validator

from meho_backplane.connectors.pfsense import PFSENSE_OPS
from meho_backplane.connectors.pfsense.config_sections import (
    ENVELOPE_RESERVE_BYTES,
    answer_budget,
    config_answer,
)
from meho_backplane.connectors.pfsense.redaction import (
    REDACTED,
    ConfigSection,
    redact_config_sections,
    redact_config_xml,
)
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations.approval_queue import (
    approve_request,
    get_request,
    read_approval_result,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.delivery_budget import measure_delivered_wire_bytes
from meho_backplane.operations.dispatcher import set_default_reducer
from meho_backplane.operations.jsonflux_reducer import JsonFluxReducer
from meho_backplane.operations.meta_tools import call_operation, call_operation_with_approval
from meho_backplane.settings import get_settings
from meho_backplane.untrusted_text import with_data_notice
from tests._config_text_reads import FILES, TENANT, arguments, finish, person, seed, start

_OP = "pfsense.config.show"

#: A made-up text a person could type into a free-text field.
_TYPED_TEXT = "-".join(("made", "up", "typed", "text", "4711"))
#: A made-up value of a field MEHO hides by its name.
_HIDDEN = "".join(("made", "up", "radius", "value"))

_SYSTEM = (
    f"<system><hostname>fw</hostname><radius_secret>{_HIDDEN}</radius_secret>"
    f"<descr>{_TYPED_TEXT}</descr></system>"
)


def _config(filter_rules: int) -> str:
    """A configuration whose ``<filter>`` element holds *filter_rules* rules."""
    rules = "".join(
        f"<rule><tracker>{1600000000 + index}</tracker><descr>rule {index}</descr></rule>"
        for index in range(filter_rules)
    )
    return (
        '<?xml version="1.0"?>\n<pfsense><version>21.7</version>'
        f"{_SYSTEM}<filter>{rules}</filter><nat/></pfsense>\n"
    )


#: About 400 KiB of text: over the delivery limit of 256 KiB.
_LARGE = _config(6000)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    start(monkeypatch)
    yield
    finish()


@pytest.fixture
async def commands(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[AsyncMock]:
    """The stand-in command, with the reducer a running install uses."""
    set_default_reducer(JsonFluxReducer())
    yield await seed(monkeypatch)


def _limit() -> int:
    return get_settings().result_complete_response_wire_max_bytes


async def _approved(params: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run the approved call; an answer it returns must match the declared schema."""
    result = await call_operation_with_approval(person(), arguments(_OP, params))
    if result.get("result") is not None:
        schema = next(op.response_schema for op in PFSENSE_OPS if op.op_id == _OP)
        Draft202012Validator(schema).validate(result["result"])
    return result


# ---------------------------------------------------------------------------
# Through the approved call
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_config_over_the_limit_comes_back_as_the_list_of_its_parts(
    commands: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(FILES, "pfsense_config", _LARGE)
    assert measure_delivered_wire_bytes({"config_xml": _LARGE}) > _limit()

    result = await _approved()

    assert result["status"] == "ok", result
    assert result["delivery"] == "complete"
    assert result.get("handle") is None
    answer = result["result"]
    assert answer["config_xml"] is None
    assert answer["length"] == 0
    assert answer["redacted_count"] == 1
    _cleaned, _count, parts = redact_config_sections(_LARGE)
    assert answer["sections"] == {part.name: len(part.xml) for part in parts}
    assert list(answer["sections"]) == ["version", "system", "filter", "nat"]
    assert "Call again with section" in answer["note"]
    assert "<rule>" not in repr(result)
    assert _HIDDEN not in repr(result)


@pytest.mark.asyncio
async def test_a_section_of_a_config_over_the_limit_comes_back_as_that_part(
    commands: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(FILES, "pfsense_config", _LARGE)

    result = await _approved({"section": "system"})

    assert result["status"] == "ok", result
    assert result["delivery"] == "complete"
    answer = result["result"]
    assert answer["section"] == "system"
    assert answer["config_xml"] == _SYSTEM.replace(_HIDDEN, REDACTED)
    assert answer["length"] == len(answer["config_xml"])
    assert "sections" not in answer
    assert "<filter>" not in answer["config_xml"]


@pytest.mark.asyncio
async def test_a_secret_field_inside_a_section_is_hidden_and_free_text_stays(
    commands: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(FILES, "pfsense_config", _LARGE)

    result = await _approved({"section": "system"})

    answer = result["result"]
    assert f"<radius_secret>{REDACTED}</radius_secret>" in answer["config_xml"]
    assert answer["redacted_count"] == 1
    assert _TYPED_TEXT in answer["config_xml"]
    assert _HIDDEN not in repr(result)


@pytest.mark.asyncio
async def test_a_config_at_the_limit_comes_back_whole(
    commands: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The largest configuration the handler returns whole is delivered whole."""
    budget = _limit() - ENVELOPE_RESERVE_BYTES

    def _size(rules: int) -> int:
        cleaned, count = redact_config_xml(_config(rules))
        return measure_delivered_wire_bytes(
            {"config_xml": cleaned, "length": len(cleaned), "redacted_count": count}
        )

    # The largest number of rules whose answer fits, by halving the range.
    rules, over = 1, 6000
    assert _size(rules) <= budget < _size(over)
    while over - rules > 1:
        middle = (rules + over) // 2
        if _size(middle) <= budget:
            rules = middle
        else:
            over = middle
    monkeypatch.setitem(FILES, "pfsense_config", _config(rules))

    result = await _approved()

    assert result["status"] == "ok", result
    assert result["delivery"] == "complete"
    answer = result["result"]
    assert answer["config_xml"] == _config(rules).replace(_HIDDEN, REDACTED)
    assert "sections" not in answer
    # The fields MEHO puts around the result fit the bytes kept free for them.
    around = measure_delivered_wire_bytes(with_data_notice(result)) - _size(rules)
    assert 0 < around <= ENVELOPE_RESERVE_BYTES

    # One rule more is over the limit: the answer is the list.
    monkeypatch.setitem(FILES, "pfsense_config", _config(rules + 1))
    result = await _approved()
    assert result["result"]["config_xml"] is None
    assert "filter" in result["result"]["sections"]


def _plain(characters: int) -> str:
    """A configuration of *characters* characters, none of which is escaped."""
    filler = "r" * (characters - len("<pfsense><filter></filter></pfsense>"))
    return f"<pfsense><filter>{filler}</filter></pfsense>"


@pytest.mark.asyncio
async def test_the_largest_config_that_comes_back_whole_at_the_default_limit(
    commands: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """At the default limit a configuration of 126,916 characters comes back whole.

    The limit counts the answer as it is sent: once as text and once as
    structured content. So the XML that fits is about half of the limit. A
    line break or a tab counts 5 bytes and a ``"`` counts 6, where another
    ASCII character counts 2.
    """
    assert _limit() == 262144
    assert answer_budget(_limit()) == 262144 - ENVELOPE_RESERVE_BYTES == 253952
    largest = 126916

    monkeypatch.setitem(FILES, "pfsense_config", _plain(largest))
    result = await _approved()
    assert result["delivery"] == "complete"
    assert result["result"]["config_xml"] == _plain(largest)
    assert result["result"]["length"] == largest

    monkeypatch.setitem(FILES, "pfsense_config", _plain(largest + 1))
    result = await _approved()
    assert result["result"]["config_xml"] is None
    assert result["result"]["sections"] == {"filter": largest + 1 - len("<pfsense></pfsense>")}

    def _cost(character: str) -> int:
        return measure_delivered_wire_bytes({"x": character}) - measure_delivered_wire_bytes(
            {"x": ""}
        )

    assert [_cost(c) for c in ("r", "<", "\n", "\t", '"')] == [2, 2, 5, 5, 6]


@pytest.mark.asyncio
async def test_a_small_section_comes_back_with_its_xml_at_a_small_limit(
    commands: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the delivery limit at 8,192 bytes, half of it stays for the answer."""
    monkeypatch.setenv("RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES", "8192")
    get_settings.cache_clear()
    assert _limit() == 8192
    assert answer_budget(8192) == 4096
    monkeypatch.setitem(FILES, "pfsense_config", _LARGE)

    result = await _approved({"section": "system"})

    assert result["status"] == "ok", result
    assert result["delivery"] == "complete"
    assert result["result"]["config_xml"] == _SYSTEM.replace(_HIDDEN, REDACTED)

    # The whole file does not fit: the note names the bytes it was compared with.
    listed = await _approved()
    assert listed["delivery"] == "complete"
    assert listed["result"]["config_xml"] is None
    assert "4096 bytes fit" in listed["result"]["note"]

    # Too large by itself: the note of the part names the same number.
    part = await _approved({"section": "filter"})
    assert part["result"]["config_xml"] is None
    assert "4096 bytes fit" in part["result"]["note"]


@pytest.mark.parametrize(
    ("limit", "budget"),
    [(262144, 253952), (16385, 8193), (16384, 8192), (8192, 4096), (2048, 1024)],
)
def test_the_bytes_kept_free_are_never_more_than_half_of_the_limit(limit: int, budget: int) -> None:
    assert answer_budget(limit) == budget


@pytest.mark.asyncio
async def test_a_section_the_config_does_not_have_is_an_error_that_names_the_parts(
    commands: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(FILES, "pfsense_config", _LARGE)

    result = await _approved({"section": "openvpn"})

    assert result["status"] == "error", result
    assert result.get("result") is None
    text = repr(result)
    assert "top-level elements: version, system, filter, nat" in text
    assert "<rule>" not in text
    assert _HIDDEN not in text


@pytest.mark.asyncio
async def test_a_section_over_the_limit_comes_back_with_its_size_and_no_xml(
    commands: AsyncMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(FILES, "pfsense_config", _LARGE)

    result = await _approved({"section": "filter"})

    assert result["status"] == "ok", result
    assert result["delivery"] == "complete"
    answer = result["result"]
    assert answer["config_xml"] is None
    assert answer["section"] == "filter"
    assert "too large for one answer" in answer["note"]
    assert "<rule>" not in repr(result)


@pytest.mark.asyncio
@pytest.mark.parametrize("section", ["", "a b", "../x", "x" * 65, "cert#b", 7])
async def test_a_section_name_of_another_shape_is_refused_and_no_command_runs(
    commands: AsyncMock, section: Any
) -> None:
    result = await _approved({"section": section})
    assert result["status"] == "error", result
    commands.assert_not_called()


@pytest.mark.asyncio
async def test_a_call_with_a_section_waits_for_a_person_and_no_command_runs(
    commands: AsyncMock,
) -> None:
    result = await call_operation(person(), arguments(_OP, {"section": "system"}))
    assert result["status"] == "awaiting_approval", result
    commands.assert_not_called()


# ---------------------------------------------------------------------------
# The parts of a cleaned configuration
# ---------------------------------------------------------------------------


def test_each_part_is_cut_from_the_cleaned_text_of_the_whole_file() -> None:
    cleaned, count, parts = redact_config_sections(_config(3))
    assert (cleaned, count) == redact_config_xml(_config(3))
    assert [part.name for part in parts] == ["version", "system", "filter", "nat"]
    for part in parts:
        assert part.xml in cleaned
    assert parts[0] == ConfigSection("version", "<version>21.7</version>", 0)
    assert parts[1].redacted_count == 1
    assert parts[3] == ConfigSection("nat", "<nat/>", 0)
    assert sum(part.redacted_count for part in parts) == count


def test_a_rule_that_depends_on_an_open_element_holds_inside_a_part() -> None:
    """Below ``<acme>`` every ``dns_*`` element is hidden, also in the part alone."""
    value = "".join(("made", "up", "provider", "value"))
    config = (
        "<pfsense><installedpackages><acme><dns_ovhovh_as>"
        f"{value}</dns_ovhovh_as></acme></installedpackages></pfsense>"
    )
    _cleaned, _count, parts = redact_config_sections(config)
    assert [part.name for part in parts] == ["installedpackages"]
    assert value not in parts[0].xml
    assert parts[0].redacted_count == 1


def test_a_section_name_that_occurs_more_than_once_gives_each_of_these_elements() -> None:
    hidden = f"<radius_secret>{_HIDDEN}</radius_secret>"
    config = (
        "<pfsense><cert><descr>a</descr></cert><system/>"
        f"<cert><descr>b</descr>{hidden}</cert><cert/></pfsense>"
    )
    cleaned = redact_config_sections(config)
    assert [part.name for part in cleaned[2]] == ["cert", "system", "cert", "cert"]

    answer = config_answer(cleaned, "cert", 262144)
    assert answer["config_xml"] == (
        "<cert><descr>a</descr></cert>\n"
        f"<cert><descr>b</descr><radius_secret>{REDACTED}</radius_secret></cert>\n"
        "<cert/>"
    )
    assert answer["length"] == len(answer["config_xml"])
    assert answer["redacted_count"] == 1

    # The list names the element once, with the length of all of them.
    listed = config_answer(cleaned, None, 0)
    assert listed["sections"] == {"cert": sum(len(p.xml) for p in cleaned[2]) - 9, "system": 9}


def test_an_attribute_of_a_top_level_element_is_hidden_and_counted_in_its_part() -> None:
    config = '<pfsense><system note="typed"><hostname>fw</hostname></system></pfsense>'
    _cleaned, count, parts = redact_config_sections(config)
    assert parts[0].xml == f'<system note="{REDACTED}"><hostname>fw</hostname></system>'
    assert parts[0].redacted_count == count == 1


def test_a_config_with_no_top_level_element_has_no_parts() -> None:
    assert redact_config_sections("<pfsense></pfsense>")[2] == []
    assert redact_config_sections("<pfsense/>")[2] == []


# ---------------------------------------------------------------------------
# The stored result of an approved call
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_the_one_who_asked_reads_the_config_from_the_stored_result(
    commands: AsyncMock,
) -> None:
    """Call, approve, then read the result: ``result.result.config_xml`` is the XML.

    These are the steps the command line help shows for a call that waits.
    """
    asker = person()
    waiting = await call_operation(asker, arguments(_OP))
    assert waiting["status"] == "awaiting_approval", waiting
    assert waiting.get("result") is None
    request_id = uuid.UUID(waiting["extras"]["approval_request_id"])
    commands.assert_not_called()

    approver = asker.model_copy(update={"sub": "person-approver"})
    async with get_sessionmaker()() as session:
        await approve_request(session, request_id, operator=approver, params={})
        await session.commit()
    async with get_sessionmaker()() as session:
        request = await get_request(session, tenant_id=TENANT, request_id=request_id)
    run = await resume_dispatch_after_approval(operator=approver, request=request)
    assert run.status == "ok", run

    async with get_sessionmaker()() as session:
        stored = await read_approval_result(session, operator=asker, request_id=request_id)
        await session.commit()
    view = {"status": stored.status, "result": stored.resume_result}
    assert view["status"] == "approved"
    assert view["result"]["result"]["config_xml"] == FILES["pfsense_config"]
