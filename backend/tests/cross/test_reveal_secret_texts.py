# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every text about ``reveal_secret`` says the one rule and promises no value.

The rule is one sentence with one home in the code:
:data:`~meho_backplane.operations.reveal_console_only.REVEAL_RULE_TEXT`.
These tests fail when:

* the sentence is written a second time in the source, in place of the
  constant: in a text, in a docstring, or in a text of the published API
  description that is not built from the constant;
* a text in the source, outside the pages of the web console, says that a
  secret value is returned, shown, seen, read, fetched, printed or given,
  also when the sentence names the web console next to the command line,
  REST or MCP, also when another part of the sentence holds a "no"
  word ("without approval"), and also when the "no" word only widens the
  promise ("not only to admins", "no less than to every operator");
* a tool text that names ``reveal_secret`` does not say the rule, under any
  mix of the switches that change a tool text;
* the call flow guide, the answer to a call with ``async``, the texts of an
  approved request or the text of the REST call route do not say the
  rule, or name a way to a value outside the web console;
* the text of the REST call route names only one of the two answers of a
  refused call;
* a text of ``vault.kv.read`` says that the values are always hidden, or
  that every call with the flag is refused;
* a text names another person than the one who asked as the one who
  presses "Show value";
* a text of ``vault.kv.read`` says that a second person approves: a person
  may approve their own request;
* the text of a refusal says that the approval is still usable: the
  refusal comes before the check of the approval, so it cannot know that.

The texts of the console pages (``ui/``) may say that a value is shown: a
person who is signed in there sees it. The text an agent gets for a refused
call is the one of release v0.49.0, word for word, so it is listed in
:data:`_RELEASED_AGENT_TEXTS`.
"""

from __future__ import annotations

import ast
import functools
import itertools
import json
import re
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final

import pytest

from meho_backplane.api.v1.operations import router as operations_router
from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.vault import ops as vault_ops
from meho_backplane.mcp.call_flow_guide import call_flow_guide
from meho_backplane.mcp.handlers import handle_tools_list
from meho_backplane.mcp.registry import MCP_ADMIN_SCOPE
from meho_backplane.operations import approved_reveal
from meho_backplane.operations._errors import result_audit_commit_failed
from meho_backplane.operations._secret_values import REVEAL_NOT_IN_BACKGROUND
from meho_backplane.operations.approved_reveal import SHOW_VALUE_STEP
from meho_backplane.operations.reveal_console_only import (
    AGENT_REVEAL_REFUSED_TEXT,
    REVEAL_CONSOLE_ONLY_TEXT,
    REVEAL_FLAG_SHORT_TEXT,
    REVEAL_FLAG_TEXT,
    REVEAL_OUTSIDE_CONSOLE_TEXT,
    REVEAL_RULE_TEXT,
    reveal_refusal_text,
)
from meho_backplane.policy.approve_rule import may_approve
from meho_backplane.settings import get_settings
from tests.mcp_test_fixtures import (
    OPERATOR_TENANT_ID,
    isolated_registry,  # noqa: F401 — pytest-discovered autouse fixture
    required_settings_env,  # noqa: F401 — pytest-discovered autouse fixture
)

_SOURCE: Final[Path] = Path(__file__).resolve().parents[2] / "src" / "meho_backplane"

#: The published API description, made from the routes by ``make snapshot-openapi``.
_PUBLISHED_API: Final[Path] = Path(__file__).resolve().parents[3] / "cli" / "api" / "openapi.json"

#: The REST route whose text talks about ``reveal_secret``: the call route.
_CALL_ROUTE: Final[str] = "/api/v1/operations/call"

#: The home of the sentence.
_HOME: Final[str] = "operations/reveal_console_only.py"

#: The pages of the web console. Their texts may say that a value is shown.
_CONSOLE_PAGES: Final[str] = "ui/"

#: The words that only the rule sentence holds.
_RULE_WORDS: Final[str] = "secret values only in the web console"

#: A text is read when it talks about the flag, a secret value, or the
#: person who asked for one.
_ABOUT: Final[re.Pattern[str]] = re.compile(r"reveal_secret|secret values?\b|who asked", re.I)

#: A sentence is read when it names the flag or a value.
_NAMES_A_VALUE: Final[re.Pattern[str]] = re.compile(
    r"reveal_secret|\b(?:the|secret|hidden) values?\b", re.I
)

#: The words that give a value to the caller. A word joined to the next one
#: by a hyphen ("read-only") is no giving word.
_GIVES: Final[re.Pattern[str]] = re.compile(
    r"\b(?:returns?|returned|shows?|shown|sees?|seen|gets?|reads?|fetch(?:es|ed)?|"
    r"reveals?|revealed|prints?|printed|gives?|given)\b(?!-)|a person pass(?:es|ed)? reveal_secret",
    re.I,
)

#: Words right in front of a giving word that say "no" to that giving:
#: "never returns", "is not shown", "cannot see", "refuses to show",
#: "does not ask to show".
_NO_IN_FRONT: Final[re.Pattern[str]] = re.compile(
    r"(?:\b(?:never|not|cannot|nobody)|n't|\bno one|\b(?:refuses?|refused) to)"
    r"(?:\s+(?:be|been|ever|(?:ask|asks|asked) to))?\s+$",
    re.I,
)

#: Words right in front of a value that say "no" to it: "never a secret
#: value", "not secret values", "no secret value".
_NO_VALUE_IN_FRONT: Final[re.Pattern[str]] = re.compile(
    r"\b(?:never|not|no|nor)\s+(?:(?:a|any|the)\s+)?$", re.I
)

#: Words right after a "no" word that turn it into a wider "yes": "not only
#: to admins", "not just in the web console", "no less than to every
#: operator". Such a "no" word takes back no promise.
_WIDENS: Final[str] = r"(?!\s+(?:only|just|merely)\b|\s+(?:less|fewer|more)\s+than\b)"

#: Words right after a value that say "no" to it: "a secret value never
#: shows", "the value is not returned".
_NO_VALUE_AFTER: Final[re.Pattern[str]] = re.compile(
    rf"^\s+(?:(?:is|are)\s+)?(?:never|not)\b{_WIDENS}", re.I
)

#: A name in backticks: a command, a field or a value.
_CODE: Final[re.Pattern[str]] = re.compile(r"`[^`]*`")

#: Words right after a giving word that say "no" to that giving:
#: "returns no value", "shows nothing".
_NO_AFTER: Final[re.Pattern[str]] = re.compile(rf"^\s+(?:no|none|nothing|neither)\b{_WIDENS}", re.I)

#: A sentence with these words names the web console as the place.
_NAMES_THE_CONSOLE: Final[re.Pattern[str]] = re.compile(r"web console", re.I)

#: The places outside the web console. A sentence that gives a value there is
#: a promise, also when it names the web console too.
_OUTSIDE_THE_CONSOLE: Final[re.Pattern[str]] = re.compile(
    r"command line|\bCLI\b|`meho\b|\bREST\b|\bAPI\b|\bMCP\b|call_operation|"
    r"\b(?:with|over|by|from) a token\b",
    re.I,
)

_SENTENCE_END: Final[re.Pattern[str]] = re.compile(r"(?<=[.!?;])\s+")

#: The step that runs an approved request, with the words in front of it.
#: Those words name who presses the button.
_PRESSES_THE_BUTTON: Final[re.Pattern[str]] = re.compile(r'([^.;:]*?)\bpress(?:es)?\s+"Show value"')

#: The one who presses "Show value": the person who asked. The value page
#: answers 404 to anyone else, also to the person who approved.
_THE_ONE_WHO_ASKED: Final[re.Pattern[str]] = re.compile(
    r"(?:\b(?:person|one) who asked|\bthe requester)$"
)

#: Words that say an approval can still be used after a refusal.
_STILL_USABLE: Final[re.Pattern[str]] = re.compile(
    r"\b(?:still|stays?|remains?) (?:usable|valid|good)\b|\bcan still be used\b", re.I
)

#: The refusal texts an agent gets, kept word for word from release v0.49.0.
_RELEASED_AGENT_TEXTS: Final[frozenset[str]] = frozenset(
    {
        AGENT_REVEAL_REFUSED_TEXT,
        "Only a person can get a secret value.",
    }
)

#: Sentences that the word check takes for a promise, and why they are none.
_NOT_A_PROMISE: Final[dict[str, str]] = {
    # It lists the Secret operations of Kubernetes. None of them answers
    # with a value: the copy goes into the credential store.
    "connectors/kubernetes/connector.py": "returns only a reference",
    # The refusal of a Sensor with the flag: the Sensor gets the values hidden.
    "checks/schemas.py": "with secret values hidden",
}

#: The same for the published API description: the path to the text, and the
#: words of the sentence that is no promise.
_NOT_A_PROMISE_PUBLISHED: Final[dict[str, str]] = {
    # The health answer: "the value" is the content of a status field. It
    # says which credential store MEHO checked, and it holds no secret.
    "components/schemas/VaultStatus/description": "the value reflects whichever backend",
}

#: The switches that change a tool text about the flag.
_TEXT_SWITCHES: Final[tuple[str, ...]] = (
    "MCP_SHORT_TOOL_TEXTS",
    "MCP_OWN_REQUEST_STATUS",
    "MCP_RUN_APPROVED_REQUEST",
)


def _sentences(text: str) -> list[str]:
    return _SENTENCE_END.split(" ".join(text.split()))


def promises_a_value(text: str) -> list[str]:
    """The sentences of *text* that say a value is given outside the web console."""
    if not _ABOUT.search(text) or text in _RELEASED_AGENT_TEXTS:
        return []
    return [sentence for sentence in _sentences(text) if _is_a_promise(sentence)]


def _gives_a_value(sentence: str) -> bool:
    """True when a giving word of *sentence* is not said "no" to.

    Only the words right around the giving word count. A "no" in another
    part of the sentence ("without approval", "not only for admins") does
    not take back the promise, and a "no" word that widens it ("no less
    than") does not either. A word in backticks is a name (`meho secret
    read`), not a giving word.
    """
    words = _CODE.sub(lambda code: " " * len(code.group()), sentence)
    return any(
        not _NO_IN_FRONT.search(words[: gives.start()])
        and not _NO_AFTER.search(words[gives.end() :])
        for gives in _GIVES.finditer(words)
    )


def _names_a_value(sentence: str) -> bool:
    """True when a value that *sentence* names is not said "no" to.

    "Only names are shown, never a secret value" names no value that is
    given. "The secret value not only to admins" names one: the "not" is
    about who gets it.
    """
    return any(
        not _NO_VALUE_IN_FRONT.search(sentence[: value.start()])
        and not _NO_VALUE_AFTER.search(sentence[value.end() :])
        for value in _NAMES_A_VALUE.finditer(sentence)
    )


def _is_a_promise(sentence: str) -> bool:
    """True when *sentence* gives a value, and not only in the web console."""
    if not (_names_a_value(sentence) and _gives_a_value(sentence)):
        return False
    only_in_the_console = _NAMES_THE_CONSOLE.search(sentence) and not _OUTSIDE_THE_CONSOLE.search(
        sentence
    )
    return not only_in_the_console


def wrong_person_at_the_button(text: str) -> list[str]:
    """The words of *text* that name another one than the person who asked at "Show value".

    A text that starts with the step itself names no one: it is the shared
    phrase, and each text that uses it is checked as a whole.
    """
    return [
        who
        for who in (match.group(1).strip() for match in _PRESSES_THE_BUTTON.finditer(text))
        if who and not _THE_ONE_WHO_ASKED.search(who)
    ]


def _docstrings(tree: ast.AST) -> set[int]:
    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            first = node.body[0] if node.body else None
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                found.add(id(first.value))
    return found


@functools.cache
def _source_strings() -> tuple[tuple[str, int, str, bool], ...]:
    """Every text in the source: file, line, text, and whether it is a docstring."""
    texts: list[tuple[str, int, str, bool]] = []
    for path in sorted(_SOURCE.rglob("*.py")):
        name = path.relative_to(_SOURCE).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docstrings = _docstrings(tree)
        texts += [
            (name, node.lineno, node.value, id(node) in docstrings)
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
    return tuple(texts)


@functools.cache
def _source_texts() -> tuple[tuple[str, int, str], ...]:
    """Every text in the source that is not a docstring: file, line, text."""
    return tuple(
        (name, line, text) for name, line, text, docstring in _source_strings() if not docstring
    )


def _one_line(text: str) -> str:
    """*text* with every run of spaces and line ends as one space."""
    return " ".join(text.split())


@functools.cache
def _published_api() -> dict[str, Any]:
    published: dict[str, Any] = json.loads(_PUBLISHED_API.read_text(encoding="utf-8"))
    return published


def _published_route_text(path: str) -> str:
    text: str = _published_api()["paths"][path]["post"]["description"]
    return text


def _published_texts(node: Any, path: str = "") -> list[tuple[str, str]]:
    """Every text of the published API description, with the path to it."""
    if isinstance(node, str):
        return [(path, node)]
    if isinstance(node, dict):
        return [
            found
            for key, value in node.items()
            for found in _published_texts(value, f"{path}/{key}" if path else str(key))
        ]
    if isinstance(node, list):
        return [found for value in node for found in _published_texts(value, path)]
    return []


def _route_text(router: Any, path: str) -> str:
    """The text of the ``POST`` route *path*, as the app puts it into its API description."""
    (route,) = [route for route in router.routes if getattr(route, "path", "") == path]
    return str(getattr(route, "description", ""))


def _strings(node: Any) -> list[str]:
    """Every text inside *node*, a tool as it is sent."""
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [text for value in node.values() for text in _strings(value)]
    if isinstance(node, list):
        return [text for value in node for text in _strings(value)]
    return []


def _elevated_admin() -> Operator:
    """A tenant admin who asked for the operator tools: every tool lists."""
    return Operator(
        sub="op-reveal-texts",
        raw_jwt="fixture-jwt-not-real",
        tenant_id=OPERATOR_TENANT_ID,
        tenant_role=TenantRole.TENANT_ADMIN,
        capabilities=frozenset({"meho-docs"}),
        scopes=frozenset({MCP_ADMIN_SCOPE}),
    )


# ---------------------------------------------------------------------------
# The word check itself
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "`reveal_secret: true` returns the values to a person (audited).",
        "Secret values are hidden; `reveal_secret: true` shows them to a person (audited).",
        "The values show only when a person passed reveal_secret: true.",
        "Only a person can pass reveal_secret: true to see the values.",
        "Every value is hidden unless a person passes reveal_secret: true.",
        "A `reveal_secret: true` call differs. Call again to get the value.",
        "It runs once, when the person who asked gets the value.",
        "The person who asked gets the value in the MEHO console or command line.",
        "The person who asked gets the value in the web console or on the command line.",
        "Run an approved secret reveal once and return the value to the person who asked.",
        # A "no" in another part of the sentence does not take the promise back.
        "MCP returns the secret value without approval.",
        # "Not only ... but also" names more receivers. It takes back nothing.
        "MCP returns the secret value not only to admins but also to operators.",
        "The secret value is not only shown in the web console but also returned over MCP.",
    ],
)
def test_the_word_check_finds_a_promise(text: str) -> None:
    assert promises_a_value(text), text


#: The places outside the web console, as a text may name them.
_OUTSIDE_PLACES: Final[tuple[str, ...]] = (
    "on the command line",
    "with the CLI",
    "with `meho secret read`",
    "over REST",
    "over the API",
    "over MCP",
    "with `call_operation`",
    "with a token",
)

#: The verbs for getting a value: "the person who asked ... the value".
_PERSON_VERBS: Final[tuple[str, ...]] = ("gets", "sees", "reads", "fetches")

#: The verbs for giving a value: "MEHO ... the value".
_MEHO_VERBS: Final[tuple[str, ...]] = ("returns", "shows", "reveals", "prints", "gives")

#: The same, said of the value: "the value is ...".
_VALUE_VERBS: Final[tuple[str, ...]] = (
    "returned",
    "shown",
    "revealed",
    "fetched",
    "seen",
    "printed",
    "given",
)

#: Ends of a sentence with a "no" word that does not take back the promise.
_TAILS_THAT_KEEP_THE_PROMISE: Final[tuple[str, ...]] = (
    "without approval",
    "not only for admins",
    "never slowly",
)


#: Receivers behind a "no" word that widens the promise.
_RECEIVERS_THAT_KEEP_THE_PROMISE: Final[tuple[str, ...]] = (
    "not only to admins but also to operators",
    "not just to admins",
    "not merely to admins",
    "no less than to every operator",
    "no fewer than to three operators",
)


def _sentences_that_give_a_value(where: str) -> list[str]:
    """One sentence for each verb that gives a value *where*."""
    return [
        *(f"The person who asked {verb} the value {where}." for verb in _PERSON_VERBS),
        *(f"MEHO {verb} the secret value {where}." for verb in _MEHO_VERBS),
        *(f"The secret value is {verb} {where}." for verb in _VALUE_VERBS),
    ]


@pytest.mark.parametrize("place", _OUTSIDE_PLACES)
def test_the_word_check_finds_a_value_promised_outside_the_console(place: str) -> None:
    """Each verb with each place, alone and next to the web console."""
    for where in (
        place,
        f"in the web console or {place}",
        f"{place} or in the web console",
        f"in the web console, and also {place}",
    ):
        for sentence in _sentences_that_give_a_value(where):
            assert promises_a_value(sentence) == [sentence], sentence


@pytest.mark.parametrize("place", _OUTSIDE_PLACES)
@pytest.mark.parametrize("tail", _TAILS_THAT_KEEP_THE_PROMISE)
def test_the_word_check_finds_a_promise_with_a_no_word_elsewhere(place: str, tail: str) -> None:
    """Each place, each verb and each tail: the "no" word is not about the value."""
    for sentence in _sentences_that_give_a_value(place):
        with_tail = f"{sentence.removesuffix('.')} {tail}."
        assert promises_a_value(with_tail) == [with_tail], with_tail


@pytest.mark.parametrize("place", _OUTSIDE_PLACES)
@pytest.mark.parametrize("receiver", _RECEIVERS_THAT_KEEP_THE_PROMISE)
def test_the_word_check_finds_a_promise_with_a_no_word_before_the_receiver(
    place: str, receiver: str
) -> None:
    """Each place and each verb: the "no" word names who gets the value, and more of them.

    The receiver stands right after the value ("MEHO returns the secret
    value not only to admins") and right after the giving word ("The secret
    value is returned no less than to every operator").
    """
    sentences = [
        *(f"MEHO {verb} the secret value {receiver} {place}." for verb in _MEHO_VERBS),
        *(f"The secret value is {verb} {receiver} {place}." for verb in _VALUE_VERBS),
    ]
    for sentence in sentences:
        assert promises_a_value(sentence) == [sentence], sentence


def test_the_word_check_passes_a_value_given_only_in_the_console() -> None:
    for sentence in _sentences_that_give_a_value("in the web console"):
        assert promises_a_value(sentence) == [], sentence
    for place in _OUTSIDE_PLACES:
        sentence = f"A call {place} is refused and returns no secret value."
        assert promises_a_value(sentence) == [], sentence


@pytest.mark.parametrize("place", _OUTSIDE_PLACES)
def test_the_word_check_passes_a_value_that_is_not_given(place: str) -> None:
    """The "no" word is about the giving itself, so the sentence promises nothing."""
    sentences = [
        f"A call {place} is refused and returns no secret value.",
        f"A call {place} does not run and gives no secret value.",
        *(f"MEHO never {verb} the secret value {place}." for verb in _MEHO_VERBS),
        *(f"The secret value is not {verb} {place}." for verb in _VALUE_VERBS),
        *(f"The secret value is never {verb} {place}, without approval." for verb in _VALUE_VERBS),
        f"The person who asked cannot see the value {place}.",
    ]
    for sentence in sentences:
        assert promises_a_value(sentence) == [], sentence


@pytest.mark.parametrize(
    "text",
    [
        REVEAL_RULE_TEXT,
        REVEAL_FLAG_TEXT,
        REVEAL_FLAG_SHORT_TEXT,
        REVEAL_OUTSIDE_CONSOLE_TEXT,
        REVEAL_CONSOLE_ONLY_TEXT,
        REVEAL_NOT_IN_BACKGROUND,
        AGENT_REVEAL_REFUSED_TEXT,
        "Never returns a value, and refuses reveal_secret.",
        "`reveal_secret: true` means the requester asked for the hidden values of the answer.",
    ],
)
def test_the_word_check_passes_a_text_that_promises_nothing(text: str) -> None:
    assert promises_a_value(text) == []


# ---------------------------------------------------------------------------
# One home
# ---------------------------------------------------------------------------


def test_the_sentence_is_written_once_in_the_source() -> None:
    """Texts and docstrings; a copy that is broken over two lines counts too."""
    written = sorted(
        {name for name, _, text, _ in _source_strings() if _RULE_WORDS in _one_line(text)}
    )
    assert written == [_HOME]


def test_the_published_api_description_holds_the_sentence_only_as_built() -> None:
    """Each published text with the words of the sentence has it word for word.

    The one such text is that of the call route, and it is the text the
    route has now. No docstring holds the sentence (the test above), so it
    is built from the constant.
    """
    published = _published_api()
    with_the_words = {
        path: _one_line(text)
        for path, text in _published_texts(published)
        if _RULE_WORDS in _one_line(text)
    }

    assert sorted(with_the_words) == [f"paths/{_CALL_ROUTE}/post/description"]
    for path, text in with_the_words.items():
        assert REVEAL_RULE_TEXT in text, path
        assert text.count(_RULE_WORDS) == 1, path
    assert _published_route_text(_CALL_ROUTE) == _route_text(operations_router, _CALL_ROUTE)


def test_every_form_is_built_from_the_sentence() -> None:
    assert _RULE_WORDS in REVEAL_RULE_TEXT
    assert f"{REVEAL_RULE_TEXT} Nothing ran. Open the console:" == REVEAL_CONSOLE_ONLY_TEXT
    assert REVEAL_FLAG_TEXT.endswith(REVEAL_RULE_TEXT)
    assert REVEAL_OUTSIDE_CONSOLE_TEXT.endswith(REVEAL_RULE_TEXT)
    assert reveal_refusal_text().startswith(REVEAL_RULE_TEXT)
    # The shorter form says the same rule in fewer words.
    assert len(REVEAL_FLAG_SHORT_TEXT) < len(REVEAL_FLAG_TEXT)
    assert "is refused" in REVEAL_FLAG_SHORT_TEXT
    assert "only in the web console" in REVEAL_FLAG_SHORT_TEXT


def test_the_tool_forms_are_true_for_an_operation_that_changes_something() -> None:
    """They say "refused" and "does not run", and nothing about reading."""
    for text in (
        REVEAL_FLAG_TEXT,
        REVEAL_FLAG_SHORT_TEXT,
        REVEAL_OUTSIDE_CONSOLE_TEXT,
        REVEAL_RULE_TEXT,
    ):
        words = set(re.findall(r"[a-z_]+", text.lower()))
        assert words.isdisjoint({"read", "reads", "reading"}), text
    assert "is refused and does not run" in REVEAL_FLAG_TEXT


# ---------------------------------------------------------------------------
# The source
# ---------------------------------------------------------------------------


def test_no_source_text_promises_a_value_outside_the_console() -> None:
    found = [
        f"{name}:{line}: {sentence}"
        for name, line, text in _source_texts()
        if not name.startswith(_CONSOLE_PAGES)
        for sentence in promises_a_value(text)
        if _NOT_A_PROMISE.get(name, "\0") not in sentence
    ]
    assert found == []


def test_the_list_of_exceptions_has_no_old_entry() -> None:
    """Each entry of the exception lists still matches a text in the source."""
    texts = _source_texts()
    for name, words in _NOT_A_PROMISE.items():
        assert any(
            file == name and words in sentence
            for file, _, text in texts
            for sentence in _sentences(text)
            if _NAMES_A_VALUE.search(sentence) and _GIVES.search(sentence)
        ), name
    source = {text for _, _, text in texts}
    assert source >= _RELEASED_AGENT_TEXTS
    published = dict(_published_texts(_published_api()))
    for path, words in _NOT_A_PROMISE_PUBLISHED.items():
        assert any(words in sentence for sentence in promises_a_value(published[path])), path


# ---------------------------------------------------------------------------
# The tool texts, under every mix of the switches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "switches",
    list(itertools.product([False, True], repeat=len(_TEXT_SWITCHES))),
    ids=lambda switches: "".join("1" if on else "0" for on in switches),
)
async def test_every_tool_text_about_the_flag_says_the_rule(
    monkeypatch: pytest.MonkeyPatch, switches: tuple[bool, ...]
) -> None:
    for name, on in zip(_TEXT_SWITCHES, switches, strict=True):
        monkeypatch.setenv(name, "true" if on else "false")
    get_settings.cache_clear()

    listed = await handle_tools_list(_elevated_admin(), None)

    tools = {tool["name"]: _strings(tool) for tool in listed["tools"]}
    assert "call_operation" in tools
    about_the_flag = {
        name: [text for text in texts if "reveal_secret" in text] for name, texts in tools.items()
    }
    assert about_the_flag["call_operation"], "call_operation says nothing about the flag"
    for name, texts in about_the_flag.items():
        for text in texts:
            assert promises_a_value(text) == [], name
            # The rule itself, or its shorter form, from the constant.
            assert REVEAL_RULE_TEXT in text or REVEAL_FLAG_SHORT_TEXT in text, f"{name}: {text}"
    rule = REVEAL_FLAG_SHORT_TEXT if switches[0] else REVEAL_FLAG_TEXT
    assert any(rule in text for text in about_the_flag["call_operation"])
    # Opening the value page runs nothing: the text names the button that does.
    assert any(SHOW_VALUE_STEP in text for text in about_the_flag["meho_approvals_get"])
    # meho_approvals_get has no short text: it says the full sentence.
    assert any(REVEAL_RULE_TEXT in text for text in about_the_flag["meho_approvals_get"])
    # No other tool text promises a value either.
    for name, texts in tools.items():
        for text in texts:
            assert promises_a_value(text) == [], name


# ---------------------------------------------------------------------------
# The guide, the answers and the REST route
# ---------------------------------------------------------------------------


def test_the_call_flow_guide_says_the_rule() -> None:
    guide = call_flow_guide({"call_operation"})

    assert REVEAL_FLAG_TEXT in guide
    assert promises_a_value(guide) == []


def test_the_answer_to_a_background_call_says_the_rule() -> None:
    assert REVEAL_RULE_TEXT in REVEAL_NOT_IN_BACKGROUND
    assert "without `reveal_secret`" in REVEAL_NOT_IN_BACKGROUND
    assert "runs at once" not in REVEAL_NOT_IN_BACKGROUND


def test_the_texts_of_an_approved_request_name_only_the_value_page() -> None:
    request: Any = SimpleNamespace(id=uuid.uuid4())
    page = f"`/ui/secret-values/{request.id}`"

    next_step = approved_reveal._reveal_next_step(request, 15)
    for text in (
        next_step,
        approved_reveal._is_a_reveal_text(request),
    ):
        assert page in text
        assert "web console" in text
        assert promises_a_value(text) == []
        for other_way in ("/reveal", "secret read", "call_operation", "MCP"):
            assert other_way not in text
    assert SHOW_VALUE_STEP in next_step


def test_the_texts_of_an_approved_request_say_the_rule() -> None:
    """The answer to an approve and the refusal of ``run_approved_request``."""
    request: Any = SimpleNamespace(id=uuid.uuid4())

    for text in (
        approved_reveal._reveal_next_step(request, 15),
        approved_reveal._is_a_reveal_text(request),
    ):
        assert text.count(REVEAL_RULE_TEXT) == 1, text


def test_the_step_names_the_button_and_not_the_opening_of_the_page() -> None:
    assert '"Show value"' in SHOW_VALUE_STEP
    assert "web console" in SHOW_VALUE_STEP
    assert "open" not in SHOW_VALUE_STEP


@pytest.mark.parametrize(
    "who",
    ["that person", "the approver", "the second person", "the person who approved", "an admin"],
)
def test_the_button_check_finds_another_person(who: str) -> None:
    text = f'After a second person approves, {who} presses "Show value" on the value page.'

    assert wrong_person_at_the_button(text) == [f"After a second person approves, {who}"]


@pytest.mark.parametrize("who", ["the person who asked", "the one who asked", "the requester"])
def test_the_button_check_passes_the_person_who_asked(who: str) -> None:
    text = f'After a second person approves, {who} presses "Show value" on the value page.'

    assert wrong_person_at_the_button(text) == []
    assert wrong_person_at_the_button(SHOW_VALUE_STEP) == []


def _texts_as_sent() -> dict[str, str]:
    """The texts that are put together at run time, each as a caller reads it."""
    request: Any = SimpleNamespace(id=uuid.uuid4())
    return {
        "the answer to an approve": approved_reveal._reveal_next_step(request, 15),
        "the refusal of run_approved_request": approved_reveal._is_a_reveal_text(request),
        "the call route": _one_line(_route_text(operations_router, _CALL_ROUTE)),
        **{f"vault.kv.read {name}": text for name, text in _vault_read_texts().items()},
    }


def test_every_text_names_the_person_who_asked_at_the_button() -> None:
    """The person who asked presses "Show value". The person who approved cannot.

    The value page answers 404 to anyone but the person who asked.
    """
    found = [
        f"{name}:{line}: {who}"
        for name, line, text, _ in _source_strings()
        for who in wrong_person_at_the_button(_one_line(text))
    ]
    found += [
        f"{path}: {who}"
        for path, text in _published_texts(_published_api())
        for who in wrong_person_at_the_button(_one_line(text))
    ]
    found += [
        f"{name}: {who}"
        for name, text in _texts_as_sent().items()
        for who in wrong_person_at_the_button(text)
    ]
    assert found == []

    description = _vault_read_texts()["description"]
    assert 'the person who asked presses "Show value" on the value page' in description


async def test_every_tool_text_names_the_person_who_asked_at_the_button() -> None:
    listed = await handle_tools_list(_elevated_admin(), None)

    with_the_button = [
        (tool["name"], text)
        for tool in listed["tools"]
        for text in _strings(tool)
        if '"Show value"' in text
    ]
    assert with_the_button, "no tool text names the button"
    for name, text in with_the_button:
        assert wrong_person_at_the_button(_one_line(text)) == [], name


def test_the_call_route_text_says_the_rule() -> None:
    text = _one_line(_route_text(operations_router, _CALL_ROUTE))

    assert REVEAL_FLAG_TEXT in text
    assert "runs at once" not in text
    assert promises_a_value(text) == []


def test_the_call_route_text_names_denied_only_for_an_operation_that_takes_the_flag() -> None:
    """An operation without the flag answers ``invalid_params``, not ``denied``.

    So the text promises for every call only what always holds: the call
    does not run and returns no secret value.
    """
    text = _one_line(_route_text(operations_router, _CALL_ROUTE))

    assert "Such a call returns no secret value." in text
    assert 'For an operation that takes the flag, the answer is ``status: "denied"``' in text
    assert "every call" not in text.lower()
    assert "The answer is ``status" not in text


def test_the_call_route_text_names_both_answers_of_a_refused_call() -> None:
    """A refusal leaves only after its audit record is saved.

    When the record cannot be saved, the call answers ``error`` with
    ``audit_commit_failed`` and ``retry: true``. The text names that answer
    next to ``denied``, with the words of the answer itself.
    """
    text = _one_line(_route_text(operations_router, _CALL_ROUTE))
    not_saved = result_audit_commit_failed("vault.kv.read", 0.0, not_started=True)

    assert not_saved.status == "error"
    assert not_saved.extras["error_code"] == "audit_commit_failed"
    assert not_saved.extras["retry"] is True
    assert (
        "When MEHO cannot save the audit record of that refusal, the answer is "
        '``status: "error"`` with the error code ``audit_commit_failed`` and '
        "``retry: true``: the operation did not run."
    ) in text
    assert _one_line(_published_route_text(_CALL_ROUTE)) == text


def test_the_published_api_description_has_no_route_that_fetches_a_value() -> None:
    """No path of the published API description ends in ``/reveal``."""
    assert [path for path in _published_api()["paths"] if path.endswith("/reveal")] == []


def test_no_refusal_text_says_that_the_approval_is_still_usable() -> None:
    """Each refusal that comes before the check of the approval says only "uses up nothing"."""
    request: Any = SimpleNamespace(id=uuid.uuid4())
    refusal = approved_reveal._is_a_reveal_text(request)

    assert _STILL_USABLE.search(refusal) is None
    assert "Nothing ran, and this call used up nothing." in refusal
    assert "runs once" not in refusal
    for text in (reveal_refusal_text(), AGENT_REVEAL_REFUSED_TEXT, REVEAL_CONSOLE_ONLY_TEXT):
        assert _STILL_USABLE.search(text) is None


def test_the_refusal_says_that_the_answer_comes_after_the_press() -> None:
    """An approved request shows the button also after the time limit.

    Only a press gives the answer. So the refusal does not say that the
    page shows whether the value can still be seen: it names the press, and
    says that the page tells it then. The refusal also comes before the
    check of the status, and the page of a request that is not approved has
    no "Show value". So the text names the press only for a page that shows
    the button.
    """
    request: Any = SimpleNamespace(id=uuid.uuid4())
    refusal = approved_reveal._is_a_reveal_text(request)

    assert (
        "The value page of the request in the web console "
        f"(`/ui/secret-values/{request.id}`) shows the state of the request. "
        'If it shows "Show value", the person who asked presses "Show value" '
        "in the web console, and the page then says whether the value can "
        "still be seen."
    ) in refusal
    assert "shows whether" not in refusal
    assert wrong_person_at_the_button(refusal) == []


def test_no_text_of_the_published_api_description_promises_a_value() -> None:
    found = [
        f"{path}: {sentence}"
        for path, text in _published_texts(_published_api())
        if not path.startswith("paths//ui/")
        for sentence in promises_a_value(text)
        if _NOT_A_PROMISE_PUBLISHED.get(path, "\0") not in sentence
    ]
    assert found == []


# ---------------------------------------------------------------------------
# The texts of the Vault secret read
# ---------------------------------------------------------------------------


def _vault_read_texts() -> dict[str, str]:
    """The texts of ``vault.kv.read``. An agent's search and the Operations page show them."""
    (spec,) = [spec for spec in vault_ops._KV_OP_SPECS if spec["op_id"] == "vault.kv.read"]
    return {
        "description": spec["description"],
        "when_to_use": spec["llm_instructions"]["when_to_use"],
        "output_shape": spec["llm_instructions"]["output_shape"],
        "answer schema": spec["response_schema"]["properties"]["data"]["description"],
    }


def test_the_vault_read_text_says_where_the_flag_is_refused_and_where_it_works() -> None:
    """The same text shows in the web console, where a signed-in person can ask."""
    description = _vault_read_texts()["description"]

    assert REVEAL_RULE_TEXT in description
    assert "outside the web console is refused" in description
    assert REVEAL_OUTSIDE_CONSOLE_TEXT in description
    assert "can ask for the values in the web console" in description
    assert 'presses "Show value" on the value page' in description
    # The plain tool form says "is refused" of every call. That is true on
    # MCP, and false on the Operations page of the web console.
    assert REVEAL_FLAG_TEXT not in description


def test_no_vault_read_text_says_that_a_second_person_approves() -> None:
    """A person may approve their own request, so the text names no second person.

    The read is ``dangerous``. The approve rule gives an Operator, an Admin
    and a Platform Admin the same answer for their own request as for the
    request of another person.
    """
    (spec,) = [spec for spec in vault_ops._KV_OP_SPECS if spec["op_id"] == "vault.kv.read"]
    level = spec["safety_level"]
    for role in ("Operator", "Admin", "Platform Admin"):
        own = may_approve(role, level, relation="own")
        assert own.yes, role
        assert own == may_approve(role, level, relation="other_person"), role

    for name, text in _vault_read_texts().items():
        assert "second person" not in text.lower(), name
    description = _vault_read_texts()["description"]
    assert 'after the request is approved, the person who asked presses "Show value"' in description


def test_no_vault_read_text_says_that_the_values_are_always_hidden() -> None:
    for name, text in _vault_read_texts().items():
        assert "always hidden" not in text, name
        assert "by default" in text.lower(), name
        assert promises_a_value(text) == [], name
