# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Code that decides "run, wait or refuse" reads no name (#7334).

The policy model says: nothing is guessed from a name or an HTTP verb
(``docs/decisions/2026-11-29-policy-model.md``, decision 1, "The double
check"). This guard reads the source of every module in
:data:`DECISION_MODULES` and fails when one of them:

* matches an op id against a pattern, a name start or a name ending;
* reads an HTTP verb, from an op id (``GET:``) or from the stored method;
* imports or reads a list of names (``meho_backplane.delete_names``, the
  lists of name endings of the class guess);
* reads ``resolve_op_class`` or the functions it is built from, which
  guess a class from the name of an operation;
* reads ``hard_to_undo``.

The reads that stay are in :data:`ALLOWED`, function by function, each
with its expressions and its reason. An entry is for those expressions
only: another read of the same rule in the same function fails the guard.
Each expression is allowed at one place: a second use of it in the same
function fails the guard too. The list only gets shorter: an expression
that is not in the code any more fails the guard.

**Your change fails this guard?** Do not add an entry. Declare the fact on
the operation (its attributes, or a mark that its connector registers) and
read that. An entry needs a decision of planning.

The rules themselves are in ``tests/_decision_name_reads.py``.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

import pytest

import meho_backplane
from tests._decision_name_reads import (
    ALL_RULES,
    GUESSED_CLASS,
    HARD_TO_UNDO,
    HTTP_VERB,
    NAME_LIST,
    NAME_PATTERN,
    RULE_TEXT,
    NameRead,
    name_reads,
)
from tests._source_reads import MODULE_SCOPE

SOURCE_ROOT: Final[Path] = Path(meho_backplane.__file__).resolve().parent

#: The modules that decide "run, wait or refuse", each with why it decides.
#: The paths are under ``backend/src/meho_backplane/``.
DECISION_MODULES: Final[dict[str, str]] = {
    "auth/permissions.py": "gives the answer of an agent grant for one call",
    "operations/_preview_steps.py": "checks the steps of a multi-step operation before it runs",
    "operations/_validate.py": "the policy gate: its own refusals, then the decision of a call",
    "operations/approval_deciders.py": "lists the roles that may decide a waiting request",
    "operations/approval_queue.py": "checks who may approve or reject a waiting request",
    "operations/approval_rights.py": "tells whether a person may approve a request",
    "operations/approved_run_rights.py": "checks an approved request again when it runs",
    "operations/attribute_rules.py": "the rule table: the declared facts give the lowest level",
    "operations/call_level.py": "gives the level in force of one call",
    "operations/composite.py": "the step gate: checks each step of a multi-step operation",
    "operations/decide_call.py": "the one decision for a call: run, wait or refuse",
    "operations/declared_effects.py": "tells which operations are declared reads, for a Reader",
    "operations/grant_cover_check.py": "tells whether a grant may cover one call, by its input",
    "operations/role_floors.py": "refuses a caller below the role an operation needs",
    "operations/run_approval_gate.py": "tells whether a run approval covers a waiting call",
    "operations/run_step_rules.py": "tells which step goes ahead under an approval",
    "operations/service_grants.py": "tells whether a standing grant covers a waiting call",
    "operations/step_level.py": "gives the level one step is checked at",
    "operations/write_steps.py": "tells which declared steps are write steps",
    "policy/agent_rules.py": "run or wait for a call of a personal or a service agent",
    "policy/agent_rules_plan.py": "lists the calls that start to run at once under a policy file",
    "policy/approve_rule.py": "the one rule for who may approve a request",
    "policy/fixed_rules.py": "the rules in the code that no policy can lower",
    "policy/level.py": "gives the level in force of one operation",
    "policy/model.py": "run or wait: the answer of the policy model",
}

#: Modules that decide, but still read a name under a rule that planning has
#: not closed yet. The guard checks only ``hard_to_undo`` in them, so a new
#: read of the old mark fails here too.
HARD_TO_UNDO_ONLY_MODULES: Final[dict[str, str]] = {
    "operations/op_policy.py": "checks an edit of a risk level or an approval flag",
}


@dataclass(frozen=True)
class Allowed:
    """One read of a name that stays, with what it decides and why it stays."""

    module: str
    function: str
    rule: str
    #: The expressions that stay, as ``NameRead.code`` gives them.
    expressions: tuple[str, ...]
    reason: str

    def covers(self, read: NameRead) -> bool:
        return (self.module, self.function, self.rule) == (
            read.module,
            read.function,
            read.rule,
        ) and read.code in self.expressions


_ADMIN_SETS_IT: Final = "An admin sets this pattern. MEHO guesses nothing from it."
_OLD_ANSWER: Final = (
    "An operation that leaves out a fact keeps the answer from before the "
    "policy model (planning's decision of 8 December 2026)."
)
_GUESS_STAYS: Final = (
    "This read of the guessed class stays (planning's decision of 8 December 2026)."
)
_PLANNING_DECIDES: Final = (
    "Still reads a name. Planning decides this case (planning's note of 12 December 2026)."
)
_SERVICE_GRANTS: Final = "operations/service_grants.py"

_FROM_EVENTS: Final = "from meho_backplane.broadcast.events import "
_FROM_DELETE_NAMES: Final = "from meho_backplane.delete_names import "
_DELETE_PATTERNS: Final = "STANDING_GRANT_DELETE_PATTERNS"

#: The reads that stay. One entry covers the named expressions of one rule in
#: one function, each at one place, and no other read.
ALLOWED: Final[tuple[Allowed, ...]] = (
    # Patterns an admin sets.
    Allowed(
        "auth/permissions.py",
        "_matching_rows",
        NAME_PATTERN,
        ("fnmatch(op_id, row.op_pattern)",),
        "Matches an op id against the op pattern of an agent grant. " + _ADMIN_SETS_IT,
    ),
    Allowed(
        _SERVICE_GRANTS,
        "_selector_matches",
        NAME_PATTERN,
        ("fnmatchcase(target_name, grant.target_name_pattern)",),
        "Matches the name of a target against the target-name pattern of a "
        "standing grant. " + _ADMIN_SETS_IT,
    ),
    # The guessed class.
    Allowed(
        "operations/attribute_rules.py",
        MODULE_SCOPE,
        GUESSED_CLASS,
        (_FROM_EVENTS + "resolve_op_class",),
        "The import that class_credential uses. " + _GUESS_STAYS,
    ),
    Allowed(
        "operations/attribute_rules.py",
        "class_credential",
        GUESSED_CLASS,
        ("resolve_op_class(descriptor.op_id, descriptor.op_class)",),
        "Gives the credential fact of the rule table for an operation: read, "
        "mint, write, use or none. " + _GUESS_STAYS,
    ),
    Allowed(
        "operations/role_floors.py",
        "asks_for_change",
        GUESSED_CLASS,
        (
            _FROM_EVENTS + "resolve_op_class",
            "resolve_op_class(op_id, getattr(descriptor, 'op_class', None))",
        ),
        "Tells whether a call of a safe operation asks for a change, so a "
        "Reader may not ask for it. " + _GUESS_STAYS,
    ),
    Allowed(
        _SERVICE_GRANTS,
        MODULE_SCOPE,
        GUESSED_CLASS,
        (_FROM_EVENTS + "resolve_op_class",),
        "The import that the three credential checks below use. " + _GUESS_STAYS,
    ),
    Allowed(
        _SERVICE_GRANTS,
        "credential_grant_reason",
        GUESSED_CLASS,
        ("resolve_op_class(op_id, stored_op_class) not in CREDENTIAL_CLASSES",),
        "Tells whether a standing grant may cover a credential operation. It "
        "gives the credential reason of the old answer. " + _GUESS_STAYS,
    ),
    Allowed(
        _SERVICE_GRANTS,
        "only_uses_credential",
        GUESSED_CLASS,
        ("resolve_op_class(op_id, stored_op_class) == 'credential_use'",),
        "Picks the text of a credential wait (the card line and the run "
        "approval note). It changes no answer. " + _GUESS_STAYS,
    ),
    Allowed(
        _SERVICE_GRANTS,
        "credential_call_waits",
        GUESSED_CLASS,
        ("resolve_op_class(op_id, stored_op_class)",),
        "Tells whether every call of a credential operation waits for a "
        "person. The level of a call, the step rules and the dispatcher read "
        "it. " + _GUESS_STAYS,
    ),
    Allowed(
        "operations/approval_queue.py",
        MODULE_SCOPE,
        GUESSED_CLASS,
        (_FROM_EVENTS + "classify_op",),
        "The import that create_pending_request uses. " + _PLANNING_DECIDES,
    ),
    Allowed(
        "operations/approval_queue.py",
        "create_pending_request",
        GUESSED_CLASS,
        ("classify_op(parent_op_id) in SECRET_REQUEST_OP_CLASSES",),
        "Picks where the input of a waiting step is stored: when the parent "
        "operation is a credential operation, only in the encrypted handoff. "
        "It hides a secret and changes no answer. " + _PLANNING_DECIDES,
    ),
    # The old answer for an operation that leaves out a fact.
    Allowed(
        "policy/fixed_rules.py",
        MODULE_SCOPE,
        NAME_LIST,
        (_FROM_DELETE_NAMES + _DELETE_PATTERNS,),
        "The import of the delete names that _operation_rule uses. " + _OLD_ANSWER,
    ),
    Allowed(
        "policy/fixed_rules.py",
        "_operation_rule",
        NAME_LIST,
        (_DELETE_PATTERNS,),
        'Gives the fixed rule "a delete waits" with the delete names. ' + _OLD_ANSWER,
    ),
    Allowed(
        _SERVICE_GRANTS,
        MODULE_SCOPE,
        NAME_LIST,
        (
            _FROM_DELETE_NAMES + _DELETE_PATTERNS,
            _FROM_DELETE_NAMES + "destructive_action_name_in_op_id",
        ),
        "The import of the delete names that the delete checks below use. " + _OLD_ANSWER,
    ),
    Allowed(
        _SERVICE_GRANTS,
        "never_covered_reason",
        NAME_LIST,
        (_DELETE_PATTERNS,),
        "Tells why no standing grant and no run approval covers an operation; "
        "it hands the delete names to the delete check. " + _OLD_ANSWER,
    ),
    Allowed(
        _SERVICE_GRANTS,
        "ServicePrincipalGrantService._review",
        NAME_LIST,
        (f"delete_grant_reason(payload.op_id, {_DELETE_PATTERNS}, descriptor)",),
        "Refuses to make a standing grant for a delete, with the delete names. " + _OLD_ANSWER,
    ),
    Allowed(
        _SERVICE_GRANTS,
        "_delete_shaped_reason_by_action_name",
        NAME_LIST,
        ("destructive_action_name_in_op_id(op_id)",),
        "Finds a vendor action name that means delete at the end of an op id. " + _OLD_ANSWER,
    ),
    Allowed(
        _SERVICE_GRANTS,
        "_delete_shaped_reason_by_pattern",
        NAME_PATTERN,
        ("fnmatchcase(op_id, pattern)",),
        "Matches an op id against the delete names. " + _OLD_ANSWER,
    ),
    Allowed(
        _SERVICE_GRANTS,
        "_delete_shaped_reason_by_descriptor",
        HTTP_VERB,
        ("descriptor.method", "method == 'DELETE'"),
        "Counts the stored HTTP method DELETE as a delete sign. " + _OLD_ANSWER,
    ),
    # Still reads a name: planning decides.
    Allowed(
        "operations/_validate.py",
        MODULE_SCOPE,
        HTTP_VERB,
        ("frozenset({'GET', 'HEAD'})",),
        "The list of the HTTP verbs that count as a read, which _is_mutating "
        "uses. " + _PLANNING_DECIDES,
    ),
    Allowed(
        "operations/_validate.py",
        "_is_mutating",
        HTTP_VERB,
        ("descriptor.method",),
        "Tells whether a call counts as a change, by the stored HTTP method of "
        "an imported operation. A read-only MCP profile refuses a change, and "
        "the request preview reads it. " + _PLANNING_DECIDES,
    ),
)


def read_module(root: Path, module: str, rules: frozenset[str] = ALL_RULES) -> tuple[NameRead, ...]:
    """Return the name reads of one decision module under *root*.

    A module that is not there raises :class:`FileNotFoundError`, and one
    that Python cannot parse raises :class:`SyntaxError`. A module the guard
    could not read never counts as clean.
    """
    return name_reads((root / module).read_text(encoding="utf-8"), module, rules)


_SECOND_USE: Final = "a second use of an expression that is allowed once"


def _not_allowed(reads: tuple[NameRead, ...]) -> list[NameRead]:
    """Return the reads of one module that no entry of ALLOWED covers.

    An entry covers each of its expressions at one place: the first one in
    the function. The same expression at another place is not covered.
    """
    first_place: dict[tuple[str, str, str], tuple[int, int]] = {}
    covered = [read for read in reads if any(entry.covers(read) for entry in ALLOWED)]
    for read in covered:
        key = (read.function, read.rule, read.code)
        first_place[key] = min(read.place, first_place.get(key, read.place))
    found = []
    for read in reads:
        if read not in covered:
            found.append(read)
        elif read.place != first_place[read.function, read.rule, read.code]:
            found.append(replace(read, what=f"{read.what}, {_SECOND_USE}"))
    return found


def reads_not_allowed(
    root: Path, modules: tuple[str, ...], rules: frozenset[str] = ALL_RULES
) -> list[NameRead]:
    """Return the name reads of *modules* under *root* that no entry of ALLOWED covers."""
    return [read for module in modules for read in _not_allowed(read_module(root, module, rules))]


def failure_text(reads: list[NameRead]) -> str:
    lines = [read.message() for read in reads]
    return (
        "Code that decides reads a name. Declare the fact on the operation and "
        "read that (see the top of tests/test_decisions_read_no_names.py):\n" + "\n".join(lines)
    )


def test_no_decision_reads_a_name() -> None:
    found = reads_not_allowed(SOURCE_ROOT, tuple(DECISION_MODULES))
    assert not found, failure_text(found)


def test_no_module_on_the_short_list_reads_hard_to_undo() -> None:
    found = reads_not_allowed(
        SOURCE_ROOT, tuple(HARD_TO_UNDO_ONLY_MODULES), frozenset({HARD_TO_UNDO})
    )
    assert not found, failure_text(found)


def test_a_module_is_on_one_list_only() -> None:
    assert not set(HARD_TO_UNDO_ONLY_MODULES) & set(DECISION_MODULES)


@pytest.mark.parametrize("module", sorted(DECISION_MODULES | HARD_TO_UNDO_ONLY_MODULES))
def test_every_decision_module_is_there_and_has_its_why(module: str) -> None:
    """A module that moved or went away leaves the list; it is never skipped."""
    assert (SOURCE_ROOT / module).is_file(), (
        f"{module} is in DECISION_MODULES but not in the source. "
        "Name the module that decides now, or take the line out."
    )
    assert (DECISION_MODULES | HARD_TO_UNDO_ONLY_MODULES)[module].strip()


def expressions_not_needed(root: Path, entry: Allowed) -> list[str]:
    """Return the expressions of *entry* that no read of its module under *root* has."""
    reads = read_module(root, entry.module)
    return [
        expression
        for expression in entry.expressions
        if not any(
            (read.function, read.rule, read.code) == (entry.function, entry.rule, expression)
            for read in reads
        )
    ]


@pytest.mark.parametrize("entry", ALLOWED, ids=lambda entry: f"{entry.module}:{entry.function}")
def test_every_allowed_read_is_still_needed(entry: Allowed) -> None:
    """The list only gets shorter: an expression with no read behind it goes."""
    assert entry.module in DECISION_MODULES, f"{entry.module} is not a decision module"
    assert entry.rule in ALL_RULES, f"{entry.rule!r} is not a rule of the guard"
    assert entry.expressions, f"{entry.module} in {entry.function}: no expression"
    not_needed = expressions_not_needed(SOURCE_ROOT, entry)
    assert not not_needed, (
        f"{entry.module} in {entry.function} no longer has {not_needed} under the rule "
        f"{entry.rule!r}. Take it out of ALLOWED."
    )


def test_every_allowed_read_is_named_once_with_a_reason() -> None:
    keys = [(entry.module, entry.function, entry.rule) for entry in ALLOWED]
    assert len(keys) == len(set(keys)), "an entry of ALLOWED is there twice"
    for entry in ALLOWED:
        assert len(entry.expressions) == len(set(entry.expressions)), entry
        assert len(entry.reason.split()) >= 8, f"{entry.module} in {entry.function}: no reason"
        assert entry.reason.rstrip().endswith("."), f"{entry.module} in {entry.function}"


def _copy_with(tmp_path: Path, module: str, added: str) -> tuple[Path, int]:
    """Write a test copy of *module* with *added* at its end.

    Returns the root of the copy and the number of the first added line.
    """
    source = (SOURCE_ROOT / module).read_text(encoding="utf-8")
    if not source.endswith("\n"):
        source += "\n"
    copy = tmp_path / module
    copy.parent.mkdir(parents=True, exist_ok=True)
    copy.write_text(source + added, encoding="utf-8")
    return tmp_path, source.count("\n") + 1


@pytest.mark.parametrize(
    ("added", "offset"),
    [
        ("def _added(row: object) -> object:\n    return row.hard_to_undo\n", 1),
        ("kind = getattr(row, 'hard_to_undo', None)\n", 0),
    ],
    ids=["field", "getattr"],
)
def test_a_read_of_hard_to_undo_added_to_the_short_list_fails(
    tmp_path: Path, added: str, offset: int
) -> None:
    (module,) = HARD_TO_UNDO_ONLY_MODULES
    root, first_new_line = _copy_with(tmp_path, module, added)

    found = reads_not_allowed(root, (module,), frozenset({HARD_TO_UNDO}))

    assert [(read.line, read.rule) for read in found] == [
        (first_new_line + offset, HARD_TO_UNDO)
    ]


#: One read added to a test copy of a decision module, one case for each rule.
#: ``(module, added code, line of the read inside the added code, rule)``.
ADDED_READS: Final[tuple[tuple[str, str, int, str], ...]] = (
    (
        "policy/model.py",
        'def _added(op_id: str) -> bool:\n    if op_id.endswith(".delete"):\n'
        "        return True\n    return False\n",
        1,
        NAME_PATTERN,
    ),
    (
        "operations/decide_call.py",
        "from meho_backplane import delete_names\n",
        0,
        NAME_LIST,
    ),
    (
        "policy/model.py",
        "from tests._write_words import WRITE_WORDS\n",
        0,
        NAME_LIST,
    ),
    (
        "operations/declared_effects.py",
        "def _added(op_id: str) -> bool:\n    return op_id.startswith('list_')\n",
        1,
        NAME_PATTERN,
    ),
    (
        "operations/call_level.py",
        "from meho_backplane.broadcast.events import resolve_op_class\n",
        0,
        GUESSED_CLASS,
    ),
    (
        "policy/level.py",
        "def _added(descriptor: object) -> object:\n    return descriptor.hard_to_undo\n",
        1,
        HARD_TO_UNDO,
    ),
    (
        "operations/_preview_steps.py",
        '_ADDED_READ_PREFIX = "GET:"\n',
        0,
        HTTP_VERB,
    ),
)


@pytest.mark.parametrize(
    ("module", "added", "offset", "rule"),
    ADDED_READS,
    ids=[f"{module}:{rule}:{number}" for number, (module, _, _, rule) in enumerate(ADDED_READS)],
)
def test_an_added_read_fails_the_guard_and_names_the_line(
    tmp_path: Path, module: str, added: str, offset: int, rule: str
) -> None:
    root, first_new_line = _copy_with(tmp_path, module, added)
    line = first_new_line + offset

    found = [read for read in reads_not_allowed(root, (module,)) if read.rule == rule]

    assert [read.line for read in found] == [line]
    text = failure_text(found)
    assert f"{module}:{line} " in text
    assert RULE_TEXT[rule] in text


@pytest.mark.parametrize(
    ("module", "added", "offset", "rule"),
    ADDED_READS,
    ids=[f"{module}:{rule}:{number}" for number, (module, _, _, rule) in enumerate(ADDED_READS)],
)
def test_an_added_read_passes_when_its_rule_is_taken_out(
    tmp_path: Path, module: str, added: str, offset: int, rule: str
) -> None:
    """Each case above is caught by its own rule, and by no other."""
    root, first_new_line = _copy_with(tmp_path, module, added)

    without_rule = reads_not_allowed(root, (module,), ALL_RULES - {rule})

    assert [read for read in without_rule if read.line >= first_new_line] == []


def _rules_of(source: str, rules: frozenset[str] = ALL_RULES) -> list[tuple[int, str]]:
    return [(read.line, read.rule) for read in name_reads(source, "made_up.py", rules)]


_EVENTS: Final = "from meho_backplane.broadcast import events\n"
_FROM_GRANTS: Final = "from meho_backplane.operations.service_grants import "

#: ``(source, line of the read, rule)``: one case for each form of a name read.
FORMS: Final[tuple[tuple[str, int, str], ...]] = (
    ("from fnmatch import fnmatchcase\nok = fnmatchcase(name, pattern)\n", 2, NAME_PATTERN),
    ("import fnmatch\nok = fnmatch.fnmatch(row.op_id, '*.delete')\n", 2, NAME_PATTERN),
    ("ok = descriptor.op_id.startswith('vault.')\n", 1, NAME_PATTERN),
    ("ok = (step_op_id or '').lower().endswith('.purge')\n", 1, NAME_PATTERN),
    ("name = descriptor.op_id\nok = name.endswith('.remove')\n", 2, NAME_PATTERN),
    ("name: str = str(op_id)\nword = name.rpartition('.')[2]\n", 2, NAME_PATTERN),
    ("ok = 'delete' in op_id\n", 1, NAME_PATTERN),
    ("ok = 'destroy' not in child_op_id.lower()\n", 1, NAME_PATTERN),
    ("ok = _DELETE_RE.search(op_id) is not None\n", 1, NAME_PATTERN),
    ("verb = op_id[:4]\n", 1, NAME_PATTERN),
    # A name that was set from an op id, read inside a comprehension or a lambda.
    (
        "name = descriptor.op_id\nok = any(name.endswith(end) for end in ends)\n",
        2,
        NAME_PATTERN,
    ),
    ("name = descriptor.op_id\ncheck = lambda end: name.endswith(end)\n", 2, NAME_PATTERN),
    # An op id that is read under a key.
    ("ok = resume_parent['op_id'].endswith('.delete')\n", 1, NAME_PATTERN),
    ("ok = step.get('op_id', '').startswith('vault.')\n", 1, NAME_PATTERN),
    ("ok = (row.get('parent_op_id') or '').lower().endswith('.purge')\n", 1, NAME_PATTERN),
    ("name = payload['operation_id']\nok = 'delete' in name\n", 2, NAME_PATTERN),
    ("ok = getattr(descriptor, 'op_id', '').endswith('.remove')\n", 1, NAME_PATTERN),
    ("ok = str.endswith(op_id, '.delete')\n", 1, NAME_PATTERN),
    # A pattern matcher under another name.
    (
        "from fnmatch import fnmatchcase as matches\nok = matches(op_id, '*.delete')\n",
        2,
        NAME_PATTERN,
    ),
    ("from fnmatch import fnmatch as glob\nok = glob(name, pattern)\n", 2, NAME_PATTERN),
    ("import fnmatch as fm\nok = fm.fnmatchcase(op_id, '*.delete')\n", 2, NAME_PATTERN),
    ("import fnmatch as fm\nfound = fm.filter(op_ids, '*.delete')\n", 2, NAME_PATTERN),
    ("from fnmatch import fnmatchcase\nmatches = fnmatchcase\n", 2, NAME_PATTERN),
    (
        "from fnmatch import fnmatchcase\nok = any(map(partial(fnmatchcase, op_id), x))\n",
        2,
        NAME_PATTERN,
    ),
    ("from re import search as find\nok = find('delete$', op_id)\n", 2, NAME_PATTERN),
    ("from re import fullmatch\nok = fullmatch(pattern, string=op_id)\n", 2, NAME_PATTERN),
    ("import re\nparts = re.split('[.]', op_id)\n", 2, NAME_PATTERN),
    # A regex function that a name was set from.
    ("import re\nfind = re.search\nok = find('delete$', op_id)\n", 3, NAME_PATTERN),
    ("from re import search\nfind = search\nok = find('delete$', op_id)\n", 3, NAME_PATTERN),
    ("READS = ('GET:', 'HEAD:')\n", 1, HTTP_VERB),
    ("ok = pattern == 'DELETE:*'\n", 1, HTTP_VERB),
    ("ok = descriptor.method == other\n", 1, HTTP_VERB),
    ("ok = verb in {'POST', 'PUT'}\n", 1, HTTP_VERB),
    ("match verb:\n    case 'PATCH':\n        pass\n", 2, HTTP_VERB),
    # A verb at the start of an op id still decides nothing, also next to a lookup.
    ("ok = op_id.startswith('GET:')\n", 1, HTTP_VERB),
    ("ok = rows.get('GET:')\n", 1, HTTP_VERB),
    ("ok = rows.get('GET:/items/*')\n", 1, HTTP_VERB),
    ("ok = rows['DELETE:*']\n", 1, HTTP_VERB),
    ("ok = op_id == 'GET:/items'\n", 1, HTTP_VERB),
    ("ok = rows.get(op_id, 'GET:/items')\n", 1, HTTP_VERB),
    ("ok = rows.get(key).startswith('GET:/items')\n", 1, HTTP_VERB),
    ("import meho_backplane.delete_names\n", 1, NAME_LIST),
    ("from meho_backplane import delete_names as names\nwords = names.X\n", 2, NAME_LIST),
    ("from meho_backplane.delete_names import is_destructive_action_name\n", 1, NAME_LIST),
    (_FROM_GRANTS + "STANDING_GRANT_DELETE_PATTERNS\n", 1, NAME_LIST),
    (_FROM_EVENTS + "_WRITE_SUFFIXES\n", 1, NAME_LIST),
    # The write words that only tests read.
    ("from tests._write_words import WRITE_WORDS\n", 1, NAME_LIST),
    ("from tests._write_words import write_word_in_op_id as word\nok = word(x)\n", 2, NAME_LIST),
    ("from tests import _write_words\n", 1, NAME_LIST),
    ("import tests._write_words as words\nok = words.WRITE_WORDS\n", 2, NAME_LIST),
    ("ok = 'delete' in other.WRITE_WORDS\n", 1, NAME_LIST),
    (_EVENTS + "words = events._READ_SUFFIXES\n", 2, NAME_LIST),
    (_EVENTS + "kind = events.resolve_op_class(x)\n", 2, GUESSED_CLASS),
    (_FROM_EVENTS + "classify_op as guess\nkind = guess(x)\n", 2, GUESSED_CLASS),
    (_FROM_EVENTS + "resolve_operation_op_class\n", 1, GUESSED_CLASS),
    ("kind = getattr(descriptor, 'hard_to_undo', None)\n", 1, HARD_TO_UNDO),
    ("def f(hard_to_undo):\n    return hard_to_undo is not None\n", 2, HARD_TO_UNDO),
    ("kind = row.hard_to_undo\n", 1, HARD_TO_UNDO),
)


@pytest.mark.parametrize(("source", "line", "rule"), FORMS)
def test_each_form_of_a_name_read_is_found(source: str, line: int, rule: str) -> None:
    assert (line, rule) in _rules_of(source)
    assert (line, rule) not in _rules_of(source, ALL_RULES - {rule})


@pytest.mark.parametrize(
    "source",
    [
        # A comment and a docstring are not code.
        "# if op_id.endswith('.delete'): resolve_op_class(op_id)\n",
        '"""Reads hard_to_undo and GET: from meho_backplane.delete_names."""\n',
        'def f():\n    """Calls fnmatchcase(op_id, "DELETE:*")."""\n    return 1\n',
        # A lookup of a stored row, or of a mark that a connector declared.
        "ok = op_id in MARKED_BY_A_CONNECTOR\n",
        "row = rows.get(descriptor.op_id)\n",
        "ok = is_root_shell(op_id) and descriptor.op_id == other.op_id\n",
        # A whole op id as the key of a lookup is no read of its verb.
        "row = rows.get('GET:/items')\n",
        "row = rows.get('GET:/repos/{owner}/{repo}/issues', None)\n",
        "row = rows['DELETE:/items/{id}']\n",
        "row = rows[connector_id, 'POST:/items']\n",
        "row = rows.get((connector_id, 'PUT:/items/{id}'))\n",
        "name = resume_parent['op_id']\nrow = rows.get(step.get('op_id'))\n",
        "key = (connector_id, op_id)\ntext = f'op {op_id!r} waits'\n",
        # A declared fact, and a text that is no op id.
        "ok = descriptor.effect == 'read' and 'destructive' in descriptor.tags\n",
        "ok = client_id.startswith('agent:') and reason.endswith('.')\n",
        "source, _, rule_id = rule.partition(':')\n",
        # Setting the old mark is no read of it.
        "row.hard_to_undo = None\nnew = Row(hard_to_undo=None)\n",
    ],
)
def test_what_is_no_name_read_passes(source: str) -> None:
    assert _rules_of(source) == []


def test_the_scope_of_a_read_is_its_function() -> None:
    source = (
        "from fnmatch import fnmatchcase\n"
        "class Service:\n"
        "    async def _review(self, op_id):\n"
        "        return fnmatchcase(op_id, self.pattern)\n"
        "def top(op_id):\n"
        "    def inner():\n"
        "        return op_id.endswith('.delete')\n"
        "    return inner\n"
        "LATE = op_id.split('.')\n"
    )
    scopes = [(read.line, read.function) for read in name_reads(source, "made_up.py")]
    assert scopes == [(4, "Service._review"), (7, "top.inner"), (9, MODULE_SCOPE)]


_MATCHES: Final = "from fnmatch import fnmatchcase as matches\n"

#: ``(source, the line and the function of each read)``: a name counts where
#: Python binds it.
SCOPES: Final[tuple[tuple[str, list[tuple[int, str]]], ...]] = (
    # An import inside one function says nothing about the same name in another.
    (
        "def first(op_id):\n"
        "    from fnmatch import fnmatchcase as matches\n"
        "    return matches(op_id, '*.delete')\n"
        "def second(matches):\n"
        "    return bool(matches)\n",
        [(3, "first")],
    ),
    (
        "def first(text):\n"
        "    from re import search as find\n"
        "    return text\n"
        "def second(find, op_id):\n"
        "    return find(op_id)\n",
        [],
    ),
    (
        "def first():\n"
        "    from meho_backplane.broadcast.events import classify_op as guess\n"
        "def second(guess):\n"
        "    return guess\n",
        [(2, "first")],
    ),
    (
        "def first():\n"
        "    from meho_backplane import delete_names as names\n"
        "def second(names):\n"
        "    return names\n",
        [(2, "first")],
    ),
    (
        "def first(row):\n"
        "    name = row.op_id\n"
        "    return name\n"
        "def second(name):\n"
        "    return name.endswith('.')\n",
        [],
    ),
    # A name of the module counts in every function that does not bind it.
    (
        _MATCHES + "def first(op_id):\n"
        "    return matches(op_id, '*.delete')\n"
        "def outer(op_id):\n"
        "    def inner():\n"
        "        return matches(op_id, '*.delete')\n"
        "    return inner\n",
        [(3, "first"), (6, "outer.inner")],
    ),
    # A parameter, a local name, a loop name and a caught error hide it.
    (_MATCHES + "def f(matches):\n    return bool(matches)\n", []),
    (_MATCHES + "def f(rows):\n    matches = list(rows)\n    return bool(matches)\n", []),
    (_MATCHES + "def f(rows):\n    for matches in rows:\n        yield matches\n", []),
    (_MATCHES + "def f(rows):\n    return [matches for matches in rows]\n", []),
    (_MATCHES + "pick = lambda matches: bool(matches)\n", []),
    (
        _MATCHES + "def f():\n    try:\n        pass\n"
        "    except ValueError as matches:\n        return matches\n",
        [],
    ),
    (
        "name = descriptor.op_id\ndef f(name):\n    return name.endswith('.')\n",
        [],
    ),
    # A name that is hidden in one function still counts in the next one.
    (
        _MATCHES + "def first(matches):\n"
        "    return bool(matches)\n"
        "def second(op_id):\n"
        "    return matches(op_id, '*.delete')\n",
        [(5, "second")],
    ),
    (
        _MATCHES + "def f(op_id, rows):\n"
        "    kept = [matches for matches in rows]\n"
        "    return matches(op_id, '*.delete')\n",
        [(4, "f")],
    ),
    # Python binds an import for the whole function, also before its line.
    (
        "def f(op_id):\n"
        "    ok = matches(op_id, '*.delete')\n"
        "    from fnmatch import fnmatchcase as matches\n"
        "    return ok\n",
        [(2, "f")],
    ),
    (
        "def f(op_id):\n    return find('delete$', op_id)\nfrom re import search as find\n",
        [(2, "f")],
    ),
    # A name of a class body is not a name of its methods.
    (
        "class Service:\n"
        "    from fnmatch import fnmatchcase as matches\n"
        "    ok = matches\n"
        "    def check(self, matches):\n"
        "        return bool(matches)\n"
        "    def other(self, rows):\n"
        "        matches = list(rows)\n"
        "        return matches\n",
        [(3, "Service")],
    ),
    # The names of the matchers and of the lists themselves count everywhere.
    ("def f(fnmatchcase, op_id):\n    return fnmatchcase(op_id, '*')\n", [(2, "f")]),
    ("def f(resolve_op_class):\n    return resolve_op_class\n", [(2, "f")]),
    # Python reads a default value with the names around the function: the
    # parameter with the same name does not hide the matcher there.
    (
        _MATCHES + "def decide(op_id, matches=matches):\n    return matches(op_id, '*.delete')\n",
        [(2, "decide")],
    ),
    (
        _MATCHES + "def decide(op_id, *, matches=matches):\n    return matches(op_id, '*')\n",
        [(2, "decide")],
    ),
    (_MATCHES + "pick = lambda op_id, matches=matches: matches(op_id, '*')\n", [(2, MODULE_SCOPE)]),
    # A default value sets its parameter: an op id, or a regex function.
    (
        "def f(op_id):\n    return lambda name=op_id: name.endswith('.delete')\n",
        [(2, "f")],
    ),
    (
        "def f(row):\n"
        "    name = row.op_id\n"
        "    def check(name=name):\n"
        "        return name.endswith('.delete')\n"
        "    return check\n",
        [(4, "f.check")],
    ),
    (
        "from re import search\ndef f(op_id, *, find=search):\n    return find('delete$', op_id)\n",
        [(3, "f")],
    ),
    # A default value that the function around it hides is an ordinary name.
    (
        _MATCHES + "def outer(matches):\n"
        "    def inner(found=matches):\n"
        "        return found\n"
        "    return inner\n",
        [],
    ),
    # Python reads the first iterable of a comprehension with the names around it.
    (
        "def f(op_id):\n"
        "    name = op_id\n"
        "    return any(name == 'delete' for name in name.split('.'))\n",
        [(3, "f")],
    ),
    (
        _MATCHES + "def f(op_id):\n"
        "    return [matches for matches in [matches(op_id, '*.delete')]]\n",
        [(3, "f")],
    ),
    (
        "def f(op_id):\n    name = op_id\n    return {name: 1 for name in name.rpartition('.')}\n",
        [(3, "f")],
    ),
    # The next iterables are read with the names of the comprehension.
    (_MATCHES + "def f(rows):\n    return [matches for row in rows for matches in row]\n", []),
    (
        "def f(op_id, rows):\n"
        "    name = op_id\n"
        "    return [name for row in rows for name in name.split('.')]\n",
        [],
    ),
    # A decorator and a base of a class are read with the names around them.
    (
        _MATCHES + "def outer():\n"
        "    @matches\n"
        "    def inner(matches):\n"
        "        return bool(matches)\n"
        "    return inner\n",
        [(3, "outer.inner")],
    ),
    (_MATCHES + "class Check(matches):\n    matches = None\n", [(2, "Check")]),
)


@pytest.mark.parametrize(("source", "expected"), SCOPES)
def test_a_name_counts_where_python_binds_it(source: str, expected: list[tuple[int, str]]) -> None:
    found = [(read.line, read.function) for read in name_reads(source, "made_up.py")]
    assert found == expected


def test_an_allowed_read_does_not_cover_another_function_or_rule(tmp_path: Path) -> None:
    """An entry is for one function and one rule: the same read elsewhere still fails."""
    module = "auth/permissions.py"
    added = (
        "def _added(op_id: str, pattern: str) -> bool:\n"
        "    return fnmatch(op_id, pattern)\n"
        "def _matching_rows(op_id: str) -> object:\n"
        "    return resolve_op_class(op_id)\n"
    )
    root, first_new_line = _copy_with(tmp_path, module, added)

    found = [(read.line, read.function, read.rule) for read in reads_not_allowed(root, (module,))]

    assert found == [
        (first_new_line + 1, "_added", NAME_PATTERN),
        (first_new_line + 3, "_matching_rows", GUESSED_CLASS),
    ]


def _write(root: Path, module: str, source: str) -> None:
    copy = root / module
    copy.parent.mkdir(parents=True, exist_ok=True)
    copy.write_text(source, encoding="utf-8")


def test_an_allowed_read_is_for_its_own_expression(tmp_path: Path) -> None:
    """A fixed name rule in the place of the pattern an admin sets fails the guard."""
    module = "auth/permissions.py"
    approved = "fnmatch(op_id, row.op_pattern)"
    (entry,) = [entry for entry in ALLOWED if entry.expressions == (approved,)]
    made_up = (
        "from fnmatch import fnmatch\n"
        "# A comment with {read} is no read.\n"
        "def _matching_rows(rows, op_id):\n"
        "    return [row for row in rows if {read}]\n"
    )

    _write(tmp_path, module, made_up.format(read=approved))
    assert reads_not_allowed(tmp_path, (module,)) == []
    assert expressions_not_needed(tmp_path, entry) == []

    _write(tmp_path, module, made_up.format(read='op_id.endswith(".delete")'))
    found = reads_not_allowed(tmp_path, (module,))

    assert [(read.line, read.function, read.rule, read.code) for read in found] == [
        (4, entry.function, entry.rule, "op_id.endswith('.delete')")
    ]
    assert expressions_not_needed(tmp_path, entry) == [approved]


def test_a_second_use_of_an_allowed_expression_fails(tmp_path: Path) -> None:
    """An entry is for one place: the same expression in a new branch decides something new."""
    lines = [
        "def _delete_shaped_reason_by_descriptor(descriptor):",
        "    method = descriptor.method",
        "    if method == 'DELETE':",
        "        return 'delete'",
        "    return None",
    ]
    _write(tmp_path, _SERVICE_GRANTS, "\n".join(lines) + "\n")
    assert reads_not_allowed(tmp_path, (_SERVICE_GRANTS,)) == []

    lines[4:4] = ["    if descriptor.method:", "        return 'delete'"]
    _write(tmp_path, _SERVICE_GRANTS, "\n".join(lines) + "\n")
    found = reads_not_allowed(tmp_path, (_SERVICE_GRANTS,))

    assert [(read.line, read.rule, read.code) for read in found] == [
        (5, HTTP_VERB, "descriptor.method")
    ]
    assert _SECOND_USE in failure_text(found)


def _is_import(expression: str) -> bool:
    return expression.startswith(("from ", "import "))


def _in_function(function: str, expression: str) -> str:
    """Return code that reads *expression* in a scope with the name *function*."""
    statement = expression if _is_import(expression) else f"_added = {expression}"
    if function == MODULE_SCOPE:
        return f"{statement}\n"
    *classes, name = function.split(".")
    lines = [f"{'    ' * depth}class {name}:" for depth, name in enumerate(classes)]
    indent = "    " * len(classes)
    lines += [f"{indent}def {name}():", f"{indent}    {statement}"]
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize(
    ("entry", "expression"),
    [(entry, expression) for entry in ALLOWED for expression in entry.expressions],
    ids=lambda value: value if isinstance(value, str) else f"{value.module}:{value.function}",
)
def test_every_allowed_expression_is_allowed_once(
    tmp_path: Path, entry: Allowed, expression: str
) -> None:
    """Each expression of each entry is for one place: a second use of it fails."""
    added = _in_function(entry.function, expression)
    root, first_new_line = _copy_with(tmp_path, entry.module, added)

    found = reads_not_allowed(root, (entry.module,))

    assert found, f"a second use of `{expression}` in {entry.function} passes the guard"
    assert {(read.function, read.rule, read.code) for read in found} == {
        (entry.function, entry.rule, expression)
    }
    assert all(read.line >= first_new_line for read in found)
    assert all(_SECOND_USE in read.what for read in found)
    assert expressions_not_needed(root, entry) == []


#: For each rule, a read that is in no entry of ALLOWED.
_OTHER_READ: Final[dict[str, str]] = {
    NAME_PATTERN: "other_op_id.endswith('.delete')",
    HTTP_VERB: "verb == 'OPTIONS'",
    NAME_LIST: "DELETE_SHAPED_OP_ID_PATTERNS",
    GUESSED_CLASS: "resolve_operation_op_class(other)",
    HARD_TO_UNDO: "row.hard_to_undo",
}


@pytest.mark.parametrize("entry", ALLOWED, ids=lambda entry: f"{entry.module}:{entry.function}")
def test_an_allowed_read_does_not_cover_another_expression(tmp_path: Path, entry: Allowed) -> None:
    """Each entry covers its expressions only, in its own function and for its own rule."""
    other = _OTHER_READ[entry.rule]
    assert other not in entry.expressions
    root, first_new_line = _copy_with(tmp_path, entry.module, _in_function(entry.function, other))

    found = reads_not_allowed(root, (entry.module,))

    assert [(read.function, read.rule, read.code) for read in found] == [
        (entry.function, entry.rule, other)
    ]
    assert found[0].line >= first_new_line


def test_a_module_that_cannot_be_read_is_not_clean(tmp_path: Path) -> None:
    broken = tmp_path / "policy" / "model.py"
    broken.parent.mkdir(parents=True)
    broken.write_text("def decide(:\n", encoding="utf-8")

    with pytest.raises(SyntaxError):
        reads_not_allowed(tmp_path, ("policy/model.py",))
    with pytest.raises(FileNotFoundError):
        reads_not_allowed(tmp_path, ("policy/level.py",))


def test_the_message_names_the_module_the_line_and_the_rule() -> None:
    (read,) = name_reads("\n\nok = op_id.endswith('.delete')\n", "policy/model.py")
    assert read.message() == (
        "policy/model.py:3 in <module>: calls .endswith() on an op id, in "
        f"`op_id.endswith('.delete')`. Rule 'name-pattern': {RULE_TEXT[NAME_PATTERN]}."
    )
