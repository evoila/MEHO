# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""No console text says that a second person or another admin must approve.

One approve rule decides who may approve
(:mod:`meho_backplane.policy.approve_rule`): an Operator approves up to
``dangerous`` and an Admin every level, also their own request. So a text
of the web console that every caller reads says only that the call waits
for approval. It does not say who approves.

The check reads every template of the console, the console's own
JavaScript, and every Python file of the console package (texts,
docstrings and comments). It also finds "a tenant admin must approve" and
"an admin approves", also with HTML marks inside the words.

The approve card may still explain the words ("A second person means a
second login"): that sentence names no approver.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from meho_backplane.policy.approve_rule import may_approve
from meho_backplane.ui.paths import static_src_dir, templates_dir

_UI_DIR = templates_dir().parent

_WHO = (
    r"(?:(?:a|the|one) )?"
    r"(?:second (?:person|(?:tenant |platform )?admin)|another (?:tenant |platform )?admin)"
)

#: An admin named with "a", "an", "the" or "only a": "a tenant admin must approve".
#: A Platform Admin alone is left out: "only a Platform Admin approves it" is
#: true where it stands.
_AN_ADMIN = r"(?:only )?(?:a|an|the) (?:tenant )?admin"

#: A second person, another admin or an admin who approves: "a second person
#: must approve", "a tenant admin approves".
_APPROVES = re.compile(
    rf"(?:{_WHO}|{_AN_ADMIN})(?:'s)? (?:who )?(?:must |has to |needs to |to )?approv\w+",
    re.IGNORECASE,
)
#: A second person or another admin that something waits for or needs:
#: "waits for a second person". It counts only in a sentence about an
#: approval or a wait, so "a block stays until another platform admin
#: removes it" passes.
_NAMED = re.compile(rf"(?:until|for|by|of|needs?|asks?) {_WHO}\b", re.IGNORECASE)
_ABOUT_AN_APPROVAL = re.compile(r"approv|\bwait", re.IGNORECASE)
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")

#: Two text parts of one Python text that go over a line break.
_TEXT_GOES_ON = re.compile(r"""["']\s*\n\s*[rfbRFB]{0,2}["']""")
#: The mark at the start of a comment line.
_COMMENT_MARK = re.compile(r"\n[ \t]*(?:#|//)")
#: An HTML mark such as <strong> or </em>. The check reads each text also
#: without its marks, as the page shows it.
_TAG = re.compile(r"</?[A-Za-z][^<>]*>")


def _one_line(text: str) -> str:
    """*text* as one line, so a sentence that wraps is still one sentence."""
    text = _TEXT_GOES_ON.sub("", text)
    text = _COMMENT_MARK.sub("\n", text)
    return " ".join(text.split())


def _console_files() -> list[Path]:
    files = list(templates_dir().rglob("*.html"))
    files += [
        path
        for path in static_src_dir().rglob("*")
        if path.suffix in {".js", ".html"} and "vendor" not in path.parts
    ]
    files += list(_UI_DIR.rglob("*.py"))
    return sorted(files)


def claims_in(text: str) -> list[str]:
    """Every part of *text* that names a second person or an admin as the approver.

    It reads *text* as it is and as the page shows it, without HTML marks.
    """
    found: list[str] = []
    for shown in (text, _TAG.sub("", text)):
        for sentence in _SENTENCE_END.split(_one_line(shown)):
            found += [m.group(0) for m in _APPROVES.finditer(sentence)]
            if _ABOUT_AN_APPROVAL.search(sentence):
                found += [m.group(0) for m in _NAMED.finditer(sentence)]
    return list(dict.fromkeys(found))


def test_no_console_text_says_that_a_second_person_or_another_admin_approves() -> None:
    files = _console_files()
    assert len(files) > 100, "the console files were not found"

    found = [
        f"{path.relative_to(_UI_DIR).as_posix()}: {claim!r}"
        for path in files
        for claim in claims_in(path.read_text(encoding="utf-8"))
    ]

    assert not found, (
        "A person may approve their own request when their role allows the "
        "risk level. Say only that the call waits for approval:\n" + "\n".join(found)
    )


@pytest.mark.parametrize(
    "old",
    [
        "Preview the exact call first. A second person must approve it\n   before it runs.",
        "Come back to this page after a\n        second person approved it.",
        "Showing the values of a secret needs the approval of a second\n   person.",
        "This read waits for a second person's approval, so it did not run.",
        'detail="This read waits for a second "\n    "person\'s approval."',
        "# The read waits for a second\n    # person to approve.",
        "so every change waits until another tenant\n      admin approves it.",
        "Every classification change waits for another tenant admin.",
        "The request then waits until a second person approves it.",
        "A destructive call needs a second person, so it waits.",
        "It was approved by a second person.",
        "Run it after a second person approved it.",
        "A change waits for a second\n        tenant admin, so it goes through the classify page.",
        "Another admin must approve the change.",
        "A second admin approves it.",
        "Come back to this page after a <strong>second person</strong> approved it.",
        "Confirming makes a request that a tenant <strong>admin</strong> must approve.",
        "The put is dangerous, so only a tenant admin approves another\n        person's put.",
        "The change for 3 operation(s) waits until\n      a tenant admin approves it.",
        "change of rights, so it waits until an admin approves it in the console.",
        "It is a change of rights, so it waits for an admin's approval.",
        "confirming parks a request that a\n          tenant admin must approve.",
        "The change waits until a <em>tenant admin</em> approves it.",
    ],
)
def test_the_check_finds_the_texts_it_was_written_to_stop(old: str) -> None:
    assert claims_in(old), old


#: A true text of the approve card: it explains the words and names no approver.
_SECOND_LOGIN_TEXT = (
    "A second person means a second login. MEHO cannot tell when two logins belong to one person."
)


@pytest.mark.parametrize(
    "fine",
    [
        "The request waits for approval. Come back to this page after it is approved.",
        _SECOND_LOGIN_TEXT,
        "Another tenant admin of that tenant removes a block of that tenant.",
        "A block in every tenant stays until another platform admin removes it.",
        "Another person made the passkey touch.",
        "The person who asked sends the same call once more with this approval.",
        "Only a Platform Admin may ask for this, and only a Platform Admin approves it.",
        "Set up by: not known. Only an Admin may approve.",
        "A refused edit (400, or the 403 for a tenant admin turning approval off).",
    ],
)
def test_the_check_lets_a_true_text_pass(fine: str) -> None:
    assert claims_in(fine) == []


@pytest.mark.parametrize("level", ["safe", "caution", "dangerous", "destructive"])
def test_an_admin_may_approve_the_own_request_at_every_level(level: str) -> None:
    """Why the texts name no second person: the rule gives the own request the same answer."""
    own = may_approve("Admin", level, relation="own")

    assert own.yes
    assert own == may_approve("Admin", level, relation="other_person")
