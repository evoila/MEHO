# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""MEHO returns secret values only on a value page of the web console.

A call with ``reveal_secret: true`` gets the hidden values of its answer
only when it comes from one of the three value pages of the web console
(the Operations page, the Vault page, and the value page of an approved
request), from a person who is signed in there. :func:`may_return_secret_values`
decides this. The dispatcher asks it in two places: where a refused call
stops, and where the values are put back into an answer. The preview of a
call asks it too (:mod:`._request_preview`), so a preview with
``reveal_secret: true`` gets the refusal that the call gets.

A page says "this call comes from a value page" with the keyword argument
``console_value_page``. It is ``False`` by default, it is never a field of
the caller and never a context variable, so a copied caller, a hosted
agent run and a step of a multi-step operation never carry it. Only the
three pages set it to ``True``. The Operations page sets it also on its
preview of such a call, which returns no value.

Every other such call does not run and makes no approval request. A
person's token and a service login get :func:`reveal_refusal_text`: one
fixed sentence and the plain address of the console. An agent, and a hosted
agent run, get the agent refusal of release v0.49.0
(:data:`AGENT_REVEAL_REFUSED_TEXT`), word for word.
"""

from __future__ import annotations

from typing import Final

from meho_backplane.auth.operator import Operator, is_human_principal
from meho_backplane.operations._preview_steps import agent_acts
from meho_backplane.operations.deny_reasons import AGENT_REVEAL_REFUSED, REVEAL_CONSOLE_ONLY
from meho_backplane.settings import get_settings

__all__ = [
    "AGENT_REVEAL_REFUSED_TEXT",
    "REVEAL_CONSOLE_ONLY_TEXT",
    "REVEAL_FLAG_SHORT_TEXT",
    "REVEAL_FLAG_TEXT",
    "REVEAL_OUTSIDE_CONSOLE_TEXT",
    "REVEAL_RULE_TEXT",
    "console_address",
    "may_return_secret_values",
    "reveal_refusal",
    "reveal_refusal_text",
]

#: The rule, in one sentence. Every text about ``reveal_secret`` says it:
#: the refusal, the tool texts, the call flow guide, the answer texts and
#: the texts of the REST routes.
REVEAL_RULE_TEXT: Final[str] = (
    "MEHO shows secret values only in the web console, to a signed-in person."
)

#: The fixed sentence of the refusal. The console address follows it.
REVEAL_CONSOLE_ONLY_TEXT: Final[str] = f"{REVEAL_RULE_TEXT} Nothing ran. Open the console:"

#: What a tool text says about the flag. It holds for every operation, also
#: for one that changes something: the call does not run.
REVEAL_FLAG_TEXT: Final[str] = (
    f"A call with `reveal_secret: true` is refused and does not run. {REVEAL_RULE_TEXT}"
)

#: What the text of an operation says about the flag. An agent's search and
#: the Operations page of the web console show the same text, so it says
#: where the call is refused.
REVEAL_OUTSIDE_CONSOLE_TEXT: Final[str] = (
    "A call with `reveal_secret: true` outside the web console is refused: it does "
    f"not run and returns no value. {REVEAL_RULE_TEXT}"
)

#: The shorter form of :data:`REVEAL_FLAG_TEXT`, for a text with a size limit.
REVEAL_FLAG_SHORT_TEXT: Final[str] = (
    "`reveal_secret: true` is refused: secret values show only in the web console."
)

#: The text of an agent's refused ``reveal_secret`` call, as in release v0.49.0.
AGENT_REVEAL_REFUSED_TEXT: Final[str] = (
    "reveal_secret is for people only. Call again without reveal_secret to get "
    "the names without the values, or ask a person to read the secret."
)

#: The path of the web console.
_CONSOLE_PATH: Final[str] = "/ui/"


def may_return_secret_values(operator: Operator, *, console_value_page: bool = False) -> bool:
    """True when this call may get the hidden values of its answer back.

    All four must hold: the call comes from a console value page
    (*console_value_page*), through a signed-in console session, from a
    person, and no agent acts for that person.
    """
    return (
        console_value_page
        and operator.web_session
        and is_human_principal(operator)
        and not agent_acts(operator)
    )


def console_address() -> str:
    """The plain address of the web console: ``BACKPLANE_URL`` with ``/ui/``, or the path alone."""
    return f"{get_settings().backplane_url.rstrip('/')}{_CONSOLE_PATH}"


def reveal_refusal_text() -> str:
    """The text of every refused ``reveal_secret`` call: the sentence and the console address."""
    return f"{REVEAL_CONSOLE_ONLY_TEXT} {console_address()}"


def reveal_refusal(operator: Operator) -> tuple[str, str]:
    """The reason code and the text of a refused ``reveal_secret`` call by *operator*.

    An agent, and a hosted agent run, get the agent refusal of release
    v0.49.0. Every other caller gets ``reveal_console_only`` and
    :func:`reveal_refusal_text`.
    """
    if agent_acts(operator):
        return AGENT_REVEAL_REFUSED, AGENT_REVEAL_REFUSED_TEXT
    return REVEAL_CONSOLE_ONLY, reveal_refusal_text()
