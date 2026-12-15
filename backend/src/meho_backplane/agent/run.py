# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The ``AgentRun`` seam — a bounded in-process tool-use loop (G11.1-T1).

This module is the only place in the backplane that imports ``pydantic_ai``.
It wraps the framework's :class:`~pydantic_ai.Agent` behind a narrow Protocol
(:class:`AgentRun`) and a pair of value objects (:class:`AgentDefinition`,
:class:`AgentRunHandle`) so the rest of MEHO depends on the seam, never the
library. Swapping the loop framework (a Goal #800 design constraint) touches
this file alone.

What the seam does
==================

One :meth:`AgentRun.start` call kicks off a single bounded tool-use loop as
an in-process :class:`asyncio.Task`:

* **System prompt** — taken from the :class:`AgentDefinition`. A configured
  definition (one with a ``toolset``) also gets a second system prompt part
  with the hosted context (#3759,
  :mod:`meho_backplane.agent.hosted_context`): tenant conventions and a
  note on which context tools the run has. Its delivery receipt (#3763)
  is logged as ``agent_hosted_context_delivered`` and returned on
  :attr:`AgentRunResult.context_receipt`.
* **Turn budget** — :attr:`AgentDefinition.request_limit` becomes a
  ``UsageLimits(request_limit=...)``; the framework raises
  :class:`~pydantic_ai.exceptions.UsageLimitExceeded` once the loop would
  exceed it, which the seam surfaces as a failed :class:`AgentRunHandle`.
* **Structured output** — :attr:`AgentDefinition.output_type`, when set,
  is passed as the framework's ``output_type`` so the final answer is a
  validated Pydantic model rather than free text.
* **Operator injection** — the :class:`~meho_backplane.auth.operator.Operator`
  travels as the framework dependency (``deps_type`` / ``RunContext``), so
  every tool call dispatches under the right principal and the existing
  RBAC + audit machinery sees the real identity.

Tools
=====

The loop's tools are MEHO's own meta-tools, adapted from their
``(operator, arguments) -> dict`` handler shape onto the framework's tool
interface. The handler *is* the dispatch path REST + MCP use; the agent gets
no special surface (CLAUDE.md postulate 5).

Which meta-tools register is decided by T3's toolset resolver
(:func:`~meho_backplane.agent.toolset.resolve_agent_tools`): given the
definition's :attr:`AgentDefinition.toolset` spec and the run's operator, it
returns exactly the meta-tools that are in the **intersection** of (the
spec's allow-list) ∩ (the meta-tools the operator's role admits). A tool the
identity may not call is not registered. When :attr:`AgentDefinition.toolset`
is ``None`` the seam falls back to the original two hand-wired meta-tools
(:func:`_register_default_meta_tools`) — the T1 path, kept so a definition
constructed without a toolset (and the T1 test corpus) still runs.

Why a model factory, not the ``LlmClient`` seam
===============================================

The existing ``LlmClient`` Protocol
(:mod:`meho_backplane.operations.ingest`) is shaped for one-shot JSON
completion (``generate_json(system_prompt, user_prompt, ...) -> str``) — the
right shape for the spec-ingestion grouping pass, the wrong shape for a
multi-turn tool-use loop, which needs the full Messages API (tool calls,
tool results, repeated turns). Pydantic AI drives its loop through a
:class:`~pydantic_ai.models.Model`, so the seam mirrors the *pattern* of
``LlmClientFactory`` — an injected, fail-closed factory — rather than the
one-shot method. :func:`default_model_factory` builds an Anthropic model
from settings (the G11 initiative shipped against Anthropic; G11.5-T1
generalises this to a per-tenant resolver). Tests inject a deterministic
:class:`~pydantic_ai.models.function.FunctionModel` via the
``model_factory=`` constructor argument instead.

Per-tenant resolver (G11.5-T1)
==============================

The zero-arg :data:`ModelFactory` shape was right for T1 (one deploy → one
provider) but loses the two pieces multi-provider routing needs: *which
tenant* is running, and *which tier* the definition asks for. The
:class:`~meho_backplane.agent.models.ModelResolver` Protocol takes both
and returns the concrete :class:`~pydantic_ai.models.Model`. When a
:class:`PydanticAgentRun` is built with a resolver, definitions naming an
:class:`~meho_backplane.agent.models.AgentTier` route through it; the
legacy zero-arg :data:`ModelFactory` path is preserved for tests and for
definitions with ``tier is None`` (the pre-G11.5 default-tenant case).
See :mod:`meho_backplane.agent.models` for the resolver shape + capability
flags. Concrete non-Anthropic backends are #1076 / #1077 / #1078.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable
from uuid import UUID, uuid4

import structlog
from pydantic import BaseModel, ConfigDict, Field
from pydantic_ai import Agent, RunContext, Tool, UsageLimits
from pydantic_ai.exceptions import UsageLimitExceeded
from pydantic_ai.messages import ModelMessage, ModelResponse
from pydantic_ai.usage import RunUsage

from meho_backplane.agent.approval_wait import resume_or_surface_awaiting_approval
from meho_backplane.agent.hosted_context import (
    ContextOmission,
    HostedContextReceipt,
    assemble_hosted_context,
)
from meho_backplane.agent.invoke import (
    ChildAgentResolver,
    ChildRunFinalizer,
    ChildRunRecorder,
    ChildRunResult,
    current_agent_run_id_var,
    make_invoke_agent_tool,
)
from meho_backplane.agent.meta_tool import connector_errors_reach_model
from meho_backplane.agent.models import (
    AgentTier,
    ModelResolver,
    ResolverError,
)
from meho_backplane.agent.principal_block_gate import PrincipalBlockGate
from meho_backplane.agent.tool_audit import ToolCallAudit
from meho_backplane.agent.toolset import (
    ToolsetResolution,
    capability_versions,
    narrow_child_toolset,
    resolve_agent_toolset,
    toolset_admits_invoke_agent,
)
from meho_backplane.auth.operator import Operator
from meho_backplane.operations.identity_budget import TokenUsage
from meho_backplane.operations.meta_tools import call_operation, list_operation_groups
from meho_backplane.settings import get_settings

if TYPE_CHECKING:
    from pydantic_ai.models import Model

__all__ = [
    "SCHEDULED_RUN_NO_INPUT_CLASS",
    "UNEXECUTABLE_RUNBOOK_CLASS",
    "AgentDefinition",
    "AgentRun",
    "AgentRunError",
    "AgentRunEvent",
    "AgentRunEventKind",
    "AgentRunHandle",
    "AgentRunResult",
    "AgentRunStatus",
    "BudgetExceededError",
    "EventSink",
    "ModelChoice",
    "ModelFactory",
    "PydanticAgentRun",
    "ScheduledRunNoInputError",
    "UnexecutableRunbookReferenceError",
    "default_model_factory",
    "find_runbook_instruction",
    "prompt_is_effectively_empty",
]

_log = structlog.get_logger(__name__)

#: Machine-readable classification tag prefixed onto the ``agent_run.error``
#: column when a scheduled run is refused for having no usable user prompt.
#: Greppable in logs and in the runs table so on-call can distinguish a
#: misconfigured no-inputs trigger from an opaque provider 400 (the raw
#: ``"messages: at least one message is required"`` text every supported
#: backend would otherwise surface). See :class:`ScheduledRunNoInputError`.
SCHEDULED_RUN_NO_INPUT_CLASS = "scheduled_run_no_input"


#: Machine-readable classification tag prefixed onto the ``agent_run.error``
#: column when a run is refused because its prompt instructs the agent to
#: execute a runbook it has no tool to execute (#2077). Greppable in logs
#: and in the runs table — and stable enough for a caller to probe the run
#: outcome object (``error.startswith(UNEXECUTABLE_RUNBOOK_CLASS)``) instead
#: of parsing free text. See :class:`UnexecutableRunbookReferenceError`.
UNEXECUTABLE_RUNBOOK_CLASS = "unexecutable_runbook_reference"

#: Instruct-shaped runbook references (#2077). Two phrase orders are
#: covered, both anchored on an imperative verb so a prompt that merely
#: *mentions* runbooks ("answer questions about runbook authoring") does
#: not trip the guard:
#:
#: * ``<verb> [the] runbook [template] [<slug>]`` — the observed repro
#:   shape (``"use runbook <runbook-slug>"``); the slug is optional so a
#:   generic "follow the runbook" instruction still fails closed.
#: * ``<verb> [the] <slug> runbook`` — the reversed English form
#:   ("run the disk-cleanup runbook").
#:
#: The slug alternative mirrors the runbook template slug contract
#: (:data:`meho_backplane.kb.schemas.SLUG_PATTERN`, reused by
#: :mod:`meho_backplane.runbooks.schemas`), matched case-insensitively
#: because prompts are free prose. A raw hit is only a *candidate*:
#: :func:`find_runbook_instruction` dispositions each one against the
#: negation / third-person-subject / noun-compound guards below, so
#: prohibitions ("never run a runbook yourself"), descriptive prose
#: ("we run a runbook review process"), and runbook-headed noun compounds
#: ("use runbook templates") do not refuse the run. This is a best-effort
#: boundary guard, not a parser: a phrasing it misses degrades to today's
#: behaviour, a phrasing it catches turns a hallucinated success into an
#: honest typed failure.
#:
#: The spaces after the verb and after the article are matched with
#: ``\s++`` (possessive: spaces once taken are never given back). What comes
#: next never starts with a space, so the hits are the same as with ``\s+``,
#: but a long run of spaces is read once instead of being tried again for
#: every space in it.
_RUNBOOK_INSTRUCTION_RE: re.Pattern[str] = re.compile(
    r"\b(?:use|run|execute|follow|start|apply|perform|invoke)\s++(?:(?:the|a|an)\s++)?"
    r"(?:"
    r"runbook\b(?:\s+template\b)?"
    r"(?:(?:\s*:\s*|\s+)(?P<q1>[`'\"]?)(?P<slug>[a-z](?:[a-z0-9.\-]*[a-z0-9])?)(?P=q1))?"
    r"|"
    r"(?P<q2>[`'\"]?)(?P<pre_slug>[a-z](?:[a-z0-9.\-]*[a-z0-9])?)(?P=q2)\s+runbook\b"
    r")",
    re.IGNORECASE,
)

#: A captured slug token only counts as a *named* runbook when it is quoted
#: (`` `x` `` / ``'x'`` / ``"x"``) or slug-structured (contains a digit, dot,
#: or hyphen — the consumer runbook convention, e.g.
#: ``vcenter-9.0-snapshot-revert``). A bare English word after the
#: instruction is prose, not a name.
_SLUG_STRUCTURE_RE: re.Pattern[str] = re.compile(r"[0-9.\-]")

#: Negators that flip an instruct verb into a prohibition ("never run a
#: runbook yourself", "do not execute runbook steps", "don't / can't /
#: shouldn't ..."). A candidate whose verb is preceded by one of these in
#: the same clause is rejected — refusing a run because its prompt
#: *forbids* runbook execution would invert the prompt's meaning.
#: The ``n't`` arm covers the contracted family (don't / can't / won't /
#: mustn't / shouldn't) with either a straight or curly (U+2019)
#: apostrophe — prompts are free prose and smart quotes are common.
_NEGATION_RE: re.Pattern[str] = re.compile(
    r"\b(?:not|never|avoid|without|cannot|\w+n['\u2019]t)\b", re.IGNORECASE
)

#: Clause boundaries for the negation / subject look-behind. Commas are
#: deliberately *not* boundaries: over-reaching a negation across a comma
#: merely degrades to the old (pre-guard) behaviour, while under-reaching
#: it deterministically refuses a run whose prompt forbade execution.
_CLAUSE_BOUNDARIES = ".;:!?\n"

#: Explicit third-person subjects directly before the instruct verb turn
#: it into descriptive prose about *someone else* acting ("operators use
#: the runbook to remediate", "we run a runbook review process") — not an
#: instruction to this agent, whose prompts address it imperatively or as
#: "you".
_THIRD_PERSON_SUBJECTS = frozenset({"operators", "users", "we", "they", "people"})

#: The last word of the clause fragment preceding a candidate's verb (only
#: when the fragment actually ends in a word — a trailing punctuation mark
#: means the verb opens its own clause and has no subject token).
#:
#: It is matched on the *reversed* text, because Python's ``re`` only reads
#: forwards: it skips the spaces before the verb, then takes up to ten
#: letters. The caller stops the match at the clause start. Ten is one more
#: than the longest word in :data:`_THIRD_PERSON_SUBJECTS`, so a longer word
#: never counts as one.
#: Reading back from the verb takes time in line with the few characters it
#: reads, however long the clause before it is.
_REVERSED_WORD_BEFORE_RE: re.Pattern[str] = re.compile(r"\s*+([a-z]{1,10})", re.IGNORECASE)

#: A bare (unquoted, non-slug-structured) word right after ``runbook``
#: usually makes it a noun compound headed by that word ("runbook
#: templates" / "syntax" / "steps" / "linter" / "review ...") — talking
#: *about* runbooks, not instructing one. These continuation words are the
#: exception: they end the noun phrase with ``runbook`` as its head, so the
#: candidate stays an (unnamed) execution instruction — "use a runbook
#: *to* remediate", "follow the runbook, *then* report".
_CLAUSE_CONTINUATIONS = frozenset(
    {"to", "and", "then", "now", "first", "please", "when", "if", "before", "after"}
)

#: The check reads at most this many characters (16 KiB) of each text: the
#: system prompt and the run input are each cut to this length first. Real
#: prompts are much shorter. A longer text is checked on its first 16,384
#: characters only, and a hit that the cut reaches is not used (see
#: :data:`_HIT_TAIL_RE`). Together with a scan whose time grows in line with
#: the text length, this keeps the check within a few milliseconds for any
#: prompt. It runs at the start of every agent run.
_MAX_SCANNED_CHARS = 16 * 1024

#: What the instruction pattern may still read after a hit ends: spaces, an
#: optional ``:`` and more spaces, an optional quote, and one run of slug
#: characters (the next word). When a text was cut and this part reaches the
#: cut, the words after the cut could change the hit: "use the runbooks
#: page" cut to "use the runbook", or "use runbook templates" cut before
#: "templates". So such a hit is not used, and the run is not refused for it.
_HIT_TAIL_RE: re.Pattern[str] = re.compile(r"\s*+(?::\s*+)?[`'\"]?[a-z0-9.\-]*+", re.IGNORECASE)


def _named_runbook(match: re.Match[str]) -> str | None:
    """Classify one raw regex hit by the words around ``runbook``.

    Returns the named slug (lowercased), ``""`` for a genuine but unnamed
    execution instruction, or ``None`` when the hit is a runbook-headed
    noun compound and must not refuse the run. The clause guards
    (negation, third-person subject) are applied by
    :func:`_first_instructed_runbook`.
    """
    pre_slug = match.group("pre_slug")
    if pre_slug is not None:
        # "<verb> [the] <word> runbook" — ``runbook`` is the head noun, so
        # this is an execution instruction whether or not <word> is a
        # structured slug ("follow the maintenance runbook").
        if match.group("q2") or _SLUG_STRUCTURE_RE.search(pre_slug):
            return pre_slug.lower()
        return ""
    slug = match.group("slug")
    if slug is None:
        # Clause-final / punctuation-terminated: "follow the runbook."
        return ""
    if match.group("q1") or _SLUG_STRUCTURE_RE.search(slug):
        return slug.lower()
    if slug.lower() in _CLAUSE_CONTINUATIONS:
        return ""
    # Bare word after "runbook" heads a noun compound ("runbook templates").
    return None


def _first_instructed_runbook(text: str, *, cut: bool) -> str | None:
    """Return the first raw hit in *text* that passes every guard, or ``None``.

    A hit is prose, not an instruction, when it is a runbook-headed noun
    compound (:func:`_named_runbook`), when a negation comes before its
    verb in the same clause, or when a third-person subject comes right
    before its verb.

    The hits come in text order, so the clause guards remember what they
    have read: each part of the text is searched for clause boundaries
    and negations only once, and the subject is read back from the verb.
    So the time grows in line with the length of *text*, even when it
    holds thousands of hits.

    *cut* means *text* is only the first part of a longer text. Then the
    scan stops at a hit that the cut reaches (:data:`_HIT_TAIL_RE`): what
    the hit means is not known, and no later hit can come after it.
    """
    size = len(text)
    reversed_text = ""  # made on first use, for the subject guard
    clause_start = 0  # offset where the clause of the current hit starts
    checked = 0  # boundaries and negations before this offset are known
    negated = False  # a negation comes earlier in the current clause
    for match in _RUNBOOK_INSTRUCTION_RE.finditer(text):
        if cut and _HIT_TAIL_RE.fullmatch(text, match.end()):
            return None
        found = _named_runbook(match)
        if found is None:
            continue
        start = match.start()
        last_boundary = max(text.rfind(boundary, checked, start) for boundary in _CLAUSE_BOUNDARIES)
        if last_boundary >= 0:
            # The hit is in a new clause, which starts after the boundary.
            clause_start = last_boundary + 1
            checked = clause_start
            negated = False
        if not negated:
            negated = _NEGATION_RE.search(text, checked, start) is not None
        checked = start
        if negated:
            continue
        if not reversed_text:
            reversed_text = text[::-1]
        # From offset ``size - start``, *reversed_text* reads *text*
        # backwards from the character just before the verb. The end
        # offset ``size - clause_start`` stops it at the clause start.
        word = _REVERSED_WORD_BEFORE_RE.match(reversed_text, size - start, size - clause_start)
        if word is not None and word.group(1)[::-1].lower() in _THIRD_PERSON_SUBJECTS:
            continue
        return found
    return None


def find_runbook_instruction(*texts: str) -> str | None:
    """Return the runbook a prompt instructs the agent to execute, if any.

    Scans each of *texts* (the definition's system prompt and the run's
    user inputs) for an instruct-shaped runbook reference — see
    :data:`_RUNBOOK_INSTRUCTION_RE` for the covered phrase shapes and
    :func:`_first_instructed_runbook` for the guards that keep negated,
    third-person, and noun-compound mentions from refusing the run.
    Returns the referenced slug (lowercased), ``""`` when the instruction
    names no specific runbook ("follow the runbook"), or ``None`` when no
    text instructs runbook execution.

    Every raw hit in every text is dispositioned (not just the first), so
    a rejected earlier mention ("help users run the runbook linter")
    cannot mask a real later instruction ("... then use runbook
    disk-cleanup-1").

    Only the first :data:`_MAX_SCANNED_CHARS` characters of each text are
    read, and the time grows in line with the length read. So the check
    stays within a few milliseconds for any prompt. It runs at the start
    of every run. When a text is cut, a hit that the cut reaches is not
    used, so the cut can make the check miss an instruction but never
    refuse a run that the full text allows.

    Detection is deliberately independent of whether the referenced
    runbook *exists*: the failure being guarded (#2077) is "the agent has
    no tool that can execute any runbook", which holds for present and
    absent slugs alike. The caller intersects this with
    :func:`~meho_backplane.agent.toolset.toolset_admits_runbook_execution`
    before refusing the run.
    """
    for text in texts:
        cut = len(text) > _MAX_SCANNED_CHARS
        found = _first_instructed_runbook(text[:_MAX_SCANNED_CHARS], cut=cut)
        if found is not None:
            return found
    return None


def prompt_is_effectively_empty(inputs: str) -> bool:
    """Return ``True`` when *inputs* carries no usable user turn.

    The loop's ``inputs`` string becomes the run's single
    :class:`~pydantic_ai.messages.UserPromptPart`. Every supported model
    backend drops a whitespace-only user turn before the request leaves
    the client (the Anthropic adapter's ``_map_user_prompt`` only yields a
    text block ``if part.content``), so a blank prompt produces an empty
    ``messages`` array and a provider 400 ("at least one message is
    required") -- the system prompt rides the separate ``system`` param
    and does not count. Treating leading/trailing whitespace as empty
    matches that drop: ``"   "`` is just as doomed as ``""``.
    """
    return not inputs.strip()


#: A factory that builds the framework :class:`~pydantic_ai.models.Model`
#: the loop runs against. A factory (not a singleton instance) so the seam
#: can lazy-build the model after settings change and so tests can inject a
#: deterministic ``FunctionModel`` per run — the same indirection the
#: spec-ingestion ``LlmClientFactory`` uses.
ModelFactory = Callable[[], "Model"]


class AgentRunError(RuntimeError):
    """Raised when an agent run cannot start or its result is unavailable.

    A domain exception so callers (the T4 invocation surface, the T6 run
    record) can distinguish a seam-level failure from an
    :class:`~meho_backplane.connectors.schemas.OperationResult` error
    inside the loop. The framework's own loop failures (the turn budget
    tripping, a tool raising) are captured on the
    :class:`AgentRunHandle` as a :attr:`AgentRunStatus.FAILED` status with
    the error message attached — they do not propagate as this exception.
    """


class BudgetExceededError(AgentRunError):
    """The pre-execution budget gate refused this run.

    Raised by the
    :class:`~meho_backplane.agent.invocation.AgentInvoker` when the
    G11.5-T6 (#1080) enforcement gate
    (:func:`~meho_backplane.operations.budget_enforcement.evaluate_pre_run_budget`)
    returns
    :attr:`~meho_backplane.operations.budget_enforcement.BudgetDecisionKind.REFUSE`.
    Subclass of :class:`AgentRunError` so a caller that only catches the
    parent type still handles the budget-refused path uniformly with
    every other seam-level failure (turn budget exhausted, resolver
    mismatch, etc.); a caller that wants to distinguish "I refused
    because of cost / kill switch" from "the loop tripped" catches
    this subclass specifically.

    The exception's message carries the short human-readable reason
    from
    :attr:`~meho_backplane.operations.budget_enforcement.BudgetDecision.reason`
    (e.g. ``"daily cost_consumed (3.50) >= cost_limit (3.50)"``,
    ``"global kill switch enabled"``); the full per-window snapshot
    rides on :attr:`reason` separately so REST / MCP boundaries can
    structure the response without re-parsing the message.

    The boundary contract is intentionally a *pre*-creation refusal —
    no ``agent_run`` row is written when this is raised, so an
    operator polling the runs table sees the refused attempt only via
    the audit log (the structured ``agent_run_refused_*`` warning
    emitted by the enforcement service) and the surface's HTTP /
    MCP-elicitation response. The "no row" choice keeps a kill-switched
    deploy from filling the runs table with ``failed`` rows the moment
    a stuck scheduler retries.
    """

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class ScheduledRunNoInputError(AgentRunError):
    """A scheduled run was fired with no usable user prompt.

    Raised by the scheduled-invocation seam when the trigger's rendered
    ``inputs`` is empty / whitespace-only (the common cause: a trigger
    created without ``inputs``). Such a run would otherwise reach the
    provider as a system-prompt-only request with an empty ``messages``
    array and come back as an opaque provider 400 ("messages: at least
    one message is required"), finalised to a generic ``failed`` row with
    raw provider text. Failing typed instead -- *before* the model call
    -- finalises the row with a :data:`SCHEDULED_RUN_NO_INPUT_CLASS`-tagged
    ``error`` so the misconfiguration is greppable and the doomed provider
    call is never made.

    Subclass of :class:`AgentRunError` so the invocation surface's
    existing failure-recording path (which already maps an
    :class:`AgentRunError` to a ``failed`` row) classifies it uniformly;
    a caller that wants to distinguish "no input" from "the loop tripped"
    catches this subclass specifically.

    The supported no-user-turn rule: MEHO does not (yet) support an
    autonomous run shape that needs no user turn -- every backend rejects
    the system-prompt-only request before any tool loop runs, so MEHO
    fails fast and typed rather than injecting a synthetic user turn
    (which would misrepresent operator intent). A genuine no-user-turn
    autonomous shape would be a distinct feature.
    """

    def __init__(self, *, agent: str) -> None:
        self.agent = agent
        super().__init__(
            f"{SCHEDULED_RUN_NO_INPUT_CLASS}: scheduled run for agent "
            f"{agent!r} has no usable user prompt (empty inputs); a "
            "scheduled trigger must supply a non-empty prompt",
        )


class UnexecutableRunbookReferenceError(AgentRunError):
    """A run's prompt instructs runbook execution the agent cannot perform.

    Raised (as a value — the invocation surface stringifies it onto the
    ``agent_run.error`` column) when the run-start guard (#2077) finds an
    instruct-shaped runbook reference in the system prompt or inputs while
    the definition's toolset resolves **no** runbook-execution tool. Without
    the guard such a run reaches the model with no way to act, takes zero
    tool calls, and reports ``succeeded`` with a confabulated explanation
    (the observed repro hallucinated *"the agent <slug> is not available in
    this tenant"*) — a misleading outcome the operator then chases.

    The message is prefixed with :data:`UNEXECUTABLE_RUNBOOK_CLASS` so the
    refusal is machine-classifiable on the run outcome object, mirroring
    :class:`ScheduledRunNoInputError` / :data:`SCHEDULED_RUN_NO_INPUT_CLASS`
    (#1505). It also spells out *why* the path is closed rather than built:
    runbook steps are confirm-gated by design (``meho_runbook_next``: only
    the human operator may answer), so autonomous completion would violate
    the runbook contract even if a tool existed.

    Subclass of :class:`AgentRunError` so any caller that only handles the
    seam's uniform failure type still classifies this refusal correctly.
    """

    def __init__(self, *, agent: str, runbook: str | None) -> None:
        self.agent = agent
        self.runbook = runbook or None
        named = f" {runbook!r}" if runbook else ""
        super().__init__(
            f"{UNEXECUTABLE_RUNBOOK_CLASS}: no available tool to execute "
            f"runbook{named}; agent {agent!r} was instructed to execute a "
            "runbook but its toolset resolves no runbook-execution tool. "
            "Runbooks are operator-driven — confirm-gated steps must be "
            "answered by a human operator (meho_runbook_next) — so the run "
            "is refused before any model call instead of degrading to a "
            "fabricated answer."
        )


class AgentRunStatus(StrEnum):
    """Lifecycle state of one :class:`AgentRunHandle`.

    A closed enum (not free strings) so the T4 poll surface and the T6 run
    record can switch exhaustively. ``RUNNING`` is the only non-terminal
    state; ``SUCCEEDED`` and ``FAILED`` are terminal.
    """

    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class AgentDefinition(BaseModel):
    """The static shape of one agent run — system prompt, budget, output.

    Frozen so a definition handed to :meth:`AgentRun.start` cannot mutate
    mid-flight (the same posture as :class:`Operator`). For T1 the
    definition is constructed in-process by the caller; persistence +
    admin CRUD is T2 (#809), which will materialise rows into this shape.

    ``output_type`` is the optional structured-output schema. When set, the
    framework constrains the loop's final answer to a validated instance of
    the given Pydantic model; when ``None``, the run returns the model's
    free-text answer. It is excluded from equality/serialisation
    comparisons because a class object is not JSON-serialisable — it is a
    runtime wiring detail, not persisted state.
    """

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    name: str = Field(min_length=1)
    system_prompt: str = Field(min_length=1)
    #: Per-run turn budget. Becomes ``UsageLimits(request_limit=...)``; the
    #: loop is stopped once it would exceed this many model requests.
    request_limit: int = Field(default=8, gt=0)
    #: Optional model-id override (``"anthropic:claude-..."``). When unset,
    #: the seam's :class:`ModelFactory` decides (settings default).
    model: str | None = None
    #: Optional structured-output schema (a Pydantic ``BaseModel`` subclass).
    output_type: type[BaseModel] | None = Field(default=None, exclude=True)
    #: Optional toolset spec — the allowed meta-tools / connectors, resolved
    #: against the run's identity by
    #: :func:`~meho_backplane.agent.toolset.resolve_agent_tools` (T3 #810).
    #: ``None`` selects the T1 default surface (the two hand-wired meta-tools
    #: in :func:`_register_default_meta_tools`); a dict (even ``{}``) routes
    #: through the resolver. See :mod:`meho_backplane.agent.toolset` for the
    #: shape. Persisted definitions (T2 #809) materialise their stored
    #: ``toolset`` JSON into this field.
    toolset: dict[str, Any] | None = None
    #: Optional logical tier name (G11.5-T1). When set *and* the runtime
    #: carries a :class:`~meho_backplane.agent.models.ModelResolver`, the
    #: resolver materialises the :class:`~pydantic_ai.models.Model` from
    #: ``(operator.tenant_id, tier)``; the zero-arg :data:`ModelFactory`
    #: is bypassed. When ``None`` (the legacy shape — every definition
    #: written before G11.5), the runtime falls back to its
    #: :data:`ModelFactory` so existing tests + the default single-tenant
    #: path are unaffected. Concrete backends behind each tier are
    #: tenant-policy decisions — see :mod:`meho_backplane.agent.models`.
    tier: AgentTier | None = None


@dataclass(frozen=True, slots=True)
class AgentRunResult:
    """The terminal outcome of a finished run.

    ``output`` is the loop's final answer — a validated
    :attr:`AgentDefinition.output_type` instance when structured output was
    requested, otherwise the model's free-text string. ``request_count`` /
    ``tool_call_count`` are lifted from the framework's usage accounting so
    the T6 run record and cost attribution (G11.5) have the turn + tool
    totals without re-deriving them from the message log.

    Token totals (``input_tokens`` / ``output_tokens`` /
    ``cache_read_tokens`` / ``cache_write_tokens``) are also lifted
    from the framework's usage so the G11.5-T5 per-identity budget
    bucketing (#1079) has the per-stream amounts the
    :func:`~meho_backplane.operations.identity_budget.compute_cost`
    pricing table charges against. The four streams do not overlap:
    ``input_tokens`` holds only the uncached input tokens (see
    :class:`~meho_backplane.operations.identity_budget.TokenUsage`).
    Default to 0 so a deterministic test model that does not stamp
    usage (e.g. a function model that short-circuits the loop) still
    produces a valid result.

    ``request_usages`` holds the same four streams per model request
    (the parent's requests and those of every child run it invoked,
    also the completed requests of a child run that then failed), so
    the cost can apply a per-request price such as Haiku 5.5's
    long-prompt rate.

    ``context_receipt`` (#3763) says what hosted context MEHO supplied to
    a configured run (see
    :class:`~meho_backplane.agent.hosted_context.HostedContextReceipt`).
    It is ``None`` for a legacy run (``toolset is None``), which gets no
    hosted context.
    """

    output: Any
    request_count: int
    tool_call_count: int
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    context_receipt: HostedContextReceipt | None = None
    request_usages: tuple[TokenUsage, ...] = ()


#: The per-request usage list of the run on the current task. A child run
#: (``invoke_agent``) appends its requests here, since its messages are not
#: in the parent's message history while its tokens are in the shared total.
_run_request_usages_var: ContextVar[list[TokenUsage] | None] = ContextVar(
    "agent_run_request_usages", default=None
)


def _request_usages(messages: Iterable[ModelMessage]) -> list[TokenUsage]:
    """Lift the token usage of each model response in *messages*."""
    return [
        TokenUsage.from_request_usage(message.usage)
        for message in messages
        if isinstance(message, ModelResponse)
    ]


def _usages_so_far(run: Any, child_usages: list[TokenUsage]) -> list[TokenUsage]:
    """Usage of the requests a loop has finished, with those of its child runs."""
    return [*_request_usages(run.new_messages()), *child_usages]


def _sum_usages(usages: Iterable[TokenUsage]) -> TokenUsage:
    """Add up the four token streams of several model requests."""
    total = TokenUsage(input_tokens=0, output_tokens=0)
    for usage in usages:
        total = TokenUsage(
            input_tokens=total.input_tokens + usage.input_tokens,
            output_tokens=total.output_tokens + usage.output_tokens,
            cache_read_tokens=total.cache_read_tokens + usage.cache_read_tokens,
            cache_write_tokens=total.cache_write_tokens + usage.cache_write_tokens,
        )
    return total


def _capability_omissions(resolution: ToolsetResolution) -> tuple[ContextOmission, ...]:
    """Return the requested tools a run did not get, as receipt omissions.

    Tools left out of the spec's allow-list are not listed: the author did
    not ask for them.
    """
    unsupported = (
        ContextOmission(kind="capability", name=name, reason="unsupported")
        for name in resolution.missing
    )
    denied = (
        ContextOmission(kind="capability", name=name, reason="role_below_floor")
        for name, reason in resolution.disabled.items()
        if reason == "role_below_floor"
    )
    return (*unsupported, *denied)


class AgentRunEventKind(StrEnum):
    """The kind of a single :class:`AgentRunEvent` the loop emits.

    A closed enum so the T4 SSE surface can render each event under a
    stable ``event:`` name and a consumer can switch exhaustively. The
    vocabulary is the runtime-observable progress of one bounded loop —
    not the framework's full node-graph taxonomy, which is intentionally
    not leaked across the seam:

    * :attr:`TURN` — the loop made a model request (one turn boundary).
    * :attr:`TOOL_CALL` — the model asked to call a tool; ``data`` carries
      ``{"tool_name": ..., "args": ...}``.
    * :attr:`TOOL_RESULT` — a tool returned; ``data`` carries
      ``{"tool_name": ..., "content": ...}``.
    * :attr:`FINAL` — the loop produced its terminal output; ``data``
      carries ``{"output": ...}``.
    * :attr:`ERROR` — the loop failed (budget exhausted, a tool raised,
      the model errored); ``data`` carries ``{"error": ...}``.
    """

    TURN = "turn"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    FINAL = "final"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class AgentRunEvent:
    """One observable progress event from a streaming run.

    The seam's *event* contract for :meth:`AgentRun.stream_events` — the
    richer stream the T1 :meth:`AgentRun.stream` deferred to T4 (#811).
    ``kind`` selects the event; ``data`` is a JSON-serialisable payload
    whose shape is fixed per kind (see :class:`AgentRunEventKind`). Kept
    as a plain value object (not a framework type) so the SSE transport
    serialises it without importing ``pydantic_ai`` — the seam-confinement
    invariant the package docstring states.

    ``usage`` and ``request_usages`` are set only on the
    :attr:`~AgentRunEventKind.FINAL` event: the run's token totals and the
    usage of each model request (also those of child runs), the same
    amounts :class:`AgentRunResult` carries. The invoker charges them to the
    person's spend cap. They are not part of ``data``, so the SSE frame does
    not send them to the client.
    """

    kind: AgentRunEventKind
    data: dict[str, Any]
    usage: TokenUsage | None = None
    request_usages: tuple[TokenUsage, ...] = ()


#: Where a run sends its events while it runs (:meth:`AgentRun.start`).
EventSink = Callable[[AgentRunEvent], Awaitable[None]]


@dataclass(slots=True)
class AgentRunHandle:
    """A reference to one in-flight or finished run.

    Returned by :meth:`AgentRun.start` and passed back to
    :meth:`AgentRun.poll` / :meth:`AgentRun.result` / :meth:`AgentRun.stream`.
    For T1 the handle wraps the backing :class:`asyncio.Task` directly; T6
    (#813) replaces the in-memory task with a durable ``agent_run`` row and
    a session-id lineage key, but the handle's public shape — ``run_id`` +
    the task-derived status + terminal accessors — stays the contract.

    The :class:`asyncio.Task` is the single source of truth for lifecycle
    state, so :meth:`AgentRun.poll` derives the status from it rather than
    from a separately-maintained field that could drift. The task is private
    (``_task``) so callers go through :meth:`AgentRun.poll` /
    :meth:`AgentRun.result` / :meth:`AgentRun.stream` rather than awaiting
    it directly.
    """

    run_id: UUID
    _task: asyncio.Task[AgentRunResult]
    #: Usage of every model request the loop has finished so far (also the
    #: requests of child runs). The loop keeps it current, so the caller can
    #: charge a run that failed or was cancelled for the calls it made.
    request_usages: list[TokenUsage] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class ModelChoice:
    """The model one run uses, and the names its records show (#5850).

    ``provider`` and ``name`` go on the ``agent_run`` row and on every
    audit row of the run's tool calls. A model from the resolver reports
    them itself (``Model.system`` and ``Model.model_name``), so the
    records name the model that answers, not a default setting.
    """

    model: Model
    provider: str
    name: str


@runtime_checkable
class AgentRun(Protocol):
    """The narrow seam every consumer depends on instead of the framework.

    Four methods mirror the G11.1-T1 contract: :meth:`start` kicks off a
    bounded loop and returns a handle; :meth:`poll` reports lifecycle state
    without blocking; :meth:`result` blocks until the run finishes and
    returns its :class:`AgentRunResult`; :meth:`stream` yields the loop's
    events as they happen. A structural Protocol (not an ABC) so the T4
    surface can hold the interface while a test or an alternate framework
    adapter supplies the implementation.
    """

    def choose_model(self, definition: AgentDefinition, operator: Operator) -> ModelChoice:
        """Build the model a run of *definition* uses, with its record names.

        Raises :class:`AgentRunError` when no model can be built (for
        example a missing API key, or no backend for the tier).
        """
        ...

    def start(
        self,
        definition: AgentDefinition,
        operator: Operator,
        inputs: str,
        *,
        run_id: UUID | None = None,
        model: Model | None = None,
        on_event: EventSink | None = None,
    ) -> AgentRunHandle:
        """Begin a bounded run; return immediately with a live handle.

        *run_id* is the id the caller already gave out (the durable
        ``agent_run`` row id). The handle and every error then use it, so the
        caller can match them. ``None`` makes a fresh id. *model* is the
        model from :meth:`choose_model`; ``None`` builds it here.
        *on_event* gets each ``turn``, ``tool_call``, ``tool_result`` and the
        ``final`` event while the run runs; ``None`` sends none.
        """
        ...

    def poll(self, handle: AgentRunHandle) -> AgentRunStatus:
        """Return the run's current lifecycle state without blocking."""
        ...

    async def result(self, handle: AgentRunHandle) -> AgentRunResult:
        """Block until the run finishes; return its terminal result.

        Raises :class:`AgentRunError` if the run failed.
        """
        ...

    def stream(self, handle: AgentRunHandle) -> AsyncIterator[str]:
        """Yield the loop's textual output events as they are produced."""
        ...

    def stream_events(
        self,
        definition: AgentDefinition,
        operator: Operator,
        inputs: str,
        run_id: UUID,
        usage_sink: list[TokenUsage] | None = None,
        *,
        model: Model | None = None,
    ) -> AsyncIterator[AgentRunEvent]:
        """Run the loop and yield structured progress events as they happen.

        The richer streaming contract the T4 SSE surface (#811) consumes:
        a turn / tool-call / tool-result / final / error sequence rather
        than the single final chunk :meth:`stream` yields. Unlike the
        :meth:`start`-then-:meth:`stream` flow, this drives the loop
        *inline* in the calling coroutine so the consumer pulls events at
        its own pace — the right shape for an SSE response whose lifetime
        is the run's lifetime. ``run_id`` is supplied by the caller (the
        T6 ``agent_run`` row id) so the streamed events share the run's
        lineage key. *model* works as in :meth:`start`.

        *usage_sink*, when given, is kept current with the usage of every
        model request the loop has finished, so the caller can charge a run
        that ends by an error or a closed stream.
        """
        ...


def default_model_factory() -> Model:
    """Build the Anthropic model the loop runs against, from settings.

    Fail-closed: a deployment with no ``ANTHROPIC_API_KEY`` configured
    raises :class:`AgentRunError` here rather than surfacing an opaque
    framework error mid-loop — mirroring
    :func:`~meho_backplane.operations.ingest.default_llm_client_factory`'s
    posture. Multi-provider routing (Bedrock, on-prem OpenAI-compatible,
    VCF Private AI Foundation) is G11.5; this Task ships against Anthropic
    only, so the factory is intentionally single-provider.
    """
    from anthropic import AsyncAnthropic
    from pydantic_ai.models.anthropic import AnthropicModel, AnthropicModelSettings
    from pydantic_ai.providers.anthropic import AnthropicProvider

    from meho_backplane.settings import get_settings

    from .invocation import _split_model_id

    settings = get_settings()
    api_key = settings.anthropic_api_key
    if not api_key:
        raise AgentRunError(
            "no ANTHROPIC_API_KEY configured for the agent runtime; "
            "set it to run against Anthropic. Multi-provider routing is G11.5.",
        )
    provider = AnthropicProvider(anthropic_client=AsyncAnthropic(api_key=api_key))
    # ``agent_default_model`` is the pydantic-ai spec form
    # (``anthropic:claude-...``); AnthropicModel's ``model_name`` reaches the
    # Messages API verbatim and 404s on the ``anthropic:`` prefix, so pass
    # only the bare model id. A deploy-supplied bare id falls through unchanged.
    _, model_name = _split_model_id(settings.agent_default_model)
    return AnthropicModel(
        model_name,
        provider=provider,
        settings=AnthropicModelSettings(max_tokens=settings.agent_max_output_tokens),
    )


def _register_default_meta_tools(agent: Agent[Operator, Any]) -> None:
    """Wire the T1 default two-meta-tool surface onto *agent*.

    Adapts the existing ``(operator, arguments) -> dict`` handler shape
    onto the framework's ``RunContext``-first tool signature: the operator
    comes from ``ctx.deps`` (so RBAC + audit see the right principal), and
    the tool's typed parameters are repacked into the ``arguments`` dict the
    handler expects. The handler docstrings double as the model-facing tool
    descriptions, so the agent picks tools from the same prose operators
    read.

    This is the fallback path used when an :class:`AgentDefinition` carries
    no ``toolset`` spec (``toolset is None``): exactly the two meta-tools T1
    hand-wired (discovery + execution), enough to run a definition that never
    asked for a specific surface. A definition *with* a toolset routes
    through :func:`~meho_backplane.agent.toolset.resolve_agent_tools`
    instead, which enforces the spec ∩ identity-permissions intersection.
    """

    @agent.tool
    async def call_operation_tool(
        ctx: RunContext[Operator],
        connector_id: str,
        op_id: str,
        params: dict[str, Any] | None = None,
        target: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Invoke a MEHO operation through the governed dispatch path.

        Use this to *execute* an operation once you know its
        ``connector_id`` and ``op_id``. ``params`` carries the operation's
        arguments; ``target`` is an optional ``{"name": "<slug>"}`` for
        operations that act on a specific managed target.
        """
        call_arguments: dict[str, Any] = {
            "connector_id": connector_id,
            "op_id": op_id,
            "params": params or {},
            "target": target,
        }
        result = await call_operation(ctx.deps, call_arguments)
        if result.get("status") == "awaiting_approval":
            # G11.1-T9 (#1117) — bridge ``requires_approval`` ops back into
            # the loop: subscribe to the broadcast feed for an
            # ``approval.{approved,rejected}`` event and either re-dispatch
            # with ``_approved=True`` on approval or surface the
            # rejection / timeout to the model. Same shape the toolset-
            # resolved path applies (see :func:`_make_meta_tool` in
            # :mod:`meho_backplane.agent.toolset`); duplicated here because
            # this code path is the T1 default surface used by definitions
            # that didn't declare a toolset.
            settings = get_settings()
            return await resume_or_surface_awaiting_approval(
                operator=ctx.deps,
                call_arguments=call_arguments,
                awaiting_envelope=result,
                timeout_seconds=settings.agent_approval_wait_timeout_seconds,
            )
        return result

    @agent.tool
    async def list_operation_groups_tool(
        ctx: RunContext[Operator],
        connector_id: str,
    ) -> dict[str, Any]:
        """List a connector's operation groups to scope an operation search.

        Use this first to discover which group of operations is relevant
        before searching for a specific operation to call.
        """
        with connector_errors_reach_model():
            # No paging input here, so no operation lines either (#4713).
            return await list_operation_groups(
                ctx.deps, {"connector_id": connector_id}, list_operations=False
            )


def _coerce_output(value: Any) -> Any:
    """Reduce a loop output / tool content to a JSON-serialisable value.

    The SSE transport (:mod:`meho_backplane.api.v1.agent_runs`) and the
    durable run record (:mod:`meho_backplane.operations.agent_run`) both
    need a JSON value. A Pydantic ``BaseModel`` (the structured-output
    case) is dumped to a dict; everything else passes through, with a
    ``str`` fallback so an exotic object never crashes the serializer.
    """
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, dict | list | str | int | float | bool) or value is None:
        return value
    return str(value)


def _tool_returns(message_history: Any) -> list[dict[str, Any]]:
    """Collect every tool-return part in *message_history*, in order.

    Returns a list of ``{"tool_name", "content"}`` dicts — the
    :attr:`AgentRunEventKind.TOOL_RESULT` payload shape. The history is
    append-only across the loop's turns, so the list length is a stable
    cursor a streaming caller advances past as it emits each return.
    """
    returns: list[dict[str, Any]] = []
    for message in message_history:
        for part in message.parts:
            if getattr(part, "part_kind", "") == "tool-return":
                returns.append(
                    {"tool_name": part.tool_name, "content": _coerce_output(part.content)}
                )
    return returns


class _StreamClosedError(Exception):
    """The reader closed the event stream of a run before the run ended.

    Raised and handled inside :meth:`PydanticAgentRun.stream_events` only.
    The framework's run cannot end on ``GeneratorExit``, because its exit
    waits for a task. So the generator leaves the run with this error.
    """


def _final_event(result: Any, finished_usages: list[TokenUsage]) -> AgentRunEvent:
    """The ``final`` event of a streamed run: its output and its usage.

    The stream gives it after the framework's run has ended, so a reader
    that stops at this event closes a generator with no open run.
    """
    return AgentRunEvent(
        kind=AgentRunEventKind.FINAL,
        data={"output": _coerce_output(result.output)},
        usage=TokenUsage.from_run_usage(result.usage),
        request_usages=tuple(finished_usages),
    )


def _node_events(
    node: Any,
    run: Any,
    emitted_tool_returns: int,
) -> tuple[list[AgentRunEvent], int]:
    """Map one framework node to its :class:`AgentRunEvent` list + new cursor.

    Split out of :meth:`PydanticAgentRun.stream_events` so the generator's
    body stays small. A call-tools node emits a ``tool_call`` per tool-call
    part on the response. A model-request node emits a ``tool_result`` per
    tool return it carries, then one ``turn``. The loop yields that node
    after the tools ran and before the request goes to the model, so a
    result is sent also when that request then fails. A tool return is in
    the run's message history only after its request ran, so
    *emitted_tool_returns* counts the returns sent so far over the history
    plus the pending request (both only grow). Returns the events to yield
    and the updated cursor.
    """
    if Agent.is_model_request_node(node):
        history = run.ctx.state.message_history
        pending = [] if any(m is node.request for m in history) else [node.request]
        returns = _tool_returns([*history, *pending])
        events = [
            AgentRunEvent(kind=AgentRunEventKind.TOOL_RESULT, data=ret)
            for ret in returns[emitted_tool_returns:]
        ]
        events.append(AgentRunEvent(kind=AgentRunEventKind.TURN, data={}))
        return events, len(returns)
    if not Agent.is_call_tools_node(node):
        return [], emitted_tool_returns

    events = [
        AgentRunEvent(
            kind=AgentRunEventKind.TOOL_CALL,
            data={"tool_name": part.tool_name, "args": part.args},
        )
        for part in node.model_response.parts
        if part.part_kind == "tool-call"
    ]
    # Catch any return that reached the history without a request node.
    new_returns = _tool_returns(run.ctx.state.message_history)
    for ret in new_returns[emitted_tool_returns:]:
        events.append(AgentRunEvent(kind=AgentRunEventKind.TOOL_RESULT, data=ret))
    return events, max(emitted_tool_returns, len(new_returns))


async def _send_node_events(
    on_event: EventSink | None, node: Any, run: Any, emitted_tool_returns: int
) -> int:
    """Send the events of one node to *on_event*; return the new tool-return cursor."""
    if on_event is None:
        return emitted_tool_returns
    events, emitted_tool_returns = _node_events(node, run, emitted_tool_returns)
    for event in events:
        await on_event(event)
    return emitted_tool_returns


@dataclass
class PydanticAgentRun:
    """The Pydantic AI-backed :class:`AgentRun` implementation.

    Holds an injected :class:`ModelFactory` (defaulting to
    :func:`default_model_factory`). Each :meth:`start` builds a fresh
    framework :class:`~pydantic_ai.Agent` from the
    :class:`AgentDefinition`, wires the meta-tools, and launches the bounded
    loop as an :class:`asyncio.Task`. State lives on the returned
    :class:`AgentRunHandle`; the implementation itself is stateless beyond
    the factory, so a single instance is safe to share across runs.

    G11.5-T1 added an optional :attr:`model_resolver`. When set, a definition
    that names an :class:`~meho_backplane.agent.models.AgentTier` routes
    through the resolver instead of :attr:`model_factory` — the per-tenant
    backend (Anthropic / Bedrock / on-prem vLLM / VCF PAIF) is picked from
    the tenant's policy. A definition with ``tier is None`` (or a runtime
    built without a resolver, e.g. tests) keeps the legacy zero-arg
    factory path.
    """

    model_factory: ModelFactory = field(default=default_model_factory)
    #: Optional per-tenant tier→Model resolver (G11.5-T1). When set, a
    #: :class:`AgentDefinition` that names a :class:`AgentTier` builds its
    #: :class:`~pydantic_ai.models.Model` via the resolver
    #: (``resolver.resolve(operator, definition.tier)``) — honouring the
    #: tenant's policy + egress constraint + per-backend capability flags.
    #: ``None`` (the default) means the legacy single-tenant
    #: :attr:`model_factory` path is taken for every run, regardless of
    #: ``definition.tier`` — useful for tests and for deploys that haven't
    #: configured multi-provider routing yet. See
    #: :mod:`meho_backplane.agent.models` for the resolver shape.
    model_resolver: ModelResolver | None = None
    #: Optional child-agent resolver. When set, a built agent
    #: whose toolset spec names ``invoke_agent`` also carries that tool, so a
    #: running agent can invoke another definition in its tenant as a depth-capped,
    #: budget-aware, audited child run. ``None`` (the default) means
    #: composition is off -- the T1/T3 surface is unchanged. Injected at the
    #: edge by the T4 invocation surface, which owns the
    #: :class:`~meho_backplane.agent.invoke.ChildAgentResolver` (the
    #: tenant-scoped definition lookup).
    child_agent_resolver: ChildAgentResolver | None = None
    #: Optional persistence of the child ``agent_run`` lineage row (G11.1-T5 /
    #: T6 #813). Passed straight to
    #: :func:`~meho_backplane.agent.invoke.make_invoke_agent_tool`. ``None``
    #: keeps the in-process bounds without writing the lineage row.
    child_run_recorder: ChildRunRecorder | None = None
    #: Optional finalizer that closes a recorded child ``agent_run`` row to its
    #: terminal state (G11.1-T8 #1087). Passed straight to
    #: :func:`~meho_backplane.agent.invoke.make_invoke_agent_tool`. ``None``
    #: leaves recorded child rows un-finalized (only meaningful alongside
    #: :attr:`child_run_recorder`).
    child_run_finalizer: ChildRunFinalizer | None = None

    def _build_agent(
        self,
        definition: AgentDefinition,
        operator: Operator,
        run_id: UUID | None = None,
        receipts: list[HostedContextReceipt] | None = None,
        model: Model | None = None,
    ) -> Agent[Operator, Any]:
        """Construct the framework agent for *definition* under *operator*.

        When *definition* carries a ``toolset`` spec, the tools registered
        are the intersection of (spec) ∩ (operator's permissions), resolved
        by :func:`~meho_backplane.agent.toolset.resolve_agent_tools` and
        passed to the framework via the ``tools=`` constructor argument. A
        definition with no toolset (``toolset is None``) falls back to the T1
        default two-meta-tool surface.

        A configured definition (#3759) also gets the hosted context from
        :func:`~meho_backplane.agent.hosted_context.assemble_hosted_context`
        as a second system prompt part. ``definition.system_prompt`` stays
        the first part, unchanged. The legacy ``None`` path gets no hosted
        context. Each time the hosted context is built, its delivery
        receipt (#3763) is logged and appended to *receipts* when given.
        The log line names the run: the durable ``agent_run`` id bound in
        :data:`~meho_backplane.agent.invoke.current_agent_run_id_var` when
        there is one (a recorded child run has its own), else *run_id*,
        the runtime's handle for this run. Two runs of the same definition
        therefore log distinguishable receipts even with usage collection
        off, when the receipt itself has no correlation id.

        When this runtime carries a :attr:`child_agent_resolver` (G11.1-T5)
        and the definition's toolset spec names ``invoke_agent``
        (:func:`~meho_backplane.agent.toolset.toolset_admits_invoke_agent`),
        the ``invoke_agent`` composition tool is appended, so a running agent
        can invoke another definition. The child loop runs through
        :meth:`run_child` with the parent's shared usage budget, and with the
        child's toolset spec limited to the parent's
        (:func:`~meho_backplane.agent.toolset.narrow_child_toolset`).

        Model selection (G11.5-T1): when both :attr:`model_resolver` is wired
        *and* ``definition.tier`` is set, the model comes from the resolver
        — picked from the tenant's policy + egress constraint + capability
        flags. Otherwise the legacy :attr:`model_factory` is called (the
        zero-arg path tests rely on and the pre-G11.5 default). A *model*
        the caller already chose (:meth:`choose_model`) is used as is.
        """
        if model is None:
            model = self._resolve_model(definition, operator)
        invoke_tool = self._maybe_build_invoke_tool(definition)
        if definition.toolset is not None:
            resolution = resolve_agent_toolset(definition.toolset, operator)
            tools = resolution.tools
            if invoke_tool is not None:
                tools = [*tools, invoke_tool]
            agent: Agent[Operator, Any] = Agent(
                model,
                deps_type=Operator,
                system_prompt=definition.system_prompt,
                output_type=definition.output_type if definition.output_type is not None else str,
                tools=tools,
                capabilities=[ToolCallAudit(), PrincipalBlockGate()],
            )
            versions = capability_versions(tools)
            omissions = _capability_omissions(resolution)

            # #3759: a second system prompt part, after the definition's own
            # prompt. Built at run start under the run's operator.
            async def _hosted_context(ctx: RunContext[Operator]) -> str:
                context = await assemble_hosted_context(
                    ctx.deps,
                    versions,
                    capability_omissions=omissions,
                )
                logged_run_id = current_agent_run_id_var.get() or run_id
                _log.info(
                    "agent_hosted_context_delivered",
                    run_id=str(logged_run_id) if logged_run_id is not None else None,
                    agent=definition.name,
                    operator_sub=ctx.deps.sub,
                    tenant_id=str(ctx.deps.tenant_id),
                    receipt=context.receipt.model_dump(mode="json"),
                )
                if receipts is not None:
                    receipts.append(context.receipt)
                return context.text

            agent.system_prompt(_hosted_context)
            return agent
        agent = Agent(
            model,
            deps_type=Operator,
            system_prompt=definition.system_prompt,
            output_type=definition.output_type if definition.output_type is not None else str,
            tools=[],
            capabilities=[ToolCallAudit(), PrincipalBlockGate()],
        )
        _register_default_meta_tools(agent)
        return agent

    def choose_model(self, definition: AgentDefinition, operator: Operator) -> ModelChoice:
        """Build the model for one run and name it for the run's records (#5850).

        A model from :attr:`model_resolver` names itself: the provider is
        ``Model.system`` and the name is ``Model.model_name``, the name
        sent to the endpoint. The legacy :attr:`model_factory` path keeps
        the names of ``AGENT_DEFAULT_MODEL``, the model
        :func:`default_model_factory` builds.

        Raises:
            AgentRunError: no model can be built for this run.
        """
        model = self._resolve_model(definition, operator)
        if self.model_resolver is not None and definition.tier is not None:
            return ModelChoice(model=model, provider=model.system, name=model.model_name)
        from .invocation import _split_model_id

        provider, name = _split_model_id(get_settings().agent_default_model)
        return ModelChoice(model=model, provider=provider, name=name)

    def _resolve_model(
        self,
        definition: AgentDefinition,
        operator: Operator,
    ) -> Model:
        """Pick the :class:`~pydantic_ai.models.Model` for one run.

        Resolution order (G11.5-T1):

        1. If :attr:`model_resolver` is set and ``definition.tier`` is set,
           call ``resolver.resolve(operator, definition.tier)`` — the
           per-tenant, capability-checked, egress-aware path. Any
           :class:`~meho_backplane.agent.models.ResolverError` (a missing
           backend, a no-egress violation, a capability mismatch) is
           wrapped in :class:`AgentRunError` so callers catch one
           exception type regardless of which mismatch fired.
        2. Otherwise the legacy zero-arg :attr:`model_factory` — the path
           every existing test relies on and the recovery shape for
           single-tenant deploys that haven't yet onboarded a resolver.
        """
        if self.model_resolver is not None and definition.tier is not None:
            try:
                return self.model_resolver.resolve(operator, definition.tier)
            except ResolverError as exc:
                raise AgentRunError(
                    f"could not resolve a model for tier "
                    f"'{definition.tier.value}' under tenant "
                    f"'{operator.tenant_id}': {exc}",
                ) from exc
        return self.model_factory()

    def _maybe_build_invoke_tool(self, parent: AgentDefinition) -> Tool[Operator] | None:
        """Build the ``invoke_agent`` tool for *parent*, or ``None``.

        The tool is built when a :attr:`child_agent_resolver` is injected and
        *parent*'s toolset spec names ``invoke_agent``. Its
        :class:`~meho_backplane.agent.invoke.ChildRunner` gives each child the
        toolset spec both specs allow, then calls :meth:`run_child`, so the
        child loop shares the parent's usage budget and the framework stays
        confined here. The child's own ``invoke_agent`` tool is built from the
        limited spec, so a grandchild is limited by it in turn.
        """
        if self.child_agent_resolver is None or not toolset_admits_invoke_agent(parent.toolset):
            return None
        parent_toolset = parent.toolset

        async def _run_limited_child(
            *,
            definition: AgentDefinition,
            operator: Operator,
            inputs: str,
            usage: RunUsage,
        ) -> ChildRunResult:
            limited = definition.model_copy(
                update={"toolset": narrow_child_toolset(parent_toolset, definition.toolset)},
            )
            return await self.run_child(
                definition=limited, operator=operator, inputs=inputs, usage=usage
            )

        return make_invoke_agent_tool(
            resolver=self.child_agent_resolver,
            child_runner=_run_limited_child,
            recorder=self.child_run_recorder,
            finalizer=self.child_run_finalizer,
        )

    async def _run_loop(
        self,
        agent: Agent[Operator, Any],
        definition: AgentDefinition,
        operator: Operator,
        inputs: str,
        run_id: UUID,
        receipts: list[HostedContextReceipt] | None = None,
        request_usages: list[TokenUsage] | None = None,
        on_event: EventSink | None = None,
    ) -> AgentRunResult:
        """Drive one bounded loop and return its result.

        *on_event* gets each node's events and then the ``final`` event.

        The coroutine's return value / raised exception *is* the run's
        terminal state — the :class:`asyncio.Task` wrapping it is the single
        source of truth read by :meth:`poll` / :meth:`result`. A tripped
        turn budget surfaces as :class:`AgentRunError` so the seam's failure
        type is uniform regardless of which framework exception fired.
        """
        limits = UsageLimits(request_limit=definition.request_limit)
        if request_usages is None:
            request_usages = []
        child_usages: list[TokenUsage] = []
        token = _run_request_usages_var.set(child_usages)
        try:
            async with agent.iter(inputs, deps=operator, usage_limits=limits) as run:
                emitted = 0
                try:
                    async for node in run:
                        request_usages[:] = _usages_so_far(run, child_usages)
                        emitted = await _send_node_events(on_event, node, run, emitted)
                finally:
                    # Also when the loop fails or is cancelled: the requests
                    # it finished spent tokens.
                    request_usages[:] = _usages_so_far(run, child_usages)
                run_result = run.result
        except UsageLimitExceeded as exc:
            _log.warning(
                "agent_run_budget_exhausted",
                run_id=str(run_id),
                agent=definition.name,
                request_limit=definition.request_limit,
                operator_sub=operator.sub,
            )
            raise AgentRunError(f"turn budget exhausted: {exc}") from exc
        except AgentRunError:
            raise
        except Exception as exc:
            _log.warning("agent_run_failed", run_id=str(run_id), error=str(exc))
            raise AgentRunError(f"agent run {run_id} failed: {exc}") from exc
        finally:
            _run_request_usages_var.reset(token)
        if run_result is None:  # pragma: no cover - iter always sets a result
            raise AgentRunError(f"agent run {run_id} produced no result")
        if on_event is not None:
            final = {"output": _coerce_output(run_result.output)}
            await on_event(AgentRunEvent(kind=AgentRunEventKind.FINAL, data=final))
        usage = run_result.usage
        totals = TokenUsage.from_run_usage(usage)
        result = AgentRunResult(
            output=run_result.output,
            request_count=usage.requests,
            tool_call_count=usage.tool_calls,
            input_tokens=totals.input_tokens,
            output_tokens=totals.output_tokens,
            cache_read_tokens=totals.cache_read_tokens,
            cache_write_tokens=totals.cache_write_tokens,
            context_receipt=receipts[0] if receipts else None,
            request_usages=tuple(request_usages),
        )
        _log.info(
            "agent_run_succeeded",
            run_id=str(run_id),
            agent=definition.name,
            request_count=result.request_count,
            tool_call_count=result.tool_call_count,
            input_tokens=result.input_tokens,
            output_tokens=result.output_tokens,
            operator_sub=operator.sub,
        )
        return result

    async def run_child(
        self,
        *,
        definition: AgentDefinition,
        operator: Operator,
        inputs: str,
        usage: RunUsage,
    ) -> ChildRunResult:
        """Drive one child loop budget-aware, sharing the parent's usage.

        The :class:`~meho_backplane.agent.invoke.ChildRunner` the
        ``invoke_agent`` tool (G11.1-T5 #812) calls. Builds the child agent
        from *definition* under the parent's *operator* (so the child's tools
        are resolved + RBAC-filtered exactly like a top-level run), then drives
        the loop with ``usage=usage`` -- the parent's
        :class:`~pydantic_ai.usage.RunUsage` accumulator -- so the child's turns
        count against the parent's running total. The shared
        ``UsageLimits(request_limit=...)`` (the child's own
        :attr:`AgentDefinition.request_limit`) is enforced against that shared
        total, so a cascade that would exceed the budget trips
        :class:`~pydantic_ai.exceptions.UsageLimitExceeded` -- surfaced here as
        :class:`AgentRunError`, the seam's uniform failure type.

        Unlike :meth:`start`, this awaits the child loop inline (it runs inside
        the parent loop's ``invoke_agent`` tool call, on the parent's event
        loop) and returns the child's output directly rather than a handle: the
        parent tool needs the child's answer to continue, and the child's
        lifecycle is bounded by the parent tool call. The result also carries
        the child's own token counts (#5853), summed over the child's own model
        responses, so the child's run row can store them.

        The child's receipt log line (#3763) names the run id the
        ``invoke_agent`` tool bound before calling here: the child's own
        recorded ``agent_run`` id, or the parent's when no recorder is wired.
        """
        child = self._build_agent(definition, operator)
        limits = UsageLimits(request_limit=definition.request_limit)
        parent_request_usages = _run_request_usages_var.get()
        child_usages: list[TokenUsage] = []
        try:
            async with child.iter(
                inputs, deps=operator, usage=usage, usage_limits=limits
            ) as child_run:
                try:
                    async for _node in child_run:
                        pass
                finally:
                    # Also when the child fails: the requests it completed
                    # before that spent tokens, and those tokens are in the
                    # parent's shared total, so the parent's cost must
                    # include them.
                    child_usages = _request_usages(child_run.new_messages())
                    if parent_request_usages is not None:
                        parent_request_usages.extend(child_usages)
        except UsageLimitExceeded as exc:
            _log.warning(
                "agent_child_run_budget_exhausted",
                agent=definition.name,
                request_limit=definition.request_limit,
                shared_requests=usage.requests,
                operator_sub=operator.sub,
            )
            raise AgentRunError(f"turn budget exhausted: {exc}") from exc
        run_result = child_run.result
        if run_result is None:
            raise AgentRunError(f"child agent {definition.name!r} ended without a result")
        return ChildRunResult(output=run_result.output, usage=_sum_usages(child_usages))

    def start(
        self,
        definition: AgentDefinition,
        operator: Operator,
        inputs: str,
        *,
        run_id: UUID | None = None,
        model: Model | None = None,
        on_event: EventSink | None = None,
    ) -> AgentRunHandle:
        """Begin a bounded run; return immediately with a live handle.

        *model* is the model from :meth:`choose_model`; ``None`` builds it
        here. *on_event* gets the run's events, as :meth:`stream_events`
        yields them, except an ``error`` event: the caller knows the error
        from :meth:`result`. *run_id* is the caller's run id (the durable ``agent_run`` row id).
        The handle, the logs, and a failure message all use it, so they match
        what ``meho agent run`` and ``run-status`` show (#4232). ``None``
        makes a fresh id for callers with no durable row.

        The loop runs as an :class:`asyncio.Task` on the current event
        loop, so :meth:`start` is non-blocking — callers either
        :meth:`poll` for status, await :meth:`result`, or consume
        :meth:`stream`. A :class:`RuntimeError` from
        :func:`asyncio.get_running_loop` (no running loop) surfaces as
        :class:`AgentRunError`: the seam is async-only by design (the T4
        sync surface bridges via ``asyncio.run`` at the edge).
        """
        try:
            asyncio.get_running_loop()
        except RuntimeError as exc:
            raise AgentRunError(
                "AgentRun.start requires a running event loop; "
                "the sync invocation surface (T4) bridges at the edge",
            ) from exc
        receipts: list[HostedContextReceipt] = []
        if run_id is None:
            run_id = uuid4()
        agent = self._build_agent(definition, operator, run_id, receipts, model)
        request_usages: list[TokenUsage] = []
        task = asyncio.create_task(
            self._run_loop(
                agent, definition, operator, inputs, run_id, receipts, request_usages, on_event
            ),
            name=f"agent-run-{run_id}",
        )
        _log.info(
            "agent_run_started",
            run_id=str(run_id),
            agent=definition.name,
            request_limit=definition.request_limit,
            structured_output=definition.output_type is not None,
            operator_sub=operator.sub,
        )
        return AgentRunHandle(run_id=run_id, _task=task, request_usages=request_usages)

    def poll(self, handle: AgentRunHandle) -> AgentRunStatus:
        """Return the run's current lifecycle state without blocking.

        Derived from the backing task: still pending → ``RUNNING``;
        finished cleanly → ``SUCCEEDED``; finished with an exception (or
        cancelled) → ``FAILED``. The task is the single source of truth, so
        there is no status field to drift out of sync with it.
        """
        if not handle._task.done():
            return AgentRunStatus.RUNNING
        if handle._task.cancelled() or handle._task.exception() is not None:
            return AgentRunStatus.FAILED
        return AgentRunStatus.SUCCEEDED

    async def result(self, handle: AgentRunHandle) -> AgentRunResult:
        """Block until the run finishes; return its terminal result.

        Raises :class:`AgentRunError` if the loop failed (turn budget
        exhausted, a tool raised, or the model errored). The
        already-:class:`AgentRunError` case from :meth:`_run_loop` (the
        budget path) propagates unchanged; any other exception is wrapped so
        callers only ever catch :class:`AgentRunError`.
        """
        try:
            return await handle._task
        except AgentRunError:
            raise
        except Exception as exc:
            _log.warning(
                "agent_run_failed",
                run_id=str(handle.run_id),
                error=str(exc),
            )
            raise AgentRunError(f"agent run {handle.run_id} failed: {exc}") from exc

    async def stream(self, handle: AgentRunHandle) -> AsyncIterator[str]:
        """Yield the loop's terminal textual output.

        T1 ships a minimal stream — it awaits the run and yields the final
        answer as a single chunk — so the seam's four-method surface is
        complete and the T4 SSE surface has a contract to build against.
        The richer turn / tool-call / final stream is :meth:`stream_events`
        (T4 #811). Yielding only on success keeps the failure path on
        :meth:`result`'s :class:`AgentRunError`.
        """
        result = await self.result(handle)
        yield str(result.output)

    async def stream_events(
        self,
        definition: AgentDefinition,
        operator: Operator,
        inputs: str,
        run_id: UUID,
        usage_sink: list[TokenUsage] | None = None,
        *,
        model: Model | None = None,
    ) -> AsyncIterator[AgentRunEvent]:
        """Drive the loop inline and yield structured progress events.

        *model* is the model from :meth:`choose_model`; ``None`` builds it
        here.

        Uses the framework's node graph (:meth:`~pydantic_ai.Agent.iter`)
        to surface the loop's progress — one :class:`AgentRunEvent` per
        turn, tool call, tool result, and the final output — without
        leaking framework types across the seam. The loop runs inline in
        the calling coroutine (the SSE response task), so the consumer
        pulls events at its own pace and a client disconnect cancels the
        underlying loop through the iterator's cleanup.

        A tripped turn budget surfaces as a :attr:`AgentRunEventKind.ERROR`
        event (then the generator ends) rather than a raised exception, so
        an SSE consumer always sees a terminal frame regardless of how the
        loop ended. Same envelope covers a resolver failure (no backend
        registered, no-egress tenant routed to SaaS, capability mismatch)
        from :meth:`_build_agent`: it surfaces as a terminal ``ERROR`` event
        rather than an exception escaping the generator, so the SSE consumer
        always sees a terminal frame regardless of how the agent
        construction or the loop went wrong. Tool returns are read from
        the run's message history after the call-tools node completes —
        the plain (non-streaming) node-graph path the deterministic test
        model supports.

        The ``FINAL`` event carries the run's usage, the same totals and
        per-request usages :meth:`_run_loop` returns, so the invoker charges a
        streamed run like a run that is not streamed. *usage_sink* is kept
        current after every node, so a run that ends by an error or a closed
        stream is charged for the requests it finished.

        A reader that stops early closes the generator (``aclose``): the
        framework's run ends inside that close, in the reader's task.
        """
        emitted_tool_returns = 0
        request_usages: list[TokenUsage] = []
        sink = usage_sink if usage_sink is not None else []
        usages_token = _run_request_usages_var.set(request_usages)
        try:
            agent = self._build_agent(definition, operator, run_id, model=model)
            limits = UsageLimits(request_limit=definition.request_limit)
            async with agent.iter(inputs, deps=operator, usage_limits=limits) as run:
                try:
                    async for node in run:
                        sink[:] = _usages_so_far(run, request_usages)
                        events, emitted_tool_returns = _node_events(node, run, emitted_tool_returns)
                        for event in events:
                            try:
                                yield event
                            except GeneratorExit:
                                raise _StreamClosedError from None
                finally:
                    sink[:] = _usages_so_far(run, request_usages)
                result = run.result
                if result is None:  # pragma: no cover - iter always sets a result
                    raise AgentRunError(f"agent run {run_id} produced no result")
                final = _final_event(result, sink)
            yield final
        except _StreamClosedError:
            return
        except UsageLimitExceeded as exc:
            _log.warning(
                "agent_run_stream_budget_exhausted",
                run_id=str(run_id),
                agent=definition.name,
                request_limit=definition.request_limit,
                operator_sub=operator.sub,
            )
            yield AgentRunEvent(
                kind=AgentRunEventKind.ERROR,
                data={"error": f"turn budget exhausted: {exc}"},
            )
        except Exception as exc:
            _log.warning(
                "agent_run_stream_failed",
                run_id=str(run_id),
                agent=definition.name,
                error=str(exc),
                operator_sub=operator.sub,
            )
            yield AgentRunEvent(
                kind=AgentRunEventKind.ERROR,
                data={"error": str(exc)},
            )
        finally:
            # A generator closed by the event loop's finalizer runs this in
            # another context, where the token does not apply.
            with contextlib.suppress(ValueError):
                _run_request_usages_var.reset(usages_token)
