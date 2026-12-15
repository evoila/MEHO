# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The policy rule that MEHO writes on an audit row and an approval request.

A :class:`RuleStamp` names the rule that matched a call and the version of
the policy file. The policy gate keeps it (:func:`keep_rule`); the
dispatcher takes it right after the gate (:func:`take_rule`) and binds it
to :data:`meho_backplane.operations._audit.policy_rule_var`. The audit
writers and the approval queue read it from there. The gate also runs
for previews and checks that write no row; their rule is dropped at the
start of the next gate (:func:`forget_rule`). A preview keeps the rule of its
own gate for the audit row of its request (:func:`keep_preview_rule`); the
writers of that row take it (:func:`preview_rule_columns`).

The policy gate's decision (``operations/decide_call.py``) makes the stamp:
the rule of the policy model that decided (``model:<rule>``), with
``decided`` true. The dispatcher writes the deciding rule on every audit
row (:func:`row_rule`), with no switch.
"""

from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass, replace

from meho_backplane.db.models import PermissionVerdict

__all__ = [
    "RuleStamp",
    "deciding_rule",
    "final_rule",
    "forget_rule",
    "keep_preview_rule",
    "keep_rule",
    "preview_rule_columns",
    "preview_rule_level",
    "refused_rule",
    "row_rule",
    "take_rule",
]

#: The gate's verdict in the words of the evaluator (``policy.evaluate.Verdict``).
_EVALUATOR_VERDICT: dict[PermissionVerdict, str] = {
    PermissionVerdict.AUTO_EXECUTE: "run",
    PermissionVerdict.NEEDS_APPROVAL: "wait",
    PermissionVerdict.DENY: "deny",
}


@dataclass(frozen=True)
class RuleStamp:
    """The rule that matched a call, as written on the audit row and the approval request.

    ``verdict`` is the evaluator's answer (``run``, ``wait`` or ``deny``)
    on a stamp the shadow kept. ``shadow`` is set only on a ``gate`` stamp:
    the evaluator's rule when its answer was another one. ``level`` is the
    level in force the policy gate decided with, for the approval card
    (``None`` when the card keeps the level of the operation's row). It is
    not part of the label or of :meth:`as_json`.
    """

    source: str
    rule_id: str
    text: str
    policy_version: int | None = None
    decided: bool = False
    verdict: str | None = None
    shadow: RuleStamp | None = None
    level: str | None = None

    def label(self) -> str:
        """The text for ``audit_log.policy_rule``, for example ``default:person.safe (shadow)``."""
        label = f"{self.source}:{self.rule_id}"
        return label if self.decided else f"{label} (shadow)"

    def as_json(self) -> dict[str, object]:
        """The value for ``approval_request.policy_rule``."""
        return {
            "source": self.source,
            "rule_id": self.rule_id,
            "text": self.text,
            "decided": self.decided,
        }


def deciding_rule(kept: RuleStamp | None, verdict: str) -> RuleStamp:
    """The rule for the audit row of a call whose answer is *verdict*.

    *verdict* is ``run``, ``wait`` or ``deny``. When the evaluator's stamp
    *kept* has the same answer, it is the deciding rule. Otherwise, and
    when the shadow kept no stamp (it failed), the gate decided:
    ``gate:<verdict>``, with *kept* as its ``shadow``.
    """
    if kept is not None and kept.verdict == verdict:
        return replace(kept, decided=True)
    return RuleStamp(
        source="gate",
        rule_id=verdict,
        text=f"the policy gate answered {verdict}",
        decided=True,
        shadow=kept,
    )


def row_rule(kept: RuleStamp | None, verdict: PermissionVerdict) -> RuleStamp:
    """The rule for the audit row of a call that the gate answered with *verdict*.

    *kept* is the stamp the gate kept for the call (:func:`take_rule`).
    :func:`deciding_rule` names the rule that decided. A verdict that is
    none of the known three counts as ``deny``: the dispatcher refuses such
    a call.
    """
    known = isinstance(verdict, PermissionVerdict)
    return deciding_rule(kept, _EVALUATOR_VERDICT.get(verdict, "deny") if known else "deny")


def final_rule(
    kept: RuleStamp | None, verdict: PermissionVerdict, step: RuleStamp | None
) -> RuleStamp | None:
    """The rule of the final answer *verdict* of a preview.

    *kept* is the rule of the operation's own gate. *step* is the rule of
    the step check that ran after it, or ``None``. When the gate's rule has
    the answer *verdict*, it is the rule. When a step changed the answer,
    the step's rule is the rule. Else the row names ``gate:<verdict>``, as
    the row of the call does (:func:`row_rule`). ``None`` with no rule at all.
    """
    if kept is None and step is None:
        return None
    answer = _EVALUATOR_VERDICT.get(verdict, "deny")
    if kept is not None and kept.verdict == answer:
        return kept
    if step is not None and step.verdict == answer:
        return step
    return row_rule(kept, verdict)


def refused_rule(stamp: RuleStamp | None) -> RuleStamp | None:
    """The rule for the row of a refused call whose gate said ``run``.

    A check after the gate (for example the announce rule) can refuse a
    call that the gate let run. The row then
    names ``gate:deny``, and the evaluator's rule goes to ``shadow``, so
    the row of a refused call never names a rule that allows. Every other
    stamp stays as it is: a rule that did not decide,
    and a rule that decided another answer.
    """
    if stamp is None or not stamp.decided:
        return stamp
    if stamp.source == "gate" and stamp.rule_id == "run":
        evaluator = stamp.shadow
    elif stamp.source != "gate" and stamp.verdict == "run":
        evaluator = replace(stamp, decided=False)
    else:
        return stamp
    return RuleStamp(
        source="gate",
        rule_id="deny",
        text="a check after the policy gate refused the call",
        decided=True,
        shadow=evaluator,
    )


#: The rule of the last policy gate in this context, until :func:`take_rule`.
_kept: ContextVar[RuleStamp | None] = ContextVar("policy_kept_rule", default=None)


def keep_rule(stamp: RuleStamp) -> None:
    """Keep *stamp* as the rule of the policy gate that runs now."""
    _kept.set(stamp)


def forget_rule() -> None:
    """Drop the kept rule, so a gate that keeps none leaves no old rule behind."""
    _kept.set(None)


def take_rule() -> RuleStamp | None:
    """The rule the last policy gate kept, then drop it.

    ``None`` when no gate decided since the last take.
    """
    stamp = _kept.get()
    _kept.set(None)
    return stamp


#: The rule of the preview of this request, until the audit row of the request is built.
_preview_rule: ContextVar[RuleStamp | None] = ContextVar("policy_preview_rule", default=None)


def keep_preview_rule(stamp: RuleStamp | None) -> None:
    """Keep *stamp* as the rule of the preview that this request asked for."""
    _preview_rule.set(stamp)


def preview_rule_level() -> str | None:
    """The level in force of the preview's decision, for an approval card; ``None`` with none.

    It is the level the policy gate decided with
    (:attr:`RuleStamp.level`), the one the dispatcher stamps on the card
    of the call. The rule stays kept.
    """
    stamp = _preview_rule.get()
    return stamp.level if stamp is not None else None


def preview_rule_columns() -> dict[str, object]:
    """``policy_rule`` and ``policy_version`` for the audit row of a preview request.

    Empty when the request asked for no preview. The rule is dropped after
    the read, so one row gets it.
    """
    stamp = _preview_rule.get()
    if stamp is None:
        return {}
    _preview_rule.set(None)
    return {"policy_rule": stamp.label(), "policy_version": stamp.policy_version}
