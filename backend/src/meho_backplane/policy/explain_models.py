# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The answer of ``POST /api/v1/policy/explain`` (:mod:`meho_backplane.policy.explain`)."""

from __future__ import annotations

from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr

__all__ = [
    "REASON_WITHOUT_PLACE",
    "Answer",
    "ExplainApprovers",
    "ExplainAsker",
    "ExplainClassification",
    "ExplainEntry",
    "ExplainOwnApproval",
    "ExplainStoredRequest",
    "ExplainToday",
    "PolicyExplainResponse",
]

Answer = Literal["run", "wait", "deny"]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class ExplainToday(_Frozen):
    """The answer of the policy gate: what MEHO does with the call now."""

    verdict: Answer
    policy_verdict: str = Field(description="auto-execute, needs-approval or deny.")
    reason: str | None = None


class ExplainApprovers(_Frozen):
    """The roles that may approve the request of the call, and the rule that says so.

    The list of the one approve rule and the role rules next to it, for a
    second person who approves with a click in the web console. The
    web console shows the same list for the same request.
    """

    roles: list[str] = Field(
        description="The roles that may approve, the lowest first: Operator, Admin, "
        "Platform Admin. Empty when no role may approve it, and when the answer "
        "depends on the values of the call; `reason` then says which."
    )
    rule: str | None = Field(
        default=None,
        description="The rule that sets the lowest role, such as "
        "approve:operator_up_to_dangerous, approve:admin_all, approve:stricter_level, "
        "approve:stricter_operation, approve:rights_change, approve:rights_of_a_login or "
        "approve:operation_role. Null when `roles` is empty for another reason than a rule.",
    )
    reason: str | None = Field(
        default=None,
        description="Why `roles` is empty: the refusal the approve gives every person, or "
        "that the answer depends on the values of the call. Null when a role may approve.",
    )


#: The reason of :meth:`ExplainOwnApproval.without_place` when no text without the place is set.
REASON_WITHOUT_PLACE = (
    "This is the answer of the approve step. Only a tenant admin or a platform admin "
    "sees its full reason."
)


class ExplainOwnApproval(_Frozen):
    """May the person who asked approve the request that the call makes?

    The answer of the approve step for that request, once for each way to
    approve: a click in the web console (``web``), and the command line or
    REST (``token``). Each reason is the text the approve step shows.

    For an agent login or a service login, ``web`` and ``token`` are
    ``false`` for every operation, with the text of the approve sign: only
    a person approves. For a person, ``web`` and ``token`` are ``null``
    when the approve step reads facts that only the call has (its values,
    or what MEHO reads from them or from the target). Then both reasons
    say so.
    """

    web: bool | None = Field(
        description="True when a click in the web console approves it. False for an agent "
        "or service login. Null for a person when it depends on the values of the call."
    )
    web_reason: str = Field(description="Why, in the words of the approve step.")
    token: bool | None = Field(
        description="True when an approve on the command line or REST does. False for an "
        "agent or service login. Null for a person when it depends on the values of the call."
    )
    token_reason: str = Field(description="Why, in the words of the approve step.")
    _web_reason_without_place: str | None = PrivateAttr(default=None)
    _token_reason_without_place: str | None = PrivateAttr(default=None)

    @classmethod
    def of(
        cls,
        *,
        web: bool | None,
        web_reason: tuple[str, str],
        token: bool | None,
        token_reason: tuple[str, str],
    ) -> ExplainOwnApproval:
        """The part; each reason is (text, the same text without the places of policy entries)."""
        part = cls(web=web, web_reason=web_reason[0], token=token, token_reason=token_reason[0])
        part._web_reason_without_place = web_reason[1]
        part._token_reason_without_place = token_reason[1]
        return part

    def without_place(self) -> ExplainOwnApproval:
        """The part for a caller who may not see the places of policy entries.

        A part built without :meth:`of` (for example read from JSON) has no
        text without the place; it then gets :data:`REASON_WITHOUT_PLACE`,
        never the text with the place.
        """
        return self.model_copy(
            update={
                "web_reason": self._web_reason_without_place or REASON_WITHOUT_PLACE,
                "token_reason": self._token_reason_without_place or REASON_WITHOUT_PLACE,
            }
        )


class ExplainEntry(_Frozen):
    """One classification entry that matches the operation."""

    path: str
    category: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    risk: str | None = None
    always_wait: bool | None = None


class ExplainClassification(_Frozen):
    """The values the call is checked with, and the classification entries that matched."""

    risk_level: str
    requires_approval: bool
    category: str | None = Field(
        default=None,
        description="Category, labels and entries are shown only to a tenant admin "
        "or a platform admin.",
    )
    labels: dict[str, str] = Field(default_factory=dict)
    entries: list[ExplainEntry] = Field(
        default_factory=list, description="Every matching entry, least specific first."
    )


class ExplainAsker(_Frozen):
    """Who the question is for."""

    me: bool
    kind: str
    role: str
    groups: list[str] = Field(default_factory=list)
    via: Literal["web", "token"]


class ExplainStoredRequest(_Frozen):
    """The rule stored on an approval request."""

    request_id: UUID
    op_id: str
    connector_id: str
    status: str
    risk_level: str | None = None
    policy_rule: dict[str, Any] | None = Field(
        default=None, description="{source, rule_id, text, decided}; null when none was stored."
    )
    policy_version: int | None = None
    approvers: ExplainApprovers


class PolicyExplainResponse(_Frozen):
    """The answer of ``POST /api/v1/policy/explain``.

    ``status`` is ``error`` when the operation or the target cannot be
    found; ``error`` and ``extras`` then say why, as in the preview.
    """

    status: Literal["ok", "error"]
    connector_id: str | None = None
    op_id: str | None = None
    target: str | None = None
    file: bool = Field(
        default=False, description="True when a policy file that is not imported was asked."
    )
    asker: ExplainAsker | None = None
    answer: Answer | None = Field(
        default=None, description="What MEHO does with the call now: run, wait or deny."
    )
    decided_by: Literal["today"] | None = None
    approvers: ExplainApprovers | None = Field(
        default=None, description="Who may approve; only when the answer is wait."
    )
    own_approval: ExplainOwnApproval | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description="Only when the answer is wait: whether "
        "the person who asked may approve their own request. Left out otherwise.",
    )
    today: ExplainToday | None = None
    classification: ExplainClassification | None = None
    request: ExplainStoredRequest | None = None
    not_checked: list[str] | None = Field(
        default=None,
        description="Each check after the policy gate that explain does not ask "
        "and that can still refuse the call, by a fixed name. Empty for deny. "
        "Null for a stored approval request and for an error.",
    )
    error: str | None = None
    extras: dict[str, Any] | None = None
