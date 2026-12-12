# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Can this caller run one operation now, with no wait? Answered with the call's own steps.

The target form route uses it for the test read of a connector class. It
does not keep a copy of the rule. It asks the same things a real call asks,
in the same order:

1. The call's target lookup
   (:func:`~meho_backplane.operations.meta_tools._resolve_target_or_error`),
   when a target name is given. Without one, the answer is for a call with
   no target.
2. The call's row lookup and target checks, as the preview runs them with
   no audit row
   (:func:`~meho_backplane.operations._request_preview._resolve_descriptor`):
   the row lookup (it knows the tenant's own on/off setting of a built-in
   operation, the tenant's own rows of a connector, and the final risk level
   and approval flag), then the check that the read needs a target, the
   connector list of a hosted agent, the fit of target and connector, the
   version range, and the catalog choice. No row means the call is refused.
3. The call's parameter check
   (:func:`~meho_backplane.operations.dispatcher._params_error`) on that
   row, with no input.
4. The call's policy gate
   (:func:`~meho_backplane.operations._request_preview.governance_and_gate`),
   asked with ``decide_only`` so it writes nothing: no audit row, no
   approval request, no grant use. This is the gate the preview and
   ``meho policy explain`` use too. A call that would wait for approval
   with the final risk
   level ``destructive`` needs a preview first; a call without one is
   refused, so the answer says that instead.

The answer holds a fixed code and a fixed sentence. It never holds a stored
value: no risk level text from a row, no override reason, no tenant id, and
no reason string from the gate.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from meho_backplane.auth.operator import Operator
from meho_backplane.db.models import PermissionVerdict
from meho_backplane.operations._lookup import _render_connector_id
from meho_backplane.operations._request_preview import _resolve_descriptor, governance_and_gate
from meho_backplane.operations.dispatcher import _params_error
from meho_backplane.operations.meta_tools import _resolve_target_or_error

__all__ = [
    "AMBIGUOUS_TARGET",
    "CANNOT_RUN",
    "CONNECTOR_NOT_ALLOWED",
    "FAILS_INPUT_CHECK",
    "NEEDS_PREVIEW",
    "NOT_ALLOWED",
    "NOT_ENABLED",
    "NO_TARGET",
    "RUN_NOW_SENTENCES",
    "TARGET_CONNECTOR_MISMATCH",
    "TARGET_REQUIRED",
    "VERSION_NOT_SERVED",
    "WAITS_FOR_APPROVAL",
    "RunNow",
    "run_now",
]

#: The read is turned off for the caller's tenant, or the tenant's own rows of
#: the connector do not have it. A call is refused.
NOT_ENABLED: Final = "not_enabled"
#: A call of the read waits for a person to approve it.
WAITS_FOR_APPROVAL: Final = "waits_for_approval"
#: The caller may not run the read.
NOT_ALLOWED: Final = "not_allowed"
#: A call of the read needs a preview first (its risk level is ``destructive``).
#: A call without one is refused.
NEEDS_PREVIEW: Final = "needs_preview"
#: A call of the read with no input fails the call's parameter check.
FAILS_INPUT_CHECK: Final = "fails_input_check"
#: The given target name matches no target of the caller's tenant.
NO_TARGET: Final = "no_target"
#: The given target name matches more than one target of the caller's tenant.
AMBIGUOUS_TARGET: Final = "ambiguous_target"
#: A call of the read needs a target, and none was given.
TARGET_REQUIRED: Final = "target_required"
#: The caller is a hosted agent whose connector list does not hold the target's connector.
CONNECTOR_NOT_ALLOWED: Final = "connector_not_allowed"
#: The given target belongs to another connector.
TARGET_CONNECTOR_MISMATCH: Final = "target_connector_mismatch"
#: No connector version serves the version of the given target.
VERSION_NOT_SERVED: Final = "version_not_served"
#: A call is refused for a reason this check has no own code for.
CANNOT_RUN: Final = "cannot_run"

#: The one sentence of each code. Fixed text; never built from stored values.
RUN_NOW_SENTENCES: Final[dict[str, str]] = {
    NOT_ENABLED: "This test read is not turned on for your tenant, so MEHO refuses a call of it.",
    WAITS_FOR_APPROVAL: "A call of this test read waits until a person approves it.",
    NOT_ALLOWED: "Your login is not allowed to run this test read.",
    NEEDS_PREVIEW: "A call of this test read needs a preview first, so MEHO refuses a call "
    "without one.",
    FAILS_INPUT_CHECK: "A call of this test read with no input fails the input check, so MEHO "
    "refuses it.",
    NO_TARGET: "No target of your tenant has this name.",
    AMBIGUOUS_TARGET: "More than one target of your tenant has this name.",
    TARGET_REQUIRED: "A call of this test read needs a target, so MEHO refuses a call without one.",
    CONNECTOR_NOT_ALLOWED: "Your login may not use the connector of this target.",
    TARGET_CONNECTOR_MISMATCH: "This target belongs to another connector, so MEHO refuses "
    "the call.",
    VERSION_NOT_SERVED: "No version of this connector serves the version of this target.",
    CANNOT_RUN: "MEHO refuses a call of this test read.",
}

#: The call's error code of a target name that does not resolve, and the code here.
_TARGET_ERRORS: Final[dict[str, str]] = {
    "no_target": NO_TARGET,
    "ambiguous_target": AMBIGUOUS_TARGET,
}

#: The call's error code of a refusal before the parameter check, and the code here.
_RESOLVE_ERRORS: Final[dict[str, str]] = {
    "unknown_op": NOT_ENABLED,
    "unknown_connector": NOT_ENABLED,
    "target_required": TARGET_REQUIRED,
    "connector_not_allowed": CONNECTOR_NOT_ALLOWED,
    "target_connector_mismatch": TARGET_CONNECTOR_MISMATCH,
    "no_connector": VERSION_NOT_SERVED,
    "unqualified_target_version": VERSION_NOT_SERVED,
}


def _code_of(table: dict[str, str], envelope: dict[str, Any]) -> str:
    """The code here of the call's refusal *envelope*; :data:`CANNOT_RUN` when unknown."""
    return table.get(envelope.get("extras", {}).get("error_code"), CANNOT_RUN)


@dataclass(frozen=True)
class RunNow:
    """Whether the caller can run the read now. ``code`` is ``None`` when it can."""

    can_run: bool
    code: str | None = None

    @property
    def sentence(self) -> str | None:
        """The fixed sentence of :attr:`code`, or ``None`` when the read can run."""
        return None if self.code is None else RUN_NOW_SENTENCES[self.code]


async def run_now(
    operator: Operator,
    *,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
    target: str | None = None,
) -> RunNow:
    """Ask the call's own steps whether *operator* can run *op_id* now, on *target*.

    *target* is a target name, looked up in the caller's tenant as a real
    call looks it up. ``None`` asks for a call with no target.
    """
    resolved: Any = None
    if target is not None:
        resolved, target_error = await _resolve_target_or_error(
            operator, op_id, target, bind_audit_target=False
        )
        if target_error is not None:
            return RunNow(False, _code_of(_TARGET_ERRORS, target_error))
    connector_id = _render_connector_id(product, version, impl_id)
    if connector_id is None:
        return RunNow(False, NOT_ENABLED)
    found = await _resolve_descriptor(
        operator=operator, connector_id=connector_id, op_id=op_id, target=resolved
    )
    if isinstance(found, dict):
        return RunNow(False, _code_of(_RESOLVE_ERRORS, found))
    descriptor, connector_id = found
    if _params_error(descriptor, op_id, {}, 0.0) is not None:
        return RunNow(False, FAILS_INPUT_CHECK)
    fields, _gate = await governance_and_gate(
        operator=operator,
        descriptor=descriptor,
        target=resolved,
        connector_id=connector_id,
        params={},
    )
    # ``policy_verdict`` is the final answer: the gate, then the step checks.
    verdict = PermissionVerdict(fields["policy_verdict"])
    if verdict is PermissionVerdict.AUTO_EXECUTE:
        return RunNow(True)
    if verdict is PermissionVerdict.NEEDS_APPROVAL:
        if descriptor.safety_level == "destructive":
            return RunNow(False, NEEDS_PREVIEW)
        return RunNow(False, WAITS_FOR_APPROVAL)
    return RunNow(False, NOT_ALLOWED)
