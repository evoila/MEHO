# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The proof MEHO records when a person approves.

An approve is a person's decision (v0.1-spec §7). A normal session is
enough for it:

* On the command line and REST the token must be a person's token of the
  approval client
  (:attr:`~meho_backplane.settings.Settings.keycloak_cli_approve_client_id`,
  default ``meho-cli-approve``): the token's ``azp`` claim names that
  client and the principal is a person (:func:`is_approval_sign_in`).
  ``meho approvals approve`` opens one browser sign-in per run to get such
  a token, and uses it for every request of the run. A stored
  ``meho login`` token, an MCP token, an API token or an agent token never
  approves: the answer is ``401`` ``approval_sign_in_required`` with the
  RFC 9470 §3 challenge (:func:`approval_sign_in_required`), so the command
  line knows to open its browser sign-in.
* In the web console the session's own sign-in is the proof
  (:func:`session_auth`). The browser never holds the session's token.

MEHO asks nothing more about the sign-in of an approve: not how old it is,
not its ``acr``, and not what else it approved. One sign-in approves any
number of requests, also ``destructive`` ones.

Two approves ask more: a person who approves their own change of rights,
and the approve of a policy edit that turns approval off or lowers a risk
level, need a sign-in at most ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old, the
limit of the dangerous settings
(:mod:`meho_backplane.auth.fresh_sign_in`). That check needs the request,
so it lives in
:func:`~meho_backplane.operations.approval_queue.approve_request`. Its
refusal is the ``401`` of :func:`fresh_sign_in_required`.

A person who removes their own block proves a fresh sign-in with a token
of the approval client too (:func:`check_fresh_approval_sign_in`): the
approval client, credentials asked, and at most
``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old.

Test mode (``YOLO_MODE``): the robot login it names decides in the web
console, and its proof is marked (:func:`test_mode_robot_auth`).

The approval row records the proof as ``approval_auth``: the channel
(``rest`` or ``web``), the method, the time of the sign-in and its
``acr``. A token whose ``acr`` is one of
:attr:`~meho_backplane.settings.Settings.approval_one_time_code_acr_values`
is recorded as a one-time code step.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final, Literal

import structlog
from fastapi import HTTPException

from meho_backplane.auth.fresh_sign_in import fresh_sign_in_challenge, has_fresh_sign_in
from meho_backplane.auth.operator import Operator, is_human_principal
from meho_backplane.settings import Settings

__all__ = [
    "APPROVAL_LEVEL_ACR",
    "APPROVAL_SIGN_IN_REMEDIATION",
    "FRESH_SIGN_IN_REMEDIATION",
    "TOUCH_AMR",
    "TOUCH_LEVEL_ACR",
    "WEB_FRESH_SIGN_IN_REMEDIATION",
    "ApprovalAuth",
    "TouchBinding",
    "TouchPresence",
    "approval_method",
    "approval_sign_in_auth",
    "approval_sign_in_required",
    "asked_for_credentials",
    "check_fresh_approval_sign_in",
    "fresh_sign_in_required",
    "is_approval_sign_in",
    "session_auth",
    "test_mode_robot_auth",
    "touch_required",
]

ApprovalChannel = Literal["rest", "web"]
ApprovalMethod = Literal[
    "approval_sign_in",
    "session",
    "fresh_sign_in",
    "one_time_code",
    "test_mode_robot_session",
    "passkey_touch",
]

#: The ``acr`` Keycloak gives a sign-in that did not ask for credentials.
_NO_CREDENTIAL_ACR: Final[str] = "0"

#: The ``acr`` the approval sign-in flow gives (level 2 in the realm's ``acr.loa.map``).
#: The console asks for it at its second sign-in.
APPROVAL_LEVEL_ACR: Final[str] = "meho-approve"

#: The ``acr`` the passkey touch flow gives (level 3 in the realm's ``acr.loa.map``).
TOUCH_LEVEL_ACR: Final[str] = "meho-touch"

#: The value the passkey step of the touch flow adds to ``amr``.
TOUCH_AMR: Final[str] = "hwk"

#: The text of a refused approve whose token is not a person's token of the approval client.
APPROVAL_SIGN_IN_REMEDIATION: Final[str] = (
    "approve with `meho approvals approve <id>`, which opens the browser sign-in for you, "
    "or in the web console. "
    "A stored `meho login` token, an MCP token, an API token or an agent token never approves."
)

#: The text of a refused approve of the person's own change of rights on the command line or REST.
FRESH_SIGN_IN_REMEDIATION: Final[str] = (
    "sign in again: approving your own change of rights needs a fresh sign-in. "
    "`meho approvals approve <id>` opens the browser sign-in for you."
)

#: The text the web console shows for that refusal.
WEB_FRESH_SIGN_IN_REMEDIATION: Final[str] = (
    "Sign in again to approve. Approving your own change of rights needs a fresh sign-in."
)


@dataclass(frozen=True)
class TouchPresence:
    """What one passkey touch proved.

    ``acr`` is the sign-in level, ``amr`` the list of methods, ``auth_time``
    when the person touched the passkey. For a touch through Keycloak they
    come from the touch's ID token.

    ``touch_method`` is ``webauthn`` for a touch MEHO checked itself, right
    on the approvals page, and ``passkey_id`` is then MEHO's id of the
    passkey that signed (never the credential id of the device). Both are
    ``None`` for a touch through Keycloak.
    """

    acr: str
    amr: tuple[str, ...]
    auth_time: int
    touch_method: str | None = None
    passkey_id: str | None = None

    def audit_payload(self) -> dict[str, Any]:
        """The ``presence`` block of the audit row."""
        payload: dict[str, Any] = {
            "acr": self.acr,
            "amr": list(self.amr),
            "auth_time": self.auth_time,
        }
        if self.touch_method is not None:
            payload["touch_method"] = self.touch_method
            payload["passkey_id"] = self.passkey_id
        return payload


@dataclass(frozen=True)
class TouchBinding:
    """Which requests one passkey touch approves.

    ``hash`` is the binding hash of the touch challenge, made with
    ``algorithm``. It names ``request_ids`` exactly as they were when the
    person started the touch, and ``card_hash`` names the approval card the
    person saw. ``challenge_id`` is the id of the challenge row
    (:mod:`meho_backplane.operations.approval_presence`).
    """

    algorithm: str
    hash: str
    request_ids: tuple[str, ...]
    card_hash: str
    challenge_id: str

    def audit_payload(self) -> dict[str, Any]:
        """The ``binding`` block of the audit row."""
        return {
            "algorithm": self.algorithm,
            "hash": self.hash,
            "request_ids": list(self.request_ids),
            "card_hash": self.card_hash,
            "challenge_id": self.challenge_id,
        }


@dataclass(frozen=True)
class ApprovalAuth:
    """The proof of one approve: where it came from and which sign-in it used.

    ``channel`` is where the approve came from, ``method`` what the proof
    is: ``approval_sign_in`` (a person's token of the approval client),
    ``session`` (the console session's own sign-in), ``fresh_sign_in`` (a
    sign-in whose age MEHO checked: the removal of the person's own block,
    or a dangerous setting in the console), ``one_time_code``,
    ``test_mode_robot_session`` or ``passkey_touch`` (a console approve
    whose passkey touch named the request, with
    ``APPROVAL_PRESENCE_TOUCH=required``, #6216).
    ``auth_time`` is the sign-in time from the token, or ``0`` when the
    token has none. ``acr`` is how the person signed in (the token's
    ``acr`` claim, or ``None``). ``sid`` is the Keycloak session id; it is
    never written to the audit row as is, only as part of
    :meth:`sign_in_key`.

    ``presence`` and ``binding`` are set only when the person also touched a
    passkey for this approve: what Keycloak said about the touch, and which
    requests the touch names. Both are ``None`` otherwise.

    ``presence_observe`` is set only when ``APPROVAL_PRESENCE_TOUCH`` is
    ``observe`` and the console ran a passkey touch next to the approve
    (#6215): ``{"result": "ok" or the reason the touch failed,
    "challenge_id": the id of the challenge row}``. It only records.

    ``test_mode_robot`` is ``True`` when the robot login of test mode
    (``YOLO_MODE``) decided in the web console
    (:func:`test_mode_robot_auth`). The audit row says so.
    """

    channel: ApprovalChannel
    method: ApprovalMethod
    auth_time: int
    sid: str | None = None
    acr: str | None = None
    presence: TouchPresence | None = None
    binding: TouchBinding | None = None
    presence_observe: Mapping[str, str] | None = None
    test_mode_robot: bool = False

    def sign_in_key(self, sub: str) -> str:
        """A short hash that names one sign-in of *sub*.

        Built from ``sub``, ``sid`` and ``auth_time``. The audit row keeps
        the hash, not the session id. The removal of a person's own block
        uses it to find what else the sign-in was used for.
        """
        raw = f"{sub}\n{self.sid or ''}\n{self.auth_time}"
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    def audit_payload(self, sub: str) -> dict[str, Any]:
        """The ``approval_auth`` block of the ``approval.decision`` audit row."""
        payload: dict[str, Any] = {
            "channel": self.channel,
            "method": self.method,
            "auth_time": self.auth_time,
            "acr": self.acr,
            "sign_in_key": self.sign_in_key(sub),
        }
        if self.test_mode_robot:
            payload["test_mode_robot"] = True
        if self.presence is not None:
            payload["presence"] = self.presence.audit_payload()
        if self.binding is not None:
            payload["binding"] = self.binding.audit_payload()
        if self.presence_observe is not None:
            payload["presence_observe"] = dict(self.presence_observe)
        return payload


def approval_method(approval_auth: ApprovalAuth | None) -> ApprovalMethod | None:
    """The sign-in *approval_auth* used, or ``None`` when there is no proof.

    The approval queue reads it here, so its own code never reads a
    ``.method`` field (``tests/test_decisions_read_no_names.py``).
    """
    return approval_auth.method if approval_auth is not None else None


def fresh_sign_in_required(
    *,
    reason: str,
    max_age_seconds: int | None = None,
    remediation: str = FRESH_SIGN_IN_REMEDIATION,
) -> HTTPException:
    """Build the ``401`` that asks for a fresh sign-in (RFC 9470 §3).

    The shared :func:`~meho_backplane.auth.fresh_sign_in.fresh_sign_in_challenge`
    builds it. *reason* is the machine-readable prefix of ``detail``.
    *max_age_seconds* is the ``max_age`` of the challenge; it defaults to
    ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS``. *remediation* is the text
    after the prefix; it names the command that opens the sign-in.
    """
    return fresh_sign_in_challenge(f"{reason}: {remediation}", max_age_seconds=max_age_seconds)


def touch_required(*, message: str, touch_url: str) -> HTTPException:
    """Build the ``401`` for an approve that needs a passkey touch (#6216).

    RFC 9470 §3: ``acr_values`` names the passkey touch level and
    ``max_age=0`` says that no earlier sign-in counts. The body is
    ``{"detail": {"detail": "touch_required", "message": ..., "touch_url": ...}}``.
    *touch_url* is the path of the console page where the person makes the
    touch; there is no other REST way to approve such a request.
    """
    return HTTPException(
        status_code=401,
        detail={"detail": "touch_required", "message": message, "touch_url": touch_url},
        headers={
            "WWW-Authenticate": (
                'Bearer error="insufficient_user_authentication", '
                f'acr_values="{TOUCH_LEVEL_ACR}", max_age=0'
            )
        },
    )


def approval_sign_in_required() -> HTTPException:
    """Build the ``401`` for an approve whose token is not a person's approval client token.

    The detail starts with ``approval_sign_in_required``. The answer has
    the RFC 9470 §3 challenge, so a command line opens its browser sign-in.
    """
    return fresh_sign_in_challenge(f"approval_sign_in_required: {APPROVAL_SIGN_IN_REMEDIATION}")


def is_approval_sign_in(operator: Operator, settings: Settings) -> bool:
    """Whether the token comes from a person's approval sign-in (#5515).

    True only for a person whose token's ``azp`` claim is the approval
    client. An empty client setting means no token is one.
    """
    client_id = settings.keycloak_cli_approve_client_id
    return bool(client_id) and is_human_principal(operator) and operator.azp == client_id


def asked_for_credentials(operator: Operator) -> bool:
    """Whether the token's ``acr`` shows a sign-in that asked for credentials.

    False for a token without ``acr`` and for ``acr`` ``"0"``.
    """
    return operator.acr is not None and operator.acr != _NO_CREDENTIAL_ACR


def _is_one_time_code(operator: Operator, settings: Settings) -> bool:
    return operator.acr is not None and operator.acr in settings.approval_one_time_code_acr_values


def approval_sign_in_auth(operator: Operator, settings: Settings) -> ApprovalAuth:
    """Return the proof for an approve on the command line or REST, or raise the ``401``.

    The token must be a person's token of the approval client
    (:func:`is_approval_sign_in`). Nothing else about the sign-in is
    asked: not its age, not its ``acr``, and not what else it approved.
    The refusal is :func:`approval_sign_in_required`.
    """
    if not is_approval_sign_in(operator, settings):
        structlog.get_logger(__name__).warning(
            "approval_sign_in_missing",
            operator_sub=operator.sub,
            principal_kind=operator.principal_kind.value,
        )
        raise approval_sign_in_required()
    return ApprovalAuth(
        channel="rest",
        method="one_time_code" if _is_one_time_code(operator, settings) else "approval_sign_in",
        auth_time=operator.auth_time or 0,
        sid=operator.sid,
        acr=operator.acr,
    )


def session_auth(operator: Operator) -> ApprovalAuth:
    """The proof for an approve in the web console: the session's own sign-in."""
    return ApprovalAuth(
        channel="web",
        method="session",
        auth_time=operator.auth_time or 0,
        sid=operator.sid,
        acr=operator.acr,
    )


def test_mode_robot_auth(operator: Operator) -> ApprovalAuth:
    """The proof for a console decision by the robot login of test mode.

    The session's own sign-in: the method is ``test_mode_robot_session``
    and the proof is marked ``test_mode_robot``. The caller checks first
    that test mode is on and that *operator* is its robot login
    (:func:`~meho_backplane.yolo_mode.is_test_mode_robot`).
    """
    return ApprovalAuth(
        channel="web",
        method="test_mode_robot_session",
        auth_time=operator.auth_time or 0,
        sid=operator.sid,
        acr=operator.acr,
        test_mode_robot=True,
    )


def check_fresh_approval_sign_in(
    operator: Operator,
    settings: Settings,
    *,
    now: float | None = None,
    remediation: str,
) -> ApprovalAuth:
    """Return the proof of a fresh approval sign-in, or raise the ``401`` challenge.

    For a step that needs a person who just signed in, on the command line
    or REST: the removal of the person's own block. The token must come
    from the person's approval sign-in (:func:`is_approval_sign_in`), that
    sign-in must have asked for credentials
    (:func:`asked_for_credentials`), and it must be at most
    ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS`` old
    (:func:`~meho_backplane.auth.fresh_sign_in.has_fresh_sign_in`). A token
    with no ``auth_time`` or no ``acr`` is refused (fail closed). Every
    refusal is the same ``401``; *remediation* is its text after the
    prefix ``fresh_sign_in_required``.
    """
    approval_client = is_approval_sign_in(operator, settings)
    credentials = asked_for_credentials(operator)
    auth_time = operator.auth_time
    max_age = settings.per_action_sign_in_max_age_seconds
    if (
        auth_time is None
        or not approval_client
        or not credentials
        or not has_fresh_sign_in(operator, now=now, max_age_seconds=max_age)
    ):
        structlog.get_logger(__name__).warning(
            "approval_sign_in_not_fresh",
            operator_sub=operator.sub,
            has_auth_time=auth_time is not None,
            approval_client=approval_client,
            asked_for_credentials=credentials,
        )
        raise fresh_sign_in_required(
            reason="fresh_sign_in_required", max_age_seconds=max_age, remediation=remediation
        )
    return ApprovalAuth(
        channel="rest",
        method="one_time_code" if _is_one_time_code(operator, settings) else "fresh_sign_in",
        auth_time=auth_time,
        sid=operator.sid,
        acr=operator.acr,
    )
