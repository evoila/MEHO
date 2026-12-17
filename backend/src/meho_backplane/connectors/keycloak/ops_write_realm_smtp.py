# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The mail server (SMTP) password of ``keycloak.realm.update``.

A realm needs a mail server so Keycloak can send "forgot password" and
"set up your account" mails. The settings sit in the realm's
``smtpServer`` map (``host``, ``port``, ``from``, ``user``, ``password``,
...). The password follows the rule of the user ops: it is never a
param, only a reference to where it is stored.

* ``smtp_password_secret_ref`` (with ``smtp_password_secret_mount`` and
  ``smtp_password_secret_key``, the same rules as ``password_secret_ref``)
  names the stored password. The handler reads it in-process under the
  operator's identity and puts it into ``smtpServer.password`` only in the
  body MEHO sends to Keycloak.
* A call with a ``password`` key inside ``representation.smtpServer`` is
  refused before it waits for approval (:func:`register_park_check`), so
  no approval request is stored for it. The handler refuses it too.

The refusal text names the reference field and never a value.

The op is a credential write (``op_classes.py``), so MEHO shows no
generic params echo for it. :func:`_realm_update_preview` is its own
approval card instead: the realm, the requested fields with secret values
hidden, and where the SMTP password comes from. The card hides a value by
the Keycloak list of secret fields and then by the same two passes as the
generic params echo: secret-named keys (``clientSecret``,
``authTokenClientSecret``, ``someApiKey`` at any depth) and secret-shaped
text in any value (for example a token) show as hidden.

The text of the realm's password rules (``passwordPolicy`` at the top of
the realm) holds no password, so both realm cards show it
(:func:`show_password_policy`). It still goes through the value-shape
pass first. The same name deeper in the realm stays hidden.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from meho_backplane.connectors.keycloak.realm_params import realm_fence_park_check
from meho_backplane.connectors.keycloak.redaction import (
    PASSWORD_POLICY_FIELD,
    redact_preview_fields,
)
from meho_backplane.connectors.keycloak.session import resolve_realm_config
from meho_backplane.operations._park_check import register_park_check
from meho_backplane.operations._preview import (
    _redact_echoed_params,
    register_preview_builder,
)
from meho_backplane.redaction import apply_connector_boundary_redaction

if TYPE_CHECKING:
    from meho_backplane.operations._preview import PreviewContext

__all__ = [
    "REALM_UPDATE_OP_ID",
    "SMTP_PASSWORD_PREFIX",
    "SMTP_PASSWORD_REF_PARAM",
    "SMTP_PASSWORD_SECRET_PROPS",
    "has_inline_smtp_password",
    "inline_smtp_password_reason",
    "show_password_policy",
    "with_smtp_password",
]

REALM_UPDATE_OP_ID = "keycloak.realm.update"

#: Prefix of the three reference params (``<prefix>_secret_ref`` / ``_mount`` / ``_key``).
SMTP_PASSWORD_PREFIX = "smtp_password"
SMTP_PASSWORD_REF_PARAM = f"{SMTP_PASSWORD_PREFIX}_secret_ref"

SMTP_PASSWORD_SECRET_PROPS: dict[str, Any] = {
    SMTP_PASSWORD_REF_PARAM: {
        # The caller names the secret MEHO reads, so a call that sets
        # it waits for a person (meho_backplane.operations.secret_ref).
        "x-meho-secret-ref": True,
        "type": "string",
        "description": (
            "Reference to the realm's mail server (SMTP) password: a Vault KV-v2 "
            "path, or a '<kind>:' reference. MEHO reads it under your identity and "
            "sets it as smtpServer.password. Never put the password itself in "
            "representation.smtpServer."
        ),
    },
    f"{SMTP_PASSWORD_PREFIX}_secret_mount": {
        "type": "string",
        "description": "Vault KV-v2 mount point of the SMTP password (default 'secret').",
    },
    f"{SMTP_PASSWORD_PREFIX}_secret_key": {
        "type": "string",
        "description": "Field of the stored secret that holds the password (default 'password').",
    },
}


def has_inline_smtp_password(params: dict[str, Any]) -> bool:
    """Whether ``representation.smtpServer`` holds a ``password`` key (any case)."""
    representation = params.get("representation")
    if not isinstance(representation, dict):
        return False
    smtp = representation.get("smtpServer")
    if not isinstance(smtp, dict):
        return False
    return any(isinstance(key, str) and key.lower() == "password" for key in smtp)


def inline_smtp_password_reason() -> str:
    """The refusal text for an inline SMTP password. It names no value."""
    return (
        "representation.smtpServer.password is a secret; give it as "
        f"{SMTP_PASSWORD_REF_PARAM} (a reference to the stored password), "
        "not as a plain value"
    )


def with_smtp_password(smtp: Any, password: str) -> dict[str, Any]:
    """Return the ``smtpServer`` map with *password* set.

    *smtp* is the caller's ``representation.smtpServer``: absent (``None``)
    or a map. Any other shape raises :exc:`ValueError`.
    """
    if smtp is None:
        return {"password": password}
    if not isinstance(smtp, dict):
        raise ValueError(
            f"keycloak.realm.update: representation.smtpServer must be an object when "
            f"{SMTP_PASSWORD_REF_PARAM} is set"
        )
    return {**smtp, "password": password}


async def _refuse_inline_smtp_password(ctx: PreviewContext) -> str | None:
    """Park check: refuse an inline SMTP password before the wait for approval.

    Then the check of MEHO's own login realm runs
    (:func:`~.ops_meho_own_login_guard.login_realm_park_reason`).
    """
    if has_inline_smtp_password(ctx.params):
        return inline_smtp_password_reason()
    # Imported late: the guard imports the user guard, which imports the write modules.
    from meho_backplane.connectors.keycloak.ops_meho_own_login_guard import (
        login_realm_park_reason,
    )

    return await login_realm_park_reason(ctx)


def _realm_label(ctx: PreviewContext) -> str | None:
    """The realm the update targets: the ``realm`` param, else the managed realm."""
    explicit = ctx.params.get("realm")
    if isinstance(explicit, str) and explicit:
        return explicit
    if ctx.target is None:
        return None
    try:
        return resolve_realm_config(ctx.target).managed_realm
    except Exception:
        # The label is a convenience; a target without a realm config omits it.
        return None


def show_password_policy(
    hidden: dict[str, Any], representation: Any, ctx: PreviewContext
) -> dict[str, Any]:
    """Put the realm's password rules text back on a realm approval card.

    *hidden* is the card's scrubbed realm, *representation* the realm as
    sent. Only a text ``passwordPolicy`` at the top level comes back, and
    only after the value-shape pass of the generic echo has checked it.
    The same name deeper in the realm stays hidden.
    """
    policy = representation.get(PASSWORD_POLICY_FIELD) if isinstance(representation, dict) else None
    if not isinstance(policy, str) or PASSWORD_POLICY_FIELD not in hidden:
        return hidden
    tenant = str(ctx.operator.tenant_id) if ctx.operator.tenant_id is not None else None
    checked = apply_connector_boundary_redaction(
        policy, connector_id=ctx.connector_id, tenant=tenant, op=ctx.descriptor.op_id
    ).redacted
    return {**hidden, PASSWORD_POLICY_FIELD: checked}


async def _realm_update_preview(ctx: PreviewContext) -> dict[str, Any] | None:
    """Approval card for ``keycloak.realm.update``: realm, fields, password source."""
    representation = ctx.params.get("representation")
    # First the Keycloak list of secret fields, then the shared params
    # redaction of the generic echo: the key-name scrub (it also catches
    # camelCase names such as ``authTokenClientSecret``) and the value-shape
    # pass (tokens and other secret-shaped text under any key).
    tenant = str(ctx.operator.tenant_id) if ctx.operator.tenant_id is not None else None
    redacted = _redact_echoed_params(
        {
            "representation": redact_preview_fields(
                representation if isinstance(representation, dict) else {}
            )
        },
        connector_id=ctx.connector_id,
        tenant=tenant,
        op_id=ctx.descriptor.op_id,
    )
    hidden = show_password_policy(redacted.get("representation", {}), representation, ctx)
    preview: dict[str, Any] = {
        "resource": "realm",
        "realm": _realm_label(ctx),
        "representation": hidden,
    }
    secret_ref = ctx.params.get(SMTP_PASSWORD_REF_PARAM)
    if isinstance(secret_ref, str) and secret_ref.strip():
        # A reference, not a secret: the approver sees where the password comes from.
        preview["smtp_password_source"] = "secret_ref"
        preview[SMTP_PASSWORD_REF_PARAM] = secret_ref.strip()
    return preview


register_park_check(
    REALM_UPDATE_OP_ID,
    realm_fence_park_check(REALM_UPDATE_OP_ID, _refuse_inline_smtp_password),
)
register_preview_builder(REALM_UPDATE_OP_ID, _realm_update_preview)
