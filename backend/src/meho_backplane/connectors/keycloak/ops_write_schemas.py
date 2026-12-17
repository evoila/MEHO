# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Op-metadata table + curated blurbs for the keycloak write ops (G3.13-T4 #1406).

Split out of :mod:`~meho_backplane.connectors.keycloak.ops_write` so the
handler module stays under the code-quality file-size budget (mirrors the
Vault connector's ``ops_auth_write`` / ``ops_auth_write_schemas`` split).
Carries the ``WRITE_OPS`` registration table, the per-group
``when_to_use`` blurbs (``WHEN_TO_USE_WRITE_BY_GROUP``), and the reusable
JSON-schema fragments. The handlers live in ``ops_write``; the connector
imports ``WRITE_OPS`` + ``WHEN_TO_USE_WRITE_BY_GROUP`` (re-exported from
``ops_write``) for its ``register_operations`` walk.

Risk levels of the identity writes
==================================

MEHO reads a person's tenant rights from the login token, and Keycloak
builds that token. So a write that can change what goes into the token is
a tenant-rights change, like ``keycloak.group.member.add`` and
``keycloak.role_mapping.assign``. These writes are ``dangerous`` too:

* ``keycloak.user.create`` -- the new user can carry a ``groups`` list and
  attributes.
* ``keycloak.client.create`` / ``keycloak.client.update`` -- a client
  carries the mappers and scopes that fill the token.
* ``keycloak.protocol_mapper.create`` -- a mapper decides the claims, also
  ``tenant_id`` / ``tenant_role``.
* ``keycloak.client_scope.protocol_mapper.update`` -- the same, for a
  mapper on a client scope. It is also registered as a change of rights:
  only an admin approves it, in the web console.
* ``keycloak.user.reset_password`` -- sets a new password for a user of
  the realm.

All of them are also changes of rights (:mod:`.rights_changes`): an admin
approves them in the web console (a tenant admin, or a platform admin for
the platform admin group), and may be the admin who asked. No standing
grant or run approval covers a call
(``operations/approval_queue.py``).
"""

from __future__ import annotations

from typing import Any

from meho_backplane.connectors.keycloak.ops_read import _UUID_PATTERN, KeycloakOp
from meho_backplane.connectors.keycloak.ops_write_account_schemas import (
    ACCOUNT_WRITE_OPS,
    WHEN_TO_USE_ACCOUNT_WRITE,
)
from meho_backplane.connectors.keycloak.ops_write_delete_schemas import DELETE_WRITE_OPS
from meho_backplane.connectors.keycloak.ops_write_groups_schemas import (
    GROUP_WRITE_OPS,
    WHEN_TO_USE_GROUP_WRITE,
)
from meho_backplane.connectors.keycloak.ops_write_realm_smtp import SMTP_PASSWORD_SECRET_PROPS
from meho_backplane.connectors.keycloak.ops_write_scope_mapper_schemas import SCOPE_MAPPER_OPS
from meho_backplane.connectors.keycloak.ops_write_user_enabled_schemas import USER_ENABLED_OPS

__all__ = ["WHEN_TO_USE_WRITE_BY_GROUP", "WRITE_OPS"]


# ---------------------------------------------------------------------------
# Curated when_to_use blurbs (one per write op group)
# ---------------------------------------------------------------------------

_WHEN_TO_USE_REALM_WRITE = (
    "Use to create a new Keycloak realm (``keycloak.realm.create``) or "
    "update the managed realm's top-level config "
    "(``keycloak.realm.update``). A target works on its managed realm only. "
    "Both require human approval. Pass the "
    "RealmRepresentation under ``representation``. Re-running a create is "
    "idempotent (a 409 already-exists is treated as success). "
    "``keycloak.realm.delete`` removes a whole realm for good (destructive: a "
    "second person must approve, preview first). "
    "To set the realm's mail server, send ``smtpServer`` (host, port, from, "
    "user, ...) in ``representation`` and give the SMTP password as "
    "``smtp_password_secret_ref``; a password inside ``smtpServer`` is refused. "
    "Realm create and update are changes of rights: a call with a token waits "
    "until an admin approves it in the web console."
)

_WHEN_TO_USE_CLIENT_WRITE = (
    "Use to create a Keycloak client (``keycloak.client.create``) or "
    "update one (``keycloak.client.update``) — flows, redirect URIs, web "
    "origins, mappers. Both are changes of rights, because a client decides "
    "what goes into the login token: a call with a token waits until an admin "
    "approves it in the web console. Pass the "
    "ClientRepresentation under ``representation``. Updates key on the "
    "internal UUID — pass ``id`` directly, or pass ``client_id`` (the "
    "human clientId) for name→UUID resolution. Create is idempotent on a "
    "409 already-exists. ``keycloak.client.delete`` removes a client for good "
    "(destructive: a second person must approve, preview first)."
)

_WHEN_TO_USE_CLIENT_SCOPE_WRITE = (
    "Use to create a reusable client scope "
    "(``keycloak.client_scope.create``) — the bundle of protocol mappers "
    "and role scope-mappings clients attach as default/optional scopes. "
    "A change of rights: a call with a token waits until an admin approves it "
    "in the web console. Pass the ClientScopeRepresentation under "
    "``representation``. Idempotent on a 409 already-exists."
)

_WHEN_TO_USE_PROTOCOL_MAPPER_WRITE = (
    "Use to add a protocol mapper to a client "
    "(``keycloak.protocol_mapper.create``) — e.g. the ``tenant_id`` / "
    "``tenant_role`` claim mappers the backplane row-scopes on. A change of "
    "rights: a call with a token waits until an admin approves it in the web "
    "console. Key on the client "
    "UUID (``id``) or pass ``client_id`` for "
    "resolution; pass the ProtocolMapperRepresentation under "
    "``representation``. Idempotent on a 409 already-exists."
)

_WHEN_TO_USE_USER_WRITE = (
    "Use to create a user (``keycloak.user.create``) or reset a user's "
    "password (``keycloak.user.reset_password``). Both are dangerous and "
    "both are changes of rights: a call with a token waits until an admin "
    "approves it in the web console. "
    "The password is NEVER passed inline — supply ``password_secret_ref`` "
    "(a Vault KV-v2 path; optional ``password_secret_mount`` / "
    "``password_secret_key``) and the connector reads it from Vault under "
    "your identity. Create keys on ``username`` (idempotent on a 409); "
    "reset keys on the user UUID (``id``) or ``username`` for resolution. "
    "Do not put ``tenant_id`` / ``tenant_role`` in the user's attributes: "
    "MEHO reads them from the user's role group, so add the user to one "
    "role group with ``keycloak.group.member.add``. "
    "``keycloak.user.delete`` removes a user for good (destructive: a second "
    "person must approve, preview first). ``keycloak.user.logout`` ends all "
    "live sessions of one user now (requires approval). "
    "``keycloak.user.disable`` / ``keycloak.user.enable`` turn an account off "
    "and on without deleting it (dangerous); disable does not end open "
    "sessions, so run ``keycloak.user.logout`` after it."
)

_WHEN_TO_USE_USER_LOGOUT = (
    "Use to end all live sessions of one user right now "
    "(``keycloak.user.logout``), so their refresh tokens stop working at "
    "once — for example when a seat must be cut at the end of an event or "
    "when someone leaves. Requires approval. Key on the user UUID (``id``) "
    "or ``username``. This does not change the password: use "
    "``keycloak.user.reset_password`` to rotate the credential. It signs out "
    "one user only, never the whole realm. Safe to run twice: a user with "
    "no sessions is still a success."
)

_WHEN_TO_USE_ROLE_MAPPING_WRITE = (
    "Use to grant realm roles to a user "
    "(``keycloak.role_mapping.assign``). A privilege grant — dangerous, "
    "requires approval. Key on the user UUID (``id``) or ``username``; "
    "pass ``roles`` as a list of realm role names. Each name is resolved "
    "to its role representation; an unknown role errors. Re-assigning an "
    "already-held role is a server-side no-op."
)

#: Curated ``when_to_use`` blurb per write op group. The group keys carry
#: a ``_write`` suffix so they never collide with the read-op group keys
#: in :data:`~meho_backplane.connectors.keycloak.ops_read.WHEN_TO_USE_BY_GROUP`
#: when the connector merges both maps in ``register_operations``.
WHEN_TO_USE_WRITE_BY_GROUP: dict[str, str] = {
    "realm_write": _WHEN_TO_USE_REALM_WRITE,
    "client_write": _WHEN_TO_USE_CLIENT_WRITE,
    "client_scope_write": _WHEN_TO_USE_CLIENT_SCOPE_WRITE,
    "protocol_mapper_write": _WHEN_TO_USE_PROTOCOL_MAPPER_WRITE,
    "user_write": _WHEN_TO_USE_USER_WRITE,
    "role_mapping_write": _WHEN_TO_USE_ROLE_MAPPING_WRITE,
    "group_write": WHEN_TO_USE_GROUP_WRITE,
    "account_write": WHEN_TO_USE_ACCOUNT_WRITE,
}

# ---------------------------------------------------------------------------
# Reusable JSON-schema fragments
# ---------------------------------------------------------------------------

_REPRESENTATION_PROP: dict[str, Any] = {
    "type": "object",
    "description": "The Keycloak Admin REST representation body for the object.",
    "additionalProperties": True,
}

#: Keycloak keeps these fields in 255-character database columns. A longer
#: value makes the database write fail, and Keycloak then answers with an
#: HTTP 500 ``unknown_error`` that names no cause (#3628). ``maxLength``
#: (it applies to strings only) lets the dispatcher reject the call as
#: ``invalid_params`` before any approval is requested.
_KEYCLOAK_TEXT_MAX = 255


def _representation_prop(*bounded_fields: str) -> dict[str, Any]:
    """Return the representation schema with a length cap on *bounded_fields*."""
    return {
        **_REPRESENTATION_PROP,
        "properties": {
            field: {
                "maxLength": _KEYCLOAK_TEXT_MAX,
                "description": f"At most {_KEYCLOAK_TEXT_MAX} characters (Keycloak limit).",
            }
            for field in bounded_fields
        },
    }


_CLIENT_REPRESENTATION_PROP = _representation_prop("clientId", "name", "description")
_USER_REPRESENTATION_PROP = _representation_prop("username", "email", "firstName", "lastName")

_PASSWORD_SECRET_PROPS: dict[str, Any] = {
    "password_secret_ref": {
        # The caller names the secret MEHO reads, so a call that sets
        # it waits for a person (meho_backplane.operations.secret_ref).
        "x-meho-secret-ref": True,
        "type": "string",
        "description": (
            "Vault KV-v2 path the password is read from under the operator's "
            "identity. The password is NEVER passed inline."
        ),
    },
    "password_secret_mount": {
        "type": "string",
        "description": "Vault KV-v2 mount point (default 'secret').",
    },
    "password_secret_key": {
        "type": "string",
        "description": "Field within the Vault secret payload (default 'password').",
    },
    "temporary": {
        "type": "boolean",
        "description": "When true, forces a password change on first login (default false).",
    },
}

_WRITE_CONFIRM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": True,
}


WRITE_OPS: tuple[KeycloakOp, ...] = (
    KeycloakOp(
        op_id="keycloak.realm.create",
        handler_attr="realm_create",
        summary="Create a Keycloak realm (approval-gated).",
        description=(
            "POSTs ``/admin/realms`` with the RealmRepresentation under "
            "``representation``. The realm name is ``representation.realm`` "
            "(or the ``realm`` param) and must be the managed realm. "
            "A 409 already-exists is treated as an idempotent success. "
            "requires_approval=True; dispatches via the admin-auth path."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "representation": _REPRESENTATION_PROP,
                "realm": {
                    "type": "string",
                    "description": (
                        "Realm name (if not in representation). Another realm "
                        "than the target's managed realm is refused."
                    ),
                },
            },
            "required": ["representation"],
            "additionalProperties": False,
        },
        response_schema=_WRITE_CONFIRM_SCHEMA,
        group_key="realm_write",
        tags=("write", "realm", "keycloak"),
        safety_level="dangerous",
        requires_approval=True,
        changes_rights=True,
        llm_instructions={
            "when_to_use": _WHEN_TO_USE_REALM_WRITE,
            "parameter_hints": {
                "representation": "Full RealmRepresentation; at minimum {realm, enabled}.",
            },
            "output_shape": "``{realm, created, conflict}`` — no secret material.",
        },
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        caller_address=False,
    ),
    KeycloakOp(
        op_id="keycloak.realm.update",
        handler_attr="realm_update",
        summary="Update a Keycloak realm's top-level config (approval-gated).",
        description=(
            "Updates ``/admin/realms/{realm}`` (the target's managed realm; "
            "a ``realm`` that names another realm is refused) with the partial "
            "RealmRepresentation under ``representation``. Reads the realm, "
            "puts the given fields on top and PUTs the full realm back, so "
            "fields you do not send stay as they are; then reads it again "
            "and reports any field that changed without being sent. The mail "
            "server (SMTP) password is read from ``smtp_password_secret_ref`` "
            "and set as ``smtpServer.password``; a password inside "
            "``representation.smtpServer`` is refused before the call waits "
            "for approval. "
            "requires_approval=True; dispatches via the admin-auth path."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "representation": _REPRESENTATION_PROP,
                "realm": {
                    "type": "string",
                    "description": (
                        "Realm to update (default managed_realm). Another realm is refused."
                    ),
                },
                **SMTP_PASSWORD_SECRET_PROPS,
            },
            "required": ["representation"],
            "additionalProperties": False,
        },
        response_schema=_WRITE_CONFIRM_SCHEMA,
        group_key="realm_write",
        tags=("write", "realm", "keycloak"),
        safety_level="dangerous",
        requires_approval=True,
        hard_to_undo="overwrites",
        changes_rights=True,
        llm_instructions={
            "when_to_use": _WHEN_TO_USE_REALM_WRITE,
            "parameter_hints": {
                "representation": (
                    "Partial RealmRepresentation to merge. Keys inside a map "
                    "(attributes, smtpServer) are only added or changed; "
                    "leaving a key out does not remove it, and sending null "
                    "does not remove it either. Send [] to empty a list. "
                    "Never put a password in smtpServer."
                ),
                "smtp_password_secret_ref": (
                    "Where the realm's SMTP password is stored (a Vault path or "
                    "'<kind>:' reference). MEHO reads it and sets smtpServer.password."
                ),
            },
            "output_shape": (
                "``{realm, updated, changed_fields, unrequested_changes, "
                "read_back_checked}`` — field names only, never values."
            ),
        },
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=True,
        interrupts_service=True,
        credential="write",
        caller_address=False,
    ),
    KeycloakOp(
        op_id="keycloak.client.create",
        handler_attr="client_create",
        summary="Create a Keycloak client (approval-gated).",
        description=(
            "POSTs ``/admin/realms/{realm}/clients`` with the "
            "ClientRepresentation (flows / redirect URIs / mappers) under "
            "``representation``. A 409 already-exists is idempotent; the "
            "existing client's UUID is resolved. Returns the internal UUID "
            "+ flags, never the client secret. requires_approval=True."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "representation": _CLIENT_REPRESENTATION_PROP,
                "client_id": {
                    "type": "string",
                    "maxLength": _KEYCLOAK_TEXT_MAX,
                    "description": "clientId (if not in representation).",
                },
            },
            "required": ["representation"],
            "additionalProperties": False,
        },
        response_schema=_WRITE_CONFIRM_SCHEMA,
        group_key="client_write",
        tags=("write", "client", "keycloak"),
        safety_level="dangerous",
        requires_approval=True,
        changes_rights=True,
        llm_instructions={
            "when_to_use": _WHEN_TO_USE_CLIENT_WRITE,
            "parameter_hints": {
                "representation": "ClientRepresentation; at minimum {clientId}.",
            },
            "output_shape": "``{client_id, id, created, conflict}`` — secret never returned.",
        },
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="write",
        caller_address=False,
    ),
    KeycloakOp(
        op_id="keycloak.client.update",
        handler_attr="client_update",
        summary="Update a Keycloak client by UUID or clientId (approval-gated).",
        description=(
            "Updates ``/admin/realms/{realm}/clients/{id}`` with the partial "
            "ClientRepresentation under ``representation``. Reads the "
            "client, puts the given fields on top and PUTs the full client "
            "back, so fields you do not send (and protocol mappers) stay as "
            "they are; then reads it again and reports any field that "
            "changed without being sent. Keys on the "
            "internal UUID — pass ``id`` directly, or pass ``client_id`` "
            "(human clientId) for name→UUID resolution. "
            "requires_approval=True."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "representation": _CLIENT_REPRESENTATION_PROP,
                "id": {
                    "type": "string",
                    "pattern": _UUID_PATTERN,
                    "description": "Client internal UUID.",
                },
                "client_id": {
                    "type": "string",
                    "description": "Human clientId (resolved to UUID if id absent).",
                },
            },
            "required": ["representation"],
            "additionalProperties": False,
        },
        response_schema=_WRITE_CONFIRM_SCHEMA,
        group_key="client_write",
        tags=("write", "client", "keycloak"),
        safety_level="dangerous",
        requires_approval=True,
        hard_to_undo="overwrites",
        changes_rights=True,
        llm_instructions={
            "when_to_use": _WHEN_TO_USE_CLIENT_WRITE,
            "parameter_hints": {
                "representation": (
                    "Partial ClientRepresentation to merge. Keys inside a map "
                    "(attributes) are only added or changed; leaving a key "
                    "out does not remove it, and sending null does not "
                    "remove it either. Send [] to empty a list."
                ),
                "id": "Client internal UUID (from keycloak.client.list).",
                "client_id": "Human clientId; resolved to UUID when id is absent.",
            },
            "output_shape": (
                "``{id, client_id, updated, changed_fields, unrequested_changes, "
                "read_back_checked}`` — field names only, never values."
            ),
        },
        effect="change",
        deletes=True,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=True,
        interrupts_service=True,
        credential="write",
        caller_address=False,
    ),
    KeycloakOp(
        op_id="keycloak.client_scope.create",
        handler_attr="client_scope_create",
        summary="Create a Keycloak client scope (approval-gated).",
        description=(
            "POSTs ``/admin/realms/{realm}/client-scopes`` with the "
            "ClientScopeRepresentation (its ``protocolMappers`` ride in the "
            "body) under ``representation``. A 409 already-exists is "
            "idempotent. requires_approval=True."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "representation": _REPRESENTATION_PROP,
                "name": {"type": "string", "description": "Scope name (if not in representation)."},
            },
            "required": ["representation"],
            "additionalProperties": False,
        },
        response_schema=_WRITE_CONFIRM_SCHEMA,
        group_key="client_scope_write",
        tags=("write", "client-scope", "keycloak"),
        safety_level="dangerous",
        requires_approval=True,
        changes_rights=True,
        llm_instructions={
            "when_to_use": _WHEN_TO_USE_CLIENT_SCOPE_WRITE,
            "parameter_hints": {
                "representation": "ClientScopeRepresentation; at minimum {name, protocol}.",
            },
            "output_shape": "``{name, id, created, conflict}``.",
        },
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        caller_address=False,
    ),
    KeycloakOp(
        op_id="keycloak.protocol_mapper.create",
        handler_attr="protocol_mapper_create",
        summary="Add a protocol mapper to a client (approval-gated).",
        description=(
            "POSTs ``.../clients/{id}/protocol-mappers/models`` with the "
            "ProtocolMapperRepresentation under ``representation`` — wires "
            "claims like ``tenant_id`` / ``tenant_role``. Keys on the "
            "client UUID (``id``) or ``client_id`` for resolution. A 409 "
            "already-exists is idempotent. requires_approval=True."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "representation": _REPRESENTATION_PROP,
                "id": {
                    "type": "string",
                    "pattern": _UUID_PATTERN,
                    "description": "Client internal UUID.",
                },
                "client_id": {
                    "type": "string",
                    "description": "Human clientId (resolved to UUID if id absent).",
                },
            },
            "required": ["representation"],
            "additionalProperties": False,
        },
        response_schema=_WRITE_CONFIRM_SCHEMA,
        group_key="protocol_mapper_write",
        tags=("write", "protocol-mapper", "keycloak"),
        safety_level="dangerous",
        requires_approval=True,
        changes_rights=True,
        llm_instructions={
            "when_to_use": _WHEN_TO_USE_PROTOCOL_MAPPER_WRITE,
            "parameter_hints": {
                "representation": "ProtocolMapperRepresentation: {name, protocol, protocolMapper}.",
                "client_id": "Human clientId; resolved to UUID when id is absent.",
            },
            "output_shape": "``{client_uuid, client_id, mapper_name, created, conflict}``.",
        },
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        caller_address=False,
    ),
    KeycloakOp(
        op_id="keycloak.user.create",
        handler_attr="user_create",
        summary="Create a user with a Vault-sourced password (approval-gated).",
        description=(
            "POSTs ``/admin/realms/{realm}/users`` with the "
            "UserRepresentation under ``representation``. The password is "
            "read from Vault (``password_secret_ref``) and set as a "
            "credential — NEVER passed inline. A 409 already-exists is "
            "idempotent; the existing user's UUID is resolved. Returns the "
            "UUID + flags, never the password. requires_approval=True."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "representation": _USER_REPRESENTATION_PROP,
                "username": {
                    "type": "string",
                    "maxLength": _KEYCLOAK_TEXT_MAX,
                    "description": "Username (if not in representation).",
                },
                **_PASSWORD_SECRET_PROPS,
            },
            "required": ["representation"],
            "additionalProperties": False,
        },
        response_schema=_WRITE_CONFIRM_SCHEMA,
        group_key="user_write",
        tags=("write", "user", "keycloak"),
        safety_level="dangerous",
        requires_approval=True,
        changes_rights=True,
        llm_instructions={
            "when_to_use": _WHEN_TO_USE_USER_WRITE,
            "parameter_hints": {
                "representation": "UserRepresentation; at minimum {username, enabled}.",
                "password_secret_ref": "Vault KV-v2 path to the password. Never pass it inline.",
            },
            "output_shape": "``{username, id, created, conflict}`` — password never returned.",
        },
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="write",
        caller_address=False,
    ),
    KeycloakOp(
        op_id="keycloak.user.reset_password",
        handler_attr="user_reset_password",
        summary="Reset a user's password from Vault (approval-gated).",
        description=(
            "PUTs ``.../users/{id}/reset-password`` with a "
            "CredentialRepresentation whose value is read from Vault "
            "(``password_secret_ref``) — NEVER passed inline. Keys on the "
            "user UUID (``id``) or ``username`` for resolution. Returns a "
            "value-free confirmation. requires_approval=True."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "id": {
                    "type": "string",
                    "pattern": _UUID_PATTERN,
                    "description": "User internal UUID.",
                },
                "username": {
                    "type": "string",
                    "description": "Username (resolved to UUID if id absent).",
                },
                **_PASSWORD_SECRET_PROPS,
            },
            "required": ["password_secret_ref"],
            "additionalProperties": False,
        },
        response_schema=_WRITE_CONFIRM_SCHEMA,
        group_key="user_write",
        tags=("write", "user", "keycloak"),
        safety_level="dangerous",
        requires_approval=True,
        hard_to_undo="overwrites",
        changes_rights=True,
        llm_instructions={
            "when_to_use": _WHEN_TO_USE_USER_WRITE,
            "parameter_hints": {
                "password_secret_ref": "Vault KV-v2 path to the new password. Never inline.",
                "username": "Username; resolved to UUID when id is absent.",
            },
            "output_shape": "``{id, username, password_reset}`` — password never returned.",
        },
        effect="change",
        deletes=False,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="write",
        caller_address=False,
    ),
    KeycloakOp(
        op_id="keycloak.role_mapping.assign",
        handler_attr="role_mapping_assign",
        summary="Grant realm roles to a user — privilege grant (approval-gated).",
        description=(
            "POSTs ``.../users/{id}/role-mappings/realm`` with the resolved "
            "RoleRepresentations for the named ``roles``. A privilege grant "
            "(dangerous). Keys on the user UUID (``id``) or ``username``. "
            "Each role name is resolved to its representation; an unknown "
            "role errors. Re-assigning a held role is a server-side no-op. "
            "requires_approval=True."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "id": {
                    "type": "string",
                    "pattern": _UUID_PATTERN,
                    "description": "User internal UUID.",
                },
                "username": {
                    "type": "string",
                    "description": "Username (resolved to UUID if id absent).",
                },
                "roles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Realm role names to grant.",
                },
            },
            "required": ["roles"],
            "additionalProperties": False,
        },
        response_schema=_WRITE_CONFIRM_SCHEMA,
        group_key="role_mapping_write",
        tags=("write", "role-mapping", "keycloak"),
        safety_level="dangerous",
        requires_approval=True,
        changes_rights=True,
        llm_instructions={
            "when_to_use": _WHEN_TO_USE_ROLE_MAPPING_WRITE,
            "parameter_hints": {
                "roles": "List of realm role names (e.g. ['tenant_admin']).",
                "username": "Username; resolved to UUID when id is absent.",
            },
            "output_shape": "``{id, username, assigned_roles}``.",
        },
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        caller_address=False,
    ),
    # Group-lifecycle write ops (#3280) — metadata table lives in the sibling
    # ``ops_write_groups_schemas`` module (handlers in ``ops_write_groups``).
    *GROUP_WRITE_OPS,
    # Governed user / group / client deletes (#3944) — rows in
    # ``ops_write_delete_schemas``, handlers in ``ops_write_delete``.
    *DELETE_WRITE_OPS,
    # Turn a user off and on (``user.disable`` / ``user.enable``) -- rows in
    # ``ops_write_user_enabled_schemas``, handlers in ``ops_write_user_enabled``.
    *USER_ENABLED_OPS,
    # Change one protocol mapper of a client scope -- row in
    # ``ops_write_scope_mapper_schemas``, handler in ``ops_write_scope_mapper``.
    *SCOPE_MAPPER_OPS,
    # Client roles, user details and one stored credential -- rows in
    # ``ops_write_account_schemas``, handlers in the ``ops_write_client_role``,
    # ``ops_write_user_update`` and ``ops_write_user_credential`` modules.
    *ACCOUNT_WRITE_OPS,
    # Per-user session logout (#3851).
    KeycloakOp(
        op_id="keycloak.user.logout",
        handler_attr="user_logout",
        summary="End all live sessions of one Keycloak user (approval-gated).",
        description=(
            "POSTs ``.../users/{id}/logout``. Keycloak removes every session "
            "of the user, so their refresh tokens stop working at once. Keys "
            "on the user UUID (``id``) or ``username`` for resolution. Safe "
            "to run twice (204 either way). Does not touch the password and "
            "never signs out other users. requires_approval=True."
        ),
        parameter_schema={
            "type": "object",
            "properties": {
                "id": {
                    "type": "string",
                    "pattern": _UUID_PATTERN,
                    "description": "User internal UUID.",
                },
                "username": {
                    "type": "string",
                    "description": "Username (resolved to UUID if id absent).",
                },
            },
            "anyOf": [{"required": ["id"]}, {"required": ["username"]}],
            "additionalProperties": False,
        },
        response_schema=_WRITE_CONFIRM_SCHEMA,
        group_key="user_write",
        tags=("write", "user", "session", "keycloak"),
        safety_level="dangerous",
        requires_approval=True,
        hard_to_undo="stops",
        changes_rights=True,
        llm_instructions={
            "when_to_use": _WHEN_TO_USE_USER_LOGOUT,
            "parameter_hints": {
                "id": "User internal UUID (from keycloak.user.list).",
                "username": "Username; resolved to UUID when id is absent.",
            },
            "output_shape": "``{id, username, logged_out}`` — no credential material.",
        },
        effect="change",
        deletes=True,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=True,
        credential="none",
        caller_address=False,
    ),
)
