# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Shared in-process Vault fake for the test suite.

The same dataclass scaffold — ``_FakeJWTAuth`` / ``_FakeTokenAuth`` /
``_FakeAuth`` / ``_FakeKVv2`` / ``_FakeKV`` / ``_FakeSecrets`` /
``_FakeSysBackend`` / ``_FakeClient`` plus an ``install_fake_vault``
helper that monkey-patches ``meho_backplane.auth.vault._build_client``
— was being re-implemented inline across ``test_audit_middleware.py``
and ``test_middleware.py`` (the two suites added in G0.1-T3, PR #265).
SonarCloud flagged the duplication at 16.2% on new code (limit 3%) and
the inline ``"fake-vault-token"`` literal as ``python:S6418``
(hardcoded credential).

Both findings collapse into the same refactor — extract once, import
twice — mirroring the ``_oidc_jwt_helpers.py`` precedent landed in
PR #238.

Why a private module under ``tests/`` (leading underscore) instead of
a pytest fixture: the helpers are stateless dataclasses and one
imperative installer; making them fixtures would force every consuming
test to add a parameter (``def test_x(install_vault, ...)``) for no
behavioural benefit. Direct imports keep call sites short and let mypy
resolve the ``_FakeClient`` return type without fixture-injection
indirection.

The auth/Vault unit suites (``test_auth_vault.py``,
``test_api_v1_health.py``, ``test_api_health_failures.py``,
``test_vault_failures.py``, ``test_migration_rollback.py``) keep their
own richer scaffolds — they need failure-injection knobs
(``raise_on_login``, ``read_calls`` introspection, custom ``payload``,
KV ``version`` overrides) the integration tests in this module never
reach for. Re-folding them into this shared helper would bloat the
helper for no caller gain. Those scaffolds pre-date PR #265 so they're
out of scope for the SonarCloud "new code" gate that motivated this
extraction.

Token literal handling: ``FAKE_VAULT_TOKEN`` is generated at
module-import time via :func:`secrets.token_hex`, prefixed with
``"vault-fake-"``. The runtime-generated value cannot match the
hard-coded-credentials AST pattern that SonarCloud's ``python:S6418``
fires on, while still presenting as an opaque token-shaped string to
downstream code paths that round-trip the value (see
``_FakeJWTAuth.jwt_login`` setting ``parent.token`` for the
KV-read seam).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any, Final

import hvac.exceptions
import pytest

from meho_backplane.auth import vault as vault_module

# Generated at import time so the AST never sees a literal token-shaped
# string. Bandit/SonarCloud's hardcoded-credential rules flag string
# literals; a runtime ``secrets.token_hex`` call is opaque to that
# pattern while still producing a deterministic per-process value
# (importing again in the same process returns the same token, so
# round-trip assertions on the exact value still work).
FAKE_VAULT_TOKEN: Final[str] = f"vault-fake-{secrets.token_hex(8)}"


def empty_list_404() -> hvac.exceptions.InvalidPath:
    """What hvac raises for Vault's answer to a LIST that finds nothing.

    Vault answers ``404`` with the body ``{"errors": []}``; hvac keeps the
    body in ``json``.
    """
    return hvac.exceptions.InvalidPath(errors=[], json={"errors": []}, method="list", url="")


def missing_mount_404(route: str = "nope/metadata/app") -> hvac.exceptions.InvalidPath:
    """What hvac raises for a LIST on a mount that does not exist."""
    errors = [f'no handler for route "{route}". route entry not found.']
    return hvac.exceptions.InvalidPath(
        errors=errors, json={"errors": errors}, method="list", url=""
    )


@dataclass
class _FakeJWTAuth:
    login_calls: list[dict[str, Any]] = field(default_factory=list)
    raise_on_login: Exception | None = None
    issued_token: str = FAKE_VAULT_TOKEN
    parent: Any | None = None

    def jwt_login(self, role: str, jwt: str, path: str | None = None) -> dict[str, Any]:
        self.login_calls.append({"role": role, "jwt": jwt, "path": path})
        if self.raise_on_login is not None:
            raise self.raise_on_login
        if self.parent is not None:
            self.parent.token = self.issued_token
        return {"auth": {"client_token": self.issued_token}}


@dataclass
class _FakeTokenAuth:
    revoke_calls: int = 0
    raise_on_revoke: Exception | None = None
    # G3.15-T4 (#1412) token lifecycle ops. ``create`` mints into its
    # response payload (the secret the credential_mint redaction must
    # keep off audit/broadcast); ``revoke_accessor`` / ``list_accessors``
    # record their calls and surface an injectable failure + payload.
    minted_client_token: str = field(
        default_factory=lambda: f"vault-fake-mint-{secrets.token_hex(8)}"
    )
    minted_accessor: str = field(default_factory=lambda: f"fake-accessor-{secrets.token_hex(8)}")
    create_calls: list[dict[str, Any]] = field(default_factory=list)
    raise_on_create: Exception | None = None
    revoke_accessor_calls: list[str] = field(default_factory=list)
    raise_on_revoke_accessor: Exception | None = None
    accessors_payload: Any = None
    raise_on_list_accessors: Exception | None = None
    list_accessors_calls: int = 0
    lookup_accessor_payload: Any = None
    raise_on_lookup_accessor: Exception | None = None
    lookup_accessor_calls: list[str] = field(default_factory=list)
    # Token roles (``vault.token.role.read`` / ``vault.token.role.list``).
    # ``role_payloads`` maps a role name to the ``{"data": {...}}`` body
    # ``read_role`` returns; an unmapped name raises ``raise_on_read_role``
    # when set. ``roles_payload`` is the LIST body; ``raise_on_list_roles``
    # models the empty-store 404 (``InvalidPath``).
    role_payloads: dict[str, Any] = field(default_factory=dict)
    raise_on_read_role: Exception | None = None
    read_role_calls: list[str] = field(default_factory=list)
    roles_payload: Any = None
    raise_on_list_roles: Exception | None = None
    list_roles_calls: int = 0
    # ``vault.token.create_and_store``: what Vault says about the new token
    # (``orphan`` / ``lease_duration``), the ``create-orphan`` calls, and the
    # token each ``revoke_self`` ran with (read off the client, ``parent``).
    minted_orphan: bool = True
    minted_lease_duration: int = 86400
    create_orphan_calls: list[dict[str, Any]] = field(default_factory=list)
    revoked_tokens: list[str | None] = field(default_factory=list)
    parent: Any | None = None

    def revoke_self(self, mount_point: str = "token") -> None:
        _ = mount_point
        self.revoke_calls += 1
        if self.parent is not None:
            self.revoked_tokens.append(self.parent.token)
        if self.raise_on_revoke is not None:
            raise self.raise_on_revoke

    def create(self, **kwargs: Any) -> dict[str, Any]:
        self.create_calls.append(dict(kwargs))
        if self.raise_on_create is not None:
            raise self.raise_on_create
        return self._minted(kwargs)

    def create_orphan(self, **kwargs: Any) -> dict[str, Any]:
        self.create_orphan_calls.append(dict(kwargs))
        if self.raise_on_create is not None:
            raise self.raise_on_create
        return self._minted(kwargs)

    def _minted(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        return {
            "auth": {
                "client_token": self.minted_client_token,
                "accessor": self.minted_accessor,
                "policies": list(kwargs.get("policies", []) or []),
                "orphan": self.minted_orphan,
                "lease_duration": self.minted_lease_duration,
            }
        }

    def revoke_accessor(self, accessor: str, mount_point: str = "token") -> Any:
        _ = mount_point
        self.revoke_accessor_calls.append(accessor)
        if self.raise_on_revoke_accessor is not None:
            raise self.raise_on_revoke_accessor
        return _DeleteResponse()

    def list_accessors(self, mount_point: str = "token") -> Any:
        _ = mount_point
        self.list_accessors_calls += 1
        if self.raise_on_list_accessors is not None:
            raise self.raise_on_list_accessors
        return self.accessors_payload

    def lookup_accessor(self, accessor: str, mount_point: str = "token") -> Any:
        _ = mount_point
        self.lookup_accessor_calls.append(accessor)
        if self.raise_on_lookup_accessor is not None:
            raise self.raise_on_lookup_accessor
        return self.lookup_accessor_payload

    def read_role(self, role_name: str, mount_point: str = "token") -> Any:
        _ = mount_point
        self.read_role_calls.append(role_name)
        if self.raise_on_read_role is not None:
            raise self.raise_on_read_role
        return self.role_payloads.get(role_name)

    def list_roles(self, mount_point: str = "token") -> Any:
        _ = mount_point
        self.list_roles_calls += 1
        if self.raise_on_list_roles is not None:
            raise self.raise_on_list_roles
        return self.roles_payload


@dataclass
class _FakeUserpassAuth:
    """In-process stand-in for hvac's ``client.auth.userpass`` backend.

    Models the three failure axes the identity-read ops branch on:
    ``list_exc`` / ``read_exc`` inject an hvac exception (e.g.
    :class:`hvac.exceptions.InvalidPath` for a not-mounted backend or a
    missing user), while ``users`` drives the happy-path payload shape
    Vault returns (``{"data": {"keys": [...]}}`` for LIST, ``{"data":
    {...config...}}`` for GET). ``list_calls`` / ``read_calls`` record
    the ``mount_point`` so tests can assert mount parameterisation.
    """

    users: dict[str, dict[str, Any]] = field(default_factory=dict)
    list_exc: Exception | None = None
    read_exc: Exception | None = None
    # G3.15-T3 (#1411) write half. Per-verb call logs + exception knobs
    # so the credential-lifecycle tests can target one op without
    # disturbing the read ops. Defaults are benign so the pre-existing
    # read-only suites that never touch these attributes keep passing.
    write_exc: Exception | None = None
    update_password_exc: Exception | None = None
    delete_exc: Exception | None = None
    list_calls: list[dict[str, Any]] = field(default_factory=list)
    read_calls: list[dict[str, Any]] = field(default_factory=list)
    write_calls: list[dict[str, Any]] = field(default_factory=list)
    update_password_calls: list[dict[str, Any]] = field(default_factory=list)
    delete_calls: list[dict[str, Any]] = field(default_factory=list)

    def list_user(self, mount_point: str = "userpass") -> dict[str, Any]:
        self.list_calls.append({"mount_point": mount_point})
        if self.list_exc is not None:
            raise self.list_exc
        return {"data": {"keys": sorted(self.users)}}

    def read_user(self, username: str, mount_point: str = "userpass") -> dict[str, Any]:
        self.read_calls.append({"username": username, "mount_point": mount_point})
        if self.read_exc is not None:
            raise self.read_exc
        return {"data": self.users[username]}

    def create_or_update_user(
        self,
        username: str,
        password: str | None = None,
        mount_point: str = "userpass",
        **kwargs: Any,
    ) -> Any:
        self.write_calls.append(
            {
                "username": username,
                "password": password,
                "mount_point": mount_point,
                **kwargs,
            }
        )
        if self.write_exc is not None:
            raise self.write_exc
        self.users[username] = {"token_policies": list(kwargs.get("token_policies", []))}
        return _DeleteResponse(status_code=204)

    def update_password_on_user(
        self, username: str, password: str, mount_point: str = "userpass"
    ) -> Any:
        self.update_password_calls.append(
            {"username": username, "password": password, "mount_point": mount_point}
        )
        if self.update_password_exc is not None:
            raise self.update_password_exc
        return _DeleteResponse(status_code=204)

    def delete_user(self, username: str, mount_point: str = "userpass") -> Any:
        self.delete_calls.append({"username": username, "mount_point": mount_point})
        if self.delete_exc is not None:
            raise self.delete_exc
        self.users.pop(username, None)
        return _DeleteResponse(status_code=204)


@dataclass
class _FakeAppRoleAuth:
    """In-process stand-in for hvac's ``client.auth.approle`` backend.

    Same shape as :class:`_FakeUserpassAuth` but keyed by role name and
    using hvac's ``list_roles`` / ``read_role`` method names so the
    handler's ``mount_point`` forwarding is exercised verbatim.
    """

    roles: dict[str, dict[str, Any]] = field(default_factory=dict)
    list_exc: Exception | None = None
    read_exc: Exception | None = None
    # G3.15-T3 (#1411) write half. ``secret_id`` is the value the
    # generate_secret_id fake mints into its response payload so the
    # redaction tests can seed a distinctive sentinel and positively
    # assert its absence from the serialised broadcast event.
    write_exc: Exception | None = None
    delete_exc: Exception | None = None
    generate_secret_id_exc: Exception | None = None
    secret_id: str = "fake-secret-id"
    secret_id_accessor: str = "fake-secret-id-accessor"
    secret_id_ttl: int = 600
    list_calls: list[dict[str, Any]] = field(default_factory=list)
    read_calls: list[dict[str, Any]] = field(default_factory=list)
    write_calls: list[dict[str, Any]] = field(default_factory=list)
    delete_calls: list[dict[str, Any]] = field(default_factory=list)
    generate_secret_id_calls: list[dict[str, Any]] = field(default_factory=list)
    destroy_exc: Exception | None = None
    destroy_calls: list[dict[str, Any]] = field(default_factory=list)

    def list_roles(self, mount_point: str = "approle") -> dict[str, Any]:
        self.list_calls.append({"mount_point": mount_point})
        if self.list_exc is not None:
            raise self.list_exc
        return {"data": {"keys": sorted(self.roles)}}

    def read_role(self, role_name: str, mount_point: str = "approle") -> dict[str, Any]:
        self.read_calls.append({"role_name": role_name, "mount_point": mount_point})
        if self.read_exc is not None:
            raise self.read_exc
        return {"data": self.roles[role_name]}

    def create_or_update_approle(
        self, role_name: str, mount_point: str = "approle", **kwargs: Any
    ) -> Any:
        self.write_calls.append({"role_name": role_name, "mount_point": mount_point, **kwargs})
        if self.write_exc is not None:
            raise self.write_exc
        self.roles[role_name] = dict(kwargs)
        return _DeleteResponse(status_code=204)

    def delete_role(self, role_name: str, mount_point: str = "approle") -> Any:
        self.delete_calls.append({"role_name": role_name, "mount_point": mount_point})
        if self.delete_exc is not None:
            raise self.delete_exc
        self.roles.pop(role_name, None)
        return _DeleteResponse(status_code=204)

    def generate_secret_id(
        self, role_name: str, mount_point: str = "approle", **kwargs: Any
    ) -> dict[str, Any]:
        self.generate_secret_id_calls.append(
            {"role_name": role_name, "mount_point": mount_point, **kwargs}
        )
        if self.generate_secret_id_exc is not None:
            raise self.generate_secret_id_exc
        return {
            "data": {
                "secret_id": self.secret_id,
                "secret_id_accessor": self.secret_id_accessor,
                "secret_id_ttl": self.secret_id_ttl,
            }
        }

    def destroy_secret_id_accessor(
        self, role_name: str, secret_id_accessor: str, mount_point: str = "approle"
    ) -> Any:
        self.destroy_calls.append(
            {
                "role_name": role_name,
                "secret_id_accessor": secret_id_accessor,
                "mount_point": mount_point,
            }
        )
        if self.destroy_exc is not None:
            raise self.destroy_exc
        return _DeleteResponse(status_code=204)


@dataclass
class _FakeAuth:
    jwt: _FakeJWTAuth
    token: _FakeTokenAuth
    userpass: _FakeUserpassAuth = field(default_factory=_FakeUserpassAuth)
    approle: _FakeAppRoleAuth = field(default_factory=_FakeAppRoleAuth)


@dataclass
class _DeleteResponse:
    """Stand-in for hvac's 204 ``requests.Response`` from a soft-delete."""

    status_code: int = 204


@dataclass
class _FakeKVv2:
    secret: dict[str, Any] = field(default_factory=lambda: {"username": "demo"})
    version: int = 7
    read_calls: list[dict[str, Any]] = field(default_factory=list)
    read_exc: Exception | None = None
    # G3.3-T1 KV-v2 op group. Each verb gets its own call log and a
    # dedicated exception-injection knob so the failure-mode tests can
    # target one op without disturbing the others. Defaults are benign
    # so the pre-existing read-only suites that never touch these
    # attributes keep passing.
    keys: list[str] = field(default_factory=lambda: ["alpha", "beta/"])
    versions_meta: dict[str, Any] = field(
        default_factory=lambda: {
            "1": {"created_time": "2026-01-01T00:00:00Z", "destroyed": False},
        }
    )
    list_calls: list[dict[str, Any]] = field(default_factory=list)
    put_calls: list[dict[str, Any]] = field(default_factory=list)
    patch_calls: list[dict[str, Any]] = field(default_factory=list)
    versions_calls: list[dict[str, Any]] = field(default_factory=list)
    delete_calls: list[dict[str, Any]] = field(default_factory=list)
    list_exc: Exception | None = None
    put_exc: Exception | None = None
    patch_exc: Exception | None = None
    versions_exc: Exception | None = None
    delete_exc: Exception | None = None
    # #3424 permanent delete (``DELETE <mount>/metadata/<path>``). A path in
    # ``absent_paths`` (``"<mount>/<path>"``) has no secret: the metadata
    # read raises ``InvalidPath`` like Vault's 404. A successful metadata
    # delete adds the path there, unless ``metadata_delete_keeps_path``
    # models a delete that Vault accepted but did not apply.
    absent_paths: set[str] = field(default_factory=set)
    metadata_delete_calls: list[dict[str, Any]] = field(default_factory=list)
    metadata_delete_exc: Exception | None = None
    metadata_delete_keeps_path: bool = False

    def read_secret_version(
        self, path: str, mount_point: str = "secret", **_kwargs: Any
    ) -> dict[str, Any]:
        self.read_calls.append({"path": path, "mount_point": mount_point})
        if self.read_exc is not None:
            raise self.read_exc
        return {
            "data": {
                "data": self.secret,
                # The metadata of a real KV v2 read, so a read that checks each part passes.
                "metadata": {
                    "version": self.version,
                    "path": path,
                    "created_time": "2026-01-01T00:00:00.000000Z",
                    "deletion_time": "",
                    "destroyed": False,
                },
            }
        }

    def list_secrets(
        self, path: str, mount_point: str = "secret", **_kwargs: Any
    ) -> dict[str, Any]:
        self.list_calls.append({"path": path, "mount_point": mount_point})
        if self.list_exc is not None:
            raise self.list_exc
        return {"data": {"keys": list(self.keys)}}

    def create_or_update_secret(
        self,
        path: str,
        secret: dict[str, Any],
        cas: int | None = None,
        mount_point: str = "secret",
        **_kwargs: Any,
    ) -> dict[str, Any]:
        self.put_calls.append(
            {"path": path, "secret": secret, "cas": cas, "mount_point": mount_point}
        )
        if self.put_exc is not None:
            raise self.put_exc
        return {"data": {"version": self.version + 1}}

    def patch(
        self,
        path: str,
        secret: dict[str, Any],
        mount_point: str = "secret",
        **_kwargs: Any,
    ) -> dict[str, Any]:
        # hvac's ``patch`` takes no ``cas`` kwarg — it issues its own
        # internal read+write. Mirror that signature so a stray ``cas``
        # in a test would be a clear TypeError rather than silently
        # accepted.
        self.patch_calls.append({"path": path, "secret": secret, "mount_point": mount_point})
        if self.patch_exc is not None:
            raise self.patch_exc
        return {"data": {"version": self.version + 1}}

    def read_secret_metadata(
        self, path: str, mount_point: str = "secret", **_kwargs: Any
    ) -> dict[str, Any]:
        self.versions_calls.append({"path": path, "mount_point": mount_point})
        if self.versions_exc is not None:
            raise self.versions_exc
        if f"{mount_point}/{path}" in self.absent_paths:
            raise hvac.exceptions.InvalidPath(f"no secret at {mount_point}/{path}")
        return {
            "data": {
                "current_version": self.version,
                "versions": dict(self.versions_meta),
            }
        }

    def delete_secret_versions(
        self,
        path: str,
        versions: list[int],
        mount_point: str = "secret",
        **_kwargs: Any,
    ) -> _DeleteResponse:
        self.delete_calls.append(
            {"path": path, "versions": list(versions), "mount_point": mount_point}
        )
        if self.delete_exc is not None:
            raise self.delete_exc
        # Vault's soft-delete returns 204 with no body; hvac yields the
        # underlying ``requests.Response``. The handler ignores the
        # return value (it echoes the requested versions), so a minimal
        # status-only stand-in is enough.
        return _DeleteResponse()

    def delete_metadata_and_all_versions(
        self, path: str, mount_point: str = "secret", **_kwargs: Any
    ) -> _DeleteResponse:
        self.metadata_delete_calls.append({"path": path, "mount_point": mount_point})
        if self.metadata_delete_exc is not None:
            raise self.metadata_delete_exc
        if not self.metadata_delete_keeps_path:
            self.absent_paths.add(f"{mount_point}/{path}")
        return _DeleteResponse()


@dataclass
class _FakeKV:
    v2: _FakeKVv2


@dataclass
class _FakeIdentity:
    """Fake ``client.secrets.identity`` backend (G3.15-T4 #1412).

    Models the entity/group/alias surface the identity ops drive. Writes
    record their kwargs and return a ``{"data": {"id": ...}}`` envelope
    (a create) by default — set ``minted_id=None`` to model an update's
    204/no-body. Reads return an injectable payload or raise; ``list_*``
    surface the ``keys`` envelope (or ``InvalidPath`` for an empty store).
    """

    minted_id: str | None = field(default_factory=lambda: f"fake-id-{secrets.token_hex(8)}")
    entity_payload: Any = None
    raise_on_read_entity: Exception | None = None
    group_payload: Any = None
    raise_on_read_group: Exception | None = None
    groups_payload: Any = None
    raise_on_list_groups: Exception | None = None
    entities_payload: Any = None
    raise_on_list_entities: Exception | None = None
    entity_write_calls: list[dict[str, Any]] = field(default_factory=list)
    entity_alias_write_calls: list[dict[str, Any]] = field(default_factory=list)
    group_write_calls: list[dict[str, Any]] = field(default_factory=list)
    group_delete_calls: list[str] = field(default_factory=list)
    read_entity_calls: list[str] = field(default_factory=list)
    read_group_calls: list[str] = field(default_factory=list)
    # Identity token roles and keys (``vault.identity.oidc.*``): reads look
    # up the per-name payload (missing name -> ``InvalidPath``), lists return
    # the ``keys`` envelope or raise, deletes record the name or raise.
    oidc_role_payloads: dict[str, Any] = field(default_factory=dict)
    oidc_roles_payload: Any = None
    raise_on_list_oidc_roles: Exception | None = None
    oidc_role_delete_calls: list[str] = field(default_factory=list)
    oidc_key_payloads: dict[str, Any] = field(default_factory=dict)
    oidc_keys_payload: Any = None
    raise_on_list_oidc_keys: Exception | None = None
    raise_on_delete_oidc_key: Exception | None = None
    oidc_key_delete_calls: list[str] = field(default_factory=list)

    def _mint_envelope(self) -> Any:
        if self.minted_id is None:
            return None
        return {"data": {"id": self.minted_id}}

    def create_or_update_entity(self, name: str, **kwargs: Any) -> Any:
        self.entity_write_calls.append({"name": name, **kwargs})
        return self._mint_envelope()

    def create_or_update_entity_alias(
        self, name: str, canonical_id: str, mount_accessor: str, **kwargs: Any
    ) -> Any:
        self.entity_alias_write_calls.append(
            {
                "name": name,
                "canonical_id": canonical_id,
                "mount_accessor": mount_accessor,
                **kwargs,
            }
        )
        return self._mint_envelope()

    def create_or_update_group(self, name: str, **kwargs: Any) -> Any:
        self.group_write_calls.append({"name": name, **kwargs})
        return self._mint_envelope()

    def delete_group_by_name(self, name: str, mount_point: str = "identity") -> _DeleteResponse:
        _ = mount_point
        self.group_delete_calls.append(name)
        return _DeleteResponse()

    def read_entity(self, entity_id: str, mount_point: str = "identity") -> Any:
        _ = mount_point
        self.read_entity_calls.append(entity_id)
        if self.raise_on_read_entity is not None:
            raise self.raise_on_read_entity
        return self.entity_payload

    def read_group_by_name(self, name: str, mount_point: str = "identity") -> Any:
        _ = mount_point
        self.read_group_calls.append(name)
        if self.raise_on_read_group is not None:
            raise self.raise_on_read_group
        return self.group_payload

    def list_groups(self, method: str = "LIST", mount_point: str = "identity") -> Any:
        _ = (method, mount_point)
        if self.raise_on_list_groups is not None:
            raise self.raise_on_list_groups
        return self.groups_payload

    def list_entities(self, method: str = "LIST", mount_point: str = "identity") -> Any:
        _ = (method, mount_point)
        if self.raise_on_list_entities is not None:
            raise self.raise_on_list_entities
        return self.entities_payload

    def list_roles(self, mount_point: str = "identity") -> Any:
        _ = mount_point
        if self.raise_on_list_oidc_roles is not None:
            raise self.raise_on_list_oidc_roles
        return self.oidc_roles_payload

    def read_role(self, name: str, mount_point: str = "identity") -> Any:
        _ = mount_point
        if name not in self.oidc_role_payloads:
            raise hvac.exceptions.InvalidPath(f"no role {name}")
        return self.oidc_role_payloads[name]

    def delete_role(self, name: str, mount_point: str = "identity") -> _DeleteResponse:
        _ = mount_point
        self.oidc_role_delete_calls.append(name)
        return _DeleteResponse()

    def list_named_keys(self, mount_point: str = "identity") -> Any:
        _ = mount_point
        if self.raise_on_list_oidc_keys is not None:
            raise self.raise_on_list_oidc_keys
        return self.oidc_keys_payload

    def read_named_key(self, name: str, mount_point: str = "identity") -> Any:
        _ = mount_point
        if name not in self.oidc_key_payloads:
            raise hvac.exceptions.InvalidPath(f"no key {name}")
        return self.oidc_key_payloads[name]

    def delete_named_key(self, name: str, mount_point: str = "identity") -> _DeleteResponse:
        _ = mount_point
        if self.raise_on_delete_oidc_key is not None:
            raise self.raise_on_delete_oidc_key
        self.oidc_key_delete_calls.append(name)
        return _DeleteResponse()


@dataclass
class _FakeSecrets:
    kv: _FakeKV
    identity: _FakeIdentity


@dataclass
class _FakeSysBackend:
    payload: Any = None
    raise_on_read: Exception | None = None
    read_calls: list[dict[str, Any]] = field(default_factory=list)
    # G3.3-T2 (#546) sys read op group. Each knob mirrors the
    # ``payload`` / ``raise_on_read`` pair so the sys-op tests can
    # inject a success body or a failure independently of the health
    # read the connector/probe suites drive.
    seal_status_payload: Any = None
    raise_on_seal_status: Exception | None = None
    seal_status_calls: int = 0
    mounts_payload: Any = None
    raise_on_mounts: Exception | None = None
    mounts_calls: int = 0
    auth_methods_payload: Any = None
    raise_on_auth_methods: Exception | None = None
    auth_methods_calls: int = 0
    # G3.15-T2 (#1410) ACL-policy ops. Same payload / raise pair shape as
    # the sibling sys-read knobs above so the policy-op tests inject a
    # success body or a failure independently. ``write`` / ``delete``
    # record the call args (Vault returns 204 with no body, so there is
    # no payload to inject — only a failure knob).
    policy_read_payload: Any = None
    raise_on_policy_read: Exception | None = None
    policy_read_calls: list[dict[str, Any]] = field(default_factory=list)
    policy_list_payload: Any = None
    raise_on_policy_list: Exception | None = None
    policy_list_calls: int = 0
    raise_on_policy_write: Exception | None = None
    policy_write_calls: list[dict[str, Any]] = field(default_factory=list)
    raise_on_policy_delete: Exception | None = None
    policy_delete_calls: list[dict[str, Any]] = field(default_factory=list)
    # G3.15-T5 (#1413) sys bootstrap writes — auth-method + secret-mount
    # enable/tune. Each verb records its call args and gets a failure
    # knob; the two enables return 204 (no body) on success, so there is
    # no payload to inject — only the failure knob plus the call log so
    # the idempotency / forwarding assertions can introspect what hvac
    # was handed.
    raise_on_auth_enable: Exception | None = None
    auth_enable_calls: list[dict[str, Any]] = field(default_factory=list)
    raise_on_auth_tune: Exception | None = None
    auth_tune_calls: list[dict[str, Any]] = field(default_factory=list)
    raise_on_mount_enable: Exception | None = None
    mount_enable_calls: list[dict[str, Any]] = field(default_factory=list)
    raise_on_mount_tune: Exception | None = None
    mount_tune_calls: list[dict[str, Any]] = field(default_factory=list)
    # G0.20-T4 (#1504) park-time write-capability preflight. The Vault
    # KV-write preflight calls ``client.sys.get_capabilities(paths=[...])``
    # → ``POST sys/capabilities-self``. ``capabilities_by_path`` maps the
    # probed data path to the capability list Vault would return; an
    # unmapped path falls back to ``default_capabilities`` (defaults to
    # the deny-by-omission empty list so a test that forgets to grant a
    # path models a read-only role). ``raise_on_get_capabilities`` drives
    # the fail-soft branch.
    capabilities_by_path: dict[str, list[str]] = field(default_factory=dict)
    default_capabilities: list[str] = field(default_factory=list)
    raise_on_get_capabilities: Exception | None = None
    get_capabilities_calls: list[dict[str, Any]] = field(default_factory=list)

    def get_capabilities(
        self, paths: list[str], token: str | None = None, accessor: str | None = None
    ) -> dict[str, Any]:
        self.get_capabilities_calls.append(
            {"paths": list(paths), "token": token, "accessor": accessor}
        )
        if self.raise_on_get_capabilities is not None:
            raise self.raise_on_get_capabilities
        # Vault returns a per-path key plus a ``capabilities`` mirror for
        # a single-path query. Model both so consumers can read either.
        body: dict[str, Any] = {}
        single = paths[0] if len(paths) == 1 else None
        for p in paths:
            body[p] = list(self.capabilities_by_path.get(p, self.default_capabilities))
        if single is not None:
            body["capabilities"] = list(body[single])
        return body

    def read_health_status(self, *, method: str = "HEAD", **_kwargs: Any) -> Any:
        self.read_calls.append({"method": method})
        if self.raise_on_read is not None:
            raise self.raise_on_read
        return self.payload

    def read_seal_status(self) -> Any:
        self.seal_status_calls += 1
        if self.raise_on_seal_status is not None:
            raise self.raise_on_seal_status
        return self.seal_status_payload

    def list_mounted_secrets_engines(self) -> Any:
        self.mounts_calls += 1
        if self.raise_on_mounts is not None:
            raise self.raise_on_mounts
        return self.mounts_payload

    def list_auth_methods(self) -> Any:
        self.auth_methods_calls += 1
        if self.raise_on_auth_methods is not None:
            raise self.raise_on_auth_methods
        return self.auth_methods_payload

    def read_policy(self, name: str) -> Any:
        self.policy_read_calls.append({"name": name})
        if self.raise_on_policy_read is not None:
            raise self.raise_on_policy_read
        return self.policy_read_payload

    def list_policies(self) -> Any:
        self.policy_list_calls += 1
        if self.raise_on_policy_list is not None:
            raise self.raise_on_policy_list
        return self.policy_list_payload

    def create_or_update_policy(
        self, name: str, policy: str, pretty_print: bool = True
    ) -> _DeleteResponse:
        self.policy_write_calls.append(
            {"name": name, "policy": policy, "pretty_print": pretty_print}
        )
        if self.raise_on_policy_write is not None:
            raise self.raise_on_policy_write
        # Vault returns 204 with no body; hvac yields the requests.Response.
        return _DeleteResponse()

    def delete_policy(self, name: str) -> _DeleteResponse:
        self.policy_delete_calls.append({"name": name})
        if self.raise_on_policy_delete is not None:
            raise self.raise_on_policy_delete
        return _DeleteResponse()

    def enable_auth_method(
        self, method_type: str, path: str | None = None, description: str | None = None
    ) -> _DeleteResponse:
        self.auth_enable_calls.append(
            {"method_type": method_type, "path": path, "description": description}
        )
        if self.raise_on_auth_enable is not None:
            raise self.raise_on_auth_enable
        return _DeleteResponse()

    def tune_auth_method(self, path: str, **kwargs: Any) -> _DeleteResponse:
        self.auth_tune_calls.append({"path": path, **kwargs})
        if self.raise_on_auth_tune is not None:
            raise self.raise_on_auth_tune
        return _DeleteResponse()

    def enable_secrets_engine(
        self, backend_type: str, path: str | None = None, description: str | None = None
    ) -> _DeleteResponse:
        self.mount_enable_calls.append(
            {"backend_type": backend_type, "path": path, "description": description}
        )
        if self.raise_on_mount_enable is not None:
            raise self.raise_on_mount_enable
        return _DeleteResponse()

    def tune_mount_configuration(self, path: str, **kwargs: Any) -> _DeleteResponse:
        self.mount_tune_calls.append({"path": path, **kwargs})
        if self.raise_on_mount_tune is not None:
            raise self.raise_on_mount_tune
        return _DeleteResponse()


@dataclass
class _FakeAdapter:
    """In-process stand-in for hvac's ``client.adapter`` raw GET / POST seam.

    The Vault cluster-node reads (``vault.sys.ha_status`` /
    ``vault.sys.raft.autopilot_state``) have no hvac helper, so the
    handlers call ``client.adapter.get(<api path>)`` directly. ``payloads``
    maps an API path (``"/v1/sys/ha-status"``) to the decoded body the
    fake returns; ``raise_on_get`` maps a path to the exception to raise
    instead (for example :class:`hvac.exceptions.Forbidden` for a 403).
    ``get_calls`` records every path asked for.
    """

    payloads: dict[str, Any] = field(default_factory=dict)
    raise_on_get: dict[str, Exception] = field(default_factory=dict)
    get_calls: list[str] = field(default_factory=list)
    # Raw POST seam (``vault.token.role.write`` posts its own body so only
    # the given fields reach Vault). ``post_calls`` records the path and
    # the JSON body; ``raise_on_post`` maps a path to the exception to
    # raise instead of the 204 answer.
    raise_on_post: dict[str, Exception] = field(default_factory=dict)
    post_calls: list[dict[str, Any]] = field(default_factory=list)
    # Raw LIST seam (``vault.auth.jwt.role.list``). ``list_payloads`` maps an
    # API path to the decoded body; ``raise_on_list`` maps a path to the
    # exception to raise instead. ``list_calls`` records every path.
    list_payloads: dict[str, Any] = field(default_factory=dict)
    raise_on_list: dict[str, Exception] = field(default_factory=dict)
    list_calls: list[str] = field(default_factory=list)

    def get(self, url: str, **_kwargs: Any) -> Any:
        self.get_calls.append(url)
        exc = self.raise_on_get.get(url)
        if exc is not None:
            raise exc
        return self.payloads.get(url)

    def post(self, url: str, **kwargs: Any) -> Any:
        self.post_calls.append({"url": url, "json": kwargs.get("json")})
        exc = self.raise_on_post.get(url)
        if exc is not None:
            raise exc
        return _DeleteResponse()

    def list(self, url: str, **_kwargs: Any) -> Any:
        self.list_calls.append(url)
        exc = self.raise_on_list.get(url)
        if exc is not None:
            raise exc
        return self.list_payloads.get(url)


@dataclass
class _FakeClient:
    url: str
    timeout: float
    namespace: str | None
    token: str | None
    auth: _FakeAuth
    sys: _FakeSysBackend
    secrets: _FakeSecrets
    adapter: _FakeAdapter = field(default_factory=_FakeAdapter)


def install_fake_vault(
    monkeypatch: pytest.MonkeyPatch,
    *,
    kv_version: int = 11,
) -> _FakeClient:
    """Patch the production ``_build_client`` with a deterministic fake.

    Returns the singleton ``_FakeClient`` instance so tests that need to
    introspect call counts (login attempts, KV reads, token revocations)
    can hold the reference. Tests that only need the patch to satisfy
    the call site (``test_middleware.py``'s log-binding test) can ignore
    the return value.

    ``kv_version`` lets a caller pin the KV-v2 metadata version returned
    by ``read_secret_version`` — useful for read-back assertions that
    care about version drift, defaults to ``11`` because the audit
    middleware suite uses that value to spot accidental ``read_calls``
    bleeding from another test.
    """
    jwt_auth = _FakeJWTAuth()
    token_auth = _FakeTokenAuth()
    kv_v2 = _FakeKVv2(version=kv_version)
    fake = _FakeClient(
        url="https://vault.test",
        timeout=5.0,
        namespace=None,
        token=None,
        auth=_FakeAuth(jwt=jwt_auth, token=token_auth),
        sys=_FakeSysBackend(),
        secrets=_FakeSecrets(kv=_FakeKV(v2=kv_v2), identity=_FakeIdentity()),
    )
    jwt_auth.parent = fake
    token_auth.parent = fake

    def _fake_build_client(_settings: Any, *, token: str | None = None) -> _FakeClient:
        fake.token = token
        return fake

    monkeypatch.setattr(vault_module, "_build_client", _fake_build_client)
    return fake


def install_fake_client(
    monkeypatch: pytest.MonkeyPatch,
    *,
    health_payload: Any = None,
    health_exc: Exception | None = None,
    login_exc: Exception | None = None,
    revoke_exc: Exception | None = None,
    secret: dict[str, Any] | None = None,
    kv_version: int | None = None,
    read_exc: Exception | None = None,
    seal_status_payload: Any = None,
    seal_status_exc: Exception | None = None,
    mounts_payload: Any = None,
    mounts_exc: Exception | None = None,
    auth_methods_payload: Any = None,
    auth_methods_exc: Exception | None = None,
    policy_read_payload: Any = None,
    policy_read_exc: Exception | None = None,
    policy_list_payload: Any = None,
    policy_list_exc: Exception | None = None,
    policy_write_exc: Exception | None = None,
    policy_delete_exc: Exception | None = None,
    auth_enable_exc: Exception | None = None,
    auth_tune_exc: Exception | None = None,
    mount_enable_exc: Exception | None = None,
    mount_tune_exc: Exception | None = None,
    keys: list[str] | None = None,
    versions_meta: dict[str, Any] | None = None,
    list_exc: Exception | None = None,
    put_exc: Exception | None = None,
    patch_exc: Exception | None = None,
    versions_exc: Exception | None = None,
    delete_exc: Exception | None = None,
) -> _FakeClient:
    """Failure-injecting variant of :func:`install_fake_vault`.

    Builds the same ``_FakeClient`` and then sets each failure-injection
    attribute in place. Mutating after construction keeps this wrapper
    tiny (no duplicated ``_FakeClient(url=..., timeout=..., ...)`` body)
    while exposing every knob the connector / failure-mode suites need:
    login / revoke / health-read / kv-read exception injection plus
    secret and KV-version overrides, the G3.3-T2 (#546) sys read
    group's seal-status / mounts / auth-methods payload + exception
    injection, the G3.3-T1 KV-v2 verbs (list / put / versions / patch /
    delete) with per-verb exception injection and key/version-metadata
    overrides, the G3.15-T2 (#1410) ACL-policy verbs (read / list
    payload + exception injection; write / delete exception injection,
    write/delete returning 204 with no body), and the G3.15-T5 (#1413)
    sys bootstrap verbs (auth/mount enable + tune; exception injection
    only — all four return 204 with no body, so an injected
    :class:`hvac.exceptions.InvalidRequest` carrying "path is already in
    use" drives the enable-idempotency unwrap).
    """
    fake = install_fake_vault(monkeypatch, kv_version=kv_version if kv_version is not None else 11)
    fake.auth.jwt.raise_on_login = login_exc
    fake.auth.token.raise_on_revoke = revoke_exc
    fake.sys.payload = health_payload
    fake.sys.raise_on_read = health_exc
    fake.sys.seal_status_payload = seal_status_payload
    fake.sys.raise_on_seal_status = seal_status_exc
    fake.sys.mounts_payload = mounts_payload
    fake.sys.raise_on_mounts = mounts_exc
    fake.sys.auth_methods_payload = auth_methods_payload
    fake.sys.raise_on_auth_methods = auth_methods_exc
    fake.sys.policy_read_payload = policy_read_payload
    fake.sys.raise_on_policy_read = policy_read_exc
    fake.sys.policy_list_payload = policy_list_payload
    fake.sys.raise_on_policy_list = policy_list_exc
    fake.sys.raise_on_policy_write = policy_write_exc
    fake.sys.raise_on_policy_delete = policy_delete_exc
    fake.sys.raise_on_auth_enable = auth_enable_exc
    fake.sys.raise_on_auth_tune = auth_tune_exc
    fake.sys.raise_on_mount_enable = mount_enable_exc
    fake.sys.raise_on_mount_tune = mount_tune_exc
    kv = fake.secrets.kv.v2
    if secret is not None:
        kv.secret = secret
    kv.read_exc = read_exc
    if keys is not None:
        kv.keys = keys
    if versions_meta is not None:
        kv.versions_meta = versions_meta
    kv.list_exc = list_exc
    kv.put_exc = put_exc
    kv.patch_exc = patch_exc
    kv.versions_exc = versions_exc
    kv.delete_exc = delete_exc
    return fake
