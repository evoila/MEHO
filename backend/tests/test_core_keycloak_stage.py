# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The realm stage of the built-in core's ``bootstrap`` Job (#4043).

The stage runs here against a fake Keycloak that answers the Admin REST
calls the stage makes, seeded the way ``--import-realm`` seeds a fresh
install from the real realm file, and against a fake Secret store. The chart
side is covered by ``test_chart_core_bootstrap.py``; a real Keycloak by
``tests/integration/test_core_bootstrap_keycloak.py``.
"""

from __future__ import annotations

import copy
import json
import re
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx
import pytest
from pydantic import ValidationError

from meho_backplane.core import bootstrap as core_bootstrap
from meho_backplane.core import keycloak as core_keycloak
from meho_backplane.core.keycloak import (
    ADMIN_SECRET_ENV,
    BOOTSTRAP_ID_ENV,
    BOOTSTRAP_SECRET_ENV,
    PLAN_ENV,
    HttpAdmin,
    Plan,
    RealmStageError,
    Reply,
    finish_realm,
    load_plan,
    load_realm_file,
)
from meho_backplane.core.keycloak_flows import (
    NO_FLOW_RIGHT,
    bound_clients,
    stage_flows,
    stage_levels,
)

_REALM_FILE = (
    Path(__file__).resolve().parents[2]
    / "deploy"
    / "charts"
    / "meho"
    / "charts"
    / "keycloak"
    / "files"
    / "meho-realm.json"
)
_ROLE_GROUPS = {
    "MEHO-Readers",
    "MEHO-Operators",
    "MEHO-Admins",
}
_ALNUM_32 = re.compile(r"^[A-Za-z0-9]{32}$")
_TENANT = "3f1c2a7e-9b4d-4e2a-8c1f-5d6e7f8a9b0c"
_CI_TENANT = "9a7b6c5d-4e3f-4a2b-8c1d-0e9f8a7b6c5d"
_LAB_B = "5d0f7a3e-1c2b-4e8d-9f6a-7b3c2d1e0f9a"
_ROLES = ("Readers", "Operators", "Admins")

_ENV = {
    BOOTSTRAP_ID_ENV: "boot-client",
    BOOTSTRAP_SECRET_ENV: "boot-secret-value",
    ADMIN_SECRET_ENV: "admin-secret-value",
    "MEHO_REALM_PUBLIC_URL": "https://meho.test",
    "MEHO_REALM_TENANT_ID": _TENANT,
    "MEHO_REALM_TENANT_NAME": "main",
    "MEHO_REALM_WEB_CLIENT_SECRET": "web-secret-value",
    "MEHO_REALM_CHECK_RUNNER_CLIENT_SECRET": "runner-secret-value",
}


def _plan(realm_file: Path, **overrides: Any) -> Plan:
    return Plan.model_validate(
        {
            "keycloak_url": "http://rel-keycloak:8080/auth",
            "realm_file": str(realm_file),
            "first_login_secret": "rel-core-first-login",
            "admin_username": "admin",
            "console_admin_secret": "rel-core-console-admin",
            "console_admin_username": "console-admin",
            **overrides,
        }
    )


class FakeStore:
    def __init__(self, existing: Mapping[str, Mapping[str, str]] | None = None) -> None:
        self.secrets: dict[str, dict[str, str]] = {k: dict(v) for k, v in (existing or {}).items()}
        self.created: list[str] = []

    async def read_data(self, name: str) -> dict[str, str] | None:
        data = self.secrets.get(name)
        return None if data is None else dict(data)

    async def create(self, name: str, data: Mapping[str, str], secret_type: str) -> bool:
        if name in self.secrets:
            return False
        self.secrets[name] = dict(data)
        self.created.append(name)
        return True


class FakeKeycloak:
    """The Admin REST calls the stage makes, over an in-memory realm."""

    def __init__(
        self,
        *,
        bootstrap: tuple[str, str] | None,
        ignore_secret_updates: bool = False,
        flow_rights: bool = True,
    ):
        self.master_clients: dict[str, dict[str, Any]] = {}
        # Login flows by alias; each has its steps in ``executions``.
        self.flows: dict[str, dict[str, Any]] = {}
        # Step settings by id, and the realm's attributes (with its sign-in levels).
        self.configs: dict[str, dict[str, Any]] = {}
        self.realm_attributes: dict[str, str] = {"frontendUrl": "https://kc.example.invalid"}
        self._add_flow({"alias": "browser", "providerId": "basic-flow", "topLevel": True})
        # Keycloak's built-in browser flow: the recovery code step is off.
        self._add_flow(
            {"alias": "Browser - Conditional 2FA", "providerId": "basic-flow", "topLevel": False}
        )
        self._add_step("browser", None, "Browser - Conditional 2FA")
        self._add_step("Browser - Conditional 2FA", "auth-otp-form", None)
        self._add_step("Browser - Conditional 2FA", "auth-recovery-authn-code-form", None)
        # The required action "Configure OTP", as Keycloak lists it.
        self.totp_action: dict[str, Any] = {
            "alias": "CONFIGURE_TOTP",
            "name": "Configure OTP",
            "providerId": "CONFIGURE_TOTP",
            "enabled": True,
            "defaultAction": False,
            "priority": 10,
            "config": {},
        }
        # False: the account lacks manage-realm, so login flows answer 403.
        self.flow_rights = flow_rights
        # False: the account may read login flows (view-realm) but not change them.
        self.flow_write_rights = True
        # The n-th call to the login flow API answers HTTP 500 once: a run
        # that stops half-way through the flow setup.
        self.fail_flow_call_at: int | None = None
        self.flow_calls = 0
        if bootstrap:
            self.master_clients[bootstrap[0]] = {"id": str(uuid.uuid4()), "secret": bootstrap[1]}
        self.scopes: dict[str, dict[str, Any]] = {}
        self.groups: dict[str, dict[str, Any]] = {}
        self.clients: dict[str, dict[str, Any]] = {}
        self.users: dict[str, dict[str, Any]] = {}
        # Realm master: its users and the client Keycloak makes there for
        # realm meho, whose roles administer realm meho.
        self.master_users: dict[str, dict[str, Any]] = {}
        self.meho_realm_client: dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "clientId": "meho-realm",
            "roles": {
                name: {"id": str(uuid.uuid4()), "name": name, "clientRole": True}
                for name in (
                    "manage-realm",
                    "manage-users",
                    "manage-identity-providers",
                    "impersonation",
                )
            },
        }
        self.calls: list[tuple[str, str]] = []
        self.session: str | None = None
        self.ignore_secret_updates = ignore_secret_updates
        # Usernames of people whose next create fails inside Keycloak.
        self.fail_user_create: set[str] = set()

    def import_realm(self, realm: Mapping[str, Any]) -> None:
        """Seed what Keycloak's ``--import-realm`` creates from the file."""
        for name in ("basic", "roles", "web-origins", "acr", "profile", "email", "offline_access"):
            self.scopes[name] = {"id": str(uuid.uuid4()), "name": name}
        for scope in realm.get("clientScopes", []):
            self.scopes[scope["name"]] = {"id": str(uuid.uuid4()), **copy.deepcopy(scope)}
        for group in realm.get("groups", []):
            self.groups[group["name"]] = {"id": str(uuid.uuid4()), **copy.deepcopy(group)}
        file_ids: dict[str, str] = {}
        for flow in realm.get("authenticationFlows", []):
            file_ids[flow["id"]] = self._add_flow(flow)["id"]
        configs = {item["alias"]: item for item in realm.get("authenticatorConfig", [])}
        for flow in realm.get("authenticationFlows", []):
            for step in flow["authenticationExecutions"]:
                self._add_step(flow["alias"], step.get("authenticator"), step.get("flowAlias"))
                made = self.flows[flow["alias"]]["executions"][-1]
                made["requirement"] = step["requirement"]
                if step.get("authenticatorConfig"):
                    config_id = str(uuid.uuid4())
                    self.configs[config_id] = copy.deepcopy(configs[step["authenticatorConfig"]])
                    made["config"] = config_id
        self.realm_attributes.update(realm.get("attributes", {}))
        for client in realm.get("clients", []):
            client = copy.deepcopy(client)
            overrides = client.get("authenticationFlowBindingOverrides", {})
            for binding, file_id in overrides.items():
                overrides[binding] = file_ids[file_id]
            self._add_client(client)

    def _add_flow(self, flow: Mapping[str, Any]) -> dict[str, Any]:
        made = {
            "id": str(uuid.uuid4()),
            "alias": flow["alias"],
            "providerId": flow["providerId"],
            "topLevel": flow["topLevel"],
            "executions": [],
        }
        self.flows[made["alias"]] = made
        return made

    def _add_step(self, parent: str, authenticator: str | None, flow_alias: str | None) -> None:
        self.flows[parent]["executions"].append(
            {
                "id": str(uuid.uuid4()),
                "authenticator": authenticator,
                "flowAlias": flow_alias,
                "requirement": "DISABLED",
                "config": None,
            }
        )

    def flow_steps(self, alias: str, level: int = 0) -> list[dict[str, Any]]:
        """The steps of a flow as Keycloak lists them: sub-flow steps follow their sub-flow."""
        steps: list[dict[str, Any]] = []
        for step in self.flows[alias]["executions"]:
            if step["flowAlias"]:
                steps.append(
                    {
                        "id": step["id"],
                        "displayName": step["flowAlias"],
                        "authenticationFlow": True,
                        "requirement": step["requirement"],
                        "level": level,
                        "flowId": self.flows[step["flowAlias"]]["id"],
                    }
                )
                steps += self.flow_steps(step["flowAlias"], level + 1)
            else:
                listed = {
                    "id": step["id"],
                    "displayName": f"display of {step['authenticator']}",
                    "providerId": step["authenticator"],
                    "authenticationFlow": False,
                    "requirement": step["requirement"],
                    "level": level,
                }
                if step["config"]:
                    listed["authenticationConfig"] = step["config"]
                steps.append(listed)
        return steps

    def _add_client(self, rep: Mapping[str, Any]) -> str:
        client = copy.deepcopy(dict(rep))
        client["id"] = str(uuid.uuid4())
        for mapper in client.get("protocolMappers", []):
            mapper["id"] = str(uuid.uuid4())
        self.clients[client["clientId"]] = client
        return client["id"]

    def _group_by_id(self, group_id: str) -> dict[str, Any] | None:
        return next((g for g in self.groups.values() if g["id"] == group_id), None)

    def _client_by_id(self, client_id: str) -> dict[str, Any] | None:
        return next((c for c in self.clients.values() if c["id"] == client_id), None)

    def _users(self, realm: str) -> dict[str, dict[str, Any]]:
        return self.master_users if realm == "master" else self.users

    def _master_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        return next((u for u in self.master_users.values() if u["id"] == user_id), None)

    def console_roles(self, username: str) -> list[str]:
        """The ``meho-realm`` roles a master user holds directly."""
        return list(self.master_users[username].get("clientRoles", {}).get("meho-realm", []))

    def state(self) -> dict[str, Any]:
        return copy.deepcopy(
            {
                "master": self.master_clients,
                "scopes": self.scopes,
                "groups": self.groups,
                "clients": self.clients,
                "users": self.users,
                "flows": self.flows,
                "configs": self.configs,
                "realm_attributes": self.realm_attributes,
                "totp_action": self.totp_action,
                "master_users": self.master_users,
            }
        )

    async def realm_ready(self) -> bool:
        return True

    def _accepts(self, realm: str, client_id: str, client_secret: str) -> bool:
        if realm == "master":
            client = self.master_clients.get(client_id)
            return bool(client and client["secret"] == client_secret)
        client = self.clients.get(client_id)
        return bool(
            client
            and client.get("serviceAccountsEnabled")
            and client.get("secret") == client_secret
        )

    async def login(self, realm: str, client_id: str, client_secret: str) -> bool:
        if self._accepts(realm, client_id, client_secret):
            self.session = f"{realm}/{client_id}"
            return True
        return False

    async def check_login(self, realm: str, client_id: str, client_secret: str) -> bool:
        return self._accepts(realm, client_id, client_secret)

    async def call(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, str] | None = None,
    ) -> Reply:
        self.calls.append((method, path))
        if self.session is None:
            return Reply(401, {"error": "HTTP 401 Unauthorized"})
        if path.startswith("/admin/realms/master/") and not self.session.startswith("master/"):
            # meho-admin is a client of realm meho: realm master is not its own.
            return Reply(403, {"error": "HTTP 403 Forbidden"})
        params = dict(params or {})
        if path.startswith("/admin/realms/meho/authentication/"):
            self.flow_calls += 1
            if self.flow_calls == self.fail_flow_call_at:
                return Reply(500, {"error": "HTTP 500 Internal Server Error"})
        handler = getattr(self, f"_{method.lower()}")
        result: Reply = handler(path, json, params)
        return result

    def _get(self, path: str, body: Any, params: dict[str, str]) -> Reply:
        if path == "/admin/realms/master/clients" and params["clientId"] == "meho-realm":
            return Reply(200, [copy.deepcopy(self.meho_realm_client)])
        if path == "/admin/realms/master/clients":
            client = self.master_clients.get(params["clientId"])
            return Reply(
                200, [{"id": client["id"], "clientId": params["clientId"]}] if client else []
            )
        if path == "/admin/realms/meho/client-scopes":
            return Reply(200, [{"id": s["id"], "name": s["name"]} for s in self.scopes.values()])
        if path == "/admin/realms/meho/groups":
            assert params == {"search": params["search"], "exact": "true"}
            group = self.groups.get(params["search"])
            return Reply(200, [{"id": group["id"], "name": group["name"]}] if group else [])
        if path == "/admin/realms/meho/clients":
            client = self.clients.get(params["clientId"])
            return Reply(200, [copy.deepcopy(client)] if client else [])
        if match := re.fullmatch(r"/admin/realms/(meho|master)/users", path):
            assert params == {"username": params["username"], "exact": "true"}
            user = self._users(match.group(1)).get(params["username"])
            return Reply(200, [{"id": user["id"], "username": user["username"]}] if user else [])
        if path == "/admin/realms/meho":
            if not self.flow_rights:
                return Reply(403, {"error": "HTTP 403 Forbidden"})
            return Reply(200, {"realm": "meho", "attributes": copy.deepcopy(self.realm_attributes)})
        if path.startswith("/admin/realms/meho/authentication/") and not self.flow_rights:
            return Reply(403, {"error": "HTTP 403 Forbidden"})
        if match := re.fullmatch(r"/admin/realms/meho/authentication/config/([^/]+)", path):
            if match.group(1) not in self.configs:
                return Reply(404, {"error": "Could not find authenticator config"})
            return Reply(200, {"id": match.group(1), **copy.deepcopy(self.configs[match.group(1)])})
        if path == "/admin/realms/meho/authentication/required-actions/CONFIGURE_TOTP":
            if not self.flow_rights:
                return Reply(403, {"error": "HTTP 403 Forbidden"})
            return Reply(200, copy.deepcopy(self.totp_action))
        if path == "/admin/realms/meho/authentication/flows":
            return Reply(
                200,
                [{"id": f["id"], "alias": a} for a, f in self.flows.items() if f["topLevel"]],
            )
        if match := re.fullmatch(
            r"/admin/realms/meho/authentication/flows/([^/]+)/executions", path
        ):
            return Reply(200, self.flow_steps(unquote(match.group(1))))
        if match := re.fullmatch(r"/admin/realms/meho/groups/([^/]+)", path):
            group = self._group_by_id(match.group(1))
            if group is None:
                return Reply(404, {"error": "Could not find group by id"})
            return Reply(200, copy.deepcopy(group))
        if path == f"/admin/realms/master/clients/{self.meho_realm_client['id']}/roles":
            return Reply(200, copy.deepcopy(list(self.meho_realm_client["roles"].values())))
        if match := re.fullmatch(
            r"/admin/realms/master/users/([^/]+)/role-mappings/clients/([^/]+)/composite", path
        ):
            user = self._master_user_by_id(match.group(1))
            assert user is not None and match.group(2) == self.meho_realm_client["id"]
            # Effective roles: direct ones and the ones a group brings.
            names = set(user.get("clientRoles", {}).get("meho-realm", []))
            names |= set(user.get("groupClientRoles", {}).get("meho-realm", []))
            roles = self.meho_realm_client["roles"]
            return Reply(200, [copy.deepcopy(roles[n]) for n in sorted(names)])
        if match := re.fullmatch(r"/admin/realms/meho/clients/([^/]+)(/.*)?", path):
            client = self._client_by_id(match.group(1))
            if client is None:
                return Reply(404, {"error": "Could not find client"})
            match match.group(2):
                case None:
                    return Reply(200, copy.deepcopy(client))
                case "/protocol-mappers/models":
                    return Reply(200, copy.deepcopy(client.get("protocolMappers", [])))
                case "/default-client-scopes" | "/optional-client-scopes" as kind:
                    names = client.get(f"{kind[1:].split('-')[0]}ClientScopes", [])
                    return Reply(200, [{"id": self.scopes[n]["id"], "name": n} for n in names])
        raise AssertionError(f"unexpected GET {path}")

    def _post(self, path: str, body: Any, params: dict[str, str]) -> Reply:
        if path.startswith("/admin/realms/meho/authentication/") and not (
            self.flow_rights and self.flow_write_rights
        ):
            return Reply(403, {"error": "HTTP 403 Forbidden"})
        if path == "/admin/realms/meho/authentication/flows":
            assert body["topLevel"] is True and body["builtIn"] is False
            if body["alias"] in self.flows:
                return Reply(409, {"errorMessage": "Flow already exists"})
            return Reply(201, None, f"{path}/{self._add_flow(body)['id']}")
        if match := re.fullmatch(
            r"/admin/realms/meho/authentication/flows/([^/]+)/executions/(execution|flow)", path
        ):
            parent = unquote(match.group(1))
            if match.group(2) == "flow":
                sub = self._add_flow(
                    {"alias": body["alias"], "providerId": body["type"], "topLevel": False}
                )
                self._add_step(parent, None, body["alias"])
                return Reply(201, None, f"/admin/realms/meho/authentication/flows/{sub['id']}")
            self._add_step(parent, body["provider"], None)
            step_id = self.flows[parent]["executions"][-1]["id"]
            return Reply(201, None, f"/admin/realms/meho/authentication/executions/{step_id}")
        if match := re.fullmatch(
            r"/admin/realms/meho/authentication/executions/([^/]+)/config", path
        ):
            step = next(
                st
                for flow in self.flows.values()
                for st in flow["executions"]
                if st["id"] == match.group(1)
            )
            config_id = str(uuid.uuid4())
            self.configs[config_id] = copy.deepcopy(body)
            step["config"] = config_id
            return Reply(201, None, f"/admin/realms/meho/authentication/config/{config_id}")
        if path == "/admin/realms/meho/client-scopes":
            if body["name"] in self.scopes:
                return Reply(409, {"errorMessage": "Client Scope name must be unique"})
            new_id = str(uuid.uuid4())
            self.scopes[body["name"]] = {"id": new_id, **copy.deepcopy(body)}
            return Reply(201, None, f"{path}/{new_id}")
        if path == "/admin/realms/meho/groups":
            if body["name"] in self.groups:
                return Reply(409, {"errorMessage": "Top level group named already exists."})
            new_id = str(uuid.uuid4())
            self.groups[body["name"]] = {"id": new_id, **copy.deepcopy(body)}
            return Reply(201, None, f"{path}/{new_id}")
        if path == "/admin/realms/meho/clients":
            if body["clientId"] in self.clients:
                return Reply(409, {"errorMessage": "Client meho already exists"})
            for name in body.get("defaultClientScopes", []) + body.get("optionalClientScopes", []):
                assert name in self.scopes, name
            known = {f["id"] for f in self.flows.values()}
            assert set((body.get("authenticationFlowBindingOverrides") or {}).values()) <= known
            return Reply(201, None, f"{path}/{self._add_client(body)}")
        if match := re.fullmatch(r"/admin/realms/(meho|master)/users", path):
            users = self._users(match.group(1))
            if body["username"] in users:
                return Reply(409, {"errorMessage": "User exists with same username"})
            # Keycloak joins the groups of a new user in the same request and
            # the same transaction: a failure makes no user at all.
            groups = [p.removeprefix("/") for p in body.get("groups", [])]
            if body["username"] in self.fail_user_create:
                self.fail_user_create.discard(body["username"])
                return Reply(500, {"error": "unknown_error"})
            if any(g not in self.groups for g in groups):
                return Reply(500, {"error": "unknown_error"})
            new_id = str(uuid.uuid4())
            user = {"id": new_id, **copy.deepcopy(body), "groups": groups}
            users[body["username"]] = user
            return Reply(201, None, f"{path}/{new_id}")
        if match := re.fullmatch(
            r"/admin/realms/meho/clients/([^/]+)/protocol-mappers/models", path
        ):
            client = self._client_by_id(match.group(1))
            assert client is not None
            if any(m["name"] == body["name"] for m in client.get("protocolMappers", [])):
                return Reply(409, {"errorMessage": "Protocol mapper exists with same name"})
            mapper = {"id": str(uuid.uuid4()), **copy.deepcopy(body)}
            client.setdefault("protocolMappers", []).append(mapper)
            return Reply(201, None, f"{path}/{mapper['id']}")
        if match := re.fullmatch(
            r"/admin/realms/master/users/([^/]+)/role-mappings/clients/([^/]+)", path
        ):
            user = self._master_user_by_id(match.group(1))
            assert user is not None and match.group(2) == self.meho_realm_client["id"]
            held = user.setdefault("clientRoles", {}).setdefault("meho-realm", [])
            for role in body:
                assert self.meho_realm_client["roles"][role["name"]]["id"] == role["id"]
                assert role["name"] not in held, f"{role['name']} granted twice"
                held.append(role["name"])
            return Reply(204, None)
        raise AssertionError(f"unexpected POST {path}")

    def _put(self, path: str, body: Any, params: dict[str, str]) -> Reply:
        if path == "/admin/realms/meho":
            if not (self.flow_rights and self.flow_write_rights):
                return Reply(403, {"error": "HTTP 403 Forbidden"})
            # Keycloak sets the attributes of the body and drops the others.
            self.realm_attributes = copy.deepcopy(body["attributes"])
            return Reply(204, None)
        if path == "/admin/realms/meho/authentication/required-actions/CONFIGURE_TOTP":
            assert self.flow_rights
            assert body["alias"] == "CONFIGURE_TOTP"
            self.totp_action = copy.deepcopy(body)
            return Reply(204, None)
        if match := re.fullmatch(r"/admin/realms/meho/groups/([^/]+)", path):
            group = self._group_by_id(match.group(1))
            assert group is not None
            assert body["id"] == group["id"]
            assert body["name"] == group["name"]
            # Keycloak replaces the whole attribute map.
            group["attributes"] = copy.deepcopy(body.get("attributes") or {})
            return Reply(204, None)
        if match := re.fullmatch(r"/admin/realms/meho/clients/([^/]+)", path):
            client = self._client_by_id(match.group(1))
            assert client is not None
            assert body["id"] == client["id"]
            if not self.ignore_secret_updates:
                client["secret"] = body.get("secret", client.get("secret"))
            if "authenticationFlowBindingOverrides" in body:
                overrides = body["authenticationFlowBindingOverrides"]
                known = {f["id"] for f in self.flows.values()}
                assert set(overrides.values()) <= known, "Unable to resolve the flow binding"
                client["authenticationFlowBindingOverrides"] = copy.deepcopy(overrides)
            # Keycloak sets each attribute of the body and keeps the others.
            if body.get("attributes"):
                client.setdefault("attributes", {}).update(body["attributes"])
            return Reply(204, None)
        if match := re.fullmatch(
            r"/admin/realms/meho/authentication/flows/([^/]+)/executions", path
        ):
            if not (self.flow_rights and self.flow_write_rights):
                return Reply(403, {"error": "HTTP 403 Forbidden"})
            for flow in self.flows.values():
                for step in flow["executions"]:
                    if step["id"] == body["id"]:
                        step["requirement"] = body["requirement"]
                        return Reply(204, None)
            return Reply(404, {"error": "Illegal execution"})
        if match := re.fullmatch(
            r"/admin/realms/meho/clients/([^/]+)/(default|optional)-client-scopes/([^/]+)", path
        ):
            client = self._client_by_id(match.group(1))
            assert client is not None
            name = next(n for n, s in self.scopes.items() if s["id"] == match.group(3))
            client.setdefault(f"{match.group(2)}ClientScopes", []).append(name)
            return Reply(204, None)
        raise AssertionError(f"unexpected PUT {path}")

    def _delete(self, path: str, body: Any, params: dict[str, str]) -> Reply:
        if match := re.fullmatch(r"/admin/realms/master/clients/([^/]+)", path):
            assert self.session is not None and self.session.startswith("master/")
            for client_id, client in list(self.master_clients.items()):
                if client["id"] == match.group(1):
                    del self.master_clients[client_id]
                    return Reply(204, None)
            return Reply(404, {"error": "Could not find client"})
        raise AssertionError(f"unexpected DELETE {path}")


def _realm_as_imported(realm_file: Path = _REALM_FILE) -> dict[str, Any]:
    return load_realm_file(str(realm_file), _ENV)


def _fresh(*, bootstrap: bool = True, **kwargs: Any) -> FakeKeycloak:
    kc = FakeKeycloak(
        bootstrap=(_ENV[BOOTSTRAP_ID_ENV], _ENV[BOOTSTRAP_SECRET_ENV]) if bootstrap else None,
        **kwargs,
    )
    kc.import_realm(_realm_as_imported())
    return kc


@pytest.fixture
def realm_file() -> Path:
    return _REALM_FILE


async def test_fresh_install_makes_people_sets_secrets_and_removes_the_first_start_account(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    kc = _fresh()
    store = FakeStore()

    await finish_realm(_plan(realm_file), _ENV, kc, store)

    secret = store.secrets["rel-core-first-login"]
    assert set(secret) == {"admin_username", "admin_password"}
    assert secret["admin_username"] == "admin"
    assert _ALNUM_32.match(secret["admin_password"])

    admin = kc.users["admin"]
    assert admin["enabled"] is True
    assert admin["credentials"] == [
        {"type": "password", "value": secret["admin_password"], "temporary": True}
    ]
    assert admin["requiredActions"] == ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]
    assert admin["groups"] == ["MEHO-Admins", "MEHO-Platform-Admins"]
    assert set(kc.users) == {"admin"}, "one person login, and no approver login"

    assert kc.clients["meho-admin"]["secret"] == _ENV[ADMIN_SECRET_ENV]
    assert kc.clients["meho-web"]["secret"] == _ENV["MEHO_REALM_WEB_CLIENT_SECRET"]
    assert (
        kc.clients["meho-check-runner"]["secret"] == (_ENV["MEHO_REALM_CHECK_RUNNER_CLIENT_SECRET"])
    )
    assert kc.master_clients == {}
    assert "meho-ci" not in kc.clients
    out = capfd.readouterr().out
    assert "login: first-start account" in out
    assert "secret rel-core-first-login: created" in out
    assert "user admin: created (in MEHO-Admins, MEHO-Platform-Admins)" in out
    assert "approver" not in out
    assert "first-start account: removed" in out


async def test_each_person_is_in_exactly_one_role_group(realm_file: Path) -> None:
    kc = _fresh()
    await finish_realm(_plan(realm_file), _ENV, kc, FakeStore())

    assert len(_ROLE_GROUPS & set(kc.users["admin"]["groups"])) == 1
    assert "console-admin" not in kc.users, "the console admin is not a user of realm meho"
    assert set(kc.groups) > _ROLE_GROUPS
    assert set(kc.groups["MEHO-Platform-Admins"]["attributes"]) == {"platform_admin"}


async def test_second_run_changes_nothing(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    kc = _fresh()
    store = FakeStore()
    plan = _plan(realm_file)
    await finish_realm(plan, _ENV, kc, store)
    first = kc.state()
    first_secrets = copy.deepcopy(store.secrets)
    kc.calls.clear()
    capfd.readouterr()

    await finish_realm(plan, _ENV, kc, store)

    assert kc.state() == first
    assert store.secrets == first_secrets
    assert store.created == ["rel-core-first-login", "rel-core-console-admin"]
    assert not [c for c in kc.calls if c[0] in ("POST", "DELETE")]
    out = capfd.readouterr().out
    assert "login: meho-admin" in out
    assert "created" not in out
    assert "user admin: kept" in out
    assert "secret rel-core-first-login: kept" in out
    assert "console admin: kept (realm master, out of reach of meho-admin)" in out


async def test_upgrade_adds_what_a_newer_realm_file_brings(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """An older install lacks a scope, a group, a client and a mapper the new file has."""
    old = _realm_as_imported()
    old["clientScopes"] = [s for s in old["clientScopes"] if s["name"] != "mcp:admin"]
    old["groups"] = [g for g in old["groups"] if g["name"] != "MEHO-Platform-Admins"]
    old["clients"] = [c for c in old["clients"] if c["clientId"] != "meho-check-runner"]
    mcp = next(c for c in old["clients"] if c["clientId"] == "meho-mcp")
    mcp["optionalClientScopes"].remove("mcp:admin")
    mcp["protocolMappers"] = [m for m in mcp["protocolMappers"] if m["name"] != "platform-admin"]
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(old)
    kept_mapper_ids = {m["name"]: m["id"] for m in kc.clients["meho-mcp"]["protocolMappers"]}
    kc.users["admin"] = {"id": "u1", "username": "admin", "groups": ["MEHO-Admins"]}

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert "mcp:admin" in kc.scopes
    assert kc.groups["MEHO-Platform-Admins"]["attributes"] == {"platform_admin": ["true"]}
    assert (
        kc.clients["meho-check-runner"]["secret"] == (_ENV["MEHO_REALM_CHECK_RUNNER_CLIENT_SECRET"])
    )
    mcp_now = kc.clients["meho-mcp"]
    assert "mcp:admin" in mcp_now["optionalClientScopes"]
    mappers = {m["name"]: m for m in mcp_now["protocolMappers"]}
    assert mappers["platform-admin"]["config"]["user.attribute"] == "platform_admin"
    for name, mapper_id in kept_mapper_ids.items():
        assert mappers[name]["id"] == mapper_id, "existing mappers are not recreated"
    # Existing people are left alone, even when the first-login Secret is missing.
    assert kc.users["admin"]["groups"] == ["MEHO-Admins"]
    out = capfd.readouterr().out
    assert "client scope mcp:admin: created" in out
    assert "group MEHO-Platform-Admins: created" in out
    assert "client meho-check-runner: created" in out
    assert (
        "client meho-mcp: kept (mapper platform-admin added, optional scope mcp:admin added)" in out
    )
    assert "client meho-web: kept (secret set)" in out
    assert "user admin: kept" in out


_RECOVERY = "auth-recovery-authn-code-form"


def _recovery_requirement(kc: FakeKeycloak) -> str:
    return next(s for s in kc.flow_steps("browser") if s.get("providerId") == _RECOVERY)[
        "requirement"
    ]


async def test_recovery_codes_are_turned_on_in_the_realm(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    kc = _fresh()
    assert kc.totp_action["config"] == {}
    assert _recovery_requirement(kc) == "DISABLED"

    await finish_realm(_plan(realm_file), _ENV, kc, FakeStore())

    assert kc.totp_action["config"] == {"add-recovery-codes": "true"}
    assert kc.totp_action["enabled"] is True, "the rest of the action is kept"
    assert _recovery_requirement(kc) == "ALTERNATIVE"
    assert "recovery codes: set" in capfd.readouterr().out


async def test_second_run_leaves_the_recovery_settings_alone(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    kc = _fresh()
    plan = _plan(realm_file)
    await finish_realm(plan, _ENV, kc, FakeStore())
    kc.calls.clear()
    capfd.readouterr()

    await finish_realm(plan, _ENV, kc, FakeStore())

    assert not [c for c in kc.calls if c[0] == "PUT" and "required-actions" in c[1]]
    assert "recovery codes: kept" in capfd.readouterr().out


async def test_a_recovery_option_set_with_other_options_keeps_them(realm_file: Path) -> None:
    kc = _fresh()
    kc.totp_action["config"] = {"max_auth_age": "300"}

    await finish_realm(_plan(realm_file), _ENV, kc, FakeStore())

    assert kc.totp_action["config"] == {"max_auth_age": "300", "add-recovery-codes": "true"}


async def test_an_older_install_says_how_to_turn_recovery_codes_on(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """An upgrade: the first-start account is gone, ``meho-admin`` lacks ``manage-realm``."""
    kc = _fresh(bootstrap=False, flow_rights=False)
    plan = _plan(realm_file)

    # The stage stops at the login flows, before the recovery codes (#6280).
    with pytest.raises(RealmStageError, match="manage-realm"):
        await finish_realm(plan, _ENV, kc, FakeStore())

    assert kc.totp_action["config"] == {}
    assert _recovery_requirement(kc) == "DISABLED"

    # The page's first way: give meho-admin manage-realm once, run the upgrade again.
    kc.flow_rights = True
    await finish_realm(plan, _ENV, kc, FakeStore())

    assert kc.totp_action["config"] == {"add-recovery-codes": "true"}
    assert _recovery_requirement(kc) == "ALTERNATIVE"
    assert "recovery codes: set" in capfd.readouterr().out


async def test_without_the_right_to_change_login_settings_recovery_codes_are_skipped(
    realm_file: Path, capfd: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An account that may read the login settings but not change them."""
    kc = _fresh()
    call = kc.call

    async def no_writes(method: str, path: str, **kwargs: Any) -> Reply:
        if method == "PUT" and "/authentication/" in path:
            return Reply(403, {"error": "HTTP 403 Forbidden"})
        return await call(method, path, **kwargs)

    monkeypatch.setattr(kc, "call", no_writes)

    await finish_realm(_plan(realm_file), _ENV, kc, FakeStore())

    assert kc.totp_action["config"] == {}
    assert _recovery_requirement(kc) == "DISABLED"
    assert "recovery codes: not set (no right to change login settings); see " in (
        capfd.readouterr().out
    )


async def test_a_browser_flow_without_the_recovery_step_is_reported(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    kc = _fresh()
    kc.flows["Browser - Conditional 2FA"]["executions"].pop()

    await finish_realm(_plan(realm_file), _ENV, kc, FakeStore())

    assert "recovery codes: not set (the browser flow has no recovery code step)" in (
        capfd.readouterr().out
    )


async def test_an_existing_local_account_keeps_its_required_actions(realm_file: Path) -> None:
    kc = _fresh()
    kc.users["admin"] = {"id": "u1", "username": "admin", "requiredActions": []}

    await finish_realm(_plan(realm_file), _ENV, kc, FakeStore())

    assert kc.users["admin"]["requiredActions"] == []


_APPROVAL_FLOW = "meho approval sign-in level"
_LEVEL_FLOW = f"{_APPROVAL_FLOW} - level 2"
_APPROVAL_STEPS = [
    (_LEVEL_FLOW, "CONDITIONAL", 0),
    ("conditional-level-of-authentication", "REQUIRED", 1),
    ("auth-username-password-form", "REQUIRED", 1),
    (f"{_APPROVAL_FLOW} - one-time code", "CONDITIONAL", 1),
    ("conditional-user-configured", "REQUIRED", 2),
    ("auth-otp-form", "REQUIRED", 2),
]
_LEVEL_SETTINGS = {"loa-condition-level": "2", "loa-max-age": "0"}


def _steps(kc: FakeKeycloak, alias: str) -> list[tuple[str, str, int]]:
    return [
        (
            s["displayName"] if s["authenticationFlow"] else s["providerId"],
            s["requirement"],
            s["level"],
        )
        for s in kc.flow_steps(alias)
    ]


def _level_settings(kc: FakeKeycloak) -> dict[str, str]:
    """The settings of the level step of the approval flow."""
    step = kc.flows[_LEVEL_FLOW]["executions"][0]
    assert step["authenticator"] == "conditional-level-of-authentication"
    assert step["config"], "the level step has no settings"
    config: dict[str, str] = kc.configs[step["config"]]["config"]
    return config


def _without_flows(realm: dict[str, Any]) -> dict[str, Any]:
    """*realm* as a realm made before the file had login flows: no flow binds a client."""
    del realm["authenticationFlows"]
    del realm["authenticatorConfig"]
    for client in realm["clients"]:
        if client["clientId"] in ("meho-web", "meho-web-approve"):
            del client["authenticationFlowBindingOverrides"]
    return realm


def _realm_before_the_approval_flow() -> dict[str, Any]:
    old = _without_flows(_realm_as_imported())
    del old["attributes"]["acr.loa.map"]
    old["clients"] = [
        c for c in old["clients"] if c["clientId"] not in ("meho-cli-approve", "meho-web-approve")
    ]
    return old


def test_imported_realm_binds_the_approval_client_to_its_flow() -> None:
    kc = _fresh()

    assert _steps(kc, _APPROVAL_FLOW) == _APPROVAL_STEPS
    assert _level_settings(kc) == _LEVEL_SETTINGS
    overrides = kc.clients["meho-cli-approve"]["authenticationFlowBindingOverrides"]
    assert overrides == {"browser": kc.flows[_APPROVAL_FLOW]["id"]}


async def test_upgrade_adds_the_approval_sign_in_client(capfd: pytest.CaptureFixture[str]) -> None:
    """A running realm from before #5515 gets ``meho-cli-approve`` and its login flow."""
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_before_the_approval_flow())

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    client = kc.clients["meho-cli-approve"]
    assert client["publicClient"] is True
    assert client["attributes"]["oauth2.device.authorization.grant.enabled"] == "false"
    assert client["optionalClientScopes"] == []
    assert client["redirectUris"] == ["http://127.0.0.1:*"]
    assert _steps(kc, _APPROVAL_FLOW) == _APPROVAL_STEPS
    assert _level_settings(kc) == _LEVEL_SETTINGS
    assert client["authenticationFlowBindingOverrides"] == {
        "browser": kc.flows[_APPROVAL_FLOW]["id"]
    }
    assert json.loads(kc.realm_attributes["acr.loa.map"]) == {"meho-approve": 2}
    out = capfd.readouterr().out
    assert f"login flow {_APPROVAL_FLOW}: created" in out
    assert "sign-in levels: set (meho-approve)" in out
    assert "client meho-cli-approve: created" in out
    # The console's approval client comes with it, bound to the same flow (#6282).
    console = kc.clients["meho-web-approve"]
    assert console["publicClient"] is False
    assert console["authenticationFlowBindingOverrides"] == {
        "browser": kc.flows[_APPROVAL_FLOW]["id"]
    }
    assert "client meho-web-approve: created" in out


async def test_upgrade_adds_the_clients_of_the_ai_tools(capfd: pytest.CaptureFixture[str]) -> None:
    """A running realm without ``meho-mcp-code`` and ``meho-mcp-desktop`` gets both.

    They come as copies of ``meho-mcp``: the same settings, mappers and
    scopes. ``meho-mcp`` itself and its mappers stay as they were.
    """
    tool_clients = ("meho-mcp-code", "meho-mcp-desktop")
    old = _realm_as_imported()
    old["clients"] = [c for c in old["clients"] if c["clientId"] not in tool_clients]
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(old)
    kept_mapper_ids = {m["name"]: m["id"] for m in kc.clients["meho-mcp"]["protocolMappers"]}

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    mcp = kc.clients["meho-mcp"]
    for client_id in tool_clients:
        client = kc.clients[client_id]
        assert client["publicClient"] is True
        assert client["attributes"]["pkce.code.challenge.method"] == "S256"
        assert client["redirectUris"] == mcp["redirectUris"]
        assert sorted(client["defaultClientScopes"]) == sorted(mcp["defaultClientScopes"])
        assert sorted(client["optionalClientScopes"]) == sorted(mcp["optionalClientScopes"])
        assert sorted(m["name"] for m in client["protocolMappers"]) == sorted(
            m["name"] for m in mcp["protocolMappers"]
        )
    assert {m["name"]: m["id"] for m in mcp["protocolMappers"]} == kept_mapper_ids
    out = capfd.readouterr().out
    for client_id in tool_clients:
        assert f"client {client_id}: created" in out
    assert "client meho-mcp: kept" in out
    assert "client meho-mcp: created" not in out


async def test_upgrade_binds_an_existing_approval_client_to_its_flow(
    capfd: pytest.CaptureFixture[str],
) -> None:
    old = _without_flows(_realm_as_imported())
    approve = next(c for c in old["clients"] if c["clientId"] == "meho-cli-approve")
    del approve["authenticationFlowBindingOverrides"]
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(old)

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    overrides = kc.clients["meho-cli-approve"]["authenticationFlowBindingOverrides"]
    assert overrides == {"browser": kc.flows[_APPROVAL_FLOW]["id"]}
    assert "client meho-cli-approve: kept (login flow set)" in capfd.readouterr().out
    # The next run finds both in place.
    kc.calls.clear()
    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())
    assert not [c for c in kc.calls if c[0] == "POST" and "authentication" in c[1]]
    assert f"login flow {_APPROVAL_FLOW}: kept\n" in capfd.readouterr().out


async def test_a_login_flow_with_a_step_that_is_off_is_finished(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """A step a stopped run left off is set as in the realm file, and the flow is bound."""
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    kc.flows[_APPROVAL_FLOW]["executions"][0]["requirement"] = "DISABLED"

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    out = capfd.readouterr().out
    assert f"login flow {_APPROVAL_FLOW}: completed (an earlier run had not finished it)" in out
    assert _steps(kc, _APPROVAL_FLOW) == _APPROVAL_STEPS
    overrides = kc.clients["meho-cli-approve"]["authenticationFlowBindingOverrides"]
    assert overrides == {"browser": kc.flows[_APPROVAL_FLOW]["id"]}


#: The calls to the login flow API that make the approval flow: list the
#: flows, create the flow, add its six steps, list the steps, set the six
#: requirements, list the steps, add the settings of the level step.
_FLOW_SETUP_CALLS = 17


@pytest.mark.parametrize("stop_at", range(1, _FLOW_SETUP_CALLS + 1))
async def test_a_flow_setup_that_stopped_half_way_is_finished_on_the_next_run(
    stop_at: int, capfd: pytest.CaptureFixture[str]
) -> None:
    """Whatever call of the flow setup fails, the next run completes the flow and binds it."""
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_before_the_approval_flow())
    kc.fail_flow_call_at = stop_at
    with pytest.raises(RealmStageError, match="login flow"):
        await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())
    assert kc.flow_calls == stop_at
    assert "meho-cli-approve" not in kc.clients

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert _steps(kc, _APPROVAL_FLOW) == _APPROVAL_STEPS
    assert _level_settings(kc) == _LEVEL_SETTINGS
    overrides = kc.clients["meho-cli-approve"]["authenticationFlowBindingOverrides"]
    assert overrides == {"browser": kc.flows[_APPROVAL_FLOW]["id"]}
    out = capfd.readouterr().out
    ended = "created" if stop_at <= 2 else "completed (an earlier run had not finished it)"
    assert f"login flow {_APPROVAL_FLOW}: {ended}" in out
    # The run after that finds the flow in place.
    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())
    assert f"login flow {_APPROVAL_FLOW}: kept\n" in capfd.readouterr().out


async def test_a_login_flow_with_other_steps_is_kept_and_not_bound(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """A flow with a step the realm file does not have is kept, named, and binds no client."""
    old = _realm_as_imported()
    approve = next(c for c in old["clients"] if c["clientId"] == "meho-cli-approve")
    del approve["authenticationFlowBindingOverrides"]
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(old)
    kc._add_step(_APPROVAL_FLOW, "auth-cookie", None)
    kc.flows[_APPROVAL_FLOW]["executions"][-1]["requirement"] = "ALTERNATIVE"

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    out = capfd.readouterr().out
    assert (
        f"login flow {_APPROVAL_FLOW}: kept, but its steps differ from the realm file; "
        "no client is bound to it"
    ) in out
    assert "authenticationFlowBindingOverrides" not in kc.clients["meho-cli-approve"]
    assert _steps(kc, _APPROVAL_FLOW) == [*_APPROVAL_STEPS, ("auth-cookie", "ALTERNATIVE", 0)]
    assert not [
        c
        for c in kc.calls
        if c[0] in {"POST", "PUT"}
        and "authentication" in c[1]
        and "browser" not in c[1]
        and "required-actions" not in c[1]
    ]


def _move_the_code_step_to_the_top(kc: FakeKeycloak) -> None:
    sub = kc.flows[f"{_APPROVAL_FLOW} - one-time code"]["executions"]
    kc.flows[_APPROVAL_FLOW]["executions"].append(sub.pop())


def _add_the_password_step_twice(kc: FakeKeycloak) -> None:
    kc._add_step(_APPROVAL_FLOW, "auth-username-password-form", None)
    kc.flows[_APPROVAL_FLOW]["executions"][-1]["requirement"] = "REQUIRED"


def _swap_the_level_steps(kc: FakeKeycloak) -> None:
    kc.flows[_LEVEL_FLOW]["executions"].reverse()


@pytest.mark.parametrize(
    "change",
    [_move_the_code_step_to_the_top, _add_the_password_step_twice, _swap_the_level_steps],
    ids=["step-in-the-wrong-sub-flow", "step-twice", "steps-in-the-wrong-order"],
)
async def test_a_login_flow_with_the_right_names_in_the_wrong_shape_is_not_bound(
    change: Callable[[FakeKeycloak], None], capfd: pytest.CaptureFixture[str]
) -> None:
    """Order, level and count count too: such a flow is kept and binds no client."""
    old = _realm_as_imported()
    approve = next(c for c in old["clients"] if c["clientId"] == "meho-cli-approve")
    del approve["authenticationFlowBindingOverrides"]
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(old)
    change(kc)

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert _steps(kc, _APPROVAL_FLOW) != _APPROVAL_STEPS
    assert (
        f"login flow {_APPROVAL_FLOW}: kept, but its steps differ from the realm file; "
        "no client is bound to it"
    ) in capfd.readouterr().out
    assert "authenticationFlowBindingOverrides" not in kc.clients["meho-cli-approve"]


def _drop_the_code_step(kc: FakeKeycloak) -> None:
    kc.flows[f"{_APPROVAL_FLOW} - one-time code"]["executions"].pop()


def _turn_the_password_step_off(kc: FakeKeycloak) -> None:
    kc.flows[_APPROVAL_FLOW]["executions"][0]["requirement"] = "DISABLED"


@pytest.mark.parametrize(
    "change", [_drop_the_code_step, _turn_the_password_step_off], ids=["step-missing", "step-off"]
)
async def test_an_unfinished_flow_without_the_right_to_change_it_names_the_role(
    change: Callable[[FakeKeycloak], None],
) -> None:
    """``meho-admin`` may read login flows but not change them: the stop names manage-realm."""
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    change(kc)
    kc.flow_write_rights = False

    with pytest.raises(RealmStageError) as stopped:
        await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert str(stopped.value).startswith(f"login flow {_APPROVAL_FLOW}")
    assert str(stopped.value).endswith(NO_FLOW_RIGHT)
    assert "HTTP 403" not in str(stopped.value)


async def test_upgrade_from_the_flow_without_a_level_binds_the_new_flow(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """A realm bound to the earlier flow ``meho approval sign-in`` gets the level flow (#6281).

    The earlier flow is kept as it is; only the binding moves.
    """
    old = _realm_before_the_approval_flow()
    old["authenticationFlows"] = [
        {
            "id": "earlier-flow",
            "alias": "meho approval sign-in",
            "providerId": "basic-flow",
            "topLevel": True,
            "authenticationExecutions": [
                {"authenticator": "auth-username-password-form", "requirement": "REQUIRED"}
            ],
        }
    ]
    approve = next(
        c for c in _realm_as_imported()["clients"] if c["clientId"] == "meho-cli-approve"
    )
    old["clients"].append(
        {**approve, "authenticationFlowBindingOverrides": {"browser": "earlier-flow"}}
    )
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(old)
    earlier = copy.deepcopy(kc.flows["meho approval sign-in"])

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    overrides = kc.clients["meho-cli-approve"]["authenticationFlowBindingOverrides"]
    assert overrides == {"browser": kc.flows[_APPROVAL_FLOW]["id"]}
    assert kc.flows["meho approval sign-in"] == earlier
    assert "client meho-cli-approve: kept (login flow set)" in capfd.readouterr().out


async def test_sign_in_levels_keep_the_other_levels_and_attributes(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """The realm gets ``meho-approve``; a level another part added stays, and so do attributes."""
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    kc.realm_attributes["acr.loa.map"] = '{"meho-touch":3}'

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert json.loads(kc.realm_attributes["acr.loa.map"]) == {"meho-touch": 3, "meho-approve": 2}
    assert kc.realm_attributes["frontendUrl"] == "https://kc.example.invalid"
    assert "sign-in levels: set (meho-approve)" in capfd.readouterr().out
    # The next run changes nothing.
    kc.calls.clear()
    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())
    assert ("PUT", "/admin/realms/meho") not in kc.calls
    assert "sign-in levels: kept (meho-approve)" in capfd.readouterr().out


async def test_a_refused_level_write_names_the_missing_right(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The realm can be read, but Keycloak refuses (HTTP 403) the write of the level map."""
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    kc.realm_attributes["acr.loa.map"] = '{"meho-touch":3}'
    call = kc.call

    async def no_realm_write(method: str, path: str, **kwargs: Any) -> Reply:
        if method == "PUT" and path == "/admin/realms/meho":
            return Reply(403, {"error": "HTTP 403 Forbidden"})
        return await call(method, path, **kwargs)

    monkeypatch.setattr(kc, "call", no_realm_write)

    with pytest.raises(RealmStageError, match=r"sign-in levels: .*manage-realm") as stopped:
        await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())
    assert "HTTP 403" not in str(stopped.value)
    assert "meho-approve" not in kc.realm_attributes.get("acr.loa.map", "")


async def test_a_level_map_that_is_not_an_object_stops_the_stage() -> None:
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    kc.realm_attributes["acr.loa.map"] = "[2]"

    with pytest.raises(RealmStageError, match=r"acr\.loa\.map is not a JSON object"):
        await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())


async def test_another_name_on_the_approval_level_stops_the_stage() -> None:
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    kc.realm_attributes["acr.loa.map"] = '{"gold":2}'

    with pytest.raises(RealmStageError, match="the name 'gold' already has level 2"):
        await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())
    assert kc.realm_attributes["acr.loa.map"] == '{"gold":2}'


async def test_an_approval_client_with_its_own_level_map_stops_the_stage() -> None:
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    attributes = kc.clients["meho-cli-approve"].setdefault("attributes", {})
    attributes["acr.loa.map"] = '{"gold":1}'
    before = json.loads(json.dumps(kc.realm_attributes))

    with pytest.raises(
        RealmStageError, match=r"the client meho-cli-approve has its own acr\.loa\.map"
    ):
        await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())
    assert kc.realm_attributes == before


async def test_a_console_client_with_its_own_level_map_does_not_stop_the_stage() -> None:
    """The stage binds no flow on ``meho-web``, so its own ``acr.loa.map`` is not checked."""
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    attributes = kc.clients["meho-web"].setdefault("attributes", {})
    attributes["acr.loa.map"] = '{"gold":1}'

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert json.loads(kc.realm_attributes["acr.loa.map"])["meho-approve"] == 2
    assert kc.clients["meho-web"]["attributes"]["acr.loa.map"] == '{"gold":1}'


def test_the_stage_makes_no_flow_for_the_console_client(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """A flow bound only to ``meho-web``, or to no client, is left to its own explicit step.

    For example the passkey touch flow: its steps need settings, and the
    stage must not make or bind it on ``meho-web`` by itself.
    """
    flows = [
        {"id": "f-approve", "alias": "approve", "topLevel": True},
        {"id": "f-touch", "alias": "touch", "topLevel": True},
        {"id": "f-free", "alias": "free", "topLevel": True},
        {"id": "f-sub", "alias": "touch - level 3", "topLevel": False},
    ]
    clients = [
        {
            "clientId": "meho-cli-approve",
            "authenticationFlowBindingOverrides": {"browser": "f-approve"},
        },
        {"clientId": "meho-web", "authenticationFlowBindingOverrides": {"browser": "f-touch"}},
        {"clientId": "meho-cli"},
    ]

    kept = stage_flows(flows, clients)

    assert [flow["alias"] for flow in kept] == ["approve", "touch - level 3"]
    assert bound_clients(clients) == ["meho-cli-approve"]
    out = capfd.readouterr().out
    assert "login flow touch: not made here" in out
    assert "login flow free: not made here" in out


def test_the_stage_names_only_the_levels_of_its_own_flows() -> None:
    """The realm file names ``meho-approve`` and ``meho-touch``; the stage names only the first.

    ``meho-touch`` is level 3 of the console's touch flow, and that flow
    (with its sub-flows) is not made by the stage.
    """
    realm = json.loads(_REALM_FILE.read_text())
    flows = stage_flows(realm["authenticationFlows"], realm["clients"])

    levels = stage_levels(realm["attributes"], flows, realm["authenticatorConfig"])

    assert json.loads(realm["attributes"]["acr.loa.map"]) == {"meho-approve": 2, "meho-touch": 3}
    assert json.loads(levels["acr.loa.map"]) == {"meho-approve": 2}
    assert levels["adminEventsExpiration"] == realm["attributes"]["adminEventsExpiration"]


async def test_another_name_on_the_touch_level_does_not_stop_the_stage() -> None:
    """Only a name on level 2 stops the stage; ``meho-touch`` on level 3 is known (#6213)."""
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    kc.realm_attributes["acr.loa.map"] = '{"gold":3}'

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert json.loads(kc.realm_attributes["acr.loa.map"]) == {"gold": 3, "meho-approve": 2}


async def test_a_level_step_without_its_settings_gets_them(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """A run that stopped before the settings: the next run adds them and binds the flow."""
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    kc.flows[_LEVEL_FLOW]["executions"][0]["config"] = None

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert _level_settings(kc) == _LEVEL_SETTINGS
    out = capfd.readouterr().out
    assert f"login flow {_APPROVAL_FLOW}: completed (an earlier run had not finished it)" in out
    overrides = kc.clients["meho-cli-approve"]["authenticationFlowBindingOverrides"]
    assert overrides == {"browser": kc.flows[_APPROVAL_FLOW]["id"]}


async def test_a_level_step_with_other_settings_is_not_bound(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """A level step that someone changed (another level, or a maximum age) binds no client."""
    old = _realm_as_imported()
    approve = next(c for c in old["clients"] if c["clientId"] == "meho-cli-approve")
    del approve["authenticationFlowBindingOverrides"]
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(old)
    config_id = kc.flows[_LEVEL_FLOW]["executions"][0]["config"]
    kc.configs[config_id]["config"]["loa-max-age"] = "36000"

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert (
        f"login flow {_APPROVAL_FLOW}: kept, but its steps differ from the realm file; "
        "no client is bound to it"
    ) in capfd.readouterr().out
    assert "authenticationFlowBindingOverrides" not in kc.clients["meho-cli-approve"]
    assert kc.configs[config_id]["config"]["loa-max-age"] == "36000"


async def test_upgrade_sets_the_token_settings_of_an_existing_approval_client(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """An approval client from an earlier build gets the token settings of the realm file."""
    old = _realm_as_imported()
    approve = next(c for c in old["clients"] if c["clientId"] == "meho-cli-approve")
    approve["attributes"]["use.refresh.tokens"] = "true"
    del approve["attributes"]["access.token.lifespan"]
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(old)
    cli_before = dict(kc.clients["meho-cli"]["attributes"])

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    attributes = kc.clients["meho-cli-approve"]["attributes"]
    assert attributes["use.refresh.tokens"] == "false"
    assert attributes["access.token.lifespan"] == "900"
    assert attributes["pkce.code.challenge.method"] == "S256"
    assert kc.clients["meho-cli"]["attributes"] == cli_before
    assert "client meho-cli-approve: kept (token settings set)" in capfd.readouterr().out
    # The next run finds them in place.
    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())
    assert "client meho-cli-approve: kept\n" in capfd.readouterr().out


async def test_without_the_right_to_read_login_flows_the_stage_stops(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """``meho-admin`` without ``manage-realm``: the Job stops and names the role and the fix."""
    kc = FakeKeycloak(bootstrap=None, flow_rights=False)
    kc.import_realm(_realm_before_the_approval_flow())

    with pytest.raises(RealmStageError) as stopped:
        await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert str(stopped.value) == f"login flow {_APPROVAL_FLOW}: {NO_FLOW_RIGHT}"
    assert "manage-realm" in NO_FLOW_RIGHT
    assert "docs-site/install/upgrades.md" in NO_FLOW_RIGHT
    # The stage stops; it never prints a "not checked (no right to read ...)" line and goes on.
    assert "no right to read" not in capfd.readouterr().out
    assert _APPROVAL_FLOW not in kc.flows

    # The fix: give meho-admin the role once and run the upgrade again.
    kc.flow_rights = True
    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert _steps(kc, _APPROVAL_FLOW) == _APPROVAL_STEPS
    overrides = kc.clients["meho-cli-approve"]["authenticationFlowBindingOverrides"]
    assert overrides == {"browser": kc.flows[_APPROVAL_FLOW]["id"]}


async def test_without_the_right_to_change_login_flows_the_stage_stops() -> None:
    """``meho-admin`` may read login flows but not make one: the Job stops too."""
    kc = FakeKeycloak(bootstrap=None)
    kc.flow_write_rights = False
    kc.import_realm(_realm_before_the_approval_flow())

    with pytest.raises(RealmStageError, match="manage-realm"):
        await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert _APPROVAL_FLOW not in kc.flows
    assert "meho-cli-approve" not in kc.clients


async def test_a_bound_flow_whose_steps_cannot_be_read_stops_the_stage() -> None:
    """The flow list answers but the steps do not: never read as "kept"."""
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_as_imported())
    real_get = kc._get

    def get(path: str, body: Any, params: dict[str, str]) -> Reply:
        if path.endswith("/executions"):
            return Reply(403, {"error": "HTTP 403 Forbidden"})
        return real_get(path, body, params)

    kc._get = get  # type: ignore[method-assign]

    with pytest.raises(RealmStageError, match="manage-realm"):
        await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())


_IDLE = "client.offline.session.idle.timeout"


async def test_upgrade_gives_the_cli_client_a_long_login(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """An older realm has no long login on meho-cli and no idle limit on either client."""
    old = _realm_as_imported()
    clients = {c["clientId"]: c for c in old["clients"]}
    clients["meho-cli"]["optionalClientScopes"] = []
    del clients["meho-cli"]["attributes"][_IDLE]
    del clients["meho-mcp"]["attributes"][_IDLE]
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(old)

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    cli = kc.clients["meho-cli"]
    assert cli["optionalClientScopes"] == ["offline_access"]
    assert cli["attributes"][_IDLE] == "172800"
    assert cli["attributes"]["oauth2.device.authorization.grant.enabled"] == "true"
    assert kc.clients["meho-mcp"]["attributes"][_IDLE] == "172800"
    out = capfd.readouterr().out
    assert (
        f"client meho-cli: kept (optional scope offline_access added, attribute {_IDLE} added)"
        in out
    )
    assert f"client meho-mcp: kept (attribute {_IDLE} added)" in out


async def test_an_idle_limit_an_admin_set_stays(realm_file: Path) -> None:
    kc = _fresh()
    kc.clients["meho-cli"]["attributes"][_IDLE] = "3600"
    kc.clients["meho-mcp"]["attributes"][_IDLE] = "86400"
    store = FakeStore()
    plan = _plan(realm_file)

    await finish_realm(plan, _ENV, kc, store)
    first = kc.state()
    await finish_realm(plan, _ENV, kc, store)

    assert kc.state() == first
    assert kc.clients["meho-cli"]["attributes"][_IDLE] == "3600"
    assert kc.clients["meho-mcp"]["attributes"][_IDLE] == "86400"
    updated = {
        kc._client_by_id(match.group(1))["clientId"]
        for method, path in kc.calls
        if method == "PUT" and (match := re.fullmatch(r"/admin/realms/meho/clients/([^/]+)", path))
    }
    assert "meho-cli" not in updated and "meho-mcp" not in updated


async def test_output_never_contains_a_secret_value(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    kc = _fresh()
    store = FakeStore()
    plan = _plan(
        realm_file,
        ci={"enabled": True, "tenant_id": _CI_TENANT, "secret_name": "rel-core-ci-login"},
    )
    await finish_realm(plan, _ENV, kc, store)
    kc.master_clients["boot-client"] = {"id": "again", "secret": _ENV[BOOTSTRAP_SECRET_ENV]}
    await finish_realm(plan, _ENV, kc, store)

    captured = capfd.readouterr()
    output = captured.out + captured.err
    values = [v for k, v in _ENV.items() if "SECRET" in k]
    values += [v for data in store.secrets.values() for k, v in data.items() if "password" in k]
    values += [store.secrets["rel-core-ci-login"]["client_secret"]]
    assert len(values) == 7
    for value in values:
        assert value not in output
    assert "\n" in output


async def test_without_the_first_start_account_the_stage_logs_in_as_meho_admin(
    realm_file: Path,
) -> None:
    kc = _fresh(bootstrap=False)
    env = {k: v for k, v in _ENV.items() if not k.startswith("MEHO_CORE_BOOTSTRAP")}

    await finish_realm(_plan(realm_file), env, kc, FakeStore())

    assert kc.session == "meho/meho-admin"
    assert "admin" in kc.users


async def test_no_login_at_all_stops_the_stage(realm_file: Path) -> None:
    kc = _fresh(bootstrap=False)
    kc.clients["meho-admin"]["secret"] = "rotated-in-keycloak-only"

    with pytest.raises(RealmStageError, match="cannot log in to Keycloak"):
        await finish_realm(_plan(realm_file), _ENV, kc, FakeStore())
    assert kc.users == {}


async def test_first_start_account_stays_when_meho_admin_cannot_log_in(
    realm_file: Path,
) -> None:
    kc = _fresh(ignore_secret_updates=True)
    kc.clients["meho-admin"]["secret"] = "not-the-secret-in-the-kubernetes-secret"

    with pytest.raises(RealmStageError, match="meho-admin cannot log in"):
        await finish_realm(_plan(realm_file), _ENV, kc, FakeStore())
    assert "boot-client" in kc.master_clients
    assert "admin" in kc.users, "the realm work before the swap is done"


async def test_existing_first_login_secret_is_the_source_for_the_missing_person(
    realm_file: Path,
) -> None:
    stored = {"admin_username": "root-person", "admin_password": "P" * 32}
    store = FakeStore(existing={"rel-core-first-login": stored})
    kc = _fresh()

    await finish_realm(_plan(realm_file), _ENV, kc, store)

    assert store.created == ["rel-core-console-admin"]
    assert store.secrets["rel-core-first-login"] == stored
    assert set(kc.users) == {"root-person"}
    assert kc.users["root-person"]["credentials"][0]["value"] == "P" * 32


async def test_an_existing_approver_login_and_its_secret_keys_are_left_as_they_are(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    stored = {
        "admin_username": "admin",
        "admin_password": "P" * 32,
        "approver_username": "approver",
        "approver_password": "Q" * 32,
    }
    store = FakeStore(existing={"rel-core-first-login": stored})
    kc = _fresh()
    kc.groups["MEHO-SA-Operators"] = {"id": "g-sa", "name": "MEHO-SA-Operators", "attributes": {}}
    kc.users["approver"] = {
        "id": "u2",
        "username": "approver",
        "groups": ["MEHO-SA-Operators"],
        "requiredActions": [],
    }
    before = copy.deepcopy(kc.users["approver"])

    await finish_realm(_plan(realm_file), _ENV, kc, store)

    assert kc.users["approver"] == before
    assert kc.groups["MEHO-SA-Operators"]["attributes"] == {}
    assert store.secrets["rel-core-first-login"] == stored
    assert set(kc.users) == {"admin", "approver"}
    assert not [c for c in kc.calls if c[0] == "DELETE" and "/users/" in c[1]]
    assert "approver" not in capfd.readouterr().out


async def test_a_failed_create_leaves_no_half_made_person_and_the_next_run_makes_it(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """A person and their groups are one request: a failure makes neither."""
    kc = _fresh()
    kc.fail_user_create.add("admin")
    store = FakeStore()
    plan = _plan(realm_file)

    with pytest.raises(RealmStageError, match="cannot create user admin: HTTP 500"):
        await finish_realm(plan, _ENV, kc, store)
    assert kc.users == {}, "no person without groups is left behind"
    assert "boot-client" in kc.master_clients, "the first-start account stays for the retry"
    stored = copy.deepcopy(store.secrets["rel-core-first-login"])
    capfd.readouterr()

    await finish_realm(plan, _ENV, kc, store)

    assert kc.users["admin"]["groups"] == ["MEHO-Admins", "MEHO-Platform-Admins"]
    assert kc.users["admin"]["credentials"][0]["value"] == stored["admin_password"]
    assert store.secrets["rel-core-first-login"] == stored
    assert kc.master_clients == {}
    out = capfd.readouterr().out
    assert "user admin: created (in MEHO-Admins, MEHO-Platform-Admins)" in out


async def test_a_missing_group_is_reported_before_the_person_is_made(tmp_path: Path) -> None:
    realm = _realm_as_imported()
    realm["groups"] = [g for g in realm["groups"] if g["name"] != "MEHO-Platform-Admins"]
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(realm)
    older_file = tmp_path / "realm-without-the-platform-group.json"
    older_file.write_text(json.dumps(realm))

    with pytest.raises(RealmStageError, match="group MEHO-Platform-Admins does not exist"):
        await finish_realm(_plan(older_file), _ENV, kc, FakeStore())
    assert kc.users == {}


async def test_first_login_secret_without_a_key_stops_the_stage(realm_file: Path) -> None:
    store = FakeStore(existing={"rel-core-first-login": {"admin_username": "admin"}})

    with pytest.raises(RealmStageError) as caught:
        await finish_realm(_plan(realm_file), _ENV, _fresh(), store)

    assert '"rel-core-first-login"' in str(caught.value)
    assert '"admin_password"' in str(caught.value)


@pytest.mark.parametrize(
    "password",
    ["P" * 15, " " + "P" * 20, "P" * 20 + " ", "P" * 20 + "\n", "\t" + "P" * 20],
)
async def test_a_first_password_the_person_set_badly_stops_the_stage(
    realm_file: Path, password: str
) -> None:
    store = FakeStore(
        existing={"rel-core-first-login": {"admin_username": "admin", "admin_password": password}}
    )
    kc = _fresh()

    with pytest.raises(RealmStageError) as caught:
        await finish_realm(_plan(realm_file), _ENV, kc, store)

    assert '"rel-core-first-login"' in str(caught.value)
    assert password.strip() not in str(caught.value), "the message never holds the password"
    assert kc.users == {}


async def test_a_first_password_of_16_characters_makes_the_admin(realm_file: Path) -> None:
    store = FakeStore(
        existing={"rel-core-first-login": {"admin_username": "admin", "admin_password": "P" * 16}}
    )
    kc = _fresh()

    await finish_realm(_plan(realm_file), _ENV, kc, store)

    assert kc.users["admin"]["credentials"][0]["value"] == "P" * 16
    assert kc.users["admin"]["requiredActions"] == ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]


async def test_an_existing_admin_is_kept_even_with_a_short_stored_password(
    realm_file: Path,
) -> None:
    """An upgrade never fails on a temporary password that was already changed."""
    store = FakeStore(
        existing={"rel-core-first-login": {"admin_username": "admin", "admin_password": "short"}}
    )
    kc = _fresh()
    kc.users["admin"] = {"id": "u1", "username": "admin", "groups": [], "requiredActions": []}

    await finish_realm(_plan(realm_file), _ENV, kc, store)

    assert kc.users["admin"]["requiredActions"] == []


async def test_fresh_install_makes_the_console_admin_in_realm_master(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    kc = _fresh()
    store = FakeStore()

    await finish_realm(_plan(realm_file), _ENV, kc, store)

    secret = store.secrets["rel-core-console-admin"]
    assert set(secret) == {"username", "password"}
    assert secret["username"] == "console-admin"
    assert _ALNUM_32.match(secret["password"])
    assert "console-admin" not in kc.users
    user = kc.master_users["console-admin"]
    assert user["enabled"] is True
    assert user["groups"] == []
    assert user["credentials"] == [
        {"type": "password", "value": secret["password"], "temporary": True}
    ]
    assert user["requiredActions"] == ["UPDATE_PASSWORD", "CONFIGURE_TOTP"]
    assert sorted(kc.console_roles("console-admin")) == [
        "manage-identity-providers",
        "manage-realm",
        "manage-users",
    ], "every role but impersonation"
    assert kc.master_clients == {}, "made before the first-start account goes"
    out = capfd.readouterr().out
    assert "secret rel-core-console-admin: created" in out
    assert "user console-admin: created (in no group)" in out
    assert "user console-admin: 3 meho-realm roles granted" in out
    assert out.index("meho-realm roles granted") < out.index("first-start account: removed")


async def test_meho_admin_cannot_reach_the_console_admin(realm_file: Path) -> None:
    """The takeover a user of realm meho was open to: meho-admin resets its password."""
    kc = _fresh()
    await finish_realm(_plan(realm_file), _ENV, kc, FakeStore())
    user_id = kc.master_users["console-admin"]["id"]

    assert await kc.login("meho", "meho-admin", _ENV[ADMIN_SECRET_ENV])
    found = await kc.call(
        "GET", "/admin/realms/master/users", params={"username": "console-admin", "exact": "true"}
    )
    reset = await kc.call(
        "PUT",
        f"/admin/realms/master/users/{user_id}/reset-password",
        json={"type": "password", "value": "x", "temporary": False},
    )

    assert (found.status, reset.status) == (403, 403)


async def test_upgrade_as_meho_admin_makes_no_console_admin_and_says_how(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """An older install: meho-admin cannot make users in realm master, so it makes none."""
    kc = _fresh(bootstrap=False)
    env = {k: v for k, v in _ENV.items() if not k.startswith("MEHO_CORE_BOOTSTRAP")}
    store = FakeStore()
    plan = _plan(realm_file)

    await finish_realm(plan, env, kc, store)

    assert kc.session == "meho/meho-admin"
    assert kc.master_users == {}
    assert "console-admin" not in kc.users
    assert "rel-core-console-admin" not in store.secrets
    assert not [c for c in kc.calls if c[1].startswith("/admin/realms/master/")]
    out = capfd.readouterr().out
    assert "console admin: none, and meho-admin cannot make users in realm master" in out
    assert "'Console admin on an older install'" in out

    # Once someone adds it by hand and stores its Secret, the stage keeps it.
    store.secrets["rel-core-console-admin"] = {"username": "console-admin", "password": "K" * 32}
    await finish_realm(plan, env, kc, store)
    out = capfd.readouterr().out
    assert "console admin: kept" in out
    assert "add one by hand" not in out


async def test_a_role_held_through_a_group_counts_and_only_missing_roles_are_granted(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """The check reads effective roles, so a grant through a group is not granted again."""
    kc = _fresh()
    store = FakeStore()
    store.secrets["rel-core-console-admin"] = {"username": "console-admin", "password": "K" * 32}
    kc.master_users["console-admin"] = {
        "id": "u9",
        "username": "console-admin",
        "groups": ["realm-admins"],
        "groupClientRoles": {"meho-realm": ["manage-realm", "manage-users"]},
    }

    await finish_realm(_plan(realm_file), _ENV, kc, store)

    assert kc.console_roles("console-admin") == ["manage-identity-providers"]
    assert "user console-admin: 1 meho-realm roles granted" in capfd.readouterr().out

    kc.master_users["console-admin"]["groupClientRoles"]["meho-realm"].append(
        "manage-identity-providers"
    )
    kc.master_users["console-admin"]["clientRoles"] = {}
    kc.master_clients["boot-client"] = {"id": "b2", "secret": _ENV[BOOTSTRAP_SECRET_ENV]}
    await finish_realm(_plan(realm_file), _ENV, kc, store)
    assert kc.console_roles("console-admin") == []
    assert (
        "user console-admin: has every meho-realm role but impersonation" in capfd.readouterr().out
    )


async def test_a_master_user_this_install_did_not_make_is_never_adopted(
    realm_file: Path,
) -> None:
    kc = _fresh()
    kc.master_users["console-admin"] = {"id": "u9", "username": "console-admin", "groups": []}
    store = FakeStore()

    for _ in range(2):  # the Job's retry refuses too
        with pytest.raises(RealmStageError, match="already has a user console-admin"):
            await finish_realm(_plan(realm_file), _ENV, kc, store)

    assert "rel-core-console-admin" not in store.secrets
    assert kc.console_roles("console-admin") == []
    assert "boot-client" in kc.master_clients


@pytest.mark.parametrize("field", ["admin_username", "console_admin_username"])
@pytest.mark.parametrize("name", ["service-account-meho-admin", " Service-Account-x"])
async def test_a_service_account_name_stops_the_stage_before_any_change(
    realm_file: Path, field: str, name: str
) -> None:
    kc = _fresh()
    store = FakeStore()
    plan = _plan(realm_file, **{field: name})

    with pytest.raises(RealmStageError, match=r"the chart names .*service-account-"):
        await finish_realm(plan, _ENV, kc, store)

    assert kc.calls == []
    assert store.secrets == {}


async def test_a_console_secret_naming_a_service_account_stops_the_stage(
    realm_file: Path,
) -> None:
    store = FakeStore(
        existing={
            "rel-core-console-admin": {
                "username": "service-account-meho-admin",
                "password": "K" * 32,
            }
        }
    )
    kc = _fresh()

    with pytest.raises(RealmStageError, match='Secret "rel-core-console-admin" names'):
        await finish_realm(_plan(realm_file), _ENV, kc, store)
    assert kc.master_users == {}
    assert "boot-client" in kc.master_clients


async def test_a_secret_that_keeps_another_name_says_so(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    kc = _fresh()
    store = FakeStore()
    await finish_realm(_plan(realm_file), _ENV, kc, store)
    capfd.readouterr()

    renamed = _plan(realm_file, admin_username="boss", console_admin_username="root-console")
    await finish_realm(renamed, _ENV, kc, store)

    out = capfd.readouterr().out
    assert "secret rel-core-first-login: keeps user admin; the chart names boss (not used)" in out
    assert "user boss" not in out
    # meho-admin cannot read realm master, so a renamed console admin is only kept.
    assert "console admin: kept" in out
    assert "root-console" not in kc.master_users


async def test_ci_login_makes_a_client_a_group_and_a_secret(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    kc = _fresh()
    store = FakeStore()
    plan = _plan(
        realm_file,
        ci={"enabled": True, "tenant_id": _CI_TENANT, "secret_name": "rel-core-ci-login"},
    )

    await finish_realm(plan, _ENV, kc, store)

    secret = store.secrets["rel-core-ci-login"]
    assert secret["client_id"] == "meho-ci"
    assert _ALNUM_32.match(secret["client_secret"])
    client = kc.clients["meho-ci"]
    assert client["secret"] == secret["client_secret"]
    assert client["serviceAccountsEnabled"] is True
    assert client["publicClient"] is False
    claims = {
        m["config"]["claim.name"]: m["config"]["claim.value"]
        for m in client["protocolMappers"]
        if m["protocolMapper"] == "oidc-hardcoded-claim-mapper"
    }
    assert claims == {"tenant_id": _TENANT, "tenant_role": "tenant_admin"}
    audiences = {
        m["config"]["included.custom.audience"]
        for m in client["protocolMappers"]
        if m["protocolMapper"] == "oidc-audience-mapper"
    }
    assert audiences == {"meho-backplane", "https://meho.test/mcp"}
    assert "basic" in client["defaultClientScopes"]
    assert kc.groups["MEHO-CI-Admins"]["attributes"] == {
        "tenant_id": [_CI_TENANT],
        "tenant_role": ["tenant_admin"],
    }
    out = capfd.readouterr().out
    assert "secret rel-core-ci-login: created" in out
    assert "client meho-ci: created" in out

    state = kc.state()
    await finish_realm(plan, _ENV, kc, store)
    assert kc.state() == state


async def test_realm_file_placeholder_without_a_value_stops_the_stage(tmp_path: Path) -> None:
    env = {k: v for k, v in _ENV.items() if k != "MEHO_REALM_WEB_CLIENT_SECRET"}

    with pytest.raises(RealmStageError) as caught:
        await finish_realm(_plan(_REALM_FILE), env, _fresh(), FakeStore())

    assert str(caught.value) == (
        "the realm file needs MEHO_REALM_WEB_CLIENT_SECRET, which is not set on the Job"
    )


@pytest.mark.parametrize(
    "missing", [ADMIN_SECRET_ENV, "MEHO_REALM_TENANT_ID", "MEHO_REALM_TENANT_NAME"]
)
async def test_required_env_is_checked_before_any_call(missing: str) -> None:
    env = {k: v for k, v in _ENV.items() if k != missing}
    kc = _fresh()

    with pytest.raises(RealmStageError, match=f"{missing} is not set"):
        await finish_realm(_plan(_REALM_FILE), env, kc, FakeStore())
    assert kc.calls == []


def test_load_realm_file_fills_every_placeholder() -> None:
    realm = load_realm_file(str(_REALM_FILE), _ENV)
    text = json.dumps(realm)
    assert "${" not in text
    web = next(c for c in realm["clients"] if c["clientId"] == "meho-web")
    assert web["secret"] == "web-secret-value"
    assert web["redirectUris"] == ["https://meho.test/ui/auth/callback"]
    assert realm["groups"][0]["attributes"]["tenant_id"] == [_TENANT]
    assert realm["groups"][0]["attributes"]["meho_tenant"] == [f"{_TENANT}:main:Readers"]


def test_load_realm_file_errors_name_the_file(tmp_path: Path) -> None:
    with pytest.raises(RealmStageError, match="cannot read the realm file"):
        load_realm_file(str(tmp_path / "missing.json"), _ENV)
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(RealmStageError, match="is not valid JSON"):
        load_realm_file(str(bad), _ENV)


@pytest.mark.parametrize(
    ("raw", "problem"),
    [
        ("", "is not set"),
        ("not json", "is not a valid plan"),
        ('{"keycloak_url": "u"}', "realm_file"),
        (
            '{"keycloak_url": "u", "realm_file": "f", "first_login_secret": "s", '
            '"admin_username": "a", "console_admin_secret": "k", '
            '"console_admin_username": "c", "extra": 1}',
            "extra",
        ),
    ],
)
def test_load_plan_rejects_a_bad_plan(raw: str, problem: str) -> None:
    with pytest.raises(RealmStageError, match=re.escape(problem)):
        load_plan({PLAN_ENV: raw} if raw else {})


# --- Several tenants (docs/decisions/2026-10-28-several-tenants-per-person.md)


async def test_extra_tenant_gets_three_groups_with_only_meho_tenant(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    kc = _fresh()
    plan = _plan(realm_file, tenants=[{"name": "lab-b", "id": _LAB_B}])

    store = FakeStore()
    await finish_realm(plan, _ENV, kc, store)

    for role in _ROLES:
        group = kc.groups[f"MEHO-lab-b-{role}"]
        assert group["attributes"] == {"meho_tenant": [f"{_LAB_B}:lab-b:{role}"]}
    assert sorted(name for name in kc.groups if name.startswith("MEHO-lab-b-")) == [
        "MEHO-lab-b-Admins",
        "MEHO-lab-b-Operators",
        "MEHO-lab-b-Readers",
    ]
    for user in kc.users.values():
        assert not [g for g in user["groups"] if g.startswith("MEHO-lab-b-")]
    assert "group MEHO-lab-b-Readers: created" in capfd.readouterr().out

    state = kc.state()
    kc.calls.clear()
    await finish_realm(plan, _ENV, kc, store)
    assert kc.state() == state
    assert not [c for c in kc.calls if c[0] in ("POST", "DELETE")]
    assert not [c for c in kc.calls if c[0] == "PUT" and "/groups/" in c[1]]


async def test_existing_extra_tenant_group_loses_the_old_access_attributes(
    realm_file: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """A group made by hand with tenant_id and tenant_role keeps only meho_tenant and the rest."""
    kc = _fresh()
    kc.groups["MEHO-lab-b-Operators"] = {
        "id": "g-lab-b-operators",
        "name": "MEHO-lab-b-Operators",
        "attributes": {
            "tenant_id": [_LAB_B],
            "tenant_role": ["operator"],
            "approver": ["true"],
            "note": ["kept"],
        },
    }
    plan = _plan(realm_file, tenants=[{"name": "lab-b", "id": _LAB_B}])

    store = FakeStore()
    await finish_realm(plan, _ENV, kc, store)

    assert kc.groups["MEHO-lab-b-Operators"]["attributes"] == {
        "meho_tenant": [f"{_LAB_B}:lab-b:Operators"],
        "note": ["kept"],
    }
    assert kc.groups["MEHO-lab-b-Readers"]["attributes"] == {
        "meho_tenant": [f"{_LAB_B}:lab-b:Readers"]
    }
    assert kc.groups["MEHO-Operators"]["attributes"]["tenant_id"] == [_TENANT]
    out = capfd.readouterr().out
    assert "group MEHO-lab-b-Operators: kept (attributes set)" in out

    state = kc.state()
    kc.calls.clear()
    await finish_realm(plan, _ENV, kc, store)
    assert kc.state() == state
    assert not [c for c in kc.calls if c[0] == "PUT" and "/groups/" in c[1]]


async def test_one_tenant_install_gets_meho_tenant_on_its_groups(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """An install from before: groups without meho_tenant, clients without the mapper."""
    old = _realm_as_imported()
    for group in old["groups"]:
        group["attributes"].pop("meho_tenant", None)
        group["attributes"]["note"] = ["kept"]
    for client in old["clients"]:
        client["protocolMappers"] = [
            m for m in client.get("protocolMappers", []) if m["name"] != "meho-tenants"
        ]
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(old)
    kc.users["admin"] = {"id": "u1", "username": "admin", "groups": ["MEHO-Admins"]}

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    roles = {
        "MEHO-Readers": "Readers",
        "MEHO-Operators": "Operators",
        "MEHO-Admins": "Admins",
    }
    for name, role in roles.items():
        attributes = kc.groups[name]["attributes"]
        assert attributes["meho_tenant"] == [f"{_TENANT}:main:{role}"], name
        assert attributes["tenant_id"] == [_TENANT]
        assert attributes["note"] == ["kept"]
    assert kc.groups["MEHO-Platform-Admins"]["attributes"] == {
        "platform_admin": ["true"],
        "note": ["kept"],
    }
    for client_id in ("meho-cli", "meho-mcp", "meho-web"):
        mappers = {m["name"]: m for m in kc.clients[client_id]["protocolMappers"]}
        assert mappers["meho-tenants"]["config"]["claim.name"] == "meho_tenants"
    out = capfd.readouterr().out
    assert "group MEHO-Readers: kept (attributes set)" in out
    assert "group MEHO-Platform-Admins: kept\n" in out
    assert "client meho-cli: kept (mapper meho-tenants added)" in out


@pytest.mark.parametrize(
    ("tenants", "problem"),
    [
        ([{"name": "Lab-B", "id": _LAB_B}], "name"),
        ([{"name": "lab:b", "id": _LAB_B}], "name"),
        ([{"name": "platform", "id": _LAB_B}], "taken"),
        ([{"name": "lab-b", "id": "not-a-uuid"}], "id"),
        (
            [{"name": "lab-b", "id": _LAB_B}, {"name": "lab-b", "id": _CI_TENANT}],
            "its own name",
        ),
    ],
)
def test_plan_refuses_bad_tenants(tenants: list[dict[str, str]], problem: str) -> None:
    with pytest.raises(ValidationError, match=re.escape(problem)):
        _plan(_REALM_FILE, tenants=tenants)


@pytest.mark.parametrize(
    "tenant", [{"name": "main", "id": _LAB_B}, {"name": "lab-b", "id": _TENANT.upper()}]
)
async def test_extra_tenant_like_the_first_stops_before_any_call(tenant: dict[str, str]) -> None:
    kc = _fresh()
    with pytest.raises(RealmStageError, match="the name or the id of the first tenant"):
        await finish_realm(_plan(_REALM_FILE, tenants=[tenant]), _ENV, kc, FakeStore())
    assert kc.calls == []


# --- HttpAdmin over httpx ---------------------------------------------------


def _http(handler: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url="http://rel-keycloak:8080/auth", transport=httpx.MockTransport(handler)
    )


async def test_http_admin_login_and_bearer_calls() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/auth/realms/master/protocol/openid-connect/token":
            form = dict(httpx.QueryParams(request.content.decode()))
            if form["client_secret"] == "right":
                return httpx.Response(200, json={"access_token": "tok-123"})
            return httpx.Response(401, json={"error": "invalid_client"})
        if request.url.path == "/auth/admin/realms/meho/groups":
            return httpx.Response(
                201, headers={"Location": "http://x/auth/admin/realms/meho/groups/g1"}
            )
        return httpx.Response(200, json=[{"id": "1"}])

    async with _http(handler) as http:
        admin = HttpAdmin(http)
        assert await admin.login("master", "boot", "wrong") is False
        assert await admin.check_login("master", "boot", "right") is True
        assert await admin.login("master", "boot", "right") is True
        created = await admin.call("POST", "/admin/realms/meho/groups", json={"name": "g"})
        listed = await admin.call("GET", "/admin/realms/meho/clients", params={"clientId": "c"})

    form = dict(httpx.QueryParams(seen[0].content.decode()))
    assert form["grant_type"] == "client_credentials"
    assert created == Reply(201, None, "http://x/auth/admin/realms/meho/groups/g1")
    assert listed == Reply(200, [{"id": "1"}], "")
    assert seen[-1].headers["Authorization"] == "Bearer tok-123"
    assert seen[-1].url.params["clientId"] == "c"
    assert seen[-2].headers["Content-Type"] == "application/json"


async def test_http_admin_server_errors_and_readiness() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return httpx.Response(503, text="down")
        if request.url.path.endswith("openid-configuration"):
            return httpx.Response(200, json={"issuer": "x"})
        raise httpx.ConnectError("refused")

    async with _http(handler) as http:
        admin = HttpAdmin(http)
        assert await admin.realm_ready() is True
        with pytest.raises(RealmStageError, match="HTTP 503"):
            await admin.login("meho", "meho-admin", "s")
        with pytest.raises(RealmStageError, match="ConnectError"):
            await admin.call("GET", "/admin/realms/meho/clients")

    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    async with _http(unreachable) as http:
        admin = HttpAdmin(http)
        assert await admin.realm_ready() is False
        with pytest.raises(RealmStageError, match="ConnectError"):
            await admin.login("meho", "meho-admin", "s")


# --- The Job entry point -----------------------------------------------------


def test_main_runs_the_keycloak_stage(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    ran: list[tuple[Plan, str]] = []

    async def fake_run(plan: Plan, environ: Mapping[str, str], namespace: str) -> None:
        ran.append((plan, namespace))

    monkeypatch.setattr(core_keycloak, "_run_in_cluster", fake_run)
    monkeypatch.setenv(PLAN_ENV, _plan(_REALM_FILE).model_dump_json())
    monkeypatch.setenv("POD_NAMESPACE", "meho")

    assert core_bootstrap.main(["keycloak"]) == 0
    assert ran == [(_plan(_REALM_FILE), "meho")]
    assert capfd.readouterr().err == ""


def test_main_reports_one_line_on_failure(
    monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv(PLAN_ENV, _plan(_REALM_FILE).model_dump_json())
    monkeypatch.delenv("POD_NAMESPACE", raising=False)

    assert core_bootstrap.main(["keycloak"]) == 1
    err = capfd.readouterr().err.strip().splitlines()
    assert err == ["core_bootstrap_failed: POD_NAMESPACE is not set; the chart sets it on the Job."]


def test_main_refuses_an_unknown_stage(capfd: pytest.CaptureFixture[str]) -> None:
    assert core_bootstrap.main(["vault"]) == 2
    assert core_bootstrap.main([]) == 2
    assert "stages: keycloak" in capfd.readouterr().err


_TOUCH_FLOW = "meho approval touch"


async def test_upgrade_does_not_make_the_touch_flow_or_bind_the_console_to_it(
    capfd: pytest.CaptureFixture[str],
) -> None:
    """#6213: the stage never makes the console's touch flow or binds it on meho-web.

    Only ``meho-web`` binds the touch flow, so the stage leaves it out. A
    running realm gets the flow through the Keycloak operation
    ``keycloak.authflow.ensure_approval_touch``.
    """
    kc = FakeKeycloak(bootstrap=None)
    kc.import_realm(_realm_before_the_approval_flow())

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert _TOUCH_FLOW not in kc.flows
    assert "authenticationFlowBindingOverrides" not in kc.clients["meho-web"]
    assert not [c for c in kc.calls if _TOUCH_FLOW.replace(" ", "%20") in c[1]]
    out = capfd.readouterr().out
    assert (
        f"login flow {_TOUCH_FLOW}: not made here (no client of the realm file "
        "but meho-web binds it); no client is bound to it by this stage"
    ) in out
    # The approval sign-in flow is still made and bound.
    assert kc.clients["meho-cli-approve"]["authenticationFlowBindingOverrides"] == {
        "browser": kc.flows[_APPROVAL_FLOW]["id"]
    }


async def test_a_realm_with_the_touch_flow_keeps_the_console_binding() -> None:
    """A realm made from the file keeps meho-web on the touch flow after a run."""
    kc = _fresh()
    bound = kc.clients["meho-web"]["authenticationFlowBindingOverrides"]
    assert bound == {"browser": kc.flows[_TOUCH_FLOW]["id"]}

    await finish_realm(_plan(_REALM_FILE), _ENV, kc, FakeStore())

    assert kc.clients["meho-web"]["authenticationFlowBindingOverrides"] == bound
