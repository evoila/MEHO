# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Content checks for the MEHO realm file of the built-in Keycloak (#4040).

The file ``deploy/charts/meho/charts/keycloak/files/meho-realm.json`` is what
Keycloak imports at its first start. These checks pin the realm the product
owner decided (``docs/decisions/login-role-groups.md``): three role groups that
carry ``tenant_id`` and ``tenant_role``,
the platform group that carries only ``platform_admin`` (#4043), the
``meho_tenant`` attribute and ``meho-tenants`` mapper for several tenants, the
clients, the mappers ``meho admin keycloak bootstrap-clients`` puts on the
clients people log in with, and no secret or host name written into the
file.
Every value that differs per install is a ``${...}`` placeholder that
Keycloak fills from the pod's environment during the import.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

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

#: The login client of each AI tool kind (MCP_CLIENT_PER_TOOL_KIND).
_TOOL_CLIENTS = ("meho-mcp-code", "meho-mcp-desktop")
_HUMAN_CLIENTS = ("meho-cli", "meho-mcp", *_TOOL_CLIENTS, "meho-web")
#: Every client a person signs in with, including the approval sign-in (#5515).
_PERSON_CLIENTS = (*_HUMAN_CLIENTS, "meho-cli-approve", "meho-web-approve")
_PLACEHOLDERS = {
    "MEHO_REALM_PUBLIC_URL",
    "MEHO_REALM_TENANT_ID",
    "MEHO_REALM_TENANT_NAME",
    "MEHO_REALM_ADMIN_CLIENT_SECRET",
    "MEHO_REALM_WEB_CLIENT_SECRET",
    "MEHO_REALM_CHECK_RUNNER_CLIENT_SECRET",
}


@pytest.fixture(scope="module")
def realm() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(_REALM_FILE.read_text())
    return data


def _client(realm: dict[str, Any], client_id: str) -> dict[str, Any]:
    matches = [c for c in realm["clients"] if c["clientId"] == client_id]
    assert len(matches) == 1, client_id
    return matches[0]


def test_realm_name_and_session_limits(realm: dict[str, Any]) -> None:
    assert realm["realm"] == "meho"
    assert realm["enabled"] is True
    assert realm["registrationAllowed"] is False
    # An offline login (the long login of the CLI and the MCP clients) ends
    # after 7 days at most.
    assert realm["offlineSessionMaxLifespanEnabled"] is True
    assert realm["offlineSessionMaxLifespan"] == 7 * 24 * 3600


def test_browser_is_remembered_for_30_days(realm: dict[str, Any]) -> None:
    # With "Remember me" ticked, a new login in the same browser asks nothing
    # for 30 days. The fresh sign-in for an approval still asks every time.
    thirty_days = 30 * 24 * 3600
    assert realm["rememberMe"] is True
    assert realm["ssoSessionIdleTimeoutRememberMe"] == thirty_days
    assert realm["ssoSessionMaxLifespanRememberMe"] == thirty_days


def test_passkeys_are_on_and_need_user_verification(realm: dict[str, Any]) -> None:
    # A passkey replaces password plus code. The device must check the
    # person (a PIN or a fingerprint), and the key must be one the browser
    # can offer without a user name first.
    assert realm["webAuthnPolicyPasswordlessPasskeysEnabled"] is True
    assert realm["webAuthnPolicyPasswordlessUserVerificationRequirement"] == "required"
    assert realm["webAuthnPolicyPasswordlessResidentKey"] == "required"


def test_login_page_and_account_page_offer_passkeys(realm: dict[str, Any]) -> None:
    # Keycloak makes its own browser flow at the import. That flow shows
    # "Sign in with Passkey" on the login page and skips the one-time code
    # after a passkey. The account page offers passkey registration while
    # the required action "webauthn-register-passwordless" is on, as it is
    # by default. So the realm file must not replace or turn off either.
    assert "browserFlow" not in realm
    assert "browser" not in {flow["alias"] for flow in realm["authenticationFlows"]}
    for action in realm.get("requiredActions", []):
        if action["alias"] == "webauthn-register-passwordless":
            assert action["enabled"] is True


def test_passkeys_do_not_use_the_old_discoverable_credential_field(
    realm: dict[str, Any],
) -> None:
    # Keycloak 26.7 replaced "Require discoverable credential" (Yes/No) with
    # "Discoverable credential". The old field logs a warning when set, and a
    # later Keycloak may remove it.
    assert "webAuthnPolicyPasswordlessRequireResidentKey" not in realm
    assert "webAuthnPolicyRequireResidentKey" not in realm


def test_events_are_kept_for_180_days_without_admin_event_details(
    realm: dict[str, Any],
) -> None:
    # Who logged in, and who changed the realm, must be answerable later.
    # The request body of an admin event can hold a secret, so it is not kept.
    assert realm["eventsEnabled"] is True
    assert realm["eventsExpiration"] == 180 * 24 * 3600
    assert realm["adminEventsEnabled"] is True
    assert realm["adminEventsDetailsEnabled"] is False
    assert realm["attributes"]["adminEventsExpiration"] == str(180 * 24 * 3600)


def test_wrong_passwords_lock_an_account_for_a_short_time(realm: dict[str, Any]) -> None:
    assert realm["bruteForceProtected"] is True
    # The lock always ends by itself: nobody is locked out for good.
    assert realm["permanentLockout"] is False
    assert realm["failureFactor"] == 5
    assert realm["waitIncrementSeconds"] == 60
    assert realm["maxFailureWaitSeconds"] == 600
    assert realm["maxDeltaTimeSeconds"] == 12 * 3600


def test_access_token_lifetime_is_written_down(realm: dict[str, Any]) -> None:
    assert realm["accessTokenLifespan"] == 300


def test_browser_session_limits_match_the_console(realm: dict[str, Any]) -> None:
    # The login server keeps a browser session for 1 hour without use and
    # 10 hours at most: the same as the console's own session (#5518).
    assert realm["ssoSessionIdleTimeout"] == 3600
    assert realm["ssoSessionMaxLifespan"] == 10 * 3600


def test_no_company_login_yet(realm: dict[str, Any]) -> None:
    # A later Task adds the company login (Active Directory, Entra ID).
    assert realm["identityProviders"] == []
    assert realm["identityProviderMappers"] == []


def _meho_tenant(role: str) -> list[str]:
    return [f"${{MEHO_REALM_TENANT_ID}}:${{MEHO_REALM_TENANT_NAME}}:{role}"]


def test_role_groups_with_tenant_attributes_and_the_platform_group(realm: dict[str, Any]) -> None:
    groups = {g["name"]: g["attributes"] for g in realm["groups"]}
    assert groups == {
        "MEHO-Readers": {
            "tenant_id": ["${MEHO_REALM_TENANT_ID}"],
            "tenant_role": ["read_only"],
            "meho_tenant": _meho_tenant("Readers"),
        },
        "MEHO-Operators": {
            "tenant_id": ["${MEHO_REALM_TENANT_ID}"],
            "tenant_role": ["operator"],
            "meho_tenant": _meho_tenant("Operators"),
        },
        "MEHO-Admins": {
            "tenant_id": ["${MEHO_REALM_TENANT_ID}"],
            "tenant_role": ["tenant_admin"],
            "meho_tenant": _meho_tenant("Admins"),
        },
        # Not a role group: it carries no tenant and no role, only the right
        # to act across tenants. The bootstrap Job puts the first admin here.
        "MEHO-Platform-Admins": {"platform_admin": ["true"]},
    }


def test_clients(realm: dict[str, Any]) -> None:
    assert {c["clientId"] for c in realm["clients"]} == {
        "meho-backplane",
        "meho-cli",
        "meho-cli-approve",
        "meho-mcp",
        "meho-mcp-code",
        "meho-mcp-desktop",
        "meho-web",
        "meho-web-approve",
        "meho-admin",
        "meho-check-runner",
    }


@pytest.mark.parametrize("client_id", _HUMAN_CLIENTS)
def test_human_clients_read_claims_from_groups(realm: dict[str, Any], client_id: str) -> None:
    mappers = {m["name"]: m for m in _client(realm, client_id)["protocolMappers"]}
    # The console also names the sign-in methods in its tokens (#6213).
    if client_id == "meho-web":
        amr = mappers.pop("amr")
        assert amr["protocolMapper"] == "oidc-amr-mapper"
    assert set(mappers) == {
        "audience-meho-backplane",
        "meho-mcp-audience",
        "tenant-id",
        "tenant-role",
        "approver",
        "platform-admin",
        "meho-tenants",
        "groups-claim",
    }
    for name, attribute, json_type in (
        ("tenant-id", "tenant_id", "String"),
        ("tenant-role", "tenant_role", "String"),
        ("approver", "approver", "boolean"),
        ("platform-admin", "platform_admin", "boolean"),
    ):
        mapper = mappers[name]
        assert mapper["protocolMapper"] == "oidc-usermodel-attribute-mapper"
        config = mapper["config"]
        assert config["user.attribute"] == attribute
        assert config["claim.name"] == attribute
        assert config["jsonType.label"] == json_type
        # The first group that carries the attribute wins, which is why a
        # person is in exactly one group.
        assert config["aggregate.attrs"] == "false"
        assert config["multivalued"] == "false"
        assert config["access.token.claim"] == "true"
        assert config["id.token.claim"] == "false"
        assert config["userinfo.token.claim"] == "true"
    # One person may be in role groups of several tenants: this mapper lists
    # the meho_tenant value of every group of the person.
    tenants = mappers["meho-tenants"]
    assert tenants["protocolMapper"] == "oidc-usermodel-attribute-mapper"
    assert tenants["config"] == {
        "user.attribute": "meho_tenant",
        "claim.name": "meho_tenants",
        "jsonType.label": "String",
        "aggregate.attrs": "true",
        "multivalued": "true",
        "id.token.claim": "false",
        "access.token.claim": "true",
        "introspection.token.claim": "true",
        "userinfo.token.claim": "true",
    }
    assert mappers["groups-claim"]["protocolMapper"] == "oidc-group-membership-mapper"
    assert mappers["audience-meho-backplane"]["config"]["included.client.audience"] == (
        "meho-backplane"
    )
    assert mappers["meho-mcp-audience"]["config"]["included.custom.audience"] == (
        "${MEHO_REALM_PUBLIC_URL}/mcp"
    )


def test_no_fixed_tenant_or_role_on_any_client(realm: dict[str, Any]) -> None:
    for client in realm["clients"]:
        for mapper in client.get("protocolMappers", []):
            assert mapper["protocolMapper"] != "oidc-hardcoded-claim-mapper", client["clientId"]


@pytest.mark.parametrize("client_id", _PERSON_CLIENTS)
def test_human_clients_default_scopes(realm: dict[str, Any], client_id: str) -> None:
    client = _client(realm, client_id)
    assert set(client["defaultClientScopes"]) == {
        "basic",
        "roles",
        "web-origins",
        "acr",
        "profile",
        "email",
    }


def test_cli_client_uses_device_flow(realm: dict[str, Any]) -> None:
    client = _client(realm, "meho-cli")
    assert client["publicClient"] is True
    assert client["directAccessGrantsEnabled"] is False
    assert client["attributes"]["oauth2.device.authorization.grant.enabled"] == "true"


def test_cli_client_requires_no_pkce(realm: dict[str, Any]) -> None:
    """CLI versions before 0.44.0 send no PKCE at the device login, and Keycloak checks it there.

    So the shipped realm leaves the method empty on `meho-cli`, and older
    CLIs keep working. The clients without a device login keep the PKCE method.
    """
    client = _client(realm, "meho-cli")
    assert "pkce.code.challenge.method" not in client["attributes"]
    for client_id in ("meho-cli-approve", "meho-mcp", *_TOOL_CLIENTS, "meho-web"):
        other = _client(realm, client_id)
        assert other["attributes"]["pkce.code.challenge.method"] == "S256"
        assert other["attributes"]["oauth2.device.authorization.grant.enabled"] == "false"


def test_cli_client_offers_a_long_login(realm: dict[str, Any]) -> None:
    """`meho login` asks for offline_access; it ends after 48 hours without use."""
    client = _client(realm, "meho-cli")
    assert client["optionalClientScopes"] == ["offline_access"]
    assert "offline_access" not in client["defaultClientScopes"]
    assert client["attributes"]["client.offline.session.idle.timeout"] == str(48 * 3600)


def test_mcp_client_browser_login(realm: dict[str, Any]) -> None:
    client = _client(realm, "meho-mcp")
    assert client["publicClient"] is True
    assert client["standardFlowEnabled"] is True
    assert client["attributes"]["pkce.code.challenge.method"] == "S256"
    assert client["attributes"]["client.offline.session.idle.timeout"] == str(48 * 3600)
    assert client["redirectUris"] == ["http://localhost:*", "http://127.0.0.1:*"]
    assert set(client["optionalClientScopes"]) == {
        "offline_access",
        "mcp:read",
        "mcp:execute",
        "mcp:admin",
    }


@pytest.mark.parametrize("client_id", _TOOL_CLIENTS)
def test_tool_clients_are_copies_of_the_mcp_client(realm: dict[str, Any], client_id: str) -> None:
    """Claude Code and Claude Desktop each get a client of their own.

    Only the id, the name and the description differ from ``meho-mcp``: the
    same public browser login with PKCE, the same loopback redirects, scopes,
    idle limit and mappers. So a token of either client carries the same
    claims as a ``meho-mcp`` token, and no fixed tenant or role.
    """
    mcp = _client(realm, "meho-mcp")
    client = _client(realm, client_id)
    assert client["publicClient"] is True
    assert client["attributes"]["pkce.code.challenge.method"] == "S256"
    assert "secret" not in client
    differ = {"clientId", "name", "description"}
    assert {k: v for k, v in client.items() if k not in differ} == {
        k: v for k, v in mcp.items() if k not in differ
    }
    assert client["name"] != mcp["name"]


def test_mcp_scopes_exist_and_keep_default_scopes(realm: dict[str, Any]) -> None:
    scopes = {s["name"]: s for s in realm["clientScopes"]}
    assert set(scopes) == {"mcp:read", "mcp:execute", "mcp:admin"}
    for scope in scopes.values():
        assert scope["attributes"]["include.in.token.scope"] == "true"
    # Without this attribute, a realm file that lists its own client scopes
    # gets none of Keycloak's built-in scopes (basic, profile, roles, ...).
    assert realm["attributes"]["CreateDefaultClientScopes"] == "true"


def test_web_client(realm: dict[str, Any]) -> None:
    client = _client(realm, "meho-web")
    assert client["publicClient"] is False
    assert client["secret"] == "${MEHO_REALM_WEB_CLIENT_SECRET}"
    assert client["standardFlowEnabled"] is True
    assert client["directAccessGrantsEnabled"] is False
    assert client["attributes"]["pkce.code.challenge.method"] == "S256"
    assert client["redirectUris"] == ["${MEHO_REALM_PUBLIC_URL}/ui/auth/callback"]
    assert client["attributes"]["post.logout.redirect.uris"] == (
        "${MEHO_REALM_PUBLIC_URL}/ui/auth/login"
    )


def test_console_approval_client(realm: dict[str, Any]) -> None:
    """``meho-web-approve`` is the console's approval sign-in (#6282).

    A confidential client with the secret of ``meho-web``, a callback of
    its own, no refresh token, a 15-minute token, and no grant that skips
    its login flow. Its tokens carry the claims MEHO checks, without the
    MCP audience.
    """
    client = _client(realm, "meho-web-approve")
    assert client["publicClient"] is False
    assert client["secret"] == "${MEHO_REALM_WEB_CLIENT_SECRET}"
    assert client["standardFlowEnabled"] is True
    assert client["directAccessGrantsEnabled"] is False
    assert client["implicitFlowEnabled"] is False
    assert client["serviceAccountsEnabled"] is False
    attributes = client["attributes"]
    assert attributes["pkce.code.challenge.method"] == "S256"
    assert attributes["oauth2.device.authorization.grant.enabled"] == "false"
    assert attributes["use.refresh.tokens"] == "false"
    assert attributes["access.token.lifespan"] == "900"
    assert "acr.loa.map" not in attributes
    assert client["redirectUris"] == ["${MEHO_REALM_PUBLIC_URL}/ui/auth/approval-callback"]
    mappers = {m["name"] for m in client["protocolMappers"]}
    assert mappers == {m["name"] for m in _client(realm, "meho-cli-approve")["protocolMappers"]}
    assert "meho-mcp-audience" not in mappers


def test_service_clients(realm: dict[str, Any]) -> None:
    admin = _client(realm, "meho-admin")
    assert admin["serviceAccountsEnabled"] is True
    assert admin["secret"] == "${MEHO_REALM_ADMIN_CLIENT_SECRET}"
    runner = _client(realm, "meho-check-runner")
    assert runner["serviceAccountsEnabled"] is True
    assert runner["secret"] == "${MEHO_REALM_CHECK_RUNNER_CLIENT_SECRET}"
    # The runner's tokens carry their own audience, so a secrets-store role
    # bound to meho-backplane does not accept them.
    audiences = [m["config"]["included.custom.audience"] for m in runner["protocolMappers"]]
    assert audiences == ["meho-check-runner"]
    backplane = _client(realm, "meho-backplane")
    assert backplane["publicClient"] is False
    assert "secret" not in backplane
    for flag in (
        "standardFlowEnabled",
        "implicitFlowEnabled",
        "directAccessGrantsEnabled",
        "serviceAccountsEnabled",
    ):
        assert backplane[flag] is False, flag


def test_admin_service_account_roles(realm: dict[str, Any]) -> None:
    (user,) = realm["users"]
    assert user["serviceAccountClientId"] == "meho-admin"
    assert user["clientRoles"] == {
        "realm-management": ["manage-clients", "manage-realm", "manage-users"]
    }


def test_only_known_placeholders(realm: dict[str, Any]) -> None:
    text = _REALM_FILE.read_text()
    assert set(re.findall(r"\$\{([^}]*)\}", text)) == _PLACEHOLDERS


def test_no_secret_or_host_written_in_the_file(realm: dict[str, Any]) -> None:
    for client in realm["clients"]:
        secret = client.get("secret")
        assert secret is None or re.fullmatch(r"\$\{[A-Z_]+\}", secret), client["clientId"]
    # Every absolute URL is either a loopback redirect or built from the
    # public-URL placeholder.
    for url in re.findall(r"https?://[^\"\s]+", _REALM_FILE.read_text()):
        assert url.startswith(("http://localhost:", "http://127.0.0.1:")), url


def test_cli_client_allows_the_fresh_sign_in_for_an_approval(realm: dict[str, Any]) -> None:
    """``meho approvals approve`` signs in again in the browser (#3979).

    The browser flow is on with a 127.0.0.1 loopback redirect only;
    ``meho login`` keeps the device flow. Same as the bootstrap recipe.
    """
    client = _client(realm, "meho-cli")
    assert client["standardFlowEnabled"] is True
    assert client["attributes"]["oauth2.device.authorization.grant.enabled"] == "true"
    assert client["redirectUris"] == ["http://127.0.0.1:*"]
    assert client["webOrigins"] == []


def test_approval_sign_in_client(realm: dict[str, Any]) -> None:
    """The fresh sign-in of ``meho approvals approve`` has its own client (#5515).

    Browser sign-in with PKCE on a 127.0.0.1 loopback redirect only, no
    device login, no ``offline_access``, no refresh token. Its access token
    lasts as long as the approval window. It has the claim mappers of
    ``meho-cli`` (so the token names the person, tenant and role) and the
    backplane audience, but not the MCP audience: the token is only for
    the approve call.
    """
    client = _client(realm, "meho-cli-approve")
    assert client["publicClient"] is True
    assert client["standardFlowEnabled"] is True
    assert client["implicitFlowEnabled"] is False
    assert client["directAccessGrantsEnabled"] is False
    assert client["serviceAccountsEnabled"] is False
    assert client["attributes"]["pkce.code.challenge.method"] == "S256"
    assert client["attributes"]["oauth2.device.authorization.grant.enabled"] == "false"
    assert client["redirectUris"] == ["http://127.0.0.1:*"]
    assert client["webOrigins"] == []
    # No refresh token; the access token lasts 15 minutes.
    assert client["attributes"]["use.refresh.tokens"] == "false"
    assert client["attributes"]["access.token.lifespan"] == "900"
    assert client["optionalClientScopes"] == []
    assert "offline_access" not in client["defaultClientScopes"]
    cli_mappers = {
        m["name"]: m
        for m in _client(realm, "meho-cli")["protocolMappers"]
        if m["name"] != "meho-mcp-audience"
    }
    assert {m["name"]: m for m in client["protocolMappers"]} == cli_mappers


def test_approval_client_has_its_own_sign_in_flow(realm: dict[str, Any]) -> None:
    """``meho-cli-approve`` signs in with a flow that always asks for the password.

    The flow has one conditional sub-flow at approval level 2: the level
    step, the password form and the one-time code step (when the person has
    set one up). No other step: no step that signs a person in without the
    form, and no step that sends the person to another sign-in system.
    """
    flows = {flow["alias"]: flow for flow in realm["authenticationFlows"]}
    flow = flows["meho approval sign-in level"]
    assert flow["topLevel"] is True
    assert flow["builtIn"] is False
    assert _client(realm, "meho-cli-approve")["authenticationFlowBindingOverrides"] == {
        "browser": flow["id"]
    }
    steps = [
        (step.get("authenticator") or step["flowAlias"], step["requirement"])
        for step in flow["authenticationExecutions"]
    ]
    assert steps == [("meho approval sign-in level - level 2", "CONDITIONAL")]
    level = flows["meho approval sign-in level - level 2"]
    assert level["topLevel"] is False
    assert [
        (s.get("authenticator") or s["flowAlias"], s["requirement"])
        for s in level["authenticationExecutions"]
    ] == [
        ("conditional-level-of-authentication", "REQUIRED"),
        ("auth-username-password-form", "REQUIRED"),
        ("meho approval sign-in level - one-time code", "CONDITIONAL"),
    ]
    code = flows["meho approval sign-in level - one-time code"]
    assert code["topLevel"] is False
    assert [(s["authenticator"], s["requirement"]) for s in code["authenticationExecutions"]] == [
        ("conditional-user-configured", "REQUIRED"),
        ("auth-otp-form", "REQUIRED"),
    ]
    # Only the two approval clients and the console have a flow of their own.
    bound = [c["clientId"] for c in realm["clients"] if c.get("authenticationFlowBindingOverrides")]
    assert bound == ["meho-cli-approve", "meho-web", "meho-web-approve"]
    # The console's approval client signs in with the same flow (#6282).
    assert _client(realm, "meho-web-approve")["authenticationFlowBindingOverrides"] == {
        "browser": flow["id"]
    }


def test_approval_level_is_level_2_and_asked_for_at_every_sign_in(realm: dict[str, Any]) -> None:
    """The realm names level 2 ``meho-approve``; only the approval flow reaches it (#6281).

    Level 1 is any normal sign-in and has no name, so a normal console, CLI
    or MCP login keeps ``acr`` ``"1"``. Maximum age 0 means the level is
    never taken from an earlier sign-in.
    """
    assert json.loads(realm["attributes"]["acr.loa.map"])["meho-approve"] == 2
    level_step = next(
        step
        for flow in realm["authenticationFlows"]
        for step in flow["authenticationExecutions"]
        if step.get("authenticator") == "conditional-level-of-authentication"
        and flow["alias"] == "meho approval sign-in level - level 2"
    )
    configs = {item["alias"]: item["config"] for item in realm["authenticatorConfig"]}
    assert configs[level_step["authenticatorConfig"]] == {
        "loa-condition-level": "2",
        "loa-max-age": "0",
    }
    # No other flow of the realm file gives level 2.
    levels = [
        configs[step["authenticatorConfig"]]["loa-condition-level"]
        for flow in realm["authenticationFlows"]
        for step in flow["authenticationExecutions"]
        if step.get("authenticator") == "conditional-level-of-authentication"
    ]
    assert levels.count("2") == 1


_TOUCH = "meho approval touch"


def _listed_steps(flows: dict[str, Any], alias: str, level: int = 0) -> list[tuple[Any, ...]]:
    """The steps of *alias* as Keycloak lists them: a sub-flow's steps follow it."""
    rows: list[tuple[Any, ...]] = []
    for step in sorted(flows[alias]["authenticationExecutions"], key=lambda s: s["priority"]):
        name = step.get("authenticator") or step["flowAlias"]
        rows.append((level, name, step["requirement"], step.get("authenticatorConfig")))
        if step["authenticatorFlow"]:
            rows.extend(_listed_steps(flows, step["flowAlias"], level + 1))
    return rows


def _configs(realm: dict[str, Any]) -> dict[str, dict[str, str]]:
    return {c["alias"]: c["config"] for c in realm["authenticatorConfig"]}


def test_touch_level_is_mapped_in_the_realm(realm: dict[str, Any]) -> None:
    """#6213: ``acr_values=meho-touch`` asks for level 3. Level 1 keeps its name "1".

    The map names both levels: ``meho-approve`` (2) and ``meho-touch`` (3).
    """
    assert json.loads(realm["attributes"]["acr.loa.map"]) == {"meho-approve": 2, "meho-touch": 3}


def test_console_login_flow_has_level_1_and_the_touch_level(realm: dict[str, Any]) -> None:
    """The console's flow: level 1 is today's login, level 3 is a passkey touch.

    Level 1 has the steps of Keycloak's own browser flow: the login cookie,
    the company login, the password form (which also takes a passkey) and
    the one-time code, which a passkey login skips. Level 3 asks for a passkey
    with user verification, and nothing else.
    """
    flows = {flow["alias"]: flow for flow in realm["authenticationFlows"]}
    flow = flows[_TOUCH]
    assert flow["topLevel"] is True
    assert flow["builtIn"] is False
    assert _listed_steps(flows, _TOUCH) == [
        (0, "auth-cookie", "ALTERNATIVE", None),
        (0, f"{_TOUCH} - levels", "ALTERNATIVE", None),
        (1, f"{_TOUCH} - level 1", "CONDITIONAL", None),
        (2, "conditional-level-of-authentication", "REQUIRED", f"{_TOUCH} - level 1"),
        (2, f"{_TOUCH} - sign-in", "REQUIRED", None),
        (3, "identity-provider-redirector", "ALTERNATIVE", None),
        (3, f"{_TOUCH} - password", "ALTERNATIVE", None),
        (4, "auth-username-password-form", "REQUIRED", None),
        (4, f"{_TOUCH} - one-time code", "CONDITIONAL", None),
        (5, "conditional-user-configured", "REQUIRED", None),
        (5, "conditional-credential", "REQUIRED", f"{_TOUCH} - skip code after passkey"),
        (5, "auth-otp-form", "REQUIRED", None),
        (1, f"{_TOUCH} - level 3", "CONDITIONAL", None),
        (2, "conditional-level-of-authentication", "REQUIRED", f"{_TOUCH} - level 3"),
        (2, "webauthn-authenticator-passwordless", "REQUIRED", f"{_TOUCH} - passkey"),
    ]
    configs = _configs(realm)
    assert configs[f"{_TOUCH} - level 1"] == {"loa-condition-level": "1", "loa-max-age": "36000"}
    # Maximum age 0: the touch counts for this one login only, so every
    # request for the touch level asks for a new passkey signature.
    assert configs[f"{_TOUCH} - level 3"] == {"loa-condition-level": "3", "loa-max-age": "0"}
    assert configs[f"{_TOUCH} - skip code after passkey"] == {
        "credentials": "webauthn-passwordless",
        "included": "false",
    }


def test_passkey_step_names_itself_in_amr_with_a_maximum_age(realm: dict[str, Any]) -> None:
    """Keycloak writes a step into ``amr`` only when its setting has a maximum age."""
    config = _configs(realm)[f"{_TOUCH} - passkey"]
    assert config["default.reference.value"] == "hwk"
    assert int(config["default.reference.maxAge"]) > 0


def test_every_step_setting_is_used_once(realm: dict[str, Any]) -> None:
    used = [
        step["authenticatorConfig"]
        for flow in realm["authenticationFlows"]
        for step in flow["authenticationExecutions"]
        if step.get("authenticatorConfig")
    ]
    assert sorted(used) == sorted(_configs(realm))


def test_only_the_console_uses_the_touch_flow(realm: dict[str, Any]) -> None:
    """The CLI, MCP and approval logins keep their flows; the console gets the touch flow."""
    flows = {flow["alias"]: flow for flow in realm["authenticationFlows"]}
    web = _client(realm, "meho-web")
    assert web["authenticationFlowBindingOverrides"] == {"browser": flows[_TOUCH]["id"]}
    for client_id in ("meho-cli", "meho-mcp"):
        assert "authenticationFlowBindingOverrides" not in _client(realm, client_id)
    amr = next(m for m in web["protocolMappers"] if m["name"] == "amr")
    assert amr["protocolMapper"] == "oidc-amr-mapper"
    assert amr["config"]["id.token.claim"] == "true"
    # MEHO reads the touch level from acr, which the acr scope puts in the tokens.
    assert "acr" in web["defaultClientScopes"]
