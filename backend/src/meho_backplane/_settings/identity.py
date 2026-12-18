# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Sign-in settings: Keycloak, JWT claim names, the console login and its
sessions, and the metrics token.

Part of :class:`meho_backplane.settings.Settings`.
"""

import os
from typing import Any

from pydantic import BaseModel, Field, HttpUrl, SecretStr

from meho_backplane._settings._env import (
    env_kwargs,
    parse_bool_env,
)

#: The five MEHO login groups (``docs/decisions/login-role-groups.md``).
#: A person must be in exactly one of them. Override with
#: ``JWT_ROLE_GROUPS`` (comma-separated).
_DEFAULT_JWT_ROLE_GROUPS: tuple[str, ...] = (
    "MEHO-Readers",
    "MEHO-Operators",
    "MEHO-SA-Operators",
    "MEHO-Admins",
    "MEHO-Approvers",
)


def _parse_jwt_role_groups(raw: str) -> tuple[str, ...]:
    """Parse the comma-separated override, falling back to the five default groups.

    An empty / whitespace-only value keeps the built-in default groups so
    the one-group check never silently disappears on a blank env var.
    """
    parts = tuple(chunk.strip() for chunk in raw.split(",") if chunk.strip())
    return parts or _DEFAULT_JWT_ROLE_GROUPS


class IdentitySettings(BaseModel):
    """Sign-in settings.

    Attributes
    ----------
    keycloak_issuer_url:
        The OIDC issuer URL — for Keycloak typically
        ``https://<host>/realms/<realm>``, for authentik
        ``https://<host>/application/o/<slug>/``. The ``iss`` claim of
        every accepted JWT must equal this value, with or without a
        trailing slash; any other issuer is rejected. Use the form the
        login server publishes in its discovery document: the metadata
        routes (``/.well-known/oauth-protected-resource`` and
        ``/api/v1/auth-config``) return the value unchanged, and strict
        clients compare it byte-for-byte (RFC 8414 §3.3). Required (no
        default); the backplane refuses to start without it.
    keycloak_audience:
        The OIDC ``aud`` claim every accepted JWT must carry. The
        backplane is registered as a Keycloak client (e.g.
        ``meho-backplane``); only tokens whose ``aud`` matches that
        client id are honoured. Required.
    keycloak_cli_client_id:
        The OAuth ``client_id`` of the **public** device-code client
        that ``meho login`` uses to initiate the RFC 8628 device flow
        (suggested name ``meho-cli``). Surfaced through
        ``GET /api/v1/auth-config`` so the CLI can discover it without
        the operator hand-passing ``--client-id``. Must be a public
        client (no client secret) with the device-grant flow enabled
        and an audience mapper that injects ``keycloak_audience`` into
        the issued access token's ``aud`` claim — see
        ``deploy/values-examples/README.md`` for the realm-side recipe.
        Default ``""`` (unset) keeps backwards compatibility with the
        v0.3.1 endpoint shape: the field still appears on the response
        but the CLI surfaces an actionable error rather than silently
        misusing ``audience`` (which is the confidential resource-
        server identifier, not a public client).
    keycloak_cli_approve_client_id:
        The OAuth ``client_id`` of the **public** client that ``meho
        approvals approve`` uses for the browser sign-in of an
        approval (#5515). Default ``meho-cli-approve``. Surfaced through
        ``GET /api/v1/auth-config`` as ``cli_approve_client_id``. An
        approve on the command line or REST counts only when the token's
        ``azp`` claim is this client: a stored ``meho login`` token or an
        MCP token never approves. Empty means no token can approve; only
        the web interface can. Set via ``KEYCLOAK_CLI_APPROVE_CLIENT_ID``.
    keycloak_discovery_url:
        Realm base URL the backplane uses for its own calls to Keycloak:
        the discovery document and the token endpoint. For example the
        in-cluster Service address
        ``http://<release>-keycloak:8080/auth/realms/meho``. The issuer
        check keeps ``keycloak_issuer_url``, because tokens carry the
        public address. Empty (the default) means the issuer URL, as
        before (#4591).
    keycloak_jwks_cache_ttl_seconds:
        Maximum age of a cached JWKS document before it must be
        refetched. The cache also refreshes on a kid-miss (key
        rotation), so this TTL is a *safety net* against silent rotation
        of the same kid — a low-probability but high-impact attack
        surface — rather than the primary refresh trigger. Default 300
        (5 minutes) follows the OIDC ecosystem norm.
    keycloak_jwt_leeway_seconds:
        Clock-skew tolerance applied to ``exp`` and ``nbf`` claim
        validation. Real-world deployments routinely drift a few seconds
        between Keycloak and backplane hosts; default 30s absorbs that
        without giving meaningful runway to a stolen-token replay.
    jwt_tenant_claim_name:
        Name of the JWT claim that carries the operator's tenant UUID.
        Default ``tenant_id`` matches the Keycloak protocol-mapper
        recipe documented for G0.1 (Task #235); operators whose realm
        is configured to surface tenancy under a different claim name
        (``tid``, ``org_id``, etc.) override via env var. Read once
        per request by ``verify_jwt`` — the string itself never leaves
        :class:`Settings`.
    jwt_tenants_claim_name:
        Name of the JWT claim that lists every tenant the person is in
        (#5236). Default ``meho_tenants``. Each entry is
        ``<tenant-uuid>:<tenant>:<RoleGroup>``, for example
        ``3f0c...:lab-a:Operators``; ``verify_jwt`` reads the list into
        :attr:`~meho_backplane.auth.operator.Operator.tenants`. The claim
        is optional: no claim means an empty list. Bad entries are left
        out and logged. When the list is not empty, the current tenant is
        picked from it per request (``Meho-Tenant`` header, #5239) and
        ``jwt_tenant_claim_name`` / ``jwt_tenant_role_claim_name`` are not
        used. See ``docs/decisions/2026-10-28-several-tenants-per-person.md``.
    jwt_tenant_role_claim_name:
        Name of the JWT claim that carries the operator's
        :class:`~meho_backplane.auth.operator.TenantRole`. Default
        ``tenant_role`` matches the same protocol-mapper recipe.
        Override only when the realm exposes the role under a
        different attribute.
    jwt_role_groups:
        Names of the login groups that give a person their tenant and
        role (``docs/decisions/login-role-groups.md``). Default: the
        five groups ``MEHO-Readers``, ``MEHO-Operators``,
        ``MEHO-SA-Operators``, ``MEHO-Admins`` and ``MEHO-Approvers``.
        MEHO reads the old group ``MEHO-SA-Operators`` as Operators and
        ``MEHO-Approvers`` as Readers.
        A person must be in exactly one of them: in two, Keycloak copies
        ``tenant_role`` from whichever group it finds first, so the role
        is unpredictable. ``verify_jwt`` reads the token's ``groups``
        claim and refuses a token that names two or more of these
        groups with ``401 multiple_role_groups`` (#4594). A token with
        no ``groups`` claim (service accounts, agents, check runners) is
        not checked, and neither is a token with a ``meho_tenants`` list:
        that token gets the one-group-per-tenant check instead (#5239).
        A name with and without a leading ``/`` is the
        same group, because the group-membership mapper can send full
        group paths. Upper and lower case do not count either:
        ``meho-operators`` is the same group as ``MEHO-Operators``.
        Override with ``JWT_ROLE_GROUPS`` (comma-separated) when a site
        renames the groups; a blank value keeps the default. A renamed
        group must end with its kind (``Corp-Operators``).
    jwt_principal_kind_claim_name:
        Name of the JWT claim that carries the principal-kind
        discriminator (``user`` / ``service`` / ``agent``) added by
        G11.2-T1 (#815). Default ``principal_kind`` matches the agent-
        client protocol-mapper recipe in
        ``docs/cross-repo/keycloak-agent-client.md``. The claim is
        **optional** — tokens that carry no claim resolve to ``user``,
        unless the token is positively identified as an IdP service
        account (see :attr:`jwt_service_account_username_prefix`), in
        which case it resolves to ``service`` (#3178).
    jwt_service_account_username_claim:
        Name of the JWT claim carrying the principal's username, read
        only to classify a client-credentials token whose
        ``principal_kind`` claim is absent (#3178). Default
        ``preferred_username`` matches Keycloak's built-in username
        mapper. Override when the realm surfaces the username elsewhere.
    jwt_service_account_username_prefix:
        Prefix that positively marks an IdP service-account
        (OAuth2 client-credentials) token on the
        :attr:`jwt_service_account_username_claim` value (#3178). Default
        ``service-account-`` is Keycloak's reserved naming for the
        service-account user it mints per client (``service-account-
        <clientId>``). A token whose username bears this prefix and that
        carries **no** explicit ``principal_kind`` claim classifies as
        ``service`` so the #3152 standing-grants gate evaluates it;
        every other token stays ``user`` (fail-closed — only a positive
        marker upgrades). An empty string disables the marker entirely.
    jwt_capabilities_claim_name:
        Name of the JWT claim that carries the tenant-provisioned
        capability keys (a JSON array of strings) added by G4.5-T1
        (#1519). Default ``capabilities``. Drives the MCP capability
        gate (:class:`~meho_backplane.mcp.registry.ToolDefinition`'s
        ``required_capability``). The claim is **optional** — tokens
        that carry no claim (or a malformed value) resolve to the empty
        set, so capability-gated tools are simply absent for that
        operator (fail-closed). Override only when the realm exposes the
        capability list under a different attribute.
    jwt_scopes_claim_name:
        Name of the JWT claim that carries the session's OAuth 2.0 scope
        grant (Initiative #3153, #3154). Default ``scope`` matches the
        RFC 9068 §2.2.3 / RFC 6749 §3.3 access-token convention (a
        space-delimited string; a JSON array is also tolerated). Drives
        the MCP agent-surface filter — a session whose set carries
        ``mcp:admin`` additionally lists the operator planes. The claim is
        **optional** and **fail-closed** — tokens that carry no claim (or
        a malformed value) resolve to the empty set, so the session sees
        only the default working surface. Override only when the realm
        surfaces the grant under a different attribute.
    jwt_platform_admin_claim_name:
        Name of the JWT claim that carries the cross-tenant
        ``platform_admin`` flag (a JSON boolean). Default
        ``platform_admin``. The flag is orthogonal to
        :class:`~meho_backplane.auth.operator.TenantRole` and marks a
        genuine platform / cross-tenant operator. The claim is
        **optional** and **fail-closed** — tokens that carry no claim
        (or a malformed value) resolve to ``False``. The fact counts for
        a person only: an agent, service or runner login is never a
        platform admin, also when its token carries the claim. Override
        only when the realm exposes the flag under a different attribute.
    jwt_platform_admin_role_name:
        Optional **alternative** source for the cross-tenant
        ``platform_admin`` flag: the name of a Keycloak **realm role**
        that grants it. Default ``None`` (unset) — behaviour is then
        exactly the boolean-claim path above. When set (via
        ``JWT_PLATFORM_ADMIN_ROLE_NAME``), ``platform_admin`` resolves
        to ``True`` if **either** the boolean claim above says true
        **or** this exact role name appears in the token's
        ``realm_access.roles`` list (the default Keycloak roles-scope
        shape) — accommodating realms that express platform authority
        as a realm role rather than a dedicated boolean mapper. The
        match is **exact string equality** (no prefix / substring), and
        the source stays **fail-closed**: a malformed ``realm_access``
        shape or an absent role resolves to ``False``.
    jwt_approver_claim_name:
        Name of the JWT claim ``approver`` (default). MEHO does not read
        this claim in any token form: it gives no approval right. MEHO
        keeps the ``approver`` flag in the code; no role gives it today,
        and roles that customers define come later. The setting stays
        until the old group names are removed.
    jwt_self_approver_group:
        Name of the old login group ``MEHO-SA-Operators`` (default). MEHO
        reads that group as Operators: it gives no self-approval. A token
        without a ``meho_tenants`` claim that names this group may still
        approve where a routing entry names the old kind ``SA-Operators``.
        The setting stays until the old group names are removed. A blank
        value keeps the default.
    jwt_runner_id_claim_name:
        Name of the JWT claim that carries a satellite runner principal's
        row UUID (Initiative #2415, #2502). Default ``runner_id`` matches
        the hardcoded ``runner_id`` mapper the ``meho runner-principal
        register`` path stamps on the runner client. The claim is
        **optional** at extraction — user / service / agent tokens carry
        no claim and resolve to ``runner_id=None``; a ``principal_kind=
        runner`` token *without* it is rejected 401
        (``missing_runner_id_claim``). Override only when the realm
        exposes the id under a different attribute.
    keycloak_admin_url:
        Base URL of the Keycloak Admin REST API for the realm managing
        MEHO principals, e.g.
        ``https://keycloak.example.test/admin/realms/meho``. Used by the
        agent-principal lifecycle service (G11.2-T1) to register /
        list / revoke agent Keycloak clients. Default ``""`` (unset)
        leaves the admin surface inoperative (register/revoke return
        503) but does not prevent the backplane from starting.
    keycloak_admin_client_id:
        ``client_id`` of the confidential Keycloak client that the
        backplane authenticates against the Admin REST API. Must hold
        the ``manage-clients`` service-account role on the realm.
        Default ``""`` (unset). See
        ``docs/cross-repo/keycloak-agent-client.md`` §Admin-client setup.
    keycloak_admin_client_secret:
        Client secret for :attr:`keycloak_admin_client_id`. Default
        ``""`` (unset). Never logged; never surfaced in API responses.
    enable_rbac_test_route:
        When ``True``, mounts the ``/api/v1/rbac-test/*`` stub routes
        from :mod:`meho_backplane.api.v1.rbac_test` for end-to-end
        verification of :func:`~meho_backplane.auth.rbac.require_role`.
        Default ``False``: production deploys leave the routes
        unmounted (404). CI integration jobs flip the env var
        ``MEHO_ENABLE_RBAC_TEST_ROUTE=1`` for the RBAC pipeline only.
        The flag is read at FastAPI app construction time; flipping it
        after import has no effect — every test that needs the routes
        builds its own :class:`~fastapi.FastAPI` with the flag set.
    backplane_url:
        Canonical externally-visible URL of this backplane, e.g.
        ``https://meho.example.test``. Used to construct the MCP server's
        canonical URI (G0.5-T2) and the absolute URL the RFC 9728
        ``WWW-Authenticate: resource_metadata=...`` header points at.
        Default ``""`` is fail-closed for MCP: a request to ``/mcp``
        with the default value cannot validate (token audience can
        never equal the empty derived URI), and the
        ``/.well-known/oauth-protected-resource`` metadata document
        will surface an empty ``resource`` field that fails RFC 9728
        validation on the client side. Operators MUST set this before
        enabling MCP traffic. Leaving it empty in dev / chassis-only
        deployments keeps the chassis routes operational.
    mcp_resource_uri:
        The canonical URI of this backplane's MCP server, sent as the
        ``resource`` parameter on OAuth 2.1 authorisation / token
        requests per RFC 8707 and returned in the RFC 9728 ``resource``
        field. JWTs presented at ``/mcp`` MUST carry this value in
        their ``aud`` claim. Default ``""`` falls back to
        ``f"{backplane_url}/mcp"`` at use time; operators with non-
        standard MCP mounts (e.g. ``/api/mcp``) override per
        environment. Per the MCP 2025-06-18 spec's canonical-URI
        guidance, prefer the no-trailing-slash form.
    ui_keycloak_client_id:
        OAuth ``client_id`` of the **confidential** Keycloak client the
        operator-console BFF login flow authenticates against. Initiative
        #337 (G10.0 Frontend chassis), Task #865. Distinct from
        :attr:`keycloak_cli_client_id` (the public device-code client
        ``meho login`` uses) and from :attr:`keycloak_audience` (the
        resource-server identifier the backplane validates JWT ``aud``
        claims against): the BFF needs a *confidential* client with a
        secret because the authorization-code flow runs server-side at
        ``/ui/auth/callback`` and the token-endpoint exchange carries
        ``client_id`` + ``client_secret`` in the request body. Suggested
        name ``meho-web``. Configured per the recipe in
        ``docs/cross-repo/keycloak-web-client.md``. Default ``""``
        (unset) keeps the chassis-only deploys booting; any ``/ui/auth/*``
        request with the default surfaces an actionable error rather than
        silently misusing one of the other client ids.
    ui_keycloak_approve_client_id:
        OAuth ``client_id`` of the console's approval sign-in client
        (#6282). Default ``meho-web-approve``. A confidential client with
        the same secret as :attr:`ui_keycloak_client_id`, bound to the
        approval sign-in flow ``meho approval sign-in level``. The console
        uses it only for its second sign-in, the fresh sign-in before it
        shows a secret value; the normal console login keeps
        :attr:`ui_keycloak_client_id`. An approve in the console does not
        use it. Empty means the console has no second sign-in. Env var
        ``UI_KEYCLOAK_APPROVE_CLIENT_ID``.
    ui_keycloak_client_secret:
        Client secret of the confidential ``meho-web`` Keycloak client.
        Initiative #337, Task #865. Sourced from Vault in production
        (same render-into-env chain that lands ``DATABASE_URL`` /
        ``UI_SESSION_ENCRYPTION_KEY``): the deploy renders the value
        into the pod's ``UI_KEYCLOAK_CLIENT_SECRET`` env var; this field
        reads it once at startup via :func:`get_settings`. The value
        leaves the pod environment only as the body of the POST to
        Keycloak's token endpoint in :mod:`meho_backplane.ui.auth.flow`
        — never logged, never surfaced in error bodies, never copied
        into structlog context. The field is a :class:`~pydantic.SecretStr`,
        so ``repr``, ``str``, the JSON dump and a log line show
        ``**********``; only ``.get_secret_value()`` gives the value, and
        only the login flow and the feature check call it. Default ``""`` (unset) is fail-fast: the
        BFF login flow rejects token-exchange attempts without an
        explicit secret rather than silently falling back to an empty
        body (which Keycloak would reject as ``invalid_client``, but the
        explicit precheck names the missing knob so operator remediation
        is unambiguous).
    ui_session_sliding_extension_seconds:
        Sliding-session window, in seconds. Initiative #338
        (G10.1 Activity broadcast UI), Task #869 (the broadcast
        wall-monitor's long-display requirement). The BFF session row's
        ``expires_at`` is set at login to roughly the access-token TTL,
        so a wall-monitor display left running for hours would otherwise
        cross ``expires_at`` mid-display; the next SSE reconnect to
        ``/ui/broadcast/stream`` would then be 302-redirected to login,
        and the browser ``EventSource`` permanently fails on a non-200
        response -- the feed dies silently. On every active ``/ui/*``
        request,
        :func:`meho_backplane.ui.auth.session_store.load_session`
        extends ``expires_at`` to ``now + this window`` when the row is
        within the window of expiry, so an in-use session never lapses
        mid-display. ``0`` disables the sliding extension (the session
        expires strictly at its login-time ``expires_at``). Default
        3600 (one hour) -- a value large enough that a wall display
        refreshing the page or reconnecting the stream within the hour
        keeps the session alive, small enough that an abandoned tab
        lapses within the hour. Always bounded by
        ``ui_session_absolute_lifetime_seconds`` so the extension is not
        unbounded.
    ui_session_absolute_lifetime_seconds:
        Hard ceiling, in seconds, on how long a BFF session may live
        from ``created_at`` regardless of sliding extension. Task #869.
        The sliding extension (above) keeps an actively-viewed session
        alive, but without an absolute cap a permanently-displayed wall
        monitor would create an immortal session -- a standard
        idle-vs-absolute session-timeout pairing (OWASP ASVS v4 §3.3).
        :func:`load_session` never extends ``expires_at`` past
        ``created_at + this cap``; once the cap is reached the session
        lapses on its next load and the operator re-authenticates.
        Default 36000 (10 hours) -- the same as the shipped realm's
        ``ssoSessionMaxLifespan``, so the console session ends with the
        login server's session and not after it (#5518). Must exceed
        ``ui_session_sliding_extension_seconds`` for the sliding window
        to have any effect.
    ui_session_read_revalidation_seconds:
        Drift threshold, in seconds, for the BFF read path's
        access-token revalidation
        (:func:`meho_backplane.ui.auth.revalidation.revalidate_read_session`).
        The ``/ui/*`` read surfaces authenticate off the decrypted
        ``web_session`` row; without revalidation a token revoked at
        Keycloak (or a demoted role) keeps authorizing reads until the
        row hits ``ui_session_absolute_lifetime_seconds``. The session
        middleware therefore re-presents the stored token to the
        JWKS-cached JWT chain whenever the session has not been
        revalidated within this window -- an in-memory signature check
        on a cache hit, escalating to one refresh-grant round-trip only
        when the token is past ``exp`` (the point where IdP-side
        revocation surfaces as ``invalid_grant`` and the operator is
        bounced to login). Worst-case read-path revocation lag is
        roughly ``access-token TTL + this window``. Default 300 (five
        minutes; comparable to the typical Keycloak access-token TTL,
        bounding total lag to ~10 minutes). ``0`` revalidates on every
        read request -- the strictest setting; the added cost stays an
        in-memory check per request between token expiries.
    per_action_sign_in_max_age_seconds:
        How old a sign-in may be for an action that needs a fresh sign-in
        each time (#5515): turning approval off or lowering a risk level
        for an operation (#4711), removing a block on the person's own
        login, and approving the person's own change of rights. The check
        reads the token's ``auth_time`` claim, so renewing the token does
        not make the sign-in newer; see
        :mod:`meho_backplane.auth.fresh_sign_in`. Default ``300`` (five
        minutes). Set via ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS``.
    mcp_require_session_id:
        Whether ``POST /mcp`` rejects requests that omit the
        ``Mcp-Session-Id`` header (G8.2-T2 #1010 + G0.14-T6 #1147).
        **Strictly gates enforcement, not capture.** Capture is
        unconditional: any request that includes a parseable
        ``Mcp-Session-Id`` header has the value bound to the structlog
        contextvar and lands on
        ``audit_log.agent_session_id`` regardless of this knob (so
        G8.2 audit-replay lights up automatically on default deploys
        for any client that sends the header — Claude Code does, by
        default). Default ``False``: a missing or malformed header is
        accepted, the audit row's ``agent_session_id`` lands as NULL,
        and the call proceeds. Flip ``MCP_REQUIRE_SESSION_ID=true`` in
        deployments that mandate every agent call carry a session id
        (compliance environments); a missing/empty header then returns
        a JSON-RPC ``-32600`` Invalid Request before dispatch, so no
        audit row is written for the rejected call. A
        present-but-malformed header is **not** a rejection — the
        client did send a session id (just an unparseable one), so the
        require contract is satisfied at the transport layer; the row
        gets a NULL ``agent_session_id`` and structlog logs the
        malformation as a warning so the misbehaving client is
        observable. The current value is reported as
        ``"enforced"`` / ``"always"`` on ``GET /api/v1/health`` via
        :func:`~meho_backplane.mcp.server.mcp_session_id_capture_mode`
        so operators can confirm the deploy's audit-replay capture
        state without diffing env vars.
    """

    keycloak_issuer_url: HttpUrl
    keycloak_audience: str = Field(min_length=1)
    keycloak_cli_client_id: str = ""
    keycloak_cli_approve_client_id: str = "meho-cli-approve"
    keycloak_discovery_url: HttpUrl | None = None
    keycloak_jwks_cache_ttl_seconds: int = Field(default=300, gt=0)
    keycloak_jwt_leeway_seconds: int = Field(default=30, ge=0)
    jwt_tenant_claim_name: str = Field(default="tenant_id", min_length=1)
    jwt_tenants_claim_name: str = Field(default="meho_tenants", min_length=1)
    jwt_tenant_role_claim_name: str = Field(default="tenant_role", min_length=1)
    jwt_role_groups: tuple[str, ...] = _DEFAULT_JWT_ROLE_GROUPS
    jwt_principal_kind_claim_name: str = Field(default="principal_kind", min_length=1)
    jwt_service_account_username_claim: str = Field(default="preferred_username", min_length=1)
    jwt_service_account_username_prefix: str = Field(default="service-account-")
    jwt_capabilities_claim_name: str = Field(default="capabilities", min_length=1)
    jwt_scopes_claim_name: str = Field(default="scope", min_length=1)
    jwt_platform_admin_claim_name: str = Field(default="platform_admin", min_length=1)
    jwt_platform_admin_role_name: str | None = None
    jwt_approver_claim_name: str = Field(default="approver", min_length=1)
    jwt_self_approver_group: str = Field(default="MEHO-SA-Operators", min_length=1)
    jwt_runner_id_claim_name: str = Field(default="runner_id", min_length=1)
    keycloak_admin_url: str = ""
    keycloak_admin_client_id: str = ""
    keycloak_admin_client_secret: str = Field(default="", repr=False)
    enable_rbac_test_route: bool = False
    backplane_url: str = ""
    #: A PEM file with the CA of the console certificate, which the
    #: first-start list trusts in addition to the system trust bundle when
    #: it connects to ``backplane_url`` (#6698). Form 2 sets
    #: ``CONSOLE_CA_FILE`` to the ConfigMap that ``meho-host certificate``
    #: writes (``values-single-node.yaml``). Empty (the default): only the
    #: system trust bundle.
    console_ca_file: str = ""
    mcp_resource_uri: str = ""
    # #5515 -- how old a sign-in may be for an action that needs a fresh
    # sign-in each time: turning approval off (#4711), removing your own
    # block, and approving your own change of rights.
    per_action_sign_in_max_age_seconds: int = Field(default=300, ge=30, le=3600)
    ui_keycloak_client_id: str = ""
    ui_keycloak_approve_client_id: str = "meho-web-approve"
    ui_keycloak_client_secret: SecretStr = SecretStr("")
    # G10.1-T3 #869 — BFF sliding-session knobs for the broadcast
    # wall-monitor's long-display requirement. The sliding extension
    # keeps an actively-viewed session alive past its login-time
    # ``expires_at`` (so a wall display never logs out mid-stream);
    # the absolute cap bounds that extension so a permanent display
    # cannot create an immortal session. ``sliding=0`` disables the
    # extension. See the field docstrings above for the full rationale.
    ui_session_sliding_extension_seconds: int = Field(default=3600, ge=0)
    ui_session_absolute_lifetime_seconds: int = Field(default=36000, gt=0)
    # BFF read-path revalidation drift threshold. The session
    # middleware re-presents the stored access token to the JWT chain
    # when a session has not been revalidated within this window, so a
    # revoked / demoted IdP grant stops authorizing ``/ui/*`` reads
    # within ~(access-token TTL + this window) instead of the absolute
    # session lifetime. ``0`` = revalidate on every read request.
    # See the field docstring above for the full rationale.
    ui_session_read_revalidation_seconds: int = Field(default=300, ge=0)
    # #2642 (G0.37) — the in-process check-runner's own service-principal
    # identity for background dispatch. Both empty (the default) keeps
    # today's behaviour bit-for-bit: the runner's synthetic operator carries
    # ``raw_jwt=""`` and a target whose credentials need an operator-context
    # read fails closed. Set both and the runner mints a Keycloak
    # ``client_credentials`` token for this confidential client and presents
    # it as the synthetic operator's bearer token, so a per-operator-WIF GSM
    # deploy has a real subject token to exchange at ``sts.googleapis.com``
    # (and a Vault deploy has a JWT its ``meho-mcp`` role can bind, once the
    # principal is granted one). Distinct from the #2415 *satellite*-runner
    # principals, which authenticate an external runner **to** MEHO; this one
    # authenticates MEHO's own background dispatch **outward**.
    check_runner_client_id: str = Field(default="")
    check_runner_client_secret: str = Field(default="", repr=False)
    # #3499 — opt-in bearer-token guard for the operational exposition
    # endpoints ``GET /metrics`` (:mod:`meho_backplane.main`) and
    # ``GET /ready`` (:mod:`meho_backplane.health`). Both are served on the
    # shared ingress and, unauthenticated, leak operational metrics and the
    # effective four-eyes / feature-gate posture to anyone who can reach it.
    # Empty ("", the default) closes both: ``/metrics`` answers 401 and
    # ``/ready`` leaves out ``features`` for every caller, unless
    # ``metrics_allow_unauthenticated`` is on. Set it to a shared secret to
    # require
    # ``Authorization: Bearer <token>`` on ``/metrics`` (constant-time
    # compared in :mod:`meho_backplane.metrics_access`); a deployment that
    # turns it on must then hand the same token to the scraper (Prometheus
    # ``bearer_token`` / ServiceMonitor ``bearerTokenSecret``). ``/ready``
    # never answers 401 (#3594): without the bearer it still returns the
    # readiness verdict but leaves out the ``features`` block, so the
    # kubelet readiness probe needs no header.
    # ``/healthz`` (pure liveness, no posture) is deliberately never guarded,
    # so a bearer-less liveness path always exists. A **source-CIDR** allow
    # was considered and rejected: behind the shared ingress the app sees the
    # proxy's IP, not the real client's, so a peer-IP CIDR check cannot
    # distinguish a booth visitor from the scraper without trusting a
    # spoofable ``X-Forwarded-For``. ``repr=False`` keeps the token out of
    # ``Settings`` reprs / structured logs.
    metrics_auth_token: str = Field(default="", repr=False)
    # With no ``metrics_auth_token``, open ``/metrics`` and the ``features``
    # block of ``/ready`` to every caller. Off by default. The chart sets it
    # only for ``metricsAuth.enabled: false``. Ignored when a token is set.
    metrics_allow_unauthenticated: bool = Field(default=False)
    mcp_require_session_id: bool = False

    @property
    def keycloak_discovery_base(self) -> str:
        """Realm base URL for discovery and token calls, without a trailing slash.

        ``KEYCLOAK_DISCOVERY_URL`` when set, else the issuer URL.
        """
        return str(self.keycloak_discovery_url or self.keycloak_issuer_url).rstrip("/")


def identity_env() -> dict[str, Any]:
    """Read the fields of :class:`IdentitySettings` from the environment."""
    return env_kwargs(
        keycloak_issuer_url=os.environ["KEYCLOAK_ISSUER_URL"],
        keycloak_audience=os.environ["KEYCLOAK_AUDIENCE"],
        keycloak_cli_client_id=os.environ.get("KEYCLOAK_CLI_CLIENT_ID", ""),
        keycloak_cli_approve_client_id=os.environ.get(
            "KEYCLOAK_CLI_APPROVE_CLIENT_ID", "meho-cli-approve"
        ),
        keycloak_discovery_url=os.environ.get("KEYCLOAK_DISCOVERY_URL") or None,
        keycloak_jwks_cache_ttl_seconds=int(
            os.environ.get("KEYCLOAK_JWKS_CACHE_TTL_SECONDS", "300"),
        ),
        keycloak_jwt_leeway_seconds=int(
            os.environ.get("KEYCLOAK_JWT_LEEWAY_SECONDS", "30"),
        ),
        jwt_tenant_claim_name=os.environ.get("JWT_TENANT_CLAIM_NAME", "tenant_id"),
        jwt_tenants_claim_name=os.environ.get("JWT_TENANTS_CLAIM_NAME", "meho_tenants"),
        jwt_tenant_role_claim_name=os.environ.get(
            "JWT_TENANT_ROLE_CLAIM_NAME",
            "tenant_role",
        ),
        jwt_role_groups=_parse_jwt_role_groups(os.environ.get("JWT_ROLE_GROUPS", "")),
        jwt_principal_kind_claim_name=os.environ.get(
            "JWT_PRINCIPAL_KIND_CLAIM_NAME",
            "principal_kind",
        ),
        jwt_service_account_username_claim=os.environ.get(
            "JWT_SERVICE_ACCOUNT_USERNAME_CLAIM",
            "preferred_username",
        ),
        jwt_service_account_username_prefix=os.environ.get(
            "JWT_SERVICE_ACCOUNT_USERNAME_PREFIX",
            "service-account-",
        ),
        jwt_capabilities_claim_name=os.environ.get(
            "JWT_CAPABILITIES_CLAIM_NAME",
            "capabilities",
        ),
        jwt_scopes_claim_name=os.environ.get(
            "JWT_SCOPES_CLAIM_NAME",
            "scope",
        ),
        jwt_platform_admin_claim_name=os.environ.get(
            "JWT_PLATFORM_ADMIN_CLAIM_NAME",
            "platform_admin",
        ),
        jwt_platform_admin_role_name=(
            os.environ.get("JWT_PLATFORM_ADMIN_ROLE_NAME", "").strip() or None
        ),
        jwt_approver_claim_name=os.environ.get(
            "JWT_APPROVER_CLAIM_NAME",
            "approver",
        ),
        jwt_self_approver_group=(
            os.environ.get("JWT_SELF_APPROVER_GROUP", "").strip() or "MEHO-SA-Operators"
        ),
        jwt_runner_id_claim_name=os.environ.get(
            "JWT_RUNNER_ID_CLAIM_NAME",
            "runner_id",
        ),
        keycloak_admin_url=os.environ.get("KEYCLOAK_ADMIN_URL", "").strip(),
        keycloak_admin_client_id=os.environ.get("KEYCLOAK_ADMIN_CLIENT_ID", "").strip(),
        keycloak_admin_client_secret=os.environ.get("KEYCLOAK_ADMIN_CLIENT_SECRET", "").strip(),
        enable_rbac_test_route=parse_bool_env(
            os.environ.get("MEHO_ENABLE_RBAC_TEST_ROUTE"),
        ),
        backplane_url=os.environ.get("BACKPLANE_URL", ""),
        console_ca_file=os.environ.get("CONSOLE_CA_FILE", "").strip(),
        mcp_resource_uri=os.environ.get("MCP_RESOURCE_URI", ""),
        # #5515 -- the limit for an action that needs a fresh sign-in each time.
        per_action_sign_in_max_age_seconds=int(
            os.environ.get("PER_ACTION_SIGN_IN_MAX_AGE_SECONDS", "300"),
        ),
        ui_keycloak_client_id=os.environ.get("UI_KEYCLOAK_CLIENT_ID", "").strip(),
        ui_keycloak_approve_client_id=os.environ.get(
            "UI_KEYCLOAK_APPROVE_CLIENT_ID", "meho-web-approve"
        ).strip(),
        ui_keycloak_client_secret=SecretStr(
            os.environ.get("UI_KEYCLOAK_CLIENT_SECRET", "").strip()
        ),
        ui_session_sliding_extension_seconds=int(
            os.environ.get("UI_SESSION_SLIDING_EXTENSION_SECONDS", "3600"),
        ),
        ui_session_absolute_lifetime_seconds=int(
            os.environ.get("UI_SESSION_ABSOLUTE_LIFETIME_SECONDS", "36000"),
        ),
        ui_session_read_revalidation_seconds=int(
            os.environ.get("UI_SESSION_READ_REVALIDATION_SECONDS", "300"),
        ),
        check_runner_client_id=os.environ.get("CHECK_RUNNER_CLIENT_ID", "").strip(),
        check_runner_client_secret=os.environ.get("CHECK_RUNNER_CLIENT_SECRET", "").strip(),
        metrics_auth_token=os.environ.get("METRICS_AUTH_TOKEN", "").strip(),
        metrics_allow_unauthenticated=parse_bool_env(
            os.environ.get("METRICS_ALLOW_UNAUTHENTICATED", "false"),
        ),
        mcp_require_session_id=parse_bool_env(
            os.environ.get("MCP_REQUIRE_SESSION_ID"),
        ),
    )
