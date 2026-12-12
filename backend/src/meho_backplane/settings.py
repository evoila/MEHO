# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: single Settings model + one from_env constructor — the
# env-var contract is deliberately one flat file so the mapping is auditable in
# one place. Splitting is out of scope for a feature task.

"""Runtime configuration sourced from environment variables.

The backplane is configured exclusively through env vars in v0.1 — there
is no on-disk config file, no config server, and no live reload. Every
field has a documented default where one is sensible; required fields
(``keycloak_issuer_url``, ``keycloak_audience``) raise at startup if the
operator forgot to set them, which is the correct fail-closed behaviour
for a security-critical surface.

Settings are accessed through :func:`get_settings`, which caches a single
:class:`Settings` instance for the process lifetime. This keeps the
constructor's env-var parsing cost to once-per-process and gives every
module (including FastAPI dependencies) a stable singleton without
shipping a global. Tests override config by monkey-patching env vars and
clearing the cache via ``get_settings.cache_clear()``.

Pydantic v2 is the model engine; the ``BaseModel`` validators run at
construction time so a missing or malformed env var fails the import
chain immediately rather than days later under load.

Boolean env vars are parsed by :func:`_parse_bool` which accepts the
canonical truthy spellings (``1``, ``true``, ``yes``, ``on``,
case-insensitive) and treats every other value (including the empty
string) as ``False``. The accept-list is deliberately tight so a
``MEHO_ENABLE_RBAC_TEST_ROUTE=disabled`` typo doesn't silently mount
the test routes in production — the documented contract is that
*anything other than the four truthy spellings* is off.
"""

import os
from functools import lru_cache
from typing import Final
from uuid import UUID

from pydantic import BaseModel, Field, HttpUrl, SecretStr, ValidationInfo, field_validator
from pydantic.config import JsonDict

from meho_backplane.mcp_profile_config import ConnectorProfile, parse_connector_profiles
from meho_backplane.retrieval.embedding import (
    BAKED_MODEL_CACHE_DIR,
    DEFAULT_EMBEDDING_MODEL,
)

__all__ = [
    "AGENT_FACING",
    "RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES",
    "Settings",
    "get_settings",
    "parse_bool_env",
]

#: The mark of a setting that changes what an AI agent sees. Put it on a
#: ``bool`` field as ``Field(default=False, json_schema_extra=AGENT_FACING)``.
#: ``GET /version`` lists every marked setting with its value
#: (:func:`meho_backplane.version.agent_switches`). Only ``bool`` and ``int``
#: settings may carry it, so no text, address or secret reaches that answer.
AGENT_FACING: Final[JsonDict] = {"agent_facing": True}

#: Driver schemes accepted on ``DATABASE_URL``. Both are async — the
#: backplane refuses to construct a sync engine because every database
#: I/O path off the request hot loop must be ``await``-able (ADR 0004).
#: ``postgresql+asyncpg://`` is the production driver; ``sqlite+aiosqlite://``
#: is the v0.1 dev/test driver. Adding a third scheme requires both an
#: ADR amendment and a confirmed async driver shipping with that prefix.
_SUPPORTED_DATABASE_URL_SCHEMES: Final[tuple[str, ...]] = (
    "postgresql+asyncpg://",
    "sqlite+aiosqlite://",
)

#: URL schemes accepted on ``BROADCAST_REDIS_URL``. Mirrors redis-py's
#: own :func:`redis.asyncio.from_url` accept-list (``redis://`` for TCP,
#: ``rediss://`` for TLS, ``unix://`` for local-socket dev). ``valkey://``
#: is **not** included even though the backend is Valkey: redis-py
#: rejects the scheme at URL-parse time, and Valkey itself is
#: wire-compatible under ``redis://``. Validating up front turns a
#: misconfigured env var into a fail-fast startup error rather than a
#: silent first-``/ready`` failure.
_SUPPORTED_BROADCAST_URL_SCHEMES: Final[tuple[str, ...]] = (
    "redis://",
    "rediss://",
    "unix://",
)

#: The values ``AGENT_MODEL_BACKEND`` accepts (#5850). Each names one
#: backend of :func:`meho_backplane.agent.models.settings_model_resolver`.
AGENT_MODEL_BACKENDS: Final[tuple[str, ...]] = ("anthropic", "openai", "bedrock", "vcf-paif")

#: The values ``AGENT_GRANT_REQUIRED`` accepts (#6189). ``off`` keeps the
#: risk-level default for an agent with no matching grant; ``observe``
#: keeps it and logs what ``on`` would refuse; ``on`` refuses the call.
AGENT_GRANT_REQUIRED_MODES: Final[tuple[str, ...]] = ("off", "observe", "on")

#: The values ``APPROVAL_SIGN_IN_LEVEL`` accepts (#6281). ``off`` keeps the
#: checks of an approval sign-in as before; ``observe`` also logs a token
#: without the approval level; ``required`` refuses it; ``auto`` (the
#: default) refuses it when the realm gives the level, else observes.
APPROVAL_SIGN_IN_LEVEL_MODES: Final[tuple[str, ...]] = ("off", "observe", "auto", "required")

#: The values of ``APPROVAL_PRESENCE_TOUCH``.
APPROVAL_PRESENCE_TOUCH_MODES: Final[tuple[str, ...]] = ("off", "observe")

#: Truthy spellings accepted by :func:`_parse_bool`. Anything else
#: (including the empty string and "disabled") is treated as ``False``
#: so a misconfigured env var never silently enables a guarded surface.
_TRUTHY_ENV_VALUES: Final[frozenset[str]] = frozenset({"1", "true", "yes", "on"})

#: Floor for ``RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES`` (#3641). A completed
#: operation must always deliver its receipt (``status``, ``op_id``,
#: ``audit_id``, ``delivery`` and the remediation text), so the ceiling can
#: never be set below the size that receipt takes on the wire. 2 KiB holds
#: the receipt for an ASCII ``op_id`` of 256 characters with room to spare;
#: a test in ``tests/test_operations_delivery_budget.py`` pins that. An
#: ``op_id`` whose receipt would not fit (longer, or escaped non-ASCII
#: text) is refused before the operation runs
#: (``operations/delivery_budget.py``, ``refuse_undeliverable_receipt``).
RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES: Final[int] = 2048


def parse_bool_env(value: str | None) -> bool:
    """Return ``True`` only for the canonical truthy spellings.

    Used for env-var-backed boolean :class:`Settings` fields and by
    callers (``main.py``) that need the same parsing rule without
    instantiating :class:`Settings` (which requires every chassis env
    var to be set). The accept-list is intentionally tight: a typo
    like ``MEHO_ENABLE_RBAC_TEST_ROUTE=disabled`` evaluates to
    ``False`` rather than the truthy-by-non-empty default Python's
    ``bool(str)`` would produce.
    """
    if value is None:
        return False
    return value.strip().lower() in _TRUTHY_ENV_VALUES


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


class Settings(BaseModel):
    """Process-wide configuration knobs.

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
        approvals approve`` uses for the fresh browser sign-in of an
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
    vault_addr:
        Base URL of the Vault server, e.g. ``https://vault.example.test``.
        Required **only** for the Vault credential backend
        (``CREDENTIAL_BACKEND=vault``) and the Vault OIDC forward-auth
        chain, both of which hang off this endpoint. A GCP-native
        install (``CREDENTIAL_BACKEND=gsm``) runs no Vault, so this is
        optional and defaults to ``None``; a blank ``VAULT_ADDR`` env
        value coerces to ``None``. When ``None``, the first actual Vault
        use raises :class:`~meho_backplane.auth.vault.VaultNotConfiguredError`
        rather than the backplane refusing to start.
    vault_oidc_role:
        Vault role bound to the JWT auth method that the backplane
        forwards tokens against. Default ``meho-mcp`` matches Goal #11's
        requirement letter; operators provisioning a different Vault
        role can override per environment.
    vault_oidc_role_by_tenant:
        Optional per-tenant Vault JWT role map (#3852). Comma-separated
        ``<tenant-uuid>=<role-name>`` pairs; an operator whose
        ``tenant_id`` matches an entry logs into that role instead of
        ``vault_oidc_role``. Empty (the default) means every operator
        keeps ``vault_oidc_role`` -- today's single-role behaviour. Set
        via ``VAULT_OIDC_ROLE_BY_TENANT``. Lets one fixed role stop
        spanning tenants on a shared multi-tenant instance; the fail-closed boundary is each role's
        Vault policy + ``bound_claims``, provisioned consumer-side.
    vault_oidc_role_tenants:
        Optional list of the tenants that may use ``vault_oidc_role``.
        Comma-separated tenant UUIDs. Empty (the default) keeps
        ``vault_oidc_role`` for every tenant without an entry in
        ``vault_oidc_role_by_tenant``. When set, a tenant in neither list
        gets a clear refusal and no Vault login is tried. Set via
        ``VAULT_OIDC_ROLE_TENANTS``.
    vault_oidc_mount_path:
        Mount path of Vault's JWT/OIDC auth method, **without** the
        ``auth/`` prefix. Vault's recommended convention is to mount
        the JWT method at ``jwt`` (the default) and the OIDC method at
        ``oidc``; either name works for this backplane because hvac's
        ``jwt_login`` calls the same ``POST /auth/{path}/login``
        endpoint regardless of the underlying handler. Override only
        when a Vault operator has chosen a non-standard mount path.
    vault_namespace:
        Vault Enterprise namespace for the JWT auth method, sent as
        the ``X-Vault-Namespace`` header. ``None`` (the default) for
        Vault OSS — the header is omitted, which is the correct shape
        for non-Enterprise deployments.
    vault_timeout_seconds:
        Timeout applied to every HTTP call into Vault (login, secret
        read, health probe). Kept tight: a hung Vault should
        fail-closed quickly rather than starve request capacity. The
        v0.1 dogfood load is per-request login, so the timeout governs
        worst-case request latency directly.
    vault_scheduler_token:
        Static Vault token the **scheduler** authenticates with to read
        agent ``client_credentials`` secrets (G0.19-T2 #1478). The
        scheduler is operator-less — it has no Keycloak JWT to forward to
        Vault's JWT/OIDC auth method — so it reads under its own service
        identity instead. A token bound to a narrow policy that grants
        read/write on the paths that ``scheduler_agent_vault_path_pattern``
        resolves to (setting default
        ``secret/data/agents/{tenant_id}_{client_id}/credentials``, which the
        policy path ``secret/data/agents/+/credentials`` covers) is the
        lowest-friction service identity: it reuses the ``hvac.Client(token=…)`` primitive
        with no AppRole ``secret_id`` bootstrap. **Write** (``create`` +
        ``update``) is required because agent-principal registration mints
        the Keycloak client secret into Vault via
        :func:`~meho_backplane.scheduler.vault_credentials.write_agent_secret`;
        a read-only token denies registration with
        :class:`~meho_backplane.scheduler.vault_credentials.SchedulerVaultBrokerError`.
        The operator-runbook stanza is in
        ``docs/cross-repo/vault-provisioning.md``. Default ``""`` (unset)
        leaves Vault-sourced scheduling inoperative; the scheduler then
        falls back to the env-var path
        (:attr:`scheduler_agent_secret_env_pattern`). Never logged; never
        surfaced in API responses. Operators wanting AppRole instead of a
        static token can wrap a Vault Agent sidecar that writes the token
        to this env var — additive, no code change.
    vault_scheduler_token_file:
        Optional filesystem path the scheduler reads its Vault token from,
        **fresh on every read/write** (#2328). When set and non-empty it
        takes precedence over :attr:`vault_scheduler_token`; an
        unreadable/empty file falls through to the env-var token. This is
        the sink a Vault Agent sidecar writes renewed/re-minted tokens to:
        because the contents are re-read per use (only the path is cached),
        a re-mint is picked up **without a pod restart** — the manual
        remediation the ~32-day periodic-token fuse otherwise forced.
        Default ``""`` (use the env-var token). Never logged.
    database_url:
        SQLAlchemy URL for the PostgreSQL database, e.g.
        ``postgresql+asyncpg://meho:<password>@<host>:5432/meho``.
        Required — the backplane refuses to start without it. The
        ``+asyncpg`` driver is mandatory (per ADR 0004); a sync URL
        would silently work for the engine factory but the per-request
        session dependency would block the FastAPI event loop on every
        I/O call. Required also for Alembic — ``env.py`` reads this
        value rather than the static ``[alembic]`` ini setting so the
        migration runner's URL stays in lock-step with the running
        backplane.
    database_pool_size:
        Maximum number of connections SQLAlchemy keeps idle in the
        pool. Default 10 follows SQLAlchemy 2.x's published guidance
        for a single-replica web service; raise it when sustained
        request concurrency exceeds the default.
    database_pool_timeout:
        Seconds to wait for an available pool connection before
        raising :class:`sqlalchemy.exc.TimeoutError`. Default 30s
        gives a real PG outage time to recover before requests start
        failing fast; tune downward for traffic shapes where
        backpressure is preferred to long latency.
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
    retrieval_embedding_model:
        fastembed-supported model identifier the
        :class:`~meho_backplane.retrieval.embedding.EmbeddingService`
        binds to (G0.4-T2 #259). Default ``BAAI/bge-small-en-v1.5`` —
        384-dim, Apache-2.0, English-optimised, matches v0.1-spec
        L391's chosen model. Operators on non-English tenancies can
        swap via ``RETRIEVAL_EMBEDDING_MODEL`` to another fastembed-
        supported identifier. The ``documents.embedding`` column is
        hard-pinned to ``vector(384)`` by migration ``0003``, so only a
        model with 384 dimensions fits. **A model change also needs
        ``python -m meho_backplane.retrieval.reembed``**: stored vectors
        stay from the old model until it has run, and until then
        searches compare new question vectors with old vectors. MEHO
        logs ``embedding_model_mismatch`` at start while they differ.
    retrieval_model_cache_dir:
        Filesystem path fastembed reads ONNX weights from. Default
        :data:`~meho_backplane.retrieval.embedding.BAKED_MODEL_CACHE_DIR`
        (``/opt/meho/model-cache``) is an **image layer** the
        ``backend/Dockerfile`` runtime stage bakes the default model
        into at build time (``python -m meho_backplane.retrieval.warm``),
        so the shipped default loads offline + version-locked with no
        runtime HuggingFace egress and no dependency on a persistent
        PVC. This deliberately replaced the old
        ``/var/cache/fastembed`` PVC-mount default: a populated-but-
        partial PVC (dangling HF symlink / truncated ``*.onnx`` blob)
        is never self-healed by fastembed and deterministically
        CrashLoops every fresh pod (evoila/meho#574). The optional
        ``retrieval.modelCache`` PVC remains available for operators who
        override ``RETRIEVAL_EMBEDDING_MODEL`` to a *non-default* model
        that is fetched at runtime. Dev/test overrides via
        ``RETRIEVAL_MODEL_CACHE_DIR`` typically point at
        ``$HOME/.cache/fastembed`` so a developer's existing cache is
        reused across runs.
    kb_ingest_root:
        Filesystem root the server-side kb bulk-ingest
        (``POST /api/v1/kb/ingest`` / ``meho kb ingest``) is confined
        to. The ingest ``directory`` argument is resolved (symlinks
        followed) and rejected unless it lands **within** this root —
        a ``tenant_admin`` cannot point the ingest at an arbitrary
        ``.md`` file elsewhere on the backplane host (path-traversal /
        local-file-inclusion). Default ``/opt/meho/kb-ingest`` sits
        under the same ``/opt/meho`` parent the image already uses for
        :attr:`retrieval_model_cache_dir`; the deploy mounts the
        operator's kb content (a checked-out consumer repo, a CI
        artefact, etc.) under that path, or the operator overrides the
        root via ``KB_INGEST_ROOT`` to wherever the content actually
        lives. The chart does **not** pre-create or mount this path —
        an ingest against a default deploy with no kb content mounted
        fails closed with ``directory_not_found`` rather than reading
        anything. The configured root itself need not exist at startup
        (it is validated per-request against the resolved argument), so
        a chassis-only deploy that never ingests carries the default
        harmlessly.
    broadcast_redis_url:
        Connection URL for the Valkey (Redis-protocol-compatible)
        broadcast substrate the G6 activity-broadcast Initiative
        (#228) is built on. Default ``redis://localhost:6379`` keeps
        local development working without env-var wiring; production
        deploys point this at the in-cluster broadcast service
        rendered by the Helm chart (``redis://<release>-broadcast:6379``).
        Only ``redis://``, ``rediss://``, and ``unix://`` schemes are
        accepted — ``valkey://`` is rejected because redis-py itself
        rejects it at URL-parse time and Valkey serves the Redis wire
        protocol under ``redis://``. Validation runs at
        :class:`Settings` construction so a typo fails startup rather
        than the first ``/ready`` poll.
    broadcast_retention_hours:
        Server-side replay window for broadcast events, in hours.
        Default 24 matches the locked v0.2 decision-3 contract. T3
        (#309) will use this to set ``XADD MAXLEN`` / ``MINID`` trim
        on every publish; T1 only carries the knob.
    broadcast_announce_rate_per_minute:
        Per-``(tenant, principal)`` fixed-window cap on
        ``meho_broadcast_announce`` writes, enforced before the publish
        (G6.5-T6 #2546). Protects the count-trimmed tenant stream
        (``BROADCAST_MAXLEN`` = 10000) from a single looping principal
        evicting the whole tenant's coordination window. Default 10 per
        60 s window; ``0`` disables the limit entirely (no Valkey
        round-trip on the announce hot path). Over-limit announces are
        rejected with a typed JSON-RPC error naming the window — the
        fail-loud announce contract is preserved (no silent drop).
    broadcast_announcement_retention_days:
        Maximum age (in days) of ``agent_announcement`` rows the
        Broadcast v2 T2 (#2547) retention prune task preserves. Rows
        whose ``created_at`` is older than
        ``now() - broadcast_announcement_retention_days`` are deleted in
        one bounded batch per run. Default 90 gives a quarterly
        cross-shift coordination window (the durable archive that
        outlives the ~24h Valkey stream). ``0`` is the opt-out sentinel:
        the prune becomes a no-op and the archive grows forever
        (disk-growth tradeoff flagged in the Helm values comment). Range
        ``[0, 3650]`` (10-year ceiling). Distinct from
        ``broadcast_retention_hours`` (the *stream* read-window
        heuristic) -- different substrate, independent window. Read once
        per prune-tick through :func:`get_settings`'s cache.
    broadcast_announcement_prune_interval_seconds:
        Cadence of the #2547 retention prune background loop, in seconds.
        The task (registered in the FastAPI lifespan) sleeps this long
        between scans of ``agent_announcement``. Default 604800 (7 d /
        weekly), mirroring the topology-history prune cadence. Range
        ``[60, 604800]``: below one minute the prune competes with the
        announce write load; the ceiling is the weekly cadence. Tests
        override to sub-second values via env-var monkeypatch +
        :func:`get_settings` cache-clear.
    broadcast_announcement_prune_enabled:
        Whether to start the #2547 retention prune background task in the
        FastAPI lifespan. Default ``True``: the in-process ``asyncio``
        loop is the shipped retention mechanism. Operators running an
        external retention mechanism (k8s CronJob, archive-then-delete)
        flip ``BROADCAST_ANNOUNCEMENT_PRUNE_ENABLED=false`` so the chassis
        does not race the external job. Distinct from
        ``broadcast_announcement_retention_days=0``: ``0`` keeps the loop
        running as a cheap heartbeat; ``enabled=False`` skips starting the
        loop entirely (no audit-row noise, no log line). Read once at
        lifespan startup; toggling post-start requires a pod restart.
    feed_stream_max_seconds:
        Longest time, in seconds, one ``GET /api/v1/feed`` stream stays
        open. The stream ends when its token expires (``exp`` plus
        ``keycloak_jwt_leeway_seconds``), and after this time at the
        latest, also for a token that lasts longer. The client then opens
        a new stream with a fresh token and ``Last-Event-Id``, so it
        misses no announcement. Default 3600 (one hour).
    checks_evidence_retention_days:
        Maximum age (in days) of ``sensor_results`` per-tick evidence rows
        the #2756 retention prune task preserves. Rows whose
        ``evaluated_at`` is older than
        ``now() - checks_evidence_retention_days`` are deleted in one
        bounded batch per run. Default 7 -- the conservative single-digit
        window the ops report asked for ("nobody's DB grows
        surprisingly"). Range ``[0, 3650]`` (10-year ceiling).

        **``0`` disables the feature entirely** -- no history rows are
        written at all (``record_sensor_result`` skips the append), so the
        latest-only projection behaviour that predates #2756 is restored
        and the table stays empty. This DELIBERATELY DIVERGES from the
        ``broadcast_announcement_retention_days=0`` /
        ``topology_history_retention_days=0`` keep-forever sentinel: an
        evidence history that grows forever is exactly the surprise the
        report wanted the default to avoid, so ``0`` here means "off", not
        "unbounded". Read once per prune-tick, and once per persist, through
        :func:`get_settings`'s cache.
    checks_evidence_prune_interval_seconds:
        Cadence of the #2756 evidence retention prune background loop, in
        seconds. The task (registered in the FastAPI lifespan) sleeps this
        long between scans of ``sensor_results``. Default 604800 (7 d /
        weekly), matching the announcement + topology-history prune
        cadences. Range ``[60, 604800]``: below one minute the prune
        competes with the runner's persist load; the ceiling is the weekly
        cadence. Tests override to sub-second values via env-var monkeypatch
        + :func:`get_settings` cache-clear.
    checks_evidence_prune_enabled:
        Whether to start the #2756 evidence retention prune background task
        in the FastAPI lifespan. Default ``True``. Operators running an
        external retention mechanism (k8s CronJob, archive-then-delete) flip
        ``CHECKS_EVIDENCE_PRUNE_ENABLED=false`` so the chassis does not race
        the external job. Distinct from
        ``checks_evidence_retention_days=0``: ``0`` turns the *feature* off
        (no writes, nothing to prune) while a running loop still heartbeats;
        ``enabled=False`` skips starting the loop entirely. Read once at
        lifespan startup; toggling post-start requires a pod restart.
    request_usage_retention_days:
        How many days request usage events are kept (#3734). These are the
        privacy-bounded ``request_usage_event`` rows written at the REST and
        MCP boundary. **Unset (the default) turns collection off**: no
        events are written and requests are never slowed or blocked by it.
        When set, one event is written per request and a daily job deletes
        events older than this many days. Range ``[1, 3650]``. Env var
        ``REQUEST_USAGE_RETENTION_DAYS``; an empty value counts as unset.
    audit_wrapper_rows_retired:
        Stop writing the routine REST and MCP request rows into
        ``audit_log`` (#3757). Default ``False``: every authenticated
        request still writes one ``legacy_request`` row. When ``True``,
        reads, searches, lists, resource reads and ordinary validation
        failures write only a request usage event; a refused request
        (401 / 403) writes a ``policy_decision`` row; a MEHO change with no
        record of its own writes an ``operation_execution`` row. See
        :mod:`meho_backplane.audit_cutover`. Needs
        ``REQUEST_USAGE_RETENTION_DAYS``: without usage collection, routine
        activity would leave no record at all, so the pod refuses to start.
        Env var ``AUDIT_WRAPPER_ROWS_RETIRED``.
    operation_search_store_query_text:
        Also store the query text of each ``search_operations`` call in its
        search record (#4750). Default ``False``: the record keeps only a
        SHA-256 hash of the query, because the text can show what someone
        was working on. The records exist only when
        ``REQUEST_USAGE_RETENTION_DAYS`` is set, and the same daily job
        deletes them. Env var ``OPERATION_SEARCH_STORE_QUERY_TEXT``.
    audit_secret_read_as:
        Show the field ``secret_read_as`` in every audit read (REST, CLI, MCP
        and the web console): the login under which the secret the call used
        was read from the store, in this call or in an earlier call of the
        same caller (a login MEHO kept in memory names who read it, or
        ``kept-login:reader-unknown``); empty when the call used no secret.
        MEHO writes the column on every install. Default
        ``False``: no audit read shows the field. Env var
        ``AUDIT_SECRET_READ_AS``.
    audit_client_identity:
        Write a ``client`` block into every audit row: the login client
        (``azp``), the channel (``web`` or ``token``), the principal kind
        and a short hash of the sign-in session. An approval request and an
        approval decision also name the client of the person, and a new
        MCP session writes one ``mcp.session_open`` row with the client
        name and version the tool sent about itself. Default
        ``False``: the rows stay as before. See
        :mod:`meho_backplane.auth.client_identity`. Env var
        ``AUDIT_CLIENT_IDENTITY``.
    mcp_client_per_tool_kind:
        List one login client per AI tool kind in ``GET /api/v1/auth-config``
        (``mcp_clients``): ``meho-mcp-code`` for Claude Code and
        ``meho-mcp-desktop`` for Claude Desktop. The Claude Code plugin and
        the Claude Desktop extension then sign in with their own client and
        keep separate saved logins. Default ``False``: the field is empty and
        both tools keep the shared ``meho-mcp`` client. Turn it on only when
        the realm has the two clients. Env var ``MCP_CLIENT_PER_TOOL_KIND``.
    result_handle_max_spill_rows:
        Upper bound on how many rows the reducer spills into the
        :class:`~meho_backplane.connectors.result_handle_store.ResultHandleStore`
        when materializing a large set-shaped response (G0.20-T7 #1507).
        The full set is what the ``result_query`` MCP read-back tool
        serves, but a pathological op could return millions of rows and
        blow the per-key Valkey value size — so the spill is capped here
        and the handle records both the stored count and the true total
        so a reader can tell the tail was truncated. Bounds the store's
        footprint on the row axis; the handle's ``ttl_seconds`` bounds it
        on the time axis (Valkey enforces the TTL server-side, so the
        store cannot grow without bound). Default 10000 covers every
        realistic connector list response with headroom; operators with
        genuinely larger sets raise it via
        ``RESULT_HANDLE_MAX_SPILL_ROWS``. Read once per reduce through
        :func:`get_settings`'s cache.
    result_cache_redis_url:
        Connection URL for the dedicated result-cache Valkey that holds
        result-handle rows, apart from the broadcast store. Env
        ``RESULT_CACHE_REDIS_URL``. When unset, :func:`get_settings` uses
        ``broadcast_redis_url`` (and its password), so reads and writes stay
        on the broadcast store until the result-cache pod is deployed. Same
        scheme rules as ``broadcast_redis_url``.
    result_cache_redis_password:
        Optional ``requirepass`` for the result-cache store. Env
        ``RESULT_CACHE_REDIS_PASSWORD`` (chart secretKeyRef). ``None`` means
        no auth.
    result_cache_writer_enabled:
        Writer gate for the result-cache move. ``False`` (default): new
        result handles are written to the broadcast store under the old key.
        ``True``: they are written to the result-cache store under the
        ``meho:reshandle:v2`` keys. Reads always check the result-cache store
        first and then the broadcast store, so turn this on only after every
        backplane replica runs that reader code. Env
        ``RESULT_CACHE_WRITER_ENABLED``.
    result_query_max_output_rows:
        Output-row ceiling on the ``result_query`` structured query surface
        (#3366): a compiled ``SELECT`` over a handle returns at most this many
        rows (grouped results capped identically), and the result flags
        ``truncated`` when the underlying result had more. Default 500 — the
        same page ceiling as the paging read-back and the sibling list tools.
        Env ``RESULT_QUERY_MAX_OUTPUT_ROWS``. Distinct from
        ``result_handle_max_spill_rows`` (how many rows are *stored*): this
        bounds how many a single query *returns*.
    result_query_max_output_bytes:
        Query-domain shaping budget: a ceiling, in JSON bytes, on the
        ``rows`` of a ``result_query`` read (query and paging), checked
        **before** the response is encoded for the wire and **after** the
        row cap. A wide or deeply-nested projection can be too large even
        under 500 rows, so an over-budget result fails closed with an
        actionable error (narrow ``select``, add a ``filter``, or lower
        ``limit``) rather than returning a giant envelope. Distinct from,
        and lower than, the terminal ``result_query_response_wire_max_bytes``
        ceiling, which measures the whole encoded response. Default 262144
        (256 KB). Env ``RESULT_QUERY_MAX_OUTPUT_BYTES``.
    result_complete_response_wire_max_bytes:
        Terminal wire ceiling, in bytes, for a completed ``call_operation``
        response (#3641). Measured after encoding, on the real MCP
        ``tools/call`` wire: the text block plus the ``structuredContent``
        copy, escaping included. An ``ok`` response over the ceiling keeps
        ``status="ok"`` and is returned with ``delivery="partial"`` (receipt
        plus result handle) or ``delivery="unavailable"`` (receipt only),
        never as an error. The default is generous on purpose; a load
        benchmark may tune it. Must be at least
        :data:`RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES` (2048) so the
        receipt always fits; a smaller value fails at startup. A call whose
        receipt could not fit the ceiling (an unusually long ``op_id``) is
        refused before it runs with ``error_code="receipt_too_large"``.
        Default 262144 (256 KiB). Env ``RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES``.
    result_query_response_wire_max_bytes:
        Terminal wire ceiling, in bytes, for a ``result_query`` response
        (query, paging and path reads), measured the same way (#3641). A
        response over it fails with the recoverable ``output_too_large``
        error. Higher than ``result_query_max_output_bytes`` because it
        counts the whole encoded response, not just the rows. The default is generous on
        purpose; a load benchmark may tune it. Default 2097152 (2 MiB). Env
        ``RESULT_QUERY_RESPONSE_WIRE_MAX_BYTES``.
    result_query_timeout_seconds:
        Wall-time budget for a whole ``result_query`` read (#3640): the
        store fetch plus the catalog, compile, ``SELECT``, and encode steps
        on the worker thread. DuckDB exposes no native Python query timeout,
        so the core calls ``conn.interrupt()`` on expiry and returns a
        recoverable "narrow and retry" error at once; a worker that is still
        busy keeps its slot until it finishes. Default 10 seconds. Env
        ``RESULT_QUERY_TIMEOUT_SECONDS``.
    result_query_executor_workers:
        Size of the dedicated worker pool that runs ``result_query`` work,
        and of the process-wide gate both result reads (paging and query)
        must pass before the store is read (#3640). The gate does not queue:
        when every slot is busy a read is refused with a recoverable
        "capacity" error. Default 4. Env ``RESULT_QUERY_EXECUTOR_WORKERS``.
    result_query_tenant_concurrency:
        Most result reads one tenant may run at the same time in this
        process (#3640). Only binds when it is lower than
        ``result_query_executor_workers``. Default 4. Env
        ``RESULT_QUERY_TENANT_CONCURRENCY``.
    result_query_rate_per_minute:
        Per-``(tenant, principal)`` fixed-window cap on result reads, shared
        by paging and query and checked before the store is read (#3640).
        ``0`` (the default) turns the check off, with no Valkey round-trip.
        Env ``RESULT_QUERY_RATE_PER_MINUTE``.
    jsonflux_sample_byte_budget:
        Upper bound, in serialized JSON bytes, on the inline sample the
        JSONFlux reducer carries on a reduced ``ResultHandle`` (#134).
        ``sample_size`` alone bounds the sample by *row count*, which lets
        an object-heavy list op (rows of tens of KB each) overflow the MCP
        result token ceiling even though the ``result_query`` handle works.
        The reducer sizes the inline sample to fit this budget: it drops
        rows (never below one) and, if a single row still exceeds the
        budget, truncates that row's oversized field values — full fidelity
        stays reachable via the spill + ``result_query``. Default 4096
        mirrors ``byte_threshold`` (the bytes above which a payload
        materializes at all): the inline preview stays roughly the size of
        the smallest payload that would trigger reduction. Operators tune it
        via ``JSONFLUX_SAMPLE_BYTE_BUDGET``. Read once per reduce through
        :func:`get_settings`'s cache.
    jsonflux_answer_ready:
        Off by default. When on, a reduced reply also carries ``items``
        (every row in 1 to 3 short columns, when that fits in about 3 KB)
        and ``counts`` (how many rows have each value, for columns with 10
        or fewer values), and the handle gets one short line on how to read
        more instead of two long texts
        (:mod:`meho_backplane.operations.answer_ready`). It stays off until
        model tests show it helps. Env ``JSONFLUX_ANSWER_READY``.
    result_query_small_form:
        Off by default. When on, the MCP ``result_query`` tool gets its
        small form (#4174): an error in ``query`` names the wrong place as a
        path (``query.filter[0].field: ...``), a filter that matches no row
        adds ``no_match`` with a few values each filter field really has,
        and ``query.filter`` takes the ``contains`` operator (a text match
        that ignores case). The REST route does not change. It stays off
        until a benchmark run shows it helps. Env
        ``RESULT_QUERY_SMALL_FORM``.
    composite_max_depth:
        Hard cap on the recursion depth a composite operation
        (``source_kind='composite'``) may reach via successive
        ``dispatch_child(...)`` calls. Composite handlers orchestrate
        multi-step flows (e.g. vSphere VM provisioning ~5 atomic
        calls) and may legitimately nest a composite inside another
        composite, but unbounded recursion is a foot-gun: a handler
        that accidentally re-dispatches itself would spin forever
        and exhaust the audit-log + DB-pool capacity before failing.
        Default 8 -- four levels above any realistic v0.2 composite
        depth (sequential vSphere VM creation is depth-1, an
        operator-authored composite of composites is depth-2; 8
        gives 4x headroom for legitimate use while catching the
        runaway pattern in seconds rather than minutes). Operators
        whose connectors need deeper composition override via the
        ``COMPOSITE_MAX_DEPTH`` env var. Read once per
        ``dispatch_child`` call -- no caching beyond
        :func:`get_settings`'s :func:`lru_cache`.
    agent_invoke_max_depth:
        Hard cap on how deep an agent-invokes-agent cascade
        (G11.1-T5 #812) may nest. The ``invoke_agent`` tool a running
        agent's loop carries lets one agent run another agent
        definition in the same tenant; without a cap, a definition that
        (directly or transitively) invokes itself would spawn an
        unbounded chain of LLM runs, burning the provider budget before
        anything stops it. The cap mirrors :attr:`composite_max_depth`:
        a per-task contextvar tracks the current invocation depth, the
        ``invoke_agent`` tool pre-increments + checks it against this
        ceiling before starting the child run, and an over-depth
        invocation raises a structured error the model receives as a
        :class:`pydantic_ai.ModelRetry` (it can pick a different action
        or stop) rather than spending. Default 4 -- a cheap-tier agent
        escalating to a deep-tier agent is depth-1; a two-hop
        escalation chain is depth-2; 4 gives headroom for legitimate
        composition while catching a runaway self-invocation in
        seconds. Distinct from the *budget* cap (the shared turn count
        threaded via ``usage=ctx.usage``, enforced by the loop's
        ``UsageLimits``): depth bounds the *tree height*, budget bounds
        the *total turns* across the whole cascade -- a cascade
        terminates on whichever it hits first. Operators whose agents
        compose more deeply override via ``AGENT_INVOKE_MAX_DEPTH``.
        Read once per ``invoke_agent`` call through
        :func:`get_settings`'s cache.
    topology_refresh_interval_seconds:
        Cadence of the G9.1-T3 background topology-refresh loop, in
        seconds. The scheduler (registered in the FastAPI lifespan)
        sleeps this long between full sweeps of every tenant's
        targets. Default 3600 (1 h) matches Initiative #363's stated
        cadence; operators on fast-moving inventories tighten it via
        ``TOPOLOGY_REFRESH_INTERVAL_SECONDS``. Per-target failure
        backoff is derived from this value (2x, capped at 4 h) inside
        the scheduler, not a separate knob. Read once per loop
        iteration through :func:`get_settings`'s cache.
    memory_user_default_ttl_days:
        Default time-to-live for user-scoped (``kind="memory-user"``)
        memory entries, in days. G5.2-T2 (#624) consumes this on the
        ``POST /api/v1/memory`` handler to inject
        ``expires_at = now() + memory_user_default_ttl_days`` when the
        caller does not supply an explicit value. Range ``[1, 365]``:
        below one day defeats the auto-expiry contract; above one year
        is functionally "permanent" and operators wanting that should
        pass ``expires_at=null`` explicitly. Default 7 matches
        consumer-needs.md §G5 ("session-scoped hints expire after 7
        days unless re-pinned"). Carried here by G5.2-T1 so the
        chassis owns one settings shape; the write path follows in T2.
    memory_expiry_tick_interval_seconds:
        Cadence of the G5.2-T1 memory-expiry sweeper background loop,
        in seconds. The sweeper (registered in the FastAPI lifespan)
        sleeps this long between scans of the ``documents`` table for
        expired ``source="memory"`` rows. Default 86400 (24 h)
        matches Initiative #374's stated cadence; tests override to
        sub-second values via env-var monkeypatch + :func:`get_settings`
        cache-clear. Range ``[60, 86400]``: below one minute makes the
        sweeper compete with normal request load on a tight loop;
        above 24 hours is the operator-facing maximum (longer than one
        day risks accumulating soft-hidden rows that pollute
        :meth:`~meho_backplane.memory.service.MemoryService.search_memories`'s
        candidate pool). Read once per loop iteration through
        :func:`get_settings`'s cache.
    memory_expiry_enabled:
        Whether to start the G5.2-T1 memory-expiry sweeper background
        task in the FastAPI lifespan. Default ``True``: the in-process
        ``asyncio`` loop is the shipped cleanup mechanism. Operators
        running a different cleanup mechanism (k8s CronJob, etc.)
        flip ``MEMORY_EXPIRY_ENABLED=false`` so the chassis does not
        race the external job; expired rows still surface as soft-
        hidden through the read-side filter
        :func:`~meho_backplane.memory._internal.is_expired` until the
        external job reaps them. Read once at lifespan startup; toggling
        post-start requires a pod restart to take effect.
    knowledge_upkeep_interval_seconds:
        How often the knowledge upkeep job runs, in seconds
        (:mod:`meho_backplane.lessons.upkeep`). Default 604800 (one
        week). The job merges duplicate knowledge entries, retires
        expired ones, sets ``confirmed_at`` again on used confirmed
        entries and writes one report per tenant. Its window for "used"
        is the same length. The interval counts from the last recorded
        run, so a restart does not start it again. Range ``[60, 604800]``.
    knowledge_upkeep_enabled:
        Whether to start the knowledge upkeep job in the FastAPI
        lifespan. Default ``False``: the job changes which entries
        ``search_knowledge`` returns (it merges and retires entries), so
        it stays off until an operator turns it on with
        ``KNOWLEDGE_UPKEEP_ENABLED=true``. Read once at startup.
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
        uses it only for the new sign-in before an approve; the normal
        console login keeps :attr:`ui_keycloak_client_id`. Only its tokens
        carry the approval level into a console approve. Empty means the
        console has no approval sign-in: ``auto`` then only records the
        level, and an explicit ``required`` refuses every approve. Env var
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
    ui_session_encryption_key:
        URL-safe base64-encoded 32-byte key used by
        :mod:`meho_backplane.ui.auth.session_store` to Fernet-encrypt
        the OAuth access + refresh tokens stored in the ``web_session``
        table. Initiative #337 (G10.0 Frontend chassis), Task #864.
        The chassis-locked decision #11 keeps tokens server-side; this
        key is the chassis-wide encryption seam that makes
        "server-side" mean "ciphertext at rest". The field is a
        :class:`~pydantic.SecretStr`: it prints as ``**********`` in
        ``repr``, ``str``, the JSON dump and a log line, and each place
        that builds a Fernet key from it calls ``.get_secret_value()``.
        Default ``""`` is
        fail-fast: any session-store call raises
        :class:`~meho_backplane.ui.auth.session_store.EncryptionKeyMissingError`
        until the key is provisioned. Production deploys render this
        from a Vault-managed secret into the pod's environment (same
        chain that lands ``DATABASE_URL`` / Keycloak client secrets
        in the env); dev/test pin a per-run key via
        :meth:`pytest.MonkeyPatch.setenv` (see the autouse fixture in
        ``backend/tests/conftest.py``). Generate one with
        ``python -c 'from cryptography.fernet import Fernet;
        print(Fernet.generate_key().decode())'``. Rotating the key is
        an Initiative-#337-follow-up surface (every active session
        becomes un-decryptable on key rotation; the operator-facing
        contract is "log everyone out, then bump the key"); v0.2
        ships one key end-to-end.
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
    topology_history_retention_days:
        Maximum age (in days) of ``graph_node_history`` /
        ``graph_edge_history`` rows the G9.3-T6 (#858) retention prune
        task preserves. Rows whose ``valid_from`` is older than
        ``now() - topology_history_retention_days`` are deleted in one
        bounded batch per run. Default 90 matches Initiative #365
        work-item #8 ("quarterly ops review without unbounded growth").
        ``0`` is the opt-out sentinel: when set, the prune is a no-op
        and history grows forever (disk-growth tradeoff flagged in the
        Helm chart values comment + topology runbook). Range ``[0, 3650]``:
        the upper bound is 10 years, which is functionally permanent for
        a v0.2 chassis -- operators wanting longer retention export via
        ``meho topology timeline --json`` to cold storage rather than
        pinning to the chassis's prune cadence. Read once per prune-tick
        through :func:`get_settings`'s cache.
    topology_history_prune_interval_seconds:
        Cadence of the G9.3-T6 (#858) retention prune background loop,
        in seconds. The prune task (registered in the FastAPI lifespan)
        sleeps this long between scans of the history tables. Default
        604800 (7 d / weekly) matches Initiative #365's stated cadence
        ("a weekly background task prunes rows"). Range ``[60, 604800]``:
        below one minute the prune competes with normal write load; the
        ceiling is the documented weekly cadence -- operators wanting
        slower pruning raise ``topology_history_retention_days`` instead
        (it pushes the deletion horizon further out without changing the
        sweep cadence). Tests override to sub-second values via env-var
        monkeypatch + :func:`get_settings` cache-clear, mirroring the
        memory-expiry sweeper test pattern.
    topology_history_prune_enabled:
        Whether to start the G9.3-T6 (#858) retention prune background
        task in the FastAPI lifespan. Default ``True``: the in-process
        ``asyncio`` loop is the shipped retention mechanism. Operators
        running a different retention mechanism (k8s CronJob hitting the
        DB directly, archive-then-delete via cold storage, etc.) flip
        ``TOPOLOGY_HISTORY_PRUNE_ENABLED=false`` so the chassis does not
        race the external job. Distinct from
        ``topology_history_retention_days=0``: ``0`` keeps the loop
        running but every tick is a no-op (cheap heartbeat that proves
        retention is policy-driven); ``enabled=False`` skips starting
        the loop entirely (no audit-row noise, no log line). Read once
        at lifespan startup; toggling post-start requires a pod restart.
    raw_payload_retention_days:
        Maximum age (in days) of the pre-redaction connector response
        captured in ``audit_log.raw_payload`` (security review S19 #307).
        Rows whose ``occurred_at`` is older than ``now() -
        raw_payload_retention_days`` have **only** ``raw_payload`` NULLed by
        the age-off sweeper (:mod:`meho_backplane.audit_retention`); the
        redacted ``payload`` (carrying ``redaction_policy_id``), the
        ``redaction_manifest`` and every other column -- the governance
        record of account -- are left intact. Default 90 mirrors
        ``topology_history_retention_days`` (auditor reconstruction stays
        available for a quarter, then the un-redacted body ages off). ``0``
        is the opt-out "keep forever" sentinel: **un-redacted pre-redaction
        bodies then live in ``raw_payload`` and every DB backup forever** --
        the security tradeoff flagged in the Helm values comment and
        ``docs/architecture/audit.md``. Range ``[0, 3650]`` (10y ceiling is
        functionally permanent for a v0.2 chassis). Read once per tick.
    raw_payload_prune_interval_seconds:
        How often the #307 raw-payload age-off runs, in seconds. The interval
        counts from the **last recorded run** (the newest
        ``audit.raw_payload.prune`` audit row; every run writes one), not
        from process start, so a pod restart does not start it again. After
        a start the task (registered in the FastAPI lifespan) waits one
        minute, then runs at once if a full interval has passed since the
        last run or no run is recorded; otherwise it waits only for the
        rest of the interval. After that it runs once per interval.
        Default 604800 (7d / weekly) matches the topology-history prune.
        Range ``[60, 604800]``: below one minute competes with write load;
        the ceiling is the weekly cadence -- operators wanting a tighter
        exposure window lower ``raw_payload_retention_days`` instead (it pulls
        the age-off horizon in without changing the sweep cadence). Tests
        override to sub-second values via env-var monkeypatch +
        :func:`get_settings` cache-clear.
    raw_payload_prune_enabled:
        Whether to start the #307 raw-payload age-off task in the FastAPI
        lifespan. Default ``True``: the in-process ``asyncio`` loop is the
        shipped age-off mechanism. Operators running a different mechanism
        (k8s CronJob, archive-then-scrub) flip
        ``RAW_PAYLOAD_PRUNE_ENABLED=false`` so the chassis does not race the
        external job. Distinct from ``raw_payload_retention_days=0``: ``0``
        keeps the loop running but every tick is a no-op (heartbeat proving
        the age-off surface is alive); ``enabled=False`` skips starting the
        loop entirely. Read once at lifespan startup.
    operation_result_retention_days:
        How many days MEHO keeps the stored answer of a run
        (``operation_run.result``) and the copy of the answer on an approved
        request (``approval_request.resume_result``). After that, a daily
        clean-up (:mod:`meho_backplane.operations.stored_answer_retention`)
        replaces the answer with a small stub that keeps only the state
        (status and outcome) and says the answer was removed. The audit log
        is not touched. Default 30. ``0`` keeps stored answers for ever.
        Set via ``OPERATION_RESULT_RETENTION_DAYS``. Read once per run.
    anthropic_api_key:
        Anthropic API key the G11.1 agent runtime's bounded tool-use loop
        authenticates with. Empty (the default) is fail-closed: the seam's
        model factory (:func:`meho_backplane.agent.run.default_model_factory`)
        raises rather than starting a loop with no credentials, so a
        misconfigured deploy surfaces at first agent invocation rather than
        mid-loop. Set via ``ANTHROPIC_API_KEY``. The G11 initiative runs
        against Anthropic only; multi-provider routing (Bedrock, on-prem
        OpenAI-compatible, VCF Private AI Foundation) is G11.5.
    agent_default_model:
        Pinned Anthropic model id the agent loop uses when an
        ``AgentDefinition`` does not override it. A full id
        (``anthropic:claude-sonnet-5-5``), never a moving ``-latest`` tag,
        so a model swap is a deliberate config push. Set via
        ``AGENT_DEFAULT_MODEL``.
    agent_max_output_tokens:
        Most output tokens the agent asks the model for in one answer
        (``max_tokens`` on each request). Output tokens are the text the
        model writes back. Used by the two Anthropic agent builders only;
        the Bedrock and OpenAI-compatible backends keep their model's own
        default. Default 4096, the value MEHO has always sent. Range
        [1, 128000]; a value outside it stops the start. A higher value
        costs more and can make one answer take much longer; above about
        21,000 the request is sent as a stream. Set via
        ``AGENT_MAX_OUTPUT_TOKENS``.
    agent_model_backend:
        Which model server MEHO's own agent runs use: hosted runs,
        scheduled runs, event-triggered runs, agents started by an
        agent, and the investigator. ``anthropic`` (the default) uses
        ``ANTHROPIC_API_KEY`` and :attr:`agent_default_model`.
        ``openai`` uses an OpenAI-compatible endpoint (OpenAI, vLLM,
        Ollama, OpenRouter) from ``OPENAI_BASE_URL``, ``OPENAI_API_KEY``
        and :attr:`openai_default_model`. ``bedrock`` uses AWS Bedrock
        (:attr:`bedrock_default_model`), and ``vcf-paif`` uses VCF
        Private AI Foundation (:attr:`vcf_paif_model`). Every risk level
        of an agent uses this one backend. A run never falls back to
        another backend: when the chosen backend is not set up, the run
        fails and its record says why. Set via ``AGENT_MODEL_BACKEND``.
    bedrock_region:
        AWS region the Bedrock backend builder
        (:func:`meho_backplane.agent.models.bedrock_backend_builder`)
        constructs its provider against (G11.5-T2 #1076). Empty (the
        default) defers to boto3's region-resolution chain
        (``AWS_DEFAULT_REGION`` / ``AWS_REGION`` / shared profile); set
        ``BEDROCK_REGION`` to pin the region explicitly when none of
        those sources is wired (local dev, ad-hoc smoke tests).
        Credentials follow the same boto3 chain (env vars / IRSA role
        / EC2 instance profile / shared profile) — the backplane does
        not surface AWS-credential settings of its own. A no-region,
        no-credentials deployment that routes a tier to Bedrock
        fail-closes at first agent invocation with an ``AgentRunError``
        wrapping the underlying ``NoRegionError`` / auth error.
    bedrock_default_model:
        Pinned Bedrock model id the Converse loop uses when no per-tier
        override is set. A full Bedrock id including the geo-prefix and
        ``-v1:0`` suffix (e.g. ``us.anthropic.claude-sonnet-4-5-v1:0``),
        never an alias — same posture as :attr:`agent_default_model`.
        Set via ``BEDROCK_DEFAULT_MODEL``.
    agent_sync_timeout_seconds:
        Server-side timeout for a *synchronous* agent invocation
        (G11.1-T4 #811). A sync ``POST /api/v1/agents/{name}/run`` blocks
        up to this many seconds; a run still executing at the deadline
        converts to async — the call returns the run handle, the loop keeps
        running in the background, and the operator polls. Bounds how long
        the surface holds an HTTP connection open for a short interactive
        run before degrading to the pollable shape. Set via
        ``AGENT_SYNC_TIMEOUT_SECONDS``.
    agent_approval_wait_timeout_seconds:
        Overall wall-clock cap on the agent runtime's wait for a
        ``requires_approval`` operation's decision broadcast event
        (G11.1-T9 #1117). When an in-loop ``call_operation`` returns
        ``awaiting_approval``, the wrapped tool subscribes to
        ``approval.{approved,rejected}`` on the per-tenant Valkey stream
        and blocks until the decision arrives, this cap elapses, or the
        run is cancelled. Default 1800s = 30 minutes: long enough for
        human review across timezone-distant teams without tying up an
        agent loop indefinitely on a forgotten request. Set via
        ``AGENT_APPROVAL_WAIT_TIMEOUT_SECONDS``.
    agent_operation_tools_from_mcp:
        Off by default. When on, a hosted agent run gets
        ``list_operation_groups``, ``search_operations`` and
        ``call_operation`` with the input schema and text of the MCP tools
        of the same name (:mod:`meho_backplane.agent.toolset_operations`):
        exact-op mode on ``search_operations``, and ``preview_hash`` and
        ``idempotency_key`` on ``call_operation``. When off, hosted runs
        keep the older hand-written copies. It stays off until model tests
        show it helps. Env ``AGENT_OPERATION_TOOLS_FROM_MCP``.
    web_push_enabled:
        Off by default. An admin turns it on (chart value
        ``webPush.enabled``) to let a person switch on "Notify me about
        approvals" per browser on the account page
        (:mod:`meho_backplane.web_push`). Off: the switch is not shown, the
        push routes answer 404 and the push key is not read. Env
        ``WEB_PUSH_ENABLED``.
    web_push_vapid_private_key:
        The push key (VAPID): the base64url form of a raw 32-byte P-256
        private key. It proves that push messages come from this MEHO. The
        install makes it in the Secret ``<release>-core-web-push``. Never
        logged and never shown. Env ``WEB_PUSH_VAPID_PRIVATE_KEY``.
    spaces_enabled:
        Off by default. Turns on spaces (who owns which system inside a
        tenant, :mod:`meho_backplane.spaces`). The tables always exist; with
        this off, nothing in an install changes. Env ``SPACES_ENABLED``.
    fresh_sign_in_max_age_seconds:
        The approval window (#5515): how old a person's sign-in may be
        to approve a waiting change on the command line or REST (#3979).
        One sign-in may approve several requests inside this window. The
        check reads the token's ``auth_time`` claim, so renewing the token
        or approving does not make the window longer; see
        :mod:`meho_backplane.auth.fresh_sign_in`. Default ``900`` (15
        minutes). Set via ``FRESH_SIGN_IN_MAX_AGE_SECONDS``. A request
        whose operation is ``destructive`` does not use this window: it
        uses :attr:`per_action_sign_in_max_age_seconds`.
    per_action_sign_in_max_age_seconds:
        How old a sign-in may be for an action that needs a fresh sign-in
        each time (#5515): turning approval off or lowering a risk level
        for an operation (#4711), and approving a request whose operation
        is ``destructive``. Such an approval also needs a sign-in that has
        approved nothing else. Default ``300`` (five minutes). Set via
        ``PER_ACTION_SIGN_IN_MAX_AGE_SECONDS``.
    approval_presence_touch_valid_seconds:
        How long a started passkey touch for an approval stays valid
        (#6214). When a person clicks Approve, MEHO makes a one-time touch
        challenge for that request. The person must finish the touch in
        this time; after it the challenge is void and the person clicks
        Approve again. Default ``120`` (two minutes), from 30 to 600. Set
        via ``APPROVAL_PRESENCE_TOUCH_VALID_SECONDS``.
    approval_presence_touch:
        Whether a console approve of a ``dangerous`` or ``destructive``
        request also runs a passkey touch (#6215). ``off`` (the default):
        MEHO approves as before and asks for no touch. ``observe``: the
        console shows the request with a match code, sends the person to
        Keycloak for the touch, and writes the result of the touch on the
        approval's audit row. The sign-in check of today still decides: a
        failed touch never blocks the approval. Any other value stops the
        start. Set via ``APPROVAL_PRESENCE_TOUCH``.
    approval_one_time_code_acr_values:
        The ``acr`` values that mean "the person entered a one-time code
        from their authenticator app" (#3979). An approve whose token
        carries one of them, with a recent ``auth_time``, is recorded as a
        one-time code approval. Empty by default (off): then every approve
        on the command line or REST counts as a fresh sign-in. An ``acr``
        alone never replaces a recent ``auth_time``. Comma-separated, via
        ``APPROVAL_ONE_TIME_CODE_ACR_VALUES``.
    approval_sign_in_level:
        Whether an approve on the command line or REST needs the approval
        level in the token's ``acr`` claim (#6281). Only the approval
        sign-in flow of the realm gives the level ``meho-approve``; the
        passkey touch level ``meho-touch`` counts too. ``off``: the checks
        as before. ``observe``: the same, and MEHO logs
        ``approval_sign_in_level_missing`` for a token without the level.
        ``required``: such a token gets the same ``401`` as an old
        sign-in. ``auto`` (the default): ``observe`` only while MEHO's
        check of the approval sign-in (``approvals.sign_in`` in
        ``/api/v1/health``) shows for sure that the realm does not give the
        level, else ``required``, also when the check failed. Any other value
        stops the start. Set via ``APPROVAL_SIGN_IN_LEVEL``. The console
        uses the same setting for its own approval sign-in (#6282); ``auto``
        there reads the binding of :attr:`ui_keycloak_approve_client_id`
        (``approvals.web_sign_in`` in ``/api/v1/health``), and only records
        when that setting is empty.
    yolo_mode:
        Test mode for a whole test install (``YOLO_MODE``). Default
        ``False``. When on, the one robot login named by
        :attr:`yolo_mode_robot_sub` approves waiting requests in the web
        console without the approval sign-in, and a delegated decision
        (an ``Instructed-by:`` block in the reason) is allowed. Every other
        login keeps every sign-in rule. The console shows a red banner,
        and the CLI and MCP show a warning. Read at boot only; see
        :mod:`meho_backplane.yolo_mode`.
    yolo_mode_robot_sub:
        The ``sub`` of the robot login of test mode
        (``YOLO_MODE_ROBOT_SUB``): a person-like Keycloak user that a robot
        uses in the web console. MEHO refuses to start when
        :attr:`yolo_mode` is on and this is empty.
    openai_api_key:
        Bearer token the OpenAI-compatible backend builder
        (G11.5-T3 #1077) authenticates with. Empty (the default) is
        fail-closed: a deploy whose policy never routes any tier to an
        OpenAI-compat backend never reads the value, so the default
        single-tenant Anthropic shape keeps working with no extra env
        var. Set via ``OPENAI_API_KEY`` for OpenAI SaaS, the on-prem
        proxy's bearer token for VCF PAIF, or any non-empty value for
        local vLLM/Ollama (most expect *some* string but don't enforce
        it). The builder reads this **once** at construction time per
        invocation, so rotating the key requires a resolver rebuild.
    openai_base_url:
        Endpoint base URL the OpenAI-compatible backend builder targets.
        Empty (the default) routes to the OpenAI SaaS endpoint
        (``api.openai.com``). A non-empty value points at an on-prem
        endpoint: vLLM exposes ``http://<host>:8000/v1``, Ollama
        ``http://<host>:11434/v1``, VCF Private AI Foundation a
        deploy-specific path under
        ``/api/v1/compatibility/openai/v1/``. The value is passed
        verbatim to :class:`pydantic_ai.providers.openai.OpenAIProvider`,
        which then constructs an underlying ``AsyncOpenAI`` client. Set
        via ``OPENAI_BASE_URL``. The setting is per-deploy: tenants
        that route to *different* on-prem endpoints construct their
        backend builders explicitly via
        :func:`~meho_backplane.agent.models.openai_compat_backend_builder`
        rather than the settings-driven default.
    openai_default_model:
        Pinned model id the OpenAI-compatible backend uses when an
        ``AgentDefinition`` does not override it. Either the bare model
        name the endpoint serves (``gpt-4o-mini``,
        ``meta-llama/Llama-3.1-8B-Instruct``, ``llama3.1:8b``) or the
        same name with an ``openai:`` prefix (``openai:gpt-4o-mini``).
        MEHO removes the ``openai:`` prefix before it sends the name;
        pydantic_ai's :class:`OpenAIChatModel` sends the name unchanged,
        and an endpoint answers "model not found" for the prefixed form.
        Same posture as ``agent_default_model``: a full id,
        never a moving alias, so model swaps are deliberate config
        pushes. Set via ``OPENAI_DEFAULT_MODEL``.
    agent_budget_degrade_threshold:
        Fraction of a per-identity budget window's limit at which the
        graceful-degradation policy (G11.5-T6 #1080) downgrades the
        resolved tier one step before the model is built. Default
        ``0.8`` per Initiative #806 ("at 80% drop to a cheaper tier; at
        100% refuse"). Set via ``AGENT_BUDGET_DEGRADE_THRESHOLD``. The
        downgrade ladder is INVESTIGATE → SUMMARIZE → TRIAGE; TRIAGE
        cannot downgrade further (it is the cheapest tier) and is
        allowed to run until the hard cap fires. Values outside
        ``[0, 1)`` are rejected.
    agent_runs_disabled_global:
        Global kill switch (G11.5-T6 #1080). When ``true``, every agent
        run is refused before any model is resolved or any DB row is
        created, raising
        :class:`~meho_backplane.agent.run.BudgetExceededError`. Default
        ``false``. Set via ``AGENT_RUNS_DISABLED_GLOBAL``. The
        operator's emergency stop for an in-flight cost runaway when
        per-identity caps are not enough. Per-tenant gating is
        ``agent_runs_disabled_tenants``; per-identity gating is
        ``identity_budget.request_limit=0`` (set via the consumption
        service's ``set_limits``).
    agent_runs_disabled_tenants:
        Comma-separated tenant UUIDs whose agent runs are kill-
        switched (G11.5-T6 #1080). Case-insensitive; whitespace
        between values ignored. An empty string (the default) means no
        tenants are disabled. Set via ``AGENT_RUNS_DISABLED_TENANTS``.
    agent_grant_required:
        What happens when an agent login calls an operation and none of
        its grants matches (#6189). ``off`` (the default): the risk-level
        default, as before (``safe`` runs at once, every other level waits
        for approval). ``observe``: the same, and MEHO logs
        ``agent_no_grant_would_deny`` for each call that ``on`` would
        refuse. ``on``: the call is refused on every risk level with the
        code ``agent_no_grant``. People, service accounts and runners are
        not affected. Any other value stops the start. Set via
        ``AGENT_GRANT_REQUIRED``.
    vcf_paif_base_url:
        Base URL of the VCF Private AI Foundation OpenAI-compatible
        endpoint (G11.5-T4 #1078), **including** the fixed sub-path
        ``/api/v1/compatibility/openai/v1/`` PAIF mounts the API under
        (Broadcom developer docs — see
        :data:`~meho_backplane.agent.models.VCF_PAIF_OPENAI_COMPAT_BASE_PATH`).
        Example: ``https://pais.airgap.local/api/v1/compatibility/openai/v1/``.
        Empty (the default) is fail-closed: a deploy whose policy
        never routes any tier to PAIF never reads the value. Set via
        ``VCF_PAIF_BASE_URL``. Per-tenant routing to *different* PAIF
        appliances uses
        :func:`~meho_backplane.agent.models.vcf_paif_backend_builder`
        directly rather than this single-knob default.
    vcf_paif_model:
        Pinned model id the PAIF backend uses when an
        ``AgentDefinition`` does not override it. The bare model name
        or the name with an ``openai:`` prefix
        (``openai:meta-llama/Llama-3.1-8B-Instruct``). MEHO removes the
        prefix before it sends the name, as for
        :attr:`openai_default_model`. Set via ``VCF_PAIF_MODEL``.
    vcf_paif_oidc_token_url:
        The IdP token endpoint the bundled OIDC token provider POSTs
        the ``client_credentials`` grant against. Example (Keycloak):
        ``https://kc.airgap.local/realms/<realm>/protocol/openid-connect/token``.
        Empty is fail-closed for a deploy that registered the PAIF
        backend. Set via ``VCF_PAIF_OIDC_TOKEN_URL``.
    vcf_paif_oidc_client_id:
        OIDC client id registered with the IdP for the backplane →
        PAIF integration. Set via ``VCF_PAIF_OIDC_CLIENT_ID``.
    vcf_paif_oidc_client_secret:
        OIDC client secret. Sourced upstream from Vault / external-
        secret / sealed-secret the same way ``ANTHROPIC_API_KEY`` is
        wired today; **never** logged. Set via
        ``VCF_PAIF_OIDC_CLIENT_SECRET``.
    vcf_paif_oidc_scope:
        Optional ``scope`` to include in the OIDC token request.
        Empty (the default) sends no scope parameter — most IdPs
        accept this for ``client_credentials`` and issue a default
        scope. Deployments with fine-grained scope enforcement set
        this to the value the IdP expects. Set via
        ``VCF_PAIF_OIDC_SCOPE``.
    operation_contract_guidance:
        Off by default (#4757). When on, the exact-op contract of
        ``search_operations`` (a call with ``op_id``) also carries a
        ``guidance`` block: the written advice from the operation's
        ``llm_instructions`` (``when_to_call`` / ``when_to_use``,
        ``preconditions``, ``parameter_hints``, ``output_shape``,
        ``next_step``), with a size limit
        (:mod:`meho_backplane.operations._contract_guidance`). Ranked hits
        do not change. It stays off until model tests show it helps.
        Env ``OPERATION_CONTRACT_GUIDANCE``.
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
    mcp_topology_off_default_list:
        Whether ``query_topology`` leaves the default MCP tool list.
        Default ``False``: every session lists it, as before. Set
        ``MCP_TOPOLOGY_OFF_DEFAULT_LIST=true`` to move it to the tools a
        session gets only when it asks for the ``mcp:admin`` scope. A
        session without the scope does not list it, and a call answers
        with the same message as for the other admin tools. This saves
        its text in every session that has no use for the tool.
    agent_topology_off_with_connector_list:
        Off by default. When on, a hosted agent whose definition has a
        ``connectors`` list does not get ``query_topology`` (disabled
        reason ``outside_connector_list``): the topology links objects of
        every connector. When off, such an agent gets ``query_topology``
        when its definition asks for it. Env
        ``AGENT_TOPOLOGY_OFF_WITH_CONNECTOR_LIST``.
    topology_estate_graph:
        Off by default. When on, turns on the estate-graph features:
        identity indexing and cross-target auto-stitching during topology
        refresh, the Proxmox and Keycloak topology populators,
        ``meho_topology_refresh``, the ``query_topology`` ``search`` /
        ``inspect`` / ``impact`` facets, passive read-operation harvesting
        (for safe, non-credential, non-revealed reads only), sensor
        topology-node binding inputs and MCP ``graph_node_id`` output,
        ``topology_impact`` notes on ``preview_operation``, and the
        target-scoped affected-systems note in the approval review window.
        Env ``TOPOLOGY_ESTATE_GRAPH``.
    team_knowledge_recall:
        Off by default. When on, MEHO shows what the team knows without a
        search (:mod:`meho_backplane.recall`): ``preview_operation`` and
        ``call_operation`` add a ``team_knowledge`` block for a known
        target, and the MCP start text and the prompt of a hosted run carry
        the caller's newest Memory notes. When off, none of this is shown.
        It stays off until model tests show it helps. Env
        ``TEAM_KNOWLEDGE_RECALL``.
    kb_wiki_filtered_search:
        Off by default. When on, a knowledge search whose only filters are
        ``product`` and/or ``version`` still searches the tenant's wiki
        (:func:`meho_backplane.kb.wiki_search.wiki_exact_filters`), and
        sends them to its index as exact filters. It does so only when the
        wiki's collection has ``scope_filters`` on; else the wiki is still
        not searched and the answer says ``filtered``. Any other filter, a
        time window or scope ``shared`` skips the wiki as before. When off,
        every filter skips the wiki. It stays off until a measurement shows
        it helps. Env ``KB_WIKI_FILTERED_SEARCH``.
    kb_wiki_interleave:
        Off by default. When on, ``search_knowledge`` lists the store hits
        and the knowledge repo hits in turns (store 1, knowledge repo 1,
        store 2, ...), so the knowledge repo's hits are not always last
        and cut first when the answer is too large. When off, the store
        hits come first. It stays off until a before-and-after
        measurement shows it helps. Env ``KB_WIKI_INTERLEAVE``.
    mcp_short_tool_texts:
        Off by default. When on, the biggest tools on the default MCP tool
        list send a short description and short input texts
        (:mod:`meho_backplane.mcp.short_texts`), and no tool sends an
        output schema. The inputs a tool accepts stay the same. A small
        model keeps more of its context window for the job. It stays off
        until model tests show it helps. Env
        ``MCP_SHORT_TOOL_TEXTS``.
    mcp_call_flow_guide:
        Off by default. When on, the MCP session-start text starts with a
        short guide that explains, in order, how to find and call an
        operation (:mod:`meho_backplane.mcp.call_flow_guide`). It names
        only tools the session can see. It stays off until model tests
        show it helps. Env ``MCP_CALL_FLOW_GUIDE``.
    mcp_profile_connector_lists:
        Off by default. When on, the profiles of ``mcp_connector_profiles``
        count: a session that names one at ``/mcp?profile=<name>`` may use
        only the connectors of that profile
        (:mod:`meho_backplane.mcp.profiles`). When off, MEHO does not know
        these profile names. It stays off until model tests show it helps.
        Env ``MCP_PROFILE_CONNECTOR_LISTS``.
    mcp_connector_profiles:
        The extra MCP tool profiles, each with a connector list, as one JSON
        object (:mod:`meho_backplane.mcp_profile_config`). Empty by default.
        A bad value stops the start. Read only when
        ``mcp_profile_connector_lists`` is on. Env ``MCP_CONNECTOR_PROFILES``.
    mcp_own_request_status:
        Off by default. When on, ``call_operation`` on MCP takes an
        ``approval_request_id`` of the caller's own approval request and
        answers with the state of that request (waiting, approved and
        running, the stored result, or why it did not run). It runs nothing
        and makes no new request
        (:mod:`meho_backplane.mcp.tools._call_operation_status`). When off,
        the tool has no text about this and refuses the input. The
        measurement that must come before it goes on is tracked in
        evoila/meho#6803. Env ``MCP_OWN_REQUEST_STATUS``.
    mcp_run_approved_request:
        Off by default. When on, ``call_operation`` on MCP takes
        ``run_approved_request``: the one who asked for an operation whose
        answer has a field only the caller gets runs the approved request
        once, and only they get the answer
        (:mod:`meho_backplane.mcp.tools._call_operation_run_approved`). When
        off, the tool has no text about this and refuses the input; the
        answer of such a call names the command line and REST ways. The
        issue "measure the MCP input that runs an approved call, then decide
        its default" tracks the measurement. Env ``MCP_RUN_APPROVED_REQUEST``.
    mcp_approval_exit_code:
        Off by default. When on, the ``resume_outcome`` of an approval on the
        MCP tools ``meho_approvals_list`` and ``meho_approvals_get`` also has
        ``exit_code``: the exit code of an approved script run. When off, the
        MCP answer is the same as before. REST, the command line and the
        console always show it. It stays off until model tests show it helps.
        Env ``MCP_APPROVAL_EXIT_CODE``.
    approval_same_call_reuse:
        Off by default. When on, a call that must wait for approval gets the
        request that already waits when the same login in the same tenant
        already has one for the same call (same operation, connector, target,
        params, ``preview_hash``, ``work_ref`` and ``reveal_secret`` choice,
        the same kind of login, the same people behind the login, and the
        same MCP profile of the session).
        The answer has that request's id and ``approval_request_reused: true``.
        The call writes its own ``approval.reuse`` audit row with the caller's
        session, and the answer's ``audit_id`` is that row. It works with
        no ``idempotency_key`` and with a different key. Only a waiting
        request inside its deadline is reused. A call inside an agent run,
        a step of a multi-step operation (one sent through
        ``dispatch_child``, or one saved to restart after approval) and a
        re-run for an earlier requester always get their own request, and
        a direct call never gets the request of such a step.
        The acting agent must be the same too (none for a direct call).
        The check of a step of a multi-step operation never uses the reuse.
        When off, every such call makes a new request. A retry key that was
        linked to a request while the switch was on keeps finding that
        request after it is turned off. Env ``APPROVAL_SAME_CALL_REUSE``.
    approval_retry_own_audit_row:
        Off by default. When on, a retry that gets the waiting (or approved)
        request through the same ``idempotency_key`` writes its own
        ``approval.reuse`` audit row, in the same transaction. The row names
        the reused request and the retry's own session. The answer's
        ``audit_id`` is that row, not the row of the first call. There is
        still no second ``approval.pending`` event. When off, the retry
        writes no audit row and the answer's ``audit_id`` is the first
        call's. Env ``APPROVAL_RETRY_OWN_AUDIT_ROW``.
    redirect_on_change_result:
        Off by default. It decides only the answer of a change (PUT, POST,
        PATCH, DELETE) that ends on a redirect MEHO does not follow, and the
        error of a named login that ends on such a redirect. When on, the
        ``error`` text says what the HTTP code means (307 / 308: the target
        asks for the call at another address; 303: the target directs MEHO
        to another resource; 301 / 302: MEHO could not find out); after a 301, 302 or
        303 an operation that may change the target also gets
        ``execution_outcome``, ``retry`` and ``remediation``; a login gives
        the ``SessionLoginRedirectError`` text. When off, the answer is the
        generic ``connector_error`` answer for that status, and a login gives
        its own error. Which requests follow which redirect is the same in
        both modes, and so is the uncertain mark in the audit row after a
        301, 302 or 303.
        Env ``REDIRECT_ON_CHANGE_RESULT``.
    runner_checks_enabled:
        Off by default. When on, a check bound to a runner counts like a
        central check: the result a runner posts for its own check sets the
        state of the check, shows on the dashboard, sends mails on change and
        recovery and can start the investigator. A dead runner shows its
        checks as ``unknown``. When off, MEHO only stores runner results.
        Env ``RUNNER_CHECKS_ENABLED``.
    runner_check_results_retention_days:
        Days the clean-up job keeps raw runner result rows while
        ``RUNNER_CHECKS_ENABLED`` is on (default 7; ``0`` keeps them). With
        the switch off, the job deletes none. Env
        ``RUNNER_CHECK_RESULTS_RETENTION_DAYS``.
    audit_session_links:
        Off by default. When on, an upload of an agent session links its
        MCP calls and ``meho`` commands to their audit rows. Then
        ``GET /api/v1/audit/show/{id}``, ``meho audit show`` and the
        console's audit drawer name the stored session of a row, the session
        read lists its MCP sessions, and the upload audit row counts the new
        links. When off, MEHO stores no new link and these answers are the
        same as before. It stays off until model tests show it helps. Env
        ``AUDIT_SESSION_LINKS``.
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
    #: Test-only: when True, ``encode_endpoint_text`` returns a zero
    #: vector instead of computing the real fastembed embedding for a
    #: descriptor at registration time. Set via
    #: ``MEHO_TEST_STUB_DESCRIPTOR_EMBEDDING`` by the test conftest so
    #: the per-test app-lifespan boot (which re-runs
    #: ``run_typed_op_registrars`` against a fresh per-test DB) does not
    #: re-embed every typed-op descriptor — the dominant unit-job cost
    #: per #771. Tests that exercise operation semantic-search seed
    #: their own real embeddings and leave this off. NEVER set in
    #: production: stubbed descriptor vectors make operation search
    #: return meaningless rankings.
    test_stub_descriptor_embedding: bool = False
    #: Test-only: when True, ``run_typed_op_registrars`` snapshots the
    #: built-in descriptor + operation-group rows into a per-process
    #: cache on its first invocation, then on every subsequent
    #: invocation bulk-inserts that snapshot instead of re-running every
    #: connector's registrar callable. Set via
    #: ``MEHO_TEST_AMORTIZE_TYPED_OP_REGISTRARS`` by the test conftest:
    #: the unit suite boots the FastAPI app ~200+ times (once per
    #: app-booting test) against a fresh per-test DB, and replaying a
    #: cached snapshot as two bulk inserts is ~100x cheaper than
    #: re-running ~90 per-op registrations (group resolve + natural-key
    #: lookup + INSERT + flush) on every boot. NEVER set in production:
    #: a pod boots once, so the cache never hits, and a stale cache from
    #: a prior boot would mask a connector's registration change. See
    #: ``run_typed_op_registrars`` for the snapshot/replay contract.
    test_amortize_typed_op_registrars: bool = False
    #: Test-only: when True, the start fails on purpose right after the
    #: built-in operation rows and the release stamp were written, inside
    #: their transaction, after changing every built-in row in a visible
    #: way. The CI proof on a throwaway install (``helm-test`` in
    #: ``chart.yml``) sets ``MEHO_TEST_FAIL_START_AFTER_REGISTRATION=1``
    #: on a broken release to show that a failed start changes no row and
    #: that ``helm rollback`` serves again (#5024). NEVER set in production:
    #: the pod never starts.
    test_fail_start_after_registration: bool = False
    backplane_url: str = ""
    #: A PEM file with the CA of the console certificate, which the
    #: first-start list trusts in addition to the system trust bundle when
    #: it connects to ``backplane_url`` (#6698). Form 2 sets
    #: ``CONSOLE_CA_FILE`` to the ConfigMap that ``meho-host certificate``
    #: writes (``values-single-node.yaml``). Empty (the default): only the
    #: system trust bundle.
    console_ca_file: str = ""
    mcp_resource_uri: str = ""
    vault_addr: HttpUrl | None = Field(default=None)
    vault_oidc_role: str = Field(default="meho-mcp", min_length=1)
    # #3852 -- optional per-tenant Vault JWT role selection. Comma-separated
    # ``<tenant-uuid>=<role-name>`` pairs (case-insensitive UUID, whitespace
    # ignored), the same CSV shape as ``agent_runs_disabled_tenants`` /
    # ``operations.dispatch_limits.resolve_int_override`` but carrying a role
    # name per tenant. An operator whose ``tenant_id`` matches an entry logs
    # into that role instead of the deployment-global ``vault_oidc_role``;
    # a tenant absent from the map falls back to ``vault_oidc_role``. Empty
    # (the default) keeps the single-role behaviour byte-for-byte, so no
    # existing deployment changes. Consulted in ``vault_client_for_operator``
    # (:func:`~meho_backplane.auth.vault._resolve_login_role`) BELOW the
    # per-target ``extras["vault_role"]`` override (#3274) and the
    # check-runner role (#2757), ABOVE the global default -- so one fixed
    # role stops spanning tenants on a shared instance.
    # Enforcement stays Vault-side: the boundary is the policy + ``bound_claims``
    # on each selected role; this setting only decides which role a login uses.
    vault_oidc_role_by_tenant: str = Field(default="")
    # Tenants that may use ``vault_oidc_role``. Comma-separated tenant UUIDs.
    # Empty (the default) keeps ``vault_oidc_role`` for every tenant that has
    # no entry in ``vault_oidc_role_by_tenant``. When set, a tenant that is
    # in neither list is refused before any Vault call.
    vault_oidc_role_tenants: str = Field(default="")
    vault_oidc_mount_path: str = Field(default="jwt", min_length=1)
    vault_namespace: str | None = None
    vault_timeout_seconds: float = Field(default=10.0, gt=0)
    vault_scheduler_token: str = Field(default="", repr=False)
    # #2328 — optional path to a file the scheduler's Vault token is read
    # **fresh from on every use**, so a Vault-Agent sidecar (or an
    # operator) that re-mints the token into this sink is picked up
    # without a pod restart. Takes precedence over ``vault_scheduler_token``
    # when set and non-empty; an unreadable/empty file falls through to the
    # env-var token. Only the path is config (safe to cache); the contents
    # are re-read per read/write. Never logged.
    vault_scheduler_token_file: str = Field(default="", repr=False)
    # #2229 (Initiative #2227) — names the credential backend a schemeless
    # target ``secret_ref`` resolves through. ``vault`` (the default) keeps
    # every existing install on today's Vault KV-v2 read with no config
    # change: a schemeless ``targets/<id>`` ref and an explicit
    # ``vault:targets/<id>`` ref both dispatch to the Vault backend. A
    # scheme-prefixed ref (``gsm:<project>/<secret>`` once #2230 registers
    # the GSM backend) overrides this per-target. Setting it is a no-op for
    # Vault installs. Chart wiring (``config.credentialBackend`` →
    # ``CREDENTIAL_BACKEND``) lands with the GSM Helm surface in #2231.
    credential_backend: str = Field(default="vault", min_length=1)
    # #2230 (Initiative #2227) — optional service account the GCP Secret
    # Manager credential backend impersonates when resolving a
    # ``gsm:<project>/<secret>`` ref. Empty (the default) reads Secret
    # Manager directly under the pod's own GKE Workload Identity ADC
    # (``google.auth.default()``); a non-empty SA email wraps that ADC
    # source in ``google.auth.impersonated_credentials`` targeting the SA,
    # reusing the GcloudConnector impersonation chain. No effect on Vault
    # installs. Chart wiring lands with the GSM Helm surface in #2231.
    gsm_impersonate_sa: str = Field(default="")
    # #2231 (Initiative #2227) — the GCP project the GSM credential backend
    # reads under when a ``secret_ref`` (or the ``/api/v1/health`` federation
    # probe) names no explicit project. Empty (the default) is correct for
    # every Vault install; a ``gsm``-backend install sets it via
    # ``config.gsmProject`` → ``GSM_PROJECT`` so the health federation proof
    # can address ``gsm:<project>/<probe-secret>`` without a hard-coded
    # project. No effect on Vault installs.
    gsm_project: str = Field(default="")
    # #2232 (Initiative #2227) — GCP Workload Identity Federation (WIF) for
    # the GSM credential backend's per-operator path. When
    # ``gsm_wif_audience`` is set, a ``gsm:`` read exchanges the operator's
    # Keycloak JWT at ``sts.googleapis.com`` for a short-lived federated
    # token (google-auth ``identity_pool.Credentials``) so GCP's own audit
    # attributes ``secretmanager.versions.access`` to the operator — mirroring
    # the Vault ``vault_client_for_operator`` JIT contract. Empty (the
    # default) leaves the Phase-1 SA-direct ADC path untouched (no behaviour
    # change for Phase-1 installs). ``gsm_wif_audience`` is the full WIF
    # provider resource name google-auth consumes (``//iam.googleapis.com/
    # projects/<number>/locations/global/workloadIdentityPools/<pool>/
    # providers/<provider>``); it already encodes the pool + provider.
    # ``gsm_wif_pool_id`` /
    # ``gsm_wif_provider_id`` are the ``gsm.workloadIdentityFederation.{poolId,providerId}``
    # chart keys, threaded through for a fail-closed consistency check
    # against the audience (a copy-paste mismatch fails the read with an
    # actionable error) and for non-secret log attribution.
    # ``gsm_wif_service_account`` optionally impersonates a target SA for the
    # final read (reusing the Phase-1 impersonation intent at the STS layer);
    # empty skips impersonation. ``gsm_wif_subject_token_type`` is the STS
    # subject-token type for a Keycloak OIDC JWT. Chart wiring lands in #2231.
    gsm_wif_audience: str = Field(default="")
    gsm_wif_pool_id: str = Field(default="")
    gsm_wif_provider_id: str = Field(default="")
    gsm_wif_service_account: str = Field(default="")
    gsm_wif_subject_token_type: str = Field(
        default="urn:ietf:params:oauth:token-type:jwt", min_length=1
    )
    # Google Cloud projects whose Secret Manager secrets MEHO may read: a
    # target's own ``gsm:<project>/<secret>`` login, and a ``gsm:`` ref an
    # operation names in a parameter (for example ``password_secret_ref``).
    # Comma-separated project ids, whitespace ignored. Empty (the default)
    # refuses every ``gsm:`` secret, and on a ``credentialBackend=gsm``
    # install every schemeless one too. A target whose login names another
    # project is refused when it is saved and when its login is read. Read
    # through :attr:`gsm_param_allowed_project_set`. Set via
    # ``GSM_PARAM_ALLOWED_PROJECTS``.
    gsm_param_allowed_projects: str = Field(default="")
    # Tenants whose knowledge entries marked ``shared`` every tenant on this
    # instance can read. Comma-separated tenant ids, whitespace ignored.
    # Empty (the default) means no tenant may share and no entry is shared.
    # Only the owner tenant can write them. Read through
    # :attr:`kb_shared_tenant_set`. Set via ``KB_SHARED_TENANT_IDS``.
    kb_shared_tenant_ids: str = Field(default="")
    # Lowest cosine score (0 to 1) at which an existing knowledge entry
    # counts as similar to a new one. A create of a new slug that finds
    # such an entry writes nothing and lists it (kb/similar.py). With the
    # default embedding model a reworded copy scores about 0.9 and a
    # different note on the same product about 0.8. Set via
    # ``KB_SIMILAR_MIN_SCORE``.
    kb_similar_min_score: float = Field(default=0.85, ge=0.0, le=1.0)
    # Off by default. When on, a create of a new knowledge slug first looks
    # for similar entries and writes nothing when it finds some
    # (kb/similar.py). When off, MEHO does not search: the create is
    # written as before, and a dry run lists no entries. It stays off until
    # model tests show it helps. Set via ``KB_SIMILAR_CHECK``.
    kb_similar_check: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # Off by default. When on, `search_knowledge` tells the agent to search
    # with a few key words, and its answer has `word_match` (some / none).
    # Set via ``KB_SEARCH_WORD_HINT``.
    kb_search_word_hint: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # Off by default. When on and the stored vectors come from another model
    # than ``RETRIEVAL_EMBEDDING_MODEL``, the start adds the readiness check
    # ``embedding_model`` (seen in ``/ready`` and ``meho_status``). The start
    # warning is logged either way. Set via ``EMBEDDING_MODEL_HEALTH_CHECK``.
    embedding_model_health_check: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    database_url: str = Field(min_length=1)
    database_pool_size: int = Field(default=10, gt=0)
    database_pool_timeout: float = Field(default=30.0, gt=0)
    retrieval_embedding_model: str = Field(
        default=DEFAULT_EMBEDDING_MODEL,
        min_length=1,
    )
    retrieval_model_cache_dir: str = Field(
        default=BAKED_MODEL_CACHE_DIR,
        min_length=1,
    )
    # #6785 -- how many index groups the meaning half of the search looks
    # into. 0 sets nothing and keeps the server default (1). Above 0, the
    # vector query sets ``ivfflat.probes`` for its own transaction.
    retrieval_ivfflat_probes: int = Field(default=0, ge=0, le=100, json_schema_extra=AGENT_FACING)
    # L8 + L14 (#101) — root the server-side kb bulk-ingest is confined
    # to. The ingest ``directory`` argument is resolved (symlinks
    # followed) and rejected unless it lands within this root, so a
    # tenant_admin cannot read an arbitrary ``.md`` elsewhere on the
    # host (path-traversal / LFI). Default ``/opt/meho/kb-ingest``
    # mirrors the ``/opt/meho`` parent ``retrieval_model_cache_dir``
    # already uses; operators mount their kb content there or override
    # via ``KB_INGEST_ROOT``. See the field docstring for the full
    # deploy contract.
    kb_ingest_root: str = Field(default="/opt/meho/kb-ingest", min_length=1)
    broadcast_redis_url: str = Field(
        default="redis://localhost:6379",
        min_length=1,
    )
    #: Optional ``requirepass`` for the broadcast Valkey store. The Helm
    #: chart enables Valkey auth by default and injects this via
    #: ``BROADCAST_REDIS_PASSWORD`` (secretKeyRef), keeping the password out
    #: of the plaintext ``BROADCAST_REDIS_URL``. ``None`` (unset) means the
    #: client connects without auth — the pre-auth default and the local-dev
    #: ``redis://localhost:6379`` path. Applied as the ``password`` kwarg on
    #: :func:`redis.asyncio.from_url` in :mod:`meho_backplane.broadcast.client`.
    broadcast_redis_password: str | None = Field(default=None)
    broadcast_retention_hours: int = Field(default=24, gt=0)
    broadcast_announce_rate_per_minute: int = Field(default=10, ge=0)
    #: Default per-source fixed-window cap for the inbound event-ingest
    #: endpoint (#2881), keyed ``meho:ratelimit:ingest:{tenant}:{source}``
    #: on the same Valkey the broadcast limiter uses. A well-behaved
    #: webhook sender retries on the ``429`` this produces. ``0`` disables
    #: the limit entirely (no Valkey round-trip on the ingest hot path);
    #: a source may override the cap per-source via
    #: ``event_source.extras["rate_per_minute"]``.
    events_ingest_rate_per_minute: int = Field(default=60, ge=0)
    #: Requests per minute that one source address may send to the open
    #: runner enrollment route (``POST /api/v1/runner-principals/enroll``).
    #: The counter is on the same Valkey as the limits above. Over the limit
    #: the route answers 429. ``0`` disables the limit.
    runner_enroll_rate_per_minute: int = Field(default=60, ge=0)
    #: #3500 -- per-principal dispatch rate limit (requests per minute).
    #: Applied on the shared dispatch path (``call_operation`` /
    #: ``search_operations`` / ``preview_operation`` / ``result_query``,
    #: on CLI, MCP and the REST dispatch route alike), keyed
    #: ``meho:ratelimit:dispatch:{tenant}:{principal}`` on the broadcast
    #: Valkey. ``0`` (the default) disables the limit entirely -- no
    #: Valkey round-trip -- so existing tenants are unaffected until an
    #: operator opts in. Set via ``DISPATCH_RATE_LIMIT_PER_MINUTE``.
    dispatch_rate_limit_per_minute: int = Field(default=0, ge=0)
    #: #3500 -- per-tenant overrides for ``dispatch_rate_limit_per_minute``.
    #: CSV of ``<tenant-uuid>=<int>`` pairs (case-insensitive UUID,
    #: whitespace ignored); a tenant absent from the map uses the global
    #: default. Lets a shared instance hold an untrusted-visitor tenant to
    #: a tight cap while production tenants keep headroom. Set via
    #: ``DISPATCH_RATE_LIMIT_PER_MINUTE_OVERRIDES``.
    dispatch_rate_limit_per_minute_overrides: str = ""
    #: #3500 -- per-principal cap on concurrent in-flight top-level
    #: dispatches, keyed ``meho:concurrency:dispatch:{tenant}:{principal}``.
    #: ``0`` (the default) disables the cap. Set via
    #: ``DISPATCH_MAX_CONCURRENT_OPS``.
    dispatch_max_concurrent_ops: int = Field(default=0, ge=0)
    #: #3500 -- per-tenant overrides for ``dispatch_max_concurrent_ops``
    #: (same ``<tenant-uuid>=<int>`` CSV shape). Set via
    #: ``DISPATCH_MAX_CONCURRENT_OPS_OVERRIDES``.
    dispatch_max_concurrent_ops_overrides: str = ""
    #: #3500 -- safety TTL (seconds) armed on a concurrency slot so a slot
    #: leaked by a crashed worker self-heals rather than wedging a
    #: principal forever. The normal path releases the slot when the op
    #: finishes; this only bounds the crash case, so it is set generously
    #: (an hour) to avoid expiring a genuinely long-running op's slot
    #: early. Set via ``DISPATCH_CONCURRENCY_SLOT_TTL_SECONDS``.
    dispatch_concurrency_slot_ttl_seconds: int = Field(default=3600, gt=0)
    #: #3500 -- per-tenant cap on new MCP sessions per minute. MEHO holds
    #: no session store, so this bounds ``initialize`` handshakes per
    #: window (each is one new session) -- the cheap, deterministic proxy
    #: for a "concurrent sessions" cap. ``0`` (the default) disables it.
    #: Set via ``MCP_SESSION_START_LIMIT_PER_MINUTE``.
    mcp_session_start_limit_per_minute: int = Field(default=0, ge=0)
    #: #3500 -- per-tenant overrides for
    #: ``mcp_session_start_limit_per_minute`` (same ``<tenant-uuid>=<int>``
    #: CSV shape). Set via ``MCP_SESSION_START_LIMIT_PER_MINUTE_OVERRIDES``.
    mcp_session_start_limit_per_minute_overrides: str = ""
    #: Byte cap on every HTTP request body, enforced by
    #: :class:`meho_backplane.request_body_limit.RequestBodyLimitMiddleware`
    #: with a ``413`` answer. Sits above the largest body MEHO accepts on
    #: purpose (the 20 MiB inline spec of the connector ingest route);
    #: routes with a tighter cap of their own keep it. Set via
    #: ``HTTP_MAX_REQUEST_BODY_BYTES``.
    http_max_request_body_bytes: int = Field(default=32 * 1024 * 1024, ge=1024)
    #: Look-back window (minutes) for the dispatch-time target-activity
    #: advisory (#2550, #3762). A write-class dispatch on a target where
    #: another agent holds an active claim, whose newest step is inside
    #: this window, carries a compact ``extras["target_activity_advisory"]``
    #: on its response. ``0`` disables the feature entirely (no archive
    #: read on any dispatch).
    dispatch_activity_advisory_window_minutes: int = Field(default=30, ge=0)
    #: Dedupe window (minutes) for the dispatch-time checks-alert
    #: advisory (#2718). A successful dispatch by a caller whose tenant
    #: has a Dashboard with a ``degraded``/``critical``
    #: ``last_rollup_state`` memo carries a compact
    #: ``extras["checks_alert_advisory"]`` once per (caller, dashboard,
    #: state) window. ``0`` disables the feature entirely (no DB read on
    #: any dispatch).
    checks_alert_advisory_window_minutes: int = Field(default=30, ge=0)
    #: Dedupe window (minutes) for the dispatch-time reflex advisory
    #: (#3133). A successful MCP-session dispatch that trips a coordination
    #: heuristic (no prior ``meho_broadcast_recent`` this session, or a
    #: write-class op with no active announce claim) carries a compact
    #: ``extras["reflex_advisory"]`` one-liner, once per (session,
    #: heuristic) window via a Valkey ``SET NX EX``. ``0`` disables the
    #: feature entirely (no session resolution or I/O on any dispatch).
    reflex_advisory_window_minutes: int = Field(default=30, ge=0)
    #: Flap-suppression window (minutes) for Dashboard transition email
    #: (#2732). The first crossing into a non-green state mails; repeat
    #: crossings into the *same* state inside the window are suppressed
    #: (Valkey ``SET NX EX`` per (tenant, dashboard, state)). A different
    #: state mails immediately, and a recovery both mails and resets the
    #: Dashboard's windows. ``0`` disables suppression entirely (one mail
    #: per claimed edge, the pre-#2732 behaviour) and short-circuits
    #: before any Valkey call.
    checks_notify_suppression_window_minutes: int = Field(default=30, ge=0)
    # Broadcast v2 T2 (#2547) -- durable-announcement retention prune
    # knobs. ``days=0`` is the keep-forever opt-out sentinel;
    # ``enabled=False`` skips starting the background task entirely
    # (mirrors the TOPOLOGY_HISTORY_* shape). Distinct from
    # ``broadcast_retention_hours`` (the stream read-window heuristic).
    broadcast_announcement_retention_days: int = Field(default=90, ge=0, le=3650)
    broadcast_announcement_prune_interval_seconds: int = Field(default=604800, ge=60, le=604800)
    broadcast_announcement_prune_enabled: bool = True
    # Longest life of one ``GET /api/v1/feed`` stream (see the docstring).
    feed_stream_max_seconds: int = Field(default=3600, gt=0)
    # Checks per-tick evidence retention (#2756, Initiative #2780) -- the
    # sensor_results history table + its retention sweeper. Same mould as the
    # broadcast-announcement knobs above, with ONE deliberate divergence: here
    # ``days=0`` DISABLES the feature (no history rows written -- the
    # latest-only behaviour predating #2756), where the other sweepers treat
    # ``0`` as keep-forever. See the class docstring for the rationale.
    checks_evidence_retention_days: int = Field(default=7, ge=0, le=3650)
    checks_evidence_prune_interval_seconds: int = Field(default=604800, ge=60, le=604800)
    checks_evidence_prune_enabled: bool = True
    # Request usage events (#3734). ``None`` = collection off. There is no
    # default window on purpose: the operator chooses how long to keep them.
    request_usage_retention_days: int | None = Field(default=None, ge=1, le=3650)
    # #3757: off by default. Must stay declared after
    # ``request_usage_retention_days``: its validator reads that value.
    audit_wrapper_rows_retired: bool = False
    # #4750: off by default; the search record keeps only the query hash.
    operation_search_store_query_text: bool = False
    # Off by default; with it off the audit rows stay as before.
    audit_client_identity: bool = False
    # Off by default; with it off no audit read shows ``secret_read_as``.
    # Measured in the issue "Task: Measure the AUDIT_SECRET_READ_AS switch
    # (audit answers name whose login read the secret) before it is on by
    # default".
    audit_secret_read_as: bool = False
    # Off by default; with it off auth-config lists no per-tool login client.
    mcp_client_per_tool_kind: bool = False
    result_handle_max_spill_rows: int = Field(default=10000, gt=0)
    result_cache_redis_url: str = Field(default="redis://localhost:6379", min_length=1)
    result_cache_redis_password: str | None = Field(default=None)
    result_cache_writer_enabled: bool = Field(default=False)
    result_handle_max_record_bytes: int = Field(default=16777216, gt=0)
    # Bounds captured-JSON catalog work before the reducer serializes or
    # profiles a detected collection. These are deliberately separate from
    # transport/decompression and lazy result-query output limits.
    result_reduction_max_decoded_bytes: int = Field(default=67108864, gt=0)
    result_reduction_max_depth: int = Field(default=64, gt=0)
    result_reduction_max_nodes: int = Field(default=2000000, gt=0)
    # #3366 -- bounds on the ``result_query`` structured query surface. These
    # are the query interface's own resource ceilings; it inherits neither the
    # spill row cap above nor the reducer's hardcoded TTL.
    result_query_max_output_rows: int = Field(default=500, gt=0)
    # Query-domain shaping budget (rows only, checked before encoding).
    result_query_max_output_bytes: int = Field(default=262144, gt=0)
    result_query_timeout_seconds: int = Field(default=10, gt=0)
    # #3640 -- admission for the two result-read paths.
    result_query_executor_workers: int = Field(default=4, gt=0)
    result_query_tenant_concurrency: int = Field(default=4, gt=0)
    result_query_rate_per_minute: int = Field(default=0, ge=0)
    # #3641 -- terminal wire ceilings, measured after encoding on the MCP
    # wire (text block + structuredContent). Generous defaults; a benchmark
    # may tune them.
    result_complete_response_wire_max_bytes: int = Field(default=262144, gt=0)
    result_query_response_wire_max_bytes: int = Field(default=2097152, gt=0)
    jsonflux_sample_byte_budget: int = Field(default=4096, gt=0)
    jsonflux_answer_ready: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    result_query_small_form: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    composite_max_depth: int = Field(default=8, gt=0)
    agent_invoke_max_depth: int = Field(default=4, gt=0)
    topology_refresh_interval_seconds: int = Field(default=3600, gt=0)
    memory_user_default_ttl_days: int = Field(default=7, ge=1, le=365)
    memory_expiry_tick_interval_seconds: int = Field(default=86400, ge=60, le=86400)
    memory_expiry_enabled: bool = True
    # Weekly knowledge upkeep and its report (lessons/upkeep.py).
    knowledge_upkeep_interval_seconds: int = Field(default=604800, ge=60, le=604800)
    knowledge_upkeep_enabled: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # G11.2-T6 #819 — grant-expiry sweeper knobs. ``GRANT_EXPIRY_ENABLED``
    # follows the same opt-out shape as ``MEMORY_EXPIRY_ENABLED``.
    # ``GRANT_EXPIRY_TICK_INTERVAL_SECONDS`` defaults to 300 (5 minutes)
    # so a change-window elevation expires within one tick of its nominal
    # end time — much tighter than the 24-hour memory-expiry cadence because
    # elevation windows are typically hours, not days.
    grant_expiry_tick_interval_seconds: int = Field(default=300, ge=60, le=86400)
    grant_expiry_enabled: bool = True
    # Test mode for a test install: the named robot login approves in the
    # console without the approval sign-in. Both read at boot only.
    yolo_mode: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    yolo_mode_robot_sub: str = ""
    # #5515 -- the approval window: how old a sign-in may be for an approve
    # on the command line or REST (#3979). One sign-in, several approvals.
    fresh_sign_in_max_age_seconds: int = Field(default=900, ge=30, le=3600)
    # #5515 -- how old a sign-in may be for an action that needs a fresh
    # sign-in each time: turning approval off (#4711) and a destructive
    # approve.
    per_action_sign_in_max_age_seconds: int = Field(default=300, ge=30, le=3600)
    # #6214 -- how long a started passkey touch for an approval stays valid.
    approval_presence_touch_valid_seconds: int = Field(default=120, ge=30, le=600)
    # #6215 -- does a console approve of a dangerous or destructive
    # request also run a passkey touch? off | observe.
    approval_presence_touch: str = "off"
    # #3979 -- the acr values that mean a one-time code step. Empty = off.
    approval_one_time_code_acr_values: tuple[str, ...] = ()
    # #6281 -- does an approve on the command line or REST need the
    # approval level in ``acr``? off | observe | auto | required.
    approval_sign_in_level: str = "auto"
    # #2322 (G0.31 #2364) -- approval-TTL lifecycle. Every parked approval
    # is stamped ``expires_at = created_at + APPROVAL_DEFAULT_TTL_SECONDS``
    # (default 14 days); an explicit caller override is honoured but capped
    # at that same ceiling so no surface can park an unbounded-lived
    # approval. The default TTL is the single knob -- there is deliberately
    # no per-op TTL policy (substrate minimalism, #1177). The periodic
    # sweeper (``operations.approval_expiry``) drives
    # ``expire_stale_requests`` per tenant on its own cadence; gated on
    # APPROVAL_EXPIRY_ENABLED so an operator running an external sweep does
    # not double-expire, and the 300s (5 min) default cadence matches the
    # sibling GRANT_EXPIRY sweeper so a just-past-deadline row leaves the
    # pending view within one tick.
    approval_default_ttl_seconds: int = Field(default=14 * 24 * 3600, ge=60)
    approval_expiry_enabled: bool = True
    approval_expiry_tick_interval_seconds: int = Field(default=300, ge=60, le=86400)
    # #5026 -- an approved run that started and stored no result after this
    # many minutes is listed for operators to check ("outcome unknown").
    approval_outcome_unknown_after_minutes: int = Field(default=15, ge=1, le=1440)
    # An approved secret reveal runs only when the person who asked fetches
    # the value, once, and only within this many seconds after the approval
    # (``operations.approved_reveal``).
    approval_reveal_fetch_window_seconds: int = Field(default=900, ge=60, le=86400)
    # G11.3-T4 #825 -- agent_run reaper knobs. Same opt-out shape as
    # GRANT_EXPIRY_ENABLED / MEMORY_EXPIRY_ENABLED so an operator
    # running an external lease-reclaim mechanism (DBOS Transact, a
    # workflow engine, etc.) can disable the in-tree reaper without
    # patching code.
    #
    # The default tick (30s) + the default lease TTL (60s) give a
    # worker two heartbeat windows of slack before reclaim -- a
    # transient ~20s GC pause / network blip does not cost a run. The
    # MAX_PER_TICK bound (50) keeps a post-outage backlog from
    # monopolising one Postgres backend; a 500-row backlog drains
    # across ~10 ticks.
    agent_run_reaper_enabled: bool = True
    agent_run_reaper_tick_interval_seconds: int = Field(default=30, ge=5, le=3600)
    agent_run_reaper_max_per_tick: int = Field(default=50, ge=1, le=1000)
    agent_run_lease_ttl_seconds: int = Field(default=60, ge=10, le=3600)
    # Async governed dispatch (#3079) -- the operation-run reaper reclaims
    # a governed dispatch whose worker died mid-flight (pod restart, OOM,
    # network partition). Same lease + tick shape as the agent-run reaper,
    # but a single always-fail-into-audit policy: an orphaned governed op
    # is never re-dispatched (it can wrap a non-idempotent vendor write),
    # so it is driven to ``failed`` (an audited terminal state), never
    # re-run. Gated on OPERATION_RUN_REAPER_ENABLED so operators running an
    # external lease-reclaim mechanism can disable the in-tree reaper.
    operation_run_reaper_enabled: bool = True
    operation_run_reaper_tick_interval_seconds: int = Field(default=30, ge=5, le=3600)
    operation_run_reaper_max_per_tick: int = Field(default=50, ge=1, le=1000)
    operation_run_lease_ttl_seconds: int = Field(default=60, ge=10, le=3600)
    # How long a stopping pod waits for running operations to finish
    # (#5024). Counted from the stop signal. The chart sets it together with
    # uvicorn's own limit (UVICORN_TIMEOUT_GRACEFUL_SHUTDOWN) and keeps the
    # pod's grace period longer. See docs/codebase/shutdown-drain.md.
    shutdown_drain_seconds: int = Field(default=60, ge=0, le=3600)
    # Dispatch flight recorder (#3212, F1/F4/F6 of
    # ``docs/decisions/dispatch-flight-recorder.md``).
    #
    # ``flight_recorder_enabled`` is the **global kill switch** (F1). Read
    # fail-open by :mod:`meho_backplane.flight_recorder.config`: ``False`` =
    # capture nothing anywhere (overrides every per-tenant / per-target
    # setting), and the resolver never fails a dispatch on it. Default ``True``
    # so the per-tenant default (OFF except lab-class) governs in normal
    # operation; an operator flips this to ``False`` to hard-stop all capture.
    flight_recorder_enabled: bool = True
    # Global default trace retention window in days (F4). Overridden per-tenant
    # by ``tenant.flight_recorder_retention_days`` (14 for lab-class). Resolved
    # at trace-write time and stamped onto ``dispatch_trace.expires_at``.
    flight_recorder_retention_days_default: int = Field(default=7, ge=1, le=365)
    # Retention reaper knobs (F4). Same opt-out shape as the other in-tree
    # reapers: ``FLIGHT_RECORDER_REAPER_ENABLED=false`` lets an operator with
    # an external retention mechanism skip starting the loop. The sweep is a
    # bounded ``DELETE ... WHERE expires_at < now()`` on an indexed column, so
    # an hourly cadence is ample for a 7-14 day window. ``max_per_tick`` is
    # capped at 10000: the reaper materializes up to that many trace ids into an
    # ``IN (...)`` delete, so the ceiling stays well under PostgreSQL's ~65535
    # bind-parameter limit (a self-catching-up sweep handles higher volume
    # across successive ticks).
    flight_recorder_reaper_enabled: bool = True
    flight_recorder_reaper_tick_interval_seconds: int = Field(default=3600, ge=60, le=86400)
    flight_recorder_reaper_max_per_tick: int = Field(default=500, ge=1, le=10000)
    # Initiative #2415 (#2501) -- gateway runner dead-man switch. Same
    # opt-out shape as AGENT_RUN_REAPER_ENABLED, but default-on is what
    # "mandatory" means: a runner cannot opt out of heartbeating (the stamp
    # is a request side effect) and central enforcement is on by default.
    # The stale threshold is ``gateway_runner_stale_after_multiplier x
    # GATEWAY_LONGPOLL_MAX_WAIT_SECONDS`` (30s) -- default 3x = 90s. It must
    # clear the runner's real idle cadence: the runner fetches its assignment
    # every ``tick_interval_seconds`` (#2499, default 60s), re-stamping
    # last_seen_at each tick even when idle, so 90s > 60s leaves ~1.5 poll
    # cadences of slack. Invariant: keep multiplier x
    # GATEWAY_LONGPOLL_MAX_WAIT_SECONDS >= the runner tick_interval_seconds
    # or a healthy idle runner false-trips.
    gateway_deadman_enabled: bool = True
    gateway_deadman_tick_interval_seconds: int = Field(default=30, ge=5, le=3600)
    gateway_runner_stale_after_multiplier: int = Field(default=3, ge=1, le=100)
    # Initiative #2901 (#3193) -- un-reported-mint security alarm. A separate
    # sweeper from the dead-man switch above: it flags a *security* condition (a
    # minted remote-write capability past ``expires_at`` still unconsumed, so its
    # effect was never reported -- threat T4), distinct from the liveness
    # ``stale_at`` flip. Default-on for the same reason central enforcement is
    # mandatory; an external monitor can disable the in-tree sweep. The cadence
    # is its own knob (not the dead-man's) because the two monitors watch
    # different clocks -- liveness vs capability expiry.
    gateway_unreported_mint_enabled: bool = True
    gateway_unreported_mint_tick_interval_seconds: int = Field(default=60, ge=5, le=3600)
    # Initiative #2901 (#3189) -- satellite write-path work-item signing keys.
    # Asymmetric Ed25519 (mechanism 1, design §3): the central instance holds
    # the SIGNING (private) key and stamps a signature on every remote-write
    # capability at mint; the runner holds only the VERIFICATION (public) key,
    # provisioned at enrollment, and verifies the signature offline before
    # executing. Split fields so each deployment populates only the key its
    # role needs (private on central, public on the runner) -- a compromised
    # runner never holds the signing secret. Both are base64-encoded raw
    # 32-byte Ed25519 keys; default ``""`` is fail-closed -- remote-write
    # mints (central) and remote-write executions (edge) are refused until the
    # respective key is provisioned. Production renders these from a
    # Vault-managed secret into the pod env (same chain as DATABASE_URL);
    # generate a pair with ``python -c 'import base64; from
    # cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey;
    # k=Ed25519PrivateKey.generate();
    # print(base64.b64encode(k.private_bytes_raw()).decode());
    # print(base64.b64encode(k.public_key().public_bytes_raw()).decode())'``.
    satellite_write_signing_key: str = ""
    satellite_write_verify_key: str = ""
    # Initiative #2901 (#3190) -- the runner's OWN remote-write capability
    # allowlist (mechanism 2), provisioned at enrollment beside the
    # verification key. The DB-free edge cannot read the central
    # ``runner_write_allowlist`` table, so it re-checks its own config mirror
    # in ``executor._screen_item`` (defence in depth: an item allowlisted at
    # the mint is still refused if this config disagrees). Format: a
    # comma-separated list of ``op_pattern`` or ``op_pattern@target_scope``
    # tokens (``@`` omitted => ``target_scope='*'``), e.g.
    # ``"k8s.label@*,k8s.annotate"``; default ``""`` is
    # fail-closed (no remote-write executes at the edge until provisioned).
    # Central-only deployments (no runner role) leave this unset.
    satellite_write_allowlist: str = ""
    ui_keycloak_client_id: str = ""
    ui_keycloak_approve_client_id: str = "meho-web-approve"
    ui_keycloak_client_secret: SecretStr = SecretStr("")
    ui_session_encryption_key: SecretStr = SecretStr("")
    # Dedicated custody key for encrypted credential-write approval handoffs.
    # Unlike the optional UI key this is required only when such an approval parks.
    approval_handoff_encryption_key: str = ""
    # The key of the params hashes and value fingerprints in audit rows and
    # approval requests (operations/_validate.py). A secret of its own, so a
    # new database password keeps every hash. Empty = made from DATABASE_URL.
    params_hash_key: str = ""
    # The push feature (web_push/) and its key; see the docstring.
    web_push_enabled: bool = False
    web_push_vapid_private_key: str = Field(default="", repr=False)
    # Spaces (spaces/); see the docstring.
    spaces_enabled: bool = False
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
    # G9.3-T6 #858 — topology history retention prune knobs. ``days=0`` is
    # the opt-out sentinel ("keep forever"); ``enabled=False`` skips the
    # background task entirely. The two flags are deliberately distinct
    # (see field docstring): ``days=0`` keeps a cheap heartbeat that proves
    # retention is policy-driven, while ``enabled=False`` matches the
    # MEMORY_EXPIRY_ENABLED shape for operators with external retention.
    topology_history_retention_days: int = Field(default=90, ge=0, le=3650)
    topology_history_prune_interval_seconds: int = Field(default=604800, ge=60, le=604800)
    topology_history_prune_enabled: bool = True
    # Security review S19 #307 — audit_log.raw_payload age-off knobs. Same
    # opt-out shape as the topology-history prune: ``days=0`` keeps the loop
    # as a heartbeat (un-redacted pre-redaction bodies then live forever, the
    # documented security tradeoff), while ``enabled=False`` skips the loop for
    # operators running an external age-off. NULLs only ``raw_payload``; the
    # redacted ``payload`` record of account is left intact (see field docstring).
    raw_payload_retention_days: int = Field(default=90, ge=0, le=3650)
    raw_payload_prune_interval_seconds: int = Field(default=604800, ge=60, le=604800)
    raw_payload_prune_enabled: bool = True
    # Keep time of stored run answers and approval copies (days, 0 = for ever).
    operation_result_retention_days: int = Field(default=30, ge=0, le=3650)
    # G11.1-T1 #808 — agent runtime LLM access. The bounded tool-use loop
    # (``meho_backplane.agent``) runs against Anthropic for the G11
    # initiative; multi-provider routing is G11.5. ``anthropic_api_key``
    # empty is the fail-closed default — the seam's model factory raises
    # rather than starting a loop with no credentials. ``agent_default_model``
    # is the pinned model id the loop uses when an ``AgentDefinition`` does
    # not override it (full id in config, not a moving ``-latest`` tag).
    anthropic_api_key: str = ""
    agent_default_model: str = Field(default="anthropic:claude-sonnet-5-5", min_length=1)
    # #3997 -- output-token limit for each Anthropic agent request. Since
    # pydantic-ai 2.52 an unset ``max_tokens`` means the model's maximum
    # (128,000 for claude-sonnet-5-5), sent as a stream, so the builders
    # always send this value. 4096 keeps requests as they were before.
    agent_max_output_tokens: int = Field(default=4096, ge=1, le=128_000)
    # #5850 -- which backend MEHO's own agent runs use. Every risk level
    # goes to this one backend; there is no fallback to another one.
    agent_model_backend: str = "anthropic"
    # G11.5-T2 #1076 — AWS Bedrock backend configuration. The Bedrock
    # builder (``meho_backplane.agent.models.bedrock_backend_builder``)
    # uses pydantic_ai's :class:`BedrockConverseModel` + ``boto3`` via
    # the ``[bedrock]`` extra. ``bedrock_region`` empty (the default)
    # defers to boto3's standard region-resolution chain
    # (``AWS_DEFAULT_REGION`` / ``AWS_REGION`` / shared profile);
    # ``boto3`` credentials follow the same chain (env vars / IRSA
    # role / instance profile / shared profile). Set ``BEDROCK_REGION``
    # to pin a region explicitly when the chain would otherwise miss
    # (no env var + no IRSA, e.g. local dev). ``bedrock_default_model``
    # is the pinned full Bedrock model id (geo-prefixed, ``-v1:0``-
    # suffixed) the loop uses when an ``AgentDefinition`` doesn't
    # override it. Like ``agent_default_model``, never a moving alias.
    bedrock_region: str = ""
    bedrock_default_model: str = Field(
        default="us.anthropic.claude-sonnet-4-5-v1:0",
        min_length=1,
    )
    # G11.1-T4 #811 — server-side timeout for a *synchronous* agent run.
    # A sync ``POST /api/v1/agents/{name}/run`` blocks up to this many
    # seconds; a run still going at the deadline converts to async (the
    # call returns the run handle, the loop keeps running, the operator
    # polls). Bounds how long the surface holds an HTTP connection open
    # for a short interactive run before degrading to the pollable shape.
    agent_sync_timeout_seconds: float = Field(default=30.0, gt=0)
    # G11.1-T9 #1117 — overall wall-clock cap on the agent runtime's wait
    # for a ``requires_approval`` operation's decision broadcast event.
    # When an in-loop ``call_operation`` returns ``awaiting_approval``, the
    # wrapped tool subscribes to ``approval.{approved,rejected}`` on the
    # per-tenant Valkey stream and blocks until the decision arrives, this
    # cap elapses, or the run is cancelled. Default 1800s = 30 minutes:
    # long enough for human review across timezone-distant teams without
    # tying up an agent loop indefinitely on a forgotten request. Set via
    # ``AGENT_APPROVAL_WAIT_TIMEOUT_SECONDS``.
    agent_approval_wait_timeout_seconds: float = Field(default=1800.0, gt=0)
    # #4754 — hosted operation tools from the MCP tools; see the docstring.
    agent_operation_tools_from_mcp: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # G11.5-T3 #1077 — OpenAI-compatible backend configuration for the
    # agent runtime's multi-provider resolver. Sources the credentials
    # the settings-driven default OpenAI backend builder consumes; tenants
    # that need a different base_url / api_key per backend construct
    # their builders via ``openai_compat_backend_builder(...)`` explicitly
    # and never touch these settings. Empty defaults are fail-closed: a
    # deploy whose policy never registers an OpenAI-compat backend reads
    # none of these knobs (the bare ``Anthropic``-only path is unchanged).
    openai_api_key: str = ""
    openai_base_url: str = ""
    openai_default_model: str = Field(default="openai:gpt-4o-mini", min_length=1)
    # G11.5-T6 #1080 — pre-execution budget enforcement knobs. The
    # threshold is the fraction of a window's limit at which the
    # graceful-degradation policy fires: at or above this ratio the
    # runtime downgrades the resolved tier one step (INVESTIGATE →
    # SUMMARIZE → TRIAGE) before resolving, so a high-cost backend
    # stops getting picked while there is still some headroom. Default
    # 0.8 mirrors the Initiative #806 acceptance criteria ("at 80% drop
    # to a cheaper tier; at 100% refuse"). Set via
    # ``AGENT_BUDGET_DEGRADE_THRESHOLD``; values outside [0, 1) are
    # rejected (0 = always-degrade, useless; ≥1 = never-degrade, defeats
    # the point — use the global kill switch for "no agent runs" instead).
    agent_budget_degrade_threshold: float = Field(default=0.8, ge=0, lt=1)
    # G11.5-T6 #1080 — global kill switch. When ``true``, every
    # ``AgentInvoker.run`` / ``run_scheduled`` / ``stream_events`` call
    # is refused before any model is resolved or any DB row is created,
    # raising :class:`~meho_backplane.agent.run.BudgetExceededError`.
    # Default ``false``. Set via ``AGENT_RUNS_DISABLED_GLOBAL`` — the
    # operator's emergency stop for an in-flight cost runaway when
    # per-identity caps are not enough. Per-tenant gating is the
    # comma-separated ``AGENT_RUNS_DISABLED_TENANTS`` list below;
    # per-identity gating is ``identity_budget.request_limit=0`` (which
    # the consumption service already exposes via ``set_limits``).
    agent_runs_disabled_global: bool = False
    # G11.5-T6 #1080 — per-tenant kill switch. Comma-separated tenant
    # UUIDs (case-insensitive, whitespace ignored). A run whose
    # operator's ``tenant_id`` matches any value here is refused
    # exactly like the global switch. An empty string (the default) is
    # "no tenants disabled". Set via ``AGENT_RUNS_DISABLED_TENANTS``.
    agent_runs_disabled_tenants: str = ""
    # #6189 — "no grant, no rights" for agent logins. See the class
    # docstring; read by ``auth/permissions.py::resolve_verdict``.
    agent_grant_required: str = "off"
    # G11.5-T4 #1078 — VCF Private AI Foundation backend. PAIF is the
    # air-gapped enterprise target: OpenAI-compatible wire format under
    # a fixed ``/api/v1/compatibility/openai/v1/`` sub-path, OpenID
    # bearer auth (the bundled provider runs the OAuth ``client_credentials``
    # grant against the IdP's token endpoint). Empty defaults are
    # fail-closed: a deploy whose policy never registers the PAIF
    # backend reads none of these knobs. Multi-PAIF deploys (per-tenant
    # routing to different appliances) construct their builders via
    # ``vcf_paif_backend_builder(...)`` explicitly and never touch
    # these settings.
    vcf_paif_base_url: str = ""
    vcf_paif_model: str = Field(default="openai:meta-llama/Llama-3.1-8B-Instruct", min_length=1)
    vcf_paif_oidc_token_url: str = ""
    vcf_paif_oidc_client_id: str = ""
    vcf_paif_oidc_client_secret: str = Field(default="", repr=False)
    vcf_paif_oidc_scope: str = ""
    # G11.3-T2 #823 — cron + one-off trigger scheduler. ``tick_interval``
    # bounds how often the loop scans for due triggers; the default
    # (30 s) is the consumer-doc-accepted granularity for cron triggers
    # (one minute is the finest cron-expression boundary, so a 30 s
    # tick guarantees the trigger fires inside its minute window). The
    # ``enabled`` flag mirrors the MEMORY_EXPIRY / TOPOLOGY_HISTORY_PRUNE
    # shape so operators using an external scheduler can opt out.
    scheduler_tick_interval_seconds: int = Field(default=30, ge=1, le=3600)
    scheduler_enabled: bool = True
    # Initiative #2416 (#2505) — deterministic sensor check-runner. The
    # lifespan-owned interval-tick loop scans for due Sensor rows and evaluates
    # each (dispatch → assertion → projection) with no LLM in the path.
    # ``tick_interval`` bounds how often it scans; the default (10 s) supports
    # the sub-minute interval cadence a Sensor may carry (sub-tick cadences
    # quantize to this grid, documented on the runner module). ``enabled``
    # mirrors the SCHEDULER_ENABLED shape so an operator running an external
    # evaluator (or the test path without a runner) can opt out.
    sensor_runner_enabled: bool = True
    sensor_runner_tick_interval_seconds: int = Field(default=10, ge=1, le=3600)
    # A Sensor whose target refuses the login this many times in a row is
    # paused, so a stale credential is not tried on every tick.
    sensor_auth_failure_park_threshold: int = Field(default=3, ge=1, le=1000)
    # #2763 — evaluation-loop watchdog. A stall is "no completed runner tick
    # for stall_after_ticks x tick_interval_seconds" (default 6 x 10 s = 60 s);
    # the threshold scales with the tick grid so a deployment that slows the
    # cadence widens the stall window with it. Floor of 2: a threshold at or
    # below one tick interval would flag every ordinary sleep-then-tick gap.
    # The watchdog itself has no enable flag -- it starts and stops with
    # SENSOR_RUNNER_ENABLED (a watchdog with its own kill switch is how the
    # silent-stall class stays invisible).
    sensor_runner_stall_after_ticks: int = Field(default=6, ge=2, le=1000)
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
    # #2757 -- optional dedicated Vault JWT role for the in-process
    # check-runner's background dispatch. Unset (the default) keeps every
    # Vault JWT login on ``vault_oidc_role`` byte-for-byte, so interactive
    # and background logins share one role exactly as they do today. Set it
    # and only the logins that present the check-runner's token
    # (``vault_client_for_operator`` when ``Operator.check_runner_dispatch``
    # is set -- background Sensor dispatch and the inbound event intake's
    # secret read) resolve *this* role, while interactive/operator logins
    # keep ``vault_oidc_role``. That lets an
    # operator provision a role bounded by ``bound_audiences`` +
    # ``bound_subject`` scoped to just the secrets Sensors read
    # (docs/cross-repo/vault-provisioning.md § "Bounding the check-runner
    # principal"). Enforcement stays Vault-side and fails closed: a login the
    # dedicated role denies surfaces ``VaultRoleDeniedError`` (the Sensor
    # evaluates ``unknown``) -- it never falls back to the wide role.
    vault_check_runner_role: str | None = Field(default=None)
    # Initiative #2416 (#2507) — tiered-triage investigator wiring. A Dashboard
    # green→non-green transition (detected at #2505's persist seam) fires a
    # diagnose-only agent run via ``AgentInvoker.run_scheduled`` against the
    # tenant's enabled definition whose name matches ``checks_investigator_agent``
    # (opt-in: absent/disabled ⇒ the wiring logs and skips). A deep investigation
    # routinely outlives ``agent_sync_timeout_seconds`` (converts to async), so
    # ``checks_investigation_poll_timeout_seconds`` bounds the background poll that
    # waits for the terminal finding before the memory write-back. Set via
    # ``CHECKS_INVESTIGATOR_AGENT`` / ``CHECKS_INVESTIGATION_POLL_TIMEOUT_SECONDS``.
    checks_investigator_agent: str = "checks-investigator"
    checks_investigation_poll_timeout_seconds: int = Field(default=600, ge=1, le=86400)
    # #6180 (Initiative #6179): with this switch on, a confirmed Sensor change
    # and a Dashboard change are written to the event outbox
    # (``check.sensor.changed`` / ``check.dashboard.changed``), so event
    # triggers can match them. Off by default: nothing is written and nothing
    # else changes. Set via ``CHECKS_AGENT_EVENTS``.
    checks_agent_events: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # With this switch on, the stored result of a check run whose call failed
    # also names the HTTP status of the call, or the phase when no HTTP
    # answer came. Off by default: the result is as before. Set via
    # ``CHECKS_FAILED_CALL_DETAILS``.
    checks_failed_call_details: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # With this switch on, the results of a runner count like the results of a
    # central check: they set the state of the check, show on the dashboard,
    # send mails and can start the investigator. Off by default: results are
    # only stored. Set via ``RUNNER_CHECKS_ENABLED``.
    runner_checks_enabled: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    # Days the clean-up job keeps raw ``runner_check_results`` rows while
    # ``RUNNER_CHECKS_ENABLED`` is on. ``0``, or the switch off, keeps them for
    # ever. Set via ``RUNNER_CHECK_RESULTS_RETENTION_DAYS``.
    runner_check_results_retention_days: int = Field(default=7, ge=0, le=3650)
    # #2717 (Initiative #2716) — mail.* typed connector: one deployment-level
    # SMTP block shared by the agent-callable ``mail.send`` op and the checks
    # notifier's ``send_email()`` transport. ``mail_smtp_host`` empty (the
    # default) leaves the transport unconfigured — every send is refused with
    # ``reason="smtp_unconfigured"`` (return-failures contract, never an
    # exception). Port 465 selects implicit TLS (``smtplib.SMTP_SSL``,
    # RFC 8314); any other port opens plaintext and upgrades via STARTTLS
    # when ``mail_smtp_starttls`` is set. ``SMTP.login()`` runs only when a
    # username is configured. ``mail_recipient_allowlist`` is the hard floor
    # (the ``net.*`` allowlist mould, inverted default): comma-separated full
    # addresses and/or recipient domains naming the entire permitted
    # recipient space; empty ⇒ every send refused (the connector is inert).
    mail_smtp_host: str = Field(default="")
    mail_smtp_port: int = Field(default=587, gt=0, le=65535)
    mail_smtp_starttls: bool = True
    # F08 (#270) — both TLS paths (implicit ``SMTP_SSL`` and ``STARTTLS``)
    # verify the MTA's certificate against a validating
    # ``ssl.create_default_context`` with hostname checking on. Empty (the
    # default) trusts the system CA bundle; set to a PEM CA-bundle path to
    # pin an internal relay's CA instead (the file's CAs *replace* the
    # system trust, matching the target-level ``tls_ca_pin`` posture). There
    # is deliberately no blanket "skip verification" knob — an internal
    # relay with a private CA is trusted by pointing this at its CA, never
    # by disabling verification.
    mail_smtp_ca_bundle: str = Field(default="")
    mail_smtp_username: str = Field(default="")
    mail_smtp_password: str = Field(default="", repr=False)
    mail_from: str = Field(default="")
    mail_recipient_allowlist: str = Field(default="")
    # #3499 — opt-in bearer-token guard for the operational exposition
    # endpoints ``GET /metrics`` (:mod:`meho_backplane.main`) and
    # ``GET /ready`` (:mod:`meho_backplane.health`). Both are served on the
    # shared ingress and, unauthenticated, leak operational metrics and the
    # effective four-eyes / feature-gate posture to anyone who can reach it.
    # Empty ("", the default) leaves both endpoints **open** — behaviour is
    # unchanged. Set it to a shared secret to require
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
    # G11.3-T2 #823 / G0.19-T2 #1478 — autonomous-agent credential
    # sourcing for the scheduler. ``run_scheduled`` (G11.2-T2 #1096)
    # wants ``(client_id, client_secret)``; the scheduler resolves
    # ``client_id`` from the trigger's :class:`AgentDefinition.identity_ref`
    # and resolves the secret **Vault-first** (see
    # :func:`meho_backplane.scheduler.credentials.resolve_agent_credentials`):
    # it reads the agent's secret from Vault at
    # ``scheduler_agent_vault_path_pattern`` under the scheduler's static
    # service token (:attr:`vault_scheduler_token`), and falls back to an
    # environment variable derived from this pattern only when the Vault
    # read yields nothing. ``{tenant_id}`` and ``{client_id}`` are
    # substituted at fire time from the owning tenant and the agent's
    # ``identity_ref`` (a reversible hex encoding, S10 #298), then the
    # whole name is uppercased — so ``agent:reporter`` in tenant
    # ``t`` resolves to ``MEHO_AGENT_SECRET_<t.hex>_<hex(agent:reporter)>``
    # (uppercased). Both placeholders are required so two distinct
    # principals — name-variants within a tenant, or the same name across
    # tenants — never resolve to the same env var.
    #
    # The env-var path is the documented **fallback / break-glass**: an
    # operator can wire an agent secret into the backplane pod's env (Helm
    # secret / external-secrets / sealed-secret) the same way
    # ``ANTHROPIC_API_KEY`` is wired when Vault is unavailable. The
    # Vault-first path is what makes an API-registered agent schedulable
    # with no pod env var + no redeploy: registration persists the
    # Keycloak secret to Vault at ``scheduler_agent_vault_path_pattern``
    # (see :meth:`AgentPrincipalService.register`) and the scheduler reads
    # it straight back.
    scheduler_agent_secret_env_pattern: str = Field(
        default="MEHO_AGENT_SECRET_{tenant_id}_{client_id}"
    )
    # The Vault KV-v2 *API* path (mount + ``data/`` infix + logical path)
    # where agent ``client_credentials`` secrets live. Registration writes
    # here; the scheduler reads here -- both via ``vault_path_for_client_id``,
    # so the two cannot diverge. ``{tenant_id}`` is substituted with the
    # owning tenant's ``.hex`` and ``{client_id}`` with a **reversible,
    # UPPER-CASED hex** encoding of the identity_ref (S10 #298), e.g.
    # ``agent:ops-writer`` in tenant ``t`` ->
    # ``secret/data/agents/<t.hex>_<hex(agent:ops-writer)>/credentials``.
    # Threading both means two distinct principals — name-variants within a
    # tenant, or the same name across tenants — never collide on one key.
    # The default joins them under one ``_`` (a single dynamic path
    # segment) so the deployed ``secret/data/agents/+/credentials`` ACL
    # keeps matching without a policy re-scope
    # (``docs/cross-repo/vault-provisioning.md``). The default addresses the
    # ``secret/`` KV-v2 mount; the leading ``secret/data/`` is the raw API
    # path Vault's HTTP surface uses, which the read/write helpers split
    # into hvac's ``(mount_point, logical_path)`` form.
    scheduler_agent_vault_path_pattern: str = Field(
        default="secret/data/agents/{tenant_id}_{client_id}/credentials"
    )
    # G11.3-T3 #824 — event-outbox drain loop cadence. 10 s default
    # mirrors the consumer doc's accepted-latency target (the
    # LISTEN/NOTIFY wake hint drops the typical latency to sub-second;
    # this is the polled fall-back when no listener is connected).
    # ``enabled`` mirrors SCHEDULER_ENABLED so operators using an
    # external orchestrator (or running tests without the drain) opt out.
    event_drain_tick_interval_seconds: int = Field(default=10, ge=1, le=3600)
    event_drain_enabled: bool = True
    operation_contract_guidance: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_require_session_id: bool = False
    mcp_topology_off_default_list: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    agent_topology_off_with_connector_list: bool = Field(
        default=False, json_schema_extra=AGENT_FACING
    )
    topology_estate_graph: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    team_knowledge_recall: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    kb_wiki_filtered_search: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    kb_wiki_interleave: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_short_tool_texts: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_call_flow_guide: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_profile_connector_lists: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_connector_profiles: dict[str, ConnectorProfile] = Field(default_factory=dict)
    mcp_own_request_status: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_run_approved_request: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    mcp_approval_exit_code: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    approval_same_call_reuse: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    approval_retry_own_audit_row: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    redirect_on_change_result: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    audit_session_links: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Absolute URL of the external vendor-document corpus search
    #: endpoint the ``search_docs`` add-on (G4.5 #1518) federates to via a
    #: forwarded operator JWT. Empty ("") means the add-on is not
    #: configured; the federation client
    #: (:func:`~meho_backplane.auth.corpus.search_corpus`) fails closed
    #: with :class:`~meho_backplane.auth.corpus.CorpusUnavailable` (→ 503
    #: at the T3 route) rather than returning a silent empty result.
    corpus_url: str = ""
    #: Optional RFC 8707 resource indicator (``aud``) the corpus binds
    #: the downstream token to. Empty ("") forwards no audience.
    corpus_audience: str = ""
    #: Deployment-configured bearer credential the corpus federation
    #: client (:func:`~meho_backplane.auth.corpus.search_corpus`) presents
    #: to the corpus. This is a dedicated, corpus-scoped service credential
    #: owned by the deployment — NOT the caller's inbound operator JWT.
    #: Replaying the operator's raw bearer to a tenant-configurable corpus
    #: URL leaked a Vault-capable credential to an attacker-controlled sink
    #:, so the operator JWT is never
    #: forwarded. Empty ("") sends no ``Authorization`` header — a corpus
    #: that requires auth then fails closed (401 → ``CorpusUnavailable`` →
    #: 503) rather than receiving the operator bearer. ``repr=False`` keeps
    #: the secret out of ``Settings`` reprs / structured logs.
    corpus_service_token: str = Field(default="", repr=False)
    #: Hosts of the docs services this deployment uses, as a comma-separated
    #: list of host names or IP addresses (no scheme, port or path). MEHO
    #: dials a docs-service endpoint, and sends ``corpus_service_token``,
    #: only when the endpoint's host is on this list or is the host of
    #: ``corpus_url``. A tenant's doc collection can therefore only point at
    #: a docs service the deployment named. Matching is exact and ignores
    #: case and a trailing dot; a host that only resolves to a listed
    #: address does not count. Empty ("") allows the host of ``corpus_url``
    #: alone. Read via :func:`~meho_backplane.auth.corpus.corpus_allowed_hosts`.
    corpus_allowed_hosts: str = ""
    #: Bound on the corpus HTTP request (connect / read / write), in
    #: seconds. A slow corpus raises ``CorpusUnavailable`` rather than
    #: blocking the event loop.
    corpus_timeout_seconds: float = Field(default=10.0, gt=0)
    #: Bound on the corpus **answer** request (connect / read / write), in
    #: seconds (#3911). Separate from ``corpus_timeout_seconds`` because a
    #: grounded answer runs retrieval plus one or more model calls on the
    #: backend: a collection that opts in to the backend's answer endpoint
    #: (``backend.ref["answer"] == "upstream"``) would time out at the 10 s
    #: search bound. Keep it below any proxy read timeout in front of the
    #: corpus, so the backplane gives up first and maps it to a typed 503.
    corpus_answer_timeout_seconds: float = Field(default=60.0, gt=0)
    #: Whether the ``search_docs`` route (T3, #1521) must reject a query
    #: that carries no product/version filter (REQUIRE_FILTERS). Default
    #: ``True`` — fail-closed scope discipline. Consumed by T3, not by the
    #: transport in this Task.
    corpus_require_filters: bool = True
    #: Opt-in debug logging of docs query text (#3915). Off by default: the
    #: docs surfaces log chunk ids and counts, never the question (the audit
    #: row stores its SHA-256). When true, the query strings a docs call ran
    #: (the ``ask_docs`` expansion variants, the operator's question first)
    #: are written as one debug-severity ``docs_query_text`` record, even
    #: under the INFO log floor
    #: (:func:`~meho_backplane.docs_search.call_log.log_query_text`). Set via
    #: ``DOCS_DEBUG_LOG_QUERY_TEXT``.
    docs_debug_log_query_text: bool = False
    #: Whether the agent reads an admin's ``custom_description`` (#4753).
    #: ``False`` (default): ``search_operations`` hits, the exact-op contract
    #: and the keyword half of search use the original ``description``, as
    #: before. ``True``: when an admin set a non-empty ``custom_description``
    #: with ``meho_connector_edit_op``, it takes the place of ``description``
    #: in all three. The keyword half then uses the index of migration
    #: ``0148`` (``endpoint_descriptor_bm25_custom_idx``). Set via
    #: ``AGENT_READS_CUSTOM_DESCRIPTION``.
    agent_reads_custom_description: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: How ``search_operations`` treats a plain sentence (#5490). ``False``
    #: (default): as before. ``True``: the keyword half matches an operation
    #: that holds any word of the query, not only every word, and a search
    #: with a ``group`` filter that leaves exactly one operation answers
    #: ``matched``. Hit order can change, so it stays off until the routing
    #: evaluation and the model tests show it helps. Set via
    #: ``SEARCH_PLAIN_SENTENCES``.
    search_plain_sentences: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Word half of the knowledge search (#6784). ``False`` (default): a
    #: passage needs every word of the question, as before. ``True``: only
    #: when that finds no passage, a second word search keeps passages that
    #: hold one of the first 32 different words of the question
    #: (``ANY_WORD_MAX_WORDS`` in ``retrieval/retriever.py``). The choice
    #: is made once for the whole knowledge search:
    #: if a passage of any searched tenant (own and shared) holds every word,
    #: no tenant uses the any-word search. Only ``source="kb"``; memory and
    #: operations search do not change. Set via ``KB_SEARCH_PLAIN_SENTENCES``.
    kb_search_plain_sentences: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Stricter ``matched`` outcome of ``search_operations`` (#6014), behind
    #: a switch that is off by default. When on, a search answers
    #: ``ambiguous`` if another hit is closer in meaning than the top hit.
    #: Only the outcome changes, never the hits or their order. Set via
    #: ``SEARCH_CLEAR_LEAD``.
    search_clear_lead: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Why a probe failed, in the answer of ``targets.probe``. ``False``
    #: (default): the answer, its response schema and the operation's text
    #: for the agent are those of v0.49.0. ``True``: the answer holds
    #: ``reason``, and the operation's text says what to do for each reason.
    #: The stored probe result and the "Test connection" card hold the
    #: reason in both cases. Set via ``TARGETS_PROBE_REASON``.
    targets_probe_reason: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Typed and multi-step operations first in ``search_operations`` and
    #: ``list_operation_groups`` (#4712), behind a switch that is off by
    #: default. When on, both show only ``source_kind`` ``typed`` and
    #: ``composite`` operations, unless the caller sets ``include_raw`` or
    #: the connector has no such operation. Off: both are as before. Set via
    #: ``SEARCH_TYPED_FIRST``.
    search_typed_first: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Each group's typed and multi-step operations in
    #: ``list_operation_groups`` (#4713), behind a switch that is off by
    #: default. When on, each group lists them with ``op_id``, a one-line
    #: summary, the risk level and the approval flag, and an answer is paged
    #: so that it stays under a size limit
    #: (:mod:`meho_backplane.operations._group_listing_operations`). Off: the
    #: listing is as before. Set via ``GROUP_LISTING_OPERATIONS``.
    group_listing_operations: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Node size and reserved room in ``k8s.node.list`` (#4652), behind a
    #: switch that is off by default. When on, each node row also has
    #: ``capacity``, ``allocatable``, ``requested`` and ``requests_error``,
    #: and the op's description, ``llm_instructions`` and response schema
    #: name them (:mod:`meho_backplane.connectors.kubernetes._node_resources`).
    #: The node list then also reads the pods of all namespaces. Off: the op
    #: is as before. Set via ``K8S_NODE_LIST_RESOURCES``.
    k8s_node_list_resources: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: The agent texts of ``k8s.apply``, behind a switch that is off by
    #: default. When on, the summary line "Server-side apply one or more
    #: manifests in order, in one call; one approval covers the whole call."
    #: shows in every ``search_operations`` answer. The ``when_to_use`` text
    #: and the ``dry_run`` hint reach the agent only in the ``guidance`` block
    #: of an exact-op ``search_operations`` call, while
    #: ``OPERATION_CONTRACT_GUIDANCE`` is on too (off by default). They say to
    #: send all manifests of one deploy in one call, and that
    #: ``preview_operation`` needs no approval. With
    #: ``K8S_APPLY_PREVIEW_DRY_RUN`` off, they say that the preview does not
    #: contact the cluster and shows the manifest text that was sent. With it
    #: on, they say that the preview sends a dry run to the cluster and shows
    #: for each document whether the apply creates it, changes it or is
    #: refused, and that a document with no decision of the cluster is
    #: ``not_checked``. A measurement turns on three switches:
    #: ``K8S_APPLY_ONE_APPROVAL_HINT``, ``OPERATION_CONTRACT_GUIDANCE`` and
    #: ``K8S_APPLY_PREVIEW_DRY_RUN``
    #: (:mod:`meho_backplane.connectors.kubernetes._apply_hint`). Off:
    #: ``k8s.apply`` keeps the texts written in ``ops_write_meta.py``. Set via
    #: ``K8S_APPLY_ONE_APPROVAL_HINT``.
    k8s_apply_one_approval_hint: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: The realm in every Keycloak answer, behind a switch that is off by
    #: default. When on, each dict answer of a Keycloak operation starts with
    #: ``managed_realm``: the realm the call acted on
    #: (:mod:`meho_backplane.connectors.keycloak.answer_realm`). Off: no
    #: answer has the ``managed_realm`` field. Set via ``KEYCLOAK_ANSWER_REALM``.
    keycloak_answer_realm: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: The high risk mark of a target in what an agent reads, behind a switch
    #: that is off by default. When on, each row of ``list_targets`` and each
    #: near-miss row of a ``no_target`` / ``ambiguous_target`` answer has
    #: ``high_risk`` and ``high_risk_source``
    #: (:mod:`meho_backplane.targets.high_risk`). Off: these answers are as
    #: before. Set via ``AGENT_TARGET_HIGH_RISK``.
    agent_target_high_risk: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: A dry run on the cluster in ``preview_operation`` for ``k8s.apply``,
    #: behind a switch that is off by default. When on, the preview sends a
    #: server-side apply with ``dryRun=All`` for every document of the
    #: manifest, with the target's own cluster account, and shows for each
    #: one whether the apply creates it, changes it or is refused
    #: (:mod:`meho_backplane.connectors.kubernetes.ops_write_apply_dry_run`).
    #: Every request that can change something carries ``dryRun=All``; the
    #: other requests read the cluster's API list. Only a caller with the
    #: role Operator or higher, whom the policy does not refuse the apply,
    #: gets the dry run, and MEHO records it in one audit row of the class
    #: read. Off: the preview never contacts the cluster. Set via
    #: ``K8S_APPLY_PREVIEW_DRY_RUN``.
    k8s_apply_preview_dry_run: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Wider ``preview_operation`` for typed writes (#5074), behind a switch
    #: that is off by default. When on, a typed write previews also when it
    #: does not carry ``requires_approval``, and a credential write with its
    #: own preview builder shows that plan (never a copy of the params).
    #: Off: the same answers, hashes and tool texts as before. Set via
    #: ``PREVIEW_TYPED_WRITES``.
    preview_typed_writes: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: What ``preview_operation`` gives back for Keycloak changes of
    #: rights. The approval request a person reads always shows their cards:
    #: for ``keycloak.client.update`` and ``keycloak.realm.update`` the values
    #: now of each field the request sends next to the new values, for
    #: ``keycloak.protocol_mapper.create`` the client's mappers now and the
    #: new one (:mod:`meho_backplane.connectors.keycloak.ops_write_rights_card`).
    #: More changes of rights show the object as it is now, such as the roles a
    #: user has now (:mod:`meho_backplane.connectors.keycloak.ops_write_current_state`).
    #: On, ``preview_operation`` shows the same cards. Off (the default), it
    #: gives back the same answers as before. Set via
    #: ``KEYCLOAK_RIGHTS_CHANGE_CARDS``.
    keycloak_rights_change_cards: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: What a caller reads about a ``linux:`` side of ``secret.move``. The
    #: approval request a person reads always shows the name as typed
    #: (``target``), the Linux target it points to (``target_id``,
    #: ``target_name``), its ``host`` and its SSH ``port``. On,
    #: ``preview_operation`` adds ``target`` to a ``linux:`` side, and
    #: ``meho_approvals_get`` / ``meho_approvals_list`` show all five. Off
    #: (the default), they give back the same answers as before. Set via
    #: ``SECRET_MOVE_LINUX_TARGET_CARD``.
    secret_move_linux_target_card: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Other product names in the ``product`` filter of
    #: ``meho_connector_list`` (#6560), behind a switch that is off by
    #: default. When on, the filter ignores case, also matches the names a
    #: connector declares in ``product_aliases``, and the answer has a
    #: ``product_filter`` block: which name matched, or the products that
    #: exist when nothing matched. Off: the same answer as before. Set via
    #: ``CONNECTOR_LIST_PRODUCT_ALIASES``.
    connector_list_product_aliases: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Call hints on each ``search_operations`` hit (#4331), behind a switch
    #: that is off by default. When on, each ranked hit also has
    #: ``required_params`` (the names in the top-level ``required`` list of
    #: the op's ``parameter_schema``) and ``target_required`` (the
    #: dispatcher's own target rule), and the tool's output schema names
    #: them. Off: the same answers and tool texts as before. Set via
    #: ``SEARCH_HIT_CALL_HINTS``.
    search_hit_call_hints: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: File parameters on operations, behind a switch that is off by default.
    #: A parameter whose schema has ``x-meho-switch: "file_ref_params"`` is
    #: left out of every place that shows the schema, and a call that gives
    #: it is refused like any unknown parameter, until this is on. See
    #: ``operations/switch_params.py``. Set via ``FILE_REF_PARAMS``.
    file_ref_params: bool = Field(default=False, json_schema_extra=AGENT_FACING)
    #: Application-layer tenant-scope guard for the agent-supplied
    #: ``vault.kv.*`` ops (#1643). A Python ``str.format`` template with a
    #: single ``{tenant_id}`` placeholder rendering the logical-path prefix
    #: an operator's KV calls must stay within — defense-in-depth *behind*
    #: the Vault ``meho-mcp`` policy, not a replacement for it
    #: (``docs/codebase/connectors-vault-tenant-scope.md``). When a caller
    #: requests a ``path`` outside their rendered prefix the handler raises
    #: :class:`~meho_backplane.connectors.vault.tenant_scope.VaultTenantScopeError`
    #: *before* the hvac call. **Default-on** as of this release: the
    #: canonical KV layout is now per-tenant
    #: (``secret/data/tenants/<tenant_id>/<target>``, #1723), so the guard
    #: ships enforcing the mount-pinned ``"secret/tenants/{tenant_id}/"``
    #: prefix. The mount segment is required because the guard matches a
    #: normalised ``<mount>/<path>`` candidate and the KV-v2 handlers default
    #: ``mount="secret"`` (``connectors/vault/ops.py`` ``_DEFAULT_KV_MOUNT``);
    #: a path-only ``"tenants/{tenant_id}/"`` would never match that
    #: candidate and would deny every legitimate per-tenant call. A deploy
    #: still mid-migration (secrets under the retired per-``sub`` layout)
    #: opts **out** by setting ``VAULT_KV_TENANT_SCOPE_PREFIX=""`` until its
    #: secrets are relocated; a path with a ``.`` / ``..`` segment, a ``%``
    #: or a backslash is refused even then. Earlier releases defaulted empty.
    #: Set via ``VAULT_KV_TENANT_SCOPE_PREFIX``.
    vault_kv_tenant_scope_prefix: str = "secret/tenants/{tenant_id}/"

    #: The most secrets one folder call may walk or delete: ``vault.kv.list``
    #: with ``recursive=true`` and ``vault.kv.folder.delete``. A bigger folder
    #: is refused, and the caller picks smaller folders. The delete also
    #: refuses a ``keys`` list longer than this before it asks for approval.
    #: Set via ``VAULT_KV_FOLDER_MAX_KEYS``.
    vault_kv_folder_max_keys: int = Field(default=500, ge=1, le=10000)

    @property
    def kb_shared_tenant_set(self) -> frozenset[UUID]:
        """The tenant ids in :attr:`kb_shared_tenant_ids`, as a set.

        Raises :class:`ValueError` for an entry that is not a UUID, so a
        typo does not quietly turn sharing off.
        """
        return frozenset(
            UUID(entry.strip()) for entry in self.kb_shared_tenant_ids.split(",") if entry.strip()
        )

    @property
    def gsm_param_allowed_project_set(self) -> frozenset[str]:
        """The project ids in :attr:`gsm_param_allowed_projects`, as a set."""
        return frozenset(
            entry.strip() for entry in self.gsm_param_allowed_projects.split(",") if entry.strip()
        )

    @property
    def keycloak_discovery_base(self) -> str:
        """Realm base URL for discovery and token calls, without a trailing slash.

        ``KEYCLOAK_DISCOVERY_URL`` when set, else the issuer URL.
        """
        return str(self.keycloak_discovery_url or self.keycloak_issuer_url).rstrip("/")

    @field_validator("vault_kv_tenant_scope_prefix")
    @classmethod
    def _vault_tenant_prefix_must_template_tenant_id(cls, value: str) -> str:
        """Reject a tenant-scope prefix that isn't a clean ``{tenant_id}`` template.

        The guard renders this prefix per-operator via
        ``value.format(tenant_id=...)``
        (:func:`~meho_backplane.connectors.vault.tenant_scope.rendered_tenant_prefix`).
        Pulled up to :class:`Settings` construction so two otherwise-silent
        misconfigurations of ``VAULT_KV_TENANT_SCOPE_PREFIX`` surface at pod
        startup rather than at first ``vault.kv.*`` call:

        * **Missing ``{tenant_id}`` placeholder**: ``str.format`` returns the
          literal prefix, so every operator shares one rendered prefix and
          tenant isolation silently collapses to a single shared namespace.
        * **Malformed template** — unbalanced braces, a positional ``{0}``,
          or an extra named placeholder (``{tenant_id}/{region}``): the
          render raises :class:`KeyError` / :class:`IndexError` /
          :class:`ValueError` at request time, denying every legitimate
          per-tenant call.

        The empty string is the **explicit-disable** sentinel
        (``VAULT_KV_TENANT_SCOPE_PREFIX=""`` opts a mid-migration deploy
        out of the guard) and is accepted verbatim. Same fail-closed-at-
        startup discipline as
        :meth:`_scheduler_secret_pattern_must_substitute_placeholders`.
        """
        if not value.strip():
            # Explicit-disable sentinel — guard is a no-op; nothing to render.
            return value
        if "{tenant_id}" not in value:
            raise ValueError(
                f"VAULT_KV_TENANT_SCOPE_PREFIX must include '{{tenant_id}}' so "
                f"each operator's KV calls are scoped to their own tenant "
                f"namespace; got: {value!r}. Set it to the empty string to "
                f"disable the tenant-scope guard."
            )
        try:
            # A clean template renders with ONLY tenant_id; an extra named
            # placeholder raises KeyError, a positional {0} raises IndexError,
            # unbalanced braces raise ValueError.
            value.format(tenant_id="00000000-0000-0000-0000-000000000000")
        except (IndexError, KeyError, ValueError) as exc:
            raise ValueError(
                f"VAULT_KV_TENANT_SCOPE_PREFIX must be a valid str.format "
                f"template whose only placeholder is '{{tenant_id}}'; got: "
                f"{value!r}"
            ) from exc
        return value

    @field_validator("agent_model_backend")
    @classmethod
    def _agent_model_backend_must_be_known(cls, value: str) -> str:
        """Stop the start when ``AGENT_MODEL_BACKEND`` names no known backend.

        A typo must not send agent runs to a backend the operator did not
        pick, so an unknown value fails at startup with the allowed list.
        """
        if value not in AGENT_MODEL_BACKENDS:
            allowed = ", ".join(AGENT_MODEL_BACKENDS)
            raise ValueError(f"AGENT_MODEL_BACKEND must be one of: {allowed}. Got: {value!r}")
        return value

    @field_validator("agent_grant_required")
    @classmethod
    def _agent_grant_required_must_be_known(cls, value: str) -> str:
        """Stop the start when ``AGENT_GRANT_REQUIRED`` is not off, observe or on.

        A typo must not leave agents with rights the operator meant to
        take away, so an unknown value fails at startup.
        """
        if value not in AGENT_GRANT_REQUIRED_MODES:
            allowed = ", ".join(AGENT_GRANT_REQUIRED_MODES)
            raise ValueError(f"AGENT_GRANT_REQUIRED must be one of: {allowed}. Got: {value!r}")
        return value

    @field_validator("approval_presence_touch")
    @classmethod
    def _approval_presence_touch_must_be_known(cls, value: str) -> str:
        """Stop the start when ``APPROVAL_PRESENCE_TOUCH`` is not off or observe.

        A typo must not turn the passkey touch off without a word, so an
        unknown value fails at startup.
        """
        if value not in APPROVAL_PRESENCE_TOUCH_MODES:
            allowed = ", ".join(APPROVAL_PRESENCE_TOUCH_MODES)
            raise ValueError(f"APPROVAL_PRESENCE_TOUCH must be one of: {allowed}. Got: {value!r}")
        return value

    @field_validator("approval_sign_in_level")
    @classmethod
    def _approval_sign_in_level_must_be_known(cls, value: str) -> str:
        """Stop the start when ``APPROVAL_SIGN_IN_LEVEL`` is not off, observe, auto or required.

        A typo must not turn the approval level check off, so an unknown
        value fails at startup.
        """
        if value not in APPROVAL_SIGN_IN_LEVEL_MODES:
            allowed = ", ".join(APPROVAL_SIGN_IN_LEVEL_MODES)
            raise ValueError(f"APPROVAL_SIGN_IN_LEVEL must be one of: {allowed}. Got: {value!r}")
        return value

    @field_validator("result_cache_redis_url")
    @classmethod
    def _result_cache_url_must_use_supported_scheme(cls, value: str) -> str:
        """Reject schemes redis-py would refuse, same rule as the broadcast URL."""
        if not value.startswith(_SUPPORTED_BROADCAST_URL_SCHEMES):
            supported = ", ".join(_SUPPORTED_BROADCAST_URL_SCHEMES)
            raise ValueError(
                f"RESULT_CACHE_REDIS_URL must use a redis-py-supported scheme; "
                f"supported: {supported}. Got: {value!r}",
            )
        return value

    @field_validator("broadcast_redis_url")
    @classmethod
    def _broadcast_url_must_use_supported_scheme(cls, value: str) -> str:
        """Reject schemes redis-py would refuse at runtime.

        :func:`redis.asyncio.from_url` raises :class:`ValueError` at
        URL-parse time for anything outside ``redis://`` / ``rediss://`` /
        ``unix://``. Pulling that validation up to :class:`Settings`
        construction converts a misconfigured ``BROADCAST_REDIS_URL``
        into a fail-fast startup error with an actionable message
        naming the supported schemes, rather than a deferred crash on
        the first :func:`get_broadcast_client` call.
        """
        if not value.startswith(_SUPPORTED_BROADCAST_URL_SCHEMES):
            supported = ", ".join(_SUPPORTED_BROADCAST_URL_SCHEMES)
            raise ValueError(
                f"BROADCAST_REDIS_URL must use a redis-py-supported scheme; "
                f"supported: {supported}. Got: {value!r}",
            )
        return value

    @field_validator("database_url")
    @classmethod
    def _database_url_must_be_async(cls, value: str) -> str:
        """Reject sync SQLAlchemy DSNs at construction time.

        ADR 0004 mandates that every database I/O path off the request
        hot loop is ``await``-able. A sync DSN
        (``postgresql://`` / ``sqlite:///``) would silently work for
        engine construction but would block the FastAPI event loop on
        every checkout — the failure mode is a saturated worker that
        looks healthy on ``/healthz`` but starves at ``/api/...``. Fail
        fast at startup instead, with an actionable error message that
        names the supported schemes so the operator can fix the
        ``DATABASE_URL`` env var directly without grepping the codebase.
        """
        if not value.startswith(_SUPPORTED_DATABASE_URL_SCHEMES):
            supported = ", ".join(_SUPPORTED_DATABASE_URL_SCHEMES)
            raise ValueError(
                f"DATABASE_URL must use an async driver scheme; "
                f"supported: {supported}. Got: {value!r}",
            )
        return value

    @field_validator("scheduler_agent_secret_env_pattern")
    @classmethod
    def _scheduler_secret_pattern_must_substitute_placeholders(cls, value: str) -> str:
        """Reject env-var patterns missing ``{tenant_id}`` or ``{client_id}``.

        Pulled up to :class:`Settings` construction so these otherwise-
        silent failure shapes surface at pod startup rather than at
        first scheduled fire:

        * **Pattern lacks ``{client_id}``** (typo / copy-paste error):
          ``str.format`` returns the literal pattern, every agent
          resolves to the same env-var key, all scheduled runs share
          one secret.
        * **Pattern lacks ``{tenant_id}``** (S10 #298): two principals
          with name-variants that hex-encode distinctly still stay
          per-tenant only if the tenant is in the key; without it the
          env fallback loses the per-tenant isolation the Vault path has.
        * **Pattern uses positional ``{0}`` instead of a named
          placeholder**: ``str.format(...)`` raises :class:`KeyError` on
          first fire. The precondition gate logs
          ``scheduler_credentials_unresolved`` and skips forever.
        * **Pattern has unbalanced braces**: ``str.format`` raises
          :class:`ValueError` on first fire. Same skip-forever path.

        Same fail-closed-at-startup discipline as
        :meth:`_broadcast_url_must_use_supported_scheme` and
        :meth:`_database_url_must_be_async` -- a misconfigured env var
        should fail the import chain immediately with an actionable
        message, not days later under load.
        """
        for placeholder in ("{tenant_id}", "{client_id}"):
            if placeholder not in value:
                raise ValueError(
                    f"SCHEDULER_AGENT_SECRET_ENV_PATTERN must include "
                    f"'{placeholder}' so each agent resolves to its own "
                    f"per-tenant env var; got: {value!r}"
                )
        try:
            value.format(tenant_id="TEST_TENANT_ID", client_id="TEST_CLIENT_ID")
        except (IndexError, KeyError, ValueError) as exc:
            raise ValueError(
                f"SCHEDULER_AGENT_SECRET_ENV_PATTERN must be a valid "
                f"str.format pattern; got: {value!r}"
            ) from exc
        return value

    @field_validator("scheduler_agent_vault_path_pattern")
    @classmethod
    def _scheduler_vault_path_pattern_must_substitute_placeholders(cls, value: str) -> str:
        """Reject Vault path patterns missing ``{tenant_id}`` or ``{client_id}``.

        The write (registration) and the read (scheduler / event matcher /
        checks investigator) both render this pattern via
        :func:`~meho_backplane.scheduler.vault_credentials.vault_path_for_client_id`.
        A pattern that drops either placeholder collapses two distinct
        principals onto one Vault key — the exact silent-clobber this
        filing (S10 #298) closes — so, like
        :meth:`_scheduler_secret_pattern_must_substitute_placeholders`,
        the fault surfaces at pod startup rather than at first fire.
        """
        for placeholder in ("{tenant_id}", "{client_id}"):
            if placeholder not in value:
                raise ValueError(
                    f"SCHEDULER_AGENT_VAULT_PATH_PATTERN must include "
                    f"'{placeholder}' so each agent resolves to its own "
                    f"per-tenant Vault key; got: {value!r}"
                )
        try:
            value.format(tenant_id="TEST_TENANT_ID", client_id="TEST_CLIENT_ID")
        except (IndexError, KeyError, ValueError) as exc:
            raise ValueError(
                f"SCHEDULER_AGENT_VAULT_PATH_PATTERN must be a valid "
                f"str.format pattern; got: {value!r}"
            ) from exc
        return value

    @field_validator("agent_runs_disabled_tenants")
    @classmethod
    def _agent_runs_disabled_tenants_must_be_uuid_csv(cls, value: str) -> str:
        """Reject ``AGENT_RUNS_DISABLED_TENANTS`` entries that aren't UUIDs.

        Pulled up to :class:`Settings` construction so a typo'd env var
        fails the pod start rather than silently matching nothing at
        gate-evaluation time (the kill switch is supposed to fire, and a
        deploy that thinks it's kill-switched but isn't is the worst-
        case outcome). Same fail-closed-at-startup discipline as
        :meth:`_broadcast_url_must_use_supported_scheme` and
        :meth:`_scheduler_secret_pattern_must_substitute_placeholders`:
        misconfigured env vars surface at import time with an
        actionable message that names the offending entry.

        Empty values (the documented default, "no tenants disabled")
        and blank-separator artefacts (trailing comma, double comma)
        are tolerated -- the gate parser at
        :func:`~meho_backplane.operations.budget_enforcement.evaluate_pre_run_budget`
        skips empty chunks already, and this validator mirrors that
        leniency so the validator's accept-set is exactly the
        gate's accept-set.
        """
        for chunk in (part.strip() for part in value.split(",")):
            if not chunk:
                continue
            try:
                UUID(chunk)
            except ValueError as exc:
                raise ValueError(
                    f"AGENT_RUNS_DISABLED_TENANTS entries must be UUIDs; got {chunk!r}"
                ) from exc
        return value

    @field_validator("result_complete_response_wire_max_bytes")
    @classmethod
    def _complete_response_ceiling_must_hold_the_receipt(cls, value: int) -> int:
        """Reject a ``call_operation`` wire ceiling the receipt cannot fit (#3641).

        A completed operation always delivers its receipt, so a ceiling
        below :data:`RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES` could never
        be honoured. Failing at startup keeps the ceiling a real bound
        instead of one the receipt silently bypasses.
        """
        if value < RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES:
            raise ValueError(
                "RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES must be at least "
                f"{RESULT_COMPLETE_RESPONSE_WIRE_MIN_BYTES} bytes so the receipt of a "
                f"completed operation always fits. Got: {value}"
            )
        return value

    @field_validator("mcp_connector_profiles", mode="before")
    @classmethod
    def _mcp_connector_profiles_must_parse(cls, value: object) -> dict[str, ConnectorProfile]:
        """Read ``MCP_CONNECTOR_PROFILES``; a bad value stops the start (#6099)."""
        return parse_connector_profiles(value)

    @field_validator("vault_oidc_role_by_tenant")
    @classmethod
    def _vault_oidc_role_by_tenant_must_be_uuid_role_csv(cls, value: str) -> str:
        """Reject malformed ``VAULT_OIDC_ROLE_BY_TENANT`` entries at startup.

        Same fail-closed-at-construction discipline as
        :meth:`_agent_runs_disabled_tenants_must_be_uuid_csv`: a typo'd
        env var must fail the pod start with an actionable message rather
        than silently routing a tenant to the wrong Vault role (or to the
        wide default) at login time -- a misrouted Vault login is a
        silent isolation failure, the worst-case outcome here.

        Each non-empty chunk must be ``<tenant-uuid>=<role>`` with a valid
        UUID key and a non-empty role value. Empty values (the default,
        "no per-tenant roles") and blank-separator artefacts (trailing /
        double comma) are tolerated, mirroring the runtime resolver in
        :func:`~meho_backplane.auth.vault._resolve_login_role`, so the
        validator's accept-set is exactly the resolver's accept-set.
        """
        for chunk in (part.strip() for part in value.split(",")):
            if not chunk:
                continue
            key, sep, role = chunk.partition("=")
            if not sep or not role.strip():
                raise ValueError(
                    "VAULT_OIDC_ROLE_BY_TENANT entries must be "
                    f"'<tenant-uuid>=<role>'; got {chunk!r}"
                )
            try:
                UUID(key.strip())
            except ValueError as exc:
                raise ValueError(
                    "VAULT_OIDC_ROLE_BY_TENANT keys must be tenant UUIDs; "
                    f"got {key.strip()!r} in {chunk!r}"
                ) from exc
        return value

    @field_validator("vault_oidc_role_tenants")
    @classmethod
    def _vault_oidc_role_tenants_must_be_uuid_csv(cls, value: str) -> str:
        """Stop the start when ``VAULT_OIDC_ROLE_TENANTS`` has an entry that is not a UUID."""
        chunks = [part.strip() for part in value.split(",") if part.strip()]
        if value.strip() and not chunks:
            raise ValueError(
                f"VAULT_OIDC_ROLE_TENANTS has no tenant UUID; got {value!r}. "
                "Leave it empty, or list tenant UUIDs."
            )
        for chunk in chunks:
            try:
                UUID(chunk)
            except ValueError as exc:
                raise ValueError(
                    f"VAULT_OIDC_ROLE_TENANTS entries must be tenant UUIDs; got {chunk!r}"
                ) from exc
        return value

    @field_validator("audit_wrapper_rows_retired")
    @classmethod
    def _wrapper_cutover_needs_request_usage(cls, value: bool, info: ValidationInfo) -> bool:
        """Refuse to start when the wrapper rows are retired without usage events (#3757).

        After the cutover, routine REST and MCP activity is recorded only
        as request usage events. Those are written only when
        ``REQUEST_USAGE_RETENTION_DAYS`` is set. Retiring the rows without
        it would make that activity leave no trace, so this fails closed.
        """
        if value and info.data.get("request_usage_retention_days") is None:
            raise ValueError(
                "AUDIT_WRAPPER_ROWS_RETIRED=true needs REQUEST_USAGE_RETENTION_DAYS. "
                "Without request usage events, routine REST and MCP activity would "
                "leave no record. Set REQUEST_USAGE_RETENTION_DAYS, or set "
                "AUDIT_WRAPPER_ROWS_RETIRED=false."
            )
        return value


# Flat env-var -> Settings constructor, one kwarg per field: the length is
# the field count, not branching complexity (McCabe is trivial). Extracting
# "helpers" would scatter the env-var contract this function deliberately
# keeps obvious in one place (see the docstring). #901 added one test-only
# kwarg, tipping it 2 lines over the 100-line guidance.
# code-quality-allow: flat one-kwarg-per-field Settings constructor (above).
@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide :class:`Settings` singleton.

    Reads env vars on first call; subsequent calls return the cached
    instance. Tests that need to swap config call
    ``get_settings.cache_clear()`` after mutating ``os.environ``.

    The function deliberately does **not** use ``pydantic-settings`` —
    the backplane has only four knobs in v0.1 and the explicit
    ``os.environ.get`` mapping below makes the env-var contract obvious
    in code review. When the surface grows, switching to
    ``BaseSettings`` is a one-commit refactor.
    """
    vault_namespace_env = os.environ.get("VAULT_NAMESPACE")
    broadcast_redis_url = os.environ.get("BROADCAST_REDIS_URL", "redis://localhost:6379")
    # ``or None`` collapses an empty-string env to no-auth, so an
    # accidentally-blank BROADCAST_REDIS_PASSWORD does not send a
    # zero-length password on the AUTH command.
    broadcast_redis_password = os.environ.get("BROADCAST_REDIS_PASSWORD") or None
    # An unset RESULT_CACHE_REDIS_URL falls back to the broadcast store (URL
    # and password), so the reader-first result cache is a no-op until the
    # dedicated pod ships.
    result_cache_redis_url = os.environ.get("RESULT_CACHE_REDIS_URL") or None
    if result_cache_redis_url is None:
        result_cache_redis_url = broadcast_redis_url
        result_cache_redis_password = broadcast_redis_password
    else:
        result_cache_redis_password = os.environ.get("RESULT_CACHE_REDIS_PASSWORD") or None
    # An unset or blank REQUEST_USAGE_RETENTION_DAYS keeps request usage
    # collection off (#3734).
    request_usage_retention_raw = os.environ.get("REQUEST_USAGE_RETENTION_DAYS", "").strip()
    request_usage_retention_days = (
        int(request_usage_retention_raw) if request_usage_retention_raw else None
    )
    return Settings(
        keycloak_issuer_url=os.environ["KEYCLOAK_ISSUER_URL"],  # type: ignore[arg-type]
        keycloak_audience=os.environ["KEYCLOAK_AUDIENCE"],
        keycloak_cli_client_id=os.environ.get("KEYCLOAK_CLI_CLIENT_ID", ""),
        keycloak_cli_approve_client_id=os.environ.get(
            "KEYCLOAK_CLI_APPROVE_CLIENT_ID", "meho-cli-approve"
        ),
        keycloak_discovery_url=os.environ.get("KEYCLOAK_DISCOVERY_URL") or None,  # type: ignore[arg-type]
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
        test_stub_descriptor_embedding=parse_bool_env(
            os.environ.get("MEHO_TEST_STUB_DESCRIPTOR_EMBEDDING"),
        ),
        test_amortize_typed_op_registrars=parse_bool_env(
            os.environ.get("MEHO_TEST_AMORTIZE_TYPED_OP_REGISTRARS"),
        ),
        test_fail_start_after_registration=parse_bool_env(
            os.environ.get("MEHO_TEST_FAIL_START_AFTER_REGISTRATION"),
        ),
        backplane_url=os.environ.get("BACKPLANE_URL", ""),
        console_ca_file=os.environ.get("CONSOLE_CA_FILE", "").strip(),
        mcp_resource_uri=os.environ.get("MCP_RESOURCE_URI", ""),
        # Optional: a GSM-backend (Vault-free) install sets no VAULT_ADDR,
        # and the configmap renders it blank for a `gsm` deploy — both
        # coerce to None here so construction stays clean; the first
        # actual Vault use raises VaultNotConfiguredError instead.
        vault_addr=os.environ.get("VAULT_ADDR") or None,  # type: ignore[arg-type]
        vault_oidc_role=os.environ.get("VAULT_OIDC_ROLE", "meho-mcp"),
        # #3852 -- empty/blank keeps the single-role behaviour byte-for-byte
        # (the resolver falls back to ``vault_oidc_role`` for every tenant).
        vault_oidc_role_by_tenant=os.environ.get("VAULT_OIDC_ROLE_BY_TENANT", "").strip(),
        vault_oidc_role_tenants=os.environ.get("VAULT_OIDC_ROLE_TENANTS", "").strip(),
        vault_oidc_mount_path=os.environ.get("VAULT_OIDC_MOUNT_PATH", "jwt"),
        # ``VAULT_NAMESPACE`` distinguishes "unset" (OSS deployment, no
        # header) from empty-string (operator misconfiguration); the
        # latter is preserved so pydantic's ``min_length`` would reject
        # it — but we deliberately allow None|str without min_length
        # because OSS expects None. Empty-string is treated as None
        # here to match Vault's own CLI which silently drops empty
        # ``-namespace`` values.
        vault_namespace=vault_namespace_env if vault_namespace_env else None,
        vault_timeout_seconds=float(
            os.environ.get("VAULT_TIMEOUT_SECONDS", "10.0"),
        ),
        vault_scheduler_token=os.environ.get("VAULT_SCHEDULER_TOKEN", "").strip(),
        vault_scheduler_token_file=os.environ.get("VAULT_SCHEDULER_TOKEN_FILE", "").strip(),
        # Empty / whitespace-only ``CREDENTIAL_BACKEND`` falls back to the
        # ``vault`` default so a blank chart value never yields an unknown
        # ("") backend kind (``min_length=1`` on the field would reject it).
        credential_backend=(os.environ.get("CREDENTIAL_BACKEND", "").strip() or "vault"),
        # Optional impersonation SA for the GSM credential backend (#2230).
        # Empty/whitespace-only ⇒ direct-ADC read (no impersonation).
        gsm_impersonate_sa=os.environ.get("GSM_IMPERSONATE_SA", "").strip(),
        # GCP project the GSM backend + health federation probe read under
        # (#2231). Empty is correct for Vault installs; a gsm-backend install
        # sets it via ``config.gsmProject``. Whitespace is stripped so a
        # blank chart value round-trips as empty.
        gsm_project=os.environ.get("GSM_PROJECT", "").strip(),
        # GSM Workload Identity Federation (#2232). All optional; an empty
        # ``GSM_WIF_AUDIENCE`` (the default) leaves the Phase-1 SA-direct path
        # in force. ``GSM_WIF_SUBJECT_TOKEN_TYPE`` falls back to the OIDC-JWT
        # type so a blank chart value never yields an empty (``min_length=1``
        # rejected) token type.
        gsm_wif_audience=os.environ.get("GSM_WIF_AUDIENCE", "").strip(),
        gsm_wif_pool_id=os.environ.get("GSM_WIF_POOL_ID", "").strip(),
        gsm_wif_provider_id=os.environ.get("GSM_WIF_PROVIDER_ID", "").strip(),
        gsm_wif_service_account=os.environ.get("GSM_WIF_SERVICE_ACCOUNT", "").strip(),
        gsm_wif_subject_token_type=(
            os.environ.get("GSM_WIF_SUBJECT_TOKEN_TYPE", "").strip()
            or "urn:ietf:params:oauth:token-type:jwt"
        ),
        gsm_param_allowed_projects=os.environ.get("GSM_PARAM_ALLOWED_PROJECTS", "").strip(),
        kb_shared_tenant_ids=os.environ.get("KB_SHARED_TENANT_IDS", "").strip(),
        kb_similar_min_score=float(os.environ.get("KB_SIMILAR_MIN_SCORE", "0.85")),
        kb_similar_check=parse_bool_env(os.environ.get("KB_SIMILAR_CHECK")),
        kb_search_word_hint=parse_bool_env(os.environ.get("KB_SEARCH_WORD_HINT")),
        embedding_model_health_check=parse_bool_env(os.environ.get("EMBEDDING_MODEL_HEALTH_CHECK")),
        database_url=os.environ["DATABASE_URL"],
        database_pool_size=int(os.environ.get("DATABASE_POOL_SIZE", "10")),
        database_pool_timeout=float(
            os.environ.get("DATABASE_POOL_TIMEOUT", "30.0"),
        ),
        retrieval_embedding_model=os.environ.get(
            "RETRIEVAL_EMBEDDING_MODEL",
            DEFAULT_EMBEDDING_MODEL,
        ),
        retrieval_model_cache_dir=os.environ.get(
            "RETRIEVAL_MODEL_CACHE_DIR",
            BAKED_MODEL_CACHE_DIR,
        ),
        retrieval_ivfflat_probes=int(os.environ.get("RETRIEVAL_IVFFLAT_PROBES", "0")),
        kb_ingest_root=os.environ.get(
            "KB_INGEST_ROOT",
            "/opt/meho/kb-ingest",
        ).strip(),
        broadcast_redis_url=broadcast_redis_url,
        broadcast_redis_password=broadcast_redis_password,
        broadcast_retention_hours=int(
            os.environ.get("BROADCAST_RETENTION_HOURS", "24"),
        ),
        broadcast_announce_rate_per_minute=int(
            os.environ.get("BROADCAST_ANNOUNCE_RATE_PER_MINUTE", "10"),
        ),
        events_ingest_rate_per_minute=int(
            os.environ.get("EVENTS_INGEST_RATE_PER_MINUTE", "60"),
        ),
        runner_enroll_rate_per_minute=int(
            os.environ.get("RUNNER_ENROLL_RATE_PER_MINUTE", "60"),
        ),
        dispatch_rate_limit_per_minute=int(
            os.environ.get("DISPATCH_RATE_LIMIT_PER_MINUTE", "0"),
        ),
        dispatch_rate_limit_per_minute_overrides=os.environ.get(
            "DISPATCH_RATE_LIMIT_PER_MINUTE_OVERRIDES",
            "",
        ).strip(),
        dispatch_max_concurrent_ops=int(
            os.environ.get("DISPATCH_MAX_CONCURRENT_OPS", "0"),
        ),
        dispatch_max_concurrent_ops_overrides=os.environ.get(
            "DISPATCH_MAX_CONCURRENT_OPS_OVERRIDES",
            "",
        ).strip(),
        dispatch_concurrency_slot_ttl_seconds=int(
            os.environ.get("DISPATCH_CONCURRENCY_SLOT_TTL_SECONDS", "3600"),
        ),
        mcp_session_start_limit_per_minute=int(
            os.environ.get("MCP_SESSION_START_LIMIT_PER_MINUTE", "0"),
        ),
        mcp_session_start_limit_per_minute_overrides=os.environ.get(
            "MCP_SESSION_START_LIMIT_PER_MINUTE_OVERRIDES",
            "",
        ).strip(),
        http_max_request_body_bytes=int(
            os.environ.get("HTTP_MAX_REQUEST_BODY_BYTES", str(32 * 1024 * 1024)),
        ),
        dispatch_activity_advisory_window_minutes=int(
            os.environ.get("DISPATCH_ACTIVITY_ADVISORY_WINDOW_MINUTES", "30"),
        ),
        checks_alert_advisory_window_minutes=int(
            os.environ.get("CHECKS_ALERT_ADVISORY_WINDOW_MINUTES", "30"),
        ),
        reflex_advisory_window_minutes=int(
            os.environ.get("REFLEX_ADVISORY_WINDOW_MINUTES", "30"),
        ),
        checks_notify_suppression_window_minutes=int(
            os.environ.get("CHECKS_NOTIFY_SUPPRESSION_WINDOW_MINUTES", "30"),
        ),
        broadcast_announcement_retention_days=int(
            os.environ.get("BROADCAST_ANNOUNCEMENT_RETENTION_DAYS", "90"),
        ),
        broadcast_announcement_prune_interval_seconds=int(
            os.environ.get("BROADCAST_ANNOUNCEMENT_PRUNE_INTERVAL_SECONDS", "604800"),
        ),
        broadcast_announcement_prune_enabled=parse_bool_env(
            os.environ.get("BROADCAST_ANNOUNCEMENT_PRUNE_ENABLED", "true"),
        ),
        feed_stream_max_seconds=int(os.environ.get("FEED_STREAM_MAX_SECONDS", "3600")),
        checks_evidence_retention_days=int(
            os.environ.get("CHECKS_EVIDENCE_RETENTION_DAYS", "7"),
        ),
        checks_evidence_prune_interval_seconds=int(
            os.environ.get("CHECKS_EVIDENCE_PRUNE_INTERVAL_SECONDS", "604800"),
        ),
        checks_evidence_prune_enabled=parse_bool_env(
            os.environ.get("CHECKS_EVIDENCE_PRUNE_ENABLED", "true"),
        ),
        request_usage_retention_days=request_usage_retention_days,
        audit_wrapper_rows_retired=parse_bool_env(
            os.environ.get("AUDIT_WRAPPER_ROWS_RETIRED", "false"),
        ),
        operation_search_store_query_text=parse_bool_env(
            os.environ.get("OPERATION_SEARCH_STORE_QUERY_TEXT", "false"),
        ),
        audit_client_identity=parse_bool_env(
            os.environ.get("AUDIT_CLIENT_IDENTITY", "false"),
        ),
        audit_secret_read_as=parse_bool_env(
            os.environ.get("AUDIT_SECRET_READ_AS", "false"),
        ),
        mcp_client_per_tool_kind=parse_bool_env(
            os.environ.get("MCP_CLIENT_PER_TOOL_KIND", "false"),
        ),
        result_handle_max_spill_rows=int(
            os.environ.get("RESULT_HANDLE_MAX_SPILL_ROWS", "10000"),
        ),
        result_cache_redis_url=result_cache_redis_url,
        result_cache_redis_password=result_cache_redis_password,
        result_cache_writer_enabled=parse_bool_env(
            os.environ.get("RESULT_CACHE_WRITER_ENABLED", "false"),
        ),
        result_handle_max_record_bytes=int(
            os.environ.get("RESULT_HANDLE_MAX_RECORD_BYTES", "16777216"),
        ),
        result_reduction_max_decoded_bytes=int(
            os.environ.get("RESULT_REDUCTION_MAX_DECODED_BYTES", "67108864"),
        ),
        result_reduction_max_depth=int(
            os.environ.get("RESULT_REDUCTION_MAX_DEPTH", "64"),
        ),
        result_reduction_max_nodes=int(
            os.environ.get("RESULT_REDUCTION_MAX_NODES", "2000000"),
        ),
        result_query_max_output_rows=int(
            os.environ.get("RESULT_QUERY_MAX_OUTPUT_ROWS", "500"),
        ),
        result_query_max_output_bytes=int(
            os.environ.get("RESULT_QUERY_MAX_OUTPUT_BYTES", "262144"),
        ),
        result_complete_response_wire_max_bytes=int(
            os.environ.get("RESULT_COMPLETE_RESPONSE_WIRE_MAX_BYTES", "262144"),
        ),
        result_query_response_wire_max_bytes=int(
            os.environ.get("RESULT_QUERY_RESPONSE_WIRE_MAX_BYTES", "2097152"),
        ),
        result_query_timeout_seconds=int(
            os.environ.get("RESULT_QUERY_TIMEOUT_SECONDS", "10"),
        ),
        result_query_executor_workers=int(
            os.environ.get("RESULT_QUERY_EXECUTOR_WORKERS", "4"),
        ),
        result_query_tenant_concurrency=int(
            os.environ.get("RESULT_QUERY_TENANT_CONCURRENCY", "4"),
        ),
        result_query_rate_per_minute=int(
            os.environ.get("RESULT_QUERY_RATE_PER_MINUTE", "0"),
        ),
        jsonflux_sample_byte_budget=int(
            os.environ.get("JSONFLUX_SAMPLE_BYTE_BUDGET", "4096"),
        ),
        jsonflux_answer_ready=parse_bool_env(
            os.environ.get("JSONFLUX_ANSWER_READY", "false"),
        ),
        result_query_small_form=parse_bool_env(
            os.environ.get("RESULT_QUERY_SMALL_FORM", "false"),
        ),
        composite_max_depth=int(
            os.environ.get("COMPOSITE_MAX_DEPTH", "8"),
        ),
        agent_invoke_max_depth=int(
            os.environ.get("AGENT_INVOKE_MAX_DEPTH", "4"),
        ),
        topology_refresh_interval_seconds=int(
            os.environ.get("TOPOLOGY_REFRESH_INTERVAL_SECONDS", "3600"),
        ),
        memory_user_default_ttl_days=int(
            os.environ.get("MEMORY_USER_DEFAULT_TTL_DAYS", "7"),
        ),
        memory_expiry_tick_interval_seconds=int(
            os.environ.get("MEMORY_EXPIRY_TICK_INTERVAL_SECONDS", "86400"),
        ),
        memory_expiry_enabled=parse_bool_env(
            os.environ.get("MEMORY_EXPIRY_ENABLED", "true"),
        ),
        knowledge_upkeep_interval_seconds=int(
            os.environ.get("KNOWLEDGE_UPKEEP_INTERVAL_SECONDS", "604800"),
        ),
        knowledge_upkeep_enabled=parse_bool_env(
            os.environ.get("KNOWLEDGE_UPKEEP_ENABLED", "false"),
        ),
        grant_expiry_tick_interval_seconds=int(
            os.environ.get("GRANT_EXPIRY_TICK_INTERVAL_SECONDS", "300"),
        ),
        grant_expiry_enabled=parse_bool_env(
            os.environ.get("GRANT_EXPIRY_ENABLED", "true"),
        ),
        # Test mode is off unless YOLO_MODE is set; the boot step in
        # ``meho_backplane.yolo_mode`` refuses an empty robot login.
        yolo_mode=parse_bool_env(os.environ.get("YOLO_MODE", "false")),
        yolo_mode_robot_sub=os.environ.get("YOLO_MODE_ROBOT_SUB", "").strip(),
        # #5515 -- the approval window, and the limit for an action that
        # needs a fresh sign-in each time.
        fresh_sign_in_max_age_seconds=int(
            os.environ.get("FRESH_SIGN_IN_MAX_AGE_SECONDS", "900"),
        ),
        per_action_sign_in_max_age_seconds=int(
            os.environ.get("PER_ACTION_SIGN_IN_MAX_AGE_SECONDS", "300"),
        ),
        # #6214 -- how long a started passkey touch stays valid.
        approval_presence_touch_valid_seconds=int(
            os.environ.get("APPROVAL_PRESENCE_TOUCH_VALID_SECONDS", "120"),
        ),
        # #6215 -- the passkey touch of a console approve: off | observe.
        approval_presence_touch=os.environ.get("APPROVAL_PRESENCE_TOUCH", "").strip().lower()
        or "off",
        # #3979 -- which acr values mean a one-time code step.
        approval_one_time_code_acr_values=tuple(
            chunk.strip()
            for chunk in os.environ.get("APPROVAL_ONE_TIME_CODE_ACR_VALUES", "").split(",")
            if chunk.strip()
        ),
        # #6281 -- does an approve need the approval level in acr?
        approval_sign_in_level=os.environ.get("APPROVAL_SIGN_IN_LEVEL", "").strip().lower()
        or "auto",
        # #2322 — approval-TTL default + sweeper knobs.
        approval_default_ttl_seconds=int(
            os.environ.get("APPROVAL_DEFAULT_TTL_SECONDS", str(14 * 24 * 3600)),
        ),
        approval_expiry_enabled=parse_bool_env(
            os.environ.get("APPROVAL_EXPIRY_ENABLED", "true"),
        ),
        approval_expiry_tick_interval_seconds=int(
            os.environ.get("APPROVAL_EXPIRY_TICK_INTERVAL_SECONDS", "300"),
        ),
        # #5026 -- when a started run with no result counts as outcome unknown.
        approval_outcome_unknown_after_minutes=int(
            os.environ.get("APPROVAL_OUTCOME_UNKNOWN_AFTER_MINUTES", "15"),
        ),
        agent_run_reaper_enabled=parse_bool_env(
            os.environ.get("AGENT_RUN_REAPER_ENABLED", "true"),
        ),
        agent_run_reaper_tick_interval_seconds=int(
            os.environ.get("AGENT_RUN_REAPER_TICK_INTERVAL_SECONDS", "30"),
        ),
        agent_run_reaper_max_per_tick=int(
            os.environ.get("AGENT_RUN_REAPER_MAX_PER_TICK", "50"),
        ),
        agent_run_lease_ttl_seconds=int(
            os.environ.get("AGENT_RUN_LEASE_TTL_SECONDS", "60"),
        ),
        # Async governed dispatch (#3079) -- operation-run reaper knobs.
        operation_run_reaper_enabled=parse_bool_env(
            os.environ.get("OPERATION_RUN_REAPER_ENABLED", "true"),
        ),
        operation_run_reaper_tick_interval_seconds=int(
            os.environ.get("OPERATION_RUN_REAPER_TICK_INTERVAL_SECONDS", "30"),
        ),
        operation_run_reaper_max_per_tick=int(
            os.environ.get("OPERATION_RUN_REAPER_MAX_PER_TICK", "50"),
        ),
        operation_run_lease_ttl_seconds=int(
            os.environ.get("OPERATION_RUN_LEASE_TTL_SECONDS", "60"),
        ),
        shutdown_drain_seconds=int(os.environ.get("SHUTDOWN_DRAIN_SECONDS", "60")),
        # Dispatch flight recorder (#3212, F1/F4/F6).
        flight_recorder_enabled=parse_bool_env(
            os.environ.get("FLIGHT_RECORDER_ENABLED", "true"),
        ),
        flight_recorder_retention_days_default=int(
            os.environ.get("FLIGHT_RECORDER_RETENTION_DAYS_DEFAULT", "7"),
        ),
        flight_recorder_reaper_enabled=parse_bool_env(
            os.environ.get("FLIGHT_RECORDER_REAPER_ENABLED", "true"),
        ),
        flight_recorder_reaper_tick_interval_seconds=int(
            os.environ.get("FLIGHT_RECORDER_REAPER_TICK_INTERVAL_SECONDS", "3600"),
        ),
        flight_recorder_reaper_max_per_tick=int(
            os.environ.get("FLIGHT_RECORDER_REAPER_MAX_PER_TICK", "500"),
        ),
        gateway_deadman_enabled=parse_bool_env(
            os.environ.get("GATEWAY_DEADMAN_ENABLED", "true"),
        ),
        gateway_deadman_tick_interval_seconds=int(
            os.environ.get("GATEWAY_DEADMAN_TICK_INTERVAL_SECONDS", "30"),
        ),
        gateway_runner_stale_after_multiplier=int(
            os.environ.get("GATEWAY_RUNNER_STALE_AFTER_MULTIPLIER", "3"),
        ),
        gateway_unreported_mint_enabled=parse_bool_env(
            os.environ.get("GATEWAY_UNREPORTED_MINT_ENABLED", "true"),
        ),
        gateway_unreported_mint_tick_interval_seconds=int(
            os.environ.get("GATEWAY_UNREPORTED_MINT_TICK_INTERVAL_SECONDS", "60"),
        ),
        satellite_write_signing_key=os.environ.get("SATELLITE_WRITE_SIGNING_KEY", "").strip(),
        satellite_write_verify_key=os.environ.get("SATELLITE_WRITE_VERIFY_KEY", "").strip(),
        satellite_write_allowlist=os.environ.get("SATELLITE_WRITE_ALLOWLIST", "").strip(),
        ui_keycloak_client_id=os.environ.get("UI_KEYCLOAK_CLIENT_ID", "").strip(),
        ui_keycloak_approve_client_id=os.environ.get(
            "UI_KEYCLOAK_APPROVE_CLIENT_ID", "meho-web-approve"
        ).strip(),
        ui_keycloak_client_secret=SecretStr(
            os.environ.get("UI_KEYCLOAK_CLIENT_SECRET", "").strip()
        ),
        ui_session_encryption_key=SecretStr(
            os.environ.get("UI_SESSION_ENCRYPTION_KEY", "").strip()
        ),
        approval_handoff_encryption_key=os.environ.get(
            "APPROVAL_HANDOFF_ENCRYPTION_KEY", ""
        ).strip(),
        params_hash_key=os.environ.get("PARAMS_HASH_KEY", "").strip(),
        web_push_enabled=parse_bool_env(os.environ.get("WEB_PUSH_ENABLED", "false")),
        web_push_vapid_private_key=os.environ.get("WEB_PUSH_VAPID_PRIVATE_KEY", "").strip(),
        spaces_enabled=parse_bool_env(os.environ.get("SPACES_ENABLED", "false")),
        ui_session_sliding_extension_seconds=int(
            os.environ.get("UI_SESSION_SLIDING_EXTENSION_SECONDS", "3600"),
        ),
        ui_session_absolute_lifetime_seconds=int(
            os.environ.get("UI_SESSION_ABSOLUTE_LIFETIME_SECONDS", "36000"),
        ),
        ui_session_read_revalidation_seconds=int(
            os.environ.get("UI_SESSION_READ_REVALIDATION_SECONDS", "300"),
        ),
        topology_history_retention_days=int(
            os.environ.get("TOPOLOGY_HISTORY_RETENTION_DAYS", "90"),
        ),
        topology_history_prune_interval_seconds=int(
            os.environ.get("TOPOLOGY_HISTORY_PRUNE_INTERVAL_SECONDS", "604800"),
        ),
        topology_history_prune_enabled=parse_bool_env(
            os.environ.get("TOPOLOGY_HISTORY_PRUNE_ENABLED", "true"),
        ),
        raw_payload_retention_days=int(
            os.environ.get("RAW_PAYLOAD_RETENTION_DAYS", "90"),
        ),
        raw_payload_prune_interval_seconds=int(
            os.environ.get("RAW_PAYLOAD_PRUNE_INTERVAL_SECONDS", "604800"),
        ),
        raw_payload_prune_enabled=parse_bool_env(
            os.environ.get("RAW_PAYLOAD_PRUNE_ENABLED", "true"),
        ),
        operation_result_retention_days=int(
            os.environ.get("OPERATION_RESULT_RETENTION_DAYS", "30"),
        ),
        anthropic_api_key=os.environ.get("ANTHROPIC_API_KEY", "").strip(),
        agent_default_model=os.environ.get(
            "AGENT_DEFAULT_MODEL",
            "anthropic:claude-sonnet-5-5",
        ),
        agent_max_output_tokens=int(
            os.environ.get("AGENT_MAX_OUTPUT_TOKENS", "4096"),
        ),
        agent_model_backend=os.environ.get("AGENT_MODEL_BACKEND", "anthropic").strip().lower(),
        bedrock_region=os.environ.get("BEDROCK_REGION", "").strip(),
        bedrock_default_model=os.environ.get(
            "BEDROCK_DEFAULT_MODEL",
            "us.anthropic.claude-sonnet-4-5-v1:0",
        ),
        agent_sync_timeout_seconds=float(
            os.environ.get("AGENT_SYNC_TIMEOUT_SECONDS", "30.0"),
        ),
        agent_approval_wait_timeout_seconds=float(
            os.environ.get("AGENT_APPROVAL_WAIT_TIMEOUT_SECONDS", "1800.0"),
        ),
        agent_operation_tools_from_mcp=parse_bool_env(
            os.environ.get("AGENT_OPERATION_TOOLS_FROM_MCP", "false"),
        ),
        openai_api_key=os.environ.get("OPENAI_API_KEY", "").strip(),
        openai_base_url=os.environ.get("OPENAI_BASE_URL", "").strip(),
        openai_default_model=os.environ.get(
            "OPENAI_DEFAULT_MODEL",
            "openai:gpt-4o-mini",
        ),
        agent_budget_degrade_threshold=float(
            os.environ.get("AGENT_BUDGET_DEGRADE_THRESHOLD", "0.8"),
        ),
        agent_runs_disabled_global=parse_bool_env(
            os.environ.get("AGENT_RUNS_DISABLED_GLOBAL"),
        ),
        agent_runs_disabled_tenants=os.environ.get(
            "AGENT_RUNS_DISABLED_TENANTS",
            "",
        ),
        agent_grant_required=os.environ.get("AGENT_GRANT_REQUIRED", "").strip().lower() or "off",
        vcf_paif_base_url=os.environ.get("VCF_PAIF_BASE_URL", "").strip(),
        vcf_paif_model=os.environ.get(
            "VCF_PAIF_MODEL",
            "openai:meta-llama/Llama-3.1-8B-Instruct",
        ),
        vcf_paif_oidc_token_url=os.environ.get("VCF_PAIF_OIDC_TOKEN_URL", "").strip(),
        vcf_paif_oidc_client_id=os.environ.get("VCF_PAIF_OIDC_CLIENT_ID", "").strip(),
        vcf_paif_oidc_client_secret=os.environ.get("VCF_PAIF_OIDC_CLIENT_SECRET", "").strip(),
        vcf_paif_oidc_scope=os.environ.get("VCF_PAIF_OIDC_SCOPE", "").strip(),
        scheduler_tick_interval_seconds=int(
            os.environ.get("SCHEDULER_TICK_INTERVAL_SECONDS", "30"),
        ),
        scheduler_enabled=parse_bool_env(
            os.environ.get("SCHEDULER_ENABLED", "true"),
        ),
        sensor_runner_tick_interval_seconds=int(
            os.environ.get("SENSOR_RUNNER_TICK_INTERVAL_SECONDS", "10"),
        ),
        sensor_auth_failure_park_threshold=int(
            os.environ.get("SENSOR_AUTH_FAILURE_PARK_THRESHOLD", "3"),
        ),
        sensor_runner_enabled=parse_bool_env(
            os.environ.get("SENSOR_RUNNER_ENABLED", "true"),
        ),
        sensor_runner_stall_after_ticks=int(
            os.environ.get("SENSOR_RUNNER_STALL_AFTER_TICKS", "6"),
        ),
        check_runner_client_id=os.environ.get("CHECK_RUNNER_CLIENT_ID", "").strip(),
        check_runner_client_secret=os.environ.get("CHECK_RUNNER_CLIENT_SECRET", "").strip(),
        # #2757 -- unset/blank normalises to None so the role selection in
        # ``vault_client_for_operator`` falls back to ``vault_oidc_role``,
        # preserving today's single-role behaviour byte-for-byte.
        vault_check_runner_role=(os.environ.get("VAULT_CHECK_RUNNER_ROLE", "").strip() or None),
        checks_investigator_agent=os.environ.get(
            "CHECKS_INVESTIGATOR_AGENT",
            "checks-investigator",
        ),
        checks_investigation_poll_timeout_seconds=int(
            os.environ.get("CHECKS_INVESTIGATION_POLL_TIMEOUT_SECONDS", "600"),
        ),
        checks_agent_events=parse_bool_env(os.environ.get("CHECKS_AGENT_EVENTS", "false")),
        checks_failed_call_details=parse_bool_env(os.environ.get("CHECKS_FAILED_CALL_DETAILS")),
        runner_checks_enabled=parse_bool_env(os.environ.get("RUNNER_CHECKS_ENABLED", "false")),
        runner_check_results_retention_days=int(
            os.environ.get("RUNNER_CHECK_RESULTS_RETENTION_DAYS", "7"),
        ),
        mail_smtp_host=os.environ.get("MAIL_SMTP_HOST", "").strip(),
        mail_smtp_port=int(os.environ.get("MAIL_SMTP_PORT", "587")),
        mail_smtp_starttls=parse_bool_env(
            os.environ.get("MAIL_SMTP_STARTTLS", "true"),
        ),
        mail_smtp_ca_bundle=os.environ.get("MAIL_SMTP_CA_BUNDLE", "").strip(),
        mail_smtp_username=os.environ.get("MAIL_SMTP_USERNAME", "").strip(),
        mail_smtp_password=os.environ.get("MAIL_SMTP_PASSWORD", "").strip(),
        mail_from=os.environ.get("MAIL_FROM", "").strip(),
        mail_recipient_allowlist=os.environ.get("MAIL_RECIPIENT_ALLOWLIST", ""),
        metrics_auth_token=os.environ.get("METRICS_AUTH_TOKEN", "").strip(),
        scheduler_agent_secret_env_pattern=os.environ.get(
            "SCHEDULER_AGENT_SECRET_ENV_PATTERN",
            "MEHO_AGENT_SECRET_{tenant_id}_{client_id}",
        ),
        scheduler_agent_vault_path_pattern=os.environ.get(
            "SCHEDULER_AGENT_VAULT_PATH_PATTERN",
            "secret/data/agents/{tenant_id}_{client_id}/credentials",
        ),
        event_drain_tick_interval_seconds=int(
            os.environ.get("EVENT_DRAIN_TICK_INTERVAL_SECONDS", "10"),
        ),
        event_drain_enabled=parse_bool_env(
            os.environ.get("EVENT_DRAIN_ENABLED", "true"),
        ),
        operation_contract_guidance=parse_bool_env(
            os.environ.get("OPERATION_CONTRACT_GUIDANCE", "false"),
        ),
        mcp_require_session_id=parse_bool_env(
            os.environ.get("MCP_REQUIRE_SESSION_ID"),
        ),
        mcp_topology_off_default_list=parse_bool_env(
            os.environ.get("MCP_TOPOLOGY_OFF_DEFAULT_LIST"),
        ),
        agent_topology_off_with_connector_list=parse_bool_env(
            os.environ.get("AGENT_TOPOLOGY_OFF_WITH_CONNECTOR_LIST"),
        ),
        topology_estate_graph=parse_bool_env(
            os.environ.get("TOPOLOGY_ESTATE_GRAPH"),
        ),
        team_knowledge_recall=parse_bool_env(
            os.environ.get("TEAM_KNOWLEDGE_RECALL"),
        ),
        kb_wiki_filtered_search=parse_bool_env(
            os.environ.get("KB_WIKI_FILTERED_SEARCH"),
        ),
        kb_wiki_interleave=parse_bool_env(
            os.environ.get("KB_WIKI_INTERLEAVE"),
        ),
        mcp_short_tool_texts=parse_bool_env(
            os.environ.get("MCP_SHORT_TOOL_TEXTS"),
        ),
        mcp_call_flow_guide=parse_bool_env(
            os.environ.get("MCP_CALL_FLOW_GUIDE"),
        ),
        mcp_profile_connector_lists=parse_bool_env(
            os.environ.get("MCP_PROFILE_CONNECTOR_LISTS"),
        ),
        mcp_connector_profiles=parse_connector_profiles(
            os.environ.get("MCP_CONNECTOR_PROFILES", ""),
        ),
        mcp_own_request_status=parse_bool_env(
            os.environ.get("MCP_OWN_REQUEST_STATUS"),
        ),
        mcp_run_approved_request=parse_bool_env(
            os.environ.get("MCP_RUN_APPROVED_REQUEST"),
        ),
        mcp_approval_exit_code=parse_bool_env(
            os.environ.get("MCP_APPROVAL_EXIT_CODE"),
        ),
        approval_same_call_reuse=parse_bool_env(
            os.environ.get("APPROVAL_SAME_CALL_REUSE"),
        ),
        approval_retry_own_audit_row=parse_bool_env(
            os.environ.get("APPROVAL_RETRY_OWN_AUDIT_ROW"),
        ),
        redirect_on_change_result=parse_bool_env(
            os.environ.get("REDIRECT_ON_CHANGE_RESULT"),
        ),
        audit_session_links=parse_bool_env(
            os.environ.get("AUDIT_SESSION_LINKS"),
        ),
        corpus_url=os.environ.get("CORPUS_URL", "").strip(),
        corpus_audience=os.environ.get("CORPUS_AUDIENCE", "").strip(),
        corpus_service_token=os.environ.get("CORPUS_SERVICE_TOKEN", "").strip(),
        corpus_allowed_hosts=os.environ.get("CORPUS_ALLOWED_HOSTS", "").strip(),
        corpus_timeout_seconds=float(
            os.environ.get("CORPUS_TIMEOUT_SECONDS", "10.0"),
        ),
        corpus_answer_timeout_seconds=float(
            os.environ.get("CORPUS_ANSWER_TIMEOUT_SECONDS", "60.0"),
        ),
        corpus_require_filters=parse_bool_env(
            os.environ.get("CORPUS_REQUIRE_FILTERS", "true"),
        ),
        docs_debug_log_query_text=parse_bool_env(
            os.environ.get("DOCS_DEBUG_LOG_QUERY_TEXT"),
        ),
        agent_reads_custom_description=parse_bool_env(
            os.environ.get("AGENT_READS_CUSTOM_DESCRIPTION"),
        ),
        search_plain_sentences=parse_bool_env(
            os.environ.get("SEARCH_PLAIN_SENTENCES"),
        ),
        kb_search_plain_sentences=parse_bool_env(
            os.environ.get("KB_SEARCH_PLAIN_SENTENCES"),
        ),
        search_clear_lead=parse_bool_env(
            os.environ.get("SEARCH_CLEAR_LEAD"),
        ),
        targets_probe_reason=parse_bool_env(
            os.environ.get("TARGETS_PROBE_REASON"),
        ),
        search_typed_first=parse_bool_env(
            os.environ.get("SEARCH_TYPED_FIRST"),
        ),
        group_listing_operations=parse_bool_env(
            os.environ.get("GROUP_LISTING_OPERATIONS"),
        ),
        k8s_node_list_resources=parse_bool_env(
            os.environ.get("K8S_NODE_LIST_RESOURCES"),
        ),
        k8s_apply_one_approval_hint=parse_bool_env(
            os.environ.get("K8S_APPLY_ONE_APPROVAL_HINT"),
        ),
        keycloak_answer_realm=parse_bool_env(
            os.environ.get("KEYCLOAK_ANSWER_REALM"),
        ),
        agent_target_high_risk=parse_bool_env(
            os.environ.get("AGENT_TARGET_HIGH_RISK"),
        ),
        k8s_apply_preview_dry_run=parse_bool_env(
            os.environ.get("K8S_APPLY_PREVIEW_DRY_RUN"),
        ),
        preview_typed_writes=parse_bool_env(
            os.environ.get("PREVIEW_TYPED_WRITES"),
        ),
        keycloak_rights_change_cards=parse_bool_env(
            os.environ.get("KEYCLOAK_RIGHTS_CHANGE_CARDS"),
        ),
        secret_move_linux_target_card=parse_bool_env(
            os.environ.get("SECRET_MOVE_LINUX_TARGET_CARD"),
        ),
        connector_list_product_aliases=parse_bool_env(
            os.environ.get("CONNECTOR_LIST_PRODUCT_ALIASES"),
        ),
        search_hit_call_hints=parse_bool_env(
            os.environ.get("SEARCH_HIT_CALL_HINTS"),
        ),
        file_ref_params=parse_bool_env(os.environ.get("FILE_REF_PARAMS")),
        vault_kv_tenant_scope_prefix=os.environ.get(
            "VAULT_KV_TENANT_SCOPE_PREFIX", "secret/tenants/{tenant_id}/"
        ).strip(),
        vault_kv_folder_max_keys=int(os.environ.get("VAULT_KV_FOLDER_MAX_KEYS", "500")),
    )
