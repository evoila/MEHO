# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Secret settings: Vault, Google Secret Manager, and the signing and
encryption keys MEHO holds.

Part of :class:`meho_backplane.settings.Settings`.
"""

import os
from typing import Any
from uuid import UUID

from pydantic import BaseModel, Field, HttpUrl, SecretStr, field_validator

from meho_backplane._settings._env import (
    env_kwargs,
    parse_bool_env,
)


class CredentialSettings(BaseModel):
    """Secret settings.

    Attributes
    ----------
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
    """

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
    satellite_write_signing_key: str = Field(default="", repr=False)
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
    ui_session_encryption_key: SecretStr = SecretStr("")
    # Dedicated custody key for encrypted credential-write approval handoffs.
    # Unlike the optional UI key this is required only when such an approval parks.
    approval_handoff_encryption_key: str = Field(default="", repr=False)
    # The key of the params hashes and value fingerprints in audit rows and
    # approval requests (operations/_validate.py). A secret of its own, so a
    # new database password keeps every hash. Empty = made from DATABASE_URL.
    params_hash_key: str = Field(default="", repr=False)
    # The push feature (web_push/) and its key; see the docstring.
    web_push_enabled: bool = False
    web_push_vapid_private_key: str = Field(default="", repr=False)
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
    def gsm_param_allowed_project_set(self) -> frozenset[str]:
        """The project ids in :attr:`gsm_param_allowed_projects`, as a set."""
        return frozenset(
            entry.strip() for entry in self.gsm_param_allowed_projects.split(",") if entry.strip()
        )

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


def credential_env() -> dict[str, Any]:
    """Read the fields of :class:`CredentialSettings` from the environment."""
    vault_namespace_env = os.environ.get("VAULT_NAMESPACE")
    return env_kwargs(
        # Optional: a GSM-backend (Vault-free) install sets no VAULT_ADDR,
        # and the configmap renders it blank for a `gsm` deploy — both
        # coerce to None here so construction stays clean; the first
        # actual Vault use raises VaultNotConfiguredError instead.
        vault_addr=os.environ.get("VAULT_ADDR") or None,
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
        satellite_write_signing_key=os.environ.get("SATELLITE_WRITE_SIGNING_KEY", "").strip(),
        satellite_write_verify_key=os.environ.get("SATELLITE_WRITE_VERIFY_KEY", "").strip(),
        satellite_write_allowlist=os.environ.get("SATELLITE_WRITE_ALLOWLIST", "").strip(),
        ui_session_encryption_key=SecretStr(
            os.environ.get("UI_SESSION_ENCRYPTION_KEY", "").strip()
        ),
        approval_handoff_encryption_key=os.environ.get(
            "APPROVAL_HANDOFF_ENCRYPTION_KEY", ""
        ).strip(),
        params_hash_key=os.environ.get("PARAMS_HASH_KEY", "").strip(),
        web_push_enabled=parse_bool_env(os.environ.get("WEB_PUSH_ENABLED", "false")),
        web_push_vapid_private_key=os.environ.get("WEB_PUSH_VAPID_PRIVATE_KEY", "").strip(),
        # #2757 -- unset/blank normalises to None so the role selection in
        # ``vault_client_for_operator`` falls back to ``vault_oidc_role``,
        # preserving today's single-role behaviour byte-for-byte.
        vault_check_runner_role=(os.environ.get("VAULT_CHECK_RUNNER_ROLE", "").strip() or None),
        vault_kv_tenant_scope_prefix=os.environ.get(
            "VAULT_KV_TENANT_SCOPE_PREFIX", "secret/tenants/{tenant_id}/"
        ).strip(),
        vault_kv_folder_max_keys=int(os.environ.get("VAULT_KV_FOLDER_MAX_KEYS", "500")),
    )
