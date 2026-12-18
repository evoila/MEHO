{{- /*
The data of the ConfigMap <release>-config, the settings of MEHO. Two
objects carry it: the ConfigMap itself (templates/configmap.yaml), a normal
object of the release, and, with your own PostgreSQL only, the copy
<release>-migrate-config that the migration Job reads before Helm creates
the release objects (templates/migrate-configmap.yaml).
*/}}
{{- define "meho.configData" }}
  # Non-secret env vars consumed by the backplane via `envFrom` in the
  # Deployment. Keys follow `backend/src/meho_backplane/settings.py`'s
  # `os.environ.get` mapping exactly — the env-var names are the contract.
  # Secrets (DATABASE_URL, Keycloak client secret, Vault role bindings)
  # live in Kubernetes Secrets and are wired via `valueFrom.secretKeyRef`
  # in the Deployment template.
  {{- /* The five Keycloak keys below come from the built-in Keycloak when it is on (#4591). */}}
  {{- $kc := include "meho.keycloakSettings" . | fromYaml }}
  KEYCLOAK_ISSUER_URL: {{ $kc.issuerUrl | quote }}
  {{- with $kc.discoveryUrl }}
  # Pods call the built-in Keycloak through its Service; the issuer check
  # keeps the public address above.
  KEYCLOAK_DISCOVERY_URL: {{ . | quote }}
  {{- end }}
  KEYCLOAK_AUDIENCE: {{ $kc.audience | quote }}
  # Public OAuth client_id surfaced
  # to `meho login` via `GET /api/v1/auth-config` as `cli_client_id`.
  # Unconditionally emitted so the env-var contract stays stable
  # across deploys; when the operator hasn't wired the value the
  # backplane sends an empty string and the CLI surfaces an
  # actionable public-client error rather than silently misusing
  # `KEYCLOAK_AUDIENCE` (the confidential resource-server id).
  KEYCLOAK_CLI_CLIENT_ID: {{ $kc.cliClientId | quote }}
  # #5515 -- public client of the fresh browser sign-in of
  # `meho approvals approve`. Only a token made for this client can
  # approve on the command line or REST. Empty: no token can approve.
  KEYCLOAK_CLI_APPROVE_CLIENT_ID: {{ $kc.cliApproveClientId | quote }}
  # #2594 (Goal #336) — public client_id of the confidential `meho-web`
  # client the operator-console browser BFF login runs its OAuth 2.1
  # authorization-code grant against. Unconditionally emitted so the
  # env-var contract stays stable; the console gate
  # (`meho_backplane.features._ui_surface_block`) needs this AND the two
  # `uiConsole` secrets (`UI_KEYCLOAK_CLIENT_SECRET` /
  # `UI_SESSION_ENCRYPTION_KEY`, wired via secretKeyRef in the Deployment)
  # non-empty, so an empty value here keeps the console cleanly disabled
  # (`503 ui_oauth_not_configured`) without touching `/api/*` or the CLI's
  # `KEYCLOAK_CLI_CLIENT_ID` device-code flow.
  UI_KEYCLOAK_CLIENT_ID: {{ $kc.uiClientId | quote }}
  KEYCLOAK_JWKS_CACHE_TTL_SECONDS: {{ .Values.config.keycloakJwksCacheTtlSeconds | quote }}
  KEYCLOAK_JWT_LEEWAY_SECONDS: {{ .Values.config.keycloakJwtLeewaySeconds | quote }}
  # Emitted only for a Vault-backend install (Initiative #2227). A
  # GCP-native (`config.credentialBackend: gsm`) deploy leaves
  # `config.vaultAddr` empty and runs no Vault, so the key is omitted
  # entirely — the backplane coerces a missing/blank VAULT_ADDR to None
  # and boots Vault-free.
  {{- /* The three Vault keys below come from the built-in OpenBao when it is on (#4047). */}}
  {{- $vault := include "meho.vaultSettings" . | fromYaml }}
  {{- if $vault.addr }}
  VAULT_ADDR: {{ $vault.addr | quote }}
  {{- end }}
  VAULT_OIDC_ROLE: {{ $vault.role | quote }}
  VAULT_OIDC_MOUNT_PATH: {{ $vault.mountPath | quote }}
  {{- if $vault.schedulerSecret }}
  # The scheduler's token from <release>-core-vault-scheduler, mounted by
  # the Deployment. VAULT_KV_TENANT_SCOPE_PREFIX is not set: the code
  # default keeps each tenant inside secret/tenants/<tenant_id>/.
  VAULT_SCHEDULER_TOKEN_FILE: /var/run/meho/vault-scheduler/token
  {{- end }}
  VAULT_TIMEOUT_SECONDS: {{ .Values.config.vaultTimeoutSeconds | quote }}
  # Credential backend surface (Initiative #2227). `CREDENTIAL_BACKEND`
  # names the store a schemeless target `secret_ref` and the
  # `/api/v1/health` federation proof resolve through (`vault` default,
  # `gsm` for a GCP-native install). `GSM_PROJECT` / `GSM_IMPERSONATE_SA`
  # are read by the GSM backend (`connectors/_shared/gsm_creds.py`) and are
  # harmless empty strings on a Vault install. The env-var names are the
  # backplane's contract (`backend/src/meho_backplane/settings.py`).
  CREDENTIAL_BACKEND: {{ .Values.config.credentialBackend | quote }}
  GSM_PROJECT: {{ .Values.config.gsmProject | quote }}
  GSM_IMPERSONATE_SA: {{ .Values.config.gsmImpersonateSa | quote }}
  # Workload Identity Federation for the GSM backend's per-operator read
  # path (#2232, chart-wired in #2642 — previously declared-only values no
  # template consumed, which forced a WIF install through `extraEnv`).
  # `GSM_WIF_AUDIENCE` is the switch: empty (the default, and every Vault
  # install) leaves the SA-direct path running unchanged. All five are
  # harmless empty strings otherwise — the backplane treats a blank
  # `GSM_WIF_SUBJECT_TOKEN_TYPE` as its `urn:ietf:params:oauth:token-type:jwt`
  # default.
  GSM_WIF_AUDIENCE: {{ .Values.gsm.workloadIdentityFederation.audience | quote }}
  GSM_WIF_POOL_ID: {{ .Values.gsm.workloadIdentityFederation.poolId | quote }}
  GSM_WIF_PROVIDER_ID: {{ .Values.gsm.workloadIdentityFederation.providerId | quote }}
  GSM_WIF_SERVICE_ACCOUNT: {{ .Values.gsm.workloadIdentityFederation.serviceAccount | quote }}
  GSM_WIF_SUBJECT_TOKEN_TYPE: {{ .Values.gsm.workloadIdentityFederation.subjectTokenType | quote }}
  DATABASE_POOL_SIZE: {{ .Values.config.databasePoolSize | quote }}
  DATABASE_POOL_TIMEOUT: {{ .Values.config.databasePoolTimeout | quote }}
  # G0.4-T2 (#259) — retrieval substrate fastembed model + on-disk cache
  # path. The cache path here is the env-var contract the backplane
  # honours. The chart default `/opt/meho/model-cache` is the image
  # layer the default model is BAKED INTO at build time (evoila/meho#574)
  # — no PVC, no runtime HuggingFace download for the shipped default.
  # Only repoint this (and enable `retrieval.modelCache`) when overriding
  # `retrievalEmbeddingModel` to a non-default model fetched at runtime;
  # if you point it at a writable PVC mountPath, that PVC is what
  # survives restarts (and is subject to the #574 partial-cache caveat
  # documented on `retrieval.modelCache`).
  RETRIEVAL_EMBEDDING_MODEL: {{ .Values.config.retrievalEmbeddingModel | quote }}
  RETRIEVAL_MODEL_CACHE_DIR: {{ .Values.config.retrievalModelCacheDir | quote }}
  # #101 (L8 + L14) — root the server-side kb bulk ingest
  # (`POST /api/v1/kb/ingest`, `meho kb ingest`) is confined to. The
  # ingest directory is resolved (symlinks followed) and rejected
  # unless it lands within this root, so a `tenant_admin` cannot read
  # an arbitrary `.md` elsewhere on the host (path-traversal / LFI).
  # The chart does NOT pre-create or mount this path — mount the
  # operator's kb content (a checked-out consumer repo / CI artefact)
  # under it via `extraVolumes`, or repoint `config.kbIngestRoot` to
  # wherever the content lives.
  KB_INGEST_ROOT: {{ .Values.config.kbIngestRoot | quote }}
  # Restricts the connecting peers uvicorn trusts as upstream proxies when parsing
  # `X-Forwarded-Proto` / `X-Forwarded-For`. uvicorn reads
  # `FORWARDED_ALLOW_IPS` natively — equivalent to the
  # `--forwarded-allow-ips` CLI flag (omitted from the Dockerfile CMD
  # so the operator-tunable env var stays the single source of truth).
  # See `deploy/charts/meho/values.yaml` (`config.forwardedAllowIps`)
  # for the operator-facing override and
  # `docs/cross-repo/reverse-proxy-contract.md` for the trust
  # contract.
  FORWARDED_ALLOW_IPS: {{ .Values.config.forwardedAllowIps | quote }}
  # v0.20.0 (PR #2191) target-destination SSRF guard. The backplane
  # refuses to register or dial a target that resolves to a non-public
  # address; this env var is the operator's scoped opt-out. Read per
  # request from the environment by
  # `backend/src/meho_backplane/targets/ssrf_guard.py`
  # (`TARGET_SSRF_ALLOWLIST_ENV`) — NOT via settings.py. Rendered
  # unconditionally: the default `""` is a genuine no-op (the guard
  # stays default-deny). Comma-separated CIDRs / bare IPs / hostname
  # literals. See `deploy/charts/meho/values.yaml`
  # (`config.targetSsrfAllowlist`) and `docs/codebase/target-ssrf-guard.md`.
  MEHO_TARGET_SSRF_ALLOWLIST: {{ .Values.config.targetSsrfAllowlist | quote }}
  # #6869: the ranges a host name in MEHO_TARGET_SSRF_ALLOWLIST never
  # admits, on top of loopback, 0.0.0.0/8 and link-local: normally the pod
  # range and the service range of the cluster. Read per request by
  # ssrf_guard.py (`TARGET_SSRF_PROTECTED_RANGES_ENV`) — NOT via
  # settings.py. Rendered unconditionally: the default "" protects only the
  # fixed ranges. See `config.targetSsrfProtectedRanges` in values.yaml.
  MEHO_TARGET_SSRF_PROTECTED_RANGES: {{ .Values.config.targetSsrfProtectedRanges | quote }}
  # Initiative #2405 net.* diagnostics probe allowlist — the INVERTED
  # sibling of the SSRF guard above: allow-only-what-is-listed, so the
  # default `""` denies every probe (the connector is inert until an
  # operator opts a range in). Read per probe from the environment by
  # `backend/src/meho_backplane/connectors/net/allowlist.py`
  # (`PROBE_ALLOWLIST_ENV`) — NOT via settings.py. Rendered
  # unconditionally: the default `""` keeps the connector fail-closed.
  # Comma-separated CIDRs / bare IPs / hostname literals. See
  # `deploy/charts/meho/values.yaml` (`netdiag.probeAllowlist`) and
  # `docs/codebase/connectors-net-diagnostics.md`.
  MEHO_NETDIAG_PROBE_ALLOWLIST: {{ .Values.netdiag.probeAllowlist | quote }}
  # Per-tenant probe-scope bound for the net.* connector (#3498), layered
  # in front of MEHO_NETDIAG_PROBE_ALLOWLIST above. Read per probe from the
  # environment by allowlist.py (TENANT_PROBE_ALLOWLIST_ENV) — NOT via
  # settings.py. Rendered unconditionally: the default "" means no
  # per-tenant bounds (every tenant inherits the instance allowlist).
  # Semicolon-separated <tenant-uuid>=<comma-separated CIDRs/IPs/hostnames>;
  # an empty value (<uuid>=) denies every targetless net.* probe for that
  # tenant. See deploy/charts/meho/values.yaml
  # (netdiag.probeAllowlistTenants) and
  # docs/codebase/connectors-net-diagnostics.md.
  MEHO_NETDIAG_PROBE_ALLOWLIST_TENANTS: {{ .Values.netdiag.probeAllowlistTenants | quote }}
  # Async ingest-job watchdog budget (#2318, hardens #2275). #2275
  # time-boxes each background OpenAPI-ingest job in `asyncio.timeout(...)`
  # so a wedged pipeline can't sit at `status=running` until a pod restart;
  # this is the operator's override for that wall-clock ceiling (seconds),
  # read once at import by `_load_ingest_job_timeout_seconds`
  # (`backend/src/meho_backplane/operations/ingest/jobs.py`) — NOT via
  # settings.py. Rendered ONLY when set: the empty default omits the key so
  # the backend's unset→default (1800 s) path runs silently. An
  # always-rendered `""` (the SSRF-allowlist pattern above) would instead
  # hit `float("")` and log a spurious `ingest_job_timeout_env_invalid`
  # warning on every boot, so the timeout knob is guarded. A non-finite
  # (`inf`/`nan`), non-positive, or malformed value is rejected at the
  # backend and falls back to 1800 s with a warning. See
  # `deploy/charts/meho/values.yaml` (`config.ingestJobTimeoutSeconds`)
  # and `docs/codebase/spec-ingestion.md`.
  {{- if .Values.config.ingestJobTimeoutSeconds }}
  INGEST_JOB_TIMEOUT_SECONDS: {{ .Values.config.ingestJobTimeoutSeconds | quote }}
  {{- end }}
  {{- /* Test mode (YOLO_MODE): rendered only when on. The schema
       requires robotSub then; the backplane refuses to start without it. */}}
  {{- if .Values.config.yoloMode.enabled }}
  YOLO_MODE: "true"
  YOLO_MODE_ROBOT_SUB: {{ .Values.config.yoloMode.robotSub | quote }}
  {{- end }}
  # The limit for an action that needs a fresh sign-in each time (#5515):
  # turning approval off (#4711), removing a block on your own login, and
  # approving your own change of rights. Further down: which `acr` values
  # an approval row records as a one-time code step.
  PER_ACTION_SIGN_IN_MAX_AGE_SECONDS: {{ .Values.config.perActionSignInMaxAgeSeconds | quote }}
  # Per-person request limits on the operation path, and the per-tenant
  # cap on new MCP sessions. On by default; "0" turns a limit off. See
  # `docs/codebase/rate-limiting.md`.
  DISPATCH_RATE_LIMIT_PER_MINUTE: {{ .Values.config.dispatchRateLimitPerMinute | quote }}
  DISPATCH_MAX_CONCURRENT_OPS: {{ .Values.config.dispatchMaxConcurrentOps | quote }}
  MCP_SESSION_START_LIMIT_PER_MINUTE: {{ .Values.config.mcpSessionStartLimitPerMinute | quote }}
  APPROVAL_ONE_TIME_CODE_ACR_VALUES: {{ .Values.config.approvalOneTimeCodeAcrValues | quote }}
  # Limits on approval steps for each person, counted on every install.
  # "0" turns a limit off.
  APPROVAL_TOUCH_START_LIMIT: {{ .Values.config.approvalTouchStartLimit | quote }}
  APPROVAL_DECIDE_LIMIT: {{ .Values.config.approvalDecideLimit | quote }}
  # Switches for what the agent sees, off by default until model tests
  # show they help: team knowledge before an operation and in the start
  # text, the similar-entry check on a new knowledge entry, and short
  # texts for the biggest tools on the MCP tool list. The three knowledge
  # search switches (KB_SEARCH_WORD_HINT, KB_WIKI_FILTERED_SEARCH,
  # KB_WIKI_INTERLEAVE) are on by default.
  TEAM_KNOWLEDGE_RECALL: {{ .Values.config.teamKnowledgeRecall | quote }}
  KB_SIMILAR_CHECK: {{ .Values.config.kbSimilarCheck | quote }}
  KB_SEARCH_WORD_HINT: {{ .Values.config.kbSearchWordHint | quote }}
  KB_WIKI_FILTERED_SEARCH: {{ .Values.config.kbWikiFilteredSearch | quote }}
  KB_WIKI_INTERLEAVE: {{ .Values.config.kbWikiInterleave | quote }}
  FILE_REF_PARAMS: {{ .Values.config.fileRefParams | quote }}
  MCP_SHORT_TOOL_TEXTS: {{ .Values.config.mcpShortToolTexts | quote }}
  # Tool profiles with a connector list. Off by default.
  MCP_PROFILE_CONNECTOR_LISTS: {{ .Values.config.mcpProfileConnectorLists | quote }}
  MCP_CONNECTOR_PROFILES: {{ .Values.config.mcpConnectorProfiles | quote }}
  # Claude Code and Claude Desktop sign in with their own login client.
  MCP_CLIENT_PER_TOOL_KIND: {{ .Values.config.mcpClientPerToolKind | quote }}
  # The shared knowledge scope and the weekly knowledge upkeep. Rendered
  # always; the defaults match the backplane's own defaults (nothing
  # shared, upkeep off, once a week when on).
  KB_SHARED_TENANT_IDS: {{ .Values.config.kbSharedTenantIds | quote }}
  KNOWLEDGE_UPKEEP_ENABLED: {{ .Values.config.knowledgeUpkeepEnabled | quote }}
  KNOWLEDGE_UPKEEP_INTERVAL_SECONDS: {{ .Values.config.knowledgeUpkeepIntervalSeconds | int | quote }}
  # G0.8-T4 (#633) — the /mcp router is mounted unconditionally; an MCP
  # request's Bearer token must carry `aud == MCP_RESOURCE_URI`. The
  # documented default is `${BACKPLANE_URL}/mcp`, but on a deploy that
  # sets neither the resolved audience is empty and every /mcp request
  # 401s with no signal. These keys are only emitted when an effective
  # value resolves — explicit `config.backplaneUrl` / `config.mcpResourceUri`,
  # or derived from the Ingress host for the common ingress-fronted
  # deploy (see `meho.backplaneUrl` / `meho.mcpResourceUri` helpers).
  # #2394 — when nothing resolves we `fail` at render time (mirroring the
  # eso/agent guards in externalsecrets.yaml + _helpers.tpl) instead of
  # emitting an empty audience and letting the pod crash-loop at startup on
  # `audience_not_configured` (`_assert_mcp_resource_uri_configured` in
  # main.py). The guard fires only on the ingress-less, nothing-set path —
  # the ingress-derived default and explicit-value installs both resolve a
  # non-empty URI and render unchanged. There is deliberately no
  # `allowNoMcpResourceUri` escape hatch: an operator who wants a
  # bring-up before ingress/DNS exists sets a placeholder
  # `config.backplaneUrl` (the documented workaround), which keeps /mcp
  # per-request fail-closed without a new chart tunable.
  {{- $backplaneUrl := include "meho.backplaneUrl" . }}
  {{- $mcpResourceUri := include "meho.mcpResourceUri" . }}
  {{- if not $mcpResourceUri }}
  {{- fail "MCP resource URI is unresolvable: the /mcp audience is empty, so every /mcp request would fail closed and the backplane refuses to boot (audience_not_configured). Resolve it one of three ways: set config.backplaneUrl=<https://your-host> (audience derived as <url>/mcp), set config.mcpResourceUri=<https://your-host/mcp> explicitly, or enable ingress with ingress.host set (audience derived from the ingress host). For a deliberate MCP-less bring-up before ingress/DNS exists, set a placeholder config.backplaneUrl — /mcp stays per-request fail-closed regardless." }}
  {{- end }}
  {{- if $backplaneUrl }}
  BACKPLANE_URL: {{ $backplaneUrl | quote }}
  {{- end }}
  {{- if $mcpResourceUri }}
  MCP_RESOURCE_URI: {{ $mcpResourceUri | quote }}
  {{- end }}
  # #3997 — most output tokens the agent asks the model for in one answer.
  # Rendered always; it only matters when the agent runtime is in use.
  AGENT_MAX_OUTPUT_TOKENS: {{ .Values.agent.maxOutputTokens | quote }}
  # G5.2-T1 (#623) — memory layer knobs. `userDefaultTtlDays` is consumed
  # by G5.2-T2 (#624) on `POST /api/v1/memory`; `expiryTickIntervalSeconds`
  # + `expiryEnabled` gate the in-process memory-expiry sweeper started
  # by the FastAPI lifespan. The env-var names are the backplane's
  # contract (`backend/src/meho_backplane/settings.py`); the chart
  # converts the YAML values to strings via `quote` (booleans included)
  # so the ConfigMap stays string-typed end-to-end.
  MEMORY_USER_DEFAULT_TTL_DAYS: {{ .Values.memory.userDefaultTtlDays | quote }}
  MEMORY_EXPIRY_TICK_INTERVAL_SECONDS: {{ .Values.memory.expiryTickIntervalSeconds | quote }}
  MEMORY_EXPIRY_ENABLED: {{ .Values.memory.expiryEnabled | quote }}
  # G9.3-T6 (#858) — topology history retention knobs. The env-var
  # names are the backplane's contract
  # (`backend/src/meho_backplane/settings.py`). `historyRetentionDays: 0`
  # is the keep-forever sentinel; `historyPruneEnabled: false` skips
  # starting the in-process prune loop entirely.
  TOPOLOGY_HISTORY_RETENTION_DAYS: {{ .Values.topology.historyRetentionDays | quote }}
  TOPOLOGY_HISTORY_PRUNE_INTERVAL_SECONDS: {{ .Values.topology.historyPruneIntervalSeconds | quote }}
  TOPOLOGY_HISTORY_PRUNE_ENABLED: {{ .Values.topology.historyPruneEnabled | quote }}
  # Security review S19 (#307) — audit_log.raw_payload age-off knobs. NULLs
  # only the pre-redaction body past `retentionDays`; the redacted record of
  # account is retained. `retentionDays: 0` keeps un-redacted bodies forever.
  RAW_PAYLOAD_RETENTION_DAYS: {{ .Values.auditRawPayload.retentionDays | quote }}
  RAW_PAYLOAD_PRUNE_INTERVAL_SECONDS: {{ .Values.auditRawPayload.pruneIntervalSeconds | quote }}
  RAW_PAYLOAD_PRUNE_ENABLED: {{ .Values.auditRawPayload.pruneEnabled | quote }}
  # Keep time of stored operation answers (run answers and approval copies).
  # `0` keeps them for ever.
  {{- /*
    An upgrade with --reuse-values from a release older than this value has
    no storedAnswers block. Use 30 then. hasKey (not default) keeps an
    explicit 0.
  */}}
  {{- $storedAnswers := .Values.storedAnswers | default dict }}
  OPERATION_RESULT_RETENTION_DAYS: {{ hasKey $storedAnswers "retentionDays" | ternary $storedAnswers.retentionDays 30 | quote }}
  # Broadcast v2 T2 (#2547) — durable-announcement retention knobs. The
  # env-var names are the backplane's contract
  # (`backend/src/meho_backplane/settings.py`). `retentionDays: 0` is the
  # keep-forever sentinel; `pruneEnabled: false` skips starting the
  # in-process prune loop entirely.
  BROADCAST_ANNOUNCEMENT_RETENTION_DAYS: {{ .Values.broadcastAnnouncement.retentionDays | quote }}
  BROADCAST_ANNOUNCEMENT_PRUNE_INTERVAL_SECONDS: {{ .Values.broadcastAnnouncement.pruneIntervalSeconds | quote }}
  BROADCAST_ANNOUNCEMENT_PRUNE_ENABLED: {{ .Values.broadcastAnnouncement.pruneEnabled | quote }}
  {{- /* Agent session store. A value renders only when it is set; an empty
       value keeps MEHO's default from session_store/config.py. See
       docs-site/guides/agent-sessions.md. */}}
  {{- with .Values.config.sessionStore }}
  {{- with .endpoint }}
  SESSION_STORE_ENDPOINT: {{ . | quote }}
  {{- end }}
  {{- with .bucket }}
  SESSION_STORE_BUCKET: {{ . | quote }}
  {{- end }}
  {{- with .credentialsVaultPath }}
  SESSION_STORE_CREDENTIALS_VAULT_PATH: {{ . | quote }}
  {{- end }}
  {{- with .region }}
  SESSION_STORE_REGION: {{ . | quote }}
  {{- end }}
  {{- with .retentionDaysDefault }}
  SESSION_STORE_RETENTION_DAYS_DEFAULT: {{ . | quote }}
  {{- end }}
  {{- with .maxUploadBytes }}
  SESSION_STORE_MAX_UPLOAD_BYTES: {{ . | quote }}
  {{- end }}
  {{- with .maxUnpackedBytes }}
  SESSION_STORE_MAX_UNPACKED_BYTES: {{ . | quote }}
  {{- end }}
  {{- with .maxFiles }}
  SESSION_STORE_MAX_FILES: {{ . | quote }}
  {{- end }}
  {{- with .cleanupEnabled }}
  SESSION_STORE_CLEANUP_ENABLED: {{ . | quote }}
  {{- end }}
  {{- with .cleanupIntervalSeconds }}
  SESSION_STORE_CLEANUP_INTERVAL_SECONDS: {{ . | quote }}
  {{- end }}
  {{- end }}
{{- end }}
