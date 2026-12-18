// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package keycloak

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// BootstrapOptions captures every knob the bootstrap orchestrator
// needs. The cobra command fills this from flags + env vars; tests
// fill it directly. Empty fields fall back to recipe defaults.
type BootstrapOptions struct {
	// KeycloakBaseURL is the realm-less root, e.g. "https://keycloak.example.test".
	KeycloakBaseURL string

	// Realm is the target realm where the clients land, e.g. "example".
	Realm string

	// AdminUsername / AdminPassword authenticate against the master
	// realm via the built-in `admin-cli` client (password grant). The
	// password is never echoed; the cobra command reads it via
	// stdin / env var so it never enters argv.
	AdminUsername string
	AdminPassword string

	// CLIClientID is the public device-code client name; defaults to
	// "meho-cli". Must match the chart's keycloakCliClientId so the
	// CLI's auth-config discovery resolves it.
	CLIClientID string

	// CLIApproveClientID is the public client of the fresh browser
	// sign-in of `meho approvals approve` (#5515); defaults to
	// "meho-cli-approve". Must match the chart's
	// keycloakCliApproveClientId: only a token made for this client can
	// approve on the command line or REST.
	CLIApproveClientID string

	// WebClientID is the console's client (#6213); defaults to
	// "meho-web". The bootstrap does not make it. When the realm has it,
	// it gets the login flow with the passkey touch level and the `amr`
	// mapper.
	WebClientID string

	// WebApproveClientID is the console's approval sign-in client
	// (#6282); defaults to "meho-web-approve". Must match the backplane's
	// UI_KEYCLOAK_APPROVE_CLIENT_ID. The bootstrap does not make it. When
	// the realm has it, it is bound to the approval sign-in flow.
	WebApproveClientID string

	// MCPClientID is the public authorization-code+PKCE client name
	// used by browser-flow MCP clients — the mcp-remote stdio shim
	// (Claude Desktop), MCP Inspector, and Claude Code / Cursor
	// (loopback PKCE); defaults to "meho-mcp".
	MCPClientID string

	// BackplaneAudience is the confidential resource-server client's
	// audience claim ("meho-backplane") — the value the
	// `audience-meho-backplane` mapper emits into `aud`.
	BackplaneAudience string

	// MCPResourceURI is the `<backplane-url>/mcp` audience the
	// `meho-mcp-audience` mapper emits — must match the no-trailing-
	// slash form the backplane normalises to.
	MCPResourceURI string

	// TenantID is the first tenant's UUID, written as the `tenant_id`
	// attribute on the three MEHO role groups (see roleGroups).
	TenantID string

	// TenantName is the first tenant's short name (default "main"). The
	// three role groups carry it in `meho_tenant`.
	TenantName string

	// AddTenantName / AddTenantID add one more tenant: its three groups
	// `MEHO-<name>-<Role>` (see extraTenantGroups). Empty name = no extra
	// tenant. Empty id = reuse the id the groups already carry, else make
	// a new UUID.
	AddTenantName string
	AddTenantID   string

	// AdminUserUsername / AdminUserEmail / AdminUserPassword provision
	// the first admin user and put it in MEHO-Admins and
	// MEHO-Platform-Admins. When
	// SkipUserProvisioning is true the user step is skipped (people come
	// from a directory or another login system). The three groups are
	// created either way: they carry the tenant and the role.
	AdminUserUsername    string
	AdminUserEmail       string
	AdminUserPassword    string
	SkipUserProvisioning bool

	// MCPRedirectURIs / MCPWebOrigins control the public MCP client's
	// browser-flow allowlists. Defaults cover the loopback callbacks
	// (localhost + 127.0.0.1, any port/path) that mcp-remote and Claude
	// Code listen on — Keycloak matches redirect hosts literally, so
	// both loopback forms are listed.
	MCPRedirectURIs []string
	MCPWebOrigins   []string

	// CLIOfflineSessionIdleSeconds gives the device-code CLI client a
	// long login. When > 0, bootstrap assigns the realm-built-in
	// `offline_access` scope to the CLI client as an *optional* scope
	// (so `meho login` can get a refresh token that outlives the SSO
	// idle timeout) and sets the per-client
	// `client.offline.session.idle.timeout` attribute to this many
	// seconds, which bounds how long an unused login stays valid. Zero
	// removes offline_access and the idle limit from the CLI client,
	// also when an earlier run assigned them. The `--cli-offline-access`
	// flag defaults to 48h; `=0` turns it off.
	CLIOfflineSessionIdleSeconds int

	// MCPOfflineSessionIdleSeconds sets the per-client
	// `client.offline.session.idle.timeout` attribute on the MCP
	// browser-flow client: how long an unused MCP login (an offline
	// refresh token) stays valid. Zero means the default, 48 hours.
	// Without this attribute the realm's Offline Session Idle applies,
	// which is 30 days on a default Keycloak realm.
	MCPOfflineSessionIdleSeconds int

	// MCPProfiles names the MCP tool profiles that get a login client of
	// their own (`--mcp-profile`): `meho-mcp-profile-<name>`, with the
	// settings of the MCP client plus a fixed `mcp_profile` claim. See
	// profileclients.go.
	MCPProfiles []string

	// DryRun true → log in, read the realm, and print each change a
	// real run would make, without changing anything: every request
	// other than a read is answered in the process (dryRunTransport).
	DryRun bool

	// InsecureAllowHTTP true → a plain http:// KeycloakBaseURL is taken
	// when its host is this machine (--insecure-allow-http). Any other
	// http:// URL is refused; see checkKeycloakBaseURL.
	InsecureAllowHTTP bool

	// Out / Err are where structured progress lines go. nil → stdout
	// / stderr.
	Out io.Writer
	Err io.Writer
}

// defaultMCPOfflineSessionIdleSeconds is the offline-session idle
// timeout (48h) set on the MCP browser-flow client unless the operator
// picks another value with --mcp-offline-session-idle.
const defaultMCPOfflineSessionIdleSeconds = 172800

// withDefaults applies the recipe defaults so the cobra command can
// pass a sparsely-populated BootstrapOptions and still get the right
// shape. Returns a copy; the input is not mutated.
func (o BootstrapOptions) withDefaults() BootstrapOptions {
	if o.CLIClientID == "" {
		o.CLIClientID = "meho-cli"
	}
	if o.CLIApproveClientID == "" {
		o.CLIApproveClientID = "meho-cli-approve"
	}
	if o.MCPClientID == "" {
		o.MCPClientID = "meho-mcp"
	}
	if o.WebClientID == "" {
		o.WebClientID = "meho-web"
	}
	if o.WebApproveClientID == "" {
		o.WebApproveClientID = "meho-web-approve"
	}
	if o.BackplaneAudience == "" {
		o.BackplaneAudience = "meho-backplane"
	}
	if o.TenantID == "" {
		o.TenantID = "00000000-0000-0000-0000-000000000000"
	}
	if o.TenantName == "" {
		o.TenantName = defaultTenantName
	}
	if o.MCPOfflineSessionIdleSeconds == 0 {
		o.MCPOfflineSessionIdleSeconds = defaultMCPOfflineSessionIdleSeconds
	}
	if len(o.MCPRedirectURIs) == 0 {
		o.MCPRedirectURIs = []string{
			"http://localhost:*",
			"http://127.0.0.1:*",
		}
	}
	if len(o.MCPWebOrigins) == 0 {
		o.MCPWebOrigins = []string{"+"}
	}
	return o
}

// validate refuses option combinations the verb explicitly cannot
// safely act on — confidential-client provisioning, user creation
// without a password, etc. The recipe is fundamentally about *public*
// clients; routing operators away from confidential-client mistakes
// at the boundary is part of the deliverable.
func (o BootstrapOptions) validate() error {
	if o.KeycloakBaseURL == "" {
		return errors.New("--keycloak-base-url is required")
	}
	if err := checkKeycloakBaseURL(o.KeycloakBaseURL, o.InsecureAllowHTTP); err != nil {
		return err
	}
	if o.Realm == "" {
		return errors.New("--realm is required")
	}
	if o.AdminUsername == "" {
		return errors.New(
			"--admin-username (or KEYCLOAK_ADMIN_USER) is required")
	}
	if o.AdminPassword == "" {
		return errors.New(
			"admin password is required (set KEYCLOAK_ADMIN_PASSWORD " +
				"or pipe via stdin)")
	}
	// MCPResourceURI is required if we're going to mint the
	// meho-mcp-audience mapper. Synthesise the default elsewhere only
	// when the operator explicitly told us a backplane URL; we don't
	// silently guess.
	if o.MCPResourceURI == "" {
		return errors.New(
			"--mcp-resource-uri is required (the audience the " +
				"meho-mcp-audience mapper will emit, e.g. " +
				"https://meho.example.com/mcp — no trailing slash)")
	}
	if strings.HasSuffix(o.MCPResourceURI, "/") {
		return errors.New(
			"--mcp-resource-uri must not have a trailing slash " +
				"(MEHO normalises MCP_RESOURCE_URI server-side; the " +
				"audience claim in the token must match the no-slash form)")
	}
	for _, t := range toolMCPClients {
		if o.CLIClientID == t.ID || o.MCPClientID == t.ID || o.CLIApproveClientID == t.ID {
			return fmt.Errorf(
				"refusing client name %s: it is the client of %s, "+
					"which this verb sets up by itself", t.ID, t.Tool)
		}
	}
	if o.CLIClientID == "meho-backplane" || o.MCPClientID == "meho-backplane" ||
		o.CLIApproveClientID == "meho-backplane" {
		return errors.New(
			"refusing to provision a client named meho-backplane: " +
				"that is the realm's confidential resource-server " +
				"client and is out of scope for this verb (see " +
				"`meho admin keycloak bootstrap-clients --help`)")
	}
	if !o.SkipUserProvisioning {
		if o.AdminUserUsername == "" {
			return errors.New(
				"--admin-user-username is required unless " +
					"--skip-user-provisioning is set")
		}
		if o.AdminUserPassword == "" {
			return errors.New(
				"admin user password is required unless " +
					"--skip-user-provisioning is set (set " +
					"KEYCLOAK_ADMIN_USER_PASSWORD or use " +
					"--skip-user-provisioning to leave users " +
					"externally-managed)")
		}
	}
	if o.CLIOfflineSessionIdleSeconds < 0 {
		return errors.New(
			"--cli-offline-access must be a positive number of " +
				"seconds, or 0 to turn the long CLI login off")
	}
	if o.MCPOfflineSessionIdleSeconds < 0 {
		return errors.New(
			"--mcp-offline-session-idle must be a positive number of " +
				"seconds (omit the flag to use the 48h default)")
	}
	if err := o.validateProfiles(); err != nil {
		return err
	}
	return o.validateTenants()
}

// roleGroup is one of the three MEHO role groups. A person is in exactly
// one of them. The group's attributes give the person their tenant and
// role: the User Attribute mappers below read them into the token.
type roleGroup struct {
	Name       string
	Role       string // the role part of the name and of `meho_tenant`
	TenantRole string
}

// adminGroupName is the role group the first admin user joins.
const adminGroupName = "MEHO-Admins"

// roleGroups are the three MEHO role groups, see
// docs/decisions/login-role-groups.md.
var roleGroups = []roleGroup{
	{Name: "MEHO-Readers", Role: "Readers", TenantRole: "read_only"},
	{Name: "MEHO-Operators", Role: "Operators", TenantRole: "operator"},
	{Name: adminGroupName, Role: "Admins", TenantRole: "tenant_admin"},
}

// roleGroupAttributeKeys are the role-group attributes this command owns.
// It sets them on every run and leaves every other attribute alone.
var roleGroupAttributeKeys = []string{"tenant_id", "tenant_role", "approver", "meho_tenant"}

// attributeDisplayOrder fixes the order of attributes in progress lines.
var attributeDisplayOrder = append(slices.Clone(roleGroupAttributeKeys), "platform_admin")

// desiredAttributes returns the attributes the command owns on g.
// `approver` is owned but never set: it is removed when a group has one.
// `tenant_id` keeps the text of --tenant-id as given, since
// the `tenant_id` claim must stay as it was; `meho_tenant` takes the
// UUID's standard form, so its three colon-separated parts hold.
func (g roleGroup) desiredAttributes(tenantID, tenantName string) map[string][]string {
	return map[string][]string{
		"tenant_id":   {tenantID},
		"tenant_role": {g.TenantRole},
		"meho_tenant": {mehoTenantValue(standardUUID(tenantID), tenantName, g.Role)},
	}
}

// userAttributeMapper builds a stock "User Attribute" mapper that copies
// the attribute `name` into a claim of the same name. When the person
// has no value of their own, Keycloak takes the value from the person's
// groups (KeycloakModelUtils.resolveAttribute). aggregate.attrs=false:
// the person's own value wins, else the first group that has one.
func userAttributeMapper(mapperName, name, jsonType string) protocolMapperRep {
	return protocolMapperRep{
		Name:           mapperName,
		Protocol:       "openid-connect",
		ProtocolMapper: "oidc-usermodel-attribute-mapper",
		Config: map[string]string{
			"user.attribute":            name,
			"claim.name":                name,
			"jsonType.label":            jsonType,
			"multivalued":               "false",
			"aggregate.attrs":           "false",
			"id.token.claim":            "false",
			"access.token.claim":        "true",
			"userinfo.token.claim":      "true",
			"introspection.token.claim": "true",
		},
	}
}

// desiredMappers returns the eight protocol mappers the recipe pins on
// both public clients. Mappers are matched by name, so a re-run updates
// them in place. The names `tenant-id` and `tenant-role` are kept from
// the older fixed-value mappers: a run on an older realm turns those
// two into User Attribute mappers, so no fixed value is left behind.
//
// Every mapper spells out all four token toggles. Keycloak's GET shows
// an unset userinfo / introspection toggle with its default filled in,
// so a mapper that leaves one out never matches and a re-run would
// update it every time.
func (o BootstrapOptions) desiredMappers() []protocolMapperRep {
	return []protocolMapperRep{
		{
			Name:           "audience-" + o.BackplaneAudience,
			Protocol:       "openid-connect",
			ProtocolMapper: "oidc-audience-mapper",
			Config: map[string]string{
				"included.client.audience":  o.BackplaneAudience,
				"id.token.claim":            "false",
				"access.token.claim":        "true",
				"introspection.token.claim": "true",
				"userinfo.token.claim":      "false",
			},
		},
		{
			Name:           "meho-mcp-audience",
			Protocol:       "openid-connect",
			ProtocolMapper: "oidc-audience-mapper",
			Config: map[string]string{
				"included.custom.audience":  o.MCPResourceURI,
				"id.token.claim":            "false",
				"access.token.claim":        "true",
				"introspection.token.claim": "true",
				"userinfo.token.claim":      "false",
			},
		},
		userAttributeMapper("tenant-id", "tenant_id", "String"),
		userAttributeMapper("tenant-role", "tenant_role", "String"),
		userAttributeMapper("approver", "approver", "boolean"),
		userAttributeMapper("platform-admin", "platform_admin", "boolean"),
		tenantsMapper(),
		{
			Name:           "groups-claim",
			Protocol:       "openid-connect",
			ProtocolMapper: "oidc-group-membership-mapper",
			Config: map[string]string{
				"claim.name":                "groups",
				"full.path":                 "false",
				"id.token.claim":            "true",
				"access.token.claim":        "true",
				"userinfo.token.claim":      "false",
				"introspection.token.claim": "true",
			},
		},
	}
}

// requiredDefaultScopes returns the four default client-scopes the
// recipe pins. Order does not matter at PUT time; ordered here only
// so the progress output is deterministic.
func requiredDefaultScopes() []string {
	return []string{"basic", "roles", "web-origins", "acr"}
}

// mcpClientScopes returns the realm-level client scopes MEHO's own MCP
// clients ask for: `mcp:read` and `mcp:execute` (the default request of
// the Claude Code plugin and the Claude Desktop bundle) and `mcp:admin`
// (the explicit opt-in to the operator tools). Keycloak does not ship
// these, and it refuses a login that asks for a scope the client does
// not offer (`invalid_scope`), so the bootstrap creates them and offers
// them on the MCP client as optional scopes (#4002).
//
// `include.in.token.scope` is set so the scope name lands in the
// token's `scope` claim; the backplane reads `mcp:admin` from there.
// The scopes carry no mappers: the MCP client's own mappers already
// produce every claim the backplane checks.
func mcpClientScopes() []clientScopeRep {
	names := []struct{ name, desc string }{
		{"mcp:read", "MEHO MCP working surface: list and read."},
		{"mcp:execute", "MEHO MCP working surface: run operations."},
		{"mcp:admin", "MEHO MCP operator tools. Only granted when the client asks for it."},
	}
	scopes := make([]clientScopeRep, 0, len(names))
	for _, n := range names {
		scopes = append(scopes, clientScopeRep{
			Name:        n.name,
			Description: n.desc,
			Protocol:    "openid-connect",
			Attributes: map[string]string{
				"include.in.token.scope":    "true",
				"display.on.consent.screen": "false",
			},
		})
	}
	return scopes
}

// requiredMCPOptionalScopes returns the optional client-scopes the
// recipe pins on the MCP browser-flow client: the realm-built-in
// `offline_access` scope plus the three `mcp:*` scopes from
// mcpClientScopes. For `offline_access`, OIDC Core §11 makes
// `offline_access` the request signal for a refresh token, and Claude
// Code's MCP client always requests it during its auth-code + PKCE
// flow. Without the scope assigned (default OR optional), Keycloak
// rejects the authorization request with `invalid_scope` — RDC Wall
// W7.
//
// Optional, not default: only flows that explicitly include
// `offline_access` in their scope parameter should mint a refresh
// token. Listing it as a default would mint refresh tokens into every
// browser-flow login regardless of whether the client asked for one.
// The CLI device-code client (`meho-cli`) gets `offline_access` when
// BootstrapOptions.CLIOfflineSessionIdleSeconds is > 0 (the
// `--cli-offline-access` flag, 48h by default), always paired with a
// per-client offline-session idle timeout; see
// requiredCLIOptionalScopes and desiredCLIClient.
func requiredMCPOptionalScopes() []string {
	scopes := []string{"offline_access"}
	for _, s := range mcpClientScopes() {
		scopes = append(scopes, s.Name)
	}
	return scopes
}

// requiredCLIOptionalScopes returns the optional client-scopes pinned
// on the device-code CLI client: the realm-built-in `offline_access`
// scope when CLIOfflineSessionIdleSeconds > 0, paired with a bounded
// offline-session idle timeout (see desiredCLIClient), else none.
// Optional, never default: a refresh token that outlives the SSO idle
// timeout is minted only when `meho login` asks for `offline_access`
// (it does by default; `--offline=false` stops it).
func (o BootstrapOptions) requiredCLIOptionalScopes() []string {
	if o.CLIOfflineSessionIdleSeconds > 0 {
		return append([]string{}, cliOfflineScopes...)
	}
	return nil
}

// cliOfflineScopes are the optional scopes that make up the long CLI
// login. `--cli-offline-access=0` removes them from the CLI client.
var cliOfflineScopes = []string{"offline_access"}

// boolPtr / strSlice are tiny helpers to make the desired-client
// builders readable.
func boolPtr(b bool) *bool { return &b }

// cliRedirectURIs are the loopback callbacks of the CLI's fresh
// browser sign-in for an approval (#3979, RFC 8252 §7.3). The CLI
// listens on 127.0.0.1 with a random port, so the port is a wildcard.
// localhost is not listed: the CLI uses the IP literal only.
var cliRedirectURIs = []string{"http://127.0.0.1:*"}

// desiredCLIClient builds the ClientRepresentation for the public
// device-code client. Mirrors the reference shell script verbatim
// (including the "Description" string pattern so re-runs against a
// shell-script-created client don't churn the field). Keycloak stores
// the description in a 255-character column; a longer one fails the
// create with HTTP 500.
//
// The standard (browser) flow is on with loopback redirect URIs only:
// older CLI versions use it for the fresh sign-in an approval needs
// (#3979). `meho login` uses the device flow. CLI versions before
// 0.44.0 send no PKCE there, and Keycloak checks PKCE at the device
// login the same way as at the browser sign-in, so a required PKCE
// method would refuse their `meho login`. The client therefore
// requires no PKCE method; a login that sends a challenge is still
// accepted (#5624).
func (o BootstrapOptions) desiredCLIClient() *clientRep {
	c := &clientRep{
		ClientID:                  o.CLIClientID,
		Name:                      "MEHO CLI + MCP-OAuth-2.1 device-code public client",
		Description:               "Public OAuth client for the RFC 8628 device-code flow of `meho login`. MCP clients sign in through `meho-mcp`, not this client. Audience-mapped to " + o.BackplaneAudience + ". Provisioned by `meho admin keycloak bootstrap-clients` (#791).",
		Enabled:                   boolPtr(true),
		PublicClient:              boolPtr(true),
		StandardFlowEnabled:       boolPtr(true),
		ImplicitFlowEnabled:       boolPtr(false),
		DirectAccessGrantsEnabled: boolPtr(false),
		ServiceAccountsEnabled:    boolPtr(false),
		FrontchannelLogout:        boolPtr(false),
		Attributes: map[string]string{
			// An empty value makes Keycloak drop a PKCE method that an
			// earlier run (0.40.0, 0.41.0) set on this client.
			"pkce.code.challenge.method":                  "",
			"oauth2.device.authorization.grant.enabled":   "true",
			"use.refresh.tokens":                          "true",
			"client.use.lightweight.access.token.enabled": "false",
		},
		RedirectURIs:        append([]string{}, cliRedirectURIs...),
		WebOrigins:          []string{},
		DefaultClientScopes: append([]string{"profile", "email"}, requiredDefaultScopes()...),
	}
	// Long CLI login: assign offline_access as an OPTIONAL scope on the
	// CLI client and bound the per-client offline-session idle timeout.
	// On by default through the flag — see requiredCLIOptionalScopes. The actual scope assignment is done by
	// reconcileOptionalScopes in Bootstrap; setting the field here keeps
	// the representation consistent with a subsequent GET/PUT.
	if scopes := o.requiredCLIOptionalScopes(); len(scopes) > 0 {
		c.OptionalClientScopes = scopes
		// Keycloak attribute key OIDCConfigAttributes.
		// CLIENT_OFFLINE_SESSION_IDLE_TIMEOUT. Overrides the realm
		// offlineSessionIdleTimeout downward for this client only; the
		// realm value stays the upper bound.
		c.Attributes["client.offline.session.idle.timeout"] =
			strconv.Itoa(o.CLIOfflineSessionIdleSeconds)
	} else {
		// An empty value makes Keycloak drop the attribute on update,
		// so a limit set by an earlier run does not stay behind.
		c.Attributes["client.offline.session.idle.timeout"] = ""
	}
	return c
}

// desiredApproveMappers returns the mappers of the approval client: the
// mappers of desiredMappers without `meho-mcp-audience`. The token of
// an approval sign-in is only for the approve call, not for /mcp.
func (o BootstrapOptions) desiredApproveMappers() []protocolMapperRep {
	var mappers []protocolMapperRep
	for _, m := range o.desiredMappers() {
		if m.Name != "meho-mcp-audience" {
			mappers = append(mappers, m)
		}
	}
	return mappers
}

// approvalTokenLifespan is how long, in seconds, the access token of the
// approval sign-in lasts: the default approval window of 15 minutes.
const approvalTokenLifespan = "900"

// desiredCLIApproveClient builds the ClientRepresentation for the public
// client of the approval sign-in (#5515): browser sign-in with PKCE on a
// 127.0.0.1 loopback redirect only, no device flow and no
// offline_access, no refresh token. MEHO accepts an approve on the
// command line or REST only with a token made for this client.
func (o BootstrapOptions) desiredCLIApproveClient() *clientRep {
	return &clientRep{
		ClientID:                  o.CLIApproveClientID,
		Name:                      "MEHO CLI approvals",
		Description:               "Public client for the fresh browser sign-in of `meho approvals approve` (loopback, PKCE). Only its tokens can approve on the command line or REST. Provisioned by `meho admin keycloak bootstrap-clients`.",
		Enabled:                   boolPtr(true),
		PublicClient:              boolPtr(true),
		StandardFlowEnabled:       boolPtr(true),
		ImplicitFlowEnabled:       boolPtr(false),
		DirectAccessGrantsEnabled: boolPtr(false),
		ServiceAccountsEnabled:    boolPtr(false),
		FrontchannelLogout:        boolPtr(false),
		Attributes: map[string]string{
			"pkce.code.challenge.method":                "S256",
			"oauth2.device.authorization.grant.enabled": "false",
			// No refresh token: the access token from the sign-in is the
			// only one. It lasts as long as the approval window.
			"use.refresh.tokens":                          "false",
			"access.token.lifespan":                       approvalTokenLifespan,
			"client.use.lightweight.access.token.enabled": "false",
		},
		RedirectURIs:        append([]string{}, cliRedirectURIs...),
		WebOrigins:          []string{},
		DefaultClientScopes: append([]string{"profile", "email"}, requiredDefaultScopes()...),
	}
}

// desiredMCPClient builds the ClientRepresentation for the public
// authorization-code+PKCE client used by browser MCP clients. The
// 6 mappers + 4 default scopes apply identically — only the flow
// flags + redirect URIs / web origins differ from the CLI client.
func (o BootstrapOptions) desiredMCPClient() *clientRep {
	return &clientRep{
		ClientID:                  o.MCPClientID,
		Name:                      "MEHO MCP browser-OAuth-2.1 public client",
		Description:               "Public OAuth client for OAuth 2.1 authorization-code + PKCE used by browser-flow MCP clients (mcp-remote shim, MCP Inspector, Claude Code) targeting <backplane-url>/mcp. Provisioned by `meho admin keycloak bootstrap-clients` (#791).",
		Enabled:                   boolPtr(true),
		PublicClient:              boolPtr(true),
		StandardFlowEnabled:       boolPtr(true),
		ImplicitFlowEnabled:       boolPtr(false),
		DirectAccessGrantsEnabled: boolPtr(false),
		ServiceAccountsEnabled:    boolPtr(false),
		FrontchannelLogout:        boolPtr(false),
		Attributes: map[string]string{
			"pkce.code.challenge.method":                  "S256",
			"oauth2.device.authorization.grant.enabled":   "false",
			"use.refresh.tokens":                          "true",
			"client.use.lightweight.access.token.enabled": "false",
			// Bounds how long an unused MCP login lasts. Without it the
			// realm's Offline Session Idle (30 days by default) applies.
			"client.offline.session.idle.timeout": strconv.Itoa(o.MCPOfflineSessionIdleSeconds),
		},
		RedirectURIs:         append([]string{}, o.MCPRedirectURIs...),
		WebOrigins:           append([]string{}, o.MCPWebOrigins...),
		DefaultClientScopes:  append([]string{"profile", "email"}, requiredDefaultScopes()...),
		OptionalClientScopes: append([]string{}, requiredMCPOptionalScopes()...),
	}
}

// toolMCPClients are the login clients of the AI tool kinds (#6210):
// one for the Claude Code plugin and one for the Claude Desktop
// extension. They have the same settings as the MCP browser-flow
// client. With MCP_CLIENT_PER_TOOL_KIND on, MEHO lists them in
// GET /api/v1/auth-config, and each tool signs in with its own one and
// keeps a saved login of its own. The names match the backend list
// (api/v1/auth_config.py MCP_TOOL_CLIENTS).
var toolMCPClients = []struct{ ID, Name, Tool string }{
	{"meho-mcp-code", "MEHO MCP for Claude Code", "the Claude Code plugin"},
	{"meho-mcp-desktop", "MEHO MCP for Claude Desktop", "the Claude Desktop extension"},
}

// desiredToolMCPClients builds the client of each AI tool kind: a copy
// of desiredMCPClient with its own id, name and description.
func (o BootstrapOptions) desiredToolMCPClients() []*clientRep {
	clients := make([]*clientRep, 0, len(toolMCPClients))
	for _, t := range toolMCPClients {
		c := o.desiredMCPClient()
		c.ClientID = t.ID
		c.Name = t.Name
		c.Description = "Public OAuth client of " + t.Tool + " (authorization code + PKCE). " +
			"Same settings as " + o.MCPClientID + "; a login of its own. " +
			"Provisioned by `meho admin keycloak bootstrap-clients`."
		clients = append(clients, c)
	}
	return clients
}

// Result captures the IDs of the resources the bootstrap touched.
// Used by the cobra command to print the "set these in your chart"
// summary, and by tests for assertions.
type Result struct {
	CLIClientID       string // clientId (not UUID) of the device-code client
	CLIClientUUID     string // internal UUID, useful for downstream debugging
	ApproveClientID   string // clientId of the approval sign-in client
	ApproveClientUUID string
	MCPClientID       string // clientId of the MCP browser-flow client
	MCPClientUUID     string
	ToolMCPClientIDs  []string // clientIds of the clients of the AI tool kinds
	AdminGroupUUID    string   // UUID of MEHO-Admins
	AdminUserCreated  bool
	AdminUserJoined   bool // this run added the user to MEHO-Admins or MEHO-Platform-Admins
	// AddedTenantID is the id of the --add-tenant tenant; AddedTenantIDNew
	// is true when this run made it.
	AddedTenantID    string
	AddedTenantIDNew bool
	AdminUserUUID    string
	MapperEventsLog  []string // human-readable bullet list (one line per client / mapper / scope / group event)
	ConfigKeysToSet  []string // chart values + env vars the operator must set

	// ProfileMCPClientIDs are the clientIds of the clients of --mcp-profile.
	ProfileMCPClientIDs []string
}

// Bootstrap is the public entry point. It mints an admin token, then
// idempotently reconciles the realm against the recipe shape:
//
//  1. Public CLI device-code client (`meho-cli`)
//  2. 8 protocol mappers: two audiences, the groups claim, four
//     User Attribute mappers (tenant_id, tenant_role, approver,
//     platform_admin) and meho-tenants (the meho_tenants list)
//  3. 4 default client scopes (basic / roles / web-origins / acr)
//     3a. Public approval sign-in client (`meho-cli-approve`, #5515) with
//     the same mappers minus `meho-mcp-audience` and the same 4 default
//     scopes, bound to its own login flow `meho approval sign-in level`
//     (password form, then the one-time code when the person has one;
//     made when missing). The flow gives the approval level, named
//     `meho-approve` in the realm's acr.loa.map (#6281). The console's
//     approval client (`meho-web-approve`, #6282) is bound to the same
//     flow when the realm has it
//  4. Public MCP browser-flow client (`meho-mcp`), and the clients of
//     the AI tool kinds (`meho-mcp-code`, `meho-mcp-desktop`, #6210)
//     with the same settings as `meho-mcp` (steps 4 and 5)
//  5. Same 8 mappers + 4 default scopes on the MCP client, **plus**
//     `offline_access`, `mcp:read`, `mcp:execute` and `mcp:admin` as
//     *optional* client scopes (the three `mcp:*` scopes are created in
//     the realm first if missing). The CLI
//     device-code client gets `offline_access` too, with a 48h idle
//     limit, unless --cli-offline-access=0, which removes the scope.
//     The MCP client also gets `client.offline.session.idle.timeout`
//     (48h unless --mcp-offline-session-idle says otherwise).
//  6. The three MEHO role groups with their attributes (roleGroups),
//     MEHO-Platform-Admins, and the three groups of --add-tenant
//  7. Admin user, set password, join MEHO-Admins and
//     MEHO-Platform-Admins (skipped with SkipUserProvisioning)
//
// The operator-facing progress output (one line per step + a final
// summary block) goes to opts.Out / opts.Err.
//
// Idempotency: every step does a "does this exist?" check before
// mutating, so re-runs print "[skip] …" rather than re-creating.
// Drift is corrected (PUT-to-update) on the client, mapper and group
// level but **not** on the user's password — re-running with a different
// password would silently reset the existing user's credential. The
// step prints "[skip] user … exists; not resetting password (use
// --reset-password to force)" instead.
func Bootstrap(
	ctx context.Context, opts BootstrapOptions,
) (*Result, error) {
	opts = opts.withDefaults()
	if err := opts.validate(); err != nil {
		return nil, err
	}

	out := opts.Out
	if out == nil {
		out = io.Discard
	}

	httpClient := httpClientOverride
	if httpClient == nil {
		httpClient = defaultHTTPClient()
	}
	httpClient = withoutRedirects(httpClient)

	if opts.DryRun {
		fmt.Fprintln(out, "==> DRY RUN — reads the realm and changes nothing. "+
			"The events at the end show each change a real run would make.")
		dryRunSummary(opts, out)
	}

	fmt.Fprintf(out,
		"==> minting Keycloak admin token (realm=master user=%s)\n",
		opts.AdminUsername)
	token, err := mintAdminToken(
		ctx, httpClient,
		opts.KeycloakBaseURL, opts.AdminUsername, opts.AdminPassword)
	if err != nil {
		return nil, fmt.Errorf("mint admin token: %w", err)
	}

	if opts.DryRun {
		httpClient = dryRunHTTPClient(httpClient)
	}
	c := newAdminClient(httpClient, opts.KeycloakBaseURL, opts.Realm, token)
	c.dryRun = opts.DryRun
	res := &Result{}

	// --- CLI device-code client ---------------------------------------------

	desiredCLI := opts.desiredCLIClient()
	cliUUID, cliEvents, err := reconcileClient(ctx, c, desiredCLI)
	if err != nil {
		return nil, fmt.Errorf(
			"reconcile CLI client %q: %w", opts.CLIClientID, err)
	}
	res.CLIClientID = opts.CLIClientID
	res.CLIClientUUID = cliUUID
	res.MapperEventsLog = append(res.MapperEventsLog, cliEvents...)
	mapperEvents, err := reconcileMappers(
		ctx, c, cliUUID, opts.desiredMappers())
	if err != nil {
		return nil, fmt.Errorf("reconcile CLI mappers: %w", err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, mapperEvents...)
	scopeEvents, err := reconcileDefaultScopes(
		ctx, c, cliUUID, requiredDefaultScopes())
	if err != nil {
		return nil, fmt.Errorf("reconcile CLI default scopes: %w", err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, scopeEvents...)
	// The CLI client gets offline_access as an optional scope unless
	// --cli-offline-access=0. With =0 an assignment left by an earlier
	// run is removed: a client PUT never changes scope assignments, so
	// the opt-out needs its own call.
	if cliOptional := opts.requiredCLIOptionalScopes(); len(cliOptional) > 0 {
		cliOptionalEvents, oerr := reconcileOptionalScopes(
			ctx, c, cliUUID, cliOptional, nil)
		if oerr != nil {
			return nil, fmt.Errorf("reconcile CLI optional scopes: %w", oerr)
		}
		res.MapperEventsLog = append(res.MapperEventsLog, cliOptionalEvents...)
	} else {
		cliRemovedEvents, oerr := removeOptionalScopes(
			ctx, c, cliUUID, cliOfflineScopes)
		if oerr != nil {
			return nil, fmt.Errorf("remove CLI optional scopes: %w", oerr)
		}
		res.MapperEventsLog = append(res.MapperEventsLog, cliRemovedEvents...)
	}

	// --- Approval sign-in client (#5515) ------------------------------------

	for _, clientID := range []string{opts.CLIApproveClientID, opts.WebApproveClientID} {
		if err := checkApprovalLevel(ctx, c, clientID); err != nil {
			return nil, fmt.Errorf("name sign-in level %q: %w", approvalLevelName, err)
		}
	}
	flowID, flowEvents, err := reconcileApprovalFlow(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("reconcile login flow %q: %w", approvalFlowAlias, err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, flowEvents...)
	levelEvents, err := ensureApprovalLevel(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("name sign-in level %q: %w", approvalLevelName, err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, levelEvents...)
	desiredApprove := opts.desiredCLIApproveClient()
	if flowID != "" {
		desiredApprove.AuthenticationFlowBindingOverrides = map[string]string{"browser": flowID}
	}
	approveUUID, approveEvents, err := reconcileClient(ctx, c, desiredApprove)
	if err != nil {
		return nil, fmt.Errorf(
			"reconcile approval client %q: %w", opts.CLIApproveClientID, err)
	}
	res.ApproveClientID = opts.CLIApproveClientID
	res.ApproveClientUUID = approveUUID
	res.MapperEventsLog = append(res.MapperEventsLog, approveEvents...)
	approveMapperEvents, err := reconcileMappers(
		ctx, c, approveUUID, opts.desiredApproveMappers())
	if err != nil {
		return nil, fmt.Errorf("reconcile approval client mappers: %w", err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, approveMapperEvents...)
	approveScopeEvents, err := reconcileDefaultScopes(
		ctx, c, approveUUID, requiredDefaultScopes())
	if err != nil {
		return nil, fmt.Errorf("reconcile approval client default scopes: %w", err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, approveScopeEvents...)
	webApproveEvents, err := bindWebApproveClient(ctx, c, opts.WebApproveClientID, flowID)
	if err != nil {
		return nil, fmt.Errorf("bind console approval client %q: %w", opts.WebApproveClientID, err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, webApproveEvents...)

	// --- MCP browser-flow client --------------------------------------------

	desiredMCP := opts.desiredMCPClient()
	mcpUUID, mcpEvents, err := reconcileClient(ctx, c, desiredMCP)
	if err != nil {
		return nil, fmt.Errorf(
			"reconcile MCP client %q: %w", opts.MCPClientID, err)
	}
	res.MCPClientID = opts.MCPClientID
	res.MCPClientUUID = mcpUUID
	res.MapperEventsLog = append(res.MapperEventsLog, mcpEvents...)
	mcpMapperEvents, err := reconcileMappers(
		ctx, c, mcpUUID, opts.desiredMappers())
	if err != nil {
		return nil, fmt.Errorf("reconcile MCP mappers: %w", err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, mcpMapperEvents...)
	mcpScopeEvents, err := reconcileDefaultScopes(
		ctx, c, mcpUUID, requiredDefaultScopes())
	if err != nil {
		return nil, fmt.Errorf("reconcile MCP default scopes: %w", err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, mcpScopeEvents...)
	createdScopes, realmScopeEvents, err := reconcileRealmClientScopes(
		ctx, c, mcpClientScopes())
	if err != nil {
		return nil, fmt.Errorf("reconcile MCP client scopes: %w", err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, realmScopeEvents...)
	mcpOptionalEvents, err := reconcileOptionalScopes(
		ctx, c, mcpUUID, requiredMCPOptionalScopes(), createdScopes)
	if err != nil {
		return nil, fmt.Errorf("reconcile MCP optional scopes: %w", err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, mcpOptionalEvents...)

	// --- Clients of the AI tool kinds (#6210) -------------------------------

	for _, desired := range opts.desiredToolMCPClients() {
		events, terr := reconcileToolMCPClient(ctx, c, opts, desired, createdScopes)
		if terr != nil {
			return nil, fmt.Errorf("reconcile MCP client %q: %w", desired.ClientID, terr)
		}
		res.ToolMCPClientIDs = append(res.ToolMCPClientIDs, desired.ClientID)
		res.MapperEventsLog = append(res.MapperEventsLog, events...)
	}

	// --- Clients of the MCP tool profiles (--mcp-profile) -------------------

	if err := reconcileProfileMCPClients(ctx, c, opts, createdScopes, res); err != nil {
		return nil, err
	}

	// --- Console login flow with the passkey touch level (#6213) -----------

	touchEvents, err := reconcileTouch(ctx, c, opts.WebClientID)
	if err != nil {
		return nil, fmt.Errorf("reconcile login flow %q: %w", touchFlowAlias, err)
	}
	res.MapperEventsLog = append(res.MapperEventsLog, touchEvents...)

	// --- Role groups + first admin user ------------------------------------

	specs := append(opts.firstTenantGroups(), platformAdminGroup())
	if opts.AddTenantName != "" {
		id, isNew, ierr := resolveAddTenantID(ctx, c, opts)
		if ierr != nil {
			return nil, ierr
		}
		res.AddedTenantID, res.AddedTenantIDNew = id, isNew
		specs = append(specs, extraTenantGroups(id, opts.AddTenantName)...)
	}
	groupUUIDs, groupEvents, err := reconcileGroups(ctx, c, specs)
	if err != nil {
		return nil, err
	}
	res.MapperEventsLog = append(res.MapperEventsLog, groupEvents...)
	res.AdminGroupUUID = groupUUIDs[adminGroupName]

	if !opts.SkipUserProvisioning {
		userCreated, userJoined, userUUID, uerr := reconcileUser(
			ctx, c, &userRep{
				Username:      opts.AdminUserUsername,
				Email:         opts.AdminUserEmail,
				Enabled:       boolPtr(true),
				EmailVerified: boolPtr(true),
			}, opts.AdminUserPassword,
			[]string{res.AdminGroupUUID, groupUUIDs[PlatformAdminGroupName]},
		)
		if uerr != nil {
			return nil, fmt.Errorf(
				"reconcile user %q: %w", opts.AdminUserUsername, uerr)
		}
		res.AdminUserCreated = userCreated
		res.AdminUserJoined = userJoined
		res.AdminUserUUID = userUUID
	} else {
		fmt.Fprintln(out, "==> --skip-user-provisioning: no admin user "+
			"created; put people in the three groups yourself")
	}

	res.ConfigKeysToSet = buildConfigKeySummary(opts)
	if opts.DryRun {
		for i, line := range res.MapperEventsLog {
			res.MapperEventsLog[i] = dryRunEvent(line)
		}
	}
	return res, nil
}

// reconcileToolMCPClient sets up the client of one AI tool kind the
// same way as the MCP browser-flow client: the client, the mappers, the
// default scopes and the optional scopes. The realm client scopes exist
// already (or, in a dry run, are in createdScopes).
func reconcileToolMCPClient(
	ctx context.Context, c *adminClient, opts BootstrapOptions,
	desired *clientRep, createdScopes []string,
) ([]string, error) {
	uuid, events, err := reconcileClient(ctx, c, desired)
	if err != nil {
		return nil, err
	}
	mapperEvents, err := reconcileMappers(ctx, c, uuid, opts.desiredMappers())
	if err != nil {
		return nil, fmt.Errorf("mappers: %w", err)
	}
	events = append(events, mapperEvents...)
	scopeEvents, err := reconcileDefaultScopes(ctx, c, uuid, requiredDefaultScopes())
	if err != nil {
		return nil, fmt.Errorf("default scopes: %w", err)
	}
	events = append(events, scopeEvents...)
	optionalEvents, err := reconcileOptionalScopes(
		ctx, c, uuid, requiredMCPOptionalScopes(), createdScopes)
	if err != nil {
		return nil, fmt.Errorf("optional scopes: %w", err)
	}
	return append(events, optionalEvents...), nil
}

// dryRunSummary prints the shape a run sets up. The changes against
// the realm follow in the events of the dry run.
func dryRunSummary(opts BootstrapOptions, out io.Writer) {
	fmt.Fprintf(out, "==> would provision against %s realm=%s\n",
		opts.KeycloakBaseURL, opts.Realm)
	fmt.Fprintf(out, "==> CLI device-code client: %s\n", opts.CLIClientID)
	fmt.Fprintf(out, "==> approval sign-in client: %s (the mappers below "+
		"without meho-mcp-audience; no device flow, no offline_access)\n",
		opts.CLIApproveClientID)
	fmt.Fprintf(out, "==> login flow of the approval sign-in client: %q "+
		"(always asks for the password; gives the approval level %q; made if missing)\n",
		approvalFlowAlias, approvalLevelName)
	fmt.Fprintf(out, "==> MCP browser-flow client: %s\n", opts.MCPClientID)
	for _, t := range toolMCPClients {
		fmt.Fprintf(out, "==> MCP client of %s: %s (same settings as %s)\n",
			t.Tool, t.ID, opts.MCPClientID)
	}
	dryRunProfileSummary(opts, out)
	fmt.Fprintf(out, "==> login flow of the console client %s (when the realm has it): %q "+
		"(level %s asks for a passkey touch; made if missing)\n", opts.WebClientID, touchFlowAlias, touchACR)
	fmt.Fprintln(out, "==> protocol mappers (each on the CLI and MCP clients):")
	for _, m := range opts.desiredMappers() {
		fmt.Fprintf(out, "    - %s (%s)\n", m.Name, m.ProtocolMapper)
	}
	fmt.Fprintln(out, "==> groups (top-level, with attributes):")
	specs := append(opts.firstTenantGroups(), platformAdminGroup())
	if opts.AddTenantName != "" {
		id := standardUUID(opts.AddTenantID)
		if id == "" {
			id = "<id>"
			fmt.Fprintf(out, "==> tenant %s: <id> is the id its groups "+
				"already carry, or a new UUID\n", opts.AddTenantName)
		}
		specs = append(specs, extraTenantGroups(id, opts.AddTenantName)...)
	}
	for _, s := range specs {
		fmt.Fprintf(out, "    - %s: %s\n", s.Name, formatAttributes(s.Attrs))
	}
	fmt.Fprintln(out, "==> default client scopes (each on all three clients):")
	for _, s := range requiredDefaultScopes() {
		fmt.Fprintf(out, "    - %s\n", s)
	}
	fmt.Fprintln(out, "==> realm client scopes (created if missing):")
	for _, s := range mcpClientScopes() {
		fmt.Fprintf(out, "    - %s\n", s.Name)
	}
	fmt.Fprintln(out, "==> optional client scopes on the MCP browser-flow "+
		"client (MEHO's MCP clients ask for these at login):")
	for _, s := range requiredMCPOptionalScopes() {
		fmt.Fprintf(out, "    - %s\n", s)
	}
	fmt.Fprintf(out, "==> MCP browser-flow client: offline session idle "+
		"(client.offline.session.idle.timeout) = %ds\n",
		opts.MCPOfflineSessionIdleSeconds)
	if cliOptional := opts.requiredCLIOptionalScopes(); len(cliOptional) > 0 {
		fmt.Fprintf(out, "==> optional client scopes on the CLI device-code "+
			"client (offline idle bound %ds; --cli-offline-access=0 turns it off):\n",
			opts.CLIOfflineSessionIdleSeconds)
		for _, s := range cliOptional {
			fmt.Fprintf(out, "    - %s\n", s)
		}
	} else {
		fmt.Fprintln(out, "==> CLI device-code client: offline_access "+
			"removed when assigned (--cli-offline-access=0)")
	}
	if !opts.SkipUserProvisioning {
		fmt.Fprintf(out, "==> admin user: %s (member of %s and %s)\n",
			opts.AdminUserUsername, adminGroupName, PlatformAdminGroupName)
	} else {
		fmt.Fprintln(out, "==> admin user skipped")
	}
}

// reconcileClient creates a missing client, or PUT-updates an existing
// one when a field that desired sets differs. Returns the client's UUID
// + an events log; an update names each changed field.
func reconcileClient(
	ctx context.Context, c *adminClient, desired *clientRep,
) (string, []string, error) {
	var events []string
	existing, err := c.findClient(ctx, desired.ClientID)
	if err != nil {
		return "", nil, err
	}
	if existing == nil {
		uuid, cerr := c.createClient(ctx, desired)
		if cerr != nil {
			return "", nil, cerr
		}
		events = append(events,
			fmt.Sprintf("[created] client %s (uuid=%s)",
				desired.ClientID, uuid))
		return uuid, events, nil
	}
	// The PUT sends only the desired shape. Keycloak sets every field
	// the PUT sends, so each value desired sets replaces the existing
	// one, also one an admin changed on purpose: the name, the
	// description, the flow switches, the redirect URIs, the web
	// origins and the attributes desired names. Keycloak keeps a field
	// the PUT leaves out and an attribute it does not name.
	changes := clientChanges(existing, desired)
	if len(changes) == 0 {
		events = append(events,
			fmt.Sprintf("[skip]    client %s (already matches)", desired.ClientID))
		return existing.ID, events, nil
	}
	update := *desired
	update.ID = existing.ID
	if err := c.updateClient(ctx, existing.ID, &update); err != nil {
		return "", nil, err
	}
	events = append(events,
		fmt.Sprintf("[updated] client %s (uuid=%s): %s",
			desired.ClientID, existing.ID, strings.Join(changes, "; ")))
	return existing.ID, events, nil
}

// reconcileMappers installs any missing mappers + PUTs differences
// onto existing ones. We match by name (Keycloak's natural key for
// mappers within a client).
func reconcileMappers(
	ctx context.Context, c *adminClient,
	clientUUID string, desired []protocolMapperRep,
) ([]string, error) {
	existing, err := c.listClientMappers(ctx, clientUUID)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]protocolMapperRep, len(existing))
	for _, m := range existing {
		byName[m.Name] = m
	}
	var events []string
	for _, want := range desired {
		got, ok := byName[want.Name]
		if !ok {
			if err := c.createClientMapper(ctx, clientUUID, want); err != nil {
				return nil, fmt.Errorf(
					"create mapper %s: %w", want.Name, err)
			}
			events = append(events,
				fmt.Sprintf("[created] mapper %s (%s)",
					want.Name, want.ProtocolMapper))
			continue
		}
		if mapperEquivalent(got, want) {
			events = append(events,
				fmt.Sprintf("[skip]    mapper %s (already matches)",
					want.Name))
			continue
		}
		want.ID = got.ID
		if err := c.updateClientMapper(
			ctx, clientUUID, got.ID, want); err != nil {
			return nil, fmt.Errorf(
				"update mapper %s: %w", want.Name, err)
		}
		// Keycloak's PUT replaces the mapper type and config in place.
		// On an older realm this turns the fixed-value tenant-id /
		// tenant-role mappers into User Attribute mappers.
		changes := strings.Join(mapperChanges(got, want), "; ")
		if got.ProtocolMapper != want.ProtocolMapper {
			events = append(events,
				fmt.Sprintf("[updated] mapper %s (replaced %s with %s): %s",
					want.Name, got.ProtocolMapper, want.ProtocolMapper, changes))
			continue
		}
		events = append(events,
			fmt.Sprintf("[updated] mapper %s: %s", want.Name, changes))
	}
	return events, nil
}

// mapperEquivalent compares the fields we care about (name, protocol,
// mapper type, full config map). It does NOT compare IDs (those are
// Keycloak-generated) or consentRequired (we always set false so the
// field is uniform and equality is straightforward).
func mapperEquivalent(a, b protocolMapperRep) bool {
	if a.Name != b.Name ||
		a.Protocol != b.Protocol ||
		a.ProtocolMapper != b.ProtocolMapper {
		return false
	}
	if len(a.Config) != len(b.Config) {
		return false
	}
	for k, v := range a.Config {
		if b.Config[k] != v {
			return false
		}
	}
	return true
}

// reconcileDefaultScopes resolves each desired-scope name to its
// realm-level UUID, then PUTs every one that isn't already a default
// scope on the client.
func reconcileDefaultScopes(
	ctx context.Context, c *adminClient,
	clientUUID string, desired []string,
) ([]string, error) {
	allScopes, err := c.listRealmClientScopes(ctx)
	if err != nil {
		return nil, err
	}
	scopeIDByName := make(map[string]string, len(allScopes))
	for _, s := range allScopes {
		scopeIDByName[s.Name] = s.ID
	}
	existing, err := c.listClientDefaultScopes(ctx, clientUUID)
	if err != nil {
		return nil, err
	}
	already := make(map[string]bool, len(existing))
	for _, s := range existing {
		already[s.ID] = true
	}
	var events []string
	for _, name := range desired {
		id, ok := scopeIDByName[name]
		if !ok {
			events = append(events,
				fmt.Sprintf("[WARN]    scope %s not in realm — skipping",
					name))
			continue
		}
		if already[id] {
			events = append(events,
				fmt.Sprintf("[skip]    scope %s (already default)", name))
			continue
		}
		if err := c.addClientDefaultScope(
			ctx, clientUUID, id); err != nil {
			return nil, fmt.Errorf(
				"add default scope %s: %w", name, err)
		}
		events = append(events,
			fmt.Sprintf("[added]   scope %s", name))
	}
	return events, nil
}

// reconcileRealmClientScopes creates every desired realm-level client
// scope that does not exist yet, matched by name. An existing scope is
// left as it is: an admin may have changed it on purpose. Returns the
// names of the scopes it created plus one event line per scope.
func reconcileRealmClientScopes(
	ctx context.Context, c *adminClient, desired []clientScopeRep,
) ([]string, []string, error) {
	allScopes, err := c.listRealmClientScopes(ctx)
	if err != nil {
		return nil, nil, err
	}
	exists := make(map[string]bool, len(allScopes))
	for _, s := range allScopes {
		exists[s.Name] = true
	}
	var created, events []string
	for _, want := range desired {
		if exists[want.Name] {
			events = append(events,
				fmt.Sprintf("[skip]    client scope %s (already in realm)",
					want.Name))
			continue
		}
		if err := c.createClientScope(ctx, want); err != nil {
			return nil, nil, fmt.Errorf(
				"create client scope %s: %w", want.Name, err)
		}
		created = append(created, want.Name)
		events = append(events,
			fmt.Sprintf("[created] client scope %s", want.Name))
	}
	return created, events, nil
}

// reconcileOptionalScopes resolves each desired-scope name to its
// realm-level UUID, then PUTs every one that isn't already an
// optional scope on the client. Mirrors reconcileDefaultScopes for
// the parallel `/optional-client-scopes` endpoint — the only
// difference is the endpoint path baked into the adminClient calls.
//
// Used to assign `offline_access` and the `mcp:*` scopes to the MCP
// browser-flow client; see requiredMCPOptionalScopes.
//
// created names the realm scopes this run made just before
// (reconcileRealmClientScopes). A real run finds them in the realm. A
// dry run did not make them, so it takes them as the scopes it would
// create and reports that it would assign them.
func reconcileOptionalScopes(
	ctx context.Context, c *adminClient,
	clientUUID string, desired, created []string,
) ([]string, error) {
	allScopes, err := c.listRealmClientScopes(ctx)
	if err != nil {
		return nil, err
	}
	scopeIDByName := make(map[string]string, len(allScopes))
	for _, s := range allScopes {
		scopeIDByName[s.Name] = s.ID
	}
	if c.dryRun {
		for _, name := range created {
			if _, ok := scopeIDByName[name]; !ok {
				scopeIDByName[name] = dryRunNewID
			}
		}
	}
	existing, err := c.listClientOptionalScopes(ctx, clientUUID)
	if err != nil {
		return nil, err
	}
	already := make(map[string]bool, len(existing))
	for _, s := range existing {
		already[s.ID] = true
	}
	var events []string
	for _, name := range desired {
		id, ok := scopeIDByName[name]
		if !ok {
			events = append(events,
				fmt.Sprintf("[WARN]    optional scope %s not in realm — skipping",
					name))
			continue
		}
		if already[id] {
			events = append(events,
				fmt.Sprintf("[skip]    optional scope %s (already optional)",
					name))
			continue
		}
		if err := c.addClientOptionalScope(
			ctx, clientUUID, id); err != nil {
			return nil, fmt.Errorf(
				"add optional scope %s: %w", name, err)
		}
		events = append(events,
			fmt.Sprintf("[added]   optional scope %s", name))
	}
	return events, nil
}

// removeOptionalScopes takes every named scope off the client's
// optional scopes when it is assigned. The reverse of
// reconcileOptionalScopes; used for `--cli-offline-access=0`, which
// must undo an assignment an earlier run made.
func removeOptionalScopes(
	ctx context.Context, c *adminClient,
	clientUUID string, names []string,
) ([]string, error) {
	existing, err := c.listClientOptionalScopes(ctx, clientUUID)
	if err != nil {
		return nil, err
	}
	assignedIDByName := make(map[string]string, len(existing))
	for _, s := range existing {
		assignedIDByName[s.Name] = s.ID
	}
	var events []string
	for _, name := range names {
		id, ok := assignedIDByName[name]
		if !ok {
			events = append(events,
				fmt.Sprintf("[skip]    optional scope %s (not assigned)",
					name))
			continue
		}
		if err := c.removeClientOptionalScope(
			ctx, clientUUID, id); err != nil {
			return nil, fmt.Errorf(
				"remove optional scope %s: %w", name, err)
		}
		events = append(events,
			fmt.Sprintf("[removed] optional scope %s", name))
	}
	return events, nil
}

// reconcileGroups makes sure every group in specs exists as a top-level
// group with the attributes the command owns (groupSpec.Owned). A
// missing group is created; a group whose owned attributes differ is
// updated. Other attributes on the group are kept. Returns the group
// UUIDs by name plus one event line per group.
func reconcileGroups(
	ctx context.Context, c *adminClient, specs []groupSpec,
) (map[string]string, []string, error) {
	uuids := make(map[string]string, len(specs))
	var events []string
	for _, g := range specs {
		want := g.Attrs
		found, err := c.findGroup(ctx, g.Name)
		if err != nil {
			return nil, nil, fmt.Errorf("find group %s: %w", g.Name, err)
		}
		if found == nil {
			uuid, cerr := c.createGroup(ctx, groupRep{Name: g.Name, Attributes: want})
			if cerr != nil {
				return nil, nil, fmt.Errorf("create group %s: %w", g.Name, cerr)
			}
			uuids[g.Name] = uuid
			events = append(events, fmt.Sprintf("[created] group %s (%s)",
				g.Name, formatAttributes(want)))
			continue
		}
		uuids[g.Name] = found.ID
		// The search answer has no attributes; read the full group.
		existing, err := c.getGroup(ctx, found.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("read group %s: %w", g.Name, err)
		}
		merged, changes := mergeOwnedAttributes(existing.Attributes, want, g.Owned)
		if len(changes) == 0 {
			events = append(events, fmt.Sprintf(
				"[skip]    group %s (already matches)", g.Name))
			continue
		}
		if err := c.updateGroup(ctx, groupRep{
			ID: found.ID, Name: g.Name,
			Description: existing.Description, Attributes: merged,
		}); err != nil {
			return nil, nil, fmt.Errorf("update group %s: %w", g.Name, err)
		}
		events = append(events, fmt.Sprintf("[updated] group %s: %s",
			g.Name, strings.Join(changes, ", ")))
	}
	return uuids, events, nil
}

// mergeOwnedAttributes returns existing with the owned keys set to want:
// an owned key in want is set, an owned key not in want is removed, and
// every other key is kept. changes names each key that differs, as
// "key: old -> new", in the order of owned; a removed key ends in
// "(removed)".
func mergeOwnedAttributes(
	existing, want map[string][]string, owned []string,
) (map[string][]string, []string) {
	merged := make(map[string][]string, len(existing)+len(want))
	for k, v := range existing {
		merged[k] = v
	}
	var changes []string
	for _, k := range owned {
		wantVal, keep := want[k]
		gotVal, has := existing[k]
		switch {
		case keep && !slices.Equal(gotVal, wantVal):
			merged[k] = wantVal
			changes = append(changes, fmt.Sprintf("%s: %s -> %s",
				k, attributeText(gotVal, has), listText(wantVal)))
		case !keep && has:
			delete(merged, k)
			changes = append(changes, fmt.Sprintf("%s: %s -> (removed)",
				k, listText(gotVal)))
		}
	}
	return merged, changes
}

// attributeText renders an attribute's values, or "(none)" when the
// group does not have the attribute.
func attributeText(values []string, ok bool) string {
	if !ok {
		return "(none)"
	}
	return listText(values)
}

// formatAttributes renders the owned attributes in a fixed order for
// progress lines, e.g. "tenant_id=<uuid> tenant_role=operator".
func formatAttributes(attrs map[string][]string) string {
	parts := make([]string, 0, len(attributeDisplayOrder))
	for _, k := range attributeDisplayOrder {
		if v, ok := attrs[k]; ok {
			parts = append(parts, k+"="+strings.Join(v, ","))
		}
	}
	return strings.Join(parts, " ")
}

// reconcileUser ensures a user with the given username exists and
// belongs to every group in groupUUIDs (MEHO-Admins and
// MEHO-Platform-Admins). If the user already exists the
// password is **not** reset (silent password rotation on a re-run is
// strictly worse than the "set it once at create time" rule).
//
// Returns (created, joined, uuid): joined is true when this run added
// the user to a group.
func reconcileUser(
	ctx context.Context, c *adminClient,
	desired *userRep, password string, groupUUIDs []string,
) (bool, bool, string, error) {
	existing, err := c.findUserByUsername(ctx, desired.Username)
	if err != nil {
		return false, false, "", err
	}
	var (
		userUUID string
		created  bool
	)
	if existing == nil {
		uuid, cerr := c.createUser(ctx, desired)
		if cerr != nil {
			return false, false, "", cerr
		}
		if err := c.resetUserPassword(ctx, uuid, password); err != nil {
			return false, false, "", fmt.Errorf(
				"set initial password: %w", err)
		}
		userUUID = uuid
		created = true
	} else {
		userUUID = existing.ID
	}

	// Join each group, skipping the ones the user is already in.
	memberships, err := c.listUserGroups(ctx, userUUID)
	if err != nil {
		return created, false, userUUID, err
	}
	joined := false
	for _, groupUUID := range groupUUIDs {
		if slices.ContainsFunc(memberships, func(g groupRep) bool { return g.ID == groupUUID }) {
			continue
		}
		if err := c.joinUserToGroup(ctx, userUUID, groupUUID); err != nil {
			return created, joined, userUUID, err
		}
		joined = true
	}
	return created, joined, userUUID, nil
}

// buildConfigKeySummary names the chart values + env vars the
// operator must set on the backplane side to match the realm config
// this verb just provisioned. Printed at the end of the bootstrap.
func buildConfigKeySummary(opts BootstrapOptions) []string {
	return append([]string{
		"config.keycloakCliClientId: " + opts.CLIClientID,
		"  (env: KEYCLOAK_CLI_CLIENT_ID=" + opts.CLIClientID + ")",
		"# Surfaced via GET /api/v1/auth-config as `cli_client_id`;",
		"# `meho login` resolves it automatically.",
		"config.keycloakCliApproveClientId: " + opts.CLIApproveClientID,
		"  (env: KEYCLOAK_CLI_APPROVE_CLIENT_ID=" + opts.CLIApproveClientID + ")",
		"# Surfaced as `cli_approve_client_id`; `meho approvals approve` signs in with it.",
		"",
		"MCP browser-flow client_id (paste into your MCP client config — mcp-remote shim / MCP Inspector / Claude Code): " + opts.MCPClientID,
		"",
		"Clients of the AI tool kinds: meho-mcp-code (Claude Code), meho-mcp-desktop (Claude Desktop).",
		"# Set MCP_CLIENT_PER_TOOL_KIND=true on the backplane to list them in GET /api/v1/auth-config;",
		"# then each tool signs in with its own client and keeps a saved login of its own.",
	}, profileConfigKeySummary(opts)...)
}
