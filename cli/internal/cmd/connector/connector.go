// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

// Package connector hosts the cobra commands under `meho connector ...`
// for the G0.7 spec-ingestion pipeline (Initiative #389). v0.2 ships
// the seven operator-facing verbs the ingestion workflow walks:
//
//   - `meho connector ingest`     — parse vendor specs and register
//     operations + groups into the endpoint_descriptor table. New
//     connector lands `review_status=staged` (operations not yet
//     dispatchable).
//   - `meho connector list`       — list ingested connectors filtered
//     by review status.
//   - `meho connector review`     — show the per-connector review
//     payload (groups + ops + flags) for operator approval.
//   - `meho connector edit-group` — patch a group's display name or
//     `when_to_use` hint.
//   - `meho connector edit-op`    — patch a per-op override (custom
//     description, safety level, requires_approval, is_enabled).
//   - `meho connector enable`     — transition a staged connector to
//     `review_status=enabled`; operations become dispatchable.
//   - `meho connector confirm-group` — confirm the attributes of every
//     imported operation of a group (as suggested, or from a file).
//   - `meho connector enable-reads` — refused: MEHO no longer switches
//     on reads by the HTTP verb.
//   - `meho connector disable`    — flip back to disabled without
//     deleting rows (per-op overrides preserved for rollback).
//   - `meho connector delete`     — remove a connector's operations
//     and groups from the operator's own tenant (#4889). Built-in
//     copies stay; the MCP sibling `meho_connector_delete` removes
//     those.
//
// Each verb is a thin cobra command that POSTs / GETs / PATCHes a
// single backplane route under `/api/v1/connectors*` (T6 #406).
// Authentication piggybacks on the token meho login wrote — every
// verb drives the generated `api.ClientWithResponses` surface via
// `api.AuthedClient`, which wires the bearer + lazy 401-refresh
// editor onto the embedded typed client.
//
// G0.12-T7 #1265 migrated this package off the sibling-verb pattern
// of hand-rolled HTTP + hand-typed copies of backend pydantic models.
// `api.CatalogListResponse` / `api.ConnectorSpecEntry`,
// `api.IngestRequest` / `api.IngestResponse` /
// `api.IngestionResultModel` / `api.GroupingResultModel` /
// `api.SpecSource`, `api.ConnectorReviewPayload` /
// `api.ConnectorReviewGroup` / `api.ConnectorReviewOp`,
// `api.EditGroupBody`, and `api.EditOpBody` are the single source
// of truth on the CLI side, kept in lock-step with the FastAPI
// Pydantic models by the `cli-api-snapshot-freshness` CI gate. The
// list endpoint deliberately returns `dict[str, list[dict]]` on the
// backend (per-row UUID-serialisation reason; see
// `backend/src/meho_backplane/api/v1/connectors_ingest.py:list_endpoint`),
// so the list-response shape stays a package-private decode against
// the raw `*Response.Body` bytes — the typed client is still the
// transport.
//
// Cross-task contract: this package consumes T6 #406's REST routes;
// the route shape (request/response Pydantic models) is documented
// in the issue body and stays load-bearing for both PRs. T7 #407's
// admin MCP tools wrap the same service layer T6 exposes, so the
// JSON envelope shapes here mirror what `meho.connector.*` MCP
// tools emit to MCP clients.
package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/auth"
	"github.com/evoila/meho/cli/internal/output"
)

// NewRootCmd returns the `meho connector` parent command. cmd/root.go
// grafts this onto the top-level command tree alongside the other
// built-in verbs. The parent itself takes no args and prints its
// own help; every piece of behaviour lives in the per-subcommand
// RunE closures.
func NewRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:          "connector",
		Short:        "Ingest vendor specs and review connectors (ingest / ingest-status / list / catalog / review / groups / edit-group / edit-op / confirm-group / enable / enable-reads / disable / delete / overrides / remove-override / tenant-setting)",
		SilenceUsage: true,
	}
	cmd.AddCommand(newIngestCmd())
	cmd.AddCommand(newIngestStatusCmd())
	cmd.AddCommand(newListCmd())
	cmd.AddCommand(newCatalogCmd())
	cmd.AddCommand(newReviewCmd())
	cmd.AddCommand(newEditGroupCmd())
	cmd.AddCommand(newEditOpCmd())
	cmd.AddCommand(newConfirmGroupCmd())
	cmd.AddCommand(newGroupsCmd())
	cmd.AddCommand(newClassifyCmd())
	cmd.AddCommand(newOverridesCmd())
	cmd.AddCommand(newRemoveOverrideCmd())
	cmd.AddCommand(newEnableCmd())
	cmd.AddCommand(newEnableReadsCmd())
	cmd.AddCommand(newDisableCmd())
	cmd.AddCommand(newDeleteCmd())
	cmd.AddCommand(newTenantSettingCmd())
	return cmd
}

// errNoBackplaneConfigured wraps auth.ErrConfigNotFound so callers
// can distinguish "operator never logged in" (→ auth_expired exit
// code 2 — the right fix is `meho login`) from URL-parse failures
// (→ unexpected exit code 4 — the right fix is correcting argv).
// Same shape as the operation/retrieval helpers; kept independent
// because cmd/{operation,retrieval,connector} can't import each
// other without an import cycle (cmd/root.go grafts each onto the
// tree).
type errNoBackplaneConfigured struct{ inner error }

func (e *errNoBackplaneConfigured) Error() string {
	return "no backplane URL configured; run `meho login <url>` first or pass --backplane <url>"
}
func (e *errNoBackplaneConfigured) Unwrap() error { return e.inner }

// resolveBackplane mirrors the operation package's helper. The CLI
// resolves the backplane URL in priority order: --backplane override
// flag → meho config (written by `meho login`).
func resolveBackplane(override string) (string, error) {
	if override != "" {
		return normaliseURL(override)
	}
	cfg, err := auth.LoadConfig()
	if err != nil {
		if errors.Is(err, auth.ErrConfigNotFound) {
			return "", &errNoBackplaneConfigured{inner: err}
		}
		return "", err
	}
	return normaliseURL(cfg.BackplaneURL)
}

// classifyBackplaneError maps a resolveBackplane error to the right
// output.StructuredError category. Identical contract to the
// operation sibling: missing-config → auth_expired; everything
// else (parse errors, fs errors) → unexpected.
func classifyBackplaneError(err error) *output.StructuredError {
	if errors.Is(err, auth.ErrConfigNotFound) {
		return output.AuthExpired(err.Error())
	}
	return output.Unexpected(err.Error())
}

// normaliseURL strips trailing slashes + parses the URL to fail fast
// on garbage input. Mirrors the operation sibling.
func normaliseURL(s string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(s), "/")
	if trimmed == "" {
		return "", errors.New("backplane URL is empty")
	}
	u, err := url.ParseRequestURI(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid backplane URL %q: %w", s, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		// Fail fast on schemes we can't dial (ftp://, ssh://, plain
		// host names without a scheme parsed as opaque, etc.). Without
		// this check the verb only fails much later inside the HTTP
		// client with a less actionable error.
		return "", fmt.Errorf("backplane URL %q must use http or https", s)
	}
	if u.Host == "" {
		return "", fmt.Errorf("backplane URL %q has no host", s)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

// httpResponseError carries a non-2xx status from a typed-client
// `*WithResponse` call up to the verb's renderer. The typed-client
// surface returns non-2xx responses in-band on the `(*Response,
// nil)` tuple (transport-layer failures come back on `(nil, err)`);
// we lift the HTTP-failure case to an error type so the call sites
// can use a single `if err != nil` branch and `errors.As` routes
// the right way (HTTP status → renderHTTPStatus, everything else →
// renderRequestError).
type httpResponseError struct {
	statusCode int
	body       []byte
}

func (e *httpResponseError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.statusCode, strings.TrimSpace(string(e.body)))
}

// errMissingAccessToken is the sentinel newAuthedClient returns when
// the stored token row exists but its access_token is empty — a
// credential-state failure renderRequestError maps to auth_expired
// with a `meho login` hint. Same shape as the sibling-package
// agent-principal / agent packages.
var errMissingAccessToken = errors.New("meho: stored token has no access_token")

// newAuthedClient builds an api.AuthedClient for the supplied
// backplane URL and verifies a non-empty bearer is loaded. Centralised
// so every verb's typed-call path goes through the same
// "stored-token-loaded + non-empty bearer" gate; the caller forwards
// any returned error to renderRequestError for category mapping.
func newAuthedClient(ctx context.Context, backplaneURL string) (*api.AuthedClient, error) {
	authed, err := api.NewAuthedClient(ctx, backplaneURL, api.AuthedClientOptions{})
	if err != nil {
		return nil, err
	}
	if authed.AccessToken() == "" {
		return nil, errMissingAccessToken
	}
	return authed, nil
}

// retryOn401 invokes call once, and if the typed response carries a
// 401, runs a one-shot bearer refresh and re-issues call. Mirrors
// the behaviour `api.AuthedClient.GetHealth` implements for the
// /api/v1/health endpoint, generalised so every connector verb runs
// the same transparent-retry contract.
//
// statusOf reads the StatusCode off the typed response envelope
// (the generated *Response types expose StatusCode() through their
// embedded *http.Response). A nil response counts as "no retry" —
// the transport already failed and the caller surfaces err directly.
func retryOn401[R any](
	ctx context.Context,
	authed *api.AuthedClient,
	call func(ctx context.Context) (*R, error),
	statusOf func(*R) int,
) (*R, error) {
	resp, err := call(ctx)
	if err != nil {
		return nil, err
	}
	if resp == nil || statusOf(resp) != http.StatusUnauthorized {
		return resp, nil
	}
	if rerr := authed.Refresh(ctx); rerr != nil {
		return resp, rerr
	}
	return call(ctx)
}

// renderRequestError translates a transport-layer or
// credential-state error (returned on `(nil, err)` from the typed-
// client surface, or surfaced by newAuthedClient before any HTTP
// round-trip) into the right output.RenderError category. Non-2xx
// statuses carried in a typed response envelope are classified by
// renderHTTPStatus instead.
//
// One branch differs from the operation sibling: HTTP 403 lands as
// InsufficientRole (exit 5) so the tenant_admin-gated verbs produce
// the right hint when an operator-role token tries to ingest. That
// branch lives in renderHTTPStatus now; the pre-migration
// `*httpError` 403 path moved with the rest of the status-code
// switch.
func renderRequestError(
	cmd *cobra.Command,
	backplaneURL string,
	err error,
	jsonOut bool,
) error {
	if errors.Is(err, errMissingAccessToken) {
		return output.RenderError(cmd.ErrOrStderr(),
			output.AuthExpired(fmt.Sprintf(
				"stored credentials for %s are incomplete; run `meho login %s`",
				backplaneURL, backplaneURL,
			)),
			jsonOut,
		)
	}
	if api.IsTokenNotFound(err) {
		return output.RenderError(cmd.ErrOrStderr(),
			output.AuthExpired(fmt.Sprintf(
				"no stored credentials for %s; run `meho login %s`",
				backplaneURL, backplaneURL,
			)),
			jsonOut,
		)
	}
	if api.IsNoRefreshToken(err) {
		return output.RenderError(cmd.ErrOrStderr(),
			output.AuthExpired(fmt.Sprintf(
				"stored token rejected and no refresh_token present; run `meho login %s`",
				backplaneURL,
			)),
			jsonOut,
		)
	}
	// Distinguish response-shape failures (decode / contract drift)
	// from genuine network failures. The former are *Unexpected*
	// — the request reached the backplane, the backplane returned
	// 200, but the body didn't match the agreed wire contract. The
	// latter (default branch) remain *Unreachable*: connection
	// reset, DNS failure, TLS handshake, etc. Without this split,
	// a contract drift between T5 and T6 (different field names,
	// changed status enum) presents to the operator as "your
	// network is down", which is misleading.
	var syntaxErr *json.SyntaxError
	var unmarshalErr *json.UnmarshalTypeError
	if errors.As(err, &syntaxErr) ||
		errors.As(err, &unmarshalErr) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected(fmt.Sprintf("call %s: invalid JSON response: %v",
				backplaneURL, err)),
			jsonOut,
		)
	}
	return output.RenderError(cmd.ErrOrStderr(),
		output.Unreachable(fmt.Sprintf("call %s: %v", backplaneURL, withoutURLQuery(err))),
		jsonOut,
	)
}

// withoutURLQuery returns err with the query string taken out of the
// request URL it names. A command can send a free text (a --reason) in
// the query, and the shown error names only the path.
func withoutURLQuery(err error) error {
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		return err
	}
	u, parseErr := url.Parse(urlErr.URL)
	if parseErr != nil {
		return &url.Error{Op: urlErr.Op, URL: "<request URL>", Err: urlErr.Err}
	}
	if u.RawQuery == "" && u.Fragment == "" {
		return err
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return &url.Error{Op: urlErr.Op, URL: u.String(), Err: urlErr.Err}
}

// renderHTTPStatus classifies a non-2xx response (or 401 after a
// failed refresh) carried in the typed envelope into the right
// StructuredError category. Mirrors the pre-migration `httpError`
// switch but acts on the (statusCode, body) pair lifted off the
// generated `*Response.HTTPResponse` + `Body` fields rather than a
// sentinel value. The mapping preserved across the migration:
//
//   - 401 → auth_expired (refresh impossible / token rejected).
//   - 403 → insufficient_role; the mutating verbs (ingest /
//     edit-* / enable / disable) all require tenant_admin, so the
//     hint names the role.
//   - Other non-2xx → unexpected with the raw body.
func renderHTTPStatus(
	cmd *cobra.Command,
	backplaneURL string,
	statusCode int,
	body []byte,
	jsonOut bool,
) error {
	bodyStr := strings.TrimSpace(string(body))
	switch statusCode {
	case http.StatusUnauthorized:
		return output.RenderError(cmd.ErrOrStderr(),
			output.AuthExpired(fmt.Sprintf(
				"backplane rejected the stored token; run `meho login %s`",
				backplaneURL,
			)),
			jsonOut,
		)
	case http.StatusForbidden:
		return output.RenderError(cmd.ErrOrStderr(),
			output.InsufficientRole(fmt.Sprintf(
				"call %s: HTTP 403: %s (this verb requires tenant_admin role)",
				backplaneURL, bodyStr,
			)),
			jsonOut,
		)
	case http.StatusConflict:
		if detail, ok := connectorInUseDetail(body); ok {
			return output.RenderError(cmd.ErrOrStderr(),
				&output.StructuredError{
					Code:   errCodeConnectorInUse,
					Detail: detail,
					Exit:   output.ExitUnexpected,
				},
				jsonOut,
			)
		}
		if connectorID, candidates, ok := scopeAmbiguousConnectorID(body); ok {
			return output.RenderError(cmd.ErrOrStderr(),
				&output.StructuredError{
					Code:   errCodeScopeAmbiguous,
					Detail: scopeAmbiguousText(connectorID, candidates),
					Exit:   output.ExitUnexpected,
				},
				jsonOut,
			)
		}
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected(fmt.Sprintf("call %s: HTTP %d: %s",
				backplaneURL, statusCode, bodyStr)),
			jsonOut,
		)
	case http.StatusUnprocessableEntity:
		if text, ok := unprocessableDetail(body); ok {
			return output.RenderError(cmd.ErrOrStderr(),
				output.Unexpected(fmt.Sprintf("call %s: HTTP 422: %s", backplaneURL, text)),
				jsonOut,
			)
		}
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected(fmt.Sprintf("call %s: HTTP %d: %s",
				backplaneURL, statusCode, bodyStr)),
			jsonOut,
		)
	default:
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected(fmt.Sprintf("call %s: HTTP %d: %s",
				backplaneURL, statusCode, bodyStr)),
			jsonOut,
		)
	}
}

// errCodeScopeAmbiguous is the error code for a connector id that
// matches both a built-in row and a row in the operator's tenant. It
// is the same classifier the backplane sends in its 409 body.
const errCodeScopeAmbiguous = "connector_scope_ambiguous"

// scopeCandidate is one copy that a connector_scope_ambiguous error
// names. A built-in copy has no tenant_id.
type scopeCandidate struct {
	Product  string  `json:"product"`
	ImplID   string  `json:"impl_id"`
	TenantID *string `json:"tenant_id"`
}

// scopeAmbiguousConnectorID reports whether a 409 body is the
// backplane's connector_scope_ambiguous error, and returns the
// connector id and the copies it names. Any other 409 (for example an
// invalid state change on `enable`) returns ok=false.
func scopeAmbiguousConnectorID(body []byte) (connectorID string, candidates []scopeCandidate, ok bool) {
	var envelope struct {
		Detail struct {
			Detail      string           `json:"detail"`
			ConnectorID string           `json:"connector_id"`
			Candidates  []scopeCandidate `json:"candidates"`
		} `json:"detail"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", nil, false
	}
	if envelope.Detail.Detail != errCodeScopeAmbiguous {
		return "", nil, false
	}
	return envelope.Detail.ConnectorID, envelope.Detail.Candidates, true
}

// scopeAmbiguousText is the text of a connector_scope_ambiguous error.
// It offers --prefer only for a copy the error names, and names the
// tenant's old copy under a former product name, which cannot be
// confirmed. A tenant copy under the id's own product is the current
// one: the product is the first part of impl_id, or the id itself when
// it has no version (the backplane's rule for a connector id).
func scopeAmbiguousText(connectorID string, candidates []scopeCandidate) string {
	var tenant, builtin bool
	var former string
	for _, c := range candidates {
		product, _, _ := strings.Cut(c.ImplID, "-")
		if c.ImplID == "" {
			product = connectorID
		}
		switch {
		case c.TenantID == nil:
			builtin = true
		case c.Product == product:
			tenant = true
		default:
			former = c.Product
		}
	}
	if former == "" && tenant == builtin {
		return fmt.Sprintf(
			"connector %q exists both as a built-in connector and as a connector "+
				"in your tenant. Run the command again with --prefer tenant (your "+
				"tenant's connector) or --prefer builtin (the built-in connector)",
			connectorID,
		)
	}
	var copies, flags []string
	if tenant {
		copies = append(copies, "a connector in your tenant")
		flags = append(flags, "--prefer tenant (your tenant's connector)")
	}
	if builtin {
		copies = append(copies, "a built-in connector")
		flags = append(flags, "--prefer builtin (the built-in connector)")
	}
	if former != "" {
		copies = append(copies, fmt.Sprintf("your tenant's old copy under the former product name %q", former))
	}
	text := fmt.Sprintf("connector %q matches more than one copy: %s", connectorID, strings.Join(copies, ", "))
	if len(flags) > 0 {
		text += ". Run the command again with " + strings.Join(flags, " or ")
	}
	if former != "" {
		text += fmt.Sprintf(". The old copy under the former product name %q cannot be confirmed", former)
	}
	return text
}

// errCodeConnectorInUse is the error code for a connector delete that
// the backplane refused because something still uses the connector
// (#5027). It is the same classifier the backplane sends in its 409 body.
const errCodeConnectorInUse = "connector_in_use"

// connectorInUseDetail reports whether a 409 body is the backplane's
// connector_in_use refusal, and returns a text that lists each user
// (one line per user) and what to do next. Any other 409 returns ok=false.
func connectorInUseDetail(body []byte) (detail string, ok bool) {
	var envelope struct {
		Detail struct {
			Detail      string `json:"detail"`
			ConnectorID string `json:"connector_id"`
			Users       []struct {
				Kind string  `json:"kind"`
				ID   string  `json:"id"`
				Name *string `json:"name"`
				OpID *string `json:"op_id"`
			} `json:"users"`
			OtherTenantUserCount int `json:"other_tenant_user_count"`
		} `json:"detail"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", false
	}
	d := envelope.Detail
	if d.Detail != errCodeConnectorInUse {
		return "", false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "connector %q was not deleted because it is still used by:", d.ConnectorID)
	for _, u := range d.Users {
		label := u.ID
		if u.Name != nil && *u.Name != "" {
			label = *u.Name
		}
		fmt.Fprintf(&b, "\n  - %s %s", u.Kind, label)
		if u.OpID != nil && *u.OpID != "" {
			fmt.Fprintf(&b, " (operation %s)", *u.OpID)
		}
	}
	if d.OtherTenantUserCount > 0 {
		fmt.Fprintf(&b, "\n  - %d more in other tenants", d.OtherTenantUserCount)
	}
	b.WriteString("\nRemove or change each one, then run the delete again.")
	return b.String(), true
}

// preferFlagUsage is the shared help text for the --prefer flag on
// the verbs whose route can answer 409 connector_scope_ambiguous
// (`review` and `confirm-group`).
const preferFlagUsage = "which connector to use when the id matches both a built-in connector " +
	"and one in your tenant: tenant, builtin, or legacy (your tenant's old copy stored under a " +
	"former product name; the copy delete removes first) (default: stop with an error that asks " +
	"you to pick one)"

// checkPreferFlag rejects a --prefer value other than tenant, builtin
// or legacy before any network call, so a typo fails fast with a clear
// message instead of a 422 from the backplane.
func checkPreferFlag(cmd *cobra.Command, prefer string, jsonOut bool) error {
	switch prefer {
	case "", "tenant", "builtin", "legacy":
		return nil
	}
	return output.RenderError(cmd.ErrOrStderr(),
		output.Unexpected(fmt.Sprintf("--prefer must be one of: tenant, builtin, legacy; got %q", prefer)),
		jsonOut,
	)
}

// loadTextFlag reads a flag value that supports both inline text and
// the `@<path>` file-reference form. Returns (value, false, nil)
// when no value is set so callers can omit the field from the PATCH
// body; returns (value, true, nil) when explicitly set (including
// empty-string, e.g. operator wants to clear an override). Mirrors
// `loadParamsFlag` in the operation sibling but for plain text
// rather than JSON.
//
// The third return value distinguishes "operator did not pass the
// flag" from "operator passed --when-to-use ”" — important for the
// PATCH semantics where field-omitted means "leave unchanged" and
// field-present-empty means "reset to default".
func loadTextFlag(cmd *cobra.Command, name string) (value string, present bool, err error) {
	if !cmd.Flags().Changed(name) {
		return "", false, nil
	}
	raw, ferr := cmd.Flags().GetString(name)
	if ferr != nil {
		return "", false, fmt.Errorf("read --%s: %w", name, ferr)
	}
	if strings.HasPrefix(raw, "@") {
		path := strings.TrimPrefix(raw, "@")
		blob, rerr := os.ReadFile(path)
		if rerr != nil {
			return "", false, fmt.Errorf("read --%s file %q: %w", name, path, rerr)
		}
		// Trim the trailing newline editors add by reflex. Embedded
		// newlines inside the text are preserved; only the final
		// CRLF / LF is stripped so a 1-line file passed via @ doesn't
		// carry a gratuitous trailing newline through the JSON body.
		// `\r\n` covers CRLF (Windows) and LF (Unix) line endings;
		// trimming only `\n` leaves a stray `\r` on CRLF files which
		// leaks into persisted field values.
		return strings.TrimRight(string(blob), "\r\n"), true, nil
	}
	return raw, true, nil
}

// truncate cuts s to maxLen runes, appending an ellipsis when
// truncation happened. Operates on runes (not bytes) so multi-byte
// UTF-8 in group names / when_to_use strings survives without
// producing an invalid UTF-8 cut. Same implementation as the
// operation sibling — duplicated to avoid an import cycle.
// It first escapes characters a terminal does not print as text
// (output.SafeText), so a server value in a table cell cannot move the
// cursor or change the reading order.
func truncate(s string, maxLen int) string {
	if maxLen < 1 {
		return ""
	}
	s = output.SafeText(s)
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	return string(runes[:maxLen-1]) + "…"
}

// resolveSpecURI normalises a --spec flag value into the (uri, content)
// pair the backplane's IngestRequest accepts. Three input shapes are
// supported:
//
//   - `https://<url>` -- passed through as the uri; the backplane fetches
//     it under the https-only SSRF / local-file guard (#95). content is
//     empty. (`http://` is passed through too, but the https-only guard
//     rejects it backplane-side.)
//   - `file://<absolute path>` -- the CLI reads the file and uploads its
//     bytes as content; uri is kept as the audit label. No local path
//     reaches the backplane.
//   - `docs:<product-version>/<spec>` -- resolved CLI-side against the
//     consumer's checked-in docs/ directory ($CLAUDE_RDC_DOCS, e.g. a
//     checkout of the lab repo's `docs/meho-coordination/`), then
//     read + uploaded as content with the `docs:` label kept as uri.
//     When CLAUDE_RDC_DOCS is unset the shorthand is rejected here with a
//     hint naming the env var (#1535).
//
// Reading docs:/file:// CLI-side and uploading the bytes is what keeps
// the #95 https-only backend from breaking the local-spec on-ramp: the
// backplane never sees a local path or a non-https scheme (#102).
//
// Anything else returns an error -- the operator gets a clear "use one of
// file:// / https:// / docs:<...>" hint rather than a 422 from the
// backplane.
func resolveSpecURI(raw string) (uri string, content string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", errors.New("--spec value is empty")
	}
	if strings.HasPrefix(raw, "file://") {
		// Validate locally so operators see a fast CLI error rather than a
		// backplane 4xx. The contract is `file://<absolute path>`.
		u, perr := url.Parse(raw)
		if perr != nil || u.Scheme != "file" {
			return "", "", fmt.Errorf("--spec %q: invalid file URI", raw)
		}
		// Per RFC 8089, file URIs have either an empty authority or
		// `localhost`. Reject any other host so a `file://relative/path`
		// typo surfaces here instead of as a confused on-disk lookup.
		if u.Host != "" && u.Host != "localhost" {
			return "", "", fmt.Errorf("--spec %q: file URI host must be empty or \"localhost\"", raw)
		}
		// Root-only (`file:///`) is rejected too -- no spec file to read.
		if len(u.Path) <= 1 || !path.IsAbs(u.Path) {
			return "", "", fmt.Errorf("--spec %q: file URI must be an absolute path to a spec", raw)
		}
		b, rerr := os.ReadFile(u.Path) // #nosec G304 -- operator-supplied spec path, operator-only CLI
		if rerr != nil {
			return "", "", fmt.Errorf("--spec %q: %w", raw, rerr)
		}
		return raw, string(b), nil
	}
	if strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://") {
		return raw, "", nil
	}
	if strings.HasPrefix(raw, "docs:") {
		shorthand := strings.TrimPrefix(raw, "docs:")
		if shorthand == "" {
			return "", "", errors.New("--spec docs: shorthand has no path")
		}
		root := os.Getenv("CLAUDE_RDC_DOCS")
		if root == "" {
			// The `docs:` shorthand is resolved CLI-side only. The backplane
			// has no docs root and is https-only, so it cannot resolve a bare
			// `docs:` URI. Fail here with a clear hint naming the env var
			// the operator must set (#1535).
			return "", "", errors.New(
				"--spec docs: shorthand requires $CLAUDE_RDC_DOCS to be set " +
					"(the backplane does not resolve docs: URIs); set it to a " +
					"docs checkout, or pass a file:// / https:// spec URI",
			)
		}
		abs := filepath.Join(root, shorthand)
		if !filepath.IsAbs(abs) {
			// filepath.Join keeps relative roots relative; reject rather
			// than read from a half-resolved path.
			return "", "", fmt.Errorf("CLAUDE_RDC_DOCS=%q produced non-absolute spec path %q", root, abs)
		}
		b, rerr := os.ReadFile(abs) // #nosec G304 -- operator-supplied docs path, operator-only CLI
		if rerr != nil {
			return "", "", fmt.Errorf("--spec %q (resolved to %q): %w", raw, abs, rerr)
		}
		return raw, string(b), nil
	}
	return "", "", fmt.Errorf(
		"--spec %q: unknown URI scheme; expected file:// / https:// / docs:<product-version>/<spec>",
		raw,
	)
}

// confirm prompts on stdin/stdout with the given message and returns
// true only when the operator types y/yes/Y. EOF (closed stdin) is
// treated as a no — scripted use must pass --confirm. Honours
// cmd.InOrStdin() so tests can wire a bytes.Buffer.
func confirm(cmd *cobra.Command, prompt string) bool {
	fmt.Fprintf(cmd.OutOrStdout(), "%s [y/N]: ", prompt)
	var answer string
	if _, err := fmt.Fscanln(cmd.InOrStdin(), &answer); err != nil {
		// Most common error: io.EOF from a piped empty stdin.
		// Treat as "no" so scripts that pipe /dev/null don't
		// accidentally enable a connector.
		return false
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
}

// unprocessableDetail reads a 422 body whose `detail` is a string, a list
// or an object (for example the structured refusal of an ingest whose
// version label no connector class covers, #4728). It returns the error
// name and message, `<name>: <message>`, or just the message when the
// answer has no name. ok=false means the body has no readable message and
// the caller prints the raw body.
func unprocessableDetail(body []byte) (text string, ok bool) {
	var parsed api.HTTPValidationError
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Detail == nil {
		return "", false
	}
	var parts []string
	for _, d := range *parsed.Detail {
		if len(d.Loc) > 0 {
			// A field-level list: the raw body shows the field names.
			return "", false
		}
		if d.Msg == "" {
			continue
		}
		if d.Type != "" {
			parts = append(parts, d.Type+": "+d.Msg)
			continue
		}
		parts = append(parts, d.Msg)
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "; "), true
}
