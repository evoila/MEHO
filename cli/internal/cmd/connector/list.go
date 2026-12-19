// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
)

// listEntry mirrors all 17 fields of the backend ConnectorListItem
// Pydantic model (operations/ingest/api_schemas.py): one row per
// listed connector with parsed coordinates + tenant scope +
// per-status group counts + the operation rollup — `operation_count`
// total vs `enabled_operation_count` dispatchable subset (#1636) —
// plus the dispatchability `state` ("ingested" = DB-backed, resolves
// through the dispatcher; "registered" = v2-registry entry without
// descriptor rows yet, #773), the `next_step` remediation hint
// shipped on registered rows (#1133), and the authoring-mode `kind`
// (typed / ingested-shim / profiled / profiled-but-unreviewed) +
// `dispatchable` boolean (#1979) projected from the resolver's
// connector-class tier crossed with the review-gate state — the pair
// that distinguishes a working profiled connector from a dead bare
// shim, which neither `state` nor the counts could express. The full per-op detail comes
// from `meho connector review <id>`. Keep the field set complete:
// the `--json` path re-marshals this struct (not the raw response
// body), so any ConnectorListItem field missing here silently
// vanishes from machine-readable output — `encoding/json.Unmarshal`
// ignores unknown keys. TestListEntryDecodesCanonical pins the
// fixture⇄struct direction with DisallowUnknownFields.
//
// Kept as a package-private decode shape (rather than the generated
// `api.ConnectorListItem`) so the human-table + `--json` renderers own
// a stable field set independent of codegen churn; the raw `Body` bytes
// are decoded against `connectorListEnvelope` below. The `GET
// /api/v1/connectors` route declares `response_model=ConnectorListResponse`
// (#2338), so `tenant_id` UUIDs serialise to JSON strings on the wire —
// `TenantID *string` decodes them directly. The transport / auth /
// 401-refresh path still routes through the generated `*WithResponse`
// method — this struct is just the JSON schema for the body.
//
// Note: the canonical payload has no `review_status` field. The
// review state is per-group (some groups can be staged while others
// are enabled — common when an operator partially approves a
// connector). The operator-facing rollup label rendered in the
// human table is derived from the three per-status counts at render
// time; see `deriveRollupLabel`.
//
// `tenant_id` is a UUID for tenant-curated connectors and JSON `null`
// for built-in connectors. Pointer-to-string so we can distinguish
// "field absent" from "empty string" in the rendered table.
type listEntry struct {
	ConnectorID           string    `json:"connector_id"`
	Product               string    `json:"product"`
	Version               string    `json:"version"`
	ImplID                string    `json:"impl_id"`
	TenantID              *string   `json:"tenant_id"`
	GroupCount            int       `json:"group_count"`
	StagedGroupCount      int       `json:"staged_group_count"`
	EnabledGroupCount     int       `json:"enabled_group_count"`
	DisabledGroupCount    int       `json:"disabled_group_count"`
	OperationCount        int       `json:"operation_count"`
	EnabledOperationCount int       `json:"enabled_operation_count"`
	State                 string    `json:"state"`
	NextStep              *nextStep `json:"next_step"`
	Kind                  string    `json:"kind"`
	Dispatchable          bool      `json:"dispatchable"`
	// Scope + ShadowedByTenantScope disambiguate scope twins (#2474):
	// `connector_id` encodes only `(impl_id, version)`, so a connector
	// ingested once built-in (`tenant_id IS NULL`) and once tenant-scoped
	// renders the same id twice. `scope` is the named projection of
	// `tenant_id` ("builtin"/"tenant"); `shadowed_by_tenant_scope` marks a
	// built-in row whose id also appears on a tenant-scoped twin that
	// dispatch resolves first — so `--json` consumers can tell which twin
	// `call_operation` hits and count unique connectors.
	Scope                 string `json:"scope"`
	ShadowedByTenantScope bool   `json:"shadowed_by_tenant_scope"`
}

// nextStep mirrors the backend NextStep Pydantic model (same module):
// the self-describing hint shipped on `state="registered"` rows —
// the `meho connector ingest ...` verb that closes the workflow plus
// the rationale for why that verb applies. The listEntry field is
// pointer-typed because the backend ships JSON `null` on every
// `state="ingested"` row (nothing left for the operator to do), and
// `null` must decode to nil — same null-vs-absent discipline as
// `TenantID` above.
type nextStep struct {
	Verb      string `json:"verb"`
	Rationale string `json:"rationale"`
}

// connectorListEnvelope is the package-private decode shape for the
// §2 unified `{"items": [...], "next_cursor": <str|null>}` envelope the
// list endpoint returns (#2338 breaking pass — converged from the
// v0.8.0 `{"connectors": [...]}` shape). The hand-typed `listEntry`
// carries the full 17-field row (see its doc); `next_cursor` is always
// null today (the listing is unpaginated) but decoded so a future
// keyset-paginated build lands without a CLI change.
type connectorListEnvelope struct {
	Items      []listEntry `json:"items"`
	NextCursor *string     `json:"next_cursor"`
}

// validStatuses pins the allowed --status values. `all` is the
// no-filter default; the wire shape uses an absent status query
// param for that case (T6's `Literal | None` semantic).
var validStatuses = map[string]struct{}{
	"staged":   {},
	"enabled":  {},
	"disabled": {},
	"all":      {},
}

// newListCmd returns the `meho connector list` command.
//
// CLI shape:
//
//	meho connector list [--status staged|enabled|disabled|all] [--json] [--backplane <url>]
//
// Hits GET /api/v1/connectors?status=... and renders the result as
// a one-line-per-connector table. operator role suffices (read-only).
func newListCmd() *cobra.Command {
	var (
		status            string
		jsonOut           bool
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List ingested connectors filtered by review status",
		Long: "list calls GET /api/v1/connectors against the configured\n" +
			"backplane and renders one row per ingested connector with its\n" +
			"review state + group/op counts. Default `--status all` lists\n" +
			"every connector visible to the operator's tenant (incl. built-in\n" +
			"connectors with tenant_id IS NULL).\n\n" +
			"Operator-role tokens can list; tenant_admin is not required for\n" +
			"this read-only verb.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, listOptions{
				Status:            status,
				JSONOut:           jsonOut,
				BackplaneOverride: backplaneOverride,
			})
		},
	}
	cmd.Flags().StringVar(&status, "status", "all",
		"filter by review status: staged | enabled | disabled | all (default all)")
	cmd.Flags().BoolVar(&jsonOut, "json", false,
		"emit machine-readable JSON to stdout instead of the human table")
	cmd.Flags().StringVar(&backplaneOverride, "backplane", "",
		"backplane URL to query (defaults to the URL recorded by the most recent `meho login`)")
	return cmd
}

type listOptions struct {
	Status            string
	JSONOut           bool
	BackplaneOverride string
}

func runList(cmd *cobra.Command, opts listOptions) error {
	if _, ok := validStatuses[opts.Status]; !ok {
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected(fmt.Sprintf(
				"--status %q invalid; expected one of: staged | enabled | disabled | all",
				opts.Status,
			)),
			opts.JSONOut,
		)
	}
	backplaneURL, err := resolveBackplane(opts.BackplaneOverride)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), classifyBackplaneError(err), opts.JSONOut)
	}
	result, err := getList(cmd.Context(), backplaneURL, opts.Status)
	if err != nil {
		var he *httpResponseError
		if errors.As(err, &he) {
			return renderHTTPStatus(cmd, backplaneURL, he.statusCode, he.body, opts.JSONOut)
		}
		return renderRequestError(cmd, backplaneURL, err, opts.JSONOut)
	}
	if opts.JSONOut {
		return output.PrintJSON(cmd.OutOrStdout(), result)
	}
	printListTable(cmd.OutOrStdout(), opts.Status, result)
	return nil
}

// listQueryParams maps the CLI flags onto the generated query-param
// shape. `all` is omitted from the wire (the backplane's
// `Literal | None` default reads the absence as "no filter"); any
// other status passes through as the typed enum value.
func listQueryParams(status string) *api.ListEndpointApiV1ConnectorsGetParams {
	params := &api.ListEndpointApiV1ConnectorsGetParams{}
	if status != "" && status != "all" {
		v := api.ListEndpointApiV1ConnectorsGetParamsStatus(status)
		params.Status = &v
	}
	return params
}

// getList drives the typed-client list endpoint with a one-shot
// 401-retry (mirrors `api.AuthedClient.GetHealth`'s contract for
// /api/v1/health). Non-2xx surfaces as *httpResponseError so the
// caller routes the body through renderHTTPStatus; transport-layer
// errors propagate verbatim.
//
// The list endpoint deliberately returns
// `dict[str, list[dict[str, object]]]` (no `response_model`), so the
// typed envelope's `JSON200` is an untyped map; we decode the raw
// `*Response.Body` bytes into the package-private
// connectorListEnvelope shape so per-row helpers stay typed.
func getList(ctx context.Context, backplaneURL, status string) (*connectorListEnvelope, error) {
	authed, err := newAuthedClient(ctx, backplaneURL)
	if err != nil {
		return nil, err
	}
	params := listQueryParams(status)
	resp, err := retryOn401(ctx, authed,
		func(ctx context.Context) (*api.ListEndpointApiV1ConnectorsGetResponse, error) {
			return authed.ListEndpointApiV1ConnectorsGetWithResponse(ctx, params)
		},
		func(r *api.ListEndpointApiV1ConnectorsGetResponse) int { return r.StatusCode() },
	)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, &httpResponseError{statusCode: resp.StatusCode(), body: resp.Body}
	}
	var out connectorListEnvelope
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("decode connector list response: %w", err)
	}
	return &out, nil
}

func printListTable(w io.Writer, status string, r *connectorListEnvelope) {
	if len(r.Items) == 0 {
		fmt.Fprintf(w, "0 connector(s) with status=%s\n", status)
		return
	}
	fmt.Fprintf(w, "%d connector(s) with status=%s\n", len(r.Items), status)
	fmt.Fprintf(w, "%-32s %-10s %-23s %-10s %5s %5s\n",
		"connector_id", "status", "kind", "tenant", "grps", "ops",
	)
	for _, c := range r.Items {
		tenant := "(built-in)"
		if c.TenantID != nil && *c.TenantID != "" {
			tenant = *c.TenantID
		} else if c.ShadowedByTenantScope {
			// A built-in row whose connector_id also appears on a
			// tenant-scoped twin that dispatch resolves first (#2474).
			// Naming it in the tenant column tells the operator this row
			// is not the one `call_operation` hits; the exact scope pair
			// rides `--json` as `scope` + `shadowed_by_tenant_scope`.
			tenant = "(shadowed)"
		}
		fmt.Fprintf(w, "%-32s %-10s %-23s %-10s %5d %5d\n",
			truncate(c.ConnectorID, 32),
			statusCell(c),
			kindCell(c.Kind, c.Dispatchable),
			truncate(tenant, 10),
			c.GroupCount,
			c.OperationCount,
		)
	}
}

// statusCell renders the table's status column. A connector whose
// operations all come from a connector package that is not installed
// (`state="package_not_installed"`, #5560) shows "no-package"; its
// `next_step` names the package. Every other row shows the review
// rollup from deriveRollupLabel. A connector whose code is not in this
// MEHO (`state="code_not_installed"`, #5585) shows "no-code".
func statusCell(c listEntry) string {
	switch c.State {
	case "package_not_installed":
		return "no-package"
	case "code_not_installed":
		return "no-code"
	}
	return deriveRollupLabel(c.StagedGroupCount, c.EnabledGroupCount, c.DisabledGroupCount)
}

// kindCell renders the authoring-mode `kind` plus a dispatchability
// marker for the human table (#1979). A trailing "*" flags a
// non-dispatchable connector — a bare ingested-shim that cannot
// authenticate / execute, or a profiled connector whose review gate
// (#1971) has not been cleared — so an operator scanning the list
// can tell a working connector from a dead end at a glance. The
// `--json` path carries the raw `kind` / `dispatchable` fields
// untouched for machine consumers.
func kindCell(kind string, dispatchable bool) string {
	if kind == "" {
		kind = "(unknown)"
	}
	kind = output.SafeText(kind)
	if !dispatchable {
		return kind + "*"
	}
	return kind
}

// deriveRollupLabel computes a connector-wide status rollup from the
// three per-group review_status counts the backend ships in
// ConnectorListItem. The canonical payload has no top-level
// review_status (a connector can hold a mix of staged / enabled /
// disabled groups), so the operator-facing label is derived here.
//
// Rules (load-bearing; mirrored in the `review` verb's header):
//
//   - "(empty)"  — connector has zero groups (post-ingest before
//     grouping, or every group was orphan-only and got pruned).
//   - "staged"   — at least one group is still awaiting review and
//     none have been enabled yet. The operator-facing question is
//     "is there anything left to review" and the answer is yes.
//   - "enabled"  — every group is enabled. The connector is fully
//     live; all `is_enabled=true` operations are dispatchable.
//   - "disabled" — every group is disabled. The connector was
//     rolled back; no operations are dispatchable. Per-op overrides
//     are preserved (a future re-enable picks them back up).
//   - "mixed"    — partial enable / partial review state, or an
//     unknown enum value the CLI doesn't recognise. The CLI bias
//     here is conservative: surface the heterogeneity rather than
//     hide it under a single label.
func deriveRollupLabel(staged, enabled, disabled int) string {
	total := staged + enabled + disabled
	if total == 0 {
		return "(empty)"
	}
	if staged == total {
		return "staged"
	}
	if enabled == total {
		return "enabled"
	}
	if disabled == total {
		return "disabled"
	}
	// At least two of {staged, enabled, disabled} are non-zero, or
	// the per-status counts don't sum to group_count (server shipped
	// a status the CLI doesn't recognise). "mixed" is the right
	// operator-facing answer in both cases — surface the
	// heterogeneity rather than hide it under a single label.
	return "mixed"
}
