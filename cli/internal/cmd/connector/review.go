// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package connector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
)

// newReviewCmd returns the `meho connector review <connector_id>` command.
func newReviewCmd() *cobra.Command {
	var (
		jsonOut           bool
		prefer            string
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "review <connector_id>",
		Short: "Show the per-group + per-op review payload for one connector",
		Long: "review calls GET /api/v1/connectors/<connector_id>/review and\n" +
			"renders the full review payload — groups (with their LLM-derived\n" +
			"`when_to_use` hints) and per-op flags (safety_level,\n" +
			"requires_approval, is_enabled). Use this before flipping a staged\n" +
			"connector to enabled — operators are expected to verify the\n" +
			"groupings + override per-op safety_level / requires_approval flags\n" +
			"as appropriate via `meho connector edit-group` and\n" +
			"`meho connector edit-op` before running\n" +
			"`meho connector enable <connector_id> --confirm`.\n\n" +
			"The `req` column is the setting \"always wait, also in the web\n" +
			"console\". The `tok` column says whether a call made with a token\n" +
			"(CLI, REST, MCP, an agent) waits for approval: such a call runs\n" +
			"only safe operations at once. For the answer of one call, run\n" +
			"`meho policy explain`.\n\n" +
			"--json returns the full machine-readable payload (suitable for\n" +
			"piping to jq / saving for a review checkpoint).\n\n" +
			"If the id matches both a built-in connector and a connector in\n" +
			"your tenant, the command stops with an error. Pass\n" +
			"--prefer tenant or --prefer builtin to pick one. Pass\n" +
			"--prefer legacy to see your tenant's old copy stored under a\n" +
			"former product name (the copy `meho connector delete` removes first).",
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReview(cmd, reviewOptions{
				ConnectorID:       args[0],
				JSONOut:           jsonOut,
				Prefer:            prefer,
				BackplaneOverride: backplaneOverride,
			})
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false,
		"emit machine-readable JSON to stdout instead of the human render")
	cmd.Flags().StringVar(&prefer, "prefer", "", preferFlagUsage)
	cmd.Flags().StringVar(&backplaneOverride, "backplane", "",
		"backplane URL to query (defaults to the URL recorded by the most recent `meho login`)")
	return cmd
}

type reviewOptions struct {
	ConnectorID       string
	JSONOut           bool
	Prefer            string
	BackplaneOverride string
}

func runReview(cmd *cobra.Command, opts reviewOptions) error {
	if err := checkPreferFlag(cmd, opts.Prefer, opts.JSONOut); err != nil {
		return err
	}
	backplaneURL, err := resolveBackplane(opts.BackplaneOverride)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), classifyBackplaneError(err), opts.JSONOut)
	}
	result, err := getReview(cmd.Context(), backplaneURL, opts.ConnectorID, opts.Prefer)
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
	printReviewTable(cmd.OutOrStdout(), result)
	return nil
}

// getReview drives the typed-client review endpoint with a one-shot
// 401-retry. The route declares `response_model=ConnectorReviewPayload`
// so JSON200 carries the typed envelope; non-2xx surfaces as
// *httpResponseError for the caller to route through renderHTTPStatus.
// A non-empty prefer ("tenant", "builtin" or "legacy") is sent as ?prefer=.
func getReview(ctx context.Context, backplaneURL, connectorID, prefer string) (*api.ConnectorReviewPayload, error) {
	authed, err := newAuthedClient(ctx, backplaneURL)
	if err != nil {
		return nil, err
	}
	params := &api.GetReviewEndpointApiV1ConnectorsConnectorIdReviewGetParams{}
	if prefer != "" {
		p := api.GetReviewEndpointApiV1ConnectorsConnectorIdReviewGetParamsPrefer(prefer)
		params.Prefer = &p
	}
	resp, err := retryOn401(ctx, authed,
		func(ctx context.Context) (*api.GetReviewEndpointApiV1ConnectorsConnectorIdReviewGetResponse, error) {
			return authed.GetReviewEndpointApiV1ConnectorsConnectorIdReviewGetWithResponse(
				ctx,
				connectorID,
				params,
			)
		},
		func(r *api.GetReviewEndpointApiV1ConnectorsConnectorIdReviewGetResponse) int {
			return r.StatusCode()
		},
	)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, &httpResponseError{statusCode: resp.StatusCode(), body: resp.Body}
	}
	if resp.JSON200 == nil {
		return nil, fmt.Errorf("backplane returned 200 OK but no JSON body decoded against ConnectorReviewPayload")
	}
	return resp.JSON200, nil
}

func printReviewTable(w io.Writer, r *api.ConnectorReviewPayload) {
	// Top-level header carries the rollup label derived from the
	// per-group review_status counts — the canonical payload no
	// longer ships a connector-wide `review_status` field (it's
	// per-group), so we recompute the operator-facing summary here
	// the same way `meho connector list` does (see deriveRollupLabel).
	staged, enabled, disabled := groupStatusCounts(r.Groups)
	rollup := deriveRollupLabel(staged, enabled, disabled)
	// kind / dispatchable carry server-side defaults, so oapi-codegen
	// types them as optional pointers even though the server always
	// sets them; deref defensively (empty kind / not-dispatchable on a
	// nil, the conservative reading).
	kind := ""
	if r.Kind != nil {
		kind = string(*r.Kind)
	}
	dispatchable := r.Dispatchable != nil && *r.Dispatchable
	fmt.Fprintf(w, "%s (%s/%s/%s) — %s — %s — %d group(s), %d op(s)\n",
		output.SafeText(r.ConnectorId), output.SafeText(r.Product), output.SafeText(r.Version), output.SafeText(r.ImplId),
		rollup, kindCell(kind, dispatchable),
		len(r.Groups), r.TotalOpCount,
	)
	printProvenance(w, r.Provenance)
	// #3102: rows flagged by the needs_reingest detect pass fail every
	// dispatch with invalid_op_schema until the spec is re-ingested.
	// Surface the count loudly here; the per-op flags ride the --json
	// render (ConnectorReviewOp.needs_reingest) for enumeration.
	if r.NeedsReingestOpCount != nil && *r.NeedsReingestOpCount > 0 {
		fmt.Fprintf(w, "\nWARNING: %d op(s) need re-ingest — their stored parameter schemas predate an ingest-parser fix and fail dispatch with invalid_op_schema. Re-ingest the connector's spec to repair in place (enablement, groups, and curation are preserved).\n",
			*r.NeedsReingestOpCount,
		)
	}
	// #3681 / #3870: ungrouped descriptors (group_id IS NULL) never land
	// in any group's op list below, yet dispatch serves the enabled ones.
	// List them after the groups (with their enabled state and safety
	// level) so the review shows the whole op set; this line points the
	// operator at that section.
	hasUngrouped := r.UngroupedOps != nil && len(*r.UngroupedOps) > 0
	if r.UngroupedOpCount != nil && *r.UngroupedOpCount > 0 {
		if r.UngroupedOps == nil {
			// A server from before the list shipped sends the count
			// alone. Say the enabled count is unknown rather than print
			// "0 enabled", which would read as "all disabled".
			fmt.Fprintf(w, "\nUngrouped ops: %d (enabled count unknown — the server did not send the list) — not in any group. `connector enable` covers them (per-op `connector edit-op` can still override individual ones).\n",
				*r.UngroupedOpCount,
			)
		} else {
			fmt.Fprintf(w, "\nUngrouped ops: %d (%d enabled) — not in any group; listed under [ungrouped] below. `connector enable` covers them (per-op `connector edit-op` can still override individual ones).\n",
				*r.UngroupedOpCount, enabledOpCount(*r.UngroupedOps),
			)
		}
	}
	// #3827: stored ingested deletes below the destructive risk level. A
	// row an earlier ingest left weaker than a fresh ingest would make it
	// needs a re-ingest or a per-op `connector edit-op`; the full list
	// (including rows that need no change) rides the --json render.
	printDeleteReview(w, r)
	if len(r.Groups) == 0 && !hasUngrouped {
		fmt.Fprintln(w, "(no groups; the connector has no operations or the grouping pass produced no buckets)")
		return
	}
	for _, g := range r.Groups {
		fmt.Fprintf(w, "\n[%s] %s — review_status=%s — %d op(s)\n",
			output.SafeText(g.GroupKey), output.SafeText(g.Name), output.SafeText(g.ReviewStatus), g.OpCount,
		)
		if g.WhenToUse != "" {
			fmt.Fprintf(w, "  when_to_use: %s\n", output.SafeLines(g.WhenToUse))
		}
		printReviewOps(w, g.Ops)
	}
	if hasUngrouped {
		fmt.Fprintf(w, "\n[ungrouped] — %d op(s)\n", len(*r.UngroupedOps))
		printReviewOps(w, *r.UngroupedOps)
	}
}

// printReviewOps renders a compact one-line-per-op table. Operators with
// a 3000-op vcenter connector cannot scroll through a verbose render;
// --json carries the full descriptions for the "ok now show me
// everything" path. `en` is the install default; `ten` is this
// tenant's own setting for a built-in op (- = the tenant uses `en`).
// `req` is the setting "always wait, also in the web console"; `tok`
// says whether a call made with a token (CLI, REST, MCP, an agent)
// waits for approval (evoila/meho#8170).
func printReviewOps(w io.Writer, ops []api.ConnectorReviewOp) {
	if len(ops) == 0 {
		return
	}
	fmt.Fprintf(w, "  %-42s %-9s %3s %3s %3s %3s  %s\n",
		"op_id", "safety", "req", "tok", "en", "ten", "summary",
	)
	for _, op := range ops {
		fmt.Fprintf(w, "  %-42s %-9s %3s %3s %3s %3s  %s\n",
			truncate(op.OpId, 42),
			output.SafeText(op.SafetyLevel),
			boolFlag(op.RequiresApproval),
			tenantFlag(op.TokenCallWaits), // - when the server sent no answer
			boolFlag(op.IsEnabled),
			tenantFlag(op.TenantEnabled),
			truncate(strDeref(op.Summary), 70),
		)
	}
}

// tenantFlag renders the reading tenant's own on/off setting for a
// built-in op (evoila/meho#5029): Y / . like boolFlag, and - when the
// tenant uses the install default (the `en` column).
func tenantFlag(v *bool) string {
	if v == nil {
		return " - "
	}
	return boolFlag(*v)
}

// enabledOpCount counts the enabled ops in an op list.
func enabledOpCount(ops []api.ConnectorReviewOp) int {
	n := 0
	for _, op := range ops {
		if op.IsEnabled {
			n++
		}
	}
	return n
}

// printDeleteReview renders the review report for stored ingested deletes
// below the destructive risk level (#3827). It prints a count line whenever
// the report has rows, and a WARNING table of the rows that are weaker than
// a fresh ingest would make them (stored posture next to the expected one),
// each with the server's reason under it. The advice comes only from that
// reason.
func printDeleteReview(w io.Writer, r *api.ConnectorReviewPayload) {
	if r.DeleteOpsBelowDestructive == nil || len(*r.DeleteOpsBelowDestructive) == 0 {
		return
	}
	rows := *r.DeleteOpsBelowDestructive
	needing := 0
	if r.DeleteOpsNeedingCorrectionCount != nil {
		needing = *r.DeleteOpsNeedingCorrectionCount
	}
	fmt.Fprintf(w, "\nDeletes below destructive: %d stored op(s), %d need(s) correction.\n",
		len(rows), needing,
	)
	if needing == 0 {
		fmt.Fprintln(w, "  All of them wait for approval. Use --json for the full list.")
		return
	}
	fmt.Fprintln(w, "WARNING: these stored ops are weaker than a fresh ingest would make them. What to do is under each op.")
	fmt.Fprintf(w, "  %-60s %-9s %3s  %-11s %3s\n",
		"op_id", "stored", "req", "expected", "req",
	)
	for _, op := range rows {
		if !op.NeedsCorrection {
			continue
		}
		fmt.Fprintf(w, "  %-60s %-9s %3s  %-11s %3s\n",
			truncate(op.OpId, 60),
			output.SafeText(op.SafetyLevel),
			boolFlag(op.RequiresApproval),
			output.SafeText(op.ExpectedSafetyLevel),
			boolFlag(op.ExpectedRequiresApproval),
		)
		fmt.Fprintf(w, "      %s\n", output.SafeText(op.Reason))
	}
}

// printProvenance renders the per-spec ingest provenance (#2291) so an
// operator can tell a vendor artifact from a hand-mutated one before
// enabling reads: the fetched/inline/shipped origin, the audit uri, a
// short sha256 prefix over the raw bytes, who ingested it, and when. A
// connector ingested before the provenance table landed carries no
// rows; we say so explicitly rather than render a blank section.
func printProvenance(w io.Writer, provenance *[]api.ConnectorReviewProvenance) {
	if provenance == nil || len(*provenance) == 0 {
		fmt.Fprintln(w, "  provenance: unknown (pre-provenance) — ingested before provenance was recorded")
		return
	}
	fmt.Fprintf(w, "\nprovenance — %d spec(s):\n", len(*provenance))
	fmt.Fprintf(w, "  %-8s %-19s %-14s %s\n", "origin", "sha256", "operator", "uri")
	for _, p := range *provenance {
		operator := "—"
		if p.OperatorSub != nil && *p.OperatorSub != "" {
			operator = *p.OperatorSub
		}
		fmt.Fprintf(w, "  %-8s %-19s %-14s %s\n",
			output.SafeText(p.Origin),
			truncate(p.Sha256, 19),
			truncate(operator, 14),
			output.SafeText(p.Uri),
		)
	}
}

// groupStatusCounts buckets the per-group review_status values for a
// connector-wide rollup. Returned in (staged, enabled, disabled) order.
// Unknown values (e.g. a future enum addition) are silently dropped —
// the rollup label falls back to "mixed" when the buckets don't
// reconcile cleanly, which is the right operator-facing answer for
// an unrecognised state anyway.
func groupStatusCounts(groups []api.ConnectorReviewGroup) (staged, enabled, disabled int) {
	for _, g := range groups {
		switch g.ReviewStatus {
		case "staged":
			staged++
		case "enabled":
			enabled++
		case "disabled":
			disabled++
		}
	}
	return staged, enabled, disabled
}

// boolFlag renders a bool as a compact tristate-friendly cell for
// the review table. Y / . is loud-on-true / quiet-on-false so a
// glance picks out the operators-need-approval ops.
func boolFlag(v bool) string {
	if v {
		return " Y "
	}
	return " . "
}

// strDeref returns *s or empty when s is nil. Same shape as the
// operation sibling's helper; duplicated to avoid an import cycle.
func strDeref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
