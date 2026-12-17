// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package operation

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/backplane"
	"github.com/evoila/meho/cli/internal/output"
)

// PreviewResult mirrors the backend preview envelope — the
// `dict[str, Any]` returned by POST /api/v1/operations/preview
// (:func:`preview_operation`). Hand-written for the same reason as
// CallResult / ResultQueryResult: the FastAPI route types its return as
// `dict[str, Any]`, so the oapi-codegen generator emits
// `*map[string]interface{}` with no typed model worth using.
//
// On `status="ok"` the envelope carries the literal would-be request
// (`method` / `resolved_path` / `query` / `redacted_body`) plus the
// `preview_hash` (#3197) — the stable binding a caller presents on the
// subsequent governed `call_operation` of a `destructive`-tier op. Every
// preview whose op resolved also carries `safety_level`,
// `requires_approval`, `policy_verdict` and `policy_reason` (#3973 /
// #4923), so the operator sees before the real call whether it runs at
// once, waits for approval, or is refused. On
// `status="error"` / `status="unavailable"` the `error` string and the
// `extras.error_code` describe why no preview (and no hash) was produced.
// `query` / `redacted_body` / `extras` stay `json.RawMessage` so the
// renderer pretty-prints them without imposing a per-vendor shape.
//
// A destructive or approval-gated typed/composite op previews as
// `method="COMPOSITE"` (#3198 / #3312). Its envelope carries the plan as
// `proposed_effect` when the plan can be built without the target, and
// `plan_shown` / `plan_note` say when it cannot (#4028). Kept here so
// `--json` does not drop them.
type PreviewResult struct {
	Status       string          `json:"status"`
	OpID         string          `json:"op_id"`
	ConnectorID  string          `json:"connector_id"`
	SourceKind   string          `json:"source_kind"`
	Method       string          `json:"method"`
	ResolvedPath string          `json:"resolved_path"`
	Query        json.RawMessage `json:"query,omitempty"`
	RedactedBody json.RawMessage `json:"redacted_body,omitempty"`
	PreviewHash  string          `json:"preview_hash"`
	// SafetyLevel / RequiresApproval / PolicyVerdict / PolicyReason are
	// absent when the op did not resolve and on older backplanes, so all
	// four stay optional.
	SafetyLevel string `json:"safety_level,omitempty"`
	// RegisteredLevel is the level of the operation's own row; SafetyLevel
	// is then the level in force (#8077). Absent on older backplanes.
	RegisteredLevel  string  `json:"registered_level,omitempty"`
	RequiresApproval *bool   `json:"requires_approval,omitempty"`
	PolicyVerdict    string  `json:"policy_verdict,omitempty"`
	PolicyReason     *string `json:"policy_reason,omitempty"`
	// ProposedEffect is the plan of what the op will change (#4028).
	ProposedEffect json.RawMessage `json:"proposed_effect,omitempty"`
	// PlanShown is nil on an ingested preview, which has no plan slot.
	PlanShown *bool           `json:"plan_shown,omitempty"`
	PlanNote  string          `json:"plan_note,omitempty"`
	Error     *string         `json:"error"`
	Extras    json.RawMessage `json:"extras,omitempty"`
}

// newPreviewCmd returns the `meho operation preview` command — the
// read-only diagnosis sibling of `meho operation call`, and the CLI
// twin of the MCP `preview_operation` tool. It is the operator's only
// way to obtain the `preview_hash` the destructive tier requires
// (#3197): a `safety_level='destructive'` op refuses to dispatch
// without a `--preview-hash` from a prior preview of the identical
// (connector_id, op_id, target, params).
//
// CLI shape:
//
//	meho operation preview <connector_id> <op_id> \
//	  [--target <name>]                        # target name (required for ops that read a target)
//	  [--params '<json>' | @<file>]            # operation params (object)
//	  [--json]                                 # machine-readable output
//	  [--backplane <url>]                      # override the backplane URL
//
// Exit codes mirror `meho operation call`'s gate-failed semantic — a
// preview resolves the SAME op + target + params but never sends the
// request, so operator-input faults ride the envelope, not transport:
//   - 0   preview resolved (status == "ok") — the `preview_hash` is printed
//   - 1   preview reported status == "error" or status == "unavailable"
//     (unknown op, invalid params, or a typed/composite op with no
//     literal HTTP request to preview)
//   - 2   auth_expired
//   - 3   unreachable
//   - 4   unexpected response shape (incl. unknown / missing status)
func newPreviewCmd() *cobra.Command {
	var (
		targetName        string
		paramsFlag        string
		jsonOut           bool
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "preview <connector_id> <op_id>",
		Short: "Resolve an op to its would-be request + preview_hash, without sending",
		Long: "preview invokes POST /api/v1/operations/preview — the read-only " +
			"diagnosis sibling of `meho operation call` and the CLI twin of the " +
			"MCP `preview_operation` tool. It resolves the SAME op + target + " +
			"params a real call would, then returns the literal would-be HTTP " +
			"request (`method` / `resolved_path` / `query` / redacted `body`) " +
			"and a `preview_hash` INSTEAD of dispatching. Nothing is sent and " +
			"the operation does not run, so no audit row is written for it. " +
			"The HTTP request itself is audited like any other request: by " +
			"default it writes one request row " +
			"(`http.post:/api/v1/operations/preview`). With " +
			"AUDIT_WRAPPER_ROWS_RETIRED=true it writes no row, unless the " +
			"request is refused.\n\n" +
			"The `preview_hash` is the binding the destructive tier requires " +
			"(#3197): a `safety_level='destructive'` op refuses to dispatch " +
			"unless `meho operation call` carries a `--preview-hash` from a " +
			"prior preview of the IDENTICAL (connector_id, op_id, target, " +
			"params). Run this first, then pass the printed hash to `call`.\n\n" +
			"--target and --params mirror `operation call` exactly. Operator-" +
			"input faults (unknown op, invalid params, unresolvable target) ride " +
			"the envelope as `status=\"error\"` — HTTP is 200. A typed/composite " +
			"op with no single literal HTTP request to preview comes back " +
			"`status=\"unavailable\"` (a destructive or approval-gated " +
			"typed/composite op is the exception — it previews a param-bound " +
			"request tuple). An approval-gated typed/composite op that writes, " +
			"makes, reads or uses a credential and is not destructive (for " +
			"example `vault.kv.put`) is not previewable and stays " +
			"`status=\"unavailable\"`, so its secret params never surface. " +
			"`targets.register` at its built-in risk level stays " +
			"`status=\"unavailable\"` too. " +
			"With the backplane switch `PREVIEW_TYPED_WRITES` on (off by " +
			"default), every typed/composite write previews, also one that " +
			"waits for approval only for some callers. Two kinds stay " +
			"`status=\"unavailable\"` and give no hash. One is a " +
			"typed/composite op that writes, makes, reads or uses a credential, " +
			"is not destructive and has no safe preview of its own. The other " +
			"is a typed op marked `safe` that needs no approval, also when it " +
			"writes. A typed/composite op that writes, makes, reads or uses a " +
			"credential and has its own safe " +
			"preview gives a hash and never the params; it shows its plan only " +
			"when that preview builds one.\n\n" +
			"When the real call would be refused because the target's version " +
			"is outside what the connector's catalog supports, and no other " +
			"catalog of the same connector serves it, the preview is refused " +
			"too: `status=\"error\"` with `extras.error_code` " +
			"`unqualified_target_version` and the same reason the call gives. " +
			"It has no `preview_hash`.\n\n" +
			"For such an op the preview prints the plan of what will change " +
			"(`proposed_effect`) when the plan can be built without contacting " +
			"the target. When the plan needs the target, the preview says so: " +
			"the plan is built when you send the call and is shown on the " +
			"approval request.\n\n" +
			"Every other preview whose op resolved also says the risk level and what " +
			"MEHO would do with this call for you and this target: run it at " +
			"once, wait for approval, or refuse it. The " +
			"decision is made the same way `meho operation call` makes it, but " +
			"nothing is written. With --json the fields are `safety_level` " +
			"(the level in force), `registered_level`, " +
			"`requires_approval`, `policy_verdict` and `policy_reason`.",
		Args:          cobra.ExactArgs(2),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPreview(cmd, previewOptions{
				ConnectorID:       args[0],
				OpID:              args[1],
				TargetName:        targetName,
				ParamsFlag:        paramsFlag,
				JSONOut:           jsonOut,
				BackplaneOverride: backplaneOverride,
			})
		},
	}
	cmd.Flags().StringVar(&targetName, "target", "",
		"target slug to resolve against (required for ops that read a target)")
	cmd.Flags().StringVar(&paramsFlag, "params", "",
		"operation params as inline JSON or @<file>; omitted means no params")
	cmd.Flags().BoolVar(&jsonOut, "json", false,
		"emit the full preview envelope as JSON instead of the human render")
	cmd.Flags().StringVar(&backplaneOverride, "backplane", "",
		"backplane URL to query (defaults to the URL recorded by the most recent `meho login`)")
	return cmd
}

type previewOptions struct {
	ConnectorID       string
	OpID              string
	TargetName        string
	ParamsFlag        string
	JSONOut           bool
	BackplaneOverride string
}

func runPreview(cmd *cobra.Command, opts previewOptions) error {
	backplaneURL, err := backplane.Resolve(opts.BackplaneOverride)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), backplane.ClassifyError(err), opts.JSONOut)
	}
	params, err := loadParamsFlag(opts.ParamsFlag)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected(err.Error()), opts.JSONOut)
	}
	client, err := newAuthedClient(cmd.Context(), backplaneURL)
	if err != nil {
		return renderRequestError(cmd, backplaneURL, err, opts.JSONOut)
	}
	result, err := postPreview(cmd.Context(), client, opts, params)
	if err != nil {
		return renderRequestError(cmd, backplaneURL, err, opts.JSONOut)
	}
	// Classify status BEFORE rendering, mirroring `operation call`. The
	// preview envelope's three valid values are "ok" / "error" /
	// "unavailable" (see `_request_preview.py`); anything else is a
	// malformed response — surface as unexpected_response (exit 4)
	// without printing the envelope first, so --json never emits two
	// objects on stdout.
	switch result.Status {
	case "ok", "error", "unavailable":
		// fall through to rendering + exit-code branching below.
	default:
		return output.RenderError(
			cmd.ErrOrStderr(),
			output.Unexpected(fmt.Sprintf(
				"backplane returned invalid preview status %q (expected one of: ok / error / unavailable)",
				result.Status,
			)),
			opts.JSONOut,
		)
	}
	if opts.JSONOut {
		if err := output.PrintJSON(cmd.OutOrStdout(), result); err != nil {
			return err
		}
	} else {
		printPreviewResult(cmd.OutOrStdout(), opts.ConnectorID, opts.OpID, result)
	}
	// "ok" → success (exit 0). "error" / "unavailable" → exit 1 via
	// errOpError so shell pipelines see the gate-failed signal, same as
	// `operation call`.
	if result.Status == "ok" {
		return nil
	}
	return errOpError
}

// postPreview constructs the typed PreviewOperationBody, picks the bare-
// string target shape via FromPreviewOperationBodyTarget0 when --target
// is supplied (mirroring postCall — the CLI never needs the dict-shape
// override), and issues the POST through the generated *WithResponse
// helper. The 401-refresh dance mirrors postCall.
func postPreview(
	ctx context.Context,
	client operationsAPI,
	opts previewOptions,
	params map[string]any,
) (*PreviewResult, error) {
	body := api.PreviewOperationBody{
		ConnectorId: opts.ConnectorID,
		OpId:        opts.OpID,
	}
	if opts.TargetName != "" {
		var target api.PreviewOperationBody_Target
		if err := target.FromPreviewOperationBodyTarget0(opts.TargetName); err != nil {
			return nil, fmt.Errorf("encode target: %w", err)
		}
		body.Target = &target
	}
	if params != nil {
		p := params
		body.Params = &p
	}
	apiParams := &api.PostPreviewApiV1OperationsPreviewPostParams{}
	resp, err := client.PostPreviewApiV1OperationsPreviewPostWithResponse(ctx, apiParams, body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() == http.StatusUnauthorized {
		if rerr := client.Refresh(ctx); rerr != nil {
			return nil, rerr
		}
		resp, err = client.PostPreviewApiV1OperationsPreviewPostWithResponse(ctx, apiParams, body)
		if err != nil {
			return nil, err
		}
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, classifyNon2xx(resp.HTTPResponse, resp.Body)
	}
	var out PreviewResult
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("decode preview response: %w", err)
	}
	return &out, nil
}

// printPreviewResult renders a PreviewResult as a human-readable header
// line plus the resolved-request projection, then prints the
// `preview_hash` prominently with the ready-to-paste `call` hint — that
// hash is the whole point of the verb (#3197). --json carries the raw
// envelope instead.
func printPreviewResult(w io.Writer, connectorID, opID string, r *PreviewResult) {
	fmt.Fprintf(w, "%s %s — status=%s (source_kind=%s)\n",
		connectorID, opID, output.SafeText(r.Status), output.SafeText(r.SourceKind))
	if line := policyLine(r); line != "" {
		fmt.Fprintln(w, output.SafeText(line))
	}
	if r.Status != "ok" {
		// status == "error" / "unavailable": surface the reason + extras.
		if r.Error != nil && *r.Error != "" {
			fmt.Fprintf(w, "meho: preview %s: %s\n", output.SafeText(r.Status), output.SafeLines(*r.Error))
		}
		if len(r.Extras) > 0 && string(r.Extras) != "null" {
			fmt.Fprintln(w, "extras:")
			printPrettyOrRaw(w, r.Extras)
		}
		return
	}
	fmt.Fprintf(w, "  method:        %s\n", output.SafeText(r.Method))
	fmt.Fprintf(w, "  resolved_path: %s\n", output.SafeText(r.ResolvedPath))
	if len(r.Query) > 0 && string(r.Query) != "null" {
		fmt.Fprintln(w, "  query:")
		printPrettyOrRaw(w, r.Query)
	}
	if len(r.RedactedBody) > 0 && string(r.RedactedBody) != "null" {
		fmt.Fprintln(w, "  body (redacted):")
		printPrettyOrRaw(w, r.RedactedBody)
	}
	if len(r.ProposedEffect) > 0 && string(r.ProposedEffect) != "null" {
		fmt.Fprintln(w, "  plan (proposed_effect):")
		printPrettyOrRaw(w, r.ProposedEffect)
		// A dry run that did not check every part gives a plan and a note.
		if r.PlanShown != nil && !*r.PlanShown {
			fmt.Fprintln(w, "  plan: not complete in this preview")
			if r.PlanNote != "" {
				fmt.Fprintf(w, "    %s\n", output.SafeText(r.PlanNote))
			}
		}
	} else if r.PlanShown != nil && !*r.PlanShown {
		fmt.Fprintln(w, "  plan: not shown in this preview")
		if r.PlanNote != "" {
			fmt.Fprintf(w, "    %s\n", output.SafeText(r.PlanNote))
		}
	}
	// The hash is the load-bearing output — print it prominently, last,
	// with the exact flag to thread it into a governed call.
	fmt.Fprintf(w, "\npreview_hash: %s\n", output.SafeText(r.PreviewHash))
	fmt.Fprintf(w,
		"  → pass to a governed dispatch: meho operation call %s %s --preview-hash %s [--target … --params …]\n",
		connectorID, opID, output.SafeText(r.PreviewHash))
}

// policyLine is the one plain line that says the risk level and what MEHO
// would do with this call (#4923): "Risk level: dangerous. This call waits
// for approval." It is empty when the
// backplane sent no risk level (the op did not resolve, or an older
// backplane). Without a policy_verdict (an older backplane that only sent
// requires_approval, #3973) the line falls back to the approval flag.
//
// The level in the line is the level in force of this call. An operation
// can be registered at one level and count at a higher one for this call,
// for example a multi-step operation with a write step. The approval card
// shows the level in force, so the line shows it too, and names the
// registered level next to it when the two differ. The backplane sends
// the level in force in safety_level and the registered level in
// registered_level (#8077). An older backplane sends only the registered
// level, and the level in force only in the reason of the policy gate.
func policyLine(r *PreviewResult) string {
	if r.SafetyLevel == "" {
		return ""
	}
	inForce, registered := r.SafetyLevel, r.RegisteredLevel
	if registered == "" {
		inForce, registered = levelInForce(r.PolicyReason), r.SafetyLevel
	}
	line := "Risk level: " + registered + "."
	if inForce != "" && inForce != registered {
		line = "Risk level: " + inForce + " (registered at " + registered + ")."
	}
	switch r.PolicyVerdict {
	case "auto-execute":
		return line + " This call runs at once."
	case "needs-approval":
		return line + waitsForApproval
	case "deny":
		if r.PolicyReason != nil && *r.PolicyReason != "" {
			return line + " This call is refused: " + *r.PolicyReason
		}
		return line + " This call is refused."
	}
	if r.RequiresApproval != nil && *r.RequiresApproval {
		return line + waitsForApproval
	}
	return line
}

// levelInForcePattern finds the level in force in the reason text of the
// policy gate: "... (level in force: dangerous; code_level; rule ...)".
var levelInForcePattern = regexp.MustCompile(`\(level in force: (safe|caution|dangerous|destructive); `)

// levelInForce is the level in force that the policy reason names, or ""
// when there is no reason or it names none (a call that runs at once, or
// an older backplane).
func levelInForce(reason *string) string {
	if reason == nil {
		return ""
	}
	found := levelInForcePattern.FindStringSubmatch(*reason)
	if found == nil {
		return ""
	}
	return found[1]
}

// waitsForApproval says only that the call waits. Who may approve depends
// on the caller's role and the approve rule of the backplane, and the
// preview answer does not carry it. So the line names no approver.
const waitsForApproval = " This call waits for approval."

// printPrettyOrRaw pretty-prints a JSON fragment, falling back to the
// raw bytes when it does not parse. Shared by the query / body / extras
// slots of the preview render.
func printPrettyOrRaw(w io.Writer, raw json.RawMessage) {
	pretty, err := prettyJSON(raw)
	if err == nil {
		fmt.Fprintln(w, output.SafeLines(pretty))
	} else {
		fmt.Fprintln(w, output.SafeLines(string(raw)))
	}
}
