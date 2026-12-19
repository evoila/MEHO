// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"context"
	"fmt"
	"io"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/backplane"
	"github.com/evoila/meho/cli/internal/cmd/workref"
	"github.com/evoila/meho/cli/internal/output"
)

// newListCmd returns the `meho approvals list` command.
//
//	meho approvals list [--status pending|approved|rejected|expired|all] [--outcome-unknown] [--filter-work-ref REF] [--order oldest|newest] [--limit N] [--offset N] [--json] [--backplane <url>]
//
// Role: operator. Lists approval requests for the operator's tenant via
// GET /api/v1/approvals: newest first, or oldest first with
// --order oldest. With --filter-work-ref the default is oldest first (#3596), so
// a chain of requests under one change ticket reads in the order it was
// sent.
func newListCmd() *cobra.Command {
	var (
		statusFilter      string
		outcomeUnknown    bool
		workRef           string
		order             string
		limit             int
		offset            int
		jsonOut           bool
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List approval requests in your tenant",
		Long: "list calls GET /api/v1/approvals and renders approval " +
			"requests in the operator's tenant, newest first. By " +
			"default it shows only pending requests: the ones that " +
			"wait for a decision. Use --status all to see requests in " +
			"every state, or --status approved|rejected|expired for " +
			"one state. --filter-work-ref filters to the requests " +
			"authorised by an external change ticket (whole id; white space at the ends is ignored, " +
			"e.g. gh:evoila/meho#1). --order oldest|newest picks the " +
			"sort; the default is newest first, or oldest first when " +
			"--filter-work-ref is set, so the steps of one change ticket read " +
			"in the order they were sent. --limit caps how many requests " +
			"come back (1..500; 500 when omitted). When more requests " +
			"match than came back, a note on stderr gives the --offset " +
			"of the next page. --offset " +
			"skips that many requests first. --json emits the raw " +
			"JSON array for jq pipelines.\n\n" +
			"--outcome-unknown lists the approved changes whose outcome " +
			"MEHO does not know and that nobody marked as checked: the run " +
			"ended uncertain, or its latest run started more than the set " +
			"minutes ago and stored no result. The server setting " +
			"APPROVAL_OUTCOME_UNKNOWN_AFTER_MINUTES sets the minutes (15 by " +
			"default). Do not run these again: check the target, " +
			"then record what you found with `meho approvals mark-checked`. " +
			"It cannot be combined with --status.\n\n" +
			"The APPROVE column says whether you may approve each " +
			"pending request. MEHO works this out with the same checks " +
			"as the approve: yes; yes:own_change (your own change, " +
			"which your role may approve: a " +
			"self-approval); " +
			"no:own_change (your own change, which your role may not " +
			"approve at its level); no:wrong_group (your role may not approve " +
			"this change at its level" +
			"); no:role_too_low (the operation needs a higher role than " +
			"yours); no:rights_change (a change of rights: your role may not " +
			"approve it, or it needs a click in the web console); " +
			"no:no_approval_access (your role decides no approval request); " +
			"no:not_a_person (only a person approves); " +
			"no:policy_not_readable (a stored policy cannot be read: only " +
			"a Platform Admin decides). " +
			"A request that is not pending shows -. " +
			"In --json the same answer is may_approve and " +
			"may_approve_reason.",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runList(cmd, listOpts{
				StatusFilter:      statusFilter,
				OutcomeUnknown:    outcomeUnknown,
				WorkRef:           workref.Filter(cmd, workRef),
				Order:             order,
				Limit:             limit,
				Offset:            offset,
				JSONOut:           jsonOut,
				BackplaneOverride: backplaneOverride,
			})
		},
	}
	cmd.Flags().StringVar(&statusFilter, "status", "",
		"filter by status: pending, approved, rejected, expired, withdrawn, all (default: pending)")
	cmd.Flags().BoolVar(&outcomeUnknown, "outcome-unknown", false,
		"list approved changes whose outcome MEHO does not know, for you to check")
	cmd.Flags().StringVar(&workRef, workref.FilterFlag, "",
		"filter by ticket id (whole id; white space at the ends is ignored)")
	cmd.Flags().StringVar(&order, "order", "",
		"sort order: oldest or newest (default: newest; oldest when --filter-work-ref is set)")
	// 0 means "not set": the flag is then left off the request and the
	// server applies its default (500 requests, no offset).
	cmd.Flags().IntVar(&limit, "limit", 0,
		"max requests to return (1..500; 500 when omitted)")
	cmd.Flags().IntVar(&offset, "offset", 0,
		"skip this many requests first (default 0)")
	cmd.Flags().BoolVar(&jsonOut, "json", false,
		"emit raw JSON array instead of the human table")
	cmd.Flags().StringVar(&backplaneOverride, "backplane", "",
		"backplane URL (defaults to the URL from `meho login`)")
	return cmd
}

type listOpts struct {
	StatusFilter      string
	OutcomeUnknown    bool
	WorkRef           string
	Order             string
	Limit             int
	Offset            int
	JSONOut           bool
	BackplaneOverride string
}

func runList(cmd *cobra.Command, opts listOpts) error {
	validStatuses := map[string]bool{
		"pending": true, "approved": true, "rejected": true, "expired": true,
		"withdrawn": true, "all": true,
	}
	if opts.StatusFilter != "" && !validStatuses[opts.StatusFilter] {
		return output.RenderError(
			cmd.ErrOrStderr(),
			output.Unexpected(fmt.Sprintf(
				"--status must be one of: pending, approved, rejected, expired, withdrawn, all; got %q",
				opts.StatusFilter,
			)),
			opts.JSONOut,
		)
	}
	if opts.OutcomeUnknown && opts.StatusFilter != "" {
		return output.RenderError(
			cmd.ErrOrStderr(),
			output.Unexpected("--outcome-unknown cannot be combined with --status"),
			opts.JSONOut,
		)
	}
	if opts.Order != "" && opts.Order != "oldest" && opts.Order != "newest" {
		return output.RenderError(
			cmd.ErrOrStderr(),
			output.Unexpected(fmt.Sprintf("--order must be oldest or newest; got %q", opts.Order)),
			opts.JSONOut,
		)
	}
	if opts.Limit < 0 || opts.Limit > 500 {
		return output.RenderError(
			cmd.ErrOrStderr(),
			output.Unexpected(fmt.Sprintf("--limit must be between 1 and 500; got %d", opts.Limit)),
			opts.JSONOut,
		)
	}
	if opts.Offset < 0 {
		return output.RenderError(
			cmd.ErrOrStderr(),
			output.Unexpected(fmt.Sprintf("--offset must be non-negative; got %d", opts.Offset)),
			opts.JSONOut,
		)
	}
	backplaneURL, err := backplane.Resolve(opts.BackplaneOverride)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), backplane.ClassifyError(err), opts.JSONOut)
	}
	client, cerr := newAuthedClient(cmd.Context(), cmd, backplaneURL, opts.JSONOut)
	if cerr != nil {
		return cerr
	}
	items, more, err := fetchList(cmd.Context(), client, opts)
	if err != nil {
		return routeRequestError(cmd, backplaneURL, err, opts.JSONOut)
	}
	if items == nil {
		// Defensive: a 2xx with a missing JSON200 means the server's
		// response didn't decode against ApprovalRequestView (schema
		// drift). The OpenAPI freshness gate catches new fields; a
		// `nil` JSON200 here would mean the FastAPI side returned
		// 200 with a body that doesn't match the spec — unexpected.
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected("backplane returned 200 OK but no JSON body decoded against ApprovalRequestView"),
			opts.JSONOut,
		)
	}
	if more {
		fmt.Fprintf(cmd.ErrOrStderr(),
			"note: more requests match; see the next page with --offset %d\n",
			opts.Offset+len(items))
	}
	if opts.JSONOut {
		return output.PrintJSON(cmd.OutOrStdout(), items)
	}
	if opts.OutcomeUnknown {
		printOutcomeUnknownTable(cmd.OutOrStdout(), items, opts.Offset)
		return nil
	}
	printListTable(cmd.OutOrStdout(), items, opts.StatusFilter, opts.WorkRef, opts.Offset)
	return nil
}

// fetchList drives the typed-client `ListApprovalsApiV1ApprovalsGet`
// endpoint with a one-shot 401-retry around the underlying
// AuthedClient's refresh path (mirrors `AuthedClient.GetHealth`'s
// pattern in client.go). Non-2xx responses are returned as
// `*httpResponseError` so the caller can route them through
// `renderHTTPStatus`; transport-layer errors return verbatim. more is
// true when the server says more requests match than the page holds
// (the moreResultsHeader header).
func fetchList(
	ctx context.Context,
	client *api.AuthedClient,
	opts listOpts,
) ([]api.ApprovalRequestView, bool, error) {
	params := &api.ListApprovalsApiV1ApprovalsGetParams{}
	if opts.StatusFilter != "" {
		s := opts.StatusFilter
		params.Status = &s
	}
	if opts.WorkRef != "" {
		w := opts.WorkRef
		params.WorkRef = &w
	}
	if opts.OutcomeUnknown {
		u := true
		params.OutcomeUnknown = &u
	}
	if order := listOrder(opts); order != "" {
		o := api.ListApprovalsApiV1ApprovalsGetParamsOrder(order)
		params.Order = &o
	}
	if opts.Limit > 0 {
		l := opts.Limit
		params.Limit = &l
	}
	if opts.Offset > 0 {
		o := opts.Offset
		params.Offset = &o
	}
	resp, err := client.ListApprovalsApiV1ApprovalsGetWithResponse(ctx, params)
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode() == 401 {
		if rerr := client.Refresh(ctx); rerr != nil {
			return nil, false, rerr
		}
		resp, err = client.ListApprovalsApiV1ApprovalsGetWithResponse(ctx, params)
		if err != nil {
			return nil, false, err
		}
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return nil, false, &httpResponseError{statusCode: resp.StatusCode(), body: resp.Body}
	}
	more := resp.HTTPResponse != nil && resp.HTTPResponse.Header.Get(moreResultsHeader) == "true"
	if resp.JSON200 == nil {
		return nil, more, nil
	}
	return *resp.JSON200, more, nil
}

// moreResultsHeader is the response header the server sets to "true" when
// more requests match than the page holds.
const moreResultsHeader = "X-Meho-More-Results"

// listOrder returns the order to send: --order when set, else "oldest"
// when --filter-work-ref is set (the steps of one change ticket in the order
// they were sent, #3596), else "" so the server keeps its newest-first
// default.
func listOrder(opts listOpts) string {
	if opts.Order != "" {
		return opts.Order
	}
	if opts.WorkRef != "" {
		return "oldest"
	}
	return ""
}

// printListTable renders the list as a compact table.
// Columns: ID, STATUS, RUN, APPROVE, CONNECTOR, OP, PRINCIPAL, WORK-REF,
// SESSION, CREATED. SESSION is the first 8 characters of the id of the
// session that parked the request; --json has the whole id.
// RUN (#3543) says whether an approved request ran and how it ended, so a
// run that failed after the approval does not look like a plain
// "approved". APPROVE (#3329) says whether the caller may approve the
// request, as the server worked it out.
// statusFilter, workRef and offset are the --status, --filter-work-ref and
// --offset values; an empty list names them, so an empty default
// (pending-only) list, an empty match for one change ticket, or an empty
// page past the end is not read as "no requests at all".
func printListTable(w io.Writer, items []api.ApprovalRequestView, statusFilter, workRef string, offset int) {
	if len(items) == 0 {
		fmt.Fprintln(w, emptyListMessage(statusFilter, workRef, offset))
		return
	}
	fmt.Fprintf(w, "%-36s %-9s %-11s %-23s %-24s %-32s %-20s %-24s %-8s %s\n",
		"ID", "STATUS", "RUN", "APPROVE", "CONNECTOR", "OP", "PRINCIPAL", "WORK-REF", "SESSION", "CREATED")
	for _, e := range items {
		fmt.Fprintf(w, "%-36s %-9s %-11s %-23s %-24s %-32s %-20s %-24s %-8s %s\n",
			e.Id.String(),
			output.SafeText(string(e.Status)),
			output.SafeText(viewRunLabel(&e)),
			output.SafeText(approveRightLabel(e.MayApprove, e.MayApproveReason)),
			truncate(output.SafeText(e.ConnectorId), 24),
			truncate(output.SafeText(e.OpId), 32),
			truncate(requesterScanLabel(e.PrincipalSub, e.PrincipalName, e.PrincipalKind), 20),
			truncate(dashIfEmpty(output.SafeText(derefString(e.WorkRef))), 24),
			sessionLabel(e.AgentSessionId),
			output.SafeText(e.CreatedAt),
		)
	}
	fmt.Fprintf(w, "\nShowing %d.\n", len(items))
}

// sessionLabel returns the first 8 characters of the session id, or "-"
// when the request has none.
func sessionLabel(id *uuid.UUID) string {
	if id == nil {
		return "-"
	}
	return id.String()[:8]
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// emptyListMessage says which state filter, change ticket and offset
// gave the empty list and how to see more. The server lists only pending
// requests when --status is not set. With --filter-work-ref, only requests for
// that change ticket count, so the hint is to drop the filter. With an
// offset, the page is empty because the offset skipped every match, so
// the hint is a smaller --offset.
func emptyListMessage(statusFilter, workRef string, offset int) string {
	state := statusFilter + " "
	switch statusFilter {
	case "all":
		state = ""
	case "":
		state = "pending "
	}
	ticket := ""
	if workRef != "" {
		ticket = fmt.Sprintf(" for change ticket %q", workRef)
	}
	if offset > 0 {
		return fmt.Sprintf(
			"no %sapproval requests%s after skipping %d (this page is empty; use a smaller --offset)",
			state, ticket, offset,
		)
	}
	if workRef != "" {
		if statusFilter == "all" {
			return fmt.Sprintf("no approval requests%s (remove --filter-work-ref to see every request)", ticket)
		}
		return fmt.Sprintf(
			"no %sapproval requests%s (use --status all or remove --filter-work-ref to see more)",
			state, ticket,
		)
	}
	if statusFilter == "all" {
		return "no approval requests in this tenant"
	}
	return fmt.Sprintf("no %sapproval requests (use --status all to see every request)", state)
}

// truncate cuts s to maxLen runes, appending an ellipsis on truncation.
func truncate(s string, maxLen int) string {
	if maxLen < 1 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	return string(runes[:maxLen-1]) + "…"
}
