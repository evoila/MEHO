// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"bufio"
	"errors"
	"fmt"
	"io"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/auth"
	"github.com/evoila/meho/cli/internal/backplane"
	"github.com/evoila/meho/cli/internal/output"
)

// Outcomes of one request of a several-ids approve.
const (
	manyApproved    = "approved"
	manySkipped     = "skipped"
	manyNotApproved = "not_approved"
)

// manyResult is one request of a several-ids approve, for --json.
type manyResult struct {
	ID      string                   `json:"id"`
	Outcome string                   `json:"outcome"`
	Detail  string                   `json:"detail,omitempty"`
	Request *api.ApprovalRequestView `json:"request,omitempty"`
	// decided is the /decide answer; it says whether the approve was a
	// self-approval (#3329). The --json output has the same facts in
	// request (reviewed_by and principal_sub).
	decided *api.DecideResponseBody
}

// runApproveMany approves several requests in one run, with one approval
// sign-in (#5515). It shows each request and asks for a yes for each
// one: each approval is a separate decision about one request. A request
// that the person does not say yes to is skipped. A request that runs a
// script is never asked about here: the line says to approve it with its
// own id. From a terminal, such a request and a request that is not
// pending are skipped and the run goes on. When the answers do not come
// from a terminal (a pipe or a file), the run stops at the first request
// it cannot ask, so that no answer reaches another request. The run
// stops at a request whose read fails or does not give that request: it
// prints every result so far, says that no decision was sent for that
// request and the ones after it, and ends with the error of the read. The
// run also stops at the first request MEHO refuses.
func runApproveMany(cmd *cobra.Command, idArgs []string, reason string, jsonOut bool, backplaneOverride string) error {
	ids := make([]uuid.UUID, 0, len(idArgs))
	seen := make(map[uuid.UUID]bool, len(idArgs))
	for _, a := range idArgs {
		id, err := parseRequestID(a)
		if err != nil {
			return output.RenderError(cmd.ErrOrStderr(), output.Unexpected(err.Error()), jsonOut)
		}
		if seen[id] {
			return output.RenderError(cmd.ErrOrStderr(), output.Usage(fmt.Sprintf(
				"the id %s is given twice. Give each id once. Nothing was approved.", id)), jsonOut)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	backplaneURL, err := backplane.Resolve(backplaneOverride)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), backplane.ClassifyError(err), jsonOut)
	}
	client, cerr := newAuthedClient(cmd.Context(), cmd, backplaneURL, jsonOut)
	if cerr != nil {
		return cerr
	}

	ctx := cmd.Context()
	signIn := newApprovalSignIn(client, cmd.ErrOrStderr())
	in := bufio.NewReader(cmd.InOrStdin())
	body := api.DecideRequestBody{Decision: "approved"}
	if reason != "" {
		r := reason
		body.Reason = &r
	}
	piped := !inputIsTerminal(cmd.InOrStdin())
	results := make([]manyResult, 0, len(ids))
	for i, id := range ids {
		res := manyResult{ID: id.String()}
		detail, err := fetchDetail(ctx, client, id)
		if err != nil || detail == nil || detail.Id != id || !knownStatus(detail.Status) {
			res.Outcome, res.Detail = manySkipped, manyNotRead(len(ids)-i-1)
			results = append(results, res)
			if !jsonOut {
				printManyResult(cmd.OutOrStdout(), res)
			}
			printManySummary(cmd, results, jsonOut)
			if err != nil {
				return routeRequestError(cmd, backplaneURL, err, jsonOut)
			}
			return output.RenderError(cmd.ErrOrStderr(), output.Unexpected(fmt.Sprintf(
				"MEHO did not answer with request %s, so the run stopped there.", id)), jsonOut)
		}
		_, isScript := scriptRequest(detail)
		skip := ""
		switch {
		case detail.Status != api.ApprovalRequestStatusPending:
			skip = fmt.Sprintf("it is %s, not pending", detail.Status)
		case isScript:
			skip = onItsOwn(id.String())
		}
		if skip != "" && piped {
			// Answers from a pipe come in a fixed order: going on would
			// give the line meant for this request to the next one.
			res.Outcome, res.Detail = manySkipped, manyPipeStop(skip, len(ids)-i-1)
			results = append(results, res)
			if !jsonOut {
				printManyResult(cmd.OutOrStdout(), res)
			}
			printManySummary(cmd, results, jsonOut)
			return output.RenderError(cmd.ErrOrStderr(), output.Usage(fmt.Sprintf(
				"request %s was not asked about (%s), so the run stopped there. "+
					"With answers from a pipe, a run with several ids stops at the first request it cannot ask.", id, skip)), jsonOut)
		}
		switch {
		case skip != "":
			res.Outcome, res.Detail = manySkipped, skip
		default:
			showRequest(cmd.ErrOrStderr(), fmt.Sprintf("Request %d of %d:", i+1, len(ids)), detail)
			if !askYes(in, cmd.ErrOrStderr(), fmt.Sprintf("Type yes to approve request %d of %d. Anything else skips it: ", i+1, len(ids))) {
				res.Outcome, res.Detail = manySkipped, "you did not type yes"
				break
			}
			// A request that needs a passkey touch gets its own touch link
			// and is never approved with the sign-in (#6217).
			out, handled, terr := touchFirst(ctx, cmd, client, backplaneURL, detail, false, reason)
			var resp *api.DecideApprovalRequestApiV1ApprovalsRequestIdDecidePostResponse
			if !handled {
				resp, err = sendDecide(ctx, client, id, body, signIn)
				if isTouchRequired(err) {
					out, handled, terr = touchAfter(ctx, cmd, client, backplaneURL, detail, false, reason, true)
				}
			}
			if handled {
				if terr != nil {
					printManySummary(cmd, results, jsonOut)
					return routeTouchError(cmd, backplaneURL, terr, jsonOut)
				}
				res.Outcome, res.Request = manyApproved, out.detail
				if out.notApproved != "" {
					res.Outcome, res.Detail = manyNotApproved, out.notApproved
				}
				break
			}
			if err != nil {
				printManySummary(cmd, results, jsonOut)
				var noBrowser *auth.NoBrowserError
				if errors.As(err, &noBrowser) {
					return output.RenderError(cmd.ErrOrStderr(), noBrowserError(noBrowser.URL), jsonOut)
				}
				return routeApproveError(cmd, backplaneURL, err, jsonOut)
			}
			res.Outcome = manyApproved
			res.decided = resp.JSON200
			res.Request, err = fetchDetail(ctx, client, id)
			if err != nil {
				results = append(results, res)
				if !jsonOut {
					printManyResult(cmd.OutOrStdout(), res)
				}
				printManySummary(cmd, results, jsonOut)
				return routeRequestError(cmd, backplaneURL, err, jsonOut)
			}
		}
		results = append(results, res)
		if !jsonOut {
			printManyResult(cmd.OutOrStdout(), res)
		}
	}
	printManySummary(cmd, results, jsonOut)
	if n := countOutcome(results, manyNotApproved); n > 0 {
		// A request handed over to its touch link that was rejected,
		// expired or whose link ended is a failure, not a skip.
		return output.RenderError(cmd.ErrOrStderr(), output.Unexpected(fmt.Sprintf(
			"%d request(s) were not approved after the passkey touch link. The lines above say why.", n)), jsonOut)
	}
	return nil
}

// countOutcome is the number of results with outcome.
func countOutcome(results []manyResult, outcome string) int {
	n := 0
	for _, r := range results {
		if r.Outcome == outcome {
			n++
		}
	}
	return n
}

// manyPipeStop is the result of a request that is not asked about (skip
// says why) when the answers do not come from a terminal. The run stops
// there; left is the number of ids after it.
func manyPipeStop(skip string, left int) string {
	return skip + fmt.Sprintf(". The answers do not come from a terminal, so the run stopped here: "+
		"no decision was sent for this request or for the %d request(s) after it", left)
}

// manyNotRead is the result of a request whose read failed or did not
// give that request. The run stops there; left is the number of ids after
// it.
func manyNotRead(left int) string {
	return fmt.Sprintf("MEHO did not answer with this request, so it was not shown. The run stopped here: "+
		"no decision was sent for this request or for the %d request(s) after it", left)
}

func printManyResult(w io.Writer, res manyResult) {
	if res.Outcome == manyApproved && res.Request != nil {
		printDecision(w, res.ID, res.Request, res.decided)
		return
	}
	if res.Outcome == manyApproved {
		fmt.Fprintf(w, "approval_request %s approved\n", res.ID)
		return
	}
	if res.Outcome == manyNotApproved {
		fmt.Fprintf(w, "approval_request %s not approved: %s\n", res.ID, res.Detail)
		return
	}
	fmt.Fprintf(w, "approval_request %s skipped: %s\n", res.ID, res.Detail)
}

// printManySummary prints the results: the JSON list, or one line with
// the counts.
func printManySummary(cmd *cobra.Command, results []manyResult, jsonOut bool) {
	if jsonOut {
		_ = output.PrintJSON(cmd.OutOrStdout(), results)
		return
	}
	fmt.Fprintf(cmd.OutOrStdout(), "\nApproved %d of %d request(s).", countOutcome(results, manyApproved), len(results))
	if n := countOutcome(results, manyNotApproved); n > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), " %d not approved.", n)
	}
	fmt.Fprintln(cmd.OutOrStdout())
}
