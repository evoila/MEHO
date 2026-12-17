// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/auth"
	"github.com/evoila/meho/cli/internal/backplane"
	"github.com/evoila/meho/cli/internal/cmd/workref"
	"github.com/evoila/meho/cli/internal/output"
)

// delegatedReasonHelp explains the layout the server's parse_delegation
// accepts for a reason that records who told the operator to decide.
// Shared by approve and reject so both help texts stay the same; verb
// is "approve" or "reject" so each example names its own command.
func delegatedReasonHelp(verb string) string {
	return "If another person told you in writing to " +
		"make this decision, end the reason with these three lines:\n\n" +
		"  Instructed-by: <who>\n" +
		"  Instruction: \"<their words>\"\n" +
		"  Refs: <issue or change ref>\n\n" +
		"Free text may come first. Then an empty line must separate it " +
		"from the three lines. Each of the three lines must be a single " +
		"Key: value line; a value cannot go on to the next line. Use " +
		"real line breaks inside the quotes, not the two characters \\n. " +
		"A reason with Instructed-by: in the wrong layout, or without " +
		"the other two lines, is refused (422) and the CLI prints the " +
		"server's message. Example:\n\n" +
		"  meho approvals " + verb + " <id> --reason \"Ran the cleanup in the change window.\n\n" +
		"  Instructed-by: lead@example.com\n" +
		"  Instruction: \\\"please run the cleanup tonight\\\"\n" +
		"  Refs: #12\""
}

// approveSignInHelp is the part of `meho approvals approve --help` that
// explains the approval sign-in (#3979, #5515).
const approveSignInHelp = "An approval is a person's decision, so it needs a " +
	"sign-in in the browser, made only for approvals. Your `meho login` " +
	"token never approves. So approve opens your browser and asks you to " +
	"sign in. One sign-in per run: it approves every request of the run, " +
	"also several destructive ones. The CLI keeps " +
	"the sign-in in memory for this one run only. It never stores it. " +
	"Without a browser it prints the sign-in link and stops; approve in " +
	"the web interface instead. Reject needs no new sign-in."

// noRequestRead says why approve stops when the read of a request does not
// give that request.
const noRequestRead = "MEHO did not answer with the request, so it was not shown and nothing was approved."

// severalIDsHelp explains `meho approvals approve <id> <id> ...`.
const severalIDsHelp = "With several ids, approve shows each request (what it " +
	"does, the operation, the connector and its version, the target, the " +
	"risk level and the parameters) and asks you about each one on its " +
	"own. Type yes to approve that request; anything else skips it. Each " +
	"approval is a separate decision about one request. A request that " +
	"runs a script gets no question (see below). With answers from a " +
	"pipe, a run with several ids stops at the first request it cannot " +
	"ask (a script request, or a request that is not pending), prints " +
	"every result so far and sends no decision for it or the ones after " +
	"it. When MEHO " +
	"does not send a request back when asked, approve stops there: it " +
	"prints every result so far (also with --json), says that no " +
	"decision was sent for that request and the ones after it, and exits " +
	"with the error of the read. Give each id once: an id given twice " +
	"stops the command before anything is approved."

// scriptStepHelp explains the question before an approve of a script.
const scriptStepHelp = "A request that runs a script (its operation is " +
	"linux.script.run, or its preview holds a script) is approved on its " +
	"own, with one id. With several ids and with --in-order, approve " +
	"never asks about such a request and never approves it: it prints a " +
	"line that says to approve it with `meho approvals approve <id>`. " +
	"With several ids from a terminal, approve then goes on with the " +
	"other ids. When the answers do not come from a terminal (a pipe or " +
	"a file), several ids stop there, the same as --in-order: approve " +
	"prints every result so far and sends no decision for that request " +
	"or the ones after it. " +
	"With one id, approve shows the script's size and SHA-256 and where " +
	"to read the whole script (`meho approvals show <id>` and the " +
	"approvals page of the console). Then it asks: Type yes, or the " +
	"script's SHA-256, to approve. Anything else stops, and nothing is " +
	"approved. From a terminal, yes approves. When input is not a " +
	"terminal (a pipe), only the matching SHA-256 approves. When MEHO " +
	"shows no SHA-256 (values that look like secrets were hidden, or " +
	"MEHO could not check the script), only yes from a terminal " +
	"approves. There is no flag that skips the question. Your own " +
	"wrapper script can pass the SHA-256 of the copy you reviewed on " +
	"standard input:\n\n" +
	"  printf '%s\\n' \"$REVIEWED_SHA256\" | meho approvals approve <id>\n\n" +
	"MEHO approves only when the script matches that copy. The browser " +
	"sign-in still asks you, so the step stays a person's step."

// newApproveCmd returns the `meho approvals approve` command.
//
//	meho approvals approve <id> [<id>...] [--reason TEXT] [--json] [--backplane <url>]
//	meho approvals approve --filter-work-ref REF --in-order [--reason TEXT] [--json] [--backplane <url>]
//
// Role: operator. Approves a pending approval request via
// POST /api/v1/approvals/{id}/decide. The backplane records the
// decision durably and broadcasts approval_decided; the paused agent
// run resumes off the broadcast (#1117 path). With several ids it shows
// each request and asks for a yes for each one (#5515). With
// --filter-work-ref and --in-order it approves every pending request of
// one change ticket, oldest first, and stops at the first step that
// fails (#3597).
func newApproveCmd() *cobra.Command {
	var (
		reason            string
		workRef           string
		inOrder           bool
		wait              bool
		noWait            bool
		jsonOut           bool
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "approve <id> [<id>...] | --filter-work-ref REF --in-order",
		Short: "Approve pending approval requests",
		Long: "approve calls POST /api/v1/approvals/{id}/decide with " +
			"decision=approved to flip the request status, write the " +
			"decision audit row, and broadcast approval_decided. The " +
			"paused agent run resumes off the broadcast (T9 #1117). " +
			"Only pending requests can be approved: for a request in " +
			"any other status, approve says its status and stops before " +
			"the sign-in. --reason attaches a human-readable " +
			"rationale to the decision row.\n\n" + approveWaitHelp + "\n\n" + severalIDsHelp + "\n\n" + scriptStepHelp +
			"\n\n" + approveRightsHelp + "\n\n" + inOrderHelp + "\n\n" + approveSignInHelp + "\n\n" + touchHelp +
			"\n\n" + delegatedReasonHelp("approve"),
		Args:          approveArgs(&workRef, &inOrder),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// The flag checks come first, so a wrong mix sends nothing.
			if wait && noWait {
				return output.RenderError(cmd.ErrOrStderr(),
					output.Usage("--wait and --no-wait cannot be used together. Nothing was approved."), jsonOut)
			}
			if noWait && (inOrder || len(args) > 1) {
				return output.RenderError(cmd.ErrOrStderr(),
					output.Usage("--no-wait works with one id only. Nothing was approved."), jsonOut)
			}
			if inOrder {
				return runInOrder(cmd, inOrderOpts{
					WorkRef:           workRef,
					Reason:            reason,
					JSONOut:           jsonOut,
					BackplaneOverride: backplaneOverride,
				})
			}
			if len(args) > 1 {
				return runApproveMany(cmd, args, reason, jsonOut, backplaneOverride)
			}
			return runDecision(cmd, args[0], "approve", reason, decisionOpts{
				Wait: wait, NoWait: noWait, JSONOut: jsonOut, BackplaneOverride: backplaneOverride,
			})
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "optional rationale for the approval; the command help explains the Instructed-by: layout")
	cmd.Flags().BoolVar(&wait, "wait", false,
		"wait until the approved operation has ended, then print how it ended (asks again every few seconds)")
	cmd.Flags().BoolVar(&noWait, "no-wait", false,
		"for a request that needs a passkey touch: print the touch link and exit, do not wait (one id only)")
	cmd.Flags().StringVar(&workRef, workref.FilterFlag, "",
		"with --in-order: the change ticket whose pending requests to approve, oldest first")
	cmd.Flags().BoolVar(&inOrder, "in-order", false,
		"approve every pending request of --filter-work-ref oldest first; stop at the first failure")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit raw JSON response instead of summary")
	cmd.Flags().StringVar(&backplaneOverride, "backplane", "",
		"backplane URL (defaults to the URL from `meho login`)")
	return cmd
}

// newRejectCmd returns the `meho approvals reject` command.
//
//	meho approvals reject <id> [--reason TEXT] [--json] [--backplane <url>]
//
// Role: operator. Rejects a pending approval request via
// POST /api/v1/approvals/{id}/decide. The backplane records the
// decision durably and broadcasts approval_decided; the paused agent
// run aborts off the broadcast (#1117 path).
func newRejectCmd() *cobra.Command {
	var (
		reason            string
		jsonOut           bool
		backplaneOverride string
	)
	cmd := &cobra.Command{
		Use:   "reject <id>",
		Short: "Reject a pending approval request",
		Long: "reject calls POST /api/v1/approvals/{id}/decide with " +
			"decision=rejected to flip the request status, write the " +
			"decision audit row, and broadcast approval_decided. The " +
			"paused agent run aborts off the broadcast (T9 #1117). " +
			"Only pending requests can be rejected; any other status " +
			"returns 409. --reason attaches a human-readable " +
			"rationale to the rejection.\n\n" + delegatedReasonHelp("reject"),
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDecision(cmd, args[0], "reject", reason, decisionOpts{JSONOut: jsonOut, BackplaneOverride: backplaneOverride})
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "optional rationale for the rejection; the command help explains the Instructed-by: layout")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "emit raw JSON response instead of summary")
	cmd.Flags().StringVar(&backplaneOverride, "backplane", "",
		"backplane URL (defaults to the URL from `meho login`)")
	return cmd
}

// runDecision is the shared implementation for approve and reject.
// It parses the operator's `<id>` arg as a UUID, dispatches the
// /decide POST through the typed client, then re-fetches the
// ApprovalRequestView so the renderer has the full post-decision
// shape (status, reviewed_by, decided_at).
//
// An approve answers at once: the operation runs in the background
// (#5110). With opts.Wait the command waits until the run has ended.
// When the answer of the POST is lost on the way, the command reads the
// request again and prints the state MEHO has.
func runDecision(
	cmd *cobra.Command,
	idArg, verb, reason string,
	opts decisionOpts,
) error {
	jsonOut := opts.JSONOut
	requestID, err := parseRequestID(idArg)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected(err.Error()),
			jsonOut,
		)
	}
	backplaneURL, err := backplane.Resolve(opts.BackplaneOverride)
	if err != nil {
		return output.RenderError(cmd.ErrOrStderr(), backplane.ClassifyError(err), jsonOut)
	}
	client, cerr := newAuthedClient(cmd.Context(), cmd, backplaneURL, jsonOut)
	if cerr != nil {
		return cerr
	}
	var before *api.ApprovalRequestView
	if verb == "approve" {
		var done bool
		before, done, err = beforeApprove(cmd, client, backplaneURL, idArg, requestID, reason, opts)
		if done {
			return err
		}
	}
	detail, answer, err := postDecision(cmd.Context(), client, requestID, verb, reason)
	if verb == "approve" && isTouchRequired(err) {
		out, _, terr := touchAfter(cmd.Context(), cmd, client, backplaneURL, before, opts.NoWait, reason, true)
		return finishTouch(cmd, client, backplaneURL, idArg, out, terr, opts)
	}
	var noBrowser *auth.NoBrowserError
	if errors.As(err, &noBrowser) {
		return output.RenderError(cmd.ErrOrStderr(), noBrowserError(noBrowser.URL), jsonOut)
	}
	lost := false
	if err != nil && isLostAnswer(err) {
		// The POST may have reached MEHO; only its answer is missing.
		// Read the request: when it is no longer pending, show that.
		if again, gerr := fetchDetail(cmd.Context(), client, requestID); gerr == nil && again != nil && again.Status != api.ApprovalRequestStatusPending {
			detail, answer, err, lost = again, nil, nil, true
		}
	}
	if err != nil && verb == "approve" {
		return routeApproveError(cmd, backplaneURL, err, jsonOut)
	}
	if err != nil {
		return routeRequestError(cmd, backplaneURL, err, jsonOut)
	}
	if detail == nil {
		return output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected("backplane returned 200 OK but no JSON body decoded against ApprovalRequestView after decide"),
			jsonOut,
		)
	}
	if lost && !jsonOut {
		fmt.Fprintln(cmd.OutOrStdout(), lostAnswerNote)
	}
	endedWithoutResult := false
	// An approved secret reveal runs only when the person who asked gets the
	// value, so there is no run to wait for. After a lost answer the
	// request itself says so.
	recoveredRead := lost && viewWaitsForRequester(detail)
	waiting := waitsForRequester(answer.decided()) || recoveredRead
	if opts.Wait && verb == "approve" && !waiting && !runHasResult(detail) {
		detail, endedWithoutResult, err = waitForRun(cmd, client, requestID, answer.runID(), jsonOut)
		if err != nil {
			return routeRequestError(cmd, backplaneURL, err, jsonOut)
		}
	}
	if jsonOut {
		return output.PrintJSON(cmd.OutOrStdout(), detail)
	}
	printDecision(cmd.OutOrStdout(), idArg, detail, answer.decided())
	if recoveredRead {
		fmt.Fprintln(cmd.OutOrStdout(), requesterFetchNote(idArg, detail))
	}
	if !waiting {
		printRunHint(cmd.OutOrStdout(), idArg, detail, endedWithoutResult)
	}
	return nil
}

// beforeApprove reads the request before an approve and returns it.
// done is true when the command ends here, with err as its result: the
// read failed, the request is not pending, the person did not confirm a
// script, or the passkey touch took over. A request that is not pending
// stops before the approval sign-in, so no browser opens for it.
func beforeApprove(
	cmd *cobra.Command,
	client *api.AuthedClient,
	backplaneURL, idArg string,
	requestID uuid.UUID,
	reason string,
	opts decisionOpts,
) (*api.ApprovalRequestView, bool, error) {
	jsonOut := opts.JSONOut
	before, err := fetchDetail(cmd.Context(), client, requestID)
	if err != nil {
		return nil, true, routeRequestError(cmd, backplaneURL, err, jsonOut)
	}
	if before == nil || before.Id != requestID || !knownStatus(before.Status) {
		return nil, true, output.RenderError(cmd.ErrOrStderr(), output.Unexpected(noRequestRead), jsonOut)
	}
	if before.Status != api.ApprovalRequestStatusPending {
		return nil, true, output.RenderError(cmd.ErrOrStderr(),
			output.Unexpected(notPendingStop(idArg, before.Status)), jsonOut)
	}
	// A request that runs a script is shown, and the person is asked,
	// before the decision goes out.
	if why := confirmScript(cmd, idArg, before); why != "" {
		return nil, true, output.RenderError(cmd.ErrOrStderr(), output.Usage(why), jsonOut)
	}
	// A passkey touch is made in the web console; the approval
	// sign-in is never opened for such a request.
	out, handled, terr := touchFirst(cmd.Context(), cmd, client, backplaneURL, before, opts.NoWait, reason)
	if handled {
		return nil, true, finishTouch(cmd, client, backplaneURL, idArg, out, terr, opts)
	}
	return before, false, nil
}

// notPendingStop says why approve stopped for a request that is no
// longer pending.
func notPendingStop(idArg string, status api.ApprovalRequestStatus) string {
	return fmt.Sprintf("request %s is %s, not pending, so it cannot be approved. "+
		"Nothing was sent and no sign-in was opened. See it with `meho approvals show %s`.",
		idArg, status, idArg)
}

// printDecision renders the post-decision summary: the new status, who
// decided and when, a self-approval line (#3329), and -- for a delegated
// decision (#3692) -- who instructed the reviewer, their words, and the
// refs. decided is the /decide answer; nil prints no self-approval line.
func printDecision(w io.Writer, idArg string, detail *api.ApprovalRequestView, decided *api.DecideResponseBody) {
	fmt.Fprintf(w, "approval_request %s → %s\n", idArg, output.SafeText(string(detail.Status)))
	if detail.ReviewedBy != nil {
		fmt.Fprintf(w, "reviewed by: %s\n", principalLabel(*detail.ReviewedBy, detail.ReviewedByName))
	}
	if line := selfApprovalLine(decided); line != "" {
		fmt.Fprintf(w, "%s\n", line)
	}
	if detail.DecidedAt != nil {
		fmt.Fprintf(w, "decided at:  %s\n", output.SafeText(*detail.DecidedAt))
	}
	if dl := detail.Delegation; dl != nil {
		fmt.Fprintf(w, "instructed by: %s\n", output.SafeText(dl.InstructedBy))
		fmt.Fprintf(w, "instruction:   %q\n", dl.Instruction)
		fmt.Fprintf(w, "refs:          %s\n", output.SafeText(strings.Join(dl.Refs, ", ")))
	}
	// An approve runs the operation; say how the run ended (#3543).
	printRunOutcome(w, detail)
	if waitsForRequester(decided) {
		fmt.Fprintln(w, approvedStep(decided.DispatchNextStep, idArg, detail))
	}
}

// postDecision calls POST /api/v1/approvals/{id}/decide via the
// generated client (G11.2-T5 operator-decision path: no params
// required; the backend flips the status, writes the decision audit
// row, and broadcasts the approval_decided event), then re-fetches
// the ApprovalRequestView via GET /api/v1/approvals/{id} so the
// caller can render the full post-decision shape. It also returns the
// /decide answer, which says whether an approve was a self-approval
// (#3329). Returns a non-2xx response on the decide POST as an
// `*httpResponseError` without making the follow-up GET — there's no
// shape to render when the decision was rejected.
func postDecision(
	ctx context.Context,
	client *api.AuthedClient,
	requestID uuid.UUID,
	verb, reason string,
) (*api.ApprovalRequestView, *decideAnswer, error) {
	// verb is "approve" or "reject"; backend wants the past-tense form.
	decision := "approved"
	if verb == "reject" {
		decision = "rejected"
	}
	body := api.DecideRequestBody{Decision: decision}
	if reason != "" {
		r := reason
		body.Reason = &r
	}
	var signIn *approvalSignIn
	if decision == "approved" {
		signIn = newApprovalSignIn(client, nil)
		// Answer at once; the operation runs in the background (#5110).
		inBackground := true
		body.Async = &inBackground
	}
	resp, err := sendDecide(ctx, client, requestID, body, signIn)
	if body.Async != nil && refusedAsyncField(err) {
		// An older MEHO does not know the field and refused the call
		// before it saved anything. Approve the old way.
		body.Async = nil
		resp, err = sendDecide(ctx, client, requestID, body, signIn)
	}
	if err != nil {
		return nil, nil, err
	}
	// Decision committed; fetch the full ApprovalRequestView for
	// rendering. fetchDetail already retries on 401 (rare here since
	// the decide call just succeeded, but defensive against a
	// token-rotation window between the two calls).
	detail, err := fetchDetail(ctx, client, requestID)
	return detail, &decideAnswer{done: resp.JSON200, accepted: resp.JSON202}, err
}

// sendDecide posts one decision to POST /api/v1/approvals/{id}/decide.
// A non-2xx answer comes back as an `*httpResponseError`. Shared by the
// single-id path (postDecision), the several-ids path (runApproveMany)
// and the in-order path (runInOrder), which reads the response body for
// dispatch_status.
//
// A reject uses the stored login, with a one-shot refresh on 401. An
// approve uses the run's approval sign-in instead (#5515): the stored
// login never approves.
func sendDecide(
	ctx context.Context,
	client *api.AuthedClient,
	requestID uuid.UUID,
	body api.DecideRequestBody,
	signIn *approvalSignIn,
) (*api.DecideApprovalRequestApiV1ApprovalsRequestIdDecidePostResponse, error) {
	if body.Decision == "approved" && signIn != nil {
		return sendApprove(ctx, client, requestID, body, signIn)
	}
	resp, err := client.DecideApprovalRequestApiV1ApprovalsRequestIdDecidePostWithResponse(ctx, requestID, nil, body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() == 401 && !needsFreshSignIn(resp.HTTPResponse) {
		if rerr := client.Refresh(ctx); rerr != nil {
			return nil, rerr
		}
		resp, err = client.DecideApprovalRequestApiV1ApprovalsRequestIdDecidePostWithResponse(ctx, requestID, nil, body)
		if err != nil {
			return nil, err
		}
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return nil, &httpResponseError{statusCode: resp.StatusCode(), body: resp.Body}
	}
	return resp, nil
}

// sendApprove posts one approve with the token of the approval sign-in.
// When MEHO asks for a newer sign-in (the RFC 9470 challenge; an older
// MEHO asks this way for a sign-in that is too old or used up), it
// opens one new sign-in and tries once more.
func sendApprove(
	ctx context.Context,
	client *api.AuthedClient,
	requestID uuid.UUID,
	body api.DecideRequestBody,
	signIn *approvalSignIn,
) (*api.DecideApprovalRequestApiV1ApprovalsRequestIdDecidePostResponse, error) {
	post := func() (*api.DecideApprovalRequestApiV1ApprovalsRequestIdDecidePostResponse, error) {
		token, err := signIn.bearer(ctx)
		if err != nil {
			return nil, err
		}
		withSignIn := func(_ context.Context, req *http.Request) error {
			req.Header.Set("Authorization", "Bearer "+token)
			return nil
		}
		return client.DecideApprovalRequestApiV1ApprovalsRequestIdDecidePostWithResponse(ctx, requestID, nil, body, withSignIn)
	}
	resp, err := post()
	if err != nil {
		return nil, err
	}
	// A touch_required 401 carries the same challenge header, but a new
	// sign-in cannot help: the approve needs a passkey touch (#6217).
	if resp.StatusCode() == 401 && needsFreshSignIn(resp.HTTPResponse) && !touchRequiredBody(resp.Body) {
		signIn.forget()
		if resp, err = post(); err != nil {
			return nil, err
		}
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return nil, &httpResponseError{statusCode: resp.StatusCode(), body: resp.Body}
	}
	return resp, nil
}

// needsFreshSignIn reports whether a 401 asks for a newer sign-in: the
// RFC 9470 §3 challenge error="insufficient_user_authentication".
func needsFreshSignIn(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		if strings.Contains(v, `error="insufficient_user_authentication"`) ||
			strings.Contains(v, "error=insufficient_user_authentication") {
			return true
		}
	}
	return false
}

// noBrowserError is the message when no browser could be opened for
// the approval sign-in. It points to the web interface and gives the link.
func noBrowserError(signInURL string) *output.StructuredError {
	return output.AuthExpired(
		"this approval needs a sign-in in the browser, and no browser could be opened. " +
			"Approve in the web interface: that is the normal place to approve. " +
			"Or run this command on a computer where a browser can open. " +
			"Sign-in link: " + signInURL)
}

// knownStatus reports whether s is one of the statuses MEHO gives a request.
func knownStatus(s api.ApprovalRequestStatus) bool {
	switch s {
	case api.ApprovalRequestStatusPending, api.ApprovalRequestStatusApproved,
		api.ApprovalRequestStatusRejected, api.ApprovalRequestStatusExpired,
		api.ApprovalRequestStatusWithdrawn:
		return true
	}
	return false
}
