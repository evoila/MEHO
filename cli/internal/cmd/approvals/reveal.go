// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"fmt"
	"io"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
)

// showValueStep says what the person who asked does to run an approved
// request that shows secret values. It is the one way to the value, and
// the words are those of the approve answer of the backplane
// (SHOW_VALUE_STEP in operations/approved_reveal.py).
const showValueStep = `presses "Show value" on its value page in the web console`

// revealNotice is the line every approval view prints when the requester
// asked for the hidden values of the answer (reveal_secret: true).
const revealNotice = "Hidden values: approving runs nothing. It runs once, when the requester " + showValueStep + "."

// dispatchWaitingForRequester is the dispatch_status of an approve of a
// request that shows secret values (a read, or an operation that creates a
// credential). Nothing ran: the person who asked gets the value later, once,
// and only for a short time after the approval.
const dispatchWaitingForRequester = "waiting_for_requester"

// waitsForRequester reports whether the /decide answer d says the approved
// request runs only when the person who asked gets the value.
func waitsForRequester(d *api.DecideResponseBody) bool {
	return d != nil && d.DispatchStatus != nil && *d.DispatchStatus == dispatchWaitingForRequester
}

// viewWaitsForRequester reports whether d is an approved request that shows
// secret values and has not run: it runs only when the person who asked
// gets the value.
func viewWaitsForRequester(d *api.ApprovalRequestView) bool {
	return d.Status == api.ApprovalRequestStatusApproved &&
		d.WaitsForRequester != nil && *d.WaitsForRequester &&
		d.ResultState != nil && *d.ResultState == api.ApprovalResultStateNotStarted
}

// valuePagePath is the path of the value page of a request, as a help text
// names it: no request is known there, so the id is a placeholder.
const valuePagePath = "`/ui/secret-values/<id>`"

// showValueStepFor is showValueStep with the value page of the approved
// reveal id, as the approve answer of the backplane writes it. MEHO returns
// a secret value only there, for every operation. The command line does not
// know the address of the console, so it names the path of the page.
func showValueStepFor(id string) string {
	return fmt.Sprintf("%s (`/ui/secret-values/%s`)", showValueStep, output.SafeText(id))
}

// callAgainStep says what the person who asked does to run an approved
// request whose answer only the caller gets (for example the export of a
// secret handoff). Approving such a request runs nothing.
const callAgainStep = "sends the call once more"

// callAgainCommand is the command of callAgainStep, as a help text names
// it: no request is known there, so the id is a placeholder.
const callAgainCommand = "`meho operation call <connector> <operation> --approval <id>`"

// callAgainStepFor is callAgainStep with the command for the approval id.
func callAgainStepFor(id string) string {
	return fmt.Sprintf("%s (`meho operation call <connector> <operation> --approval %s`)",
		callAgainStep, output.SafeText(id))
}

// requesterRunsHelp names, for a help text, the two kinds of request that
// do not run on the approve, and what the person who asked does to run each.
const requesterRunsHelp = "A request that shows secret values (reveal_secret) " +
	"runs once, when the person who asked " + showValueStep + " (" + valuePagePath + "). " +
	"A request whose answer only the caller gets (for example the export of a " +
	"secret handoff) runs in the wait of a hosted agent run that asked and " +
	"still waits. Else it runs once, when the person who asked " + callAgainStep +
	" (" + callAgainCommand + ")."

// requesterStepFor says what the person who asked does to run the request
// d with the given id. It is "" when the approve itself runs the request.
// The server says which requests wait for the person who asked
// (waits_for_requester); a request with reveal_secret is always one.
func requesterStepFor(id string, d *api.ApprovalRequestView) string {
	if d.RevealSecret != nil && *d.RevealSecret {
		return showValueStepFor(id)
	}
	if d.WaitsForRequester != nil && *d.WaitsForRequester {
		return callAgainStepFor(id)
	}
	return ""
}

// requesterRunsFor says, in full sentences, who runs the request d with the
// given id and how, in the words of the approve answer. It is "" when the
// approve itself runs the request.
func requesterRunsFor(id string, d *api.ApprovalRequestView) string {
	step := requesterStepFor(id, d)
	switch {
	case step == "":
		return ""
	case d.RevealSecret != nil && *d.RevealSecret:
		return "It runs once, when the person who asked " + step + "."
	default:
		return "When a hosted agent run asked and still waits, it runs in that wait. " +
			"Else it runs once, when the person who asked " + step + "."
	}
}

// requesterFetchNote says what happens after the approve of such a request.
// d is the request; a request without reveal_secret is a call whose answer
// only the caller gets, and the person who asked sends it once more.
func requesterFetchNote(id string, d *api.ApprovalRequestView) string {
	safe := output.SafeText(id)
	if d != nil && (d.RevealSecret == nil || !*d.RevealSecret) {
		return fmt.Sprintf("Approved. The operation did not run. When a hosted agent run asked and still "+
			"waits, it runs in that wait. Else the person who asked runs it once, within the time limit "+
			"(15 minutes by default): `meho operation call <connector> <operation> --approval %s`, or "+
			"run_approved_request in POST /api/v1/operations/call. Only they get the answer.", safe)
	}
	return fmt.Sprintf("Approved. The operation did not run. It runs once, when the person who asked "+
		"%s, within the time limit (15 minutes by default). After the "+
		"time limit, they must ask again.", showValueStepFor(id))
}

// approvedStep is the next step after the approve of such a request: the
// step the server sent with the approve answer, else requesterFetchNote.
func approvedStep(serverStep *string, id string, d *api.ApprovalRequestView) string {
	if serverStep != nil && *serverStep != "" {
		return output.SafeText(*serverStep)
	}
	return requesterFetchNote(id, d)
}

// printRevealNotice writes revealNotice, after indent, when the requester of
// d asked for the hidden values of the answer. It writes nothing
// otherwise.
func printRevealNotice(w io.Writer, indent string, d *api.ApprovalRequestView) {
	if d.RevealSecret != nil && *d.RevealSecret {
		fmt.Fprintf(w, "%s%s\n", indent, revealNotice)
	}
}
