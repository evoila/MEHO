// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"bytes"
	"strings"
	"testing"

	"github.com/evoila/meho/cli/internal/api"
)

func TestShowNamesAReveal(t *testing.T) {
	d := newApprovalView(t, "pending", "")
	yes := true
	d.RevealSecret = &yes
	cmd, stdout, _ := newCapturingCmd(t)

	printDetail(cmd, &d)

	if !strings.HasPrefix(stdout.String(), revealNotice+"\n") {
		t.Errorf("show output does not start with the reveal line:\n%s", stdout.String())
	}
}

func TestApprovePromptNamesAReveal(t *testing.T) {
	d := newApprovalView(t, "pending", "")
	yes := true
	d.RevealSecret = &yes
	var buf bytes.Buffer

	showRequest(&buf, "Request 1 of 1:", &d)

	if !strings.Contains(buf.String(), "\n  "+revealNotice+"\n") {
		t.Errorf("approve prompt misses the reveal line:\n%s", buf.String())
	}
}

// TestRevealTextsNameOnlyTheButtonOnTheValuePage: the line of every
// approval view and the note after an approve say the same step as the
// approve answer of the backplane, and name no other way to the value.
func TestRevealTextsNameOnlyTheButtonOnTheValuePage(t *testing.T) {
	step := `presses "Show value" on its value page in the web console`
	if showValueStep != step {
		t.Fatalf("the step must use the words of the approve answer; got %q", showValueStep)
	}
	note := requesterFetchNote(stubID, nil)
	texts := map[string]string{"view line": revealNotice, "note": note, "help": inOrderHelp}
	for name, text := range texts {
		if !strings.Contains(text, step) {
			t.Errorf("%s must name the button on the value page; got %q", name, text)
		}
		for _, gone := range []string{"/api/v1/", "POST", "meho secret", "call_operation", "MCP", "gets the"} {
			if strings.Contains(text, gone) {
				t.Errorf("%s must name only the value page, not %q; got %q", name, gone, text)
			}
		}
	}
	if !strings.Contains(note, step+" (`/ui/secret-values/"+stubID+"`)") {
		t.Errorf("the note must name the value page of the request; got %q", note)
	}
}

// TestApproveHelpSaysWhenASecretValueRequestRuns: the help of approve does
// not say that every approval runs the operation at once. For a request
// that shows secret values it names the button and the path of the value
// page, with the words of the approve answer.
func TestApproveHelpSaysWhenASecretValueRequestRuns(t *testing.T) {
	page := showValueStep + " (`/ui/secret-values/<id>`)"
	for name, text := range map[string]string{"--in-order": inOrderHelp, "--wait": approveWaitHelp} {
		if !strings.Contains(text, "the person who asked "+page) {
			t.Errorf("the %s help must name the value page of the request; got %q", name, text)
		}
		for _, gone := range []string{"meho secret", "names the command", "gets the value"} {
			if strings.Contains(text, gone) {
				t.Errorf("the %s help must name only the value page, not %q; got %q", name, gone, text)
			}
		}
	}
	if strings.Contains(inOrderHelp, "it runs the operation at once and has") {
		t.Errorf("the --in-order help must not say that every step runs at once; got %q", inOrderHelp)
	}
	if !strings.Contains(inOrderHelp, "with two exceptions: approving such a request runs nothing") {
		t.Errorf("the --in-order help must name the exceptions; got %q", inOrderHelp)
	}
}

// TestApproveHelpSaysWhenAHandoffExportRuns: the help of approve also names
// the request whose answer only the caller gets (for example the export of
// a secret handoff). Approving it runs nothing: a waiting hosted agent run
// goes on in its wait, and any other requester sends the call once more.
func TestApproveHelpSaysWhenAHandoffExportRuns(t *testing.T) {
	want := "A request whose answer only the caller gets (for example the export of a secret handoff) " +
		"runs in the wait of a hosted agent run that asked and still waits. " +
		"Else it runs once, when the person who asked sends the call once more " +
		"(`meho operation call <connector> <operation> --approval <id>`)."
	for name, text := range map[string]string{"--in-order": inOrderHelp, "--wait": approveWaitHelp} {
		if !strings.Contains(text, want) {
			t.Errorf("the %s help must say when such a request runs; got %q", name, text)
		}
	}
	if !strings.Contains(inOrderHelp, "or it exports a secret handoff") {
		t.Errorf("the --in-order help must say that the run stops at such an export; got %q", inOrderHelp)
	}
}

// TestRequesterStepForNamesTheWayOfTheRequest: the step of the person who
// asked comes from the request. A request that shows secret values names
// the value page, a request whose answer only the caller gets names the
// call, and any other request has no such step.
func TestRequesterStepForNamesTheWayOfTheRequest(t *testing.T) {
	yes, no := true, false
	reveal := requesterStepFor(stubID, &api.ApprovalRequestView{RevealSecret: &yes, WaitsForRequester: &yes})
	if reveal != showValueStepFor(stubID) {
		t.Errorf("a request that shows secret values: got %q", reveal)
	}
	export := requesterStepFor(stubID, &api.ApprovalRequestView{RevealSecret: &no, WaitsForRequester: &yes})
	if export != callAgainStepFor(stubID) || strings.Contains(export, "/ui/secret-values/") {
		t.Errorf("a request whose answer only the caller gets: got %q", export)
	}
	for name, d := range map[string]*api.ApprovalRequestView{
		"no field": {}, "both false": {RevealSecret: &no, WaitsForRequester: &no},
	} {
		if got := requesterStepFor(stubID, d); got != "" {
			t.Errorf("%s: the approve runs this request, so there is no step; got %q", name, got)
		}
	}
}

// TestRequesterRunsForNamesBothWaysOfAHandoffExport: the sentence before
// a step whose answer only the caller gets names both ways it runs, in the
// words of the approve answer. A request that shows secret values names
// its value page, and any other request has no sentence.
func TestRequesterRunsForNamesBothWaysOfAHandoffExport(t *testing.T) {
	yes, no := true, false
	export := requesterRunsFor(stubID, &api.ApprovalRequestView{RevealSecret: &no, WaitsForRequester: &yes})
	for _, want := range []string{
		"When a hosted agent run asked and still waits, it runs in that wait.",
		"Else it runs once, when the person who asked " + callAgainStepFor(stubID) + ".",
	} {
		if !strings.Contains(export, want) {
			t.Errorf("a handoff export must say %q; got %q", want, export)
		}
	}
	reveal := requesterRunsFor(stubID, &api.ApprovalRequestView{RevealSecret: &yes, WaitsForRequester: &yes})
	if reveal != "It runs once, when the person who asked "+showValueStepFor(stubID)+"." {
		t.Errorf("a request that shows secret values: got %q", reveal)
	}
	if got := requesterRunsFor(stubID, &api.ApprovalRequestView{RevealSecret: &no, WaitsForRequester: &no}); got != "" {
		t.Errorf("the approve runs this request, so there is no sentence; got %q", got)
	}
}

func TestNoRevealLineWithoutTheFlag(t *testing.T) {
	for name, flag := range map[string]*bool{"absent": nil, "false": new(bool)} {
		d := newApprovalView(t, "pending", "")
		d.RevealSecret = flag
		cmd, stdout, _ := newCapturingCmd(t)
		var prompt bytes.Buffer

		printDetail(cmd, &d)
		showRequest(&prompt, "Request 1 of 1:", &d)

		if strings.Contains(stdout.String(), "Hidden values") || strings.Contains(prompt.String(), "Hidden values") {
			t.Errorf("%s: a reveal line without the flag:\n%s\n%s", name, stdout.String(), prompt.String())
		}
	}
}
