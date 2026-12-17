// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
)

// An approve of a request that is no longer pending stops at once: no
// browser sign-in, no passkey touch, no decision sent.

var notPendingStatuses = []string{"approved", "rejected", "withdrawn", "expired"}

// touchModes are a MEHO with APPROVAL_PRESENCE_TOUCH off and one with it
// set to required.
func touchModes(t *testing.T) map[string]func(status string) *touchServer {
	return map[string]func(string) *touchServer{
		"touch off": func(status string) *touchServer {
			return &touchServer{
				linkHT: http.StatusConflict, linkBody: map[string]string{"detail": "touch_not_required"},
				reads: []api.ApprovalRequestView{view(t, "dangerous", status, "")},
			}
		},
		"touch required": func(status string) *touchServer {
			return &touchServer{
				linkHT: http.StatusOK, linkBody: goodLink(), decideHT: http.StatusUnauthorized,
				reads: []api.ApprovalRequestView{view(t, "dangerous", status, "")},
			}
		},
	}
}

func TestApproveOfADecidedRequestOpensNoSignIn(t *testing.T) {
	for mode, server := range touchModes(t) {
		for _, status := range notPendingStatuses {
			t.Run(mode+"/"+status, func(t *testing.T) {
				s := server(status)
				run := runTouchApprove(t, s, decisionOpts{}, "")
				if run.err == nil {
					t.Fatal("approve of a request that is not pending must exit non-zero")
				}
				assertExitCode(t, run.err, output.ExitUnexpected)
				if run.signIns != 0 || len(s.opened) != 0 || s.linkCalls != 0 || len(s.decides) != 0 {
					t.Errorf("sign-ins %d, browser %v, touch links %d, decides %d; want none",
						run.signIns, s.opened, s.linkCalls, len(s.decides))
				}
				if s.nReads != 1 {
					t.Errorf("reads = %d, want 1", s.nReads)
				}
				want := "request " + stubID + " is " + status + ", not pending"
				if !strings.Contains(run.stderr, want) || !strings.Contains(run.stderr, "no sign-in was opened") {
					t.Errorf("stderr does not name the status:\n%s", run.stderr)
				}
				if run.stdout != "" {
					t.Errorf("stdout must stay empty:\n%s", run.stdout)
				}
			})
		}
	}
}

// The --json error keeps the shape of the old 409 answer: an
// unexpected_response envelope on stderr with exit code 4.
func TestApproveOfADecidedRequestJSONError(t *testing.T) {
	s := touchModes(t)["touch off"]("approved")
	run := runTouchApprove(t, s, decisionOpts{JSONOut: true}, "")
	var env struct {
		Error    string `json:"error"`
		Detail   string `json:"detail"`
		ExitCode int    `json:"exit_code"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(run.stderr)), &env); err != nil {
		t.Fatalf("stderr is not one JSON error: %v\n%s", err, run.stderr)
	}
	if env.Error != output.ErrCodeUnexpected || env.ExitCode != output.ExitUnexpected ||
		!strings.Contains(env.Detail, "is approved, not pending") {
		t.Errorf("error envelope = %+v", env)
	}
	if run.signIns != 0 || len(s.decides) != 0 {
		t.Errorf("sign-ins %d, decides %d; want none", run.signIns, len(s.decides))
	}
}

// A script request that is not pending stops before the script question,
// too: nothing is asked and nothing is sent.
func TestApproveOfADecidedScriptRequestAsksNothing(t *testing.T) {
	v := shaScriptView(t)
	v.Status = api.ApprovalRequestStatusRejected
	run := runOneID(t, "approve", v, "yes\n", true)
	if run.err == nil || run.decides != 0 {
		t.Fatalf("err = %v, decides = %d; want a stop and no decision", run.err, run.decides)
	}
	if strings.Contains(run.stderr, "Type yes") || !strings.Contains(run.stderr, "is rejected, not pending") {
		t.Errorf("stderr:\n%s", run.stderr)
	}
}

// Reject is unchanged: it still sends the decision and lets MEHO answer.
func TestRejectOfADecidedRequestStillAsksMEHO(t *testing.T) {
	run := runOneID(t, "reject", newApprovalView(t, "approved", ""), "", false)
	if run.decides != 1 {
		t.Errorf("decides = %d, want 1", run.decides)
	}
}

// A request of another tenant reads as 404. Approve stops there with no
// sign-in and no decision.
func TestApproveOfAnotherTenantsRequestOpensNoSignIn(t *testing.T) {
	decides := 0
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals/" + stubID: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, http.StatusNotFound, map[string]string{"detail": "approval_request_not_found"})
		},
		"POST /api/v1/approvals/" + stubID + "/decide": func(w http.ResponseWriter, _ *http.Request) {
			decides++
			w.WriteHeader(http.StatusInternalServerError)
		},
	})
	t.Cleanup(srv.Close)
	signIns := stubSignIn(t)
	storeToken(t, srv.URL)
	cmd := &cobra.Command{Use: "approve"}
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetContext(context.Background())
	err := runDecision(cmd, stubID, "approve", "", decisionOpts{BackplaneOverride: srv.URL})
	if err == nil {
		t.Fatal("approve of an unreadable request must exit non-zero")
	}
	if *signIns != 0 || decides != 0 {
		t.Errorf("sign-ins %d, decides %d; want none", *signIns, decides)
	}
	if !strings.Contains(stderr.String(), "approval_request_not_found") {
		t.Errorf("stderr:\n%s", stderr.String())
	}
}
