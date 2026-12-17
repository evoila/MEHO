// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/auth"
)

// The hand-over of an approve to the passkey touch link (#6217).

const (
	touchCode   = "K7PQ2X"
	touchPath   = "/ui/approvals/" + stubID + "/touch?challenge=33333333-3333-3333-3333-333333333333"
	touchID2    = "44444444-4444-4444-4444-444444444444"
	touchSecret = "made-up-secret-6217"
)

// touchServer is a fake MEHO for the touch tests. The request reads come
// from reads in turn; the last one repeats.
type touchServer struct {
	mu        sync.Mutex
	reads     []api.ApprovalRequestView
	nReads    int
	linkHT    int
	linkBody  any
	decideHT  int
	decides   []string
	linkCalls int
	opened    []string
}

func (s *touchServer) routes(t *testing.T, id string) map[string]mockHandler {
	return map[string]mockHandler{
		"GET /api/v1/approvals/" + id: func(w http.ResponseWriter, _ *http.Request) {
			s.mu.Lock()
			n := s.nReads
			if n >= len(s.reads) {
				n = len(s.reads) - 1
			}
			s.nReads++
			view := s.reads[n]
			s.mu.Unlock()
			writeJSON(t, w, http.StatusOK, view)
		},
		"POST /api/v1/approvals/" + id + "/touch-link": func(w http.ResponseWriter, _ *http.Request) {
			s.mu.Lock()
			s.linkCalls++
			s.mu.Unlock()
			writeJSON(t, w, s.linkHT, s.linkBody)
		},
		"POST /api/v1/approvals/" + id + "/decide": func(w http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			s.decides = append(s.decides, r.Header.Get("Authorization"))
			s.mu.Unlock()
			if s.decideHT == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate",
					`Bearer error="insufficient_user_authentication", acr_values="meho-touch", max_age=0`)
				writeJSON(t, w, http.StatusUnauthorized, map[string]any{"detail": map[string]string{
					"detail": "touch_required", "message": "needs a passkey", "touch_url": "/ui/approvals/" + id + "/touch",
				}})
				return
			}
			status := "ok"
			writeJSON(t, w, http.StatusOK, api.DecideResponseBody{
				ApprovalRequestId: mustUUID(t, id), Decision: "approved", DispatchStatus: &status,
			})
		},
	}
}

func goodLink() api.TouchLinkView {
	return api.TouchLinkView{TouchUrl: touchPath, MatchCode: touchCode, ExpiresInSeconds: 120}
}

// view is the request at level with status; reviewer names who decided.
func view(t *testing.T, level, status, reviewer string) api.ApprovalRequestView {
	t.Helper()
	v := newApprovalView(t, status, "")
	if level != "" {
		v.ProposedEffect = map[string]interface{}{"safety_level": level}
	}
	if reviewer != "" {
		v.ReviewedBy = &reviewer
	}
	if status == "approved" {
		executed := api.ApprovalResultStateExecuted
		v.ResultState = &executed
	}
	return v
}

// fastTouch makes the waits short and stands in for the browser.
func fastTouch(t *testing.T, s *touchServer) {
	t.Helper()
	oldPoll, oldExtra, oldOpen := touchPollInterval, touchWaitExtra, openTouchBrowser
	touchPollInterval, touchWaitExtra = 5*time.Millisecond, 0
	openTouchBrowser = func(u string) error {
		s.mu.Lock()
		s.opened = append(s.opened, u)
		s.mu.Unlock()
		return nil
	}
	t.Cleanup(func() { touchPollInterval, touchWaitExtra, openTouchBrowser = oldPoll, oldExtra, oldOpen })
}

// storeToken stores a login for srvURL in a fresh config dir.
func storeToken(t *testing.T, srvURL string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	store, err := auth.NewTokenStore()
	if err != nil {
		t.Fatalf("NewTokenStore: %v", err)
	}
	service, user := auth.KeyForBackplane(srvURL)
	if err := store.Save(service, user, auth.StoredToken{AccessToken: "test-bearer", BackplaneURL: srvURL}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}
}

type touchRun struct {
	stdout, stderr string
	err            error
	signIns        int
	srvURL         string
}

func runTouchApprove(t *testing.T, s *touchServer, opts decisionOpts, reason string) touchRun {
	t.Helper()
	srv := mockBackplane(t, s.routes(t, stubID))
	t.Cleanup(srv.Close)
	signIns := stubSignIn(t)
	fastTouch(t, s)
	storeToken(t, srv.URL)
	cmd := &cobra.Command{Use: "approve"}
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetContext(context.Background())
	opts.BackplaneOverride = srv.URL
	err := runDecision(cmd, stubID, "approve", reason, opts)
	return touchRun{stdout.String(), stderr.String(), err, *signIns, srv.URL}
}

func TestTouchRequiredHandsOverAndNeverOpensTheSignIn(t *testing.T) {
	for _, level := range []string{"dangerous", "destructive", ""} {
		t.Run("level="+level, func(t *testing.T) {
			s := &touchServer{
				linkHT: http.StatusOK, linkBody: goodLink(),
				reads: []api.ApprovalRequestView{
					view(t, level, "pending", ""), view(t, level, "pending", ""),
					view(t, level, "approved", "alice@example.com"),
				},
			}
			run := runTouchApprove(t, s, decisionOpts{}, "")
			if run.err != nil {
				t.Fatalf("runDecision: %v\nstderr:\n%s", run.err, run.stderr)
			}
			if run.signIns != 0 || len(s.decides) != 0 {
				t.Fatalf("sign-ins %d, decides %d; want none: the touch approves", run.signIns, len(s.decides))
			}
			wantURL := run.srvURL + touchPath
			for _, want := range []string{"K   7   P   Q   2   X", wantURL, "needs your passkey", "▀"} {
				if !strings.Contains(run.stderr, want) {
					t.Errorf("stderr misses %q:\n%s", want, run.stderr)
				}
			}
			if len(s.opened) != 1 || s.opened[0] != wantURL {
				t.Errorf("browser opened %v, want [%s]", s.opened, wantURL)
			}
			if !strings.Contains(run.stdout, "→ approved") {
				t.Errorf("stdout does not say approved:\n%s", run.stdout)
			}
		})
	}
}

func TestTouchRequiredAnswerOfTheApproveHandsOver(t *testing.T) {
	// The CLI saw caution, so it signed in; MEHO answered touch_required.
	s := &touchServer{
		linkHT: http.StatusOK, linkBody: goodLink(), decideHT: http.StatusUnauthorized,
		reads: []api.ApprovalRequestView{
			view(t, "caution", "pending", ""), view(t, "caution", "approved", "alice@example.com"),
		},
	}
	run := runTouchApprove(t, s, decisionOpts{}, "")
	if run.err != nil {
		t.Fatalf("runDecision: %v\nstderr:\n%s", run.err, run.stderr)
	}
	if run.signIns != 1 || len(s.decides) != 1 {
		t.Fatalf("sign-ins %d, decides %d; want one each and no second sign-in", run.signIns, len(s.decides))
	}
	if s.linkCalls != 1 || !strings.Contains(run.stderr, touchCode[:1]) {
		t.Fatalf("link calls %d; stderr:\n%s", s.linkCalls, run.stderr)
	}
}

func TestTouchLinkThatEndsApprovesNothing(t *testing.T) {
	link := goodLink()
	link.ExpiresInSeconds = 1
	s := &touchServer{linkHT: http.StatusOK, linkBody: link,
		reads: []api.ApprovalRequestView{view(t, "destructive", "pending", "")}}
	run := runTouchApprove(t, s, decisionOpts{}, "")
	if run.err == nil {
		t.Fatalf("want an error when the link ended; stdout:\n%s", run.stdout)
	}
	if !strings.Contains(run.stderr, "touch link ended") || !strings.Contains(run.stderr, "Nothing was approved") {
		t.Errorf("stderr does not say the link ended:\n%s", run.stderr)
	}
	if run.signIns != 0 || len(s.decides) != 0 {
		t.Errorf("sign-ins %d, decides %d; want none", run.signIns, len(s.decides))
	}
}

func TestTouchDecidedBySomeoneElse(t *testing.T) {
	cases := []struct {
		name, status string
		wantErr      bool
	}{
		{"approved by another person", "approved", false},
		{"rejected by another person", "rejected", true},
		{"expired", "expired", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &touchServer{linkHT: http.StatusOK, linkBody: goodLink(),
				reads: []api.ApprovalRequestView{
					view(t, "dangerous", "pending", ""), view(t, "dangerous", tc.status, "bob@example.com"),
				}}
			run := runTouchApprove(t, s, decisionOpts{}, "")
			if (run.err != nil) != tc.wantErr {
				t.Fatalf("err %v, want error %v\nstderr:\n%s", run.err, tc.wantErr, run.stderr)
			}
			if !strings.Contains(run.stdout, "bob@example.com") {
				t.Errorf("stdout does not name who decided:\n%s", run.stdout)
			}
			if tc.wantErr && !strings.Contains(run.stderr, "is "+tc.status+", not approved") {
				t.Errorf("stderr does not say why:\n%s", run.stderr)
			}
			if len(s.decides) != 0 {
				t.Errorf("decides %d, want none", len(s.decides))
			}
		})
	}
}

func TestTouchNoWaitPrintsTheLinkAndExits(t *testing.T) {
	s := &touchServer{linkHT: http.StatusOK, linkBody: goodLink(),
		reads: []api.ApprovalRequestView{view(t, "destructive", "pending", "")}}
	run := runTouchApprove(t, s, decisionOpts{NoWait: true}, touchSecret)
	if run.err != nil {
		t.Fatalf("runDecision: %v\nstderr:\n%s", run.err, run.stderr)
	}
	if s.nReads != 1 {
		t.Errorf("reads %d, want only the read before the link", s.nReads)
	}
	if !strings.Contains(run.stderr, touchPath) || !strings.Contains(run.stderr, "--no-wait") {
		t.Errorf("stderr misses the link or the no-wait line:\n%s", run.stderr)
	}
	if !strings.Contains(run.stderr, "--reason is not sent") {
		t.Errorf("stderr does not say the reason stays behind:\n%s", run.stderr)
	}
	if strings.Contains(run.stdout+run.stderr, touchSecret) {
		t.Errorf("the reason text was printed")
	}
}

func TestTouchNotRequiredKeepsTheSignIn(t *testing.T) {
	for _, tc := range []struct {
		name string
		ht   int
		body any
	}{
		{"switch off", http.StatusConflict, map[string]string{"detail": "touch_not_required"}},
		{"older MEHO", http.StatusNotFound, map[string]string{"detail": "Not Found"}},
		{"older MEHO 405", http.StatusMethodNotAllowed, map[string]string{"detail": "Method Not Allowed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &touchServer{linkHT: tc.ht, linkBody: tc.body,
				reads: []api.ApprovalRequestView{
					view(t, "destructive", "pending", ""), view(t, "destructive", "approved", "alice@example.com"),
				}}
			run := runTouchApprove(t, s, decisionOpts{}, "")
			if run.err != nil {
				t.Fatalf("runDecision: %v\nstderr:\n%s", run.err, run.stderr)
			}
			if run.signIns != 1 || len(s.decides) != 1 || len(s.opened) != 0 {
				t.Errorf("sign-ins %d, decides %d, opened %v; want the sign-in path", run.signIns, len(s.decides), s.opened)
			}
		})
	}
}

func TestTouchLinkRefusalsApproveNothing(t *testing.T) {
	bad := goodLink()
	bad.TouchUrl = "https://elsewhere.example/ui/approvals/x"
	noCode := goodLink()
	noCode.MatchCode = ""
	noTime := goodLink()
	noTime.ExpiresInSeconds = 0
	for _, tc := range []struct {
		name string
		ht   int
		body any
		want string
	}{
		{"may not approve", http.StatusForbidden, map[string]string{"detail": "may_not_approve"}, "may_not_approve"},
		{"other tenant or gone", http.StatusNotFound, map[string]string{"detail": "approval_request_not_found"}, "not"},
		{"decided meanwhile", http.StatusConflict, map[string]string{"detail": "approval_request_already_rejected"}, "already_rejected"},
		{"server error", http.StatusInternalServerError, map[string]string{"detail": "boom"}, "500"},
		{"link to another site", http.StatusOK, bad, "cannot use"},
		{"no match code", http.StatusOK, noCode, "cannot use"},
		{"no lifetime", http.StatusOK, noTime, "cannot use"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &touchServer{linkHT: tc.ht, linkBody: tc.body,
				reads: []api.ApprovalRequestView{view(t, "destructive", "pending", "")}}
			run := runTouchApprove(t, s, decisionOpts{}, "")
			if run.err == nil {
				t.Fatalf("want an error; stdout:\n%s", run.stdout)
			}
			if !strings.Contains(strings.ToLower(run.stderr), strings.ToLower(tc.want)) {
				t.Errorf("stderr misses %q:\n%s", tc.want, run.stderr)
			}
			if run.signIns != 0 || len(s.decides) != 0 || len(s.opened) != 0 {
				t.Errorf("sign-ins %d, decides %d, opened %v; want none", run.signIns, len(s.decides), s.opened)
			}
		})
	}
}

func TestTouchRequiredWithoutALinkFailsClosed(t *testing.T) {
	// MEHO answered touch_required, then said no link is needed.
	s := &touchServer{linkHT: http.StatusConflict, linkBody: map[string]string{"detail": "touch_not_required"},
		decideHT: http.StatusUnauthorized,
		reads:    []api.ApprovalRequestView{view(t, "destructive", "pending", "")}}
	run := runTouchApprove(t, s, decisionOpts{}, "")
	if run.err == nil || !strings.Contains(run.stderr, "gave no link") {
		t.Fatalf("want the no-link error; err %v\nstderr:\n%s", run.err, run.stderr)
	}
	if run.signIns != 1 || len(s.decides) != 1 {
		t.Errorf("sign-ins %d, decides %d; want one try only", run.signIns, len(s.decides))
	}
}

func TestSeveralIDsGiveEachTouchRequestItsOwnLink(t *testing.T) {
	touch := &touchServer{linkHT: http.StatusOK, linkBody: goodLink(),
		reads: []api.ApprovalRequestView{
			view(t, "destructive", "pending", ""), view(t, "destructive", "approved", "alice@example.com"),
		}}
	other := view(t, "caution", "pending", "")
	other.Id = mustUUID(t, touchID2)
	approvedOther := view(t, "caution", "approved", "alice@example.com")
	approvedOther.Id = other.Id
	sign := &touchServer{linkHT: http.StatusConflict, linkBody: map[string]string{"detail": "touch_not_required"},
		reads: []api.ApprovalRequestView{other, approvedOther}}
	routes := touch.routes(t, stubID)
	for k, h := range sign.routes(t, touchID2) {
		routes[k] = h
	}
	srv := mockBackplane(t, routes)
	t.Cleanup(srv.Close)
	signIns := stubSignIn(t)
	fastTouch(t, touch)
	storeToken(t, srv.URL)
	oldTerm := inputIsTerminal
	inputIsTerminal = func(io.Reader) bool { return true }
	t.Cleanup(func() { inputIsTerminal = oldTerm })
	cmd := &cobra.Command{Use: "approve"}
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetIn(strings.NewReader("yes\nyes\n"))
	cmd.SetContext(context.Background())

	err := runApproveMany(cmd, []string{stubID, touchID2}, "", false, srv.URL)

	if err != nil {
		t.Fatalf("runApproveMany: %v\nstderr:\n%s", err, stderr.String())
	}
	if len(touch.decides) != 0 || len(sign.decides) != 1 || *signIns != 1 {
		t.Errorf("touch decides %d, sign-in decides %d, sign-ins %d; want 0, 1, 1",
			len(touch.decides), len(sign.decides), *signIns)
	}
	if !strings.Contains(stdout.String(), "Approved 2 of 2") {
		t.Errorf("stdout:\n%s", stdout.String())
	}
}

func TestIsTouchRequiredReadsOnlyTheTouchAnswer(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"touch required", &httpResponseError{401, []byte(`{"detail":{"detail":"touch_required"}}`)}, true},
		{"sign-in required", &httpResponseError{401, []byte(`{"detail":{"detail":"approval_sign_in_required"}}`)}, false},
		{"flat detail", &httpResponseError{401, []byte(`{"detail":"touch_required"}`)}, false},
		{"403 with the word", &httpResponseError{403, []byte(`{"detail":{"detail":"touch_required"}}`)}, false},
		{"not JSON", &httpResponseError{401, []byte(`touch_required`)}, false},
		{"empty", &httpResponseError{401, nil}, false},
		{"nil", nil, false},
	} {
		if got := isTouchRequired(tc.err); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestMayNeedTouch(t *testing.T) {
	for level, want := range map[string]bool{
		"safe": false, "caution": false, "dangerous": true, "destructive": true, "": true, "odd": true,
	} {
		if got := mayNeedTouch(level); got != want {
			t.Errorf("mayNeedTouch(%q) = %v, want %v", level, got, want)
		}
	}
}

func TestInOrderStepThatNeedsATouchGetsItsLink(t *testing.T) {
	pending := view(t, "destructive", "pending", "")
	s := &touchServer{linkHT: http.StatusOK, linkBody: goodLink(),
		reads: []api.ApprovalRequestView{pending, pending, view(t, "destructive", "approved", "alice@example.com")}}
	routes := s.routes(t, stubID)
	routes["GET /api/v1/approvals"] = func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, http.StatusOK, []api.ApprovalRequestView{pending})
	}
	srv := mockBackplane(t, routes)
	t.Cleanup(srv.Close)
	signIns := stubSignIn(t)
	fastTouch(t, s)
	storeToken(t, srv.URL)
	cmd := &cobra.Command{Use: "approve"}
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetIn(strings.NewReader("yes\n"))
	cmd.SetContext(context.Background())

	err := runInOrder(cmd, inOrderOpts{WorkRef: "CHG-1", BackplaneOverride: srv.URL})

	if err != nil {
		t.Fatalf("runInOrder: %v\nstderr:\n%s", err, stderr.String())
	}
	if *signIns != 0 || len(s.decides) != 0 || s.linkCalls != 1 {
		t.Errorf("sign-ins %d, decides %d, link calls %d; want 0, 0, 1", *signIns, len(s.decides), s.linkCalls)
	}
	if !strings.Contains(stdout.String(), "approved with your passkey touch; ran OK") {
		t.Errorf("stdout:\n%s", stdout.String())
	}
}

func TestInOrderStopsWhenTheTouchLinkEnds(t *testing.T) {
	pending := view(t, "dangerous", "pending", "")
	link := goodLink()
	link.ExpiresInSeconds = 1
	s := &touchServer{linkHT: http.StatusOK, linkBody: link, reads: []api.ApprovalRequestView{pending}}
	routes := s.routes(t, stubID)
	routes["GET /api/v1/approvals"] = func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, http.StatusOK, []api.ApprovalRequestView{pending})
	}
	srv := mockBackplane(t, routes)
	t.Cleanup(srv.Close)
	stubSignIn(t)
	fastTouch(t, s)
	storeToken(t, srv.URL)
	cmd := &cobra.Command{Use: "approve"}
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetIn(strings.NewReader("yes\n"))
	cmd.SetContext(context.Background())

	err := runInOrder(cmd, inOrderOpts{WorkRef: "CHG-1", BackplaneOverride: srv.URL})

	if err == nil || !strings.Contains(stdout.String(), "touch link ended") {
		t.Fatalf("want a stop at the ended link; err %v\nstdout:\n%s", err, stdout.String())
	}
	if len(s.decides) != 0 {
		t.Errorf("decides %d, want none", len(s.decides))
	}
}
