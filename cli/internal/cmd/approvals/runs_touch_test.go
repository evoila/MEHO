// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evoila/meho/cli/internal/api"
)

// The hand-over of a run approval to the passkey touch link (#6220).

const runTouchPath = "/ui/run-approvals/" + runID + "?challenge=33333333-3333-3333-3333-333333333333"

// runTouchServer is a fake MEHO for the run approval touch tests. The
// reads of the run approval come from statuses in turn; the last repeats.
type runTouchServer struct {
	mu        sync.Mutex
	statuses  []string
	nReads    int
	linkHT    int
	linkBody  any
	approveHT int
	approves  int
	linkCalls int
	opened    []string
	// readHT, when set, is the answer of every read of the run approval.
	readHT int
	// stallFrom, when above 0, makes read number stallFrom (1 is the
	// first) and every later read hang until the CLI gives up on it.
	stallFrom int
}

func (s *runTouchServer) routes(t *testing.T) map[string]mockHandler {
	base := "/api/v1/service-principals/run-approvals/" + runID
	return map[string]mockHandler{
		"GET " + base: func(w http.ResponseWriter, r *http.Request) {
			s.mu.Lock()
			n := min(s.nReads, len(s.statuses)-1)
			s.nReads++
			stall := s.stallFrom > 0 && s.nReads >= s.stallFrom
			status := s.statuses[n]
			s.mu.Unlock()
			if stall {
				<-r.Context().Done()
				return
			}
			if s.readHT != 0 {
				writeJSON(t, w, s.readHT, map[string]string{"detail": "made-up failure"})
				return
			}
			writeJSON(t, w, http.StatusOK, newRunApproval(t, status))
		},
		"POST " + base + "/touch-link": func(w http.ResponseWriter, _ *http.Request) {
			s.mu.Lock()
			s.linkCalls++
			s.mu.Unlock()
			writeJSON(t, w, s.linkHT, s.linkBody)
		},
		"POST " + base + "/approve": func(w http.ResponseWriter, _ *http.Request) {
			s.mu.Lock()
			s.approves++
			s.mu.Unlock()
			if s.approveHT == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate",
					`Bearer error="insufficient_user_authentication", acr_values="meho-touch", max_age=0`)
				writeJSON(t, w, http.StatusUnauthorized, map[string]any{"detail": map[string]string{
					"detail": "touch_required", "message": "needs a passkey", "touch_url": "/ui/run-approvals/" + runID,
				}})
				return
			}
			writeJSON(t, w, http.StatusOK, newRunApproval(t, "approved"))
		},
	}
}

func goodRunLink() api.TouchLinkView {
	return api.TouchLinkView{TouchUrl: runTouchPath, MatchCode: touchCode, ExpiresInSeconds: 120}
}

func notRequired() map[string]string { return map[string]string{"detail": "touch_not_required"} }

type runTouchResult struct {
	stdout, stderr string
	err            error
	signIns        int
	srvURL         string
}

func runRunsApprove(t *testing.T, s *runTouchServer, extra ...string) runTouchResult {
	t.Helper()
	srv := mockBackplane(t, s.routes(t))
	t.Cleanup(srv.Close)
	signIns := stubSignIn(t)
	oldPoll, oldExtra, oldOpen := touchPollInterval, touchWaitExtra, openTouchBrowser
	touchPollInterval, touchWaitExtra = 5*time.Millisecond, 0
	openTouchBrowser = func(u string) error {
		s.mu.Lock()
		s.opened = append(s.opened, u)
		s.mu.Unlock()
		return nil
	}
	t.Cleanup(func() { touchPollInterval, touchWaitExtra, openTouchBrowser = oldPoll, oldExtra, oldOpen })
	storeToken(t, srv.URL)
	cmd := newRunsApproveCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(append([]string{runID, "--confirm", "--backplane", srv.URL}, extra...))
	err := cmd.ExecuteContext(context.Background())
	return runTouchResult{stdout.String(), stderr.String(), err, *signIns, srv.URL}
}

func TestRunTouchHandsOverAndNeverOpensTheSignIn(t *testing.T) {
	s := &runTouchServer{
		linkHT: http.StatusOK, linkBody: goodRunLink(),
		statuses: []string{"pending", "pending", "approved"},
	}
	run := runRunsApprove(t, s)
	if run.err != nil {
		t.Fatalf("approve: %v\nstderr:\n%s", run.err, run.stderr)
	}
	if run.signIns != 0 || s.approves != 0 {
		t.Fatalf("sign-ins %d, approves %d; want none: the touch approves", run.signIns, s.approves)
	}
	wantURL := run.srvURL + runTouchPath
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
}

func TestRunTouchNotRequiredKeepsTheSignIn(t *testing.T) {
	// A list with only safe and caution entries; or a MEHO without the route.
	for name, s := range map[string]*runTouchServer{
		"caution only": {linkHT: http.StatusConflict, linkBody: notRequired(), statuses: []string{"pending"}},
		"older MEHO":   {linkHT: http.StatusNotFound, linkBody: map[string]string{"detail": "Not Found"}, statuses: []string{"pending"}},
	} {
		t.Run(name, func(t *testing.T) {
			run := runRunsApprove(t, s)
			if run.err != nil {
				t.Fatalf("approve: %v\nstderr:\n%s", run.err, run.stderr)
			}
			if run.signIns != 1 || s.approves != 1 || len(s.opened) != 0 {
				t.Fatalf("sign-ins %d, approves %d, opened %v; want the sign-in approve", run.signIns, s.approves, s.opened)
			}
		})
	}
}

func TestRunTouchRequiredAnswerOfTheApproveHandsOver(t *testing.T) {
	// The link said no touch; then the list changed and MEHO answered touch_required.
	calls := 0
	s := &runTouchServer{approveHT: http.StatusUnauthorized, statuses: []string{"pending", "approved"}}
	srvRoutes := s.routes(t)
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/service-principals/run-approvals/" + runID:               srvRoutes["GET /api/v1/service-principals/run-approvals/"+runID],
		"POST /api/v1/service-principals/run-approvals/" + runID + "/approve": srvRoutes["POST /api/v1/service-principals/run-approvals/"+runID+"/approve"],
		"POST /api/v1/service-principals/run-approvals/" + runID + "/touch-link": func(w http.ResponseWriter, _ *http.Request) {
			calls++
			if calls == 1 {
				writeJSON(t, w, http.StatusConflict, notRequired())
				return
			}
			writeJSON(t, w, http.StatusOK, goodRunLink())
		},
	})
	defer srv.Close()
	signIns := stubSignIn(t)
	oldPoll, oldOpen := touchPollInterval, openTouchBrowser
	touchPollInterval, openTouchBrowser = 5*time.Millisecond, func(string) error { return nil }
	t.Cleanup(func() { touchPollInterval, openTouchBrowser = oldPoll, oldOpen })
	storeToken(t, srv.URL)
	cmd := newRunsApproveCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{runID, "--confirm", "--backplane", srv.URL})
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		t.Fatalf("approve: %v\nstderr:\n%s", err, stderr.String())
	}
	if *signIns != 1 || s.approves != 1 || calls != 2 {
		t.Fatalf("sign-ins %d, approves %d, link calls %d; want one sign-in, no retry, then the link", *signIns, s.approves, calls)
	}
	if !strings.Contains(stdout.String(), "→ approved") {
		t.Errorf("stdout does not say approved:\n%s", stdout.String())
	}
}

func TestRunTouchRequiredWithoutALinkFailsClosed(t *testing.T) {
	s := &runTouchServer{
		linkHT: http.StatusConflict, linkBody: notRequired(),
		approveHT: http.StatusUnauthorized, statuses: []string{"pending"},
	}
	run := runRunsApprove(t, s)
	if run.err == nil || !strings.Contains(run.stderr, "gave no link") {
		t.Fatalf("want the no-link error; err %v\nstderr:\n%s", run.err, run.stderr)
	}
	if s.approves != 1 {
		t.Errorf("approves %d, want exactly the one refused approve", s.approves)
	}
}

func TestRunTouchThatDoesNotEndApprovedExitsNonZero(t *testing.T) {
	for name, tc := range map[string]struct {
		statuses []string
		want     string
		// linkEnds gives a 1 s link and one read, so the link always
		// ends between two reads, never during one.
		linkEnds bool
	}{
		"link ends":   {[]string{"pending"}, "the touch link ended and the run approval still waits", true},
		"turned down": {[]string{"pending", "revoked"}, "the run approval is revoked, not approved", false},
		"expired":     {[]string{"expired"}, "the run approval is expired, not approved", false},
	} {
		t.Run(name, func(t *testing.T) {
			s := &runTouchServer{linkHT: http.StatusOK, linkBody: goodRunLink(), statuses: tc.statuses}
			if tc.linkEnds {
				s.linkBody = api.TouchLinkView{TouchUrl: runTouchPath, MatchCode: touchCode, ExpiresInSeconds: 1}
				readOnceThenWait(t)
			}
			run := runRunsApprove(t, s)
			if run.err == nil || !strings.Contains(run.stderr, "MEHO did not approve") ||
				!strings.Contains(run.stderr, tc.want) {
				t.Fatalf("want a non-zero exit with %q; err %v\nstderr:\n%s", tc.want, run.err, run.stderr)
			}
			if s.approves != 0 || run.signIns != 0 {
				t.Errorf("approves %d, sign-ins %d; want none", s.approves, run.signIns)
			}
		})
	}
}

func TestRunTouchNoWaitPrintsTheLinkAndExits(t *testing.T) {
	s := &runTouchServer{linkHT: http.StatusOK, linkBody: goodRunLink(), statuses: []string{"pending"}}
	run := runRunsApprove(t, s, "--no-wait")
	if run.err != nil {
		t.Fatalf("approve: %v\nstderr:\n%s", run.err, run.stderr)
	}
	if s.nReads != 0 || s.approves != 0 {
		t.Errorf("reads %d, approves %d; want none with --no-wait", s.nReads, s.approves)
	}
	if !strings.Contains(run.stderr, "--no-wait") || !strings.Contains(run.stderr, run.srvURL+runTouchPath) {
		t.Errorf("stderr misses the link or the no-wait note:\n%s", run.stderr)
	}
}

func TestRunTouchLinkRefusalsApproveNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   any
		want   string
	}{
		"other tenant":    {http.StatusNotFound, map[string]string{"detail": "run_approval_not_found"}, "run_approval_not_found"},
		"may not approve": {http.StatusForbidden, map[string]string{"detail": "approval_group_required: entries[1]"}, "approval_group_required"},
		"not pending":     {http.StatusConflict, map[string]string{"detail": "run approval is revoked"}, "revoked"},
		"bad link":        {http.StatusOK, api.TouchLinkView{TouchUrl: "https://elsewhere.example/x", MatchCode: touchCode, ExpiresInSeconds: 120}, "cannot use"},
		"no match code":   {http.StatusOK, api.TouchLinkView{TouchUrl: runTouchPath, ExpiresInSeconds: 120}, "cannot use"},
	} {
		t.Run(name, func(t *testing.T) {
			s := &runTouchServer{linkHT: tc.status, linkBody: tc.body, statuses: []string{"pending"}}
			run := runRunsApprove(t, s)
			if run.err == nil || !strings.Contains(run.stderr, tc.want) {
				t.Fatalf("want an error with %q; err %v\nstderr:\n%s", tc.want, run.err, run.stderr)
			}
			if s.approves != 0 || run.signIns != 0 || len(s.opened) != 0 {
				t.Errorf("approves %d, sign-ins %d, opened %v; want none", s.approves, run.signIns, s.opened)
			}
		})
	}
}

func TestRunTouchWaitWhoseReadsFailSaysItDoesNotKnow(t *testing.T) {
	s := &runTouchServer{
		linkHT: http.StatusOK, linkBody: goodRunLink(),
		statuses: []string{"pending"}, readHT: http.StatusServiceUnavailable,
	}
	run := runRunsApprove(t, s)
	if run.err == nil {
		t.Fatalf("want a non-zero exit when no read works\nstderr:\n%s", run.stderr)
	}
	if strings.Contains(run.stdout, "→ approved") || s.approves != 0 {
		t.Errorf("stdout %q, approves %d; want no approve", run.stdout, s.approves)
	}
}

func TestRunTouchReadThatHangsPastTheEndSaysItDoesNotKnow(t *testing.T) {
	s := &runTouchServer{
		linkHT: http.StatusOK, statuses: []string{"pending"}, stallFrom: 2,
		linkBody: api.TouchLinkView{TouchUrl: runTouchPath, MatchCode: touchCode, ExpiresInSeconds: 1},
	}
	run := runRunsApprove(t, s)
	if run.err == nil || !strings.Contains(run.stderr, "does not know if it was approved") {
		t.Fatalf("want a non-zero exit that does not know; err %v\nstderr:\n%s", run.err, run.stderr)
	}
	if strings.Contains(run.stderr, "still waits") || strings.Contains(run.stdout, "→") {
		t.Errorf("an old pending read was reported after a hung read\nstdout:\n%s\nstderr:\n%s", run.stdout, run.stderr)
	}
	// The hung read's handler may still hold the counters: read them
	// under the lock.
	s.mu.Lock()
	reads, approves := s.nReads, s.approves
	s.mu.Unlock()
	if reads < 2 || approves != 0 || run.signIns != 0 {
		t.Errorf("reads %d, approves %d, sign-ins %d; want 2+ reads and nothing sent", reads, approves, run.signIns)
	}
}

func TestRunTouchPendingThenAReadThatHangsSaysItDoesNotKnow(t *testing.T) {
	// Read 1 is the read before the link, read 2 shows the list still
	// waiting, and read 3 hangs past the deadline. The CLI does not know
	// what happened after read 2, so it must not say the list still waits.
	s := &runTouchServer{
		linkHT: http.StatusOK, statuses: []string{"pending"}, stallFrom: 3,
		linkBody: api.TouchLinkView{TouchUrl: runTouchPath, MatchCode: touchCode, ExpiresInSeconds: 1},
	}
	run := runRunsApprove(t, s)
	s.mu.Lock()
	reads, approves := s.nReads, s.approves
	s.mu.Unlock()
	if reads < 3 {
		t.Fatalf("reads %d, want a pending read and then a hanging one", reads)
	}
	if run.err == nil || !strings.Contains(run.stderr, "does not know if it was approved") {
		t.Fatalf("want the not-known error; err %v\nstderr:\n%s", run.err, run.stderr)
	}
	if strings.Contains(run.stderr, "still waits") || approves != 0 || run.signIns != 0 {
		t.Errorf("approves %d, sign-ins %d; want none and no still-waits text\nstderr:\n%s",
			approves, run.signIns, run.stderr)
	}
}

func TestRunTouchLinkOverTheLimitApprovesNothing(t *testing.T) {
	s := &runTouchServer{
		linkHT:   http.StatusTooManyRequests,
		linkBody: map[string]string{"detail": "too many approval steps; try again in 40 seconds"},
		statuses: []string{"pending"},
	}
	run := runRunsApprove(t, s)
	if run.err == nil || s.approves != 0 || run.signIns != 0 {
		t.Fatalf("err %v, approves %d, sign-ins %d; want an error and nothing sent\nstderr:\n%s",
			run.err, s.approves, run.signIns, run.stderr)
	}
}
