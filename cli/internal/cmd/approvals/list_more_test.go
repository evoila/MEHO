// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
)

// The list route returns at most 500 requests and sets moreResultsHeader
// when more match. These tests pin how the CLI reads that header.

func listServerWithMore(t *testing.T, more string, n int) *httptest.Server {
	t.Helper()
	views := make([]api.ApprovalRequestView, n)
	for i := range views {
		views[i] = newApprovalView(t, "pending", "")
	}
	return mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals": func(w http.ResponseWriter, _ *http.Request) {
			if more != "" {
				w.Header().Set(moreResultsHeader, more)
			}
			writeJSON(t, w, http.StatusOK, views)
		},
	})
}

func TestListNotesNextOffsetWhenMoreMatch(t *testing.T) {
	for _, jsonOut := range []bool{false, true} {
		srv := listServerWithMore(t, "true", 2)
		stderr, err := runListWithMock(t, srv, listOpts{StatusFilter: "all", Limit: 2, Offset: 4, JSONOut: jsonOut})
		srv.Close()
		if err != nil {
			t.Fatalf("runList (json=%v): %v (stderr: %s)", jsonOut, err, stderr.String())
		}
		if !strings.Contains(stderr.String(), "more requests match; see the next page with --offset 6") {
			t.Errorf("json=%v: stderr should give the next offset; got %q", jsonOut, stderr.String())
		}
	}
}

func TestListHasNoNoteWithoutTheHeader(t *testing.T) {
	// Absent, "false" and any other value all mean the page is the last one.
	for _, more := range []string{"", "false", "TRUE ", "1"} {
		srv := listServerWithMore(t, more, 1)
		stderr, err := runListWithMock(t, srv, listOpts{StatusFilter: "all"})
		srv.Close()
		if err != nil {
			t.Fatalf("runList (header %q): %v", more, err)
		}
		if strings.Contains(stderr.String(), "more requests match") {
			t.Errorf("header %q: unexpected note %q", more, stderr.String())
		}
	}
}

func TestListHasNoNoteOnAnError(t *testing.T) {
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(moreResultsHeader, "true")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("boom"))
		},
	})
	defer srv.Close()

	stderr, err := runListWithMock(t, srv, listOpts{StatusFilter: "all", JSONOut: true})
	if err == nil {
		t.Fatal("want an error for a 500")
	}
	if strings.Contains(stderr.String(), "more requests match") {
		t.Errorf("a failed call must not print the paging note; got %q", stderr.String())
	}
}

// TestInOrderRefusesACutList: approving in order on a list the server cut
// would stop early and look complete, so nothing is approved.
func TestInOrderRefusesACutList(t *testing.T) {
	rows := []groupRow{
		{status: "pending", level: "caution", dispatch: "ok"},
		{status: "pending", level: "caution", dispatch: "ok"},
	}
	rec, _, stderr, err := runInOrderWithMockList(t, rows, yesAll, true, true)
	if err == nil {
		t.Fatal("want an error for a cut list")
	}
	if len(rec.decided) != 0 {
		t.Errorf("no step may be decided on a cut list; decided %v", rec.decided)
	}
	if !strings.Contains(stderr, output.ErrCodeUnexpected) || !strings.Contains(stderr, "approve them by id instead") {
		t.Errorf("stderr should say why and what to do; got %q", stderr)
	}
}

// TestListFailsOnAnAnswerWithoutAList: a 2xx answer whose body is not a
// request list is an error, not an empty table and not a paging note.
func TestListFailsOnAnAnswerWithoutAList(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusNoContent} {
		srv := mockBackplane(t, map[string]mockHandler{
			"GET /api/v1/approvals": func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(moreResultsHeader, "true")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				if status == http.StatusOK {
					_, _ = w.Write([]byte("null"))
				}
			},
		})
		stderr, err := runListWithMock(t, srv, listOpts{StatusFilter: "all", JSONOut: true})
		srv.Close()
		if err == nil {
			t.Fatalf("HTTP %d: want an error for an answer without a list", status)
		}
		if !strings.Contains(err.Error()+stderr.String(), "no JSON body decoded") {
			t.Errorf("HTTP %d: error should say the list is missing; got %v / %q", status, err, stderr.String())
		}
		if strings.Contains(stderr.String(), "more requests match") {
			t.Errorf("HTTP %d: no paging note on a broken answer; got %q", status, stderr.String())
		}
	}
}
