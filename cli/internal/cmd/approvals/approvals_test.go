// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package approvals

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/auth"
	"github.com/evoila/meho/cli/internal/output"
)

// ---------- helpers ----------

// inMemoryStore satisfies auth.TokenStore without touching the OS
// keyring or the filesystem. Mirrors the shape of the helper in
// cli/internal/api/client_test.go (which is unexported, so cannot
// be imported across packages).
type inMemoryStore struct {
	entries map[string]auth.StoredToken
}

func (s *inMemoryStore) key(service, user string) string {
	return service + "\x00" + user
}

func (s *inMemoryStore) Save(service, user string, tok auth.StoredToken) error {
	if s.entries == nil {
		s.entries = map[string]auth.StoredToken{}
	}
	s.entries[s.key(service, user)] = tok
	return nil
}

func (s *inMemoryStore) Load(service, user string) (auth.StoredToken, error) {
	tok, ok := s.entries[s.key(service, user)]
	if !ok {
		return auth.StoredToken{}, auth.ErrTokenNotFound
	}
	return tok, nil
}

func (s *inMemoryStore) Delete(service, user string) error {
	delete(s.entries, s.key(service, user))
	return nil
}

func (inMemoryStore) Describe() string { return "in-memory test store" }

// newTestClient builds an AuthedClient backed by an in-memory store
// pre-loaded with a bearer for the supplied test server. Bypasses
// the production keychain / config-file path. Mirrors the test
// substrate used by client_test.go.
func newTestClient(t *testing.T, srv *httptest.Server) *api.AuthedClient {
	t.Helper()
	stubSignIn(t)
	store := &inMemoryStore{}
	service, user := auth.KeyForBackplane(srv.URL)
	_ = store.Save(service, user, auth.StoredToken{
		BackplaneURL: srv.URL,
		AccessToken:  "test-bearer",
		Expiry:       time.Now().Add(time.Hour),
	})
	client, err := api.NewAuthedClient(context.Background(), srv.URL,
		api.AuthedClientOptions{Store: store, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewAuthedClient: %v", err)
	}
	return client
}

// stubID is a fixed UUID used in every approval-API fixture. Reading
// the literal "11111111-..." in a request URL or response body in a
// test failure makes the assertion easier to chase than a random
// uuid.New() that changes per test run.
const stubID = "11111111-1111-1111-1111-111111111111"

func newApprovalView(t *testing.T, status, reason string) api.ApprovalRequestView {
	t.Helper()
	id, err := uuid.Parse(stubID)
	if err != nil {
		t.Fatalf("uuid.Parse(stubID): %v", err)
	}
	tenant, err := uuid.Parse("22222222-2222-2222-2222-222222222222")
	if err != nil {
		t.Fatalf("uuid.Parse(tenant): %v", err)
	}
	reviewed := "alice@example.com"
	var reviewedBy *string
	if reason != "" {
		reviewedBy = &reviewed
	}
	return api.ApprovalRequestView{
		Id:           id,
		TenantId:     tenant,
		Status:       api.ApprovalRequestStatus(status),
		ConnectorId:  "vmware-rest-9.0",
		OpId:         "GET:/api/vcenter/cluster",
		ParamsHash:   "deadbeef",
		PrincipalSub: "user-abc",
		CreatedAt:    "2026-05-28T12:00:00Z",
		ReviewedBy:   reviewedBy,
	}
}

// mockHandler is the HandlerFunc alias mockBackplane keys its
// routing table on. Same shape as connector_test.go's helper.
type mockHandler = http.HandlerFunc

// mockBackplane stands up an httptest.Server that routes by
// `<METHOD> <path>`. The empty key acts as a catch-all so tests can
// validate URL escaping or other path-derived behaviour without
// over-specifying. Mirrors connector_test.go's helper to keep the
// in-package test surface uniform across verb trees.
func mockBackplane(t *testing.T, routes map[string]mockHandler) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Method + " " + r.URL.Path
		if h, ok := routes[key]; ok {
			h(w, r)
			return
		}
		if h, ok := routes[""]; ok {
			h(w, r)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/touch-link") {
			// A MEHO with APPROVAL_PRESENCE_TOUCH off: no passkey touch (#6217).
			writeJSON(t, w, http.StatusConflict, map[string]string{"detail": "touch_not_required"})
			return
		}
		t.Errorf("mockBackplane: unhandled route %s", key)
		w.WriteHeader(http.StatusNotFound)
	}))
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, body any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Errorf("writeJSON marshal: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(raw); err != nil {
		t.Errorf("writeJSON write: %v", err)
	}
}

// readJSONBody decodes the request body into a fresh value of v's
// type. Used by handlers that want to assert on the wire shape they
// received (typically against a generated `api.*RequestBody` type,
// not a consumer-side duplicate).
func readJSONBody[T any](t *testing.T, r *http.Request) T {
	t.Helper()
	var v T
	if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return v
}

// ---------- helper-function tests ----------

// TestTrimmedBodyDropsTrailingWhitespace pins the small renderer
// helper. Backplane responses often arrive with a trailing newline;
// dropping it keeps the error envelope's `HTTP 500: foo` shape
// stable in the operator-visible output.
func TestTrimmedBodyDropsTrailingWhitespace(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"plain", "plain"},
		{"trail\n", "trail"},
		{"trail \r\n", "trail"},
		{"trail\t  ", "trail"},
		{"", "(empty body)"},
		{"   \n", "(empty body)"},
		{"   leading kept", "   leading kept"},
	}
	for _, tc := range cases {
		if got := trimmedBody([]byte(tc.in)); got != tc.want {
			t.Errorf("trimmedBody(%q) = %q; want %q", tc.in, got, tc.want)
		}
	}
}

// TestParseRequestIDRejectsGarbage pins the UUID-at-the-edge
// behaviour the show / approve / reject verbs share. Garbage input
// surfaces a clean output.Unexpected (no panic, no `fmt.Errorf`
// blob halfway through a request).
func TestParseRequestIDRejectsGarbage(t *testing.T) {
	cases := []string{
		"not-a-uuid",
		"",
		"11111111-1111-1111-1111-1111111111", // one char short
	}
	for _, in := range cases {
		_, err := parseRequestID(in)
		if err == nil {
			t.Errorf("parseRequestID(%q): expected rejection, got nil err", in)
			continue
		}
		if !strings.Contains(err.Error(), "approval-id is not a valid UUID") {
			t.Errorf("parseRequestID(%q): unexpected error %q", in, err)
		}
	}
}

// TestParseRequestIDAcceptsValid pins the happy path so a regression
// to strict v4-only parsing (uuid.MustParse rejects v1/v3/v5) would
// surface here.
func TestParseRequestIDAcceptsValid(t *testing.T) {
	got, err := parseRequestID(stubID)
	if err != nil {
		t.Fatalf("parseRequestID(%q): %v", stubID, err)
	}
	if got.String() != stubID {
		t.Errorf("round-trip: got %q want %q", got.String(), stubID)
	}
}

// ---------- list verb ----------

// TestListPassesTypedStatusParam pins the load-bearing G0.12-T1
// migration claim: list passes the typed `status` param through the
// generated client, no string-concat. The mock asserts on the
// decoded query param shape.
func TestListPassesTypedStatusParam(t *testing.T) {
	var seenStatus string
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals": func(w http.ResponseWriter, r *http.Request) {
			seenStatus = r.URL.Query().Get("status")
			writeJSON(t, w, http.StatusOK, []api.ApprovalRequestView{
				newApprovalView(t, "pending", ""),
			})
		},
	})
	defer srv.Close()
	client := newTestClient(t, srv)

	items, _, err := fetchList(context.Background(), client, listOpts{StatusFilter: "pending"})
	if err != nil {
		t.Fatalf("fetchList: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(items))
	}
	if seenStatus != "pending" {
		t.Errorf("expected status=pending on the wire, got %q", seenStatus)
	}
	if items[0].Id.String() != stubID {
		t.Errorf("decoded ApprovalRequestView.Id: got %q want %q", items[0].Id.String(), stubID)
	}
}

// TestListOmitsStatusWhenUnset confirms an empty StatusFilter sends
// no `status` query param (the backend then applies its own default
// of `pending`).
func TestListOmitsStatusWhenUnset(t *testing.T) {
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals": func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.Query().Get("status"); got != "" {
				t.Errorf("unset StatusFilter should omit query param; got status=%q", got)
			}
			// Unset --limit / --offset (0) stay off the wire too.
			if got := r.URL.Query().Get("limit"); got != "" {
				t.Errorf("unset Limit should omit query param; got limit=%q", got)
			}
			if got := r.URL.Query().Get("offset"); got != "" {
				t.Errorf("unset Offset should omit query param; got offset=%q", got)
			}
			writeJSON(t, w, http.StatusOK, []api.ApprovalRequestView{})
		},
	})
	defer srv.Close()
	client := newTestClient(t, srv)

	if _, _, err := fetchList(context.Background(), client, listOpts{}); err != nil {
		t.Fatalf("fetchList: %v", err)
	}
}

// TestListSendsStatusAllAndPaging confirms `--status all --limit 10
// --offset 5` reaches the wire as status=all&limit=10&offset=5 (#5129).
func TestListSendsStatusAllAndPaging(t *testing.T) {
	var seen url.Values
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals": func(w http.ResponseWriter, r *http.Request) {
			seen = r.URL.Query()
			writeJSON(t, w, http.StatusOK, []api.ApprovalRequestView{
				newApprovalView(t, "approved", ""),
			})
		},
	})
	defer srv.Close()

	stderr, err := runListWithMock(t, srv, listOpts{StatusFilter: "all", Limit: 10, Offset: 5})
	if err != nil {
		t.Fatalf("runList: %v (stderr: %s)", err, stderr.String())
	}
	for key, want := range map[string]string{"status": "all", "limit": "10", "offset": "5"} {
		if got := seen.Get(key); got != want {
			t.Errorf("expected %s=%s on the wire, got %q", key, want, got)
		}
	}
}

// TestListRejectsUnknownStatus — a value outside the five accepted
// ones fails before any request, and the error names `all`.
func TestListRejectsUnknownStatus(t *testing.T) {
	cmd := &cobra.Command{Use: "list"}
	var stderr bytes.Buffer
	cmd.SetErr(&stderr)
	cmd.SetContext(context.Background())
	err := runList(cmd, listOpts{StatusFilter: "done", JSONOut: true})
	if err == nil {
		t.Fatal("expected an error for --status done")
	}
	if !strings.Contains(stderr.String(), "pending, approved, rejected, expired, withdrawn, all") {
		t.Errorf("error should list every accepted value; got:\n%s", stderr.String())
	}
}

// TestListStatusHelpNamesDefaultAndAll pins the --status help text:
// the server default is pending, and `all` is offered (#5129).
func TestListStatusHelpNamesDefaultAndAll(t *testing.T) {
	usage := newListCmd().Flags().Lookup("status").Usage
	for _, want := range []string{"withdrawn", "all", "(default: pending)"} {
		if !strings.Contains(usage, want) {
			t.Errorf("--status help missing %q: %q", want, usage)
		}
	}
}

// TestListMaps403ToInsufficientRole confirms the 403 → insufficient_role
// mapping survives the migration off the pre-G0.12 local httpError
// sentinel. Same shape as the pre-migration test would have looked,
// just driving the typed client through the verb's RunE.
func TestListMaps403ToInsufficientRole(t *testing.T) {
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("operator role required"))
		},
	})
	defer srv.Close()

	stderr, exitErr := runListWithMock(t, srv, listOpts{StatusFilter: "pending", JSONOut: true})
	assertRenderedErrorCode(t, stderr, exitErr, output.ErrCodeInsufficientRole, "operator role required")
}

// TestListMaps422ToUnexpected pins 422 (the FastAPI validation error
// route) → unexpected_response. Same gate the pre-migration
// renderHTTPError used.
func TestListMaps422ToUnexpected(t *testing.T) {
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"detail":"validation"}`))
		},
	})
	defer srv.Close()

	stderr, exitErr := runListWithMock(t, srv, listOpts{StatusFilter: "pending", JSONOut: true})
	assertRenderedErrorCode(t, stderr, exitErr, output.ErrCodeUnexpected, "validation")
}

// TestListMaps404ToApprovalRequestNotFound — the list route never
// returns 404 in practice (it's a tenant-scoped list), but the
// renderer's switch covers it for the show / decide siblings and
// the gate must survive uniformly across verbs. Pinned here so a
// rewrite of `renderHTTPStatus` can't lose the case silently.
func TestListMaps404ToApprovalRequestNotFound(t *testing.T) {
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("missing"))
		},
	})
	defer srv.Close()

	stderr, exitErr := runListWithMock(t, srv, listOpts{StatusFilter: "pending", JSONOut: true})
	assertRenderedErrorCode(t, stderr, exitErr, output.ErrCodeUnexpected, "approval_request_not_found")
}

// ---------- show verb ----------

// TestShowPathParamCarriesUUID pins the typed UUID path-param
// behaviour: the operator's string `<id>` round-trips through the
// generated client into the URL path as the canonical UUID form,
// not concatenated, not escaped twice.
func TestShowPathParamCarriesUUID(t *testing.T) {
	var seenPath string
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals/" + stubID: func(w http.ResponseWriter, r *http.Request) {
			seenPath = r.URL.Path
			writeJSON(t, w, http.StatusOK, newApprovalView(t, "pending", ""))
		},
	})
	defer srv.Close()
	client := newTestClient(t, srv)

	id, err := parseRequestID(stubID)
	if err != nil {
		t.Fatalf("parseRequestID: %v", err)
	}
	detail, err := fetchDetail(context.Background(), client, id)
	if err != nil {
		t.Fatalf("fetchDetail: %v", err)
	}
	if seenPath != "/api/v1/approvals/"+stubID {
		t.Errorf("path: got %q want %q", seenPath, "/api/v1/approvals/"+stubID)
	}
	if detail == nil || detail.Id.String() != stubID {
		t.Fatalf("decoded ApprovalRequestView.Id: got %+v want id=%q", detail, stubID)
	}
}

// TestShowRejectsGarbageIDCleanly drives the verb's RunE with a
// non-UUID arg and asserts the renderer fires output.Unexpected
// with the operator-visible hint — no panic, no fmt-into-the-URL.
func TestShowRejectsGarbageID(t *testing.T) {
	cmd, _, stderr := newCapturingCmd(t)
	err := runShow(cmd, "not-a-uuid", true, "https://meho.example", 0)
	assertRenderedErrorCode(t, stderr, err, output.ErrCodeUnexpected, "approval-id is not a valid UUID")
}

// ---------- approve / reject verbs ----------

// TestApproveDispatchesDecideAndShow pins the two-call shape:
// /decide POST with decision=approved + the supplied reason, then
// GET on the same id to re-render the view. Mirrors the same shape
// reject uses; documented here once on the approve verb.
func TestApproveDispatchesDecideAndShow(t *testing.T) {
	type call struct {
		method string
		path   string
		body   *api.DecideRequestBody
	}
	var calls []call

	srv := mockBackplane(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": func(w http.ResponseWriter, r *http.Request) {
			b := readJSONBody[api.DecideRequestBody](t, r)
			calls = append(calls, call{r.Method, r.URL.Path, &b})
			writeJSON(t, w, http.StatusOK, api.DecideResponseBody{
				ApprovalRequestId: mustUUID(t, stubID),
				Decision:          "approved",
				Reason:            "T-test",
			})
		},
		"GET /api/v1/approvals/" + stubID: func(w http.ResponseWriter, r *http.Request) {
			calls = append(calls, call{r.Method, r.URL.Path, nil})
			writeJSON(t, w, http.StatusOK, newApprovalView(t, "approved", "T-test"))
		},
	})
	defer srv.Close()
	client := newTestClient(t, srv)

	id := mustUUID(t, stubID)
	detail, _, err := postDecision(context.Background(), client, id, "approve", "T-test")
	if err != nil {
		t.Fatalf("postDecision: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 calls (decide + show); got %d: %+v", len(calls), calls)
	}
	if calls[0].method != "POST" || calls[0].path != "/api/v1/approvals/"+stubID+"/decide" {
		t.Errorf("first call: got %s %s", calls[0].method, calls[0].path)
	}
	if calls[0].body == nil || calls[0].body.Decision != "approved" {
		t.Errorf("decide body: got %+v want decision=approved", calls[0].body)
	}
	if calls[0].body.Reason == nil || *calls[0].body.Reason != "T-test" {
		t.Errorf("decide body reason: got %+v want pointer to %q", calls[0].body.Reason, "T-test")
	}
	if calls[1].method != "GET" || calls[1].path != "/api/v1/approvals/"+stubID {
		t.Errorf("second call: got %s %s", calls[1].method, calls[1].path)
	}
	if detail == nil || string(detail.Status) != "approved" {
		t.Fatalf("decoded view: got %+v want status=approved", detail)
	}
}

// TestRejectDispatchesDecideWithRejectedDecision confirms the verb
// shape mirrors approve but with `decision=rejected`. Asserts the
// past-tense translation (verb "reject" → decision "rejected").
func TestRejectDispatchesDecideWithRejectedDecision(t *testing.T) {
	var seenDecision string
	srv := mockBackplane(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": func(w http.ResponseWriter, r *http.Request) {
			b := readJSONBody[api.DecideRequestBody](t, r)
			seenDecision = b.Decision
			writeJSON(t, w, http.StatusOK, api.DecideResponseBody{
				ApprovalRequestId: mustUUID(t, stubID),
				Decision:          "rejected",
				Reason:            "",
			})
		},
		"GET /api/v1/approvals/" + stubID: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, http.StatusOK, newApprovalView(t, "rejected", ""))
		},
	})
	defer srv.Close()
	client := newTestClient(t, srv)

	id := mustUUID(t, stubID)
	if _, _, err := postDecision(context.Background(), client, id, "reject", ""); err != nil {
		t.Fatalf("postDecision: %v", err)
	}
	if seenDecision != "rejected" {
		t.Errorf("verb=reject should send decision=rejected; got %q", seenDecision)
	}
}

// TestApproveOmitsReasonWhenEmpty pins the wire-shape semantics: an
// unset --reason marshals to a body with no `reason` key (the
// generated DecideRequestBody.Reason is *string with `omitempty`),
// not an explicit `"reason": ""` that would land in the decision
// audit row as a blank string.
func TestApproveOmitsReasonWhenEmpty(t *testing.T) {
	var rawBody []byte
	srv := mockBackplane(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			rawBody = body
			writeJSON(t, w, http.StatusOK, api.DecideResponseBody{
				ApprovalRequestId: mustUUID(t, stubID),
				Decision:          "approved",
			})
		},
		"GET /api/v1/approvals/" + stubID: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, http.StatusOK, newApprovalView(t, "approved", ""))
		},
	})
	defer srv.Close()
	client := newTestClient(t, srv)

	id := mustUUID(t, stubID)
	if _, _, err := postDecision(context.Background(), client, id, "approve", ""); err != nil {
		t.Fatalf("postDecision: %v", err)
	}
	if strings.Contains(string(rawBody), `"reason"`) {
		t.Errorf("empty reason should not marshal a `reason` key; got body=%s", rawBody)
	}
}

// TestApproveSurfacesDecide409 confirms a 409 on /decide (e.g.
// "approval_request_already_approved") propagates as
// `unexpected_response` with the backplane's body — the operator
// sees the real reason.
func TestApproveSurfacesDecide409(t *testing.T) {
	srv := mockBackplane(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte("approval_request_already_approved"))
		},
		// The GET shouldn't fire — postDecision short-circuits on
		// the non-2xx decide response. mockBackplane's t.Errorf
		// catch-all would flag any stray call.
	})
	defer srv.Close()
	client := newTestClient(t, srv)

	id := mustUUID(t, stubID)
	_, _, err := postDecision(context.Background(), client, id, "approve", "")
	if err == nil {
		t.Fatalf("expected error from 409; got nil")
	}
	var he *httpResponseError
	if !errors.As(err, &he) || he.statusCode != http.StatusConflict {
		t.Fatalf("expected *httpResponseError 409; got %T %v", err, err)
	}
}

// ---------- 401 refresh retry ----------

// TestFetchList401RefreshFailureSurfacesAuthExpired pins the
// 401-retry shape end-to-end through the typed client + AuthedClient
// (RefreshDiscovery never configured, no refresh_token persisted →
// IsNoRefreshToken sentinel surfaces). Mirrors AuthedClient.GetHealth's
// 401 path the typed-client migration has to preserve. The renderer
// maps the sentinel onto auth_expired.
func TestFetchList401RefreshFailureSurfacesAuthExpired(t *testing.T) {
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		},
	})
	defer srv.Close()
	client := newTestClient(t, srv) // bearer has no refresh_token

	_, _, err := fetchList(context.Background(), client, listOpts{StatusFilter: "pending"})
	if err == nil {
		t.Fatal("expected error from 401 + no-refresh-token; got nil")
	}
	if !api.IsNoRefreshToken(err) {
		t.Fatalf("expected IsNoRefreshToken sentinel; got %T %v", err, err)
	}

	// Confirm the verb's renderer maps the sentinel onto
	// `auth_expired` with the `meho login` hint.
	cmd, _, stderr := newCapturingCmd(t)
	rerr := routeRequestError(cmd, srv.URL, err, true)
	assertRenderedErrorCode(t, stderr, rerr, output.ErrCodeAuthExpired, "no refresh_token")
}

// ---------- printDetail / printListTable renderers ----------

// TestPrintDetailRendersOptionalFields confirms the renderer omits
// optional fields when nil (target_id, run_id, reviewed_by,
// decided_at, expires_at, proposed_effect) and includes them when
// present. Asserts against the generated api.ApprovalRequestView
// directly — there is no consumer-side duplicate by design.
func TestPrintDetailRendersOptionalFields(t *testing.T) {
	d := newApprovalView(t, "approved", "T-test")
	target := mustUUID(t, "33333333-3333-3333-3333-333333333333")
	decidedAt := "2026-05-28T12:05:00Z"
	d.TargetId = &target
	d.DecidedAt = &decidedAt
	d.ProposedEffect = map[string]interface{}{"action": "create"}

	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	out := stdout.String()
	for _, want := range []string{
		"ID:           " + stubID,
		"Status:       approved",
		"Connector:    vmware-rest-9.0",
		"Operation:    GET:/api/vcenter/cluster",
		"Target:       33333333-3333-3333-3333-333333333333",
		"Principal:    user-abc",
		"Params hash:  deadbeef",
		"Created:      2026-05-28T12:00:00Z",
		"Reviewed by:  alice@example.com",
		"Decided at:   2026-05-28T12:05:00Z",
		"Effect:",
		"\"action\": \"create\"",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printDetail render missing %q in:\n%s", want, out)
		}
	}
	for _, banned := range []string{"Acting as:", "Agent run:", "Expires:"} {
		if strings.Contains(out, banned) {
			t.Errorf("printDetail render included %q for nil field in:\n%s", banned, out)
		}
	}
}

// TestPrintDetailRendersJobSpecPreview confirms show prints the Job spec a
// k8s.job.create preview carries, so the approver reads the privileges,
// the node and the command of the Job (#5259).
func TestPrintDetailRendersJobSpecPreview(t *testing.T) {
	d := newApprovalView(t, "pending", "")
	var effect map[string]interface{}
	raw := `{
		"op_class": "credential_write",
		"preview": {
			"resource": "job",
			"name": "node-check",
			"namespace": "default",
			"spec": {"template": {"spec": {
				"nodeName": "node-01",
				"hostPID": true,
				"containers": [{
					"name": "check",
					"image": "busybox:1.36",
					"command": ["nsenter", "-t", "1", "--", "uptime"],
					"securityContext": {"privileged": true},
					"env": [{"name": "API_TOKEN", "value": "***REDACTED***"}]
				}]
			}}}
		}
	}`
	if err := json.Unmarshal([]byte(raw), &effect); err != nil {
		t.Fatalf("unmarshal sample effect: %v", err)
	}
	d.ProposedEffect = effect

	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	out := stdout.String()
	for _, want := range []string{
		`"privileged": true`,
		`"hostPID": true`,
		`"nodeName": "node-01"`,
		`"nsenter"`,
		`"uptime"`,
		`"value": "***REDACTED***"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printDetail render missing %q in:\n%s", want, out)
		}
	}
}

// TestPrintDetailRendersReleaseAndExpiredReason confirms show prints the
// release a request was made under, and why an expired request expired
// with the advice to ask again (#5030).
func TestPrintDetailRendersReleaseAndExpiredReason(t *testing.T) {
	d := newApprovalView(t, "expired", "")
	release := "0123456789abcdef0123456789abcdef01234567 (chart 0.40.0)"
	reason := api.ApprovalExpiredReasonReleaseChanged
	message := "MEHO was updated while the request waited, and an approval covers one exact release. Ask again."
	d.ReleaseId = &release
	d.ExpiredReason = &reason
	d.ExpiredMessage = &message

	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	out := stdout.String()
	for _, want := range []string{
		"Release:      " + release,
		"Expired:      " + message,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printDetail render missing %q in:\n%s", want, out)
		}
	}
}

// TestPrintDetailOmitsReleaseWhenUnset confirms a request with no release
// and no expiry reason prints neither line (#5030).
func TestPrintDetailOmitsReleaseWhenUnset(t *testing.T) {
	d := newApprovalView(t, "pending", "")

	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	out := stdout.String()
	for _, banned := range []string{"Release:", "Expired:"} {
		if strings.Contains(out, banned) {
			t.Errorf("printDetail render included %q for nil field in:\n%s", banned, out)
		}
	}
}

// TestPrintListTableEmpty — an empty list names the state filter that
// produced it and how to see more; only --status all with no --filter-work-ref
// and no offset says "none at all". With --filter-work-ref, the message names
// the change ticket and points to removing the filter, so an empty match
// for one ticket is not read as an empty tenant. With an --offset, the
// page is empty because the offset skipped every match, so the message
// says so and points to a smaller --offset.
func TestPrintListTableEmpty(t *testing.T) {
	cases := []struct {
		status  string
		workRef string
		offset  int
		want    string
	}{
		{"", "", 0, "no pending approval requests (use --status all to see every request)"},
		{"pending", "", 0, "no pending approval requests (use --status all to see every request)"},
		{"approved", "", 0, "no approved approval requests (use --status all to see every request)"},
		{"all", "", 0, "no approval requests in this tenant"},
		{"all", "", 15, "no approval requests after skipping 15 (this page is empty; use a smaller --offset)"},
		{"", "", 15, "no pending approval requests after skipping 15 (this page is empty; use a smaller --offset)"},
		{"pending", "", 3, "no pending approval requests after skipping 3 (this page is empty; use a smaller --offset)"},
		{"rejected", "", 1, "no rejected approval requests after skipping 1 (this page is empty; use a smaller --offset)"},
		{"all", "gh:evoila/meho#1", 0, `no approval requests for change ticket "gh:evoila/meho#1" (remove --filter-work-ref to see every request)`},
		{"", "gh:evoila/meho#1", 0, `no pending approval requests for change ticket "gh:evoila/meho#1" (use --status all or remove --filter-work-ref to see more)`},
		{"approved", "gh:evoila/meho#1", 0, `no approved approval requests for change ticket "gh:evoila/meho#1" (use --status all or remove --filter-work-ref to see more)`},
		{"all", "gh:evoila/meho#1", 2, `no approval requests for change ticket "gh:evoila/meho#1" after skipping 2 (this page is empty; use a smaller --offset)`},
	}
	for _, tc := range cases {
		var buf bytes.Buffer
		printListTable(&buf, nil, tc.status, tc.workRef, tc.offset)
		got := strings.TrimSpace(buf.String())
		if got != tc.want {
			t.Errorf("status %q work-ref %q offset %d: got %q, want %q", tc.status, tc.workRef, tc.offset, got, tc.want)
		}
		if (tc.offset > 0 || tc.workRef != "") && strings.Contains(got, "in this tenant") {
			t.Errorf("status %q work-ref %q offset %d: a filtered empty list must not claim the tenant has no requests: %q",
				tc.status, tc.workRef, tc.offset, got)
		}
	}
}

// TestListSendsWorkRef confirms --filter-work-ref reaches the wire as
// work_ref, so the server does the ticket id filter the empty message
// then names.
func TestListSendsWorkRef(t *testing.T) {
	var seen url.Values
	srv := mockBackplane(t, map[string]mockHandler{
		"GET /api/v1/approvals": func(w http.ResponseWriter, r *http.Request) {
			seen = r.URL.Query()
			writeJSON(t, w, http.StatusOK, []api.ApprovalRequestView{})
		},
	})
	defer srv.Close()

	stderr, err := runListWithMock(t, srv, listOpts{StatusFilter: "all", WorkRef: "gh:evoila/meho#1"})
	if err != nil {
		t.Fatalf("runList: %v (stderr: %s)", err, stderr.String())
	}
	if got := seen.Get("work_ref"); got != "gh:evoila/meho#1" {
		t.Errorf("expected work_ref=gh:evoila/meho#1 on the wire, got %q", got)
	}
}

// TestListOrderOnTheWire pins --order (#3596): unset with no --filter-work-ref
// leaves `order` off the wire (server default, newest first); --filter-work-ref
// alone sends order=oldest; an explicit --order always wins.
func TestListOrderOnTheWire(t *testing.T) {
	cases := []struct {
		name string
		opts listOpts
		want string
	}{
		{"default", listOpts{}, ""},
		{"work ref defaults to oldest", listOpts{WorkRef: "gh:evoila/meho#1"}, "oldest"},
		{"explicit newest with work ref", listOpts{WorkRef: "gh:evoila/meho#1", Order: "newest"}, "newest"},
		{"explicit oldest", listOpts{Order: "oldest"}, "oldest"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen url.Values
			srv := mockBackplane(t, map[string]mockHandler{
				"GET /api/v1/approvals": func(w http.ResponseWriter, r *http.Request) {
					seen = r.URL.Query()
					writeJSON(t, w, http.StatusOK, []api.ApprovalRequestView{})
				},
			})
			defer srv.Close()

			stderr, err := runListWithMock(t, srv, tc.opts)
			if err != nil {
				t.Fatalf("runList: %v (stderr: %s)", err, stderr.String())
			}
			if _, present := seen["order"]; tc.want == "" && present {
				t.Errorf("order should stay off the wire; got %q", seen.Get("order"))
			}
			if got := seen.Get("order"); got != tc.want {
				t.Errorf("expected order=%q on the wire, got %q", tc.want, got)
			}
		})
	}
}

// TestListRejectsUnknownOrder — a value other than oldest/newest fails
// before any request.
func TestListRejectsUnknownOrder(t *testing.T) {
	cmd := &cobra.Command{Use: "list"}
	var stderr bytes.Buffer
	cmd.SetErr(&stderr)
	cmd.SetContext(context.Background())
	err := runList(cmd, listOpts{Order: "random", JSONOut: true})
	if err == nil {
		t.Fatal("expected an error for --order random")
	}
	if !strings.Contains(stderr.String(), "--order must be oldest or newest") {
		t.Errorf("error should name the accepted values; got:\n%s", stderr.String())
	}
}

// TestPrintListTableHappyPath — happy-path render emits the header,
// the row's coordinates, and the "Showing N." footer.
func TestPrintListTableHappyPath(t *testing.T) {
	items := []api.ApprovalRequestView{newApprovalView(t, "pending", "")}
	var buf bytes.Buffer
	printListTable(&buf, items, "", "", 0)
	out := buf.String()
	for _, want := range []string{
		"ID", "STATUS", "CONNECTOR", "OP", "PRINCIPAL", "CREATED",
		stubID, "pending", "vmware-rest-9.0", "user-abc",
		"Showing 1.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printListTable render missing %q in:\n%s", want, out)
		}
	}
}

// TestPrincipalLabelResolvesNameAlongsideSub pins the display-name
// helpers (#3300): the line helper shows "<name> (<sub>)" so the sub
// stays visible alongside the name, the scan helper shows the bare
// name; both fail open to the sub when no name resolved.
func TestPrincipalLabelResolvesNameAlongsideSub(t *testing.T) {
	name := "Alice Operator"
	empty := ""
	if got := principalLabel("user-abc", &name); got != "Alice Operator (user-abc)" {
		t.Errorf("principalLabel with name = %q; want %q", got, "Alice Operator (user-abc)")
	}
	if got := principalLabel("user-abc", nil); got != "user-abc" {
		t.Errorf("principalLabel nil name = %q; want %q", got, "user-abc")
	}
	if got := principalLabel("user-abc", &empty); got != "user-abc" {
		t.Errorf("principalLabel empty name = %q; want %q", got, "user-abc")
	}
	if got := principalScanLabel("user-abc", &name); got != "Alice Operator" {
		t.Errorf("principalScanLabel with name = %q; want %q", got, "Alice Operator")
	}
	if got := principalScanLabel("user-abc", nil); got != "user-abc" {
		t.Errorf("principalScanLabel nil name = %q; want %q", got, "user-abc")
	}
}

// TestPrintDetailRendersDisplayName confirms show renders the resolved
// requester + reviewer names alongside their subs when the backplane
// supplies them (#3300).
func TestPrintDetailRendersDisplayName(t *testing.T) {
	d := newApprovalView(t, "approved", "T-test")
	principalName := "Bob Requester"
	reviewerName := "Alice Approver"
	decidedAt := "2026-05-28T12:05:00Z"
	d.PrincipalName = &principalName
	d.ReviewedByName = &reviewerName
	d.DecidedAt = &decidedAt

	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	out := stdout.String()
	for _, want := range []string{
		"Principal:    Bob Requester (user-abc)",
		"Reviewed by:  Alice Approver (alice@example.com)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printDetail render missing %q in:\n%s", want, out)
		}
	}
}

// TestPrintListTableRendersDisplayName confirms the PRINCIPAL column
// prefers the resolved name (the full sub stays reachable via show /
// --json), and still shows the sub when no name resolved (#3300).
func TestPrintListTableRendersDisplayName(t *testing.T) {
	named := newApprovalView(t, "pending", "")
	principalName := "Bob Requester"
	named.PrincipalName = &principalName
	var buf bytes.Buffer
	printListTable(&buf, []api.ApprovalRequestView{named}, "", "", 0)
	if out := buf.String(); !strings.Contains(out, "Bob Requester") {
		t.Errorf("printListTable missing resolved name in:\n%s", out)
	}

	anon := newApprovalView(t, "pending", "")
	var buf2 bytes.Buffer
	printListTable(&buf2, []api.ApprovalRequestView{anon}, "", "", 0)
	if out := buf2.String(); !strings.Contains(out, "user-abc") {
		t.Errorf("printListTable fail-open to sub missing in:\n%s", out)
	}
}

// TestTruncatePassthroughAndCut covers the rune-aware truncate
// helper. Same shape as the connector sibling's test — duplicated
// in-package because cmd/approvals can't import cmd/connector
// without an import cycle.
func TestTruncatePassthroughAndCut(t *testing.T) {
	cases := []struct {
		in     string
		maxLen int
		want   string
	}{
		{"abc", 5, "abc"},
		{"abcdef", 4, "abc…"},
		{"café world", 5, "café…"},
		{"x", 0, ""},
	}
	for _, tc := range cases {
		if got := truncate(tc.in, tc.maxLen); got != tc.want {
			t.Errorf("truncate(%q, %d) = %q; want %q", tc.in, tc.maxLen, got, tc.want)
		}
	}
}

// ---------- small helpers ----------

// mustUUID parses s as a UUID, failing the test on error. Strict
// helper used by handlers that need a canonical UUID for fixture
// data.
func mustUUID(t *testing.T, s string) uuid.UUID {
	t.Helper()
	id, err := uuid.Parse(s)
	if err != nil {
		t.Fatalf("mustUUID(%q): %v", s, err)
	}
	return id
}

// newCapturingCmd builds a cobra.Command with in-memory stdout and
// stderr buffers wired up. Returns the command, the stdout buffer
// (for renderers that write to cmd.OutOrStdout()), and the stderr
// buffer (for error-envelope assertions that route through
// cmd.ErrOrStderr()).
func newCapturingCmd(t *testing.T) (*cobra.Command, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cmd := &cobra.Command{Use: "x"}
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SetContext(context.Background())
	return cmd, stdout, stderr
}

// runListWithMock runs runList against a mocked backplane, with a
// pre-populated in-memory token store so newAuthedClient succeeds.
// Returns the captured stderr buffer + the RunE error. The
// runList path resolves the backplane URL via `backplane.Resolve`
// which reads $XDG_CONFIG_HOME; we point it at a tempdir holding a
// config.json that names the test server.
func runListWithMock(t *testing.T, srv *httptest.Server, opts listOpts) (*bytes.Buffer, error) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	cfgDir := filepath.Join(dir, "meho")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	cfgBlob, _ := json.Marshal(map[string]string{"backplane_url": srv.URL})
	if err := os.WriteFile(filepath.Join(cfgDir, "config.json"), cfgBlob, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	// Prime the on-disk file-backed token store (matches
	// auth.fileTokenStore shape).
	service, user := auth.KeyForBackplane(srv.URL)
	store, err := auth.NewTokenStore()
	if err != nil {
		t.Fatalf("NewTokenStore: %v", err)
	}
	if err := store.Save(service, user, auth.StoredToken{
		AccessToken:  "test-bearer",
		BackplaneURL: srv.URL,
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	cmd := &cobra.Command{Use: "list"}
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetContext(context.Background())

	// Drive runList with the override pointing at the test server.
	opts.BackplaneOverride = srv.URL
	err = runList(cmd, opts)
	return &stderr, err
}

// assertRenderedErrorCode parses the JSON error envelope from stderr
// and asserts the StructuredError code + a substring in the detail.
// Also confirms `exitErr` is non-nil (RunE returned an error so the
// cobra dispatcher exits non-zero) and carries the expected exit
// code so the operator's shell-script `$?` sees the right value.
func assertRenderedErrorCode(t *testing.T, stderr *bytes.Buffer, exitErr error, wantCode, wantDetailSubstr string) {
	t.Helper()
	if exitErr == nil {
		t.Fatalf("expected RunE to return non-nil error; got nil. stderr=%q", stderr.String())
	}
	var envelope map[string]interface{}
	if err := json.NewDecoder(stderr).Decode(&envelope); err != nil {
		t.Fatalf("decode error envelope %q: %v", stderr.String(), err)
	}
	gotCode, _ := envelope["error"].(string)
	if gotCode != wantCode {
		t.Errorf("error: got %q want %q (envelope=%+v)", gotCode, wantCode, envelope)
	}
	detail, _ := envelope["detail"].(string)
	if wantDetailSubstr != "" && !strings.Contains(detail, wantDetailSubstr) {
		t.Errorf("detail %q missing substring %q (envelope=%+v)", detail, wantDetailSubstr, envelope)
	}
}

// TestPrintDetailRendersReviewerContext confirms show renders the
// redacted reviewer context (#3353): the "what will happen" summary, the
// resolved subject of a path-variable op, the target name + product/
// version alongside the GUID, the parent composite op, and the change
// ref — the substance a human needs to judge the request instead of raw
// GUIDs and an unresolved `{vm}`.
func TestPrintDetailRendersReviewerContext(t *testing.T) {
	d := newApprovalView(t, "pending", "")
	d.OpId = "POST:/vcenter/vm/{vm}/power?action=start"
	target := mustUUID(t, "33333333-3333-3333-3333-333333333333")
	d.TargetId = &target
	workRef := "gh:evoila/meho#42"
	d.WorkRef = &workRef

	summary := "Power on VM on web-01 (vm-1042) @ target lab-vcenter (vmware 9.0)"
	subject := "web-01 (vm-1042)"
	targetName := "lab-vcenter"
	product := "vmware"
	version := "9.0"
	parent := "vmware.composite.vm.power"
	d.ReviewerContext = &api.ReviewerContextView{
		Summary:             &summary,
		Subject:             &subject,
		TargetName:          &targetName,
		TargetProduct:       &product,
		TargetVersion:       &version,
		ParentCompositeOpId: &parent,
	}

	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	out := stdout.String()
	for _, want := range []string{
		"Summary:      Power on VM on web-01 (vm-1042) @ target lab-vcenter (vmware 9.0)",
		"Subject:      web-01 (vm-1042)",
		"Target:       lab-vcenter (vmware 9.0) [33333333-3333-3333-3333-333333333333]",
		"Part of:      vmware.composite.vm.power",
		"Change ref:   gh:evoila/meho#42",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printDetail render missing %q in:\n%s", want, out)
		}
	}
}

// TestPrintDetailReviewerContextFailsOpen confirms that when the
// reviewer context is absent (a pre-#3353 backplane, or a resolution
// miss), show renders exactly what it did before — the bare target GUID,
// no Summary / Subject / Part of lines — so the field is purely additive.
func TestPrintDetailReviewerContextFailsOpen(t *testing.T) {
	d := newApprovalView(t, "pending", "")
	target := mustUUID(t, "33333333-3333-3333-3333-333333333333")
	d.TargetId = &target
	// ReviewerContext left nil.

	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	out := stdout.String()
	if !strings.Contains(out, "Target:       33333333-3333-3333-3333-333333333333") {
		t.Errorf("nil reviewer context should render bare target GUID; got:\n%s", out)
	}
	for _, banned := range []string{"Summary:", "Subject:", "Part of:", "Change ref:"} {
		if strings.Contains(out, banned) {
			t.Errorf("nil reviewer context should omit %q; got:\n%s", banned, out)
		}
	}
}

// TestTargetLabelResolvesNameAlongsideGUID pins the target-label helper:
// name + product/version alongside the GUID when resolved, the bare GUID
// when nothing resolved (fail-open), and product-only when no version.
func TestTargetLabelResolvesNameAlongsideGUID(t *testing.T) {
	id := "33333333-3333-3333-3333-333333333333"
	name := "lab-vcenter"
	product := "vmware"
	version := "9.0"

	full := &api.ReviewerContextView{TargetName: &name, TargetProduct: &product, TargetVersion: &version}
	if got := targetLabel(id, full); got != "lab-vcenter (vmware 9.0) ["+id+"]" {
		t.Errorf("targetLabel full = %q", got)
	}
	noVer := &api.ReviewerContextView{TargetName: &name, TargetProduct: &product}
	if got := targetLabel(id, noVer); got != "lab-vcenter (vmware) ["+id+"]" {
		t.Errorf("targetLabel no-version = %q", got)
	}
	nameOnly := &api.ReviewerContextView{TargetName: &name}
	if got := targetLabel(id, nameOnly); got != "lab-vcenter ["+id+"]" {
		t.Errorf("targetLabel name-only = %q", got)
	}
	if got := targetLabel(id, nil); got != id {
		t.Errorf("targetLabel nil context = %q; want bare GUID", got)
	}
}

// TestPrintDetailRendersDelegation pins the delegated-decision block
// (#3692) on `meho approvals show`: who instructed the reviewer, their
// quoted words, and the refs.
func TestPrintDetailRendersDelegation(t *testing.T) {
	d := newApprovalView(t, "approved", "T-test")
	d.Delegation = &api.DelegationView{
		InstructedBy: "bob@example.com",
		Instruction:  "please approve the cleanup",
		Refs:         []string{"#12", "CHG-9"},
	}

	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	out := stdout.String()
	for _, want := range []string{
		"Instructed by: bob@example.com",
		"Instruction:  \"please approve the cleanup\"",
		"Refs:         #12, CHG-9",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printDetail render missing %q in:\n%s", want, out)
		}
	}
}

// TestPrintDetailOmitsDelegationWhenAbsent keeps an ordinary decision
// free of the delegated-decision lines (#3692).
func TestPrintDetailOmitsDelegationWhenAbsent(t *testing.T) {
	d := newApprovalView(t, "approved", "T-test")
	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	if strings.Contains(stdout.String(), "Instructed by:") {
		t.Errorf("printDetail rendered a delegation block for an ordinary decision:\n%s", stdout.String())
	}
}

// TestPrintDecisionRendersDelegation pins the delegated-decision block
// (#3692) on the `meho approvals approve|reject` summary.
func TestPrintDecisionRendersDelegation(t *testing.T) {
	d := newApprovalView(t, "rejected", "T-test")
	d.Delegation = &api.DelegationView{
		InstructedBy: "bob@example.com",
		Instruction:  "reject it, wrong cluster",
		Refs:         []string{"#12"},
	}
	var buf bytes.Buffer
	printDecision(&buf, stubID, &d, nil)
	out := buf.String()
	for _, want := range []string{
		"approval_request " + stubID + " → rejected",
		"reviewed by: alice@example.com",
		"instructed by: bob@example.com",
		"instruction:   \"reject it, wrong cluster\"",
		"refs:          #12",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printDecision render missing %q in:\n%s", want, out)
		}
	}
}

// TestApproveSurfacesDecide422DelegatedReason confirms a refused
// delegated reason (#3692) reaches the caller as the 422 body.
func TestApproveSurfacesDecide422DelegatedReason(t *testing.T) {
	srv := mockBackplane(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"detail":"delegated_reason_invalid: missing or empty: Refs"}`))
		},
	})
	defer srv.Close()
	client := newTestClient(t, srv)

	_, _, err := postDecision(context.Background(), client, mustUUID(t, stubID), "approve",
		"ok\n\nInstructed-by: bob@example.com\nInstruction: \"go\"")
	var he *httpResponseError
	if !errors.As(err, &he) || he.statusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected *httpResponseError 422; got %T %v", err, err)
	}
	if !strings.Contains(string(he.body), "delegated_reason_invalid") {
		t.Errorf("422 body lost the detail: %s", he.body)
	}
}

// failedRunView is an approved request whose run failed after the
// approval (#3543): status stays "approved", the run state says failed.
func failedRunView(t *testing.T) api.ApprovalRequestView {
	t.Helper()
	d := newApprovalView(t, "approved", "T-test")
	failed := api.ApprovalResultStateFailed
	resumedAt := "2026-05-28T12:05:01Z"
	resultStatus := "error"
	errorCode := "connector_vault_forbidden"
	auditID := mustUUID(t, "44444444-4444-4444-4444-444444444444")
	d.ResultState = &failed
	d.ResumeOutcome = &api.ApprovalResumeOutcomeView{
		ResumedAt:    &resumedAt,
		ResultStatus: &resultStatus,
		ErrorCode:    &errorCode,
		AuditId:      &auditID,
	}
	return d
}

// TestPrintDetailRendersFailedRun pins the approved-failed render
// (#3543): show names the failed run, its error code and its audit row.
func TestPrintDetailRendersFailedRun(t *testing.T) {
	d := failedRunView(t)
	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	out := stdout.String()
	for _, want := range []string{
		"Status:       approved",
		"Run:          FAILED",
		"Run started:  2026-05-28T12:05:01Z",
		"Run result:   error",
		"Error code:   connector_vault_forbidden",
		"Run audit:    44444444-4444-4444-4444-444444444444 (meho audit show 44444444-4444-4444-4444-444444444444)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printDetail render missing %q in:\n%s", want, out)
		}
	}
}

// TestPrintDetailOmitsRunWhenNotApproved keeps a pending request free of
// the run lines (#3543).
func TestPrintDetailOmitsRunWhenNotApproved(t *testing.T) {
	d := newApprovalView(t, "pending", "")
	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	if strings.Contains(stdout.String(), "Run:") {
		t.Errorf("printDetail rendered run lines for a pending request:\n%s", stdout.String())
	}
}

// TestPrintDecisionRendersFailedRun: `meho approvals approve` must not
// report a plain "approved" when the run failed (#3543).
func TestPrintDecisionRendersFailedRun(t *testing.T) {
	d := failedRunView(t)
	var buf bytes.Buffer
	printDecision(&buf, stubID, &d, nil)
	for _, want := range []string{"→ approved", "Run:          FAILED", "Error code:   connector_vault_forbidden"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("printDecision render missing %q in:\n%s", want, buf.String())
		}
	}
}

// TestPrintListTableRendersRunState: the RUN column tells approved-and-ran
// from approved-and-failed (#3543).
func TestPrintListTableRendersRunState(t *testing.T) {
	ok := newApprovalView(t, "approved", "T-test")
	executed := api.ApprovalResultStateExecuted
	ok.ResultState = &executed
	items := []api.ApprovalRequestView{ok, failedRunView(t), newApprovalView(t, "pending", "")}
	var buf bytes.Buffer
	printListTable(&buf, items, "", "", 0)
	lines := strings.Split(buf.String(), "\n")
	if !strings.Contains(lines[0], "RUN") {
		t.Fatalf("header missing RUN column: %q", lines[0])
	}
	for i, want := range []string{"ok", "FAILED", "-"} {
		fields := strings.Fields(lines[i+1])
		if len(fields) < 3 || fields[2] != want {
			t.Errorf("row %d: RUN = %v, want %q (line %q)", i, fields, want, lines[i+1])
		}
	}
}

// TestPrintDetailAndListRenderUncertainRun: when MEHO does not know if the
// change happened, show and list say UNCERTAIN and the advice, never FAILED
// (#5025).
func TestPrintDetailAndListRenderUncertainRun(t *testing.T) {
	d := failedRunView(t)
	uncertain := api.ApprovalResultStateUncertain
	d.ResultState = &uncertain
	// The backplane's summary carries the same advice as guidance; show
	// says it once.
	guidance := uncertainAdvice
	d.ResumeOutcome.Guidance = &guidance

	var buf bytes.Buffer
	printDecision(&buf, stubID, &d, nil)
	out := buf.String()
	for _, want := range []string{"Run:          UNCERTAIN", "Do not run it again. Check the target first."} {
		if !strings.Contains(out, want) {
			t.Errorf("printDecision render missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "FAILED") {
		t.Errorf("printDecision says FAILED for an uncertain run:\n%s", out)
	}
	if n := strings.Count(out, "Do not run it again"); n != 1 {
		t.Errorf("printDecision gives the advice %d times, want once:\n%s", n, out)
	}

	var list bytes.Buffer
	printListTable(&list, []api.ApprovalRequestView{d}, "", "", 0)
	fields := strings.Fields(strings.Split(list.String(), "\n")[1])
	if len(fields) < 3 || fields[2] != "UNCERTAIN" {
		t.Errorf("list RUN = %v, want UNCERTAIN", fields)
	}
}

// guidanceRunView is an approved request whose run ended result_unknown
// while the VM waits on a question (#5377): the run summary carries the
// next step MEHO names.
func guidanceRunView(t *testing.T) api.ApprovalRequestView {
	t.Helper()
	d := failedRunView(t)
	errorCode := "result_unknown"
	guidance := "The change did not answer in time and may still run (vCenter tasks: task-7). " +
		"Do not start it again yet. The VM waits on question _vmx1: show it to the user " +
		"and answer it with vmware.vm.question.answer."
	d.ResumeOutcome.ErrorCode = &errorCode
	d.ResumeOutcome.Guidance = &guidance
	return d
}

// TestPrintDetailAndDecisionRenderGuidance: show and approve print the
// next step of a run that waits on a VM question (#5377).
func TestPrintDetailAndDecisionRenderGuidance(t *testing.T) {
	d := guidanceRunView(t)
	want := []string{
		"Run:          FAILED",
		"Error code:   result_unknown",
		"Next step:    The change did not answer in time",
		"The VM waits on question _vmx1",
	}

	cmd, stdout, _ := newCapturingCmd(t)
	printDetail(cmd, &d)
	var buf bytes.Buffer
	printDecision(&buf, stubID, &d, nil)
	for name, out := range map[string]string{"show": stdout.String(), "approve": buf.String()} {
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Errorf("%s render missing %q in:\n%s", name, w, out)
			}
		}
	}
}

// TestPrintDecisionOkRunHasNoGuidance: a run that ended ok prints as
// before, with no "Next step:" line (#5377).
func TestPrintDecisionOkRunHasNoGuidance(t *testing.T) {
	d := newApprovalView(t, "approved", "T-test")
	executed := api.ApprovalResultStateExecuted
	resultStatus := "ok"
	d.ResultState = &executed
	d.ResumeOutcome = &api.ApprovalResumeOutcomeView{ResultStatus: &resultStatus}
	var buf bytes.Buffer
	printDecision(&buf, stubID, &d, nil)
	out := buf.String()
	if !strings.Contains(out, "Run:          ok") || !strings.Contains(out, "Run result:   ok") {
		t.Errorf("ok run render changed:\n%s", out)
	}
	if strings.Contains(out, "Next step:") {
		t.Errorf("ok run printed a Next step line:\n%s", out)
	}
}

// TestPrintDecisionStepWaitsIsNotAFailure: a run in which a step made an
// approval request of its own did not fail. It says what waits and where
// to find the request.
func TestPrintDecisionStepWaitsIsNotAFailure(t *testing.T) {
	d := newApprovalView(t, "approved", "T-test")
	failed := api.ApprovalResultStateFailed
	resultStatus := "awaiting_approval"
	d.ResultState = &failed
	d.ResumeOutcome = &api.ApprovalResumeOutcomeView{ResultStatus: &resultStatus}
	var buf bytes.Buffer
	printDecision(&buf, stubID, &d, nil)
	out := buf.String()
	if strings.Contains(out, "FAILED") {
		t.Errorf("a waiting step printed FAILED:\n%s", out)
	}
	for _, w := range []string{
		"Run:          a step asked for its own approval",
		"Next step:    open the request of that step to see where it is. Find it with: meho approvals list --status all",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
	if strings.Contains(out, "waits for") || strings.Contains(out, "needs its own approval") {
		t.Errorf("the words go untrue once the step's request is decided:\n%s", out)
	}
	if got := viewRunLabel(&d); got != "step-asked" {
		t.Errorf("list RUN label: got %q want step-asked", got)
	}
}

// TestPrintDecisionFailedRunStillSaysFailed: a run that really failed
// keeps its FAILED line.
func TestPrintDecisionFailedRunStillSaysFailed(t *testing.T) {
	d := newApprovalView(t, "approved", "T-test")
	failed := api.ApprovalResultStateFailed
	resultStatus := "error"
	d.ResultState = &failed
	d.ResumeOutcome = &api.ApprovalResumeOutcomeView{ResultStatus: &resultStatus}
	var buf bytes.Buffer
	printDecision(&buf, stubID, &d, nil)
	if out := buf.String(); !strings.Contains(out, "Run:          FAILED") {
		t.Errorf("a failed run lost its FAILED line:\n%s", out)
	}
	if got := viewRunLabel(&d); got != "FAILED" {
		t.Errorf("list RUN label: got %q want FAILED", got)
	}
}

// ---------- approve answers at once; --wait; a lost answer (#5110) ----------

const stubRunID = "33333333-3333-3333-3333-333333333333"

// runApprove runs `meho approvals approve <stubID>` against routes and
// returns stdout, stderr and the error. --wait asks again every
// millisecond here.
func runApprove(t *testing.T, routes map[string]mockHandler, opts decisionOpts) (string, string, error) {
	t.Helper()
	old := waitPollInterval
	waitPollInterval = time.Millisecond
	t.Cleanup(func() { waitPollInterval = old })
	srv := mockBackplane(t, withPendingFirstRead(t, routes))
	t.Cleanup(srv.Close)
	stubSignIn(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	store, err := auth.NewTokenStore()
	if err != nil {
		t.Fatalf("NewTokenStore: %v", err)
	}
	service, user := auth.KeyForBackplane(srv.URL)
	if err := store.Save(service, user, auth.StoredToken{AccessToken: "test-bearer", BackplaneURL: srv.URL}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}
	cmd := &cobra.Command{Use: "approve"}
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetContext(context.Background())
	opts.BackplaneOverride = srv.URL
	err = runDecision(cmd, stubID, "approve", "", opts)
	return stdout.String(), stderr.String(), err
}

// withPendingFirstRead makes the first read of the request answer a plain
// pending request without a script: a one-id approve reads the request
// before it decides. Later reads go to the handler of the test.
func withPendingFirstRead(t *testing.T, routes map[string]mockHandler) map[string]mockHandler {
	key := "GET /api/v1/approvals/" + stubID
	out := make(map[string]mockHandler, len(routes)+1)
	for k, v := range routes {
		out[k] = v
	}
	inner, first := out[key], true
	out[key] = func(w http.ResponseWriter, r *http.Request) {
		if first {
			first = false
			writeJSON(t, w, http.StatusOK, newApprovalView(t, "pending", ""))
			return
		}
		if inner == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		inner(w, r)
	}
	return out
}

// acceptedDecide answers the approve with HTTP 202: the operation runs
// in the background. It fails the test when the CLI did not ask for that.
func acceptedDecide(t *testing.T) mockHandler {
	return func(w http.ResponseWriter, r *http.Request) {
		b := readJSONBody[api.DecideRequestBody](t, r)
		if b.Async == nil || !*b.Async {
			t.Errorf("approve must send async=true; got %+v", b.Async)
		}
		writeJSON(t, w, http.StatusAccepted, api.DecideAcceptedBody{
			ApprovalRequestId: mustUUID(t, stubID),
			Decision:          "approved",
			RunId:             mustUUID(t, stubRunID),
		})
	}
}

// viewInState is an approved view whose run is in state.
func viewInState(t *testing.T, state api.ApprovalResultState) api.ApprovalRequestView {
	v := newApprovalView(t, "approved", "reviewed")
	v.ResultState = &state
	if state != api.ApprovalResultStateStarted {
		status := "ok"
		if state != api.ApprovalResultStateExecuted {
			status = "error"
		}
		v.ResumeOutcome = &api.ApprovalResumeOutcomeView{ResultStatus: &status}
	}
	return v
}

// viewSequence answers GET with the views in order, then the last one.
func viewSequence(t *testing.T, views ...api.ApprovalRequestView) (mockHandler, *int) {
	calls := 0
	return func(w http.ResponseWriter, _ *http.Request) {
		v := views[min(calls, len(views)-1)]
		calls++
		writeJSON(t, w, http.StatusOK, v)
	}, &calls
}

func TestApproveAnswersAtOnceAndNamesTheShowCommand(t *testing.T) {
	get, gets := viewSequence(t, viewInState(t, api.ApprovalResultStateStarted))
	stdout, _, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": acceptedDecide(t),
		"GET /api/v1/approvals/" + stubID:              get,
	}, decisionOpts{})
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	want := "Approved. The operation is running. Check it with `meho approvals show " + stubID + "`."
	if !strings.Contains(stdout, want) {
		t.Errorf("stdout must name the show command; got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "approval_request "+stubID+" → approved") {
		t.Errorf("stdout must show the new status; got:\n%s", stdout)
	}
	if *gets != 1 {
		t.Errorf("without --wait the request is read once; got %d reads", *gets)
	}
}

// TestApproveWaitDoesNotWaitForASecretRead: approving a read that shows
// secret values runs nothing, so --wait does not wait. The command says who
// gets the value, and how.
func TestApproveWaitDoesNotWaitForASecretRead(t *testing.T) {
	notStarted := viewInState(t, api.ApprovalResultStateNotStarted)
	reveal := true
	notStarted.RevealSecret = &reveal
	get, gets := viewSequence(t, notStarted)
	status := dispatchWaitingForRequester
	stdout, stderr, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, http.StatusOK, api.DecideResponseBody{
				ApprovalRequestId: mustUUID(t, stubID),
				Decision:          "approved",
				DispatchStatus:    &status,
			})
		},
		"GET /api/v1/approvals/" + stubID: get,
	}, decisionOpts{Wait: true})
	if err != nil {
		t.Fatalf("approve --wait: %v", err)
	}
	if *gets != 1 {
		t.Errorf("--wait must not poll a read that waits for the requester; got %d reads", *gets)
	}
	if strings.Contains(stderr, "Waiting until it ends") || strings.Contains(stdout, "The operation is running") {
		t.Errorf("no run to wait for; got stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	if !strings.Contains(stdout, requesterFetchNote(stubID, nil)) {
		t.Errorf("stdout must say how the person who asked gets the value; got:\n%s", stdout)
	}
}

func TestApproveWaitPrintsHowTheRunEnded(t *testing.T) {
	get, gets := viewSequence(t,
		viewInState(t, api.ApprovalResultStateStarted),
		viewInState(t, api.ApprovalResultStateStarted),
		viewInState(t, api.ApprovalResultStateExecuted),
	)
	stdout, stderr, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": acceptedDecide(t),
		"GET /api/v1/approvals/" + stubID:              get,
		"GET /api/v1/operations/runs/" + stubRunID: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, http.StatusOK, map[string]any{"status": "running"})
		},
	}, decisionOpts{Wait: true})
	if err != nil {
		t.Fatalf("approve --wait: %v", err)
	}
	if !strings.Contains(stdout, "Run:          ok") {
		t.Errorf("--wait must print the run result lines; got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "Run result:   ok") {
		t.Errorf("--wait must print the run result; got:\n%s", stdout)
	}
	if strings.Contains(stdout, "Check it with") {
		t.Errorf("an ended run needs no show hint; got:\n%s", stdout)
	}
	if !strings.Contains(stderr, "Waiting until it ends") {
		t.Errorf("--wait says it waits; got stderr:\n%s", stderr)
	}
	if *gets != 3 {
		t.Errorf("want 3 reads (after approve, then until executed); got %d", *gets)
	}
}

func TestApproveWaitJSONPrintsTheEndedRequest(t *testing.T) {
	get, _ := viewSequence(t,
		viewInState(t, api.ApprovalResultStateStarted),
		viewInState(t, api.ApprovalResultStateFailed),
	)
	stdout, _, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": acceptedDecide(t),
		"GET /api/v1/approvals/" + stubID:              get,
		"GET /api/v1/operations/runs/" + stubRunID: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, http.StatusOK, map[string]any{"status": "running"})
		},
	}, decisionOpts{Wait: true, JSONOut: true})
	if err != nil {
		t.Fatalf("approve --wait --json: %v", err)
	}
	var view api.ApprovalRequestView
	if err := json.Unmarshal([]byte(stdout), &view); err != nil {
		t.Fatalf("--json prints the request view: %v\n%s", err, stdout)
	}
	if view.ResultState == nil || *view.ResultState != api.ApprovalResultStateFailed {
		t.Errorf("--json --wait prints the request after the run ended; got %+v", view.ResultState)
	}
}

func TestApproveWaitStopsWhenTheRunEndedWithoutAResult(t *testing.T) {
	get, _ := viewSequence(t, viewInState(t, api.ApprovalResultStateStarted))
	stdout, _, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": acceptedDecide(t),
		"GET /api/v1/approvals/" + stubID:              get,
		"GET /api/v1/operations/runs/" + stubRunID: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, http.StatusOK, map[string]any{"status": "uncertain"})
		},
	}, decisionOpts{Wait: true})
	if err != nil {
		t.Fatalf("approve --wait: %v", err)
	}
	if !strings.Contains(stdout, runEndedNoResultNote) {
		t.Errorf("a run that ended without a result must say so; got:\n%s", stdout)
	}
}

func TestApproveWaitGoesOnWhenAnotherCallerRunsTheOperation(t *testing.T) {
	started := viewInState(t, api.ApprovalResultStateStarted)
	get, _ := viewSequence(t, started, started, started,
		viewInState(t, api.ApprovalResultStateExecuted))
	runReads := 0
	stdout, _, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": acceptedDecide(t),
		"GET /api/v1/approvals/" + stubID:              get,
		// The background run lost the run claim: the requester runs it.
		"GET /api/v1/operations/runs/" + stubRunID: func(w http.ResponseWriter, _ *http.Request) {
			runReads++
			writeJSON(t, w, http.StatusOK, map[string]any{
				"status": "succeeded",
				"result": map[string]any{"status": "already_resumed"},
			})
		},
	}, decisionOpts{Wait: true})
	if err != nil {
		t.Fatalf("approve --wait: %v", err)
	}
	if strings.Contains(stdout, runEndedNoResultNote) {
		t.Errorf("an already_resumed run is not the real run; got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "Run:          ok") {
		t.Errorf("--wait must go on until the request has its result; got:\n%s", stdout)
	}
	if runReads != 1 {
		t.Errorf("after an already_resumed run the wait must read only the request; run reads = %d", runReads)
	}
}

func TestApproveWaitGoesOnWithoutTheRunCheckAndAfterAFailedRead(t *testing.T) {
	reads := 0
	stdout, _, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": acceptedDecide(t),
		"GET /api/v1/approvals/" + stubID: func(w http.ResponseWriter, _ *http.Request) {
			reads++
			switch reads {
			case 1:
				writeJSON(t, w, http.StatusOK, viewInState(t, api.ApprovalResultStateStarted))
			case 2:
				w.WriteHeader(http.StatusBadGateway)
			default:
				writeJSON(t, w, http.StatusOK, viewInState(t, api.ApprovalResultStateExecuted))
			}
		},
		// An approver without the operator role may not read runs.
		"GET /api/v1/operations/runs/" + stubRunID: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		},
	}, decisionOpts{Wait: true})
	if err != nil {
		t.Fatalf("approve --wait: %v", err)
	}
	if !strings.Contains(stdout, "Run:          ok") {
		t.Errorf("--wait must go on after a failed read; got:\n%s", stdout)
	}
}

// startedTooLong is a started view that MEHO lists as "outcome unknown":
// its run started longer ago than the age limit of that list.
func startedTooLong(t *testing.T) api.ApprovalRequestView {
	v := viewInState(t, api.ApprovalResultStateStarted)
	v.OutcomeUnknown = &api.OutcomeUnknownView{
		Advice: "Check the target.",
		Reason: api.OutcomeUnknownReasonStartedNoResult,
	}
	return v
}

func TestApproveWaitGoesOnPastTheOutcomeUnknownAgeWhileTheRunGoesOn(t *testing.T) {
	get, gets := viewSequence(t,
		viewInState(t, api.ApprovalResultStateStarted),
		startedTooLong(t),
		startedTooLong(t),
		viewInState(t, api.ApprovalResultStateExecuted),
	)
	stdout, _, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": acceptedDecide(t),
		"GET /api/v1/approvals/" + stubID:              get,
		"GET /api/v1/operations/runs/" + stubRunID: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, http.StatusOK, map[string]any{"status": "running"})
		},
	}, decisionOpts{Wait: true})
	if err != nil {
		t.Fatalf("approve --wait: %v", err)
	}
	if !strings.Contains(stdout, "Run:          ok") {
		t.Errorf("--wait must go on while the run goes on; got:\n%s", stdout)
	}
	if *gets != 4 {
		t.Errorf("want 4 reads (until executed); got %d", *gets)
	}
}

func TestApproveWaitGoesOnPastTheOutcomeUnknownAgeWithoutTheRunCheck(t *testing.T) {
	get, gets := viewSequence(t,
		viewInState(t, api.ApprovalResultStateStarted),
		startedTooLong(t),
		startedTooLong(t),
		viewInState(t, api.ApprovalResultStateExecuted),
	)
	stdout, stderr, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": acceptedDecide(t),
		"GET /api/v1/approvals/" + stubID:              get,
		"GET /api/v1/operations/runs/" + stubRunID: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		},
	}, decisionOpts{Wait: true})
	if err != nil {
		t.Fatalf("approve --wait: %v", err)
	}
	if !strings.Contains(stdout, "Run:          ok") {
		t.Errorf("--wait must go on until the run has a result; got:\n%s", stdout)
	}
	if *gets != 4 {
		t.Errorf("want 4 reads (until executed); got %d", *gets)
	}
	if strings.Count(stderr, stillWaitingNote) != 1 {
		t.Errorf("want the still-waiting note once; got:\n%s", stderr)
	}
}

// closeConnection drops the connection without an answer: the request
// reached MEHO, its answer is lost.
func closeConnection(t *testing.T) mockHandler {
	return func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("the test server cannot drop a connection")
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			t.Fatalf("hijack: %v", err)
		}
		_ = conn.Close()
	}
}

func TestApproveWithALostAnswerReadsTheRequestAgain(t *testing.T) {
	get, _ := viewSequence(t, viewInState(t, api.ApprovalResultStateStarted))
	stdout, stderr, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": closeConnection(t),
		"GET /api/v1/approvals/" + stubID:              get,
	}, decisionOpts{})
	if err != nil {
		t.Fatalf("a lost answer on a saved approval is no error: %v (stderr %s)", err, stderr)
	}
	if !strings.Contains(stdout, lostAnswerNote) {
		t.Errorf("stdout must say the answer was lost; got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "→ approved") || strings.Contains(stderr, "unreachable") {
		t.Errorf("stdout must show the real state, not unreachable; got:\n%s\nstderr:\n%s", stdout, stderr)
	}
}

// TestApproveWaitWithALostAnswerDoesNotWaitForASecretRead: the approve of a
// read that shows secret values was saved, but its answer was lost. The
// request says the read waits for the person who asked, so --wait does not
// wait for a run, and the command says how that person gets the value.
func TestApproveWaitWithALostAnswerDoesNotWaitForASecretRead(t *testing.T) {
	notStarted := viewInState(t, api.ApprovalResultStateNotStarted)
	waits := true
	notStarted.RevealSecret = &waits
	notStarted.WaitsForRequester = &waits
	// A second, ended view keeps a wrong wait from running forever.
	get, gets := viewSequence(t, notStarted, viewInState(t, api.ApprovalResultStateExecuted))
	stdout, stderr, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": closeConnection(t),
		"GET /api/v1/approvals/" + stubID:              get,
	}, decisionOpts{Wait: true})
	if err != nil {
		t.Fatalf("a lost answer on a saved approval is no error: %v (stderr %s)", err, stderr)
	}
	if *gets != 1 {
		t.Errorf("--wait must not poll a read that waits for the requester; got %d reads", *gets)
	}
	if strings.Contains(stderr, "Waiting until it ends") || strings.Contains(stdout, "The operation is running") {
		t.Errorf("no run to wait for; got stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	if !strings.Contains(stdout, lostAnswerNote) || !strings.Contains(stdout, requesterFetchNote(stubID, nil)) {
		t.Errorf("stdout must say the answer was lost and how the person who asked gets the value; got:\n%s", stdout)
	}
}

func TestApproveWithALostAnswerOnAPendingRequestIsUnreachable(t *testing.T) {
	stdout, stderr, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": closeConnection(t),
		"GET /api/v1/approvals/" + stubID: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, http.StatusOK, newApprovalView(t, "pending", ""))
		},
	}, decisionOpts{JSONOut: true})
	if err == nil {
		t.Fatalf("the approval was not saved: want an error; got stdout:\n%s", stdout)
	}
	if !strings.Contains(stderr, output.ErrCodeUnreachable) {
		t.Errorf("want the unreachable error; got stderr:\n%s", stderr)
	}
}

func TestApproveFallsBackForAServerWithoutTheAsyncField(t *testing.T) {
	var bodies []api.DecideRequestBody
	get, _ := viewSequence(t, viewInState(t, api.ApprovalResultStateExecuted))
	stdout, _, err := runApprove(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": func(w http.ResponseWriter, r *http.Request) {
			b := readJSONBody[api.DecideRequestBody](t, r)
			bodies = append(bodies, b)
			if b.Async != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"detail":[{"type":"extra_forbidden","loc":["body","async"],"msg":"Extra inputs are not permitted"}]}`))
				return
			}
			writeJSON(t, w, http.StatusOK, api.DecideResponseBody{
				ApprovalRequestId: mustUUID(t, stubID),
				Decision:          "approved",
			})
		},
		"GET /api/v1/approvals/" + stubID: get,
	}, decisionOpts{})
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if len(bodies) != 2 || bodies[1].Async != nil {
		t.Fatalf("want a second approve without async; got %+v", bodies)
	}
	if !strings.Contains(stdout, "Run:          ok") {
		t.Errorf("stdout must show the run as today; got:\n%s", stdout)
	}
}

func TestRejectSendsNoAsyncField(t *testing.T) {
	var raw []byte
	srv := mockBackplane(t, map[string]mockHandler{
		"POST /api/v1/approvals/" + stubID + "/decide": func(w http.ResponseWriter, r *http.Request) {
			raw, _ = io.ReadAll(r.Body)
			writeJSON(t, w, http.StatusOK, api.DecideResponseBody{
				ApprovalRequestId: mustUUID(t, stubID),
				Decision:          "rejected",
			})
		},
		"GET /api/v1/approvals/" + stubID: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, http.StatusOK, newApprovalView(t, "rejected", ""))
		},
	})
	defer srv.Close()
	if _, _, err := postDecision(context.Background(), newTestClient(t, srv), mustUUID(t, stubID), "reject", ""); err != nil {
		t.Fatalf("postDecision: %v", err)
	}
	if strings.Contains(string(raw), `"async"`) {
		t.Errorf("a reject runs nothing and sends no async field; got %s", raw)
	}
}

// TestPrintDecisionShowsTheExitCode: a run that ended ok but whose script
// exited non-zero says so. Exit 0 prints the code without a warning.
func TestPrintDecisionShowsTheExitCode(t *testing.T) {
	for _, tc := range []struct {
		code int
		want string
	}{
		{3, "Exit code:    3 (the script ran, but it failed)"},
		{0, "Exit code:    0\n"},
	} {
		d := newApprovalView(t, "approved", "T-test")
		executed := api.ApprovalResultStateExecuted
		resultStatus := "ok"
		code := tc.code
		d.ResultState = &executed
		d.ResumeOutcome = &api.ApprovalResumeOutcomeView{ResultStatus: &resultStatus, ExitCode: &code}
		var buf bytes.Buffer
		printDecision(&buf, stubID, &d, nil)
		out := buf.String()
		if !strings.Contains(out, tc.want) {
			t.Errorf("exit %d render missing %q in:\n%s", tc.code, tc.want, out)
		}
		if tc.code == 0 && strings.Contains(out, "failed") {
			t.Errorf("exit 0 printed a failure:\n%s", out)
		}
	}
}

// TestRequesterNoteForACallSentAgain — a request without reveal_secret
// waits for the person who asked to send the call once more.
func TestRequesterNoteForACallSentAgain(t *testing.T) {
	no := false
	note := requesterFetchNote(stubID, &api.ApprovalRequestView{RevealSecret: &no})
	if !strings.Contains(note, "--approval "+stubID) || strings.Contains(note, "secret read") {
		t.Errorf("note must say to send the call once more; got %q", note)
	}
}

// TestApprovedStepNamesOnlyTheValuePage — after the approve of a reveal,
// the CLI prints the server's step when the answer has one. Its own text
// names the value page of the web console, for every operation. It names
// no REST route and no command of the command line.
func TestApprovedStepNamesOnlyTheValuePage(t *testing.T) {
	yes := true
	export := &api.ApprovalRequestView{RevealSecret: &yes, OpId: "secret.handoff.export"}
	read := &api.ApprovalRequestView{RevealSecret: &yes, OpId: "vault.kv.read"}
	page := `the person who asked presses "Show value" on its value page in the web console ` +
		"(`/ui/secret-values/" + stubID + "`), within the time limit"
	for _, d := range []*api.ApprovalRequestView{export, read, nil} {
		text := approvedStep(nil, stubID, d)
		if !strings.Contains(text, page) {
			t.Errorf("the step must name the value page of the request; got %q", text)
		}
		for _, gone := range []string{"/api/v1/", "POST", "meho secret", "--approval", "button"} {
			if strings.Contains(text, gone) {
				t.Errorf("the step must name only the value page, not %q; got %q", gone, text)
			}
		}
	}
	server := "Approved. The operation did not run. It runs once, on the value page of the web console: /ui/secret-values/x"
	if note := approvedStep(&server, stubID, export); note != server {
		t.Errorf("the server's step must win; got %q", note)
	}
	empty := ""
	if note := approvedStep(&empty, stubID, export); note != requesterFetchNote(stubID, export) {
		t.Errorf("an empty server step must fall back; got %q", note)
	}
}
