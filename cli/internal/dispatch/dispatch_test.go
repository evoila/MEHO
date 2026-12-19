// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package dispatch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/output"
	"github.com/evoila/meho/cli/internal/version"
)

// fakeOperationsClient is the dispatch-test double satisfying the
// package-private operationsAPI interface. Per-test setup wires
// canned responses (status, body, error) for each verb; the fake
// records the typed params + body so wire-shape assertions don't
// have to go through httptest.
type fakeOperationsClient struct {
	lastCallParams   *api.PostCallApiV1OperationsCallPostParams
	lastCallBody     *api.CallOperationBody
	lastSearchParams *api.GetSearchApiV1OperationsSearchGetParams
	lastPreviewBody  *api.PreviewOperationBody

	// Sequenced canned responses — pop one per call. Tests register
	// two responses on the auth-refresh scenarios (first a 401, then
	// the post-refresh outcome) and one on every other path.
	callResponses   []*api.PostCallApiV1OperationsCallPostResponse
	searchResponses []*api.GetSearchApiV1OperationsSearchGetResponse
	// previewResponses — one per Preview call (two on the 401 path).
	previewResponses []*api.PostPreviewApiV1OperationsPreviewPostResponse

	// Per-verb transport-error queues. Drained in lockstep with the
	// response queues so a refresh-then-transport-failure scenario
	// can be authored.
	callErrors   []error
	searchErrors []error

	// refreshCount tracks how many times Refresh was invoked across
	// the fake's lifetime. The 401 dance asserts this hits exactly 1.
	refreshCount int
	// refreshErr is returned from Refresh; tests that want to model a
	// no-refresh-token / IdP-rejected refresh set this.
	refreshErr error
}

func (f *fakeOperationsClient) PostCallApiV1OperationsCallPostWithResponse(
	_ context.Context,
	params *api.PostCallApiV1OperationsCallPostParams,
	body api.PostCallApiV1OperationsCallPostJSONRequestBody,
	_ ...api.RequestEditorFn,
) (*api.PostCallApiV1OperationsCallPostResponse, error) {
	f.lastCallParams = params
	bodyCopy := body
	f.lastCallBody = &bodyCopy
	return popCallResp(&f.callResponses), popErr(&f.callErrors)
}

func (f *fakeOperationsClient) GetSearchApiV1OperationsSearchGetWithResponse(
	_ context.Context,
	params *api.GetSearchApiV1OperationsSearchGetParams,
	_ ...api.RequestEditorFn,
) (*api.GetSearchApiV1OperationsSearchGetResponse, error) {
	f.lastSearchParams = params
	return popSearchResp(&f.searchResponses), popErr(&f.searchErrors)
}

func (f *fakeOperationsClient) PostPreviewApiV1OperationsPreviewPostWithResponse(
	_ context.Context,
	_ *api.PostPreviewApiV1OperationsPreviewPostParams,
	body api.PostPreviewApiV1OperationsPreviewPostJSONRequestBody,
	_ ...api.RequestEditorFn,
) (*api.PostPreviewApiV1OperationsPreviewPostResponse, error) {
	bodyCopy := body
	f.lastPreviewBody = &bodyCopy
	if len(f.previewResponses) == 0 {
		return nil, nil
	}
	r := f.previewResponses[0]
	f.previewResponses = f.previewResponses[1:]
	return r, nil
}

func (f *fakeOperationsClient) Refresh(_ context.Context) error {
	f.refreshCount++
	return f.refreshErr
}

func popCallResp(q *[]*api.PostCallApiV1OperationsCallPostResponse) *api.PostCallApiV1OperationsCallPostResponse {
	if len(*q) == 0 {
		return nil
	}
	r := (*q)[0]
	*q = (*q)[1:]
	return r
}

func popSearchResp(q *[]*api.GetSearchApiV1OperationsSearchGetResponse) *api.GetSearchApiV1OperationsSearchGetResponse {
	if len(*q) == 0 {
		return nil
	}
	r := (*q)[0]
	*q = (*q)[1:]
	return r
}

func popErr(q *[]error) error {
	if len(*q) == 0 {
		return nil
	}
	e := (*q)[0]
	*q = (*q)[1:]
	return e
}

func makeHTTPResp(status int) *http.Response {
	return &http.Response{StatusCode: status}
}

// withFake swaps the package-level newAuthedClient factory for the
// supplied fake for the duration of one test, then restores the
// production factory via t.Cleanup. Returns the fake so the test
// body can inspect recorded params + tweak canned responses.
func withFake(t *testing.T, fake *fakeOperationsClient) *fakeOperationsClient {
	t.Helper()
	prev := newAuthedClient
	newAuthedClient = func(_ context.Context, _ string) (operationsAPI, error) {
		return fake, nil
	}
	t.Cleanup(func() { newAuthedClient = prev })
	return fake
}

// ---- Call / CallWithTarget ----

// TestCallBakesConnectorIDAndDictTarget — happy path asserts the
// typed body carries the pre-baked connector_id and the dict-shape
// target form (FromCallOperationBodyTarget1) — the wire shape every
// pre-#1274 per-vendor verb has been sending. The bare-string shape
// (FromCallOperationBodyTarget0) is operationally identical (the
// backend normalises both); keeping the dict shape preserves byte-
// identical wire output for the existing per-vendor test suites
// that assert on body.Target["name"].
func TestCallBakesConnectorIDAndDictTarget(t *testing.T) {
	cr, _ := json.Marshal(CallResult{
		Status: "ok", OpID: "vault.kv.read", DurationMs: 1,
	})
	f := withFake(t, &fakeOperationsClient{
		callResponses: []*api.PostCallApiV1OperationsCallPostResponse{
			{HTTPResponse: makeHTTPResp(200), Body: cr},
		},
	})
	c := New("vault-1.x")
	if _, err := c.Call(context.Background(), "https://bp", "vault.kv.read", "vault-lab", map[string]any{"path": "p"}); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if f.lastCallBody == nil {
		t.Fatalf("Call should populate body")
	}
	if f.lastCallBody.ConnectorId != "vault-1.x" || f.lastCallBody.OpId != "vault.kv.read" {
		t.Fatalf("body should carry typed connector_id + op_id; got %+v", f.lastCallBody)
	}
	if f.lastCallBody.Target == nil {
		t.Fatalf("body.Target should be non-nil when --target is set")
	}
	got, err := f.lastCallBody.Target.AsCallOperationBodyTarget1()
	if err != nil {
		t.Fatalf("AsCallOperationBodyTarget1: %v", err)
	}
	if got["name"] != "vault-lab" {
		t.Fatalf("Call should encode target as dict {\"name\": \"vault-lab\"}; got %+v", got)
	}
	if f.lastCallBody.Params == nil || (*f.lastCallBody.Params)["path"] != "p" {
		t.Fatalf("params not threaded: %+v", f.lastCallBody.Params)
	}
}

// TestCallEmptyTargetSerialisesNull — empty targetSlug leaves the
// body.Target pointer nil so the JSON serialiser emits `"target":null`
// (the generator's CallOperationBody.Target carries `json:"target"`
// without omitempty; the route accepts null).
func TestCallEmptyTargetSerialisesNull(t *testing.T) {
	cr, _ := json.Marshal(CallResult{Status: "ok"})
	f := withFake(t, &fakeOperationsClient{
		callResponses: []*api.PostCallApiV1OperationsCallPostResponse{
			{HTTPResponse: makeHTTPResp(200), Body: cr},
		},
	})
	c := New("c")
	if _, err := c.Call(context.Background(), "https://bp", "op", "", nil); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if f.lastCallBody.Target != nil {
		t.Fatalf("empty target should leave body.Target=nil; got %+v", f.lastCallBody.Target)
	}
	raw, err := json.Marshal(f.lastCallBody)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"target":null`)) {
		t.Fatalf("expected `\"target\":null` on the wire; got %s", string(raw))
	}
}

// TestCallWithTargetThreadsExtraKeysAsDict — CallWithTarget uses the
// dict-shape target form (FromCallOperationBodyTarget1) so callers
// can thread extra keys like "fqdn" alongside "name".
func TestCallWithTargetThreadsExtraKeysAsDict(t *testing.T) {
	cr, _ := json.Marshal(CallResult{Status: "ok"})
	f := withFake(t, &fakeOperationsClient{
		callResponses: []*api.PostCallApiV1OperationsCallPostResponse{
			{HTTPResponse: makeHTTPResp(200), Body: cr},
		},
	})
	c := New("vcfa-rest-9.0")
	target := map[string]any{"name": "vcfa", "fqdn": "vra.lab"}
	if _, err := c.CallWithTarget(context.Background(), "https://bp", "op", target, nil); err != nil {
		t.Fatalf("CallWithTarget: %v", err)
	}
	if f.lastCallBody.Target == nil {
		t.Fatalf("body.Target should be set")
	}
	got, err := f.lastCallBody.Target.AsCallOperationBodyTarget1()
	if err != nil {
		t.Fatalf("AsCallOperationBodyTarget1: %v", err)
	}
	if got["fqdn"] != "vra.lab" || got["name"] != "vcfa" {
		t.Fatalf("fqdn/name not threaded into dict target: %+v", got)
	}
}

// TestCallRefreshesOn401AndRetries — the 401 dance mirrors
// api.AuthedClient.GetHealth: first call returns 401, Refresh runs
// once, second call returns 200.
func TestCallRefreshesOn401AndRetries(t *testing.T) {
	cr, _ := json.Marshal(CallResult{Status: "ok"})
	f := withFake(t, &fakeOperationsClient{
		callResponses: []*api.PostCallApiV1OperationsCallPostResponse{
			{HTTPResponse: makeHTTPResp(401), Body: []byte(`{"detail":"token expired"}`)},
			{HTTPResponse: makeHTTPResp(200), Body: cr},
		},
	})
	c := New("c")
	if _, err := c.Call(context.Background(), "https://bp", "op", "t", nil); err != nil {
		t.Fatalf("Call after refresh: %v", err)
	}
	if f.refreshCount != 1 {
		t.Fatalf("expected exactly one Refresh; got %d", f.refreshCount)
	}
}

// TestCallClassifies403AsAPIResponseError — non-401 4xx wraps as
// *APIResponseError; renderRequestError later maps it to unexpected.
func TestCallClassifies403AsAPIResponseError(t *testing.T) {
	withFake(t, &fakeOperationsClient{
		callResponses: []*api.PostCallApiV1OperationsCallPostResponse{
			{HTTPResponse: makeHTTPResp(403), Body: []byte(`{"detail":"forbidden"}`)},
		},
	})
	c := New("c")
	_, err := c.Call(context.Background(), "https://bp", "op", "t", nil)
	if err == nil {
		t.Fatalf("expected non-2xx error; got nil")
	}
	var apiErr *APIResponseError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 403 {
		t.Fatalf("expected *APIResponseError{StatusCode:403}; got %+v", err)
	}
	if apiErr.Body != `{"detail":"forbidden"}` {
		t.Fatalf("APIResponseError.Body should preserve the response body; got %q", apiErr.Body)
	}
}

// TestCallTransportErrorPropagates — pure transport failure (DNS /
// connection-refused etc.) returns directly so renderRequestError can
// classify as unreachable.
func TestCallTransportErrorPropagates(t *testing.T) {
	transportErr := errors.New("dial tcp: lookup meho.test on 8.8.8.8: no such host")
	withFake(t, &fakeOperationsClient{callErrors: []error{transportErr}})
	c := New("c")
	_, err := c.Call(context.Background(), "https://bp", "op", "t", nil)
	if !errors.Is(err, transportErr) {
		t.Fatalf("expected transport error to propagate verbatim; got %v", err)
	}
	var apiErr *APIResponseError
	if errors.As(err, &apiErr) {
		t.Fatalf("transport error should not wrap as *APIResponseError")
	}
}

// TestCallRefreshFailurePropagates — Refresh returning a no-refresh-
// token error propagates so the verb's renderer can map it to
// auth_expired.
func TestCallRefreshFailurePropagates(t *testing.T) {
	refreshErr := errors.New("meho: stored token has no refresh_token")
	withFake(t, &fakeOperationsClient{
		callResponses: []*api.PostCallApiV1OperationsCallPostResponse{
			{HTTPResponse: makeHTTPResp(401), Body: []byte(`{"detail":"token expired"}`)},
		},
		refreshErr: refreshErr,
	})
	c := New("c")
	_, err := c.Call(context.Background(), "https://bp", "op", "t", nil)
	if !errors.Is(err, refreshErr) {
		t.Fatalf("expected refreshErr to propagate; got %v", err)
	}
}

// ---- CallWithPreviewHash / Preview (destructive-tier ops, #3944) ----

// TestCallWithPreviewHashSendsTheHash — the hash rides on the call body
// next to the usual dict-shape target and params.
func TestCallWithPreviewHashSendsTheHash(t *testing.T) {
	cr, _ := json.Marshal(CallResult{Status: "awaiting_approval"})
	f := withFake(t, &fakeOperationsClient{
		callResponses: []*api.PostCallApiV1OperationsCallPostResponse{
			{HTTPResponse: makeHTTPResp(200), Body: cr},
		},
	})
	c := New("keycloak-admin-26.x")
	_, err := c.CallWithPreviewHash(context.Background(), "https://bp",
		"keycloak.user.delete", "kc", map[string]any{"username": "u"}, "abc123")
	if err != nil {
		t.Fatalf("CallWithPreviewHash: %v", err)
	}
	if f.lastCallBody.PreviewHash == nil || *f.lastCallBody.PreviewHash != "abc123" {
		t.Fatalf("preview_hash not sent: %+v", f.lastCallBody.PreviewHash)
	}
	got, err := f.lastCallBody.Target.AsCallOperationBodyTarget1()
	if err != nil || got["name"] != "kc" {
		t.Fatalf("target should be the dict shape {name: kc}; got %+v (%v)", got, err)
	}
	if (*f.lastCallBody.Params)["username"] != "u" {
		t.Fatalf("params not threaded: %+v", f.lastCallBody.Params)
	}
}

// TestCallLeavesPreviewHashUnset — a plain Call keeps the pre-#3197 wire
// shape: no preview_hash value.
func TestCallLeavesPreviewHashUnset(t *testing.T) {
	cr, _ := json.Marshal(CallResult{Status: "ok"})
	f := withFake(t, &fakeOperationsClient{
		callResponses: []*api.PostCallApiV1OperationsCallPostResponse{
			{HTTPResponse: makeHTTPResp(200), Body: cr},
		},
	})
	if _, err := New("c").Call(context.Background(), "https://bp", "op", "t", nil); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if f.lastCallBody.PreviewHash != nil {
		t.Fatalf("plain Call must not send a preview_hash; got %q", *f.lastCallBody.PreviewHash)
	}
}

// TestPreviewSendsBodyAndDecodesHash — Preview posts the same op, target
// and params, decodes the hash, and keeps the raw envelope for --json.
func TestPreviewSendsBodyAndDecodesHash(t *testing.T) {
	raw := []byte(`{"status":"ok","op_id":"keycloak.user.delete","preview_hash":"h1","method":"COMPOSITE"}`)
	f := withFake(t, &fakeOperationsClient{
		previewResponses: []*api.PostPreviewApiV1OperationsPreviewPostResponse{
			{HTTPResponse: makeHTTPResp(200), Body: raw},
		},
	})
	c := New("keycloak-admin-26.x")
	r, err := c.Preview(context.Background(), "https://bp", "keycloak.user.delete", "kc",
		map[string]any{"id": "x"})
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if r.Status != "ok" || r.PreviewHash != "h1" {
		t.Fatalf("decoded preview wrong: %+v", r)
	}
	if !bytes.Equal(r.Raw, raw) {
		t.Fatalf("Raw should keep the whole envelope; got %s", r.Raw)
	}
	if f.lastPreviewBody.ConnectorId != "keycloak-admin-26.x" || f.lastPreviewBody.OpId != "keycloak.user.delete" {
		t.Fatalf("preview body identity wrong: %+v", f.lastPreviewBody)
	}
	got, err := f.lastPreviewBody.Target.AsPreviewOperationBodyTarget1()
	if err != nil || got["name"] != "kc" {
		t.Fatalf("preview target should be {name: kc}; got %+v (%v)", got, err)
	}
	if (*f.lastPreviewBody.Params)["id"] != "x" {
		t.Fatalf("preview params not threaded: %+v", f.lastPreviewBody.Params)
	}
}

// TestPreviewRefreshesOn401 — same one-shot refresh dance as Call.
func TestPreviewRefreshesOn401(t *testing.T) {
	f := withFake(t, &fakeOperationsClient{
		previewResponses: []*api.PostPreviewApiV1OperationsPreviewPostResponse{
			{HTTPResponse: makeHTTPResp(401), Body: []byte(`{"detail":"expired"}`)},
			{HTTPResponse: makeHTTPResp(200), Body: []byte(`{"status":"ok","preview_hash":"h"}`)},
		},
	})
	r, err := New("c").Preview(context.Background(), "https://bp", "op", "t", nil)
	if err != nil {
		t.Fatalf("Preview after refresh: %v", err)
	}
	if f.refreshCount != 1 || r.PreviewHash != "h" {
		t.Fatalf("expected one refresh and the hash; got refresh=%d result=%+v", f.refreshCount, r)
	}
}

// TestPreviewClassifiesNon2xx — a non-2xx wraps as *APIResponseError.
func TestPreviewClassifiesNon2xx(t *testing.T) {
	withFake(t, &fakeOperationsClient{
		previewResponses: []*api.PostPreviewApiV1OperationsPreviewPostResponse{
			{HTTPResponse: makeHTTPResp(403), Body: []byte(`{"detail":"forbidden"}`)},
		},
	})
	_, err := New("c").Preview(context.Background(), "https://bp", "op", "t", nil)
	var apiErr *APIResponseError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 403 {
		t.Fatalf("expected *APIResponseError{403}; got %v", err)
	}
}

// ---- Search ----

// TestSearchPassesTypedParams — all four params (ConnectorId, Query,
// Group, Limit) land on the typed struct; Group + Limit are pointer-
// typed so the test asserts they're set (not nil).
func TestSearchPassesTypedParams(t *testing.T) {
	body, _ := json.Marshal(SearchResponse{
		Hits:            []SearchHit{{OpID: "vault.kv.read", FusedScore: 0.9}},
		QueryDurationMs: 12.0,
	})
	f := withFake(t, &fakeOperationsClient{
		searchResponses: []*api.GetSearchApiV1OperationsSearchGetResponse{
			{HTTPResponse: makeHTTPResp(200), Body: body},
		},
	})
	c := New("vault-1.x")
	if _, err := c.Search(context.Background(), "https://bp", "secret", "kv", 7); err != nil {
		t.Fatalf("Search: %v", err)
	}
	p := f.lastSearchParams
	if p == nil || p.ConnectorId != "vault-1.x" || p.Q == nil || *p.Q != "secret" {
		t.Fatalf("Search should pass typed ConnectorId + canonical Q; got %+v", p)
	}
	if p.Group == nil || *p.Group != "kv" {
		t.Fatalf("Search should pass typed Group=%q; got %+v", "kv", p.Group)
	}
	if p.Limit == nil || *p.Limit != 7 {
		t.Fatalf("Search should pass typed Limit=%d; got %+v", 7, p.Limit)
	}
}

// TestSearchOmitsOptionalParamsWhenEmpty — Group + Limit are nil-
// pointer when the caller didn't supply them, so the generator's
// omitempty form keeps them out of the URL.
func TestSearchOmitsOptionalParamsWhenEmpty(t *testing.T) {
	body, _ := json.Marshal(SearchResponse{Hits: nil, QueryDurationMs: 0})
	f := withFake(t, &fakeOperationsClient{
		searchResponses: []*api.GetSearchApiV1OperationsSearchGetResponse{
			{HTTPResponse: makeHTTPResp(200), Body: body},
		},
	})
	c := New("vault-1.x")
	if _, err := c.Search(context.Background(), "https://bp", "secret", "", 0); err != nil {
		t.Fatalf("Search: %v", err)
	}
	p := f.lastSearchParams
	if p == nil {
		t.Fatalf("Search should populate params struct")
	}
	if p.Group != nil {
		t.Fatalf("empty groupKey should leave Group=nil; got %v", *p.Group)
	}
	if p.Limit != nil {
		t.Fatalf("zero limit should leave Limit=nil; got %v", *p.Limit)
	}
}

// TestSearchRefreshesOn401AndRetries — 401 dance for Search.
func TestSearchRefreshesOn401AndRetries(t *testing.T) {
	body, _ := json.Marshal(SearchResponse{})
	f := withFake(t, &fakeOperationsClient{
		searchResponses: []*api.GetSearchApiV1OperationsSearchGetResponse{
			{HTTPResponse: makeHTTPResp(401), Body: []byte(`{"detail":"token expired"}`)},
			{HTTPResponse: makeHTTPResp(200), Body: body},
		},
	})
	c := New("c")
	if _, err := c.Search(context.Background(), "https://bp", "q", "", 0); err != nil {
		t.Fatalf("Search after refresh: %v", err)
	}
	if f.refreshCount != 1 {
		t.Fatalf("expected exactly one Refresh; got %d", f.refreshCount)
	}
}

// TestSearchClassifies5xxAsAPIResponseError — 5xx wraps as
// *APIResponseError, body preserved.
func TestSearchClassifies5xxAsAPIResponseError(t *testing.T) {
	withFake(t, &fakeOperationsClient{
		searchResponses: []*api.GetSearchApiV1OperationsSearchGetResponse{
			{HTTPResponse: makeHTTPResp(500), Body: []byte(`{"detail":"backplane unavailable"}`)},
		},
	})
	c := New("c")
	_, err := c.Search(context.Background(), "https://bp", "q", "", 0)
	var apiErr *APIResponseError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 500 {
		t.Fatalf("expected *APIResponseError{StatusCode:500}; got %+v", err)
	}
}

// TestClassifyNon2xxTrimsBodyWhitespace — Server-Sent envelopes
// often carry trailing newlines; the trim keeps the rendered error
// compact.
func TestClassifyNon2xxTrimsBodyWhitespace(t *testing.T) {
	httpResp := &http.Response{StatusCode: 422}
	apiErr := classifyNon2xx(httpResp, []byte("  {\"detail\":\"bad\"}\n\n  "))
	if apiErr.Body != `{"detail":"bad"}` {
		t.Fatalf("classifyNon2xx should trim whitespace; got %q", apiErr.Body)
	}
}

// TestClassifyNon2xxCapsBodyAtOneMiB — payloads larger than 1 MiB
// are truncated so the rendered error doesn't bloat operator output.
func TestClassifyNon2xxCapsBodyAtOneMiB(t *testing.T) {
	const sizeOverCap = (1 << 20) + 100
	body := bytes.Repeat([]byte("x"), sizeOverCap)
	httpResp := &http.Response{StatusCode: 500}
	apiErr := classifyNon2xx(httpResp, body)
	if len(apiErr.Body) > (1 << 20) {
		t.Fatalf("classifyNon2xx should cap at 1 MiB; got %d bytes", len(apiErr.Body))
	}
}

// ---- Render / PrintGeneric / PrettyJSON ----

func TestRenderStatusMapping(t *testing.T) {
	c := New("c")
	cases := []struct {
		status  string
		wantErr error
	}{
		{"ok", nil},
		{"error", ErrOpError},
		{"denied", ErrOpError},
		{StatusRateLimited, ErrOpError},
		{StatusNotFound, ErrOpError},
	}
	for _, tc := range cases {
		cmd := &cobra.Command{}
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		r := &CallResult{Status: tc.status, OpID: "op"}
		err := c.Render(cmd, "op", r, false, nil)
		if !errors.Is(err, tc.wantErr) {
			t.Fatalf("status %q: err = %v, want %v", tc.status, err, tc.wantErr)
		}
	}
}

// TestRenderAwaitingApprovalParkedExitZero — the shared Render owns the
// parked outcome: status=awaiting_approval renders the status header plus
// the ParkedHint, returns nil (exit 0), and never writes the
// invalid-status diagnostic to stderr. This is the single shared
// interception every vendor verb (argocd/keycloak/secret move) inherits.
func TestRenderAwaitingApprovalParkedExitZero(t *testing.T) {
	c := New("argocd-api-3.x")
	cmd := &cobra.Command{}
	var out, errBuf bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errBuf)
	r := &CallResult{
		Status: StatusAwaitingApproval, OpID: "argocd.app.sync", DurationMs: 5,
		Extras: json.RawMessage(`{"approval_request_id":"ar-render-1"}`),
	}
	if err := c.Render(cmd, "argocd.app.sync", r, false, nil); err != nil {
		t.Fatalf("parked dispatch must return nil (exit 0); got %v", err)
	}
	if !strings.Contains(out.String(), StatusAwaitingApproval) {
		t.Errorf("expected status line; got %q", out.String())
	}
	if !strings.Contains(out.String(), ParkedHint) {
		t.Errorf("expected parked hint; got %q", out.String())
	}
	// The hint must not steer the operator into a post-approval
	// re-dispatch (double execution): approving executes the op.
	if strings.Contains(out.String(), "then re-dispatch") {
		t.Errorf("parked hint must not tell the operator to re-dispatch after approval; got %q", out.String())
	}
	// The approval id + inspect hint are surfaced on the human line so
	// the operator does not have to hunt it via `meho approvals list`.
	if !strings.Contains(out.String(), "ar-render-1") ||
		!strings.Contains(out.String(), "meho approvals show ar-render-1") {
		t.Errorf("expected approval id + `meho approvals show` hint; got %q", out.String())
	}
	if strings.Contains(errBuf.String(), "invalid OperationResult") {
		t.Errorf("park must not be rejected as invalid status; stderr=%q", errBuf.String())
	}
}

// TestRenderAwaitingApprovalJSON — under --json the parked envelope
// round-trips verbatim (incl. extras.approval_request_id) and Render
// returns nil.
func TestRenderAwaitingApprovalJSON(t *testing.T) {
	c := New("argocd-api-3.x")
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	r := &CallResult{
		Status: StatusAwaitingApproval, OpID: "argocd.app.sync",
		Extras: json.RawMessage(`{"approval_request_id":"ar-9"}`),
	}
	if err := c.Render(cmd, "argocd.app.sync", r, true, nil); err != nil {
		t.Fatalf("parked --json must return nil; got %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("--json output is not valid JSON: %v\n%s", err, out.String())
	}
	if decoded["status"] != StatusAwaitingApproval {
		t.Errorf("json status: got %v", decoded["status"])
	}
	extras, ok := decoded["extras"].(map[string]any)
	if !ok || extras["approval_request_id"] != "ar-9" {
		t.Errorf("json envelope must carry extras.approval_request_id; got %v", decoded["extras"])
	}
}

// TestRenderAwaitingApprovalRendersAuditReceipt — a multi-step operation
// that stops for approval already has an audit row. The parked text
// render shows its id after the parked hint and still exits 0 (#4833).
func TestRenderAwaitingApprovalRendersAuditReceipt(t *testing.T) {
	const auditID = "66666666-6666-6666-6666-666666666666"
	id := auditID
	c := New("argocd-api-3.x")
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	r := &CallResult{
		Status: StatusAwaitingApproval, OpID: "argocd.app.sync", AuditID: &id,
		Extras: json.RawMessage(`{"approval_request_id":"ar-render-2"}`),
	}
	if err := c.Render(cmd, "argocd.app.sync", r, false, nil); err != nil {
		t.Fatalf("parked dispatch must return nil (exit 0); got %v", err)
	}
	if !strings.HasSuffix(out.String(), "audit receipt: "+auditID+"\n") {
		t.Errorf("parked render must end with the audit receipt:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "meho approvals show ar-render-2") {
		t.Errorf("parked hint must still be present:\n%s", out.String())
	}
}

// TestRenderAwaitingApprovalNullReceiptPrintsNoLine — a parked call with
// audit_id null prints no receipt line and still exits 0.
func TestRenderAwaitingApprovalNullReceiptPrintsNoLine(t *testing.T) {
	c := New("argocd-api-3.x")
	cmd := &cobra.Command{}
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	r := &CallResult{
		Status: StatusAwaitingApproval, OpID: "argocd.app.sync",
		Extras: json.RawMessage(`{"approval_request_id":"ar-render-3"}`),
	}
	if err := c.Render(cmd, "argocd.app.sync", r, false, nil); err != nil {
		t.Fatalf("parked dispatch must return nil (exit 0); got %v", err)
	}
	if strings.Contains(out.String(), "audit receipt:") {
		t.Errorf("null audit_id must not render a receipt:\n%s", out.String())
	}
}

func TestRenderInvalidStatusReturnsRenderError(t *testing.T) {
	c := New("c")
	cmd := &cobra.Command{}
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := c.Render(cmd, "op", &CallResult{Status: "weird"}, false, nil)
	if err == nil || errors.Is(err, ErrOpError) {
		t.Fatalf("invalid status should yield a non-ErrOpError render error, got %v", err)
	}
}

// TestRenderUnknownStatusNamesVersionSkew — a status this CLI does not
// know (an old CLI talking to a newer backplane) must not be called
// "invalid". The message names the CLI version and the likely version
// gap, warns that the operation may have run, and points at
// `meho status`. Nothing is written to stdout and the exit code stays
// unexpected_response (4).
func TestRenderUnknownStatusNamesVersionSkew(t *testing.T) {
	prev := version.Version
	version.Version = "v0.12.0"
	t.Cleanup(func() { version.Version = prev })

	for _, jsonOut := range []bool{false, true} {
		c := New("c")
		cmd := &cobra.Command{}
		var out, errBuf bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&errBuf)
		err := c.Render(cmd, "op", &CallResult{Status: "queued_for_window"}, jsonOut, nil)

		var ec output.ExitCoder
		if !errors.As(err, &ec) || ec.ExitCode() != output.ExitUnexpected {
			t.Fatalf("json=%v: want exit %d, got %v", jsonOut, output.ExitUnexpected, err)
		}
		if out.Len() != 0 {
			t.Errorf("json=%v: stdout must stay empty; got %q", jsonOut, out.String())
		}
		msg := errBuf.String()
		for _, want := range []string{
			"queued_for_window",
			"this CLI (v0.12.0) does not know",
			"probably newer than this CLI",
			"not necessarily a failure",
			"meho status",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("json=%v: stderr missing %q; got %q", jsonOut, want, msg)
			}
		}
		if strings.Contains(msg, "invalid") {
			t.Errorf("json=%v: unknown status must not be called invalid; got %q", jsonOut, msg)
		}
	}
}

func TestPrintGenericSuccessRendersResult(t *testing.T) {
	c := New("vault-1.x")
	var buf bytes.Buffer
	c.PrintGeneric(&buf, "vault.kv.read", &CallResult{
		Status: "ok", Result: json.RawMessage(`{"k":"v"}`), DurationMs: 12,
	})
	out := buf.String()
	if !strings.Contains(out, "vault-1.x vault.kv.read") || !strings.Contains(out, `"k": "v"`) {
		t.Fatalf("unexpected generic render:\n%s", out)
	}
}

func TestPrettyJSON(t *testing.T) {
	got, err := PrettyJSON(json.RawMessage(`{"b":1,"a":2}`))
	if err != nil {
		t.Fatalf("PrettyJSON: %v", err)
	}
	if !strings.Contains(got, "\n  ") {
		t.Fatalf("expected 2-space indent, got %q", got)
	}
	if _, err := PrettyJSON(json.RawMessage(`{bad`)); err == nil {
		t.Fatalf("expected error on malformed JSON")
	}
}

// TestCallDecodesAuditID — the backplane sends audit_id on every
// envelope it committed a row for (#4230, #4801). The shared CallResult
// must keep it, so the vendor verbs can show it (#4833).
func TestCallDecodesAuditID(t *testing.T) {
	const auditID = "77777777-7777-7777-7777-777777777777"
	withFake(t, &fakeOperationsClient{
		callResponses: []*api.PostCallApiV1OperationsCallPostResponse{
			{HTTPResponse: makeHTTPResp(200), Body: []byte(
				`{"status":"error","op_id":"vault.kv.read","result":null,` +
					`"error":"connection refused","audit_id":"` + auditID + `","duration_ms":3}`)},
		},
	})
	c := New("vault-1.x")
	r, err := c.Call(context.Background(), "https://bp", "vault.kv.read", "test-target", nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if r.AuditID == nil || *r.AuditID != auditID {
		t.Fatalf("audit_id not decoded: %+v", r.AuditID)
	}
}

// TestPrintGenericFailureRendersAuditReceipt — a failed, refused or
// rate-limited call shows its audit id in the text output, so the
// operator can read the row that says why it failed (#4833).
func TestPrintGenericFailureRendersAuditReceipt(t *testing.T) {
	const auditID = "88888888-8888-8888-8888-888888888888"
	errMsg := "connection refused"
	for _, status := range []string{"error", "denied", StatusRateLimited, StatusNotFound} {
		t.Run(status, func(t *testing.T) {
			c := New("vault-1.x")
			var buf bytes.Buffer
			id := auditID
			c.PrintGeneric(&buf, "vault.kv.read", &CallResult{
				Status: status, Error: &errMsg, AuditID: &id,
				Extras: json.RawMessage(`{"error_code":"connector_error"}`), DurationMs: 3,
			})
			out := buf.String()
			for _, want := range []string{
				"status=" + status,
				"meho: connector error: connection refused",
				"extras:",
				"audit receipt: " + auditID + "\n",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("status=%s render missing %q:\n%s", status, want, out)
				}
			}
			if !strings.HasSuffix(out, "audit receipt: "+auditID+"\n") {
				t.Errorf("audit receipt must be the last line:\n%s", out)
			}
		})
	}
}

// TestPrintGenericFailureNullReceiptPrintsNoLine — an old backplane, or a
// call without a committed row, sends audit_id null. No line is invented.
func TestPrintGenericFailureNullReceiptPrintsNoLine(t *testing.T) {
	c := New("vault-1.x")
	errMsg := "policy refused"
	var buf bytes.Buffer
	c.PrintGeneric(&buf, "vault.kv.read", &CallResult{Status: "denied", Error: &errMsg})
	if strings.Contains(buf.String(), "audit receipt:") {
		t.Fatalf("null audit_id must not render a receipt:\n%s", buf.String())
	}
}

// TestWriteAuditReceiptSkipsEmpty — nil and "" both print nothing.
func TestWriteAuditReceiptSkipsEmpty(t *testing.T) {
	empty := ""
	for name, id := range map[string]*string{"nil": nil, "empty": &empty} {
		var buf bytes.Buffer
		WriteAuditReceipt(&buf, id)
		if buf.Len() != 0 {
			t.Errorf("%s audit id must print nothing, got %q", name, buf.String())
		}
	}
}

// TestRenderJSONCarriesAuditID — --json on a vendor verb now carries the
// audit_id key the backplane sent (null stays null), matching the
// `meho operation call` envelope.
func TestRenderJSONCarriesAuditID(t *testing.T) {
	const auditID = "99999999-9999-9999-9999-999999999999"
	c := New("vault-1.x")
	for _, tc := range []struct {
		name string
		id   *string
		want any
	}{
		{name: "present", id: func() *string { s := auditID; return &s }(), want: auditID},
		{name: "null", id: nil, want: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &cobra.Command{}
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&bytes.Buffer{})
			errMsg := "connection refused"
			err := c.Render(cmd, "vault.kv.read", &CallResult{
				Status: "error", OpID: "vault.kv.read", Error: &errMsg, AuditID: tc.id,
			}, true, nil)
			if !errors.Is(err, ErrOpError) {
				t.Fatalf("status=error must keep exit 1: %v", err)
			}
			var envelope map[string]any
			if err := json.Unmarshal(out.Bytes(), &envelope); err != nil {
				t.Fatalf("decode --json output: %v; output=%q", err, out.String())
			}
			got, ok := envelope["audit_id"]
			if !ok {
				t.Fatalf("--json dropped the audit_id key: %q", out.String())
			}
			if got != tc.want {
				t.Errorf("audit_id: got %#v want %#v", got, tc.want)
			}
		})
	}
}

// TestRenderNotFoundNamesResourceIDs — status=not_found is a known
// result (#3591, #4986): the connector confirmed the object does not
// exist. Render prints the envelope, names the ids from
// extras.resource_ids in plain words, exits 1 via ErrOpError, and never
// tells the operator to upgrade the CLI.
func TestRenderNotFoundNamesResourceIDs(t *testing.T) {
	errText := "not_found: VirtualMachine vm-123 does not exist"
	for _, jsonOut := range []bool{false, true} {
		c := New("vmware-rest-9.0")
		cmd := &cobra.Command{}
		var out, errBuf bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&errBuf)
		r := &CallResult{
			Status: StatusNotFound, OpID: "vmware.object.collect", Error: &errText,
			Extras: json.RawMessage(`{"error_code":"not_found","resource_ids":["vm-123"],"resource_id":"vm-123"}`),
		}
		err := c.Render(cmd, "vmware.object.collect", r, jsonOut, nil)
		if !errors.Is(err, ErrOpError) {
			t.Fatalf("json=%v: not_found must exit 1 via ErrOpError; got %v", jsonOut, err)
		}
		if errBuf.Len() != 0 {
			t.Errorf("json=%v: stderr must stay empty; got %q", jsonOut, errBuf.String())
		}
		if jsonOut {
			var decoded map[string]any
			if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
				t.Fatalf("decode --json output: %v; got %q", err, out.String())
			}
			if decoded["status"] != StatusNotFound {
				t.Errorf("--json status: got %v want %q", decoded["status"], StatusNotFound)
			}
			continue
		}
		for _, want := range []string{
			"status=not_found",
			"meho: connector error: not_found: VirtualMachine vm-123 does not exist",
			"not found: vm-123\n",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("human render missing %q:\n%s", want, out.String())
			}
		}
	}
}

// TestWriteNotFoundIDs — the ids line joins several ids and is skipped
// when the extras blob carries none (absent, null, or malformed).
func TestWriteNotFoundIDs(t *testing.T) {
	cases := []struct {
		name   string
		extras json.RawMessage
		want   string
	}{
		{"one id", json.RawMessage(`{"resource_ids":["vm-1"]}`), "not found: vm-1\n"},
		{"several ids", json.RawMessage(`{"resource_ids":["vm-1","vm-2"]}`), "not found: vm-1, vm-2\n"},
		{"no ids", json.RawMessage(`{"error_code":"not_found"}`), ""},
		{"empty list", json.RawMessage(`{"resource_ids":[]}`), ""},
		{"null extras", json.RawMessage(`null`), ""},
		{"absent extras", nil, ""},
		{"malformed extras", json.RawMessage(`{"resource_ids":`), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			WriteNotFoundIDs(&buf, tc.extras)
			if buf.String() != tc.want {
				t.Errorf("got %q want %q", buf.String(), tc.want)
			}
		})
	}
}

// TestWriteErrorTrailerNamesIDsOnlyForNotFound — a status=error envelope
// that happens to carry resource_ids does not get the not-found line.
func TestWriteErrorTrailerNamesIDsOnlyForNotFound(t *testing.T) {
	errText := "boom"
	var buf bytes.Buffer
	WriteErrorTrailer(&buf, &CallResult{
		Status: "error", Error: &errText,
		Extras: json.RawMessage(`{"resource_ids":["vm-1"]}`),
	})
	if strings.Contains(buf.String(), "not found:") {
		t.Errorf("status=error must not print the not-found line:\n%s", buf.String())
	}
}

// TestWriteParkedHintShowsTheNote — a parked change of rights in MEHO's own
// login realm, in a tenant with no platform admin, carries
// extras.approval_note; the human line shows it. Without a note the hint is
// unchanged.
func TestWriteParkedHintShowsTheNote(t *testing.T) {
	note := "A platform admin must approve this change. " +
		"It is in MEHO's own login realm, in `master` or in the target's admin realm, or MEHO could not make sure that it is not. " +
		"A platform admin who asked for it may approve it themselves. " +
		"MEHO found no platform admin in this tenant."
	var with, without bytes.Buffer
	WriteParkedHint(&with, json.RawMessage(`{"approval_request_id":"ar-1","approval_note":"`+note+`"}`))
	WriteParkedHint(&without, json.RawMessage(`{"approval_request_id":"ar-1"}`))
	if !strings.Contains(with.String(), note) {
		t.Errorf("note not shown; got %q", with.String())
	}
	if strings.Contains(without.String(), "platform admin") {
		t.Errorf("hint without a note changed; got %q", without.String())
	}
	if with.String() != strings.Replace(without.String(), ParkedHint+"\n", ParkedHint+"\n  "+note+"\n", 1) {
		t.Errorf("the note is not the only addition; got %q", with.String())
	}
}

// TestWriteParkedHintForACallTheRequesterRuns — a parked call whose approval
// runs nothing prints the --approval step, not ParkedHint and not
// `meho approvals result`.
func TestWriteParkedHintForACallTheRequesterRuns(t *testing.T) {
	var b bytes.Buffer
	WriteParkedHintForCall(&b, json.RawMessage(`{"approval_request_id":"ar-1","requester_runs_once":true}`),
		"secret-broker-1.x", "secret.handoff.export")
	got := b.String()
	if !strings.Contains(got, "meho operation call secret-broker-1.x secret.handoff.export --approval ar-1") {
		t.Errorf("hint must name the --approval step; got:\n%s", got)
	}
	if strings.Contains(got, ParkedHint) || strings.Contains(got, "approving it executes") ||
		strings.Contains(got, "meho approvals result") {
		t.Errorf("hint must not say that the approval runs it; got:\n%s", got)
	}
}

// TestPrintGenericShowsServerControlCharactersAsEscapes — the generic
// render shows ESC, C1 and bidi characters from the result as visible
// escapes. JSON keeps C1 and bidi characters as they are, and a result
// that is not JSON prints as it came, so both need the escape.
func TestPrintGenericShowsServerControlCharactersAsEscapes(t *testing.T) {
	c := New("vault-1.x")
	for name, result := range map[string]string{
		"json":     "{\"k\":\"v\u009b\u202e\"}",
		"not json": "{bad \x1b[2K\u009b\u202e",
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			c.PrintGeneric(&buf, "vault.kv.read", &CallResult{
				Status: "ok", Result: json.RawMessage(result),
			})
			out := buf.String()
			if strings.ContainsAny(out, "\x1b\u009b\u202e") {
				t.Errorf("output holds a raw ESC, C1 or bidi character:\n%q", out)
			}
			if !strings.Contains(out, `\x9b\u202e`) {
				t.Errorf("output has no visible escapes:\n%q", out)
			}
		})
	}
}

// TestPrintGenericShowsAStatusWithEscapesAsEscapes — a status from the
// server is server text too.
func TestPrintGenericShowsAStatusWithEscapesAsEscapes(t *testing.T) {
	var buf bytes.Buffer
	New("vault-1.x").PrintGeneric(&buf, "vault.kv.read", &CallResult{Status: "odd\x1b[2K"})
	if strings.Contains(buf.String(), "\x1b") || !strings.Contains(buf.String(), `odd\x1b[2K`) {
		t.Errorf("status line not escaped:\n%q", buf.String())
	}
}
