// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package targets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/evoila/meho/cli/internal/dispatch"
)

const (
	highRiskTargetID  = "11111111-1111-1111-1111-111111111111"
	highRiskRequestID = "33333333-3333-3333-3333-333333333333"
)

// highRiskBackplane is a fake backplane for the two commands. It records
// the body of the preview and of the call, and counts every request.
type highRiskBackplane struct {
	previewBody map[string]any
	callBody    map[string]any
	requests    []string
	// previewReply replaces the preview answer when set.
	previewReply map[string]any
	// targetStatus replaces the 200 of the target read when set.
	targetStatus int
}

func (f *highRiskBackplane) start(t *testing.T) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/targets/{name}", func(w http.ResponseWriter, r *http.Request) {
		f.requests = append(f.requests, "target")
		if f.targetStatus != 0 {
			writeHighRiskJSON(t, w, f.targetStatus, map[string]any{"detail": "Target not found"})
			return
		}
		writeHighRiskJSON(t, w, http.StatusOK, map[string]any{
			"id": highRiskTargetID, "tenant_id": "22222222-2222-2222-2222-222222222222",
			"name": r.PathValue("name"), "product": "linux", "host": "web.example",
			"auth_model": "shared_service_account", "aliases": []string{},
			"created_at": "2026-05-01T00:00:00Z", "updated_at": "2026-05-01T00:00:00Z",
		})
	})
	mux.HandleFunc("POST /api/v1/operations/preview", func(w http.ResponseWriter, r *http.Request) {
		f.requests = append(f.requests, "preview")
		_ = json.NewDecoder(r.Body).Decode(&f.previewBody)
		reply := f.previewReply
		if reply == nil {
			reply = map[string]any{"status": "ok", "preview_hash": "hash-1"}
		}
		writeHighRiskJSON(t, w, http.StatusOK, reply)
	})
	mux.HandleFunc("POST /api/v1/operations/call", func(w http.ResponseWriter, r *http.Request) {
		f.requests = append(f.requests, "call")
		_ = json.NewDecoder(r.Body).Decode(&f.callBody)
		writeHighRiskJSON(t, w, http.StatusOK, map[string]any{
			"status": "awaiting_approval", "op_id": f.callBody["op_id"],
			"extras": map[string]any{"approval_request_id": highRiskRequestID},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	seedXDGAndToken(t, srv.URL)
	return srv.URL
}

func writeHighRiskJSON(t *testing.T, w http.ResponseWriter, status int, body map[string]any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		t.Errorf("encode reply: %v", err)
	}
}

func runHighRiskCmd(t *testing.T, cmd *cobra.Command, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	cmd.SetContext(ctx)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// TestMarkHighRiskWaitsAndPrintsTheRequestID — the command reads the
// target, previews the call, sends it with the preview hash and the
// target's id, and prints the id of the approval request.
func TestMarkHighRiskWaitsAndPrintsTheRequestID(t *testing.T) {
	f := &highRiskBackplane{}
	url := f.start(t)

	out, err := runHighRiskCmd(t, newMarkHighRiskCmd(), "web", "--backplane", url)
	if err != nil {
		t.Fatalf("a waiting request should exit 0; got %v\n%s", err, out)
	}
	if got := strings.Join(f.requests, ","); got != "target,preview,call" {
		t.Fatalf("requests = %s, want target,preview,call", got)
	}
	for _, body := range []map[string]any{f.previewBody, f.callBody} {
		params, _ := body["params"].(map[string]any)
		if body["connector_id"] != "targets-registry-1.x" || body["op_id"] != "targets.mark_high_risk" ||
			params["target_id"] != highRiskTargetID || len(params) != 1 || body["target"] != nil {
			t.Errorf("preview and call must name the same op and the target id; got %v", body)
		}
	}
	if f.callBody["preview_hash"] != "hash-1" {
		t.Errorf("preview_hash not sent: %v", f.callBody["preview_hash"])
	}
	if !strings.Contains(out, "awaiting_approval") || !strings.Contains(out, highRiskRequestID) {
		t.Errorf("output should say that the request waits, with its id:\n%s", out)
	}
}

// TestUnmarkHighRiskSendsTheReason — the take-off sends the reason next to
// the target's id and prints the id of the approval request.
func TestUnmarkHighRiskSendsTheReason(t *testing.T) {
	f := &highRiskBackplane{}
	url := f.start(t)

	out, err := runHighRiskCmd(t, newUnmarkHighRiskCmd(),
		"web", "--reason", "  a plain test box ", "--backplane", url)
	if err != nil {
		t.Fatalf("a waiting request should exit 0; got %v\n%s", err, out)
	}
	params, _ := f.callBody["params"].(map[string]any)
	if f.callBody["op_id"] != "targets.unmark_high_risk" || params["target_id"] != highRiskTargetID ||
		params["reason"] != "a plain test box" || f.callBody["preview_hash"] != "hash-1" {
		t.Errorf("call body = %v", f.callBody)
	}
	if !strings.Contains(out, highRiskRequestID) {
		t.Errorf("output should name the approval request:\n%s", out)
	}
}

// TestUnmarkHighRiskJSONPrintsTheEnvelope — --json prints the answer of the
// call with the id of the approval request.
func TestUnmarkHighRiskJSONPrintsTheEnvelope(t *testing.T) {
	f := &highRiskBackplane{}
	url := f.start(t)

	out, err := runHighRiskCmd(t, newUnmarkHighRiskCmd(),
		"web", "--reason", "a plain test box", "--json", "--backplane", url)
	if err != nil {
		t.Fatalf("a waiting request should exit 0; got %v\n%s", err, out)
	}
	var envelope struct {
		Status string `json:"status"`
		Extras struct {
			ApprovalRequestID string `json:"approval_request_id"`
		} `json:"extras"`
	}
	if err := json.Unmarshal([]byte(out), &envelope); err != nil {
		t.Fatalf("output is not one JSON object: %v\n%s", err, out)
	}
	if envelope.Status != "awaiting_approval" || envelope.Extras.ApprovalRequestID != highRiskRequestID {
		t.Errorf("envelope = %+v", envelope)
	}
}

// TestUnmarkHighRiskNeedsAReason — without --reason nothing is sent.
func TestUnmarkHighRiskNeedsAReason(t *testing.T) {
	for _, reason := range [][]string{nil, {"--reason", "   "}} {
		f := &highRiskBackplane{}
		url := f.start(t)

		args := append([]string{"web", "--backplane", url}, reason...)
		out, err := runHighRiskCmd(t, newUnmarkHighRiskCmd(), args...)
		if err == nil || !strings.Contains(out, "--reason is required") {
			t.Errorf("a missing reason should be refused; got %v\n%s", err, out)
		}
		if len(f.requests) != 0 {
			t.Errorf("no request may be sent without a reason; got %v", f.requests)
		}
	}
}

// TestUnmarkHighRiskStopsWhenThePreviewIsRefused — a refusal of the preview
// (for example one of MEHO's own components) is shown, and no call is sent.
func TestUnmarkHighRiskStopsWhenThePreviewIsRefused(t *testing.T) {
	f := &highRiskBackplane{previewReply: map[string]any{
		"status": "error", "op_id": "targets.unmark_high_risk",
		"error": "this target is one of MEHO's own components",
	}}
	url := f.start(t)

	out, err := runHighRiskCmd(t, newUnmarkHighRiskCmd(),
		"vault", "--reason", "a plain test box", "--backplane", url)
	if !errors.Is(err, dispatch.ErrOpError) {
		t.Fatalf("a refused preview should exit 1; got %v\n%s", err, out)
	}
	if got := strings.Join(f.requests, ","); got != "target,preview" {
		t.Errorf("requests = %s, want target,preview (no call)", got)
	}
	if !strings.Contains(out, "MEHO's own components") || !strings.Contains(out, "was not sent") {
		t.Errorf("output should show why MEHO refused:\n%s", out)
	}
}

// TestMarkHighRiskStopsWhenTheTargetIsNotFound — an unknown target sends
// no preview and no call.
func TestMarkHighRiskStopsWhenTheTargetIsNotFound(t *testing.T) {
	f := &highRiskBackplane{targetStatus: http.StatusNotFound}
	url := f.start(t)

	out, err := runHighRiskCmd(t, newMarkHighRiskCmd(), "nope", "--backplane", url)
	if err == nil {
		t.Fatalf("an unknown target should fail; output:\n%s", out)
	}
	if got := strings.Join(f.requests, ","); got != "target" {
		t.Errorf("requests = %s, want only the target read", got)
	}
}

// TestHighRiskCommandsAreRegistered — both commands are under `meho targets`.
func TestHighRiskCommandsAreRegistered(t *testing.T) {
	root := NewRootCmd()
	for _, name := range []string{"mark-high-risk", "unmark-high-risk"} {
		if found, _, err := root.Find([]string{name}); err != nil || found.Name() != name {
			t.Errorf("`meho targets %s` is not registered: %v", name, err)
		}
	}
}
