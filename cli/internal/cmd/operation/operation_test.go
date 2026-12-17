// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package operation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evoila/meho/cli/internal/auth"
	"github.com/evoila/meho/cli/internal/backplane"
	"github.com/evoila/meho/cli/internal/output"
)

// TestTruncateAsciiNoTrim — string within budget passes through.
func TestTruncateAsciiNoTrim(t *testing.T) {
	if got := truncate("hello", 10); got != "hello" {
		t.Fatalf("truncate within budget: got %q; want %q", got, "hello")
	}
}

// TestTruncateAsciiTrimAppendsEllipsis — over-budget ASCII keeps
// the first maxLen-1 chars and appends U+2026.
func TestTruncateAsciiTrimAppendsEllipsis(t *testing.T) {
	if got := truncate("hello world", 5); got != "hell…" {
		t.Fatalf("truncate over-budget ascii: got %q; want %q", got, "hell…")
	}
}

// TestTruncateMultiByteRuneSafe — multi-byte UTF-8 must not produce
// invalid byte cuts. The rune-aware shape is the load-bearing one;
// a byte-slice cut on "café" at byte 3 would split the é codepoint.
func TestTruncateMultiByteRuneSafe(t *testing.T) {
	if got := truncate("café world", 5); got != "café…" {
		t.Fatalf("truncate multi-byte: got %q; want %q", got, "café…")
	}
}

// TestTruncateZeroBudget — degenerate maxLen=0 returns empty rather
// than panicking on a negative slice index.
func TestTruncateZeroBudget(t *testing.T) {
	if got := truncate("anything", 0); got != "" {
		t.Fatalf("truncate maxLen=0: got %q; want %q", got, "")
	}
}

// TestStrDerefNilEmptyOtherwiseValue — covers the Optional[str]
// shape coming back from the backend Pydantic models.
func TestStrDerefNilEmptyOtherwiseValue(t *testing.T) {
	if got := strDeref(nil); got != "" {
		t.Fatalf("strDeref(nil): got %q; want %q", got, "")
	}
	v := "hello"
	if got := strDeref(&v); got != "hello" {
		t.Fatalf("strDeref(&v): got %q; want %q", got, "hello")
	}
}

// TestPrintGroupsTableHumanFormat — happy-path render with 2 groups.
func TestPrintGroupsTableHumanFormat(t *testing.T) {
	r := &GroupsResponse{
		ConnectorID: "vault-1.x",
		Groups: []GroupSummary{
			{GroupKey: "kv", Name: "Key-Value", WhenToUse: "Read or write secrets", OperationCount: 2},
			{GroupKey: "sys", Name: "System", WhenToUse: "Vault health + metrics", OperationCount: 1},
		},
	}
	var buf bytes.Buffer
	printGroupsTable(&buf, r)
	out := buf.String()
	for _, want := range []string{"vault-1.x", "2 enabled group(s)", "kv", "Key-Value", "Read or write secrets", "sys"} {
		if !strings.Contains(out, want) {
			t.Errorf("printGroupsTable missing %q in output:\n%s", want, out)
		}
	}
}

// TestPrintGroupsTableEmpty — zero-group connector renders the
// no-groups line (no header, no rows).
func TestPrintGroupsTableEmpty(t *testing.T) {
	r := &GroupsResponse{ConnectorID: "vmware-rest-9.0", Groups: nil}
	var buf bytes.Buffer
	printGroupsTable(&buf, r)
	out := buf.String()
	if !strings.Contains(out, "0 enabled groups") {
		t.Errorf("empty groups response should announce 0 enabled groups; got:\n%s", out)
	}
	if strings.Contains(out, "group_key") {
		t.Errorf("empty groups response should not render the header row; got:\n%s", out)
	}
}

// TestPrintSearchTableHumanFormat — happy-path render with 2 hits.
func TestPrintSearchTableHumanFormat(t *testing.T) {
	summary := "Read a Vault KV secret"
	r := &SearchResponse{
		Hits: []SearchHit{
			{OpID: "vault.kv.read", Summary: &summary, SafetyLevel: "safe", FusedScore: 0.987},
			{OpID: "vault.kv.list", Summary: nil, SafetyLevel: "safe", FusedScore: 0.413},
		},
		QueryDurationMs: 42.7,
	}
	var buf bytes.Buffer
	printSearchTable(&buf, "vault-1.x", "kv read", r, false)
	out := buf.String()
	for _, want := range []string{"vault.kv.read", "vault.kv.list", "Read a Vault KV secret", "2 hit(s)", "safety"} {
		if !strings.Contains(out, want) {
			t.Errorf("printSearchTable missing %q in output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "0.987") || strings.Contains(out, "score") {
		t.Errorf("printSearchTable without --scores should not show scores:\n%s", out)
	}
	buf.Reset()
	printSearchTable(&buf, "vault-1.x", "kv read", r, true)
	if out := buf.String(); !strings.Contains(out, "0.987") {
		t.Errorf("printSearchTable with --scores should show the score:\n%s", out)
	}
}

// TestPrintSearchTableEmpty — zero hits renders the header line
// without the table body.
func TestPrintSearchTableEmpty(t *testing.T) {
	r := &SearchResponse{Hits: nil, QueryDurationMs: 12.0}
	var buf bytes.Buffer
	printSearchTable(&buf, "vault-1.x", "nonexistent", r, false)
	out := buf.String()
	if !strings.Contains(out, "0 hit(s)") {
		t.Errorf("empty search should announce 0 hits; got:\n%s", out)
	}
	if strings.Contains(out, "op_id") {
		t.Errorf("empty search should skip the table header; got:\n%s", out)
	}
}

// TestPrintCallResultOkRendersResult — status=ok with a result body
// pretty-prints the result JSON. The exit-non-zero branch is
// covered separately at the runCall level (smoke).
func TestPrintCallResultOkRendersResult(t *testing.T) {
	r := &CallResult{
		Status:     "ok",
		OpID:       "vault.kv.read",
		Result:     json.RawMessage(`{"value":"secret"}`),
		DurationMs: 23.4,
	}
	var buf bytes.Buffer
	PrintCallResult(&buf, "vault-1.x", "vault.kv.read", r)
	out := buf.String()
	for _, want := range []string{"status=ok", "vault.kv.read", `"value"`, `"secret"`} {
		if !strings.Contains(out, want) {
			t.Errorf("PrintCallResult ok missing %q in output:\n%s", want, out)
		}
	}
}

// TestPrintCallResultErrorRendersErrorString — status=error with a
// non-nil Error pointer surfaces the error string and (when present)
// the extras envelope.
func TestPrintCallResultErrorRendersErrorString(t *testing.T) {
	errMsg := "unknown_op: vault.bogus"
	r := &CallResult{
		Status:     "error",
		OpID:       "vault.bogus",
		Error:      &errMsg,
		Extras:     json.RawMessage(`{"known_op_count":7}`),
		DurationMs: 5.0,
	}
	var buf bytes.Buffer
	PrintCallResult(&buf, "vault-1.x", "vault.bogus", r)
	out := buf.String()
	for _, want := range []string{"status=error", "unknown_op: vault.bogus", "extras:", "known_op_count"} {
		if !strings.Contains(out, want) {
			t.Errorf("PrintCallResult error missing %q in output:\n%s", want, out)
		}
	}
}

// TestPrintCallResultOkNullResult — status=ok with a null result
// renders the header line and stops (no JSON dump). Typed ops
// returning None on the Python side land here.
func TestPrintCallResultOkNullResult(t *testing.T) {
	r := &CallResult{
		Status:     "ok",
		OpID:       "k8s.about",
		Result:     json.RawMessage(`null`),
		DurationMs: 12.0,
	}
	var buf bytes.Buffer
	PrintCallResult(&buf, "k8s-1.x", "k8s.about", r)
	out := buf.String()
	if !strings.Contains(out, "status=ok") {
		t.Errorf("null-result ok render missing status header; got:\n%s", out)
	}
	// Heuristic: the body should be only the header line, no extra
	// JSON dump.
	if strings.Count(out, "\n") > 1 {
		t.Errorf("null-result ok should produce one line; got:\n%s", out)
	}
}

// TestPrintPreviewResultOkRendersHash — a status=ok preview renders the
// resolved-request projection and prints the preview_hash prominently
// with the ready-to-paste `call --preview-hash` hint (the whole point of
// the verb, #3197).
func TestPrintPreviewResultOkRendersHash(t *testing.T) {
	r := &PreviewResult{
		Status:       "ok",
		OpID:         "vmware.composite.vm.destroy",
		ConnectorID:  "vmware-rest-9.0",
		SourceKind:   "composite",
		Method:       "COMPOSITE",
		ResolvedPath: "vmware.composite.vm.destroy",
		RedactedBody: json.RawMessage(`{"vm":"vm-1812"}`),
		PreviewHash:  "abc123def456",
	}
	var buf bytes.Buffer
	printPreviewResult(&buf, "vmware-rest-9.0", "vmware.composite.vm.destroy", r)
	out := buf.String()
	for _, want := range []string{
		"status=ok", "source_kind=composite", "COMPOSITE", "body (redacted)",
		`"vm"`, "preview_hash: abc123def456", "--preview-hash abc123def456",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printPreviewResult ok missing %q in output:\n%s", want, out)
		}
	}
}

// TestPrintPreviewResultOkRendersPolicyLine — a preview that carries the
// risk level and the policy verdict tells the operator, in one plain line
// before the real call, whether it waits for approval (#3973 / #4923).
func TestPrintPreviewResultOkRendersPolicyLine(t *testing.T) {
	needsApproval := true
	reason := "the operation is set to always wait for approval"
	r := &PreviewResult{
		Status:           "ok",
		OpID:             "POST:/vswitch/{vswitch-id}/server",
		ConnectorID:      "hetzner-rest-2026.04",
		SourceKind:       "ingested",
		Method:           "POST",
		ResolvedPath:     "/vswitch/4321/server",
		RedactedBody:     json.RawMessage(`{"server":[321]}`),
		PreviewHash:      "abc123def456",
		SafetyLevel:      "dangerous",
		RequiresApproval: &needsApproval,
		PolicyVerdict:    "needs-approval",
		PolicyReason:     &reason,
	}
	var buf bytes.Buffer
	printPreviewResult(&buf, "hetzner-rest-2026.04", "POST:/vswitch/{vswitch-id}/server", r)
	out := buf.String()
	for _, want := range []string{
		"/vswitch/4321/server",
		"Risk level: dangerous. This call waits for approval.",
		`"server"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printPreviewResult missing %q in output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "second person") {
		t.Errorf("the preview must not promise a second person; got:\n%s", out)
	}

	noApproval := false
	r.RequiresApproval = &noApproval
	r.SafetyLevel = "caution"
	r.PolicyVerdict = "auto-execute"
	r.PolicyReason = nil
	buf.Reset()
	printPreviewResult(&buf, "hetzner-rest-2026.04", "POST:/vswitch/{vswitch-id}/server", r)
	if !strings.Contains(buf.String(), "Risk level: caution. This call runs at once.") {
		t.Errorf("auto-execute must print the runs-at-once line; got:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), "waits for approval") {
		t.Errorf("auto-execute must not say the call waits for approval; got:\n%s", buf.String())
	}
}

// TestPrintPreviewResultShowsTheLevelInForce: a multi-step operation that is
// registered at caution and has a write step counts as dangerous for the
// call. The preview answer names that level in policy_reason, and the
// approval card shows it. So the printed line shows it too, with the
// registered level next to it.
func TestPrintPreviewResultShowsTheLevelInForce(t *testing.T) {
	needsApproval := false
	reason := "a person approves this call (level in force: dangerous; code_level, " +
		"highest_step:pack.disk.add, declared_write_step; rule model:waits_for_person)"
	r := &PreviewResult{
		Status:           "unavailable",
		OpID:             "pack.composite.disk_add",
		ConnectorID:      "pack-1.x",
		SourceKind:       "composite",
		SafetyLevel:      "caution",
		RequiresApproval: &needsApproval,
		PolicyVerdict:    "needs-approval",
		PolicyReason:     &reason,
	}
	var buf bytes.Buffer
	printPreviewResult(&buf, "pack-1.x", "pack.composite.disk_add", r)
	out := buf.String()
	want := "Risk level: dangerous (registered at caution). This call waits for approval."
	if !strings.Contains(out, want) {
		t.Errorf("printPreviewResult missing %q in output:\n%s", want, out)
	}
	if strings.Contains(out, "Risk level: caution.") {
		t.Errorf("the preview must not print the registered level as the risk level; got:\n%s", out)
	}
}

// TestPolicyLine — the plain line for each verdict, the deny reason, the
// fallback to requires_approval on an older backplane, and nothing when
// the op did not resolve (#4923). No line names who approves: an admin
// may approve the own call, an operator may not, and the preview does
// not know which caller will approve.
func TestPolicyLine(t *testing.T) {
	reason := "agent has no grant for this op"
	raised := "a person approves this call (level in force: dangerous; code_level, " +
		"highest_step:pack.disk.add, declared_write_step; rule model:waits_for_person)"
	same := "a person approves this call (level in force: dangerous; code_level; " +
		"rule model:waits_for_person)"
	notALevel := "a person approves this call (level in force: \x1b[2Kunknown; code_level; rule x)"
	yes := true
	cases := []struct {
		name string
		r    PreviewResult
		want string
	}{
		{"auto", PreviewResult{SafetyLevel: "caution", PolicyVerdict: "auto-execute"},
			"Risk level: caution. This call runs at once."},
		{"approval", PreviewResult{SafetyLevel: "dangerous", PolicyVerdict: "needs-approval"},
			"Risk level: dangerous. This call waits for approval."},
		{"approval destructive", PreviewResult{SafetyLevel: "destructive", PolicyVerdict: "needs-approval"},
			"Risk level: destructive. This call waits for approval."},
		{"approval caution", PreviewResult{SafetyLevel: "caution", PolicyVerdict: "needs-approval"},
			"Risk level: caution. This call waits for approval."},
		{"approval safe", PreviewResult{SafetyLevel: "safe", PolicyVerdict: "needs-approval"},
			"Risk level: safe. This call waits for approval."},
		{"deny with reason", PreviewResult{SafetyLevel: "dangerous", PolicyVerdict: "deny", PolicyReason: &reason},
			"Risk level: dangerous. This call is refused: agent has no grant for this op"},
		{"deny without reason", PreviewResult{SafetyLevel: "safe", PolicyVerdict: "deny"},
			"Risk level: safe. This call is refused."},
		{"older backplane", PreviewResult{SafetyLevel: "dangerous", RequiresApproval: &yes},
			"Risk level: dangerous. This call waits for approval."},
		{"older backplane caution", PreviewResult{SafetyLevel: "caution", RequiresApproval: &yes},
			"Risk level: caution. This call waits for approval."},
		{"older backplane no approval", PreviewResult{SafetyLevel: "safe"}, "Risk level: safe."},
		// The reason is the one the backplane gives for a multi-step operation
		// registered at caution with a write step
		// (backend/tests/test_write_step_card_level.py).
		{"level in force above the registered level",
			PreviewResult{SafetyLevel: "caution", PolicyVerdict: "needs-approval", PolicyReason: &raised},
			"Risk level: dangerous (registered at caution). This call waits for approval."},
		{"level in force is the registered level",
			PreviewResult{SafetyLevel: "dangerous", PolicyVerdict: "needs-approval", PolicyReason: &same},
			"Risk level: dangerous. This call waits for approval."},
		{"refused call with a level in force",
			PreviewResult{SafetyLevel: "caution", PolicyVerdict: "deny", PolicyReason: &raised},
			"Risk level: dangerous (registered at caution). This call is refused: " + raised},
		{"a level word that is not a level", PreviewResult{SafetyLevel: "caution", PolicyVerdict: "needs-approval", PolicyReason: &notALevel},
			"Risk level: caution. This call waits for approval."},
		// A backplane that sends the level in force in safety_level and the
		// row's own level in registered_level (#8077): one case per answer.
		{"level in force, runs at once",
			PreviewResult{SafetyLevel: "dangerous", RegisteredLevel: "caution", PolicyVerdict: "auto-execute"},
			"Risk level: dangerous (registered at caution). This call runs at once."},
		{"level in force, waits",
			PreviewResult{SafetyLevel: "dangerous", RegisteredLevel: "caution", PolicyVerdict: "needs-approval", PolicyReason: &raised},
			"Risk level: dangerous (registered at caution). This call waits for approval."},
		{"level in force, refused",
			PreviewResult{SafetyLevel: "dangerous", RegisteredLevel: "caution", PolicyVerdict: "deny", PolicyReason: &reason},
			"Risk level: dangerous (registered at caution). This call is refused: agent has no grant for this op"},
		{"level in force is the registered level, no reason",
			PreviewResult{SafetyLevel: "safe", RegisteredLevel: "safe", PolicyVerdict: "auto-execute"},
			"Risk level: safe. This call runs at once."},
		// The new fields win over a level named in the reason text.
		{"registered level sent, reason names another level",
			PreviewResult{SafetyLevel: "caution", RegisteredLevel: "caution", PolicyVerdict: "deny", PolicyReason: &raised},
			"Risk level: caution. This call is refused: " + raised},
		{"op did not resolve", PreviewResult{Status: "error"}, ""},
	}
	for _, tc := range cases {
		if got := policyLine(&tc.r); got != tc.want {
			t.Errorf("%s: policyLine = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestPrintPreviewResultUnavailableRendersPolicyLine — an unavailable
// preview (a typed op with no request to preview) still says the risk
// level and whether the call waits for approval (#4923).
func TestPrintPreviewResultUnavailableRendersPolicyLine(t *testing.T) {
	errMsg := "preview_unavailable: op 'k8s.about' is source_kind='typed'"
	no := false
	r := &PreviewResult{
		Status:           "unavailable",
		OpID:             "k8s.about",
		ConnectorID:      "k8s-1.x",
		SourceKind:       "typed",
		Error:            &errMsg,
		SafetyLevel:      "safe",
		RequiresApproval: &no,
		PolicyVerdict:    "auto-execute",
	}
	var buf bytes.Buffer
	printPreviewResult(&buf, "k8s-1.x", "k8s.about", r)
	out := buf.String()
	for _, want := range []string{"status=unavailable", "Risk level: safe. This call runs at once.", "preview_unavailable"} {
		if !strings.Contains(out, want) {
			t.Errorf("printPreviewResult unavailable missing %q in output:\n%s", want, out)
		}
	}
}

// previewEnvelopeWithPlan is a composite preview envelope as the backplane
// sends it when the plan is built without the target (#4028).
const previewEnvelopeWithPlan = `{
  "status": "ok",
  "op_id": "vault.kv.delete",
  "connector_id": "vault-1.x",
  "source_kind": "typed",
  "method": "COMPOSITE",
  "resolved_path": "vault.kv.delete",
  "query": null,
  "redacted_body": {"path": "app/db"},
  "preview_hash": "abc123",
  "proposed_effect": {"op_class": "write", "preview": {"resource": "kv_secret", "path": "app/db"}},
  "plan_shown": true
}`

// TestPrintPreviewResultRendersProposedEffect — the summary prints the
// plan when the backplane sends one (#4028).
func TestPrintPreviewResultRendersProposedEffect(t *testing.T) {
	var r PreviewResult
	if err := json.Unmarshal([]byte(previewEnvelopeWithPlan), &r); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var buf bytes.Buffer
	printPreviewResult(&buf, "vault-1.x", "vault.kv.delete", &r)
	out := buf.String()
	for _, want := range []string{"plan (proposed_effect):", `"kv_secret"`, "preview_hash: abc123"} {
		if !strings.Contains(out, want) {
			t.Errorf("printPreviewResult missing %q in output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "not shown") {
		t.Errorf("a preview with a plan must not say the plan is not shown; got:\n%s", out)
	}
}

// TestPreviewResultJSONKeepsPlanFields — `--json` prints the decoded
// PreviewResult, so the plan fields must survive the decode/encode round
// trip (#4028).
func TestPreviewResultJSONKeepsPlanFields(t *testing.T) {
	var r PreviewResult
	if err := json.Unmarshal([]byte(previewEnvelopeWithPlan), &r); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var buf bytes.Buffer
	if err := output.PrintJSON(&buf, &r); err != nil {
		t.Fatalf("PrintJSON: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("re-decode: %v", err)
	}
	effect, ok := got["proposed_effect"].(map[string]any)
	if !ok || effect["op_class"] != "write" {
		t.Errorf("--json dropped proposed_effect; got:\n%s", buf.String())
	}
	if got["plan_shown"] != true {
		t.Errorf("--json dropped plan_shown; got:\n%s", buf.String())
	}

	// An ingested preview has no plan slot: nothing extra is emitted.
	var ingested PreviewResult
	if err := json.Unmarshal([]byte(`{"status":"ok","method":"GET","preview_hash":"h"}`), &ingested); err != nil {
		t.Fatalf("decode ingested: %v", err)
	}
	buf.Reset()
	if err := output.PrintJSON(&buf, &ingested); err != nil {
		t.Fatalf("PrintJSON ingested: %v", err)
	}
	for _, key := range []string{"proposed_effect", "plan_shown", "plan_note"} {
		if strings.Contains(buf.String(), key) {
			t.Errorf("ingested preview must not emit %q; got:\n%s", key, buf.String())
		}
	}
}

// TestPrintPreviewResultSaysPlanNotShown — when the plan needs the target,
// the summary says the plan is not shown and prints the note (#4028).
func TestPrintPreviewResultSaysPlanNotShown(t *testing.T) {
	shown := false
	r := &PreviewResult{
		Status:       "ok",
		SourceKind:   "composite",
		Method:       "COMPOSITE",
		ResolvedPath: "vmware.composite.cluster.drs_rule.delete",
		RedactedBody: json.RawMessage(`{"cluster":"domain-c8","rule_name":"r1"}`),
		PreviewHash:  "def456",
		PlanShown:    &shown,
		PlanNote:     "The plan is shown on the approval request.",
	}
	var buf bytes.Buffer
	printPreviewResult(&buf, "vmware-rest-9.0", "vmware.composite.cluster.drs_rule.delete", r)
	out := buf.String()
	for _, want := range []string{
		"plan: not shown in this preview",
		"The plan is shown on the approval request.",
		"preview_hash: def456",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printPreviewResult missing %q in output:\n%s", want, out)
		}
	}
}

// TestPrintPreviewResultShowsAPartPlanAndItsNote — a dry run that checked
// one document and not the other gives a plan and plan_shown=false: the
// summary prints the plan and the note next to it.
func TestPrintPreviewResultShowsAPartPlanAndItsNote(t *testing.T) {
	shown := false
	effect := `{"preview":{"dry_run":true,"documents":[` +
		`{"document":1,"kind":"ConfigMap","change":"create"},` +
		`{"document":2,"kind":"Widget","change":"not_checked","reason":"no kind Widget"}],` +
		`"not_checked":[2]}}`
	r := &PreviewResult{
		Status:         "ok",
		SourceKind:     "typed",
		Method:         "COMPOSITE",
		ResolvedPath:   "k8s.apply",
		PreviewHash:    "abc789",
		ProposedEffect: json.RawMessage(effect),
		PlanShown:      &shown,
		PlanNote:       "The dry run could not check every part of this call.",
	}
	var buf bytes.Buffer
	printPreviewResult(&buf, "k8s-1.x", "k8s.apply", r)
	out := buf.String()
	for _, want := range []string{
		"plan (proposed_effect):",
		`"change": "create"`,
		`"change": "not_checked"`,
		"plan: not complete in this preview",
		"The dry run could not check every part of this call.",
		"preview_hash: abc789",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printPreviewResult missing %q in output:\n%s", want, out)
		}
	}
}

// TestPrintPreviewResultWholePlanHasNoNote — a whole plan prints no note.
func TestPrintPreviewResultWholePlanHasNoNote(t *testing.T) {
	shown := true
	r := &PreviewResult{
		Status:         "ok",
		Method:         "COMPOSITE",
		ResolvedPath:   "k8s.apply",
		PreviewHash:    "abc790",
		ProposedEffect: json.RawMessage(`{"preview":{"dry_run":true}}`),
		PlanShown:      &shown,
	}
	var buf bytes.Buffer
	printPreviewResult(&buf, "k8s-1.x", "k8s.apply", r)
	if strings.Contains(buf.String(), "plan: not") {
		t.Errorf("a whole plan printed a note:\n%s", buf.String())
	}
}

// TestPrintPreviewResultErrorRendersExtras — a status=error preview
// surfaces the error string and the extras envelope, and never prints a
// preview_hash line.
func TestPrintPreviewResultErrorRendersExtras(t *testing.T) {
	errMsg := "unknown_op: vmware.bogus"
	r := &PreviewResult{
		Status:      "error",
		OpID:        "vmware.bogus",
		ConnectorID: "vmware-rest-9.0",
		Error:       &errMsg,
		Extras:      json.RawMessage(`{"error_code":"unknown_op"}`),
	}
	var buf bytes.Buffer
	printPreviewResult(&buf, "vmware-rest-9.0", "vmware.bogus", r)
	out := buf.String()
	for _, want := range []string{"status=error", "unknown_op: vmware.bogus", "extras:", "error_code"} {
		if !strings.Contains(out, want) {
			t.Errorf("printPreviewResult error missing %q in output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "preview_hash:") {
		t.Errorf("a non-ok preview must not print a preview_hash line; got:\n%s", out)
	}
}

// TestPrintPreviewResultUnavailable — a status=unavailable preview (a
// typed/composite op with no literal HTTP request to preview) surfaces
// the reason and prints no hash.
func TestPrintPreviewResultUnavailable(t *testing.T) {
	errMsg := "preview_unavailable: op 'k8s.about' is source_kind='typed'"
	r := &PreviewResult{
		Status:      "unavailable",
		OpID:        "k8s.about",
		ConnectorID: "k8s-1.x",
		SourceKind:  "typed",
		Error:       &errMsg,
		Extras:      json.RawMessage(`{"error_code":"preview_unavailable"}`),
	}
	var buf bytes.Buffer
	printPreviewResult(&buf, "k8s-1.x", "k8s.about", r)
	out := buf.String()
	for _, want := range []string{"status=unavailable", "preview_unavailable", "error_code"} {
		if !strings.Contains(out, want) {
			t.Errorf("printPreviewResult unavailable missing %q in output:\n%s", want, out)
		}
	}
	if strings.Contains(out, "preview_hash:") {
		t.Errorf("an unavailable preview must not print a preview_hash line; got:\n%s", out)
	}
}

// TestLoadParamsFlagEmpty — empty flag value returns (nil, nil) so
// runCall can omit the params key from the body.
func TestLoadParamsFlagEmpty(t *testing.T) {
	got, err := loadParamsFlag("")
	if err != nil {
		t.Fatalf("loadParamsFlag(\"\"): %v", err)
	}
	if got != nil {
		t.Fatalf("loadParamsFlag(\"\") should be nil; got %v", got)
	}
}

// TestLoadParamsFlagInlineJSON — happy-path inline JSON object.
func TestLoadParamsFlagInlineJSON(t *testing.T) {
	got, err := loadParamsFlag(`{"path":"secret/foo","key":"v"}`)
	if err != nil {
		t.Fatalf("loadParamsFlag: %v", err)
	}
	if got["path"] != "secret/foo" || got["key"] != "v" {
		t.Fatalf("inline JSON params not parsed; got %v", got)
	}
}

// TestLoadParamsFlagFileReference — `@<file>` form reads + parses.
func TestLoadParamsFlagFileReference(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "params.json")
	if err := os.WriteFile(path, []byte(`{"namespace":"default"}`), 0o644); err != nil {
		t.Fatalf("setup write: %v", err)
	}
	got, err := loadParamsFlag("@" + path)
	if err != nil {
		t.Fatalf("loadParamsFlag @file: %v", err)
	}
	if got["namespace"] != "default" {
		t.Fatalf("file params not parsed; got %v", got)
	}
}

// TestLoadParamsFlagInvalidJSONReportsError — malformed JSON surfaces
// a `parse params JSON` error string the runner can pass to
// output.Unexpected.
func TestLoadParamsFlagInvalidJSONReportsError(t *testing.T) {
	_, err := loadParamsFlag(`{not json`)
	if err == nil {
		t.Fatalf("expected parse error; got nil")
	}
	if !strings.Contains(err.Error(), "parse params JSON") {
		t.Fatalf("error should name parse failure; got %v", err)
	}
}

// TestLoadParamsFlagMissingFileReportsError — `@` prefix on a
// nonexistent path reports a read failure with the path in the
// message (operator-friendly).
func TestLoadParamsFlagMissingFileReportsError(t *testing.T) {
	_, err := loadParamsFlag("@/nonexistent/path/params.json")
	if err == nil {
		t.Fatalf("expected read error; got nil")
	}
	if !strings.Contains(err.Error(), "read params file") {
		t.Fatalf("error should name read failure; got %v", err)
	}
}

// TestNormaliseURLStripsTrailingSlash — same contract as the
// retrieval sibling; trailing-slash trimming is the v0.2 convention.
func TestNormaliseURLStripsTrailingSlash(t *testing.T) {
	got, err := backplane.NormaliseURL("https://meho.test/")
	if err != nil {
		t.Fatalf("normaliseURL: %v", err)
	}
	if got != "https://meho.test" {
		t.Fatalf("expected trailing slash stripped; got %q", got)
	}
}

// TestNormaliseURLRejectsEmpty — empty input returns the "empty"
// error string callers depend on.
func TestNormaliseURLRejectsEmpty(t *testing.T) {
	_, err := backplane.NormaliseURL("   ")
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected 'empty' error; got %v", err)
	}
}

// TestClassifyBackplaneErrorRoutesByCause — ErrConfigNotFound (or
// any error wrapping it) maps to AuthExpired; everything else maps
// to Unexpected. Same routing ladder as the retrieval sibling.
func TestClassifyBackplaneErrorRoutesByCause(t *testing.T) {
	wrappedNotFound := &backplane.NotConfiguredError{Inner: auth.ErrConfigNotFound}
	se := backplane.ClassifyError(wrappedNotFound)
	if se == nil || se.Code != "auth_expired" {
		t.Fatalf("ErrConfigNotFound wrapper should classify as auth_expired; got %+v", se)
	}
	parseFailure := errors.New("invalid backplane URL")
	se = backplane.ClassifyError(parseFailure)
	if se == nil || se.Code != "unexpected_response" {
		t.Fatalf("parse failure should classify as unexpected; got %+v", se)
	}
}

// TestErrOpErrorIsSentinel — verifies the sentinel exists + is
// distinct, so callers (and main) can switch on it.
func TestErrOpErrorIsSentinel(t *testing.T) {
	if errOpError == nil {
		t.Fatalf("errOpError should be a non-nil sentinel")
	}
	if errors.Is(errOpError, errors.New("other")) {
		t.Fatalf("errOpError should not match arbitrary errors")
	}
}

// TestPrettyJSONRoundTrip — ensures pretty-printer indents +
// preserves keys for a representative result envelope.
func TestPrettyJSONRoundTrip(t *testing.T) {
	raw := json.RawMessage(`{"a":1,"b":[2,3]}`)
	got, err := prettyJSON(raw)
	if err != nil {
		t.Fatalf("prettyJSON: %v", err)
	}
	if !strings.Contains(got, "\n") {
		t.Errorf("prettyJSON should include newlines; got %q", got)
	}
	if !strings.Contains(got, `"a"`) || !strings.Contains(got, `"b"`) {
		t.Errorf("prettyJSON should preserve keys; got %q", got)
	}
}

// TestPrettyJSONKeepsLargeIntegers — an integer above 2^53 keeps every
// digit in the human render of `operation call` and `run-status`.
func TestPrettyJSONKeepsLargeIntegers(t *testing.T) {
	got, err := prettyJSON(json.RawMessage(`{"id":9007199254740993}`))
	if err != nil {
		t.Fatalf("prettyJSON: %v", err)
	}
	if !strings.Contains(got, "9007199254740993") {
		t.Errorf("prettyJSON changed the number; got %q", got)
	}
}

// TestPrettyJSONRejectsInvalid — invalid JSON returns the unmarshal
// error so the caller can fall back to raw-bytes rendering.
func TestPrettyJSONRejectsInvalid(t *testing.T) {
	if _, err := prettyJSON(json.RawMessage(`{not json`)); err == nil {
		t.Fatalf("expected unmarshal error; got nil")
	}
}

// TestPrintResultQueryResultWindow — happy-path render shows the window
// header (position + counts) and pretty-prints the rows.
func TestPrintResultQueryResultWindow(t *testing.T) {
	r := &ResultQueryResult{
		HandleID:     "11111111-1111-1111-1111-111111111111",
		Rows:         []json.RawMessage{json.RawMessage(`{"i":5,"name":"row-5"}`)},
		Offset:       5,
		Limit:        50,
		ReturnedRows: 1,
		TotalRows:    60,
		StoredRows:   60,
	}
	var buf bytes.Buffer
	printResultQueryResult(&buf, r)
	out := buf.String()
	for _, want := range []string{"rows 5..6 of 60", "stored 60", "returned 1", `"name"`, "row-5"} {
		if !strings.Contains(out, want) {
			t.Errorf("printResultQueryResult missing %q in output:\n%s", want, out)
		}
	}
}

// TestPrintResultQueryResultEmptyWindow — an offset past the end returns
// zero rows; the render announces the end-of-set rather than an error.
func TestPrintResultQueryResultEmptyWindow(t *testing.T) {
	r := &ResultQueryResult{
		HandleID:     "h",
		Rows:         nil,
		Offset:       100,
		Limit:        50,
		ReturnedRows: 0,
		TotalRows:    60,
		StoredRows:   60,
	}
	var buf bytes.Buffer
	printResultQueryResult(&buf, r)
	out := buf.String()
	if !strings.Contains(out, "empty window") {
		t.Errorf("empty window should announce end-of-set; got:\n%s", out)
	}
}

// TestPrintResultQueryResultTruncated — a spill capped below total surfaces
// the truncation note so the operator knows the tail is unreachable.
func TestPrintResultQueryResultTruncated(t *testing.T) {
	r := &ResultQueryResult{
		HandleID:     "h",
		Rows:         []json.RawMessage{json.RawMessage(`{"i":0}`)},
		Offset:       0,
		Limit:        50,
		ReturnedRows: 1,
		TotalRows:    100,
		StoredRows:   40,
		Truncated:    true,
	}
	var buf bytes.Buffer
	printResultQueryResult(&buf, r)
	out := buf.String()
	if !strings.Contains(out, "capped at 40 of 100") {
		t.Errorf("truncated render should flag the spill cap; got:\n%s", out)
	}
}

// TestSearchNeedsQueryOrOpID — with neither a query nor --op-id the
// verb fails before it contacts the backplane (#3668).
func TestSearchNeedsQueryOrOpID(t *testing.T) {
	cmd := newSearchCmd()
	var stderr bytes.Buffer
	cmd.SetErr(&stderr)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"vault-1.x"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error when neither a query nor --op-id is given")
	}
	if !strings.Contains(stderr.String(), "--op-id") {
		t.Errorf("error should name --op-id; got %q", stderr.String())
	}
}

// TestPrintCallResultOkRemovedAnswerShowsNote — an ok answer that MEHO
// replaced after its keep time prints the stored sentence.
func TestPrintCallResultOkRemovedAnswerShowsNote(t *testing.T) {
	note := "MEHO removed the stored answer of this operation after its keep time."
	r := &CallResult{
		Status:     "ok",
		OpID:       "vault.kv.read",
		Result:     json.RawMessage(`null`),
		Extras:     json.RawMessage(`{"result_removed_at":"2026-01-01T00:00:00+00:00","result_removed_note":"` + note + `"}`),
		DurationMs: 3.0,
	}
	var buf bytes.Buffer
	PrintCallResult(&buf, "vault-1.x", "vault.kv.read", r)
	if !strings.Contains(buf.String(), note) {
		t.Errorf("removed answer render missing the note; got:\n%s", buf.String())
	}
}

// TestRemovedNoteEscapesControlCharacters — the note comes from the
// server; a control character in it is printed escaped, never raw, for an
// ok answer and for an answer that waits for approval.
func TestRemovedNoteEscapesControlCharacters(t *testing.T) {
	esc := string(rune(27))
	note := "made-up" + esc + "[2Jnote"
	extras, err := json.Marshal(map[string]string{
		"approval_request_id": "ar-1",
		"result_removed_note": note,
	})
	if err != nil {
		t.Fatalf("marshal extras: %v", err)
	}
	escaped := "made-up" + strings.Trim(fmt.Sprintf("%q", esc), `"`) + "[2Jnote"
	var okBuf bytes.Buffer
	PrintCallResult(&okBuf, "vault-1.x", "vault.kv.read", &CallResult{
		Status: "ok", OpID: "vault.kv.read", Result: json.RawMessage(`null`), Extras: extras,
	})
	cmd := newCallCmd()
	var waitBuf bytes.Buffer
	cmd.SetOut(&waitBuf)
	if err := renderCallOutcome(cmd, "vault-1.x", "vault.kv.read", &CallResult{
		Status: "awaiting_approval", OpID: "vault.kv.read", Extras: extras,
	}, false, nil); err != nil {
		t.Fatalf("awaiting_approval must not be an error; got %v", err)
	}
	for name, out := range map[string]string{"ok": okBuf.String(), "awaiting_approval": waitBuf.String()} {
		if strings.Contains(out, esc) {
			t.Errorf("%s: raw control character printed:\n%q", name, out)
		}
		if !strings.Contains(out, escaped) {
			t.Errorf("%s: escaped note missing:\n%q", name, out)
		}
	}
}

// TestPrintCallResultOkWithoutRemovedNote — an ok answer with other
// extras prints no note line.
func TestPrintCallResultOkWithoutRemovedNote(t *testing.T) {
	r := &CallResult{
		Status:     "ok",
		OpID:       "vault.kv.read",
		Result:     json.RawMessage(`null`),
		Extras:     json.RawMessage(`{"other":1}`),
		DurationMs: 3.0,
	}
	var buf bytes.Buffer
	PrintCallResult(&buf, "vault-1.x", "vault.kv.read", r)
	if strings.Contains(buf.String(), "removed") {
		t.Errorf("unexpected note line; got:\n%s", buf.String())
	}
}

// TestPrintCallResultRemovedUncertainAnswerKeepsAdvice — the stub of an
// answer whose outcome MEHO does not know still prints retry=false and
// the advice not to run it again.
func TestPrintCallResultRemovedUncertainAnswerKeepsAdvice(t *testing.T) {
	advice := "MEHO does not know if the change happened. Do not run it again. Check the target first."
	r := &CallResult{
		Status: "error",
		OpID:   "vault.kv.put",
		Extras: json.RawMessage(`{"execution_outcome":"uncertain","retry":false,` +
			`"remediation":"` + advice + `",` +
			`"result_removed_at":"2026-01-01T00:00:00+00:00",` +
			`"result_removed_note":"MEHO removed the stored answer of this operation after its keep time. Its status stays."}`),
	}
	var buf bytes.Buffer
	PrintCallResult(&buf, "vault-1.x", "vault.kv.put", r)
	out := buf.String()
	for _, want := range []string{advice, `"retry": false`, `"execution_outcome": "uncertain"`} {
		if !strings.Contains(out, want) {
			t.Errorf("removed uncertain answer render missing %q; got:\n%s", want, out)
		}
	}
}
