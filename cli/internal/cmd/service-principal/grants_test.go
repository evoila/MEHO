// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package serviceprincipal

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/evoila/meho/cli/internal/api"
	"github.com/evoila/meho/cli/internal/auth"
)

const testGrantID = "11111111-1111-1111-1111-111111111111"

func TestNewGrantsCmdRegistersAllVerbs(t *testing.T) {
	cmd := NewGrantsCmd()
	names := map[string]bool{}
	for _, child := range cmd.Commands() {
		names[child.Name()] = true
	}
	for _, want := range []string{"list", "show", "create", "revoke"} {
		if !names[want] {
			t.Errorf("missing %s", want)
		}
	}
}

const otherTargetID = "33333333-3333-3333-3333-333333333333"

func TestBuildGrantCreateBody(t *testing.T) {
	body, err := buildGrantCreateBody("svc:automation", "vmware.vm.power", "vmware-rest-9.0", []string{testGrantID, otherTargetID}, "scheduled power-on", "2026-10-01T00:00:00Z")
	if err != nil {
		t.Fatalf("buildGrantCreateBody: %v", err)
	}
	if body.TargetIds == nil || len(*body.TargetIds) != 2 || (*body.TargetIds)[0].String() != testGrantID || (*body.TargetIds)[1].String() != otherTargetID || body.ExpiresAt == nil || body.Reason != "scheduled power-on" {
		t.Errorf("unexpected body: %+v", body)
	}
	if !body.ExpiresAt.Equal(time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("expiry: %s", body.ExpiresAt)
	}
}

func TestBuildGrantCreateBodyNoTargetSendsNoList(t *testing.T) {
	body, err := buildGrantCreateBody("svc:automation", "vmware.vm.power", "vmware-rest-9.0", nil, "planned run", "")
	if err != nil {
		t.Fatal(err)
	}
	if body.TargetIds != nil {
		t.Errorf("a grant with no target sends no list: %+v", body)
	}
}

func TestBuildGrantCreateBodyRejectsUnsafeInput(t *testing.T) {
	cases := []struct {
		name, op, connector string
		targets             []string
		wantMsg             string
	}{
		{"glob operation", "vmware.*", "vmware-rest-9.0", nil, "globs are not allowed"},
		{"glob connector", "vmware.vm.power", "vmware-*", nil, "globs are not allowed"},
		{"invalid target", "vmware.vm.power", "vmware-rest-9.0", []string{"not-a-uuid"}, "not a target UUID"},
		{"wildcard target", "vmware.vm.power", "vmware-rest-9.0", []string{"*"}, "no wildcard or pattern"},
		{"name pattern target", "vmware.vm.power", "vmware-rest-9.0", []string{testGrantID, "dc-*"}, "not a target UUID"},
		{"empty target", "vmware.vm.power", "vmware-rest-9.0", []string{""}, "not a target UUID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := buildGrantCreateBody("svc:automation", tc.op, tc.connector, tc.targets, "reason", "")
			if err == nil {
				t.Fatal("expected validation error")
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("error %q does not say %q", err.Error(), tc.wantMsg)
			}
		})
	}
}

func TestBuildGrantCreateBodyAllowsComposite(t *testing.T) {
	body, err := buildGrantCreateBody("svc:automation", "vmware.composite.vm.create", "vmware-rest-9.0", nil, "unattended build", "")
	if err != nil {
		t.Fatalf("a grant on a multi-step operation must be accepted: %v", err)
	}
	if body.OpId != "vmware.composite.vm.create" {
		t.Errorf("body: %+v", body)
	}
	if !isCompositeOp(body.OpId) || isCompositeOp("vmware.vm.power") {
		t.Error("isCompositeOp must match only op ids with .composite.")
	}
}

func TestCreateCompositePrintsStepNote(t *testing.T) {
	const note = "Each of its write steps needs its own grant too"
	for _, tc := range []struct {
		name     string
		opID     string
		jsonOut  bool
		wantNote bool
	}{
		{name: "composite human output", opID: "vmware.composite.vm.create", wantNote: true},
		{name: "composite json output", opID: "vmware.composite.vm.create", jsonOut: true, wantNote: true},
		{name: "plain operation", opID: "vmware.vm.power", wantNote: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				if body["op_id"] != tc.opID {
					t.Fatalf("op_id sent: %#v", body["op_id"])
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"grants":[{"id":"` + testGrantID + `","tenant_id":"22222222-2222-2222-2222-222222222222","principal_sub":"svc:automation","op_id":"` + tc.opID + `","connector_id":"vmware-rest-9.0","target_id":null,"reason":"unattended build","created_by_sub":"operator","created_at":"2026-09-17T00:00:00Z","expires_at":null,"revoked_at":null,"revoked_by_sub":null,"revoked_reason":null}]}`))
			}))
			defer srv.Close()
			seedCredentials(t, srv.URL)
			cmd := NewGrantsCmd()
			args := []string{"create", "--principal", "svc:automation", "--op-id", tc.opID, "--connector-id", "vmware-rest-9.0", "--reason", "unattended build"}
			if tc.jsonOut {
				args = append(args, "--json")
			}
			cmd.SetArgs(args)
			var stdout, stderr bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("create: %v stderr=%s", err, stderr.String())
			}
			if tc.jsonOut {
				var parsed map[string]any
				if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
					t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
				}
				if got := strings.Contains(stderr.String(), note); got != tc.wantNote {
					t.Errorf("note on stderr: got %v want %v; stderr=%q", got, tc.wantNote, stderr.String())
				}
				return
			}
			if !strings.Contains(stdout.String(), "created grant "+testGrantID) {
				t.Errorf("stdout: %q", stdout.String())
			}
			if got := strings.Contains(stdout.String(), note); got != tc.wantNote {
				t.Errorf("note on stdout: got %v want %v; stdout=%q", got, tc.wantNote, stdout.String())
			}
			if tc.wantNote && !strings.Contains(stdout.String(), "governed-subops?op_id="+tc.opID+"&connector_id=vmware-rest-9.0") {
				t.Errorf("note must say where to list the steps: %q", stdout.String())
			}
			if stderr.Len() != 0 {
				t.Errorf("stderr must stay empty in human mode: %q", stderr.String())
			}
		})
	}
}

// A delete operation is not refused by the CLI: the server decides, so the
// CLI sends the request and shows the server's answer.
func TestCreateDeleteGrantGoesToTheServer(t *testing.T) {
	const opID = "DELETE:/vcenter/vm/{vm}"
	const refusal = "op 'DELETE:/vcenter/vm/{vm}' has a delete sign: MEHO makes no grant for it."
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["op_id"] != opID || body["reason"] != "disposable test run" || body["expires_at"] != "2026-11-20T00:00:00Z" {
			t.Fatalf("body sent: %#v", body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		detail, _ := json.Marshal(map[string]string{"detail": refusal})
		_, _ = w.Write(detail)
	}))
	defer srv.Close()
	seedCredentials(t, srv.URL)
	cmd := NewGrantsCmd()
	cmd.SetArgs([]string{"create", "--principal", "svc:test-runner", "--op-id", opID, "--connector-id", "vmware-rest-9.0", "--reason", "disposable test run", "--expires", "2026-11-20T00:00:00Z"})
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error for a refused grant")
	}
	if !strings.Contains(stderr.String(), "MEHO makes no grant for it") {
		t.Errorf("stderr must show the server's text: %q", stderr.String())
	}
}

func TestGrantListParams(t *testing.T) {
	params := grantListParams("svc:automation", false, true, 25, 10)
	if params.PrincipalSub == nil || *params.PrincipalSub != "svc:automation" || params.IncludeExpired == nil || *params.IncludeExpired || params.IncludeRevoked == nil || !*params.IncludeRevoked || params.Limit == nil || *params.Limit != 25 || params.Offset == nil || *params.Offset != 10 {
		t.Errorf("params: %+v", params)
	}
}

func TestBuildGrantCreateBodyAllowsLiteralQueryMarker(t *testing.T) {
	body, err := buildGrantCreateBody("svc:automation", "GET:/vcenter/vm?filter=powered_on", "vmware-rest-9.0", nil, "reason", "")
	if err != nil || body.OpId != "GET:/vcenter/vm?filter=powered_on" {
		t.Fatalf("query-style op id rejected: body=%+v err=%v", body, err)
	}
}

func TestPrintGrantListEmpty(t *testing.T) {
	var output bytes.Buffer
	printGrantList(&output, nil)
	if !strings.Contains(output.String(), "no service-principal grants") {
		t.Errorf("output: %q", output.String())
	}
}

func TestPrintGrantListAndDetailShowOrphaned(t *testing.T) {
	orphaned, live := true, false
	remediation := "Target x no longer exists. Then revoke this grant."
	orphan := api.ServiceGrantRead{Id: uuid.MustParse(testGrantID), PrincipalSub: "svc", OpId: "op", ConnectorId: "c", Orphaned: &orphaned, OrphanRemediation: &remediation}
	healthy := api.ServiceGrantRead{Id: uuid.New(), PrincipalSub: "svc", OpId: "op", ConnectorId: "c", Orphaned: &live}

	var list bytes.Buffer
	printGrantList(&list, []api.ServiceGrantRead{orphan, healthy})
	if !strings.Contains(list.String(), "ORPHANED") || !strings.Contains(list.String(), "1 grant(s) are orphaned") {
		t.Errorf("list output: %q", list.String())
	}

	var detail bytes.Buffer
	printGrantDetail(&detail, &orphan)
	if !strings.Contains(detail.String(), "orphaned:            yes") || !strings.Contains(detail.String(), remediation) {
		t.Errorf("detail output: %q", detail.String())
	}

	var healthyDetail bytes.Buffer
	printGrantDetail(&healthyDetail, &healthy)
	if strings.Contains(healthyDetail.String(), "orphaned") {
		t.Errorf("healthy grant must not show orphaned: %q", healthyDetail.String())
	}
}

func TestRevokeDeclinesWithoutConfirmation(t *testing.T) {
	cmd := NewGrantsCmd()
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"revoke", testGrantID, "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("revoke decline: %v stderr=%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"status": "declined"`) {
		t.Errorf("output: %s", stdout.String())
	}
}

func seedCredentials(t *testing.T, url string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("MEHO_KEYRING_DISABLE", "1")
	store, err := auth.NewFileStore()
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	service, user := auth.KeyForBackplane(url)
	if err := store.Save(service, user, auth.StoredToken{BackplaneURL: url, AccessToken: "test-token", TokenType: "Bearer", Expiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := auth.SaveConfigAt(filepath.Join(dir, "meho", "config.json"), auth.Config{BackplaneURL: url}); err != nil {
		t.Fatalf("SaveConfigAt: %v", err)
	}
}

func TestListWiresFiltersAndPaging(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/service-principals/grants" {
			t.Fatalf("route: %s %s", r.Method, r.URL.Path)
		}
		if got := r.URL.Query(); got.Get("principal_sub") != "svc:automation" || got.Get("include_expired") != "false" || got.Get("include_revoked") != "true" || got.Get("limit") != "25" || got.Get("offset") != "10" {
			t.Fatalf("query: %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"grants":[]}`))
	}))
	defer srv.Close()
	seedCredentials(t, srv.URL)
	cmd := NewGrantsCmd()
	cmd.SetArgs([]string{"list", "--principal", "svc:automation", "--include-revoked", "--limit", "25", "--offset", "10", "--json"})
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
}

func TestListIncludeExpiredWiresTrue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("include_expired"); got != "true" {
			t.Fatalf("include_expired: %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"grants":[]}`))
	}))
	defer srv.Close()
	seedCredentials(t, srv.URL)
	cmd := NewGrantsCmd()
	cmd.SetArgs([]string{"list", "--include-expired", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
}

func TestCreateWiresTargetList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/service-principals/grants" {
			t.Fatalf("route: %s %s", r.Method, r.URL.Path)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		ids, ok := body["target_ids"].([]any)
		if !ok || len(ids) != 2 || ids[0] != testGrantID || ids[1] != otherTargetID {
			t.Fatalf("body: %#v", body)
		}
		for _, removed := range []string{"target_id", "target_product", "target_name_pattern"} {
			if _, present := body[removed]; present {
				t.Fatalf("body sends removed field %s: %#v", removed, body)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		row := `"tenant_id":"22222222-2222-2222-2222-222222222222","principal_sub":"svc:automation","op_id":"vmware.vm.power","connector_id":"vmware-rest-9.0","reason":"planned run","created_by_sub":"operator","created_at":"2026-09-17T00:00:00Z","expires_at":null,"revoked_at":null,"revoked_by_sub":null,"revoked_reason":null`
		_, _ = w.Write([]byte(`{"grants":[{"id":"44444444-4444-4444-4444-444444444444","target_id":"` + testGrantID + `",` + row + `},{"id":"55555555-5555-5555-5555-555555555555","target_id":"` + otherTargetID + `",` + row + `}]}`))
	}))
	defer srv.Close()
	seedCredentials(t, srv.URL)
	cmd := NewGrantsCmd()
	cmd.SetArgs([]string{"create", "--principal", "svc:automation", "--op-id", "vmware.vm.power", "--connector-id", "vmware-rest-9.0", "--target", testGrantID, "--target", otherTargetID, "--reason", "planned run"})
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"target=" + testGrantID, "target=" + otherTargetID} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("output %q does not name %s", stdout.String(), want)
		}
	}
}

func TestCreateRefusesTargetPatternFlags(t *testing.T) {
	for _, flag := range []string{"--target-product", "--target-name-pattern"} {
		cmd := NewGrantsCmd()
		cmd.SetArgs([]string{"create", "--principal", "svc:automation", "--op-id", "vmware.vm.power", "--connector-id", "vmware-rest-9.0", flag, "dc-*", "--reason", "planned run"})
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "unknown flag") {
			t.Fatalf("%s must be an unknown flag, got %v", flag, err)
		}
	}
}

func TestRevokeWiresOptionalReason(t *testing.T) {
	for _, tc := range []struct {
		name      string
		args      []string
		wantQuery string
	}{
		{name: "with reason", args: []string{"--reason", "bot retired"}, wantQuery: "reason=bot+retired"},
		{name: "without reason", args: nil, wantQuery: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodDelete || r.URL.Path != "/api/v1/service-principals/grants/"+testGrantID {
					t.Fatalf("route: %s %s", r.Method, r.URL.Path)
				}
				if r.URL.RawQuery != tc.wantQuery {
					t.Fatalf("query: got %q want %q", r.URL.RawQuery, tc.wantQuery)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()
			seedCredentials(t, srv.URL)
			cmd := NewGrantsCmd()
			cmd.SetArgs(append([]string{"revoke", testGrantID, "--confirm", "--json"}, tc.args...))
			var stdout bytes.Buffer
			cmd.SetOut(&stdout)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stdout.String(), `"status": "revoked"`) {
				t.Errorf("output: %s", stdout.String())
			}
		})
	}
}
