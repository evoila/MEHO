// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package policy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/evoila/meho/cli/internal/auth"
)

const testFile = "policy: v1\nclassifications:\n  - {match: {op: 'k8s.*'}, category: network}\n"

func seedToken(t *testing.T, backplaneURL string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("MEHO_KEYRING_DISABLE", "1")
	store, err := auth.NewFileStore()
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	service, user := auth.KeyForBackplane(backplaneURL)
	if err := store.Save(service, user, auth.StoredToken{
		BackplaneURL: backplaneURL,
		AccessToken:  "eyJ.test.token",
		TokenType:    "Bearer",
		Expiry:       time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}
}

func run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	root := NewRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(args)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := root.ExecuteContext(ctx)
	return stdout.String(), stderr.String(), err
}

func writeFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(testFile), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

// server answers one route with status and body, and records the request.
type seen struct {
	method, path, query, contentType, body string
}

func server(t *testing.T, status int, body string, got *seen) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		*got = seen{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Content-Type"), string(raw)}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	seedToken(t, srv.URL)
	return srv
}

func TestValidateSendsTheFileAsYAML(t *testing.T) {
	var got seen
	srv := server(t, 200, `{"ok":true,"scope":"tenant","mistakes":[],"warnings":[]}`, &got)
	stdout, stderr, err := run(t, "validate", writeFile(t), "--backplane", srv.URL)
	if err != nil {
		t.Fatalf("validate: %v; stderr=%s", err, stderr)
	}
	if got.method != http.MethodPost || got.path != "/api/v1/policy/validate" {
		t.Errorf("unexpected %s %s", got.method, got.path)
	}
	if got.contentType != "application/yaml" || got.body != testFile {
		t.Errorf("file not sent as YAML: %q %q", got.contentType, got.body)
	}
	if !strings.Contains(got.query, "scope=tenant") {
		t.Errorf("scope missing: %q", got.query)
	}
	if !strings.Contains(stdout, "The file is valid.") {
		t.Errorf("stdout: %s", stdout)
	}
}

func TestValidateListsMistakesAndFails(t *testing.T) {
	var got seen
	srv := server(t, 200,
		`{"ok":false,"scope":"tenant","mistakes":["`+"`owners`"+` is not a known key."],"warnings":[]}`, &got)
	stdout, _, err := run(t, "validate", writeFile(t), "--backplane", srv.URL)
	if err == nil {
		t.Fatal("expected an error for a file with mistakes")
	}
	if !strings.Contains(stdout, "mistake: `owners` is not a known key.") {
		t.Errorf("stdout: %s", stdout)
	}
}

func TestValidatePrintsTheReservedKeySentenceWordForWord(t *testing.T) {
	sentence := "This version of MEHO does not read `agents` in a policy file; remove it."
	var got seen
	srv := server(t, 200,
		`{"ok":false,"scope":"install","mistakes":["`+sentence+`"],"warnings":[]}`, &got)
	stdout, _, err := run(t, "validate", writeFile(t), "--scope", "install", "--backplane", srv.URL)
	if err == nil {
		t.Fatal("expected an error for a file with mistakes")
	}
	var lines []string
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "mistake: ") {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 || lines[0] != "mistake: "+sentence {
		t.Errorf("mistake lines: %q\nstdout: %s", lines, stdout)
	}
}

func TestDiffWithoutLimitsPrintsNoLimitsLine(t *testing.T) {
	var got seen
	srv := server(t, 200, `{"preview":true,"ok":true,"scope":"install","mistakes":[],"warnings":[],`+
		`"no_change":false,"file_sha256":"a","based_on":"b","diff":{`+
		`"description":{"added":[],"changed":[],"removed":[]},`+
		`"taxonomy":{"added":["team-net"],"changed":[],"removed":[]},`+
		`"classifications":{"added":[],"changed":[],"removed":[]},`+
		`"routing":{"added":[],"changed":[],"removed":[]},`+
		`"bindings":{"added":[],"changed":[],"removed":[{"entry":{"kind":"Operators"}}]},`+
		`"operations_changed":0}}`, &got)
	stdout, stderr, err := run(t, "diff", writeFile(t), "--scope", "install", "--backplane", srv.URL)
	if err != nil {
		t.Fatalf("diff: %v; stderr=%s", err, stderr)
	}
	for _, want := range []string{"+ taxonomy: team-net", "- bindings: entry={\"kind\":\"Operators\"}"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	for _, line := range strings.Split(stdout, "\n") {
		for _, prefix := range []string{"+ limits", "~ limits", "- limits"} {
			if strings.HasPrefix(line, prefix) {
				t.Errorf("unexpected limits line %q", line)
			}
		}
	}
}

func TestDiffIsAPreviewAndPrintsCounts(t *testing.T) {
	var got seen
	srv := server(t, 200, `{"preview":true,"ok":true,"scope":"install","mistakes":[],"warnings":[],`+
		`"no_change":false,"file_sha256":"a","based_on":"b","diff":{`+
		`"description":{"added":[],"changed":[],"removed":[]},`+
		`"taxonomy":{"added":["team-net"],"changed":[],"removed":[]},`+
		`"classifications":{"added":[{"entry":{"match":{"op":"k8s.*"}},"matches":3,"changes":2}],`+
		`"changed":[],"removed":[]},`+
		`"routing":{"added":[{"entry":{"match":{"category":"network"},"approvers":["Admins"]}}],`+
		`"changed":[],"removed":[]},`+
		`"bindings":{"added":[],"changed":[],"removed":[{"entry":{"kind":"Operators"}}]},`+
		`"limits":{"added":[],"changed":[{"key":"personal_agent_up_to","before":"safe","after":"caution"}],"removed":[]},`+
		`"approvals":{"added":[{"key":"levels.dangerous","value":"Admin"}],"changed":[],"removed":[]},`+
		`"operations_changed":2}}`, &got)
	stdout, stderr, err := run(t, "diff", writeFile(t), "--scope", "install", "--backplane", srv.URL)
	if err != nil {
		t.Fatalf("diff: %v; stderr=%s", err, stderr)
	}
	if got.path != "/api/v1/policy/import" || !strings.Contains(got.query, "preview=true") ||
		!strings.Contains(got.query, "scope=install") {
		t.Errorf("unexpected %s?%s", got.path, got.query)
	}
	for _, want := range []string{
		"+ taxonomy: team-net",
		"+ classifications: changes=2 entry={\"match\":{\"op\":\"k8s.*\"}} matches=3",
		"+ routing: entry={\"approvers\":[\"Admins\"],\"match\":{\"category\":\"network\"}}",
		"- bindings: entry={\"kind\":\"Operators\"}",
		"~ limits: after=caution before=safe key=personal_agent_up_to",
		"+ approvals: key=levels.dangerous value=Admin",
		"Operations whose values change: 2",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
}

func TestImportPrintsTheWaitingRequest(t *testing.T) {
	var got seen
	srv := server(t, 202, `{"preview":false,"ok":true,"scope":"tenant","mistakes":[],"warnings":[],`+
		`"no_change":false,"file_sha256":"a","based_on":"b","diff":null,`+
		`"message":"The import waits until an admin approves it in the web console. Nothing changed yet.",`+
		`"approval_request_id":"11111111-1111-1111-1111-111111111111"}`, &got)
	stdout, stderr, err := run(t, "import", writeFile(t), "--backplane", srv.URL)
	if err != nil {
		t.Fatalf("import: %v; stderr=%s", err, stderr)
	}
	if strings.Contains(got.query, "preview=true") {
		t.Errorf("import must not be a preview: %q", got.query)
	}
	if !strings.Contains(stdout, "waits until an admin approves it in the web console") ||
		!strings.Contains(stdout, "Approval request: 11111111-1111-1111-1111-111111111111") {
		t.Errorf("stdout: %s", stdout)
	}
}

func TestImportNoChange(t *testing.T) {
	var got seen
	srv := server(t, 200, `{"preview":false,"ok":true,"scope":"tenant","mistakes":[],"warnings":[],`+
		`"no_change":true,"file_sha256":"a","based_on":"b","diff":null,"message":"No change."}`, &got)
	stdout, _, err := run(t, "import", writeFile(t), "--backplane", srv.URL)
	if err != nil || strings.TrimSpace(stdout) != "No change." {
		t.Fatalf("err=%v stdout=%q", err, stdout)
	}
}

func TestImportRefusedWithTheSwitchOff(t *testing.T) {
	var got seen
	srv := server(t, 409, `{"detail":"The policy file import is off on this MEHO."}`, &got)
	_, stderr, err := run(t, "import", writeFile(t), "--backplane", srv.URL)
	if err == nil || !strings.Contains(stderr, "The policy file import is off on this MEHO.") {
		t.Fatalf("err=%v stderr=%s", err, stderr)
	}
}

func TestImportWithMistakesFails(t *testing.T) {
	var got seen
	srv := server(t, 422, `{"preview":false,"ok":false,"scope":"tenant","mistakes":["bad entry."],`+
		`"warnings":[],"no_change":false,"file_sha256":"a","based_on":"b","diff":null}`, &got)
	stdout, _, err := run(t, "import", writeFile(t), "--backplane", srv.URL)
	if err == nil || !strings.Contains(stdout, "mistake: bad entry.") {
		t.Fatalf("err=%v stdout=%s", err, stdout)
	}
}

func TestBadScopeIsRefused(t *testing.T) {
	_, stderr, err := run(t, "validate", writeFile(t), "--scope", "world", "--backplane", "http://x")
	if err == nil || !strings.Contains(stderr, "--scope must be tenant or install") {
		t.Fatalf("err=%v stderr=%s", err, stderr)
	}
}

func TestExportWritesTheFile(t *testing.T) {
	var got seen
	srv := server(t, 200, testFile, &got)
	out := filepath.Join(t.TempDir(), "out.yaml")
	_, stderr, err := run(t, "export", "-o", out, "--backplane", srv.URL)
	if err != nil {
		t.Fatalf("export: %v; stderr=%s", err, stderr)
	}
	if got.method != http.MethodGet || got.path != "/api/v1/policy/export" {
		t.Errorf("unexpected %s %s", got.method, got.path)
	}
	data, _ := os.ReadFile(out)
	if string(data) != testFile {
		t.Errorf("file: %q", data)
	}
}

func TestHistoryListsImports(t *testing.T) {
	var got seen
	srv := server(t, 200, `[{"id":"11111111-1111-1111-1111-111111111111","ts":"2026-11-11T10:00:00Z",`+
		`"scope":"tenant","imported_by_sub":"admin-a","approved_by_sub":"admin-b",`+
		`"file_sha256":"0123456789abcdef","file":"policy: v1\n","diff":{}}]`, &got)
	stdout, stderr, err := run(t, "history", "--limit", "5", "--backplane", srv.URL)
	if err != nil {
		t.Fatalf("history: %v; stderr=%s", err, stderr)
	}
	if !strings.Contains(got.query, "limit=5") {
		t.Errorf("query: %q", got.query)
	}
	want := "2026-11-11T10:00:00Z  imported by admin-a  approved by admin-b  sha256 0123456789ab"
	if !strings.Contains(stdout, want) {
		t.Errorf("stdout: %s", stdout)
	}
}

func TestHistoryLimitIsChecked(t *testing.T) {
	_, stderr, err := run(t, "history", "--limit", "21", "--backplane", "http://x")
	if err == nil || !strings.Contains(stderr, "--limit must be 1 to 20") {
		t.Fatalf("err=%v stderr=%s", err, stderr)
	}
}

func TestDiffPrintsTheRuleChangesAndWhatRunsAtOnceForEachRole(t *testing.T) {
	var got seen
	srv := server(t, 200, `{"preview":true,"ok":true,"scope":"tenant","mistakes":[],"warnings":[],`+
		`"no_change":false,"file_sha256":"a","based_on":"b","diff":{`+
		`"classifications":{"added":[],"changed":[],"removed":[]},`+
		`"agents":{"added":[{"entry":{"name":"helper","caller":"personal_agent"}}],`+
		`"changed":[{"before":{"name":"night"},"after":{"name":"night","up_to":"caution"}}],`+
		`"removed":[{"entry":{"name":["x"]}}]},`+
		`"runs_at_once":{"Reader":[],"Operator":[{"connector_id":"inslim-1.x",`+
		`"op_id":"inslim.vm.restart","risk":"caution","rule":"tenant_rule:helper"}],`+
		`"Admin":[{"connector_id":"inslim-1.x","op_id":"inslim.vm.restart","risk":"caution",`+
		`"rule":"tenant_rule:helper"}]},"operations_changed":0}}`, &got)
	stdout, stderr, err := run(t, "diff", writeFile(t), "--backplane", srv.URL)
	if err != nil {
		t.Fatalf("diff: %v; stderr=%s", err, stderr)
	}
	for _, want := range []string{
		"+ agents: helper\n",
		"~ agents: night\n",
		"- agents: {\"name\":[\"x\"]}\n",
		"runs at once for Operator: inslim-1.x inslim.vm.restart (caution, tenant_rule:helper)\n",
		"runs at once for Admin: inslim-1.x inslim.vm.restart (caution, tenant_rule:helper)\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "runs at once for Reader") {
		t.Errorf("unexpected Reader line:\n%s", stdout)
	}
}

func TestDiffPrintsTheNoteOfAnOperationThatRunsAtOnce(t *testing.T) {
	const note = "It can start to run in an ordinary realm when the target's risk level allows it. " +
		"In a protected realm (MEHO's own login realm, master, the admin realm of the target) " +
		"it waits for a person."
	var got seen
	srv := server(t, 200, `{"preview":true,"ok":true,"scope":"tenant","mistakes":[],"warnings":[],`+
		`"no_change":false,"file_sha256":"a","based_on":"b","diff":{`+
		`"agents":{"added":[{"entry":{"name":"tools","caller":"personal_agent"}}],`+
		`"changed":[],"removed":[]},`+
		`"runs_at_once":{"Reader":[],"Operator":[],"Admin":[`+
		`{"connector_id":"keycloak-admin-26.x","op_id":"keycloak.group.create",`+
		`"risk":"dangerous","rule":"tenant_rule:tools","note":"`+note+`"},`+
		`{"connector_id":"keycloak-admin-26.x","op_id":"keycloak.group.list",`+
		`"risk":"caution","rule":"tenant_rule:tools"}]},"operations_changed":0}}`, &got)
	stdout, stderr, err := run(t, "diff", writeFile(t), "--backplane", srv.URL)
	if err != nil {
		t.Fatalf("diff: %v; stderr=%s", err, stderr)
	}
	want := "runs at once for Admin: keycloak-admin-26.x keycloak.group.create " +
		"(dangerous, tenant_rule:tools)\n  note: " + note + "\n" +
		"runs at once for Admin: keycloak-admin-26.x keycloak.group.list (caution, tenant_rule:tools)\n"
	if !strings.Contains(stdout, want) {
		t.Errorf("stdout lacks %q:\n%s", want, stdout)
	}
	if strings.Count(stdout, "  note: ") != 1 {
		t.Errorf("want one note line:\n%s", stdout)
	}
}

func TestDiffPrintsTheSentenceAboutTheListAfterTheList(t *testing.T) {
	const sentence = "The list is worked out with no target, so on a high-risk target " +
		"a listed call can wait for a person."
	const head = `{"preview":true,"ok":true,"scope":"tenant","mistakes":[],"warnings":[],` +
		`"no_change":false,"file_sha256":"a","based_on":"b","diff":{` +
		`"agents":{"added":[{"entry":{"name":"tools","caller":"personal_agent"}}],` +
		`"changed":[],"removed":[]},` +
		`"runs_at_once":{"Reader":[],"Operator":[],"Admin":[` +
		`{"connector_id":"inslim-1.x","op_id":"inslim.vm.restart",` +
		`"risk":"caution","rule":"tenant_rule:tools"}]},`
	const listed = "runs at once for Admin: inslim-1.x inslim.vm.restart (caution, tenant_rule:tools)\n"
	for name, tc := range map[string]struct {
		key  string
		want string
	}{
		"the sentence":        {`"runs_at_once_note":"` + sentence + `",`, listed + "note: " + sentence + "\n"},
		"no sentence":         {"", listed + "Operations whose values change: 0\n"},
		"an empty sentence":   {`"runs_at_once_note":"",`, listed + "Operations whose values change: 0\n"},
		"not a text":          {`"runs_at_once_note":{"a":1},`, listed + "Operations whose values change: 0\n"},
		"a control character": {`"runs_at_once_note":"a\u001bb",`, listed + "note: a\uFFFDb\n"},
	} {
		t.Run(name, func(t *testing.T) {
			var got seen
			srv := server(t, 200, head+tc.key+`"operations_changed":0}}`, &got)
			stdout, stderr, err := run(t, "diff", writeFile(t), "--backplane", srv.URL)
			if err != nil {
				t.Fatalf("diff: %v; stderr=%s", err, stderr)
			}
			if !strings.Contains(stdout, tc.want) {
				t.Errorf("stdout lacks %q:\n%s", tc.want, stdout)
			}
		})
	}
}

func TestDiffOfAFileThatChangesNoRulePrintsNoRuleLine(t *testing.T) {
	var got seen
	srv := server(t, 200, `{"preview":true,"ok":true,"scope":"tenant","mistakes":[],"warnings":[],`+
		`"no_change":false,"file_sha256":"a","based_on":"b","diff":{`+
		`"description":{"added":[],"changed":[{"before":"a","after":"b"}],"removed":[]},`+
		`"agents":{"added":[],"changed":[],"removed":[]},`+
		`"runs_at_once":{"Reader":[],"Operator":[],"Admin":[]},"operations_changed":0}}`, &got)
	stdout, stderr, err := run(t, "diff", writeFile(t), "--backplane", srv.URL)
	if err != nil {
		t.Fatalf("diff: %v; stderr=%s", err, stderr)
	}
	for _, line := range strings.Split(stdout, "\n") {
		if strings.Contains(line, "agents:") || strings.HasPrefix(line, "runs at once") {
			t.Errorf("unexpected rule line %q", line)
		}
	}
}

const riskLevelsFile = "policy: v1\nclassifications: []\nrisk_levels:\n" +
	"- rule: override:3c1f6a2e-5b7d-4e9a-8f10-2b3c4d5e6f70\n" +
	"  operation:\n    product: inslim\n    version: 1.x\n    impl_id: inslim\n    op_id: inslim.vm.restart\n" +
	"  scope: tenant\n  level: dangerous\n  reason: Restarts drop users.\n" +
	"  set_by: admin-a\n  set_at: '2026-11-28T10:00:00+00:00'\n"

func TestExportKeepsTheRiskLevelsPartWithReasonWhoAndWhen(t *testing.T) {
	var got seen
	srv := server(t, 200, riskLevelsFile, &got)
	out := filepath.Join(t.TempDir(), "out.yaml")
	if _, stderr, err := run(t, "export", "-o", out, "--backplane", srv.URL); err != nil {
		t.Fatalf("export: %v; stderr=%s", err, stderr)
	}
	data, _ := os.ReadFile(out)
	if string(data) != riskLevelsFile {
		t.Fatalf("file: %q", data)
	}
	for _, want := range []string{
		"rule: override:3c1f6a2e-5b7d-4e9a-8f10-2b3c4d5e6f70",
		"reason: Restarts drop users.",
		"set_by: admin-a",
		"set_at: '2026-11-28T10:00:00+00:00'",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("file misses %q", want)
		}
	}
}

func TestImportPrintsTheRiskLevelsRefusalWithItsLine(t *testing.T) {
	var got seen
	sentence := "Line 4: `risk_levels[0]` is not a stored risk-level edit. Changing risk-level " +
		"edits with a policy file is not in this version of MEHO. Keep the part as " +
		"`meho policy export` wrote it, or remove it."
	srv := server(t, 422, `{"preview":false,"ok":false,"scope":"tenant","mistakes":["`+sentence+`"],`+
		`"warnings":[],"no_change":false,"file_sha256":"a","based_on":"b","diff":null}`, &got)
	stdout, _, err := run(t, "import", writeFile(t), "--backplane", srv.URL)
	if err == nil || !strings.Contains(stdout, "mistake: "+sentence) {
		t.Fatalf("err=%v stdout=%s", err, stdout)
	}
}
