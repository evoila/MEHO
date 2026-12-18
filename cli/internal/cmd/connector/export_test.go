// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package connector

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const exportPath = "GET /api/v1/connectors/example-rest-1.0/setup-file"

// exportFileText is a setup file as the backplane writes it. The test
// checks that the CLI keeps every byte, also the spaces and the last newline.
const exportFileText = "{\n  \"format\": \"meho-connector-setup\",\n  \"format_version\": 1\n}\n"

func exportBackplane(t *testing.T, status int, body string, query *url.Values) string {
	t.Helper()
	return exportBackplaneTyped(t, status, "application/json", body, query)
}

func exportBackplaneTyped(t *testing.T, status int, contentType, body string, query *url.Values) string {
	t.Helper()
	srv := mockBackplane(t, map[string]mockHandler{
		exportPath: func(w http.ResponseWriter, r *http.Request) {
			*query = r.URL.Query()
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		},
	})
	t.Cleanup(srv.Close)
	primeToken(t, srv.URL)
	return srv.URL
}

func TestRunExportWritesTheFileToStdoutByteForByte(t *testing.T) {
	var query url.Values
	backplane := exportBackplane(t, 200, exportFileText, &query)
	cmd, out, _ := newConfirmGroupTestCmd()

	err := runExport(cmd, exportOptions{ConnectorID: "example-rest-1.0", BackplaneOverride: backplane})
	if err != nil {
		t.Fatalf("runExport: %v", err)
	}
	if !bytes.Equal(out.Bytes(), []byte(exportFileText)) {
		t.Fatalf("stdout = %q, want %q", out.String(), exportFileText)
	}
	if len(query) != 0 {
		t.Fatalf("query sent: %v", query)
	}
}

func TestRunExportWritesTheFileAndSendsPrefer(t *testing.T) {
	var query url.Values
	backplane := exportBackplane(t, 200, exportFileText, &query)
	cmd, out, errBuf := newConfirmGroupTestCmd()
	target := filepath.Join(t.TempDir(), "setup.json")

	err := runExport(cmd, exportOptions{
		ConnectorID: "example-rest-1.0", OutFile: target, Prefer: "tenant", BackplaneOverride: backplane,
	})
	if err != nil {
		t.Fatalf("runExport: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != exportFileText {
		t.Fatalf("file = %q", got)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout should be empty, got %q", out.String())
	}
	if !strings.Contains(errBuf.String(), target) {
		t.Fatalf("stderr does not name the file: %q", errBuf.String())
	}
	if query.Get("prefer") != "tenant" {
		t.Fatalf("prefer = %q", query.Get("prefer"))
	}
}

func TestRunExportShowsTheRefusal(t *testing.T) {
	var query url.Values
	body := `{"detail":"connector 'example-rest-1.0' has no imported operations, so it has no setup file."}`
	backplane := exportBackplane(t, 404, body, &query)
	cmd, out, errBuf := newConfirmGroupTestCmd()

	err := runExport(cmd, exportOptions{ConnectorID: "example-rest-1.0", BackplaneOverride: backplane})
	if err == nil {
		t.Fatal("want an error for a 404")
	}
	if out.Len() != 0 {
		t.Fatalf("stdout should be empty, got %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "no imported operations") {
		t.Fatalf("stderr = %q", errBuf.String())
	}
}

func TestRunExportRefusesAnUnknownPrefer(t *testing.T) {
	cmd, _, _ := newConfirmGroupTestCmd()
	if err := runExport(cmd, exportOptions{ConnectorID: "example-rest-1.0", Prefer: "other"}); err == nil {
		t.Fatal("want an error for --prefer other")
	}
}

func TestRunExportReplacesAnEarlierFileAsAPrivateFile(t *testing.T) {
	var query url.Values
	backplane := exportBackplane(t, 200, exportFileText, &query)
	cmd, _, _ := newConfirmGroupTestCmd()
	target := filepath.Join(t.TempDir(), "setup.json")
	if err := os.WriteFile(target, []byte("an earlier export that is longer than the new one"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}

	err := runExport(cmd, exportOptions{ConnectorID: "example-rest-1.0", OutFile: target, BackplaneOverride: backplane})
	if err != nil {
		t.Fatalf("runExport: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != exportFileText {
		t.Fatalf("file = %q", got)
	}
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("mode = %o, want 600", mode)
	}
}

func TestRunExportRefusesAnAnswerThatIsNotASetupFile(t *testing.T) {
	cases := map[string]struct {
		contentType string
		body        string
	}{
		"sign-in page":  {"text/html", "<html><body>Sign in</body></html>"},
		"other format":  {"application/json", `{"format":"something-else","format_version":1}`},
		"other version": {"application/json", `{"format":"meho-connector-setup","format_version":2}`},
		"not an object": {"application/json", `[1, 2]`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var query url.Values
			backplane := exportBackplaneTyped(t, 200, tc.contentType, tc.body, &query)
			cmd, out, errBuf := newConfirmGroupTestCmd()
			target := filepath.Join(t.TempDir(), "setup.json")
			const earlier = "the earlier export"
			if err := os.WriteFile(target, []byte(earlier), 0o600); err != nil {
				t.Fatalf("seed: %v", err)
			}

			err := runExport(cmd, exportOptions{
				ConnectorID: "example-rest-1.0", OutFile: target, BackplaneOverride: backplane,
			})
			if err == nil {
				t.Fatal("want an error for an answer that is not a setup file")
			}
			got, readErr := os.ReadFile(target)
			if readErr != nil {
				t.Fatalf("read: %v", readErr)
			}
			if string(got) != earlier {
				t.Fatalf("the earlier file changed: %q", got)
			}
			if out.Len() != 0 {
				t.Fatalf("stdout should be empty, got %q", out.String())
			}
			if errBuf.Len() == 0 {
				t.Fatal("stderr should name the error")
			}
		})
	}
}

func TestRunExportPrintsNothingForAnAnswerThatIsNotASetupFile(t *testing.T) {
	var query url.Values
	backplane := exportBackplaneTyped(t, 200, "text/html", "<html>Sign in</html>", &query)
	cmd, out, errBuf := newConfirmGroupTestCmd()

	if err := runExport(cmd, exportOptions{ConnectorID: "example-rest-1.0", BackplaneOverride: backplane}); err == nil {
		t.Fatal("want an error")
	}
	if out.Len() != 0 {
		t.Fatalf("stdout should be empty, got %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "did not send a setup file") {
		t.Fatalf("stderr = %q", errBuf.String())
	}
}

// exportRefusalBody is the 422 answer of the backplane when a guidance key of
// GET /items is an API file address: the operation and the top-level field,
// in the one 422 shape of the API description.
const exportRefusalBody = `{"detail":[{"loc":[],"type":"setup_file_text_refused",` +
	`"msg":"The text llm_instructions of operation GET /items holds an API file address, ` +
	`which a setup file must not carry. Correct the text and export again."}]}`

// exportBadPreferBody is FastAPI's own 422 answer for a prefer value it does not know.
const exportBadPreferBody = `{"detail":[{"loc":["query","prefer"],"type":"enum",` +
	`"msg":"Input should be 'tenant', 'builtin' or 'legacy'","input":"other"}]}`

func TestConnectorExportShowsWhichTextToCorrect(t *testing.T) {
	var query url.Values
	backplane := exportBackplane(t, 422, exportRefusalBody, &query)
	target := filepath.Join(t.TempDir(), "setup.json")
	const earlier = "the earlier export"
	if err := os.WriteFile(target, []byte(earlier), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cmd := newExportCmd()
	var out, errBuf bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"example-rest-1.0", "-o", target, "--backplane", backplane})

	if err := cmd.Execute(); err == nil {
		t.Fatal("want an error for a refused export")
	}
	for _, want := range []string{"HTTP 422", "setup_file_text_refused", "llm_instructions", "operation GET /items", "an API file address"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Fatalf("stderr %q does not hold %q", errBuf.String(), want)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("stdout should be empty, got %q", out.String())
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != earlier {
		t.Fatalf("the earlier file changed: %q", got)
	}
}

func TestConnectorExportShowsTheValidationAnswerOfTheBackplane(t *testing.T) {
	var query url.Values
	backplane := exportBackplane(t, 422, exportBadPreferBody, &query)
	cmd, out, errBuf := newConfirmGroupTestCmd()

	err := runExport(cmd, exportOptions{ConnectorID: "example-rest-1.0", BackplaneOverride: backplane})
	if err == nil {
		t.Fatal("want an error for a 422")
	}
	if out.Len() != 0 {
		t.Fatalf("stdout should be empty, got %q", out.String())
	}
	for _, want := range []string{"HTTP 422", "prefer", "Input should be"} {
		if !strings.Contains(errBuf.String(), want) {
			t.Fatalf("stderr %q does not hold %q", errBuf.String(), want)
		}
	}
}
