// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/evoila/meho/cli/internal/auth"
)

// testModeHealthBody is a health answer with the given yolo_mode value.
func testModeHealthBody(yoloMode string) []byte {
	return mustJSON(map[string]any{
		"operator":  map[string]any{"sub": "alice-sub", "email": "alice@example.com"},
		"vault":     map[string]any{"reachable": true, "read_ok": true},
		"db":        map[string]any{"migrated": true},
		"yolo_mode": yoloMode,
	})
}

// TestStatus_TestModeOnPrintsTheWarning: `meho status` warns on stderr
// when the health answer says yolo_mode is on, and only then.
func TestStatus_TestModeOnPrintsTheWarning(t *testing.T) {
	for _, tc := range []struct {
		yoloMode string
		want     bool
	}{{"on", true}, {"off", false}} {
		t.Run(tc.yoloMode, func(t *testing.T) {
			xdg := withTempXDG(t)
			url, _ := fakeBackplane(t, testModeHealthBody(tc.yoloMode), http.StatusOK)
			seedCreds(t, xdg, url, auth.StoredToken{
				BackplaneURL: url,
				AccessToken:  jwtMarker,
				Expiry:       time.Now().Add(time.Hour),
			})

			stdout, stderr, err := runStatus(t)
			if err != nil {
				t.Fatalf("status returned error: %v\nstderr:\n%s", err, stderr.String())
			}
			if got := strings.Count(stderr.String(), testModeWarning); got != map[bool]int{true: 1, false: 0}[tc.want] {
				t.Errorf("warning count %d on stderr:\n%s", got, stderr.String())
			}
			if strings.Contains(stdout.String(), testModeWarning) {
				t.Errorf("the warning belongs on stderr, not stdout:\n%s", stdout.String())
			}
		})
	}
}

// TestStatus_OldBackplanePrintsNoTestModeWarning: a health answer
// without the field prints no warning.
func TestStatus_OldBackplanePrintsNoTestModeWarning(t *testing.T) {
	xdg := withTempXDG(t)
	url, _ := fakeBackplane(t, healthBody(), http.StatusOK)
	seedCreds(t, xdg, url, auth.StoredToken{
		BackplaneURL: url,
		AccessToken:  jwtMarker,
		Expiry:       time.Now().Add(time.Hour),
	})

	_, stderr, err := runStatus(t)
	if err != nil {
		t.Fatalf("status returned error: %v", err)
	}
	if strings.Contains(stderr.String(), "test mode") {
		t.Errorf("an old answer must print no warning:\n%s", stderr.String())
	}
}

// TestStatus_JSONCarriesTestModeOnlyWhenOn: `meho status --json` prints
// yolo_mode on stdout only when the health answer says "on". With "off"
// the JSON is the same as before the field.
func TestStatus_JSONCarriesTestModeOnlyWhenOn(t *testing.T) {
	for _, tc := range []struct {
		yoloMode string
		want     bool
	}{{"on", true}, {"off", false}} {
		t.Run(tc.yoloMode, func(t *testing.T) {
			xdg := withTempXDG(t)
			url, _ := fakeBackplane(t, testModeHealthBody(tc.yoloMode), http.StatusOK)
			seedCreds(t, xdg, url, auth.StoredToken{
				BackplaneURL: url,
				AccessToken:  jwtMarker,
				Expiry:       time.Now().Add(time.Hour),
			})

			stdout, stderr, err := runStatus(t, "--json")
			if err != nil {
				t.Fatalf("status returned error: %v\nstderr:\n%s", err, stderr.String())
			}
			var got map[string]any
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
			}
			value, ok := got["yolo_mode"]
			if ok != tc.want || (ok && value != "on") {
				t.Errorf("yolo_mode in stdout = %v (%v), want present=%v:\n%s", value, ok, tc.want, stdout.String())
			}
			if strings.Contains(stderr.String(), testModeWarning) != tc.want {
				t.Errorf("warning on stderr does not match yolo_mode %q:\n%s", tc.yoloMode, stderr.String())
			}
		})
	}
}

// versionServer serves GET /version with the given agent switches and
// counts every request by method and path.
func versionServer(t *testing.T, switches map[string]any) (string, *[]string) {
	t.Helper()
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.URL.Path != "/version" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(mustJSON(map[string]any{
			"git_sha":        "abc",
			"build_date":     "2026-11-29",
			"agent_switches": switches,
		}))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &calls
}

// TestLogin_ChecksReadTheVersionOnceAndWarnWhenOn: after the token is
// stored, `meho login` reads GET /version once, makes no health call, and
// warns when agent_switches says YOLO_MODE is on.
func TestLogin_ChecksReadTheVersionOnceAndWarnWhenOn(t *testing.T) {
	for _, tc := range []struct {
		name     string
		switches map[string]any
		want     bool
	}{
		{"on", map[string]any{"YOLO_MODE": true}, true},
		{"off", map[string]any{"YOLO_MODE": false}, false},
		{"old backplane", nil, false},
		// A backplane sends number settings next to on/off switches.
		{"on with a number setting", map[string]any{"RETRIEVAL_IVFFLAT_PROBES": 0, "YOLO_MODE": true}, true},
		{"off with a number setting", map[string]any{"RETRIEVAL_IVFFLAT_PROBES": 0, "YOLO_MODE": false}, false},
		// Only a JSON true is on.
		{"switch sent as a string", map[string]any{"YOLO_MODE": "true"}, false},
		{"switch sent as a number", map[string]any{"YOLO_MODE": 1}, false},
		{"switch sent as null", map[string]any{"YOLO_MODE": nil}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url, calls := versionServer(t, tc.switches)
			var out bytes.Buffer
			printLoginChecks(context.Background(), http.DefaultClient, url, &out)
			if got := strings.Join(*calls, ","); got != "GET /version" {
				t.Errorf("calls after the token is stored = %q, want one GET /version", got)
			}
			if got := strings.Contains(out.String(), testModeWarning); got != tc.want {
				t.Errorf("warning printed = %v, want %v:\n%s", got, tc.want, out.String())
			}
		})
	}
}

// TestVersion_NumberAgentSettingPrintsNoWarning: a backplane that sends a
// number setting (RETRIEVAL_IVFFLAT_PROBES) in agent_switches next to
// on/off switches is read without a warning.
func TestVersion_NumberAgentSettingPrintsNoWarning(t *testing.T) {
	withTempXDG(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"git_sha":"0123456789abcdef","build_date":"2026-12-01T00:00:00Z",` +
			`"chart_version":"0.50.1","connector_packages":[],` +
			`"agent_switches":{"YOLO_MODE":false,"RETRIEVAL_IVFFLAT_PROBES":0}}`))
	}))
	t.Cleanup(srv.Close)

	stdout, stderr := runVersion(t, "--backplane", srv.URL)

	if want := "backplane 0.50.1 (commit 0123456789abcdef"; !strings.Contains(stdout.String(), want) {
		t.Fatalf("stdout missing %q:\n%s", want, stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}
