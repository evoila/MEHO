// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 evoila Group

package version

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func strPtr(s string) *string { return &s }

func TestSkewWarning(t *testing.T) {
	cases := []struct {
		name    string
		cli     string
		bp      *string
		wantSub string // "" means no warning
	}{
		{"matching version", "v0.35.12", strPtr("0.35.12"), ""},
		{"matching without v prefix", "0.35.12", strPtr("v0.35.12"), ""},
		{"cli one patch behind", "v0.35.11", strPtr("0.35.12"), "CLI v0.35.11 vs backplane 0.35.12 — this CLI is older than the backplane. Upgrade the CLI"},
		{"cli one minor behind", "v0.49.3", strPtr("0.50.0"), "CLI v0.49.3 vs backplane 0.50.0 — this CLI is older than the backplane"},
		{"cli one minor behind with higher patch", "v0.49.9", strPtr("0.50.1"), "older than the backplane"},
		{"cli far behind", "v0.12.0", strPtr("0.35.12"), "CLI v0.12.0 vs backplane 0.35.12 — this CLI is older"},
		{"cli older major", "v0.99.0", strPtr("1.0.0"), "older than the backplane"},
		{"cli minor 9 against minor 10", "v0.9.0", strPtr("0.10.0"), "older than the backplane"},
		{"cli newer patch", "v0.35.13", strPtr("0.35.12"), ""},
		{"cli newer minor", "v0.36.0", strPtr("0.35.12"), "this CLI is newer than the backplane"},
		{"major differs", "v1.0.0", strPtr("0.35.0"), "newer than the backplane"},
		{"spaces around versions", " v0.35.0 ", strPtr(" 0.35.1\n"), "older than the backplane"},
		{"cli release candidate", "v0.35.0-rc.1", strPtr("0.36.0"), ""},
		{"backplane with v prefix", "v0.12.0", strPtr("v0.35.12"), "releases/tag/v0.35.12"},
		{"dev cli", "dev", strPtr("0.35.12"), ""},
		{"empty cli version", "", strPtr("0.35.12"), ""},
		{"cli with two parts only", "v0.35", strPtr("0.36.0"), ""},
		{"cli with four parts", "v0.35.0.1", strPtr("0.36.0"), ""},
		{"cli number too large", "v0.35.99999999999999999999", strPtr("0.36.0"), ""},
		{"backplane number too large", "v0.35.0", strPtr("0.99999999999999999999.0"), ""},
		{"no chart version", "v0.12.0", nil, ""},
		{"empty chart version", "v0.12.0", strPtr(""), ""},
		{"main branch backplane", "v0.12.0", strPtr("0.1.20260917-abc1234"), ""},
		{"main branch backplane with sha form", "v0.41.0", strPtr("0.1.0-main-0123456789ab"), ""},
		{"backplane release candidate", "v0.41.0", strPtr("0.45.0-rc.1"), ""},
		{"unknown backplane", "v0.12.0", strPtr("unknown"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SkewWarning(tc.cli, Backplane{ChartVersion: tc.bp})
			if tc.wantSub == "" {
				if got != "" {
					t.Fatalf("want no warning, got %q", got)
				}
				return
			}
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("want warning containing %q, got %q", tc.wantSub, got)
			}
			if strings.Contains(got, "\n") {
				t.Fatalf("warning must be one line, got %q", got)
			}
		})
	}
}

func TestSkewWarningNamesReleaseURL(t *testing.T) {
	got := SkewWarning("v0.12.0", Backplane{ChartVersion: strPtr("0.35.12")})
	want := ReleaseURLBase + "v0.35.12"
	if !strings.HasSuffix(got, want) {
		t.Fatalf("want warning ending in %q, got %q", want, got)
	}
}

func TestFetchBackplane(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"git_sha":"abc","build_date":"2026-09-01T00:00:00Z","chart_version":"0.35.12"}`))
	}))
	defer srv.Close()

	bp, err := FetchBackplane(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("FetchBackplane: %v", err)
	}
	if bp.ChartVersion == nil || *bp.ChartVersion != "0.35.12" || bp.GitSHA != "abc" {
		t.Fatalf("unexpected decode: %+v", bp)
	}
}

func TestFetchBackplaneNullChartVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"git_sha":"unknown","build_date":"unknown","chart_version":null}`))
	}))
	defer srv.Close()

	bp, err := FetchBackplane(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("FetchBackplane: %v", err)
	}
	if bp.ChartVersion != nil {
		t.Fatalf("want nil chart_version, got %q", *bp.ChartVersion)
	}
}

func TestFetchBackplaneNon200(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	if _, err := FetchBackplane(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("want error on HTTP 404")
	}
}

// versionBody serves body as the GET /version answer.
func versionBody(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestFetchBackplaneAgentSwitchesWithNumbers: a backplane sends number
// settings (RETRIEVAL_IVFFLAT_PROBES) next to on/off switches. The answer
// decodes, and only a JSON true counts as on.
func TestFetchBackplaneAgentSwitchesWithNumbers(t *testing.T) {
	cases := []struct {
		name     string
		switches string
		wantOn   bool
	}{
		{"number setting and switch off", `{"YOLO_MODE":false,"RETRIEVAL_IVFFLAT_PROBES":0}`, false},
		{"number setting and switch on", `{"RETRIEVAL_IVFFLAT_PROBES":10,"YOLO_MODE":true}`, true},
		{"switch sent as a string", `{"YOLO_MODE":"true"}`, false},
		{"switch sent as a number", `{"YOLO_MODE":1}`, false},
		{"switch sent as null", `{"YOLO_MODE":null}`, false},
		{"switch missing", `{"RETRIEVAL_IVFFLAT_PROBES":0}`, false},
		{"empty list", `{}`, false},
		{"list is null", `null`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := versionBody(t, `{"git_sha":"abc","build_date":"2026-12-01","chart_version":"0.50.1","agent_switches":`+tc.switches+`}`)
			bp, err := FetchBackplane(context.Background(), http.DefaultClient, url)
			if err != nil {
				t.Fatalf("FetchBackplane: %v", err)
			}
			if got := bp.SwitchOn("YOLO_MODE"); got != tc.wantOn {
				t.Fatalf("SwitchOn(YOLO_MODE) = %v, want %v", got, tc.wantOn)
			}
		})
	}
}

// TestFetchBackplaneNoAgentSwitches: a backplane older than the field
// sends no list; nothing is on.
func TestFetchBackplaneNoAgentSwitches(t *testing.T) {
	bp, err := FetchBackplane(context.Background(), http.DefaultClient,
		versionBody(t, `{"git_sha":"abc","build_date":"2026-12-01"}`))
	if err != nil {
		t.Fatalf("FetchBackplane: %v", err)
	}
	if bp.AgentSwitches != nil || bp.SwitchOn("YOLO_MODE") {
		t.Fatalf("want no switches, got %v", bp.AgentSwitches)
	}
}

// TestFetchBackplaneBadAgentSwitches: a list that is not a JSON object,
// or a body that is not JSON, is an error, not an empty list.
func TestFetchBackplaneBadAgentSwitches(t *testing.T) {
	for name, body := range map[string]string{
		"list is an array":  `{"git_sha":"abc","build_date":"x","agent_switches":["YOLO_MODE"]}`,
		"list is a string":  `{"git_sha":"abc","build_date":"x","agent_switches":"YOLO_MODE"}`,
		"list is true":      `{"git_sha":"abc","build_date":"x","agent_switches":true}`,
		"body is cut short": `{"git_sha":"abc","agent_switches":{"YOLO_MODE":tr`,
		"body is not JSON":  `<html>bad gateway</html>`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := FetchBackplane(context.Background(), http.DefaultClient, versionBody(t, body)); err == nil {
				t.Fatal("want a decode error")
			}
		})
	}
}

// TestSwitchOnZeroBackplane: the empty Backplane a failed read returns
// has nothing on.
func TestSwitchOnZeroBackplane(t *testing.T) {
	if (Backplane{}).SwitchOn("YOLO_MODE") {
		t.Fatal("an empty Backplane must have no switch on")
	}
}
